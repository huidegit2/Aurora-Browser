'use strict';

const crypto = require('crypto');
const dns = require('dns');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { URL } = require('url');

const LETS_ENCRYPT_PROD = 'https://acme-v02.api.letsencrypt.org/directory';
const LETS_ENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';
const VALID_PROVIDERS = new Set(['cloudflare', 'aliyun', 'tencent']);
const DOMAIN_RE = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const PUBLIC_DNS_SERVERS = ['223.5.5.5', '119.29.29.29', '1.1.1.1', '8.8.8.8'];
const RENEW_BEFORE_DAYS = 30;
const MAX_LOG_LINES = 60;

function base64url(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function sha256Hex(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

function sha256Base64url(input) {
    return base64url(crypto.createHash('sha256').update(input).digest());
}

function percentEncodeRfc3986(str) {
    return encodeURIComponent(String(str)).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function writeFileAtomic(filePath, content, mode) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    try {
        fs.writeFileSync(tmp, content, { mode });
        try {
            fs.chmodSync(tmp, mode);
        } catch {}
        fs.renameSync(tmp, filePath);
    } finally {
        try {
            if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
        } catch {}
    }
}

function parseDomainsInput(raw) {
    const list = [];
    const items = Array.isArray(raw) ? raw : String(raw || '').split(/[\s,;]+/);
    for (const entry of items) {
        const domain = String(entry || '').trim().toLowerCase().replace(/\.$/, '');
        if (!domain) continue;
        if (!DOMAIN_RE.test(domain)) {
            throw new Error(`无效域名格式：${domain}（仅支持公网域名或泛域名，例如 aurora.example.com 或 *.lan.example.com）`);
        }
        if (!list.includes(domain)) list.push(domain);
    }
    if (list.length === 0) {
        throw new Error('请至少填写一个有效域名');
    }
    if (list.length > 10) {
        throw new Error('单张证书最多支持 10 个域名');
    }
    return list;
}

function defaultHttpRequest(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 20000 } = {}) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(urlStr);
        const bodyBuf = body == null ? null : Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
        const reqHeaders = { ...headers };
        if (bodyBuf != null && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length')) {
            reqHeaders['Content-Length'] = String(bodyBuf.length);
        }
        const req = https.request(
            {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || 443,
                path: `${parsed.pathname}${parsed.search}`,
                method,
                headers: reqHeaders,
                timeout: timeoutMs
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    let json = null;
                    try {
                        json = text ? JSON.parse(text) : null;
                    } catch {}
                    resolve({
                        status: res.statusCode || 0,
                        headers: res.headers || {},
                        text,
                        json
                    });
                });
            }
        );
        req.on('timeout', () => req.destroy(new Error(`请求超时: ${parsed.hostname}`)));
        req.on('error', reject);
        if (bodyBuf != null) req.write(bodyBuf);
        req.end();
    });
}

function defaultResolveTxt(fqdn) {
    return new Promise((resolve) => {
        const resolver = new dns.Resolver();
        try {
            resolver.setServers(PUBLIC_DNS_SERVERS);
        } catch {}
        resolver.resolveTxt(fqdn, (err, records) => {
            if (err || !Array.isArray(records)) return resolve([]);
            resolve(records.map((parts) => parts.join('')));
        });
    });
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function getJwkAndThumbprint(privateKeyObj) {
    const pubKey = crypto.createPublicKey(privateKeyObj);
    const exported = pubKey.export({ format: 'jwk' });
    const jwk = {
        crv: exported.crv,
        kty: exported.kty,
        x: exported.x,
        y: exported.y
    };
    const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    return { jwk, thumbprint: sha256Base64url(canonical) };
}

function signJws({ privateKeyObj, jwk, kid, nonce, url, payload }) {
    const protectedHeader = {
        alg: 'ES256',
        nonce,
        url,
        ...(kid ? { kid } : { jwk })
    };
    const protectedB64 = base64url(JSON.stringify(protectedHeader));
    const payloadB64 = payload === '' ? '' : base64url(JSON.stringify(payload));
    const signingInput = Buffer.from(`${protectedB64}.${payloadB64}`, 'ascii');
    const signature = crypto.sign('sha256', signingInput, {
        key: privateKeyObj,
        dsaEncoding: 'ieee-p1363'
    });
    return JSON.stringify({
        protected: protectedB64,
        payload: payloadB64,
        signature: base64url(signature)
    });
}

function derLen(len) {
    if (len < 0x80) return Buffer.from([len]);
    const bytes = [];
    let n = len;
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
    const body = Buffer.isBuffer(content) ? content : Buffer.concat(content);
    return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function derOid(dotStr) {
    const parts = dotStr.split('.').map(Number);
    const out = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
        let v = parts[i];
        const tmp = [v & 0x7f];
        v >>= 7;
        while (v > 0) {
            tmp.unshift((v & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(...tmp);
    }
    return derTag(0x06, Buffer.from(out));
}

function generateCsrAndKey(domains) {
    const { publicKey: spkiDer, privateKey: keyPem } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'der' },
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' }
    });
    const privKeyObj = crypto.createPrivateKey(keyPem);
    const subject = derTag(0x30, [
        derTag(0x31, derTag(0x30, [derOid('2.5.4.3'), derTag(0x0c, Buffer.from(String(domains[0]), 'utf8'))]))
    ]);
    const sanEntries = domains.map((d) => derTag(0x82, Buffer.from(String(d), 'ascii')));
    const sanExt = derTag(0x30, [derOid('2.5.29.17'), derTag(0x04, derTag(0x30, sanEntries))]);
    const extReqAttr = derTag(0x30, [
        derOid('1.2.840.113549.1.9.14'),
        derTag(0x31, derTag(0x30, [sanExt]))
    ]);
    const cri = derTag(0x30, [
        derTag(0x02, Buffer.from([0x00])), // version 0
        subject,
        spkiDer,
        derTag(0xa0, [extReqAttr])
    ]);
    const sha256WithRsa = derTag(0x30, [derOid('1.2.840.113549.1.1.11'), derTag(0x05, Buffer.alloc(0))]);
    const sig = crypto.sign('sha256', cri, privKeyObj);
    const csrDer = derTag(0x30, [cri, sha256WithRsa, derTag(0x03, Buffer.concat([Buffer.from([0x00]), sig]))]);
    return { csrB64Url: base64url(csrDer), keyPem };
}

function splitCandidateZones(fqdn) {
    const labels = String(fqdn || '').toLowerCase().replace(/\.$/, '').split('.');
    const candidates = [];
    for (let i = 1; i <= labels.length - 2; i++) {
        candidates.push(labels.slice(i).join('.'));
    }
    return candidates;
}

// ---------------------------------------------------------------------------
// DNS-01 Providers: Cloudflare / Aliyun DNS / Tencent Cloud DNSPod
// ---------------------------------------------------------------------------

function createCloudflareAdapter(creds, httpRequest) {
    const apiToken = String(creds.apiToken || '').trim();
    if (!apiToken) throw new Error('Cloudflare API Token 不能为空');
    const headers = {
        Authorization: `Bearer ${apiToken}`,
        'Content-Type': 'application/json'
    };

    async function findZone(fqdn) {
        for (const candidate of splitCandidateZones(fqdn)) {
            const resp = await httpRequest(
                `https://api.cloudflare.com/client/v4/zones?name=${encodeURIComponent(candidate)}&status=active`,
                { method: 'GET', headers }
            );
            const zones = resp.json && Array.isArray(resp.json.result) ? resp.json.result : [];
            if (zones.length > 0 && zones[0].id) {
                return { zoneId: zones[0].id, zoneName: zones[0].name };
            }
        }
        throw new Error(`Cloudflare 未找到匹配 ${fqdn} 的活跃域名 Zone，请检查 API Token 权限（需 Zone:Read 与 DNS:Edit）`);
    }

    return {
        async createTxt(fqdn, value) {
            const { zoneId } = await findZone(fqdn);
            const resp = await httpRequest(
                `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records`,
                {
                    method: 'POST',
                    headers,
                    body: JSON.stringify({ type: 'TXT', name: fqdn, content: value, ttl: 120 })
                }
            );
            if (!resp.json || !resp.json.success || !resp.json.result || !resp.json.result.id) {
                const msg = resp.json && resp.json.errors && resp.json.errors[0]
                    ? resp.json.errors[0].message
                    : `HTTP ${resp.status}`;
                throw new Error(`Cloudflare 创建 TXT 记录失败：${msg}`);
            }
            return { zoneId, recordId: resp.json.result.id };
        },
        async deleteTxt(handle) {
            if (!handle || !handle.zoneId || !handle.recordId) return;
            await httpRequest(
                `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(handle.zoneId)}/dns_records/${encodeURIComponent(handle.recordId)}`,
                { method: 'DELETE', headers }
            ).catch(() => {});
        }
    };
}

function signAliyunRpcParams(params, accessKeySecret) {
    const keys = Object.keys(params).sort();
    const canonicalQuery = keys.map((k) => `${percentEncodeRfc3986(k)}=${percentEncodeRfc3986(params[k])}`).join('&');
    const stringToSign = `POST&%2F&${percentEncodeRfc3986(canonicalQuery)}`;
    const signature = crypto.createHmac('sha1', `${accessKeySecret}&`).update(stringToSign).digest('base64');
    return `${canonicalQuery}&Signature=${percentEncodeRfc3986(signature)}`;
}

function createAliyunAdapter(creds, httpRequest) {
    const accessKeyId = String(creds.accessKeyId || '').trim();
    const accessKeySecret = String(creds.accessKeySecret || '').trim();
    if (!accessKeyId || !accessKeySecret) {
        throw new Error('阿里云 AccessKey ID 与 AccessKey Secret 不能为空');
    }

    async function callAliyun(action, extraParams = {}) {
        const params = {
            Format: 'JSON',
            Version: '2015-01-09',
            AccessKeyId: accessKeyId,
            SignatureMethod: 'HMAC-SHA1',
            Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
            SignatureVersion: '1.0',
            SignatureNonce: crypto.randomBytes(12).toString('hex'),
            Action: action,
            ...extraParams
        };
        const formBody = signAliyunRpcParams(params, accessKeySecret);
        const resp = await httpRequest('https://alidns.aliyuncs.com/', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: formBody
        });
        if (resp.status >= 400 || (resp.json && resp.json.Code)) {
            const msg = (resp.json && (resp.json.Message || resp.json.Code)) || `HTTP ${resp.status}`;
            throw new Error(`阿里云 DNS API (${action}) 失败：${msg}`);
        }
        return resp.json || {};
    }

    async function findDomain(fqdn) {
        const data = await callAliyun('DescribeDomains', { PageSize: '100' });
        const domains = (data.Domains && Array.isArray(data.Domains.Domain)) ? data.Domains.Domain : [];
        const lower = fqdn.toLowerCase();
        const matched = domains
            .map((d) => String(d.DomainName || '').toLowerCase())
            .filter((name) => name && (lower === name || lower.endsWith(`.${name}`)))
            .sort((a, b) => b.length - a.length);
        if (matched.length === 0) {
            throw new Error(`阿里云 DNS 账号下未找到匹配 ${fqdn} 的域名`);
        }
        const domainName = matched[0];
        const rr = lower === domainName ? '@' : lower.slice(0, lower.length - domainName.length - 1);
        return { domainName, rr };
    }

    return {
        async createTxt(fqdn, value) {
            const { domainName, rr } = await findDomain(fqdn);
            const res = await callAliyun('AddDomainRecord', {
                DomainName: domainName,
                RR: rr,
                Type: 'TXT',
                Value: value,
                TTL: '600'
            });
            if (!res.RecordId) {
                throw new Error('阿里云 DNS 未返回 RecordId');
            }
            return { recordId: res.RecordId };
        },
        async deleteTxt(handle) {
            if (!handle || !handle.recordId) return;
            await callAliyun('DeleteDomainRecord', { RecordId: String(handle.recordId) }).catch(() => {});
        }
    };
}

function buildTencentTc3Headers({ secretId, secretKey, action, payloadStr, timestamp }) {
    const host = 'dnspod.tencentcloudapi.com';
    const service = 'dnspod';
    const date = new Date(timestamp * 1000).toISOString().slice(0, 10);
    const contentType = 'application/json; charset=utf-8';
    const canonicalHeaders = `content-type:${contentType}\nhost:${host}\nx-tc-action:${action.toLowerCase()}\n`;
    const signedHeaders = 'content-type;host;x-tc-action';
    const canonicalRequest = [
        'POST',
        '/',
        '',
        canonicalHeaders,
        signedHeaders,
        sha256Hex(payloadStr)
    ].join('\n');
    const credentialScope = `${date}/${service}/tc3_request`;
    const stringToSign = [
        'TC3-HMAC-SHA256',
        String(timestamp),
        credentialScope,
        sha256Hex(canonicalRequest)
    ].join('\n');
    const secretDate = crypto.createHmac('sha256', `TC3${secretKey}`).update(date).digest();
    const secretService = crypto.createHmac('sha256', secretDate).update(service).digest();
    const secretSigning = crypto.createHmac('sha256', secretService).update('tc3_request').digest();
    const signature = crypto.createHmac('sha256', secretSigning).update(stringToSign).digest('hex');
    return {
        'Content-Type': contentType,
        Host: host,
        'X-TC-Action': action,
        'X-TC-Version': '2021-03-23',
        'X-TC-Timestamp': String(timestamp),
        Authorization: `TC3-HMAC-SHA256 Credential=${secretId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
    };
}

function createTencentAdapter(creds, httpRequest) {
    const secretId = String(creds.secretId || '').trim();
    const secretKey = String(creds.secretKey || '').trim();
    if (!secretId || !secretKey) {
        throw new Error('腾讯云 SecretId 与 SecretKey 不能为空');
    }

    async function callTencent(action, payloadObj) {
        const payloadStr = JSON.stringify(payloadObj || {});
        const timestamp = Math.floor(Date.now() / 1000);
        const headers = buildTencentTc3Headers({ secretId, secretKey, action, payloadStr, timestamp });
        const resp = await httpRequest('https://dnspod.tencentcloudapi.com/', {
            method: 'POST',
            headers,
            body: payloadStr
        });
        const body = resp.json && resp.json.Response;
        if (!body || body.Error) {
            const msg = body && body.Error ? `${body.Error.Code}: ${body.Error.Message}` : `HTTP ${resp.status}`;
            throw new Error(`腾讯云 DNSPod API (${action}) 失败：${msg}`);
        }
        return body;
    }

    async function findDomain(fqdn) {
        const data = await callTencent('DescribeDomainList', { Limit: 100 });
        const list = Array.isArray(data.DomainList) ? data.DomainList : [];
        const lower = fqdn.toLowerCase();
        const matched = list
            .map((d) => String(d.Name || '').toLowerCase())
            .filter((name) => name && (lower === name || lower.endsWith(`.${name}`)))
            .sort((a, b) => b.length - a.length);
        if (matched.length === 0) {
            throw new Error(`腾讯云 DNSPod 账号下未找到匹配 ${fqdn} 的域名`);
        }
        const domain = matched[0];
        const subDomain = lower === domain ? '@' : lower.slice(0, lower.length - domain.length - 1);
        return { domain, subDomain };
    }

    return {
        async createTxt(fqdn, value) {
            const { domain, subDomain } = await findDomain(fqdn);
            const res = await callTencent('CreateTXTRecord', {
                Domain: domain,
                SubDomain: subDomain,
                RecordLine: '默认',
                Value: value,
                TTL: 600
            });
            if (res.RecordId == null) {
                throw new Error('腾讯云 DNSPod 未返回 RecordId');
            }
            return { domain, recordId: res.RecordId };
        },
        async deleteTxt(handle) {
            if (!handle || !handle.domain || handle.recordId == null) return;
            await callTencent('DeleteRecord', {
                Domain: handle.domain,
                RecordId: Number(handle.recordId)
            }).catch(() => {});
        }
    };
}

function createDnsProviderAdapter(provider, credentials, httpRequest) {
    if (provider === 'cloudflare') return createCloudflareAdapter(credentials, httpRequest);
    if (provider === 'aliyun') return createAliyunAdapter(credentials, httpRequest);
    if (provider === 'tencent') return createTencentAdapter(credentials, httpRequest);
    throw new Error(`不支持的 DNS 服务商：${provider}`);
}

// ---------------------------------------------------------------------------
// ACME Manager (RFC 8555 DNS-01 + Auto-Renew Scheduler)
// ---------------------------------------------------------------------------

function createAcmeManager({
    dataDir,
    tlsManager,
    httpRequest = defaultHttpRequest,
    resolveTxt = defaultResolveTxt,
    pollIntervalMs = 3000,
    propagationTimeoutMs = 90000
}) {
    const acmeDir = path.join(dataDir, 'tls', 'acme');
    const configPath = path.join(acmeDir, 'config.json');
    const accountKeyPath = path.join(acmeDir, 'account.key.pem');

    const jobState = {
        status: 'idle', // idle | running | success | error
        step: '',
        logs: [],
        lastRunAt: null,
        lastError: ''
    };
    let renewTimer = null;

    function pushLog(msg) {
        const line = `[${new Date().toISOString().slice(11, 19)}] ${msg}`;
        jobState.step = msg;
        jobState.logs.push(line);
        if (jobState.logs.length > MAX_LOG_LINES) {
            jobState.logs.splice(0, jobState.logs.length - MAX_LOG_LINES);
        }
    }

    function readConfig() {
        try {
            if (fs.existsSync(configPath)) {
                const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
                if (raw && typeof raw === 'object') {
                    return {
                        enabled: Boolean(raw.enabled),
                        domains: Array.isArray(raw.domains) ? raw.domains : [],
                        email: typeof raw.email === 'string' ? raw.email : '',
                        provider: VALID_PROVIDERS.has(raw.provider) ? raw.provider : 'cloudflare',
                        staging: Boolean(raw.staging),
                        autoRenew: raw.autoRenew !== false,
                        credentials: raw.credentials && typeof raw.credentials === 'object' ? raw.credentials : {}
                    };
                }
            }
        } catch {}
        return {
            enabled: false,
            domains: [],
            email: '',
            provider: 'cloudflare',
            staging: false,
            autoRenew: true,
            credentials: {}
        };
    }

    function getPublicConfig() {
        const cfg = readConfig();
        const c = cfg.credentials || {};
        return {
            enabled: cfg.enabled,
            domains: cfg.domains,
            email: cfg.email,
            provider: cfg.provider,
            staging: cfg.staging,
            autoRenew: cfg.autoRenew,
            credentials: {
                hasApiToken: Boolean(c.apiToken),
                accessKeyId: c.accessKeyId ? `${String(c.accessKeyId).slice(0, 4)}****` : '',
                hasAccessKeySecret: Boolean(c.accessKeySecret),
                secretId: c.secretId ? `${String(c.secretId).slice(0, 4)}****` : '',
                hasSecretKey: Boolean(c.secretKey)
            }
        };
    }

    function saveConfig(patch) {
        if (!patch || typeof patch !== 'object') throw new Error('ACME 配置格式无效');
        const current = readConfig();
        const provider = patch.provider !== undefined ? String(patch.provider).trim().toLowerCase() : current.provider;
        if (!VALID_PROVIDERS.has(provider)) {
            throw new Error('不支持的 DNS 服务商，仅支持 cloudflare / aliyun / tencent');
        }
        const domains = patch.domains !== undefined ? parseDomainsInput(patch.domains) : current.domains;
        const email = patch.email !== undefined ? String(patch.email || '').trim() : current.email;
        if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            throw new Error('邮箱格式无效');
        }
        const incomingCreds = patch.credentials && typeof patch.credentials === 'object' ? patch.credentials : {};
        const nextCreds = { ...(current.credentials || {}) };
        for (const field of ['apiToken', 'accessKeyId', 'accessKeySecret', 'secretId', 'secretKey']) {
            if (typeof incomingCreds[field] === 'string' && incomingCreds[field].trim() !== '') {
                nextCreds[field] = incomingCreds[field].trim();
            }
        }
        const next = {
            enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : true,
            domains,
            email,
            provider,
            staging: patch.staging !== undefined ? Boolean(patch.staging) : current.staging,
            autoRenew: patch.autoRenew !== undefined ? Boolean(patch.autoRenew) : current.autoRenew,
            credentials: nextCreds
        };
        writeFileAtomic(configPath, JSON.stringify(next, null, 2), 0o600);
        return getPublicConfig();
    }

    function loadOrCreateAccountKey() {
        try {
            if (fs.existsSync(accountKeyPath)) {
                const pem = fs.readFileSync(accountKeyPath, 'utf8');
                return crypto.createPrivateKey(pem);
            }
        } catch {}
        const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
        writeFileAtomic(accountKeyPath, pem, 0o600);
        return privateKey;
    }

    async function waitForTxtPropagation(fqdn, expectedValue) {
        const deadline = Date.now() + propagationTimeoutMs;
        while (Date.now() < deadline) {
            const values = await resolveTxt(fqdn);
            if (values.includes(expectedValue)) return true;
            await sleep(pollIntervalMs);
        }
        return false;
    }

    async function issueCertificate(overrideConfig = null) {
        if (jobState.status === 'running') {
            const err = new Error('当前已有证书申请任务正在运行，请稍候');
            err.code = 'ACME_BUSY';
            throw err;
        }
        const cfg = overrideConfig ? { ...readConfig(), ...overrideConfig } : readConfig();
        const domains = parseDomainsInput(cfg.domains);
        const adapter = createDnsProviderAdapter(cfg.provider, cfg.credentials || {}, httpRequest);
        const directoryUrl = cfg.directoryUrl || (cfg.staging ? LETS_ENCRYPT_STAGING : LETS_ENCRYPT_PROD);

        jobState.status = 'running';
        jobState.logs = [];
        jobState.lastError = '';
        jobState.lastRunAt = new Date().toISOString();

        const createdRecords = [];
        try {
            pushLog(`准备申请证书（域名: ${domains.join(', ')}，环境: ${cfg.staging ? 'Let\'s Encrypt 测试' : 'Let\'s Encrypt 正式'}）`);
            const accountKey = loadOrCreateAccountKey();
            const { jwk, thumbprint } = getJwkAndThumbprint(accountKey);

            // 1. Fetch ACME directory
            pushLog('获取 ACME 目录与 Nonce…');
            const dirResp = await httpRequest(directoryUrl, { method: 'GET' });
            if (dirResp.status !== 200 || !dirResp.json || !dirResp.json.newOrder) {
                throw new Error(`无法获取 ACME 目录（HTTP ${dirResp.status}）`);
            }
            const directory = dirResp.json;
            let currentNonce = '';
            const fetchNonce = async () => {
                const nr = await httpRequest(directory.newNonce, { method: 'HEAD' });
                const nonce = nr.headers['replay-nonce'];
                if (!nonce) throw new Error('ACME 服务器未返回 Replay-Nonce');
                currentNonce = String(nonce);
                return currentNonce;
            };
            await fetchNonce();

            let accountKid = '';
            const acmePost = async (url, payload, useKid = true, retry = 1) => {
                if (!currentNonce) await fetchNonce();
                const body = signJws({
                    privateKeyObj: accountKey,
                    jwk,
                    kid: useKid ? accountKid : undefined,
                    nonce: currentNonce,
                    url,
                    payload
                });
                const resp = await httpRequest(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/jose+json' },
                    body
                });
                if (resp.headers['replay-nonce']) {
                    currentNonce = String(resp.headers['replay-nonce']);
                }
                if (
                    resp.status === 400 &&
                    retry > 0 &&
                    resp.json &&
                    String(resp.json.type || '').endsWith(':badNonce')
                ) {
                    return acmePost(url, payload, useKid, retry - 1);
                }
                return resp;
            };

            // 2. Register or retrieve account
            pushLog('注册 / 验证 ACME 账户…');
            const acctPayload = {
                termsOfServiceAgreed: true,
                ...(cfg.email ? { contact: [`mailto:${cfg.email}`] } : {})
            };
            const acctResp = await acmePost(directory.newAccount, acctPayload, false);
            if ((acctResp.status !== 200 && acctResp.status !== 201) || !acctResp.headers.location) {
                const detail = acctResp.json && acctResp.json.detail ? acctResp.json.detail : `HTTP ${acctResp.status}`;
                throw new Error(`ACME 账户注册失败：${detail}`);
            }
            accountKid = String(acctResp.headers.location);

            // 3. Create Order
            pushLog('创建证书订单…');
            const orderResp = await acmePost(directory.newOrder, {
                identifiers: domains.map((value) => ({ type: 'dns', value }))
            });
            if (orderResp.status !== 201 || !orderResp.json || !orderResp.headers.location) {
                const detail = orderResp.json && orderResp.json.detail ? orderResp.json.detail : `HTTP ${orderResp.status}`;
                throw new Error(`ACME 订单创建失败：${detail}`);
            }
            const orderUrl = String(orderResp.headers.location);
            let order = orderResp.json;

            // 4. Process DNS-01 challenges
            const authzUrls = Array.isArray(order.authorizations) ? order.authorizations : [];
            const pendingChallenges = [];
            for (const authzUrl of authzUrls) {
                const authzResp = await acmePost(authzUrl, '');
                if (authzResp.status !== 200 || !authzResp.json) {
                    throw new Error(`获取域名授权失败（HTTP ${authzResp.status}）`);
                }
                const authz = authzResp.json;
                if (authz.status === 'valid') {
                    pushLog(`域名 ${authz.identifier.value} 授权已缓存有效，跳过验证`);
                    continue;
                }
                const dnsChallenge = (authz.challenges || []).find((c) => c.type === 'dns-01');
                if (!dnsChallenge) {
                    throw new Error(`域名 ${authz.identifier.value} 不支持 DNS-01 验证`);
                }
                const fqdn = `_acme-challenge.${authz.identifier.value}`;
                const keyAuth = `${dnsChallenge.token}.${thumbprint}`;
                const txtValue = sha256Base64url(keyAuth);
                pushLog(`通过 ${cfg.provider} 添加 TXT 记录：${fqdn}`);
                const handle = await adapter.createTxt(fqdn, txtValue);
                createdRecords.push({ fqdn, handle });
                pendingChallenges.push({ fqdn, txtValue, challengeUrl: dnsChallenge.url, authzUrl });
            }

            // 5. Wait for DNS propagation & trigger ACME validation
            for (const item of pendingChallenges) {
                pushLog(`等待 DNS 记录生效：${item.fqdn}…`);
                const seen = await waitForTxtPropagation(item.fqdn, item.txtValue);
                if (!seen) {
                    pushLog(`公共 DNS 暂未刷新完成，仍尝试通知 Let's Encrypt 校验 ${item.fqdn}…`);
                } else {
                    pushLog(`DNS TXT 已生效：${item.fqdn}`);
                }
                const trigResp = await acmePost(item.challengeUrl, {});
                if (trigResp.status >= 400) {
                    const detail = trigResp.json && trigResp.json.detail ? trigResp.json.detail : `HTTP ${trigResp.status}`;
                    throw new Error(`提交 DNS-01 校验失败：${detail}`);
                }
            }

            // 6. Poll authorizations until valid
            for (const item of pendingChallenges) {
                let valid = false;
                for (let attempt = 0; attempt < 30; attempt++) {
                    const check = await acmePost(item.authzUrl, '');
                    const st = check.json && check.json.status;
                    if (st === 'valid') {
                        valid = true;
                        break;
                    }
                    if (st === 'invalid') {
                        const ch = (check.json.challenges || []).find((c) => c.type === 'dns-01');
                        const detail = ch && ch.error && ch.error.detail ? ch.error.detail : 'DNS-01 验证未通过';
                        throw new Error(`ACME 域名验证失败 (${item.fqdn})：${detail}`);
                    }
                    await sleep(pollIntervalMs);
                }
                if (!valid) throw new Error(`等待 ACME 验证超时 (${item.fqdn})`);
            }

            // 7. Generate CSR and finalize order
            pushLog('验证通过，生成私钥与 CSR 并签发证书…');
            const { csrB64Url, keyPem } = generateCsrAndKey(domains);
            const finResp = await acmePost(order.finalize, { csr: csrB64Url });
            if (finResp.status >= 400) {
                const detail = finResp.json && finResp.json.detail ? finResp.json.detail : `HTTP ${finResp.status}`;
                throw new Error(`ACME 签发请求失败：${detail}`);
            }

            // 8. Poll order until valid and certificate URL is ready
            let certUrl = finResp.json && finResp.json.certificate;
            if (!certUrl) {
                for (let attempt = 0; attempt < 30; attempt++) {
                    const pol = await acmePost(orderUrl, '');
                    order = pol.json || {};
                    if (order.status === 'valid' && order.certificate) {
                        certUrl = order.certificate;
                        break;
                    }
                    if (order.status === 'invalid') {
                        throw new Error('ACME 订单最终状态无效');
                    }
                    await sleep(pollIntervalMs);
                }
            }
            if (!certUrl) throw new Error('等待 ACME 下发证书超时');

            // 9. Download fullchain PEM and hot-reload HTTPS server
            pushLog('下载完整证书链并热启用…');
            const certResp = await acmePost(certUrl, '');
            if (certResp.status !== 200 || !certResp.text || !certResp.text.includes('-----BEGIN CERTIFICATE-----')) {
                throw new Error(`下载证书失败（HTTP ${certResp.status}）`);
            }
            const tlsStatus = tlsManager.saveAcmeCert({ certPem: certResp.text, keyPem });
            jobState.status = 'success';
            pushLog(`证书签发并热启用成功！（覆盖域名: ${domains.join(', ')}）`);
            return tlsStatus;
        } catch (err) {
            jobState.status = 'error';
            jobState.lastError = err.message || String(err);
            pushLog(`申请失败：${jobState.lastError}`);
            throw err;
        } finally {
            for (const rec of createdRecords) {
                pushLog(`清理临时 TXT 记录：${rec.fqdn}`);
                await adapter.deleteTxt(rec.handle);
            }
        }
    }

    function needsRenewal() {
        const cfg = readConfig();
        if (!cfg.enabled || !cfg.autoRenew || cfg.domains.length === 0) return false;
        const info = tlsManager.getAcmeCertInfo();
        if (!info) return false; // Only auto-renew after initial issuance succeeds.
        return info.daysRemaining < RENEW_BEFORE_DAYS;
    }

    function startAutoRenewScheduler(intervalMs = 12 * 3600 * 1000) {
        if (renewTimer) return;
        renewTimer = setInterval(() => {
            if (jobState.status === 'running') return;
            if (!needsRenewal()) return;
            issueCertificate().catch((err) => {
                console.log(`[fn-browser] ACME 自动续期失败（${err.message}）`);
            });
        }, intervalMs);
        if (typeof renewTimer.unref === 'function') renewTimer.unref();
    }

    function getState() {
        return {
            config: getPublicConfig(),
            job: {
                status: jobState.status,
                step: jobState.step,
                logs: [...jobState.logs],
                lastRunAt: jobState.lastRunAt,
                lastError: jobState.lastError
            }
        };
    }

    return {
        readConfig,
        getPublicConfig,
        saveConfig,
        issueCertificate,
        needsRenewal,
        startAutoRenewScheduler,
        getState
    };
}

module.exports = {
    LETS_ENCRYPT_PROD,
    LETS_ENCRYPT_STAGING,
    VALID_PROVIDERS,
    parseDomainsInput,
    getJwkAndThumbprint,
    signJws,
    signAliyunRpcParams,
    buildTencentTc3Headers,
    createDnsProviderAdapter,
    createAcmeManager
};
