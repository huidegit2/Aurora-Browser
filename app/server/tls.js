'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const tls = require('tls');

const VALID_TLS_MODES = new Set(['auto', 'custom', 'acme', 'fnos', 'ca']);
const MAX_PEM_BYTES = 256 * 1024;
const FNOS_CERT_CONF_DEFAULT = '/usr/trim/etc/network_cert_all.conf';
const FNOS_CERT_DIR_DEFAULT = '/usr/trim/var/trim_connect/ssls';

function parseCertNames(raw) {
    const list = [];
    const push = (v) => {
        const name = String(v || '').trim().toLowerCase();
        if (name && !list.includes(name)) list.push(name);
    };
    if (Array.isArray(raw)) raw.forEach(push);
    else if (typeof raw === 'string') raw.split(',').forEach(push);
    return list;
}

function forgeSerialNumber(forge) {
    let hex = forge.util.bytesToHex(forge.random.getBytesSync(16));
    if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = `00${hex}`;
    return hex;
}

function uuidFromHex(hex, offset) {
    const h = (hex.slice(offset, offset + 32) + '00000000000000000000000000000000').slice(0, 32);
    return (
        `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-` +
        `${h.slice(16, 20)}-${h.slice(20, 32)}`
    ).toUpperCase();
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

function splitPemCertificates(pem) {
    const matches = String(pem || '').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
    return matches ? matches : [];
}

// Pure-Node DER ASN.1 X.509 v3 self-signed certificate builder (zero third-party dependency fallback)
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

function derInt(buf) {
    let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf]);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0 && (b[i + 1] & 0x80) === 0) i++;
    b = b.subarray(i);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
    return derTag(0x02, b);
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

function derBitString(buf) {
    return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derTime(date) {
    const pad = (n, w = 2) => String(n).padStart(w, '0');
    const y = date.getUTCFullYear();
    const rest =
        pad(date.getUTCMonth() + 1) +
        pad(date.getUTCDate()) +
        pad(date.getUTCHours()) +
        pad(date.getUTCMinutes()) +
        pad(date.getUTCSeconds()) +
        'Z';
    if (y >= 1950 && y <= 2049) {
        return derTag(0x17, Buffer.from(pad(y % 100) + rest, 'ascii'));
    }
    return derTag(0x18, Buffer.from(pad(y, 4) + rest, 'ascii'));
}

function derName(attrs) {
    return derTag(
        0x30,
        attrs.map(([oid, val]) => derTag(0x31, derTag(0x30, [derOid(oid), derTag(0x0c, Buffer.from(String(val), 'utf8'))])))
    );
}

function derToPem(der, label) {
    const b64 = der.toString('base64').replace(/.{1,64}/g, '$&\n');
    return `-----BEGIN ${label}-----\n${b64.trimEnd()}\n-----END ${label}-----\n`;
}

function generateSelfSignedCertPair(domains = ['localhost'], days = 90, existingKeyPem = null, issuerCn = null) {
    let keyPem = existingKeyPem;
    let privKeyObj;
    let spkiDer;
    if (existingKeyPem) {
        privKeyObj = crypto.createPrivateKey(existingKeyPem);
        spkiDer = crypto.createPublicKey(privKeyObj).export({ type: 'spki', format: 'der' });
    } else {
        const pair = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'der' },
            privateKeyEncoding: { type: 'pkcs1', format: 'pem' }
        });
        spkiDer = pair.publicKey;
        keyPem = pair.privateKey;
        privKeyObj = crypto.createPrivateKey(keyPem);
    }

    const list = Array.isArray(domains) && domains.length > 0 ? domains : ['localhost'];
    const cn = String(list[0]);
    const sha256WithRsa = derTag(0x30, [derOid('1.2.840.113549.1.1.11'), derTag(0x05, Buffer.alloc(0))]);
    const serial = Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(8)]);
    const now = Date.now();
    const notBefore = new Date(now - 3600 * 1000);
    const notAfter = new Date(now + days * 24 * 3600 * 1000);

    const subject = derName([
        ['2.5.4.3', cn],
        ['2.5.4.10', 'Aurora']
    ]);
    const issuer = derName([
        ['2.5.4.3', issuerCn || cn],
        ['2.5.4.10', 'Aurora']
    ]);

    const sanEntries = list.map((d) => {
        const s = String(d).trim();
        const ipv4 = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
        if (ipv4) {
            const octets = ipv4.slice(1).map(Number);
            if (octets.every((o) => o >= 0 && o <= 255)) {
                return derTag(0x87, Buffer.from(octets));
            }
        }
        return derTag(0x82, Buffer.from(s, 'ascii'));
    });
    const sanExt = derTag(0x30, [derOid('2.5.29.17'), derTag(0x04, derTag(0x30, sanEntries))]);
    const bcExt = derTag(0x30, [derOid('2.5.29.19'), derTag(0x04, derTag(0x30, Buffer.alloc(0)))]);
    const extensions = derTag(0xa3, derTag(0x30, [bcExt, sanExt]));

    const tbs = derTag(0x30, [
        derTag(0xa0, derInt(2)), // v3
        derInt(serial),
        sha256WithRsa,
        issuer,
        derTag(0x30, [derTime(notBefore), derTime(notAfter)]),
        subject,
        spkiDer,
        extensions
    ]);
    const sig = crypto.sign('sha256', tbs, privKeyObj);
    const certDer = derTag(0x30, [tbs, sha256WithRsa, derBitString(sig)]);
    return {
        certPem: derToPem(certDer, 'CERTIFICATE'),
        keyPem,
        certDer
    };
}

function extractDomainsFromX509(x509) {
    const domains = [];
    const push = (name) => {
        const clean = String(name || '').trim().toLowerCase().replace(/\.$/, '');
        if (clean && !domains.includes(clean)) domains.push(clean);
    };
    if (x509.subjectAltName) {
        for (const entry of x509.subjectAltName.split(',')) {
            const trimmed = entry.trim();
            if (/^DNS:/i.test(trimmed)) {
                push(trimmed.slice(4));
            } else if (/^IP Address:/i.test(trimmed)) {
                push(trimmed.slice(11));
            }
        }
    }
    if (domains.length === 0 && x509.subject) {
        const cnMatch = x509.subject.match(/(?:^|\n)CN=([^\n]+)/);
        if (cnMatch) push(cnMatch[1]);
    }
    return domains;
}

function formatX509OrgOrCn(raw) {
    if (!raw) return '';
    const cn = raw.match(/(?:^|\n)CN=([^\n]+)/);
    const org = raw.match(/(?:^|\n)O=([^\n]+)/);
    if (cn && org && cn[1] !== org[1]) return `${cn[1]} (${org[1]})`;
    return (cn && cn[1]) || (org && org[1]) || raw.replace(/\n/g, ', ');
}

function inspectCertPair(certPem, keyPem) {
    if (typeof certPem !== 'string' || typeof keyPem !== 'string') {
        throw new Error('证书与私钥必须为 PEM 文本');
    }
    const cleanCert = certPem.trim();
    const cleanKey = keyPem.trim();
    if (!cleanCert || !cleanKey) {
        throw new Error('证书和私钥内容不能为空');
    }
    if (Buffer.byteLength(cleanCert, 'utf8') > MAX_PEM_BYTES || Buffer.byteLength(cleanKey, 'utf8') > MAX_PEM_BYTES) {
        throw new Error('证书或私钥内容过大（上限 256 KB）');
    }
    const certBlocks = splitPemCertificates(cleanCert);
    if (certBlocks.length === 0) {
        throw new Error('未检测到有效的 PEM 证书块（-----BEGIN CERTIFICATE-----）');
    }
    if (!/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(cleanKey)) {
        throw new Error('未检测到有效的 PEM 私钥块（-----BEGIN ... PRIVATE KEY-----）');
    }

    let x509;
    try {
        x509 = new crypto.X509Certificate(certBlocks[0]);
    } catch (err) {
        throw new Error(`证书解析失败：${err.message}`);
    }

    // Verify key-certificate pairing and OpenSSL usability via SecureContext creation.
    let secureContext;
    try {
        secureContext = tls.createSecureContext({ cert: cleanCert, key: cleanKey });
    } catch (err) {
        throw new Error(`证书与私钥不匹配或格式无效：${err.message}`);
    }

    const validFrom = new Date(x509.validFrom);
    const validTo = new Date(x509.validTo);
    const now = Date.now();
    const daysRemaining = Math.floor((validTo.getTime() - now) / (24 * 3600 * 1000));
    const domains = extractDomainsFromX509(x509);
    return {
        certPem: `${cleanCert}\n`,
        keyPem: `${cleanKey}\n`,
        secureContext,
        info: {
            subject: formatX509OrgOrCn(x509.subject),
            issuer: formatX509OrgOrCn(x509.issuer),
            domains,
            validFrom: validFrom.toISOString(),
            validTo: validTo.toISOString(),
            daysRemaining,
            expired: validTo.getTime() <= now,
            selfSigned: x509.subject === x509.issuer,
            fingerprint256: x509.fingerprint256 || '',
            chainLength: certBlocks.length
        }
    };
}

function hostnameMatchesCert(servername, domains) {
    const host = String(servername || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!host || !Array.isArray(domains) || domains.length === 0) return false;
    for (const pattern of domains) {
        const p = String(pattern || '').trim().toLowerCase().replace(/\.$/, '');
        if (!p) continue;
        if (p === host) return true;
        if (p.startsWith('*.')) {
            const suffix = p.slice(1); // '.example.com'
            if (host.endsWith(suffix)) {
                const label = host.slice(0, host.length - suffix.length);
                if (label && !label.includes('.')) return true;
            }
        }
    }
    return false;
}

function parseFnosCertConf(rawText) {
    const candidates = [];
    const text = String(rawText || '').trim();
    if (!text) return candidates;

    // 1. JSON format (array or object)
    try {
        const parsed = JSON.parse(text);
        const list = Array.isArray(parsed) ? parsed : [parsed];
        for (const item of list) {
            if (!item || typeof item !== 'object') continue;
            const certPath = item.fullchain || item.old_fullchain || item.certificate || item.cert || item.crt || item.old_crt;
            const keyPath = item.privateKey || item.private_key || item.key || item.old_key;
            if (typeof certPath === 'string' && typeof keyPath === 'string') {
                candidates.push({ certPath: certPath.trim(), keyPath: keyPath.trim(), source: 'conf-json' });
            }
        }
        if (candidates.length > 0) return candidates;
    } catch {}

    // 2. Key-value / shell-style lines
    const kv = {};
    for (const line of text.split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Za-z0-9_.-]+)\s*[:=]\s*["']?([^"'\r\n]+)["']?\s*$/);
        if (m) kv[m[1].toLowerCase()] = m[2].trim();
    }
    const certPath = kv.fullchain || kv.old_fullchain || kv.cert || kv.crt || kv.old_crt || kv.certificate;
    const keyPath = kv.key || kv.old_key || kv.private_key || kv.privatekey;
    if (certPath && keyPath) {
        candidates.push({ certPath, keyPath, source: 'conf-kv' });
    }
    return candidates;
}

function discoverFnosCertFiles({ confPath = FNOS_CERT_CONF_DEFAULT, sslDir = FNOS_CERT_DIR_DEFAULT } = {}) {
    let sawPermissionDenied = false;
    let sawAnyPath = false;
    const pairs = [];

    const checkReadable = (p) => {
        try {
            fs.accessSync(p, fs.constants.R_OK);
            return { ok: true };
        } catch (err) {
            if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
                sawPermissionDenied = true;
                return { ok: false, denied: true };
            }
            return { ok: false, denied: false };
        }
    };

    // 1. Try network_cert_all.conf
    if (confPath && fs.existsSync(confPath)) {
        sawAnyPath = true;
        const access = checkReadable(confPath);
        if (access.ok) {
            try {
                const raw = fs.readFileSync(confPath, 'utf8');
                for (const item of parseFnosCertConf(raw)) {
                    pairs.push(item);
                }
            } catch (err) {
                if (err && (err.code === 'EACCES' || err.code === 'EPERM')) sawPermissionDenied = true;
            }
        }
    }

    // 2. Scan /usr/trim/var/trim_connect/ssls/<domain>/<timestamp>/
    if (sslDir && fs.existsSync(sslDir)) {
        sawAnyPath = true;
        const dirAccess = checkReadable(sslDir);
        if (dirAccess.ok) {
            try {
                const domainEntries = fs.readdirSync(sslDir, { withFileTypes: true });
                const foundDirs = [];
                for (const d of domainEntries) {
                    if (!d.isDirectory()) continue;
                    const domainDir = path.join(sslDir, d.name);
                    let subEntries;
                    try {
                        subEntries = fs.readdirSync(domainDir, { withFileTypes: true });
                    } catch (err) {
                        if (err && (err.code === 'EACCES' || err.code === 'EPERM')) sawPermissionDenied = true;
                        continue;
                    }
                    const tsDirs = subEntries
                        .filter((s) => s.isDirectory())
                        .map((s) => ({ dir: path.join(domainDir, s.name), name: s.name }))
                        .sort((a, b) => b.name.localeCompare(a.name, undefined, { numeric: true }));
                    if (tsDirs.length > 0) {
                        foundDirs.push(tsDirs[0].dir);
                    } else {
                        foundDirs.push(domainDir);
                    }
                }
                for (const leaf of foundDirs) {
                    let files;
                    try {
                        files = fs.readdirSync(leaf);
                    } catch (err) {
                        if (err && (err.code === 'EACCES' || err.code === 'EPERM')) sawPermissionDenied = true;
                        continue;
                    }
                    const certFile =
                        files.find((f) => /fullchain.*\.(crt|pem)$/i.test(f)) ||
                        files.find((f) => /\.(crt|pem)$/i.test(f) && !/key/i.test(f));
                    const keyFile = files.find((f) => /\.key(\.pem)?$/i.test(f) || /privkey\.pem$/i.test(f));
                    if (certFile && keyFile) {
                        pairs.push({
                            certPath: path.join(leaf, certFile),
                            keyPath: path.join(leaf, keyFile),
                            source: 'ssls-dir'
                        });
                    }
                }
            } catch (err) {
                if (err && (err.code === 'EACCES' || err.code === 'EPERM')) sawPermissionDenied = true;
            }
        }
    }

    const seen = new Set();
    const valid = [];
    for (const pair of pairs) {
        const key = `${pair.certPath}|${pair.keyPath}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const cAccess = checkReadable(pair.certPath);
        const kAccess = checkReadable(pair.keyPath);
        if (!cAccess.ok || !kAccess.ok) continue;
        try {
            const certPem = fs.readFileSync(pair.certPath, 'utf8');
            const keyPem = fs.readFileSync(pair.keyPath, 'utf8');
            const inspected = inspectCertPair(certPem, keyPem);
            if (!inspected.info.expired) {
                const statC = fs.statSync(pair.certPath);
                const statK = fs.statSync(pair.keyPath);
                valid.push({
                    ...inspected,
                    certPath: pair.certPath,
                    keyPath: pair.keyPath,
                    mtimeMs: Math.max(statC.mtimeMs, statK.mtimeMs)
                });
            }
        } catch {}
    }

    valid.sort((a, b) => b.info.daysRemaining - a.info.daysRemaining);
    return {
        available: valid.length > 0,
        best: valid[0] || null,
        count: valid.length,
        reason: valid.length > 0
            ? 'ok'
            : sawPermissionDenied
                ? 'permission-denied'
                : sawAnyPath
                    ? 'no-valid-cert'
                    : 'not-found'
    };
}

function createTlsManager({
    dataDir,
    settingsFile,
    defaultSettings,
    httpsPort,
    readJson,
    fnosCertConfPath = process.env.FNOS_CERT_CONF_PATH || FNOS_CERT_CONF_DEFAULT,
    fnosCertDir = process.env.FNOS_CERT_DIR || FNOS_CERT_DIR_DEFAULT
}) {
    const tlsDir = path.join(dataDir, 'tls');
    const acmeDir = path.join(tlsDir, 'acme');
    const customCertPath = path.join(tlsDir, 'custom.crt.pem');
    const customKeyPath = path.join(tlsDir, 'custom.key.pem');
    const acmeCertPath = path.join(acmeDir, 'cert.pem');
    const acmeKeyPath = path.join(acmeDir, 'key.pem');

    const httpsStatus = { enabled: false, port: httpsPort, mode: 'ca' };
    let caCertDerBuffer = null;
    let caProfileUuid = null;
    let caCertUuid = null;
    let caFingerprint = '';
    let localCaMaterial = null;
    let activeDomainMaterial = null;
    let activeMode = 'ca';
    let lastFnosProbe = { available: false, reason: 'not-checked', count: 0 };
    let attachedServer = null;
    let refreshTimer = null;

    function getEnvCertPaths() {
        const certPath = process.env.TLS_CERT_PATH ? String(process.env.TLS_CERT_PATH).trim() : '';
        const keyPath = process.env.TLS_KEY_PATH ? String(process.env.TLS_KEY_PATH).trim() : '';
        return certPath && keyPath ? { certPath, keyPath } : null;
    }

    function getPreferredMode() {
        try {
            const settings = readJson(settingsFile, defaultSettings);
            const raw = settings && typeof settings.tlsMode === 'string' ? settings.tlsMode.trim().toLowerCase() : 'auto';
            return VALID_TLS_MODES.has(raw) ? raw : 'auto';
        } catch {
            return 'auto';
        }
    }

    function collectServerCertSans() {
        const ips = new Set(['127.0.0.1', '::1']);
        const dnsNames = new Set(['localhost']);
        try {
            for (const entries of Object.values(os.networkInterfaces())) {
                for (const entry of entries || []) {
                    if (!entry.internal && entry.address) ips.add(entry.address.toLowerCase());
                }
            }
        } catch {}
        parseCertNames(process.env.AURORA_CERT_NAMES).forEach((n) => dnsNames.add(n));
        try {
            const settings = readJson(settingsFile, defaultSettings);
            parseCertNames(settings.certNames).forEach((n) => dnsNames.add(n));
        } catch {}
        return { ips: [...ips], dnsNames: [...dnsNames] };
    }

    function forgeCreateCa(forge) {
        const keys = forge.pki.rsa.generateKeyPair(2048);
        const cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = forgeSerialNumber(forge);
        cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
        cert.validity.notAfter = new Date(Date.now() + 10 * 365 * 24 * 3600 * 1000);
        const attrs = [
            { name: 'commonName', value: 'Aurora Local CA' },
            { name: 'organizationName', value: 'Aurora' }
        ];
        cert.setSubject(attrs);
        cert.setIssuer(attrs);
        cert.setExtensions([
            { name: 'basicConstraints', cA: true, critical: true },
            { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
            { name: 'subjectKeyIdentifier' }
        ]);
        cert.sign(keys.privateKey, forge.md.sha256.create());
        return { cert, privateKey: keys.privateKey, fresh: true };
    }

    function loadOrCreateCa(forge) {
        const keyPath = path.join(tlsDir, 'ca.key.pem');
        const crtPath = path.join(tlsDir, 'ca.crt.pem');
        try {
            if (fs.existsSync(keyPath) && fs.existsSync(crtPath)) {
                const privateKey = forge.pki.privateKeyFromPem(fs.readFileSync(keyPath, 'utf8'));
                const cert = forge.pki.certificateFromPem(fs.readFileSync(crtPath, 'utf8'));
                if (cert.validity.notAfter.getTime() - Date.now() > 30 * 24 * 3600 * 1000) {
                    return { cert, privateKey, fresh: false };
                }
                console.log('[fn-browser] 已存 CA 临近过期，将重新生成');
            }
        } catch (err) {
            console.log(`[fn-browser] 已存 CA 无法解析，将重新生成（${err.message}）`);
        }
        const ca = forgeCreateCa(forge);
        writeFileAtomic(keyPath, forge.pki.privateKeyToPem(ca.privateKey), 0o600);
        writeFileAtomic(crtPath, forge.pki.certificateToPem(ca.cert), 0o644);
        return ca;
    }

    function certSansOf(forgeCert) {
        const ips = new Set();
        const dns = new Set();
        try {
            const ext = forgeCert.getExtension('subjectAltName');
            if (ext && Array.isArray(ext.altNames)) {
                for (const alt of ext.altNames) {
                    if (alt.type === 7 && alt.ip) ips.add(String(alt.ip).toLowerCase());
                    else if (alt.type === 2 && alt.value) dns.add(String(alt.value).toLowerCase());
                }
            }
        } catch {}
        return { ips, dns };
    }

    function forgeIssueServerCert(forge, ca, sans) {
        const keys = forge.pki.rsa.generateKeyPair(2048);
        const cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = forgeSerialNumber(forge);
        cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
        cert.validity.notAfter = new Date(Date.now() + 800 * 24 * 3600 * 1000);
        cert.setSubject([
            { name: 'commonName', value: 'Aurora' },
            { name: 'organizationName', value: 'Aurora' }
        ]);
        cert.setIssuer(ca.cert.subject.attributes);
        cert.setExtensions([
            { name: 'basicConstraints', cA: false },
            { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
            { name: 'extKeyUsage', serverAuth: true },
            {
                name: 'subjectAltName',
                altNames: [
                    ...sans.dnsNames.map((v) => ({ type: 2, value: v })),
                    ...sans.ips.map((ip) => ({ type: 7, ip }))
                ]
            },
            { name: 'subjectKeyIdentifier' }
        ]);
        cert.sign(ca.privateKey, forge.md.sha256.create());
        return { cert, privateKey: keys.privateKey };
    }

    function loadOrIssueServerCert(forge, ca, sans) {
        const keyPath = path.join(tlsDir, 'server.key.pem');
        const crtPath = path.join(tlsDir, 'server.crt.pem');
        if (!ca.fresh) {
            try {
                const cert = forge.pki.certificateFromPem(fs.readFileSync(crtPath, 'utf8'));
                const privateKey = forge.pki.privateKeyFromPem(fs.readFileSync(keyPath, 'utf8'));
                const have = certSansOf(cert);
                const missing =
                    sans.ips.some((ip) => !have.ips.has(ip)) ||
                    sans.dnsNames.some((n) => !have.dns.has(n));
                const expiresSoon = cert.validity.notAfter.getTime() - Date.now() < 30 * 24 * 3600 * 1000;
                if (!missing && !expiresSoon) return { cert, privateKey };
            } catch {}
        }
        const issued = forgeIssueServerCert(forge, ca, sans);
        writeFileAtomic(keyPath, forge.pki.privateKeyToPem(issued.privateKey), 0o600);
        writeFileAtomic(crtPath, forge.pki.certificateToPem(issued.cert), 0o644);
        return issued;
    }

    function ensureLocalCaMaterial() {
        if (localCaMaterial) return localCaMaterial;
        let forge = null;
        try {
            forge = require('node-forge');
        } catch {
            forge = null;
        }
        fs.mkdirSync(tlsDir, { recursive: true });
        if (!forge) {
            const sans = collectServerCertSans();
            const ipv4s = (sans.ips || []).filter((ip) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip));
            const fallbackNames = [...(sans.dnsNames.length ? sans.dnsNames : ['localhost']), ...ipv4s];
            const fallback = generateSelfSignedCertPair(fallbackNames, 365, null, 'Aurora Local CA');
            caCertDerBuffer = fallback.certDer;
            caFingerprint = crypto.createHash('sha1').update(fallback.certDer).digest('hex');
            caCertUuid = uuidFromHex(caFingerprint, 0);
            caProfileUuid = uuidFromHex(crypto.createHash('sha256').update(fallback.certDer).digest('hex'), 0);
            localCaMaterial = inspectCertPair(fallback.certPem, fallback.keyPem);
            return localCaMaterial;
        }
        const ca = loadOrCreateCa(forge);
        const sans = collectServerCertSans();
        const serverCert = loadOrIssueServerCert(forge, ca, sans);

        const derBytes = forge.asn1.toDer(forge.pki.certificateToAsn1(ca.cert)).getBytes();
        caCertDerBuffer = Buffer.from(derBytes, 'binary');
        const sha1 = forge.md.sha1.create();
        sha1.update(derBytes);
        caFingerprint = sha1.digest().toHex();
        caCertUuid = uuidFromHex(caFingerprint, 0);
        const sha256 = forge.md.sha256.create();
        sha256.update(derBytes);
        caProfileUuid = uuidFromHex(sha256.digest().toHex(), 0);
        const keyPem = forge.pki.privateKeyToPem(serverCert.privateKey);
        const certPem = forge.pki.certificateToPem(serverCert.cert) + forge.pki.certificateToPem(ca.cert);
        localCaMaterial = inspectCertPair(certPem, keyPem);
        console.log(
            `[fn-browser] 本地 CA 就绪（指纹 SHA1 ${caFingerprint.slice(0, 16)}…，` +
                `${ca.fresh ? '新生成' : '复用已存'}），服务器证书 SAN: ` +
                `${sans.dnsNames.join(', ')} / ${sans.ips.join(', ')}`
        );
        return localCaMaterial;
    }

    function loadCertFromDisk(certPath, keyPath) {
        if (!certPath || !keyPath || !fs.existsSync(certPath) || !fs.existsSync(keyPath)) return null;
        try {
            const certPem = fs.readFileSync(certPath, 'utf8');
            const keyPem = fs.readFileSync(keyPath, 'utf8');
            return inspectCertPair(certPem, keyPem);
        } catch (err) {
            console.log(`[fn-browser] 读取证书失败 (${certPath}): ${err.message}`);
            return null;
        }
    }

    function probeFnosCerts() {
        const result = discoverFnosCertFiles({ confPath: fnosCertConfPath, sslDir: fnosCertDir });
        lastFnosProbe = {
            available: result.available,
            reason: result.reason,
            count: result.count,
            info: result.best ? result.best.info : null
        };
        return result;
    }

    function resolveActiveCert(preferredOverride) {
        const envPaths = getEnvCertPaths();
        if (envPaths) {
            const envMat = loadCertFromDisk(envPaths.certPath, envPaths.keyPath);
            if (envMat) {
                return { mode: 'env', domainMaterial: envMat };
            }
        }

        const preferred = preferredOverride && VALID_TLS_MODES.has(preferredOverride)
            ? preferredOverride
            : getPreferredMode();

        const customMat = loadCertFromDisk(customCertPath, customKeyPath);
        const acmeMat = loadCertFromDisk(acmeCertPath, acmeKeyPath);
        const fnosResult = probeFnosCerts();
        const fnosMat = fnosResult.best || null;

        if (preferred === 'ca') return { mode: 'ca', domainMaterial: null };
        if (preferred === 'custom' && customMat) return { mode: 'custom', domainMaterial: customMat };
        if (preferred === 'acme' && acmeMat) return { mode: 'acme', domainMaterial: acmeMat };
        if (preferred === 'fnos' && fnosMat) return { mode: 'fnos', domainMaterial: fnosMat };

        // Auto priority: acme -> custom -> fnos -> ca
        if (acmeMat && !acmeMat.info.expired) return { mode: 'acme', domainMaterial: acmeMat };
        if (customMat && !customMat.info.expired) return { mode: 'custom', domainMaterial: customMat };
        if (fnosMat && !fnosMat.info.expired) return { mode: 'fnos', domainMaterial: fnosMat };
        if (acmeMat) return { mode: 'acme', domainMaterial: acmeMat };
        if (customMat) return { mode: 'custom', domainMaterial: customMat };
        return { mode: 'ca', domainMaterial: null };
    }

    function sniCallback(servername, cb) {
        try {
            if (activeDomainMaterial && hostnameMatchesCert(servername, activeDomainMaterial.info.domains)) {
                return cb(null, activeDomainMaterial.secureContext);
            }
            if (localCaMaterial && hostnameMatchesCert(servername, localCaMaterial.info.domains)) {
                return cb(null, localCaMaterial.secureContext);
            }
            if (activeDomainMaterial) {
                return cb(null, activeDomainMaterial.secureContext);
            }
            if (localCaMaterial) {
                return cb(null, localCaMaterial.secureContext);
            }
            cb(null, null);
        } catch (err) {
            cb(err);
        }
    }

    function applyResolved(resolved) {
        activeMode = resolved.mode;
        activeDomainMaterial = resolved.domainMaterial;
        httpsStatus.mode = activeMode === 'ca' ? 'ca' : activeMode;
        const primary = activeDomainMaterial || localCaMaterial;
        if (attachedServer && primary && typeof attachedServer.setSecureContext === 'function') {
            try {
                attachedServer.setSecureContext({
                    key: primary.keyPem,
                    cert: primary.certPem
                });
            } catch (err) {
                console.log(`[fn-browser] HTTPS 热加载证书失败（${err.message}）`);
            }
        }
        return primary;
    }

    function initTlsMaterials() {
        ensureLocalCaMaterial();
        const resolved = resolveActiveCert();
        const primary = applyResolved(resolved);
        if (!primary) return null;
        if (activeDomainMaterial) {
            console.log(
                `[fn-browser] 已启用 ${activeMode.toUpperCase()} HTTPS 证书（域名: ${activeDomainMaterial.info.domains.join(', ') || '未知'}，剩余 ${activeDomainMaterial.info.daysRemaining} 天）`
            );
        }
        return {
            keyPem: primary.keyPem,
            certPem: primary.certPem,
            SNICallback: sniCallback
        };
    }

    function reload(preferredOverride) {
        ensureLocalCaMaterial();
        const resolved = resolveActiveCert(preferredOverride);
        applyResolved(resolved);
        return getStatus();
    }

    function attachHttpsServer(server) {
        attachedServer = server;
    }

    function startAutoRefresh(intervalMs = 6 * 3600 * 1000) {
        if (refreshTimer) return;
        refreshTimer = setInterval(() => {
            try {
                reload();
            } catch {}
        }, intervalMs);
        if (typeof refreshTimer.unref === 'function') refreshTimer.unref();
    }

    function saveCustomCert({ certPem, keyPem }) {
        const inspected = inspectCertPair(certPem, keyPem);
        fs.mkdirSync(tlsDir, { recursive: true });
        writeFileAtomic(customCertPath, inspected.certPem, 0o644);
        writeFileAtomic(customKeyPath, inspected.keyPem, 0o600);
        reload('custom');
        return getStatus();
    }

    function clearCustomCert() {
        for (const p of [customCertPath, customKeyPath]) {
            try {
                if (fs.existsSync(p)) fs.unlinkSync(p);
            } catch {}
        }
        reload();
        return getStatus();
    }

    function saveAcmeCert({ certPem, keyPem }) {
        const inspected = inspectCertPair(certPem, keyPem);
        fs.mkdirSync(acmeDir, { recursive: true });
        writeFileAtomic(acmeCertPath, inspected.certPem, 0o644);
        writeFileAtomic(acmeKeyPath, inspected.keyPem, 0o600);
        reload('acme');
        return getStatus();
    }

    function clearAcmeCert() {
        for (const p of [acmeCertPath, acmeKeyPath]) {
            try {
                if (fs.existsSync(p)) fs.unlinkSync(p);
            } catch {}
        }
        reload();
        return getStatus();
    }

    function getAcmeCertInfo() {
        const mat = loadCertFromDisk(acmeCertPath, acmeKeyPath);
        return mat ? mat.info : null;
    }

    function getStatus() {
        const customMat = loadCertFromDisk(customCertPath, customKeyPath);
        const acmeMat = loadCertFromDisk(acmeCertPath, acmeKeyPath);
        const activeMat = activeDomainMaterial || localCaMaterial;
        return {
            enabled: httpsStatus.enabled,
            port: httpsStatus.port,
            mode: activeMode,
            preferredMode: getPreferredMode(),
            envLocked: Boolean(getEnvCertPaths()),
            activeCert: activeMat ? activeMat.info : null,
            customCert: customMat ? customMat.info : null,
            acmeCert: acmeMat ? acmeMat.info : null,
            localCa: localCaMaterial
                ? {
                    fingerprint: caFingerprint.slice(0, 16),
                    domains: localCaMaterial.info.domains,
                    validTo: localCaMaterial.info.validTo
                }
                : null,
            fnosProbe: lastFnosProbe
        };
    }

    function buildCaMobileConfig() {
        const b64 = caCertDerBuffer.toString('base64').replace(/.{64}/g, '$&\n');
        return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadIdentifier</key>
			<string>com.aurora.ca.certificate</string>
			<key>PayloadUUID</key>
			<string>${caCertUuid}</string>
			<key>PayloadDisplayName</key>
			<string>极光浏览器根证书</string>
			<key>PayloadContent</key>
			<data>
${b64}
			</data>
		</dict>
	</array>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadIdentifier</key>
	<string>com.aurora.ca</string>
	<key>PayloadUUID</key>
	<string>${caProfileUuid}</string>
	<key>PayloadDisplayName</key>
	<string>极光浏览器根证书</string>
	<key>PayloadOrganization</key>
	<string>Aurora</string>
	<key>PayloadDescription</key>
	<string>安装极光浏览器的本地根证书，以便通过 HTTPS 安全打开并启用 Scramjet 内核。</string>
</dict>
</plist>
`;
    }

    return {
        httpsStatus,
        initTlsMaterials,
        attachHttpsServer,
        startAutoRefresh,
        reload,
        probeFnosCerts,
        saveCustomCert,
        clearCustomCert,
        saveAcmeCert,
        clearAcmeCert,
        getAcmeCertInfo,
        getStatus,
        getCaCertDer: () => caCertDerBuffer,
        buildCaMobileConfig
    };
}

module.exports = {
    VALID_TLS_MODES,
    inspectCertPair,
    hostnameMatchesCert,
    parseFnosCertConf,
    discoverFnosCertFiles,
    generateSelfSignedCertPair,
    createTlsManager
};
