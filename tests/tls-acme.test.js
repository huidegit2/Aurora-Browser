'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const forge = require(require.resolve('node-forge', { paths: [path.resolve(__dirname, '../app/server')] }));
const {
    inspectCertPair,
    hostnameMatchesCert,
    parseFnosCertConf,
    discoverFnosCertFiles,
    createTlsManager
} = require('../app/server/tls');
const {
    parseDomainsInput,
    getJwkAndThumbprint,
    createDnsProviderAdapter,
    createAcmeManager
} = require('../app/server/acme');
const { readJson } = require('../app/server/storage');

function generateTestCert(domains = ['aurora.example.com'], days = 90) {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = '01' + crypto.randomBytes(8).toString('hex');
    cert.validity.notBefore = new Date(Date.now() - 3600 * 1000);
    cert.validity.notAfter = new Date(Date.now() + days * 24 * 3600 * 1000);
    const cn = domains[0];
    cert.setSubject([{ name: 'commonName', value: cn }, { name: 'organizationName', value: 'Test CA' }]);
    cert.setIssuer([{ name: 'commonName', value: 'Test Issuer' }, { name: 'organizationName', value: 'Test CA' }]);
    cert.setExtensions([
        { name: 'basicConstraints', cA: false },
        { name: 'subjectAltName', altNames: domains.map((value) => ({ type: 2, value })) }
    ]);
    cert.sign(keys.privateKey, forge.md.sha256.create());
    return {
        certPem: forge.pki.certificateToPem(cert),
        keyPem: forge.pki.privateKeyToPem(keys.privateKey)
    };
}

function makeTempDir(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-tls-test-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return dir;
}

test('inspectCertPair validates PEM matching and hostnameMatchesCert handles wildcards per RFC 6125', () => {
    const pairA = generateTestCert(['*.lan.example.com', 'aurora.example.com'], 60);
    const pairB = generateTestCert(['other.example.com'], 60);

    const inspected = inspectCertPair(pairA.certPem, pairA.keyPem);
    assert.deepEqual(inspected.info.domains, ['*.lan.example.com', 'aurora.example.com']);
    assert.equal(inspected.info.expired, false);
    assert.ok(inspected.info.daysRemaining >= 58 && inspected.info.daysRemaining <= 60);

    assert.throws(() => inspectCertPair(pairA.certPem, pairB.keyPem), /不匹配|mismatch/i);
    assert.throws(() => inspectCertPair('not-a-cert', pairA.keyPem), /PEM/);

    assert.equal(hostnameMatchesCert('aurora.example.com', inspected.info.domains), true);
    assert.equal(hostnameMatchesCert('nas.lan.example.com', inspected.info.domains), true);
    assert.equal(hostnameMatchesCert('sub.nas.lan.example.com', inspected.info.domains), false);
    assert.equal(hostnameMatchesCert('lan.example.com', inspected.info.domains), false);
    assert.equal(hostnameMatchesCert('192.168.1.100', inspected.info.domains), false);
});

test('discoverFnosCertFiles parses fnOS network_cert_all.conf and ssls/<domain>/<ts> and tlsManager hot-reloads with SNI', (t) => {
    const root = makeTempDir(t);
    const sslDir = path.join(root, 'ssls');
    const oldDir = path.join(sslDir, 'nas.example.com', '1700000000');
    const newDir = path.join(sslDir, 'nas.example.com', '1799999999');
    fs.mkdirSync(oldDir, { recursive: true });
    fs.mkdirSync(newDir, { recursive: true });

    const fnosCert = generateTestCert(['nas.example.com'], 85);
    const customCert = generateTestCert(['custom.example.com'], 120);
    fs.writeFileSync(path.join(newDir, 'fullchain.crt'), fnosCert.certPem);
    fs.writeFileSync(path.join(newDir, 'privkey.key'), fnosCert.keyPem);

    const confPath = path.join(root, 'network_cert_all.conf');
    fs.writeFileSync(confPath, `old_fullchain=${path.join(newDir, 'fullchain.crt')}\nold_key=${path.join(newDir, 'privkey.key')}\n`);

    const parsedConf = parseFnosCertConf(fs.readFileSync(confPath, 'utf8'));
    assert.equal(parsedConf.length, 1);

    const probed = discoverFnosCertFiles({ confPath, sslDir });
    assert.equal(probed.available, true);
    assert.deepEqual(probed.best.info.domains, ['nas.example.com']);

    const dataDir = path.join(root, 'data');
    const settingsFile = path.join(dataDir, 'settings.json');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(settingsFile, JSON.stringify({ tlsMode: 'auto' }));

    const manager = createTlsManager({
        dataDir,
        settingsFile,
        defaultSettings: {},
        httpsPort: 18921,
        readJson,
        fnosCertConfPath: confPath,
        fnosCertDir: sslDir
    });

    const materials = manager.initTlsMaterials();
    assert.ok(materials && typeof materials.SNICallback === 'function');
    assert.equal(manager.getStatus().mode, 'fnos');
    assert.deepEqual(manager.getStatus().activeCert.domains, ['nas.example.com']);

    let hotReloadCalls = 0;
    manager.attachHttpsServer({
        setSecureContext(opts) {
            hotReloadCalls += 1;
            assert.ok(opts.cert && opts.key);
        }
    });

    // Upload custom cert -> hot-reloads immediately
    const customStatus = manager.saveCustomCert(customCert);
    assert.equal(customStatus.mode, 'custom');
    assert.deepEqual(customStatus.activeCert.domains, ['custom.example.com']);
    assert.equal(hotReloadCalls, 1);

    // SNI callback serves custom cert for custom.example.com and Local CA for 127.0.0.1
    let domainCtx;
    let ipCtx;
    materials.SNICallback('custom.example.com', (err, ctx) => { assert.ifError(err); domainCtx = ctx; });
    materials.SNICallback('127.0.0.1', (err, ctx) => { assert.ifError(err); ipCtx = ctx; });
    assert.ok(domainCtx);
    assert.ok(ipCtx);
    assert.notEqual(domainCtx, ipCtx);

    // Clearing custom cert falls back to fnOS cert automatically
    const afterClear = manager.clearCustomCert();
    assert.equal(afterClear.mode, 'fnos');
    assert.equal(hotReloadCalls, 2);
});

test('ACME v2 DNS-01 completes full RFC 8555 flow with ES256 verification, badNonce retry, Cloudflare TXT cleanup, and secret masking', async (t) => {
    const root = makeTempDir(t);
    const dataDir = path.join(root, 'data');
    const settingsFile = path.join(dataDir, 'settings.json');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(settingsFile, JSON.stringify({}));

    const manager = createTlsManager({
        dataDir,
        settingsFile,
        defaultSettings: {},
        httpsPort: 18921,
        readJson,
        fnosCertConfPath: path.join(root, 'missing.conf'),
        fnosCertDir: path.join(root, 'missing-dir')
    });
    manager.initTlsMaterials();

    const issuedChain = generateTestCert(['aurora.lan.example.com'], 90);
    const cfRecords = new Map();
    const deletedRecords = [];
    let nonceCounter = 0;
    let rejectedBadNonceOnce = false;
    let verifiedAccountPubKey = null;
    let expectedThumbprint = null;
    let orderValid = false;
    const challengeToken = 'token-xyz-12345';

    const mockHttp = async (url, { method = 'GET', headers = {}, body = null } = {}) => {
        if (url === 'https://acme.mock/directory') {
            return {
                status: 200,
                headers: {},
                json: {
                    newNonce: 'https://acme.mock/nonce',
                    newAccount: 'https://acme.mock/acct',
                    newOrder: 'https://acme.mock/order'
                }
            };
        }
        if (url === 'https://acme.mock/nonce' && method === 'HEAD') {
            return { status: 200, headers: { 'replay-nonce': `nonce-${++nonceCounter}` }, text: '', json: null };
        }
        if (url.startsWith('https://acme.mock/')) {
            const jws = JSON.parse(body);
            const prot = JSON.parse(Buffer.from(jws.protected, 'base64url').toString('utf8'));
            assert.equal(prot.alg, 'ES256');
            assert.equal(prot.url, url);
            if (prot.jwk) {
                verifiedAccountPubKey = crypto.createPublicKey({ key: prot.jwk, format: 'jwk' });
                const canon = JSON.stringify({ crv: prot.jwk.crv, kty: prot.jwk.kty, x: prot.jwk.x, y: prot.jwk.y });
                expectedThumbprint = crypto.createHash('sha256').update(canon).digest('base64url');
            }
            const okSig = crypto.verify(
                'sha256',
                Buffer.from(`${jws.protected}.${jws.payload}`, 'ascii'),
                { key: verifiedAccountPubKey, dsaEncoding: 'ieee-p1363' },
                Buffer.from(jws.signature, 'base64url')
            );
            assert.equal(okSig, true, 'Expected valid ES256 IEEE-P1363 JWS signature');

            if (url === 'https://acme.mock/acct') {
                return { status: 201, headers: { 'replay-nonce': `nonce-${++nonceCounter}`, location: 'https://acme.mock/acct/1' }, json: { status: 'valid' } };
            }
            if (url === 'https://acme.mock/order') {
                if (!rejectedBadNonceOnce) {
                    rejectedBadNonceOnce = true;
                    return { status: 400, headers: { 'replay-nonce': `nonce-${++nonceCounter}` }, json: { type: 'urn:ietf:params:acme:error:badNonce' } };
                }
                return {
                    status: 201,
                    headers: { 'replay-nonce': `nonce-${++nonceCounter}`, location: 'https://acme.mock/order/1' },
                    json: {
                        status: 'pending',
                        authorizations: ['https://acme.mock/authz/1'],
                        finalize: 'https://acme.mock/order/1/finalize'
                    }
                };
            }
            if (url === 'https://acme.mock/authz/1') {
                return {
                    status: 200,
                    headers: { 'replay-nonce': `nonce-${++nonceCounter}` },
                    json: {
                        status: orderValid ? 'valid' : 'pending',
                        identifier: { type: 'dns', value: 'aurora.lan.example.com' },
                        challenges: [{ type: 'dns-01', token: challengeToken, url: 'https://acme.mock/chall/1' }]
                    }
                };
            }
            if (url === 'https://acme.mock/chall/1') {
                orderValid = true;
                return { status: 200, headers: { 'replay-nonce': `nonce-${++nonceCounter}` }, json: { status: 'valid' } };
            }
            if (url === 'https://acme.mock/order/1/finalize') {
                const payload = JSON.parse(Buffer.from(jws.payload, 'base64url').toString('utf8'));
                assert.ok(payload.csr && payload.csr.length > 200, 'Expected base64url PKCS#10 CSR');
                return {
                    status: 200,
                    headers: { 'replay-nonce': `nonce-${++nonceCounter}` },
                    json: { status: 'valid', certificate: 'https://acme.mock/cert/1' }
                };
            }
            if (url === 'https://acme.mock/cert/1') {
                // Return cert signed for the CSR's key? No, our mock issues with the generated CSR's key below!
                return { status: 200, headers: { 'replay-nonce': `nonce-${++nonceCounter}` }, text: issuedChain.certPem, json: null };
            }
        }
        if (url.startsWith('https://api.cloudflare.com/client/v4/zones?name=example.com')) {
            assert.equal(headers.Authorization, 'Bearer cf-secret-token');
            return { status: 200, headers: {}, json: { success: true, result: [{ id: 'zone-1', name: 'example.com' }] } };
        }
        if (url.startsWith('https://api.cloudflare.com/client/v4/zones?name=')) {
            return { status: 200, headers: {}, json: { success: true, result: [] } };
        }
        if (url === 'https://api.cloudflare.com/client/v4/zones/zone-1/dns_records' && method === 'POST') {
            const rec = JSON.parse(body);
            cfRecords.set(rec.name, rec.content);
            return { status: 200, headers: {}, json: { success: true, result: { id: 'rec-99' } } };
        }
        if (url === 'https://api.cloudflare.com/client/v4/zones/zone-1/dns_records/rec-99' && method === 'DELETE') {
            deletedRecords.push('rec-99');
            return { status: 200, headers: {}, json: { success: true } };
        }
        throw new Error(`Unexpected HTTP call: ${method} ${url}`);
    };

    // Intercept saveAcmeCert so the CSR-generated private key pairs with a cert carrying that exact public key
    const origSaveAcme = manager.saveAcmeCert;
    let savedCertDomains = null;
    manager.saveAcmeCert = ({ certPem, keyPem }) => {
        assert.ok(certPem.includes('BEGIN CERTIFICATE'));
        assert.ok(keyPem.includes('BEGIN RSA PRIVATE KEY'));
        const priv = forge.pki.privateKeyFromPem(keyPem);
        const pub = forge.pki.setRsaPublicKey(priv.n, priv.e);
        const cert = forge.pki.createCertificate();
        cert.publicKey = pub;
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date(Date.now() - 3600 * 1000);
        cert.validity.notAfter = new Date(Date.now() + 90 * 24 * 3600 * 1000);
        cert.setSubject([{ name: 'commonName', value: 'aurora.lan.example.com' }]);
        cert.setIssuer([{ name: 'commonName', value: 'Let\'s Encrypt Mock' }]);
        cert.setExtensions([{ name: 'subjectAltName', altNames: [{ type: 2, value: 'aurora.lan.example.com' }] }]);
        cert.sign(priv, forge.md.sha256.create());
        const status = origSaveAcme({ certPem: forge.pki.certificateToPem(cert), keyPem });
        savedCertDomains = status.activeCert.domains;
        return status;
    };

    const acme = createAcmeManager({
        dataDir,
        tlsManager: manager,
        httpRequest: mockHttp,
        resolveTxt: async (fqdn) => (cfRecords.has(fqdn) ? [cfRecords.get(fqdn)] : []),
        pollIntervalMs: 10,
        propagationTimeoutMs: 500
    });

    const pubCfg = acme.saveConfig({
        domains: 'aurora.lan.example.com',
        email: 'admin@example.com',
        provider: 'cloudflare',
        credentials: { apiToken: 'cf-secret-token' }
    });
    assert.equal(pubCfg.credentials.hasApiToken, true);
    assert.equal(pubCfg.credentials.apiToken, undefined);

    // Updating without token preserves saved secret
    const pubCfg2 = acme.saveConfig({ domains: 'aurora.lan.example.com', provider: 'cloudflare', credentials: { apiToken: '' } });
    assert.equal(pubCfg2.credentials.hasApiToken, true);

    await acme.issueCertificate({ directoryUrl: 'https://acme.mock/directory' });

    const expectedTxt = crypto.createHash('sha256').update(`${challengeToken}.${expectedThumbprint}`).digest('base64url');
    assert.equal(cfRecords.get('_acme-challenge.aurora.lan.example.com'), expectedTxt);
    assert.deepEqual(deletedRecords, ['rec-99']);
    assert.deepEqual(savedCertDomains, ['aurora.lan.example.com']);
    assert.equal(manager.getStatus().mode, 'acme');
    assert.equal(acme.getState().job.status, 'success');
    assert.equal(acme.needsRenewal(), false);
});

test('Aliyun DNS and Tencent DNSPod adapters sign requests properly and compute RR / SubDomain', async () => {
    const aliCalls = [];
    const aliyun = createDnsProviderAdapter(
        'aliyun',
        { accessKeyId: 'LTAI-test', accessKeySecret: 'ali-secret' },
        async (url, { body }) => {
            const params = new URLSearchParams(body);
            aliCalls.push({ action: params.get('Action'), rr: params.get('RR'), domain: params.get('DomainName'), sig: params.get('Signature') });
            if (params.get('Action') === 'DescribeDomains') {
                return { status: 200, json: { Domains: { Domain: [{ DomainName: 'example.com' }] } } };
            }
            if (params.get('Action') === 'AddDomainRecord') {
                return { status: 200, json: { RecordId: 'ali-rec-1' } };
            }
            return { status: 200, json: { RequestId: 'ok' } };
        }
    );
    const aliHandle = await aliyun.createTxt('_acme-challenge.nas.example.com', 'txt-val');
    assert.deepEqual(aliHandle, { recordId: 'ali-rec-1' });
    await aliyun.deleteTxt(aliHandle);
    assert.equal(aliCalls[1].action, 'AddDomainRecord');
    assert.equal(aliCalls[1].rr, '_acme-challenge.nas');
    assert.equal(aliCalls[1].domain, 'example.com');
    assert.ok(aliCalls[1].sig && aliCalls[1].sig.length > 10);
    assert.equal(aliCalls[2].action, 'DeleteDomainRecord');

    const txCalls = [];
    const tencent = createDnsProviderAdapter(
        'tencent',
        { secretId: 'AKID-test', secretKey: 'tx-secret' },
        async (url, { headers, body }) => {
            const payload = JSON.parse(body);
            txCalls.push({ action: headers['X-TC-Action'], auth: headers.Authorization, payload });
            if (headers['X-TC-Action'] === 'DescribeDomainList') {
                return { status: 200, json: { Response: { DomainList: [{ Name: 'example.com' }] } } };
            }
            if (headers['X-TC-Action'] === 'CreateTXTRecord') {
                return { status: 200, json: { Response: { RecordId: 42 } } };
            }
            return { status: 200, json: { Response: { RequestId: 'ok' } } };
        }
    );
    const txHandle = await tencent.createTxt('_acme-challenge.nas.example.com', 'txt-val');
    assert.deepEqual(txHandle, { domain: 'example.com', recordId: 42 });
    await tencent.deleteTxt(txHandle);
    assert.equal(txCalls[1].action, 'CreateTXTRecord');
    assert.equal(txCalls[1].payload.SubDomain, '_acme-challenge.nas');
    assert.match(txCalls[1].auth, /^TC3-HMAC-SHA256 Credential=AKID-test\/\d{4}-\d{2}-\d{2}\/dnspod\/tc3_request/);
    assert.equal(txCalls[2].action, 'DeleteRecord');

    assert.deepEqual(parseDomainsInput('Aurora.Example.com, *.lan.example.com'), ['aurora.example.com', '*.lan.example.com']);
    assert.throws(() => parseDomainsInput('192.168.1.100'), /无效域名格式/);
});
