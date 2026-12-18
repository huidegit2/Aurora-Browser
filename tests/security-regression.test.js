'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const http = require('node:http');
const { createRequire } = require('node:module');
const { isTrustedBrowserRequest, safeCookieValue } = require('../app/server/request-security');
const { createLiteProxy } = require('../app/server/lite-proxy');
const { createTransportFetchHandler, encodeMetaFrame } = require('../app/server/transport-fetch');
const { configureWispPrivateNetwork, isNonPublicAddress, resolveTargetAddresses } = require('../app/server/network-policy');

const browserRequest = (headers = {}, encrypted = false) => ({
    headers: { host: 'nas.local:18920', ...headers }, socket: { encrypted }
});

test('management request origins: real origin allowed, foreign and opaque origins denied', () => {
    assert.equal(isTrustedBrowserRequest(browserRequest({ origin: 'http://nas.local:18920' })), true);
    for (const origin of ['null', 'https://evil.example', 'http://nas.local:18921', 'http://nas.local:18920.evil.test', 'garbage']) {
        assert.equal(isTrustedBrowserRequest(browserRequest({ origin })), false, origin);
    }
    assert.equal(isTrustedBrowserRequest(browserRequest({ 'sec-fetch-site': 'cross-site' })), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ 'sec-fetch-site': 'same-site' })), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ referer: 'http://evil.test/page' })), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ referer: 'http://nas.local:18920/' })), true);
});

test('reverse proxy respects preserved Host/protocol and ignores forged forwarded host', () => {
    assert.equal(isTrustedBrowserRequest(browserRequest({ host: 'aurora.example', 'x-forwarded-proto': 'https', origin: 'https://aurora.example' })), true);
    assert.equal(isTrustedBrowserRequest(browserRequest({ host: 'aurora.example', 'x-forwarded-proto': 'HTTPS, http', origin: 'https://aurora.example' })), true);
    assert.equal(isTrustedBrowserRequest(browserRequest({ host: 'fnconnect.fnos.net', origin: 'https://fnconnect.fnos.net' })), true);
    assert.equal(isTrustedBrowserRequest(browserRequest({ host: 'fnconnect.fnos.net', origin: 'https://fnconnect.fnos.net', 'sec-fetch-site': 'cross-site' })), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ 'x-forwarded-host': 'evil.test', origin: 'http://evil.test' })), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ host: 'nas.local/evil' })), false);
});

test('private target classification rejects special IPv4/IPv6 ranges and mapped private IPv4', () => {
    for (const address of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.1.1', '100.64.0.1', '::', '::1', 'fc00::1', 'fd00::1', 'fe80::1', 'ff02::1', '::ffff:192.168.1.1', '2001:db8::1']) {
        assert.equal(isNonPublicAddress(address), true, address);
    }
    for (const address of ['8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
        assert.equal(isNonPublicAddress(address), false, address);
    }
});

test('target DNS results are checked and the selected addresses are pinned for connection', async () => {
    await assert.rejects(
        resolveTargetAddresses('mixed.example', { lookup: async () => [
            { address: '93.184.216.34', family: 4 }, { address: '10.0.0.8', family: 4 }
        ] }),
        { code: 'PRIVATE_NETWORK_DISABLED' }
    );
    const resolved = await resolveTargetAddresses('public.example', {
        lookup: async () => [{ address: '93.184.216.34', family: 4 }]
    });
    const pinned = await new Promise((resolve, reject) => resolved.lookup('public.example', { all: true }, (error, addresses) => error ? reject(error) : resolve(addresses)));
    assert.deepEqual(pinned, [{ address: '93.184.216.34', family: 4 }]);
    const explicitlyAllowed = await resolveTargetAddresses('router.local', {
        allowPrivateNetworkProxy: true,
        lookup: async () => [{ address: '192.168.1.1', family: 4 }]
    });
    assert.equal(explicitlyAllowed.addresses[0].address, '192.168.1.1');
});

test('Wisp private-network access follows explicit configuration and fails closed when unsupported', () => {
    const server = { options: { allow_private_ips: true } };
    configureWispPrivateNetwork(server, false);
    assert.equal(server.options.allow_private_ips, false);
    configureWispPrivateNetwork(server, true);
    assert.equal(server.options.allow_private_ips, true);
    assert.throws(() => configureWispPrivateNetwork({}, false), /不支持局域网目标访问策略/);
});

test('WebSocket origin is mandatory and malformed cookies fail closed without throwing', () => {
    assert.equal(isTrustedBrowserRequest(browserRequest(), { requireOrigin: true }), false);
    assert.equal(isTrustedBrowserRequest(browserRequest({ origin: 'http://nas.local:18920' }), { requireOrigin: true }), true);
    assert.equal(safeCookieValue('a=1; aurora_session=abc%20d', 'aurora_session'), 'abc d');
    assert.equal(safeCookieValue('aurora_session=%E0%A4%A', 'aurora_session'), '');
});

async function listen(server) {
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    return `http://127.0.0.1:${server.address().port}`;
}
function close(server) {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
}
function request(url, { method = 'GET', headers = {}, body } = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request(url, { method, headers }, (res) => {
            const parts = [];
            res.on('data', c => parts.push(c));
            res.on('error', reject);
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString() }));
        });
        req.on('error', reject);
        req.setTimeout(3000, () => req.destroy(new Error('test request timed out')));
        req.end(body);
    });
}

// Load the real request/upgrade handlers without listening on a public port,
// loading native proxy dependencies or creating system certificates.
function loadApp(t, auth = '', options = {}) {
    const fixture = fs.mkdtempSync(path.join(__dirname, '.security-test-'));
    t.after(() => {
        assert.equal(path.dirname(fixture), __dirname);
        fs.rmSync(fixture, { recursive: true, force: true });
    });
    if (options.prepare) options.prepare(fixture);
    const filename = path.resolve(__dirname, '../app/server/index.js');
    const nativeRequire = createRequire(filename);
    const fakeServer = { on() { return this; }, listen() { return this; }, setSecureContext() {} };
    const sandbox = {
        require(name) {
            if (name === 'http') return { ...http, createServer: () => fakeServer };
            if (name === 'https') return { ...require('https'), createServer: () => fakeServer };
            if (name === './storage') return { ...nativeRequire(name), ...options.storage };
            if (name === './tls' && !options.realTls) return { VALID_TLS_MODES: new Set(['auto', 'custom', 'acme', 'fnos', 'ca']), createTlsManager: () => ({
                httpsStatus: { enabled: false, port: 0, mode: 'ca' }, initTlsMaterials: () => null,
                getCaCertDer: () => options.caDer || null,
                buildCaMobileConfig: () => '<plist>fixture certificate profile</plist>'
            }) };
            if (name.startsWith('@mercuryworkshop/')) throw new Error('optional engine omitted in handler tests');
            return nativeRequire(name);
        },
        process: { ...process, env: { ...process.env, ...(options.env || {}), DATA_DIR: fixture, HOST: '127.0.0.1', PORT: '0', HTTPS_PORT: '0', AUTH_TOKEN: auth, ALLOW_PRIVATE_NETWORK_PROXY: (options.env && options.env.ALLOW_PRIVATE_NETWORK_PROXY) || '' } },
        __dirname: path.dirname(filename), Buffer, URL, URLSearchParams, setTimeout, clearTimeout,
        console: { log() {}, error() {} }
    };
    const context = vm.createContext(sandbox);
    const handlers = vm.runInContext(fs.readFileSync(filename, 'utf8') + '\n;({requestHandler, upgradeHandler});', context, { filename });
    return { ...handlers, context, fixture };
}

test('API status reports private-network proxy policy and lite proxy blocks private targets by default', async t => {
    const app = loadApp(t, 'fixture-pass', { env: { ALLOW_PRIVATE_NETWORK_PROXY: '0' } });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHdr = { origin, 'x-aurora-token': 'fixture-pass' };
    const status = await request(origin + '/api/status', { headers: authHdr });
    assert.equal(status.status, 200);
    assert.equal(JSON.parse(status.body).privateNetworkProxy, false);
    assert.equal(JSON.parse(status.body).privateNetworkProxyLocked, true);

    const settings = await request(origin + '/api/settings', { headers: authHdr });
    assert.equal(JSON.parse(settings.body).privateNetworkProxyLocked, true);
    const locked = await request(origin + '/api/settings', {
        method: 'PUT', headers: { ...authHdr, 'content-type': 'application/json' },
        body: JSON.stringify({ allowPrivateNetworkProxy: true })
    });
    assert.equal(locked.status, 400);

    const upstream = http.createServer((_req, res) => res.end('must not be reached'));
    const target = await listen(upstream);
    t.after(() => close(upstream));
    const encoded = Buffer.from(target, 'utf8').toString('base64url');
    const blocked = await request(origin + '/lite-proxy/' + encoded, { headers: { 'x-aurora-token': 'fixture-pass' } });
    assert.equal(blocked.status, 403);
    assert.match(blocked.body, /局域网目标访问已关闭/);
});

test('explicit private-network proxy opt-in is reflected by the authenticated status endpoint', async t => {
    const app = loadApp(t, 'fixture-pass', { env: { ALLOW_PRIVATE_NETWORK_PROXY: '1' } });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const status = await request(origin + '/api/status', { headers: { origin, 'x-aurora-token': 'fixture-pass' } });
    assert.equal(status.status, 200);
    assert.equal(JSON.parse(status.body).privateNetworkProxy, true);

    const upstream = http.createServer((_req, res) => res.end('private target allowed by explicit opt-in'));
    const target = await listen(upstream);
    t.after(() => close(upstream));
    const encoded = Buffer.from(target, 'utf8').toString('base64url');
    const proxied = await request(origin + '/lite-proxy/' + encoded, { headers: { 'x-aurora-token': 'fixture-pass' } });
    assert.equal(proxied.status, 200);
    assert.equal(proxied.body, 'private target allowed by explicit opt-in');
});

test('private-network proxy setting can be toggled live from the settings API', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHdr = { origin, 'x-aurora-token': 'fixture-pass', 'content-type': 'application/json' };
    const upstream = http.createServer((_req, res) => res.end('private page'));
    const target = await listen(upstream);
    t.after(() => close(upstream));
    const encoded = Buffer.from(target, 'utf8').toString('base64url');
    const blocked = await request(origin + '/lite-proxy/' + encoded, { headers: { 'x-aurora-token': 'fixture-pass' } });
    assert.equal(blocked.status, 403);

    const enabled = await request(origin + '/api/settings', {
        method: 'PUT', headers: authHdr,
        body: JSON.stringify({ allowPrivateNetworkProxy: true })
    });
    assert.equal(enabled.status, 200);
    assert.equal(JSON.parse(enabled.body).allowPrivateNetworkProxy, true);
    const allowed = await request(origin + '/lite-proxy/' + encoded, { headers: { 'x-aurora-token': 'fixture-pass' } });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body, 'private page');

    const disabled = await request(origin + '/api/settings', {
        method: 'PUT', headers: authHdr,
        body: JSON.stringify({ allowPrivateNetworkProxy: false })
    });
    assert.equal(disabled.status, 200);
    const deniedAgain = await request(origin + '/lite-proxy/' + encoded, { headers: { 'x-aurora-token': 'fixture-pass' } });
    assert.equal(deniedAgain.status, 403);
});

test('real API handler denies sandbox/foreign calls and accepts authenticated same-origin calls', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    for (const badOrigin of ['null', 'http://evil.test']) {
        const result = await request(origin + '/api/settings', { headers: { origin: badOrigin, 'x-aurora-token': 'fixture-pass' } });
        assert.equal(result.status, 403);
    }
    const anonymous = await request(origin + '/api/settings', { headers: { origin } });
    assert.equal(anonymous.status, 401);
    const result = await request(origin + '/api/settings', { headers: { origin, 'x-aurora-token': 'fixture-pass' } });
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.equal(result.headers['referrer-policy'], 'no-referrer');
    assert.equal(Object.hasOwn(JSON.parse(result.body), 'authPassword'), false);
    const malformed = await request(origin + '/api/auth/status', { headers: { cookie: 'aurora_session=%E0%A4%A' } });
    assert.equal(malformed.status, 200);
    assert.equal(JSON.parse(malformed.body).authenticated, false);
});

test('bookmark writes reject unsafe colors before persisting markup values', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const headers = { 'content-type': 'application/json', 'x-aurora-token': 'fixture-pass' };

    const malicious = await request(origin + '/api/bookmarks', {
        method: 'POST', headers,
        body: JSON.stringify({ title: 'Injected', url: 'https://example.test/', color: '#fff" onmouseover="alert(1)' })
    });
    assert.equal(malicious.status, 201);
    assert.equal(JSON.parse(malicious.body).color, '#165DFF');

    const valid = await request(origin + '/api/bookmarks', {
        method: 'POST', headers,
        body: JSON.stringify({ title: 'Valid', url: 'https://example.test/valid', color: '#aBc123' })
    });
    assert.equal(valid.status, 201);
    assert.equal(JSON.parse(valid.body).color, '#aBc123');
    const stored = JSON.parse(fs.readFileSync(path.join(app.fixture, 'bookmarks.json'), 'utf8'));
    assert.deepEqual(stored.slice(-2).map((item) => item.color), ['#165DFF', '#aBc123']);
});

test('history entry deletion removes only the requested URL and leaves other records intact on retries', async t => {
    const legacy = ['https://docs.test', 'https://docs.test/', 'https://docs.test/path', 'https://docs.test/path/'];
    const app = loadApp(t, 'fixture-pass', { prepare(fixture) {
        fs.writeFileSync(path.join(fixture, 'history.json'), JSON.stringify(legacy.map(url => ({ url }))));
    } });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHdr = { 'x-aurora-token': 'fixture-pass' };
    const history = origin + '/api/history';
    const urls = ['https://docs.test/?q=一#overview', 'https://docs.test/?q=二#overview'];
    for (const url of urls) {
        const added = await request(history, { method: 'POST', headers: authHdr, body: JSON.stringify({ url }) });
        assert.equal(added.status, 201);
    }
    const revisit = await request(history, { method: 'POST', headers: authHdr, body: JSON.stringify({ url: legacy[1] }) });
    assert.equal(revisit.status, 201);
    const entries = JSON.parse((await request(history, { headers: authHdr })).body);
    assert.deepEqual(entries.map(item => item.url), [legacy[1], urls[1], urls[0], legacy[2], legacy[3]]);
    const remove = (url) => {
        const body = JSON.stringify({ url });
        return request(history + '/entry', {
            method: 'DELETE', headers: { ...authHdr, 'content-length': Buffer.byteLength(body), 'content-type': 'application/json' }, body
        });
    };
    assert.equal((await remove('')).status, 400);
    assert.equal((await remove(urls[0])).status, 200);
    assert.equal((await remove(urls[0])).status, 200);
    assert.equal((await remove(legacy[0])).status, 200);
    assert.equal((await remove(legacy[2])).status, 200);
    const remaining = JSON.parse((await request(history, { headers: authHdr })).body);
    assert.deepEqual(remaining.map((item) => item.url), [urls[1], legacy[3]]);
});

test('failed settings persistence does not activate an unpersisted password', async t => {
    let failWrites = false;
    const realStorage = require('../app/server/storage');
    const app = loadApp(t, '', {
        storage: {
            writeJson(file, data) {
                if (failWrites) throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
                return realStorage.writeJson(file, data);
            }
        }
    });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const setup = await request(origin + '/api/auth/setup', {
        method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'initial-password' })
    });
    assert.equal(setup.status, 200);
    const cookie = setup.headers['set-cookie'][0].split(';')[0];
    const settingsBefore = fs.readFileSync(path.join(app.fixture, 'settings.json'));
    failWrites = true;
    const result = await request(origin + '/api/settings', {
        method: 'PUT', headers: { origin, cookie, 'content-type': 'application/json' },
        body: JSON.stringify({ authPassword: 'uncommitted-password' })
    });
    assert.equal(result.status, 500);
    assert.equal(result.headers['set-cookie'], undefined);
    const stillValid = await request(origin + '/api/status', { headers: { origin, cookie } });
    assert.equal(stillValid.status, 200);
    assert.deepEqual(fs.readFileSync(path.join(app.fixture, 'settings.json')), settingsBefore);
});

test('mandatory first-boot auth blocks unauthenticated access, hashes passwords with scrypt, enforces lockout, and migrates legacy plaintext', async t => {
    const app = loadApp(t, '');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));

    // Fresh install requires setup and blocks all business & proxy routes
    const st0 = await request(origin + '/api/auth/status', { headers: { origin } });
    assert.equal(st0.status, 200);
    assert.deepEqual(JSON.parse(st0.body), { authRequired: true, setupRequired: true, envLocked: false, authenticated: false });
    assert.equal((await request(origin + '/api/status', { headers: { origin } })).status, 401);
    assert.equal((await request(origin + '/api/bookmarks', { headers: { origin } })).status, 401);
    assert.equal((await request(origin + '/lite-proxy/aHR0cHM6Ly9leGFtcGxlLmNvbQ')).status, 401);

    // Reject short password
    const badSetup = await request(origin + '/api/auth/setup', {
        method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: '12345' })
    });
    assert.equal(badSetup.status, 400);

    // First-time setup succeeds and issues HttpOnly cookie
    const okSetup = await request(origin + '/api/auth/setup', {
        method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'my-secret-pass' })
    });
    assert.equal(okSetup.status, 200);
    const cookie1 = okSetup.headers['set-cookie'][0].split(';')[0];
    assert.match(okSetup.headers['set-cookie'][0], /HttpOnly/);
    const stored = JSON.parse(fs.readFileSync(path.join(app.fixture, 'settings.json'), 'utf8'));
    assert.equal(Object.hasOwn(stored, 'authPassword'), false);
    assert.match(stored.authPasswordHash, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{64}$/);

    // Second setup attempt must fail with 409
    const dupSetup = await request(origin + '/api/auth/setup', {
        method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'another-password' })
    });
    assert.equal(dupSetup.status, 409);

    // Cannot disable auth with empty password
    const disableTry = await request(origin + '/api/settings', {
        method: 'PUT', headers: { origin, cookie: cookie1, 'content-type': 'application/json' },
        body: JSON.stringify({ authPassword: '' })
    });
    assert.equal(disableTry.status, 400);

    // Password rotation invalidates previous session cookie
    const rotated = await request(origin + '/api/settings', {
        method: 'PUT', headers: { origin, cookie: cookie1, 'content-type': 'application/json' },
        body: JSON.stringify({ authPassword: 'rotated-secret-pass' })
    });
    assert.equal(rotated.status, 200);
    const cookie2 = rotated.headers['set-cookie'][0].split(';')[0];
    assert.equal((await request(origin + '/api/status', { headers: { origin, cookie: cookie1 } })).status, 401);
    assert.equal((await request(origin + '/api/status', { headers: { origin, cookie: cookie2 } })).status, 200);

    // Logout clears cookie
    const logout = await request(origin + '/api/auth/logout', { method: 'POST', headers: { origin, cookie: cookie2 } });
    assert.equal(logout.status, 200);
    assert.match(logout.headers['set-cookie'][0], /Max-Age=0/);

    // Brute-force lockout after 5 failures
    for (let i = 0; i < 5; i++) {
        const fail = await request(origin + '/api/auth/session', {
            method: 'POST', headers: { origin, 'content-type': 'application/json' },
            body: JSON.stringify({ password: 'wrong-password' })
        });
        assert.equal(fail.status, 401);
    }
    const locked = await request(origin + '/api/auth/session', {
        method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'rotated-secret-pass' })
    });
    assert.equal(locked.status, 429);

    // Legacy plaintext authPassword migrates to scrypt hash on startup
    const legacyApp = loadApp(t, '', {
        prepare(fixture) {
            fs.writeFileSync(path.join(fixture, 'settings.json'), JSON.stringify({ authPassword: 'legacy-plain-pass' }));
        }
    });
    const legacySrv = http.createServer(legacyApp.requestHandler);
    const legacyOrigin = await listen(legacySrv);
    t.after(() => close(legacySrv));
    const migratedSettings = JSON.parse(fs.readFileSync(path.join(legacyApp.fixture, 'settings.json'), 'utf8'));
    assert.equal(Object.hasOwn(migratedSettings, 'authPassword'), false);
    assert.match(migratedSettings.authPasswordHash, /^scrypt\$/);
    const legacyLogin = await request(legacyOrigin + '/api/auth/session', {
        method: 'POST', headers: { origin: legacyOrigin, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'legacy-plain-pass' })
    });
    assert.equal(legacyLogin.status, 200);
});

test('fresh startup creates no NAS download directory or records', t => {
    const app = loadApp(t);
    assert.equal(fs.existsSync(path.join(app.fixture, 'downloads')), false);
    assert.equal(fs.existsSync(path.join(app.fixture, 'downloads.json')), false);
    assert.equal(Object.hasOwn(JSON.parse(fs.readFileSync(path.join(app.fixture, 'settings.json'))), 'downloadDir'), false);
});

test('arbitrary host filesystem APIs remain removed (404) and download APIs enforce auth and origin', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const removedFsRoutes = [
        ['GET', '/api/fs/roots'],
        ['GET', '/api/fs/list?dir=/'],
        ['POST', '/api/fs/mkdir']
    ];
    for (const [method, route] of removedFsRoutes) {
        const result = await request(origin + route, {
            method, headers: { origin, 'x-aurora-token': 'fixture-pass', 'content-type': 'application/json' },
            body: method === 'POST' ? JSON.stringify({ parent: app.fixture, name: 'unexpected' }) : undefined
        });
        assert.equal(result.status, 404, method + ' ' + route);
        assert.equal(JSON.parse(result.body).error, 'API route not found');
    }
    assert.equal((await request(origin + '/api/downloads', { headers: { origin } })).status, 401);
    assert.equal((await request(origin + '/api/downloads', { headers: { origin: 'https://evil.example', 'x-aurora-token': 'fixture-pass' } })).status, 403);
    const ok = await request(origin + '/api/downloads', { headers: { origin, 'x-aurora-token': 'fixture-pass' } });
    assert.equal(ok.status, 200);
    assert.equal(fs.existsSync(path.join(app.fixture, 'unexpected')), false);
    assert.equal(fs.existsSync(path.join(app.fixture, 'downloads')), false);
});

test('legacy arbitrary downloadDir setting is ignored, never creates host dirs, and recovers interrupted records safely', async t => {
    for (const records of ['[{"id":"old","status":"downloading"}]', '{broken legacy records']) {
        let oldDir;
        const app = loadApp(t, 'fixture-pass', { prepare(fixture) {
            oldDir = path.join(fixture, 'downloads');
            fs.mkdirSync(oldDir);
            fs.writeFileSync(path.join(oldDir, 'saved.bin'), 'old completed file');
            fs.writeFileSync(path.join(oldDir, 'pending.bin.part'), 'old partial file');
            fs.writeFileSync(path.join(fixture, 'downloads.json'), records);
            fs.writeFileSync(path.join(fixture, 'settings.json'), JSON.stringify({ downloadDir: oldDir, theme: 'dark' }));
        } });
        const server = http.createServer(app.requestHandler);
        const origin = await listen(server);
        t.after(() => close(server));
        const headers = { origin, 'x-aurora-token': 'fixture-pass', 'content-type': 'application/json' };
        const before = await request(origin + '/api/settings', { headers });
        assert.equal(before.status, 200);
        assert.equal(Object.hasOwn(JSON.parse(before.body), 'downloadDir'), false);
        assert.equal(JSON.parse(before.body).theme, 'dark');
        const unwantedDir = path.join(app.fixture, 'must-not-be-created');
        const saved = await request(origin + '/api/settings', {
            method: 'PUT', headers, body: JSON.stringify({ downloadDir: unwantedDir, theme: 'light' })
        });
        assert.equal(saved.status, 200);
        assert.equal(Object.hasOwn(JSON.parse(saved.body), 'downloadDir'), false);
        assert.equal(JSON.parse(saved.body).theme, 'light');
        assert.equal(fs.existsSync(unwantedDir), false);
        if (records.startsWith('[')) {
            const recovered = JSON.parse(fs.readFileSync(path.join(app.fixture, 'downloads.json'), 'utf8'));
            assert.equal(recovered[0].status, 'failed');
        }
        assert.equal(fs.readFileSync(path.join(oldDir, 'saved.bin'), 'utf8'), 'old completed file');
        assert.equal(fs.readFileSync(path.join(oldDir, 'pending.bin.part'), 'utf8'), 'old partial file');
        assert.deepEqual(fs.readdirSync(oldDir).sort(), ['pending.bin.part', 'saved.bin']);
        assert.equal(Object.hasOwn(JSON.parse(fs.readFileSync(path.join(app.fixture, 'settings.json'))), 'downloadDir'), false);
    }
});

test('certificate downloads remain available before authentication', async t => {
    const app = loadApp(t, 'fixture-pass', { caDer: Buffer.from('fixture certificate') });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const certificate = await request(origin + '/aurora-ca.crt');
    assert.equal(certificate.status, 200);
    assert.equal(certificate.body, 'fixture certificate');
    assert.match(certificate.headers['content-disposition'], /aurora-ca\.crt/);
    const profile = await request(origin + '/aurora-ca.mobileconfig');
    assert.equal(profile.status, 200);
    assert.match(profile.body, /fixture certificate profile/);
    assert.match(profile.headers['content-disposition'], /aurora-ca\.mobileconfig/);
    assert.equal((await request(origin + '/api/settings', { headers: { origin } })).status, 401);
});

test('real WebSocket handler checks origin and auth before invoking Wisp transport', t => {
    const app = loadApp(t, 'fixture-pass');
    vm.runInContext('var transportCalls = 0; wispRouteRequest = () => { transportCalls++; };', app.context);
    for (const origin of [undefined, 'null', 'http://evil.test']) {
        let destroyed = false;
        const req = browserRequest(origin === undefined ? { 'x-aurora-token': 'fixture-pass' } : { origin, 'x-aurora-token': 'fixture-pass' });
        req.url = '/wisp/';
        app.upgradeHandler(req, { destroy() { destroyed = true; } }, Buffer.alloc(0));
        assert.equal(destroyed, true);
    }
    let unauthDestroyed = false;
    const unauthReq = browserRequest({ origin: 'http://nas.local:18920' });
    unauthReq.url = '/wisp/';
    app.upgradeHandler(unauthReq, { destroy() { unauthDestroyed = true; } }, Buffer.alloc(0));
    assert.equal(unauthDestroyed, true);

    const req = browserRequest({ origin: 'http://nas.local:18920', 'x-aurora-token': 'fixture-pass' });
    req.url = '/wisp/';
    app.upgradeHandler(req, { destroy() { assert.fail('valid socket destroyed'); } }, Buffer.alloc(0));
    assert.equal(vm.runInContext('transportCalls', app.context), 1);
});

async function withProxy(t, upstreamHandler, options = {}) {
    const upstream = http.createServer(upstreamHandler);
    const target = await listen(upstream);
    const handler = createLiteProxy({ tokenParam: ['_', 'aurora', '_token'].join(''), allowPrivateNetworkProxy: true, ...options });
    const proxy = http.createServer((req, res) => {
        const parsed = new URL(req.url, 'http://localhost');
        handler(req, res, parsed.pathname.slice(1), parsed.search);
    });
    const origin = await listen(proxy);
    t.after(async () => { await close(proxy); await close(upstream); });
    return { target, url: pathSuffix => `${origin}/${Buffer.from(target + pathSuffix).toString('base64url')}` };
}

test('lite proxy removes management secrets in both directions and applies sandbox even on direct visits', async t => {
    let received;
    const proxy = await withProxy(t, (req, res) => {
        received = req;
        res.writeHead(200, {
            'content-type': 'text/html', 'set-cookie': 'aurora_session=attacker',
            'clear-site-data': '"*"', 'service-worker-allowed': '/',
            'content-security-policy': "default-src *", 'cache-control': 'public'
        });
        res.end('<html><head><title>fixture</title></head><body><a href="/next">next</a></body></html>');
    });
    const result = await request(proxy.url('/') + '?_aurora_token=fixture-secret', { headers: {
        cookie: 'aurora_session=fixture-cookie', authorization: 'Bearer fixture', 'x-aurora-token': 'fixture-secret',
        referer: 'http://nas.local/?_aurora_token=fixture-secret', origin: 'http://nas.local',
        'x-forwarded-host': 'nas.local', 'x-trim-userid': '1234'
    } });
    assert.equal(result.status, 200);
    for (const header of ['cookie', 'authorization', 'x-aurora-token', 'referer', 'origin', 'x-forwarded-host', 'x-trim-userid']) {
        assert.equal(received.headers[header], undefined, header);
    }
    assert.equal(received.url, '/');
    for (const header of ['set-cookie', 'clear-site-data', 'service-worker-allowed']) assert.equal(result.headers[header], undefined);
    assert.equal(result.headers['content-security-policy'], 'sandbox allow-scripts allow-forms allow-downloads');
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.match(result.body, /\/lite-proxy\//);
});

test('lite redirect is rewritten, drained and rejects non-HTTP targets', async t => {
    const proxy = await withProxy(t, (req, res) => {
        res.writeHead(302, { location: req.url === '/bad' ? 'file:///etc/passwd' : '/next', 'content-length': '10' });
        res.end('0123456789');
    });
    const good = await request(proxy.url('/redirect'));
    assert.equal(good.status, 302);
    assert.match(good.headers.location, /^\/lite-proxy\//);
    assert.equal(good.headers['content-length'], undefined);
    assert.equal((await request(proxy.url('/bad'))).status, 502);
});

test('lite proxy bounds target DNS resolution time', async t => {
    const proxy = await withProxy(t, (_req, res) => res.end('must not be reached'), {
        dnsTimeoutMs: 20,
        resolveTarget: () => new Promise(() => {})
    });
    const result = await request(proxy.url('/'));
    assert.equal(result.status, 504);
    assert.match(result.body, /解析超时/);
});

test('lite buffering is bounded and upstream stalls have a terminal response', async t => {
    const proxy = await withProxy(t, (req, res) => {
        if (req.url === '/hang') return;
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('x'.repeat(512));
    }, { timeoutMs: 80, maxHtmlBytes: 128 });
    assert.equal((await request(proxy.url('/large'))).status, 502);
    assert.equal((await request(proxy.url('/hang'))).status, 504);
});

test('lite partial HTML fails cleanly and never renders a truncated document', async t => {
    const proxy = await withProxy(t, (req, res) => {
        res.writeHead(200, { 'content-type': 'text/html', 'content-length': '999' });
        res.write('<html>partial');
        setTimeout(() => res.destroy(), 10);
    });
    const result = await request(proxy.url('/'));
    assert.equal(result.status, 502);
    assert.doesNotMatch(result.body, /<html>partial/);
});

test('transport-fetch enforces private network SSRF guard and rejects malformed envelopes', async t => {
    const handler = createTransportFetchHandler({ allowPrivateNetworkProxy: false });
    const srv = http.createServer((req, res) => handler(req, res));
    const origin = await listen(srv);
    t.after(() => close(srv));

    const postEnvelope = (meta, body = '') => new Promise((resolve, reject) => {
        const frame = Buffer.concat([encodeMetaFrame(meta), Buffer.from(body, 'utf8')]);
        const req = http.request(`${origin}/api/transport-fetch`, {
            method: 'POST',
            headers: { 'content-type': 'application/octet-stream', 'content-length': frame.length }
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => resolve({ status: res.statusCode, buf: Buffer.concat(chunks) }));
        });
        req.on('error', reject);
        req.end(frame);
    });

    const blocked = await postEnvelope({ url: 'http://127.0.0.1:80/', method: 'GET', headers: [] });
    assert.equal(blocked.status, 403);
    assert.equal(JSON.parse(blocked.buf.toString('utf8')).code, 'PRIVATE_NETWORK_DISABLED');

    const badProto = await postEnvelope({ url: 'file:///etc/passwd', method: 'GET', headers: [] });
    assert.equal(badProto.status, 400);
    assert.equal(JSON.parse(badProto.buf.toString('utf8')).code, 'UNSUPPORTED_PROTOCOL');
});

test('transport-fetch returns 413 and drains oversized requests without opening an upstream connection', async t => {
    let resolutionCalls = 0;
    const handler = createTransportFetchHandler({
        allowPrivateNetworkProxy: true,
        maxMetaBytes: 256,
        maxRequestBodyBytes: 16,
        resolveTarget: async () => {
            resolutionCalls += 1;
            throw new Error('must not resolve an oversized request');
        }
    });
    const server = http.createServer((req, res) => handler(req, res));
    const origin = await listen(server);
    t.after(() => close(server));
    const meta = encodeMetaFrame({ url: 'http://example.test/', method: 'POST', headers: [] });
    const frame = Buffer.concat([meta, Buffer.alloc(300)]);

    const result = await request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', 'content-length': String(frame.length) },
        body: frame
    });
    assert.equal(result.status, 413);
    assert.equal(JSON.parse(result.body).code, 'PAYLOAD_TOO_LARGE');

    for (const body of [frame, Buffer.concat([meta, Buffer.alloc(17)])]) {
        const chunked = await request(origin + '/api/transport-fetch', {
            method: 'POST',
            headers: { 'transfer-encoding': 'chunked' },
            body
        });
        assert.equal(chunked.status, 413);
        assert.equal(JSON.parse(chunked.body).code, 'PAYLOAD_TOO_LARGE');
    }
    assert.equal(resolutionCalls, 0);
});

test('transport-fetch releases declared-body reservations after an incomplete upload times out', async t => {
    const frame = encodeMetaFrame({ url: 'file:///ignored', method: 'GET', headers: [] });
    const handler = createTransportFetchHandler({
        maxMetaBytes: 256,
        maxRequestBodyBytes: 16,
        maxBufferedRequestBytes: frame.length,
        requestBodyTimeoutMs: 150,
        requestBodyIdleTimeoutMs: 50
    });
    const server = http.createServer((req, res) => handler(req, res));
    const origin = await listen(server);
    t.after(() => close(server));

    const sendPartialUpload = (trickle) => new Promise((resolve, reject) => {
        let interval;
        const client = http.request(origin + '/api/transport-fetch', {
            method: 'POST',
            headers: { 'content-length': String(frame.length) }
        }, (res) => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => {
                clearInterval(interval);
                resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
            });
        });
        client.on('error', (err) => {
            clearInterval(interval);
            reject(err);
        });
        client.once('response', () => clearInterval(interval));
        client.setTimeout(2000, () => client.destroy(new Error('timed-out upload response stalled')));
        if (trickle) {
            interval = setInterval(() => client.write(Buffer.alloc(1)), 10);
        } else {
            client.write(frame.subarray(0, 2));
        }
    });
    for (const result of [await sendPartialUpload(false), await sendPartialUpload(true)]) {
        assert.equal(result.status, 408);
        assert.equal(JSON.parse(result.body).code, 'REQUEST_BODY_TIMEOUT');
        assert.equal(result.headers.connection, 'close');
    }

    const recovered = await request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'content-length': String(frame.length) },
        body: frame
    });
    assert.equal(recovered.status, 400);
    assert.equal(JSON.parse(recovered.body).code, 'UNSUPPORTED_PROTOCOL');
});

test('transport-fetch accounts for chunked-envelope copies and releases concurrent reservations', { timeout: 3000 }, async t => {
    const frame = encodeMetaFrame({ url: 'file:///ignored', method: 'GET', headers: [] });
    const handler = createTransportFetchHandler({
        maxMetaBytes: 256,
        maxRequestBodyBytes: 16,
        maxBufferedRequestBytes: frame.length * 2,
        requestBodyTimeoutMs: 1000
    });
    let pendingRequest;
    let pendingDataReceived;
    const receivedFirstChunk = new Promise(resolve => { pendingDataReceived = resolve; });
    const server = http.createServer((req, res) => {
        if (req.headers['x-buffer-test'] === 'pending') {
            pendingRequest = req;
            req.once('data', pendingDataReceived);
        }
        handler(req, res);
    });
    const origin = await listen(server);
    t.after(() => close(server));

    const pendingClient = http.request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'x-buffer-test': 'pending' }
    });
    pendingClient.on('error', () => {});
    pendingClient.write(frame);
    await receivedFirstChunk;

    const declared = await request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'content-length': String(frame.length + 1) },
        body: Buffer.concat([frame, Buffer.alloc(1)])
    });
    assert.equal(declared.status, 503);
    assert.equal(JSON.parse(declared.body).code, 'BUFFER_LIMIT');

    const overBudget = await request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'transfer-encoding': 'chunked' },
        body: frame
    });
    assert.equal(overBudget.status, 503);
    assert.equal(JSON.parse(overBudget.body).code, 'BUFFER_LIMIT');

    const pendingAborted = new Promise(resolve => pendingRequest.once('aborted', resolve));
    pendingClient.destroy();
    await pendingAborted;

    const recovered = await request(origin + '/api/transport-fetch', {
        method: 'POST',
        headers: { 'transfer-encoding': 'chunked' },
        body: frame
    });
    assert.equal(recovered.status, 400);
    assert.equal(JSON.parse(recovered.body).code, 'UNSUPPORTED_PROTOCOL');
});

test('transport-fetch frees the upload budget while an upstream response is still streaming', { timeout: 3000 }, async t => {
    let firstResponse;
    const payload = Buffer.from('upload');
    const upstream = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', chunk => chunks.push(chunk));
        req.on('end', () => {
            assert.deepEqual(Buffer.concat(chunks), payload);
            if (!firstResponse) {
                firstResponse = res;
                res.write('still streaming');
            } else {
                res.end('second');
            }
        });
    });
    const target = await listen(upstream);
    const frame = Buffer.concat([encodeMetaFrame({ url: target, method: 'POST' }), payload]);
    const server = http.createServer(createTransportFetchHandler({
        allowPrivateNetworkProxy: true, maxBufferedRequestBytes: frame.length
    }));
    const origin = await listen(server);
    t.after(async () => { await close(server); await close(upstream); });
    const url = origin + '/api/transport-fetch';
    const options = { method: 'POST', headers: { 'content-length': frame.length } };
    const first = await new Promise((resolve, reject) => {
        http.request(url, options, resolve).on('error', reject).end(frame);
    });
    assert.equal(first.statusCode, 200);
    first.resume();
    const second = await request(url, { ...options, body: frame });
    firstResponse.end();
    assert.equal(second.status, 200);
    assert.match(second.body, /second$/);
});

test('transport-fetch releases the reservation if the client leaves during DNS resolution', { timeout: 3000 }, async t => {
    const frame = encodeMetaFrame({ url: 'http://pending.test/', method: 'GET' });
    let startLookup;
    const lookupStarted = new Promise(resolve => { startLookup = resolve; });
    const handler = createTransportFetchHandler({
        maxBufferedRequestBytes: frame.length,
        resolveTarget() {
            startLookup();
            return new Promise(() => {});
        }
    });
    let finishRequest;
    const finished = new Promise(resolve => { finishRequest = resolve; });
    const server = http.createServer((req, res) => handler(req, res).then(finishRequest));
    const origin = await listen(server);
    t.after(() => close(server));

    const url = origin + '/api/transport-fetch';
    const client = http.request(url, { method: 'POST', headers: { 'content-length': frame.length } });
    client.on('error', () => {});
    client.end(frame);
    await lookupStarted;
    client.destroy();
    await finished;

    const retry = await request(url, { method: 'POST', body: Buffer.alloc(frame.length) });
    assert.equal(retry.status, 400);
    assert.equal(JSON.parse(retry.body).code, 'INVALID_ENVELOPE');
});

test('transport-fetch closes a pending upstream request when the client disconnects', { timeout: 3000 }, async t => {
    let upstreamStarted;
    const started = new Promise((resolve) => { upstreamStarted = resolve; });
    let upstreamClosed;
    const closed = new Promise((resolve) => { upstreamClosed = resolve; });
    const upstream = http.createServer((_req, res) => {
        res.once('close', upstreamClosed);
        upstreamStarted();
    });
    const target = await listen(upstream);
    const handler = createTransportFetchHandler({ allowPrivateNetworkProxy: true, timeoutMs: 5000 });
    const server = http.createServer((req, res) => handler(req, res));
    const origin = await listen(server);
    t.after(async () => { await close(server); await close(upstream); });

    const frame = encodeMetaFrame({ url: target, method: 'GET', headers: [] });
    const client = http.request(`${origin}/api/transport-fetch`, { method: 'POST', headers: { 'content-length': frame.length } });
    client.on('error', () => {});
    client.end(frame);
    await started;
    client.destroy();
    await closed;
});

test('transport-fetch handles >24KB response headers, preserves multi-Set-Cookie/302, decompresses gzip, and forwards POST body', async t => {
    const zlib = require('node:zlib');
    let receivedPost = null;
    const upstream = http.createServer((req, res) => {
        if (req.url === '/large-headers') {
            const gz = zlib.gzipSync(Buffer.from('<h1>Gemini OK</h1>', 'utf8'));
            res.writeHead(200, {
                'content-type': 'text/html; charset=utf-8',
                'content-encoding': 'gzip',
                'content-security-policy': "default-src 'self' " + 'https://a.example.com '.repeat(1200),
                'set-cookie': ['SID=one; Path=/', 'HSID=two; Path=/']
            });
            return res.end(gz);
        }
        if (req.url === '/redirect') {
            res.writeHead(302, { location: '/app', 'set-cookie': 'redir=1; Path=/' });
            return res.end('');
        }
        if (req.url === '/echo' && req.method === 'POST') {
            const chunks = [];
            req.on('data', c => chunks.push(c));
            req.on('end', () => {
                receivedPost = { body: Buffer.concat(chunks).toString('utf8'), ct: req.headers['content-type'], cl: req.headers['content-length'] };
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ ok: true, echoed: receivedPost.body }));
            });
            return;
        }
        res.writeHead(204);
        res.end();
    });
    const target = await listen(upstream);
    const handler = createTransportFetchHandler({ allowPrivateNetworkProxy: true });
    const srv = http.createServer((req, res) => handler(req, res));
    const origin = await listen(srv);
    t.after(async () => { await close(srv); await close(upstream); });

    const callFallback = (meta, body = '') => new Promise((resolve, reject) => {
        const frame = Buffer.concat([encodeMetaFrame(meta), Buffer.from(body, 'utf8')]);
        const req = http.request(`${origin}/api/transport-fetch`, {
            method: 'POST',
            headers: { 'content-type': 'application/octet-stream', 'content-length': frame.length }
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const full = Buffer.concat(chunks);
                assert.equal(res.statusCode, 200);
                const metaLen = full.readUInt32BE(0);
                const respMeta = JSON.parse(full.subarray(4, 4 + metaLen).toString('utf8'));
                const respBody = full.subarray(4 + metaLen).toString('utf8');
                resolve({ meta: respMeta, body: respBody });
            });
        });
        req.on('error', reject);
        req.end(frame);
    });

    // 1) >24KB response headers + gzip decompression + multi Set-Cookie preserved
    const big = await callFallback({ url: `${target}/large-headers`, method: 'GET', headers: [] });
    assert.equal(big.meta.status, 200);
    assert.equal(big.body, '<h1>Gemini OK</h1>');
    const cookies = big.meta.headers.filter(([k]) => k.toLowerCase() === 'set-cookie').map(([, v]) => v);
    assert.deepEqual(cookies, ['SID=one; Path=/', 'HSID=two; Path=/']);
    const csp = big.meta.headers.find(([k]) => k.toLowerCase() === 'content-security-policy');
    assert.ok(csp && csp[1].length > 24000);
    assert.equal(big.meta.headers.some(([k]) => k.toLowerCase() === 'content-encoding'), false);

    // 2) Manual redirect (302 not auto-followed)
    const redir = await callFallback({ url: `${target}/redirect`, method: 'GET', headers: [] });
    assert.equal(redir.meta.status, 302);
    assert.equal(redir.meta.headers.find(([k]) => k.toLowerCase() === 'location')[1], '/app');

    // 3) POST body forwarded with exact Content-Length
    const echoed = await callFallback({
        url: `${target}/echo`,
        method: 'POST',
        headers: [['content-type', 'application/x-www-form-urlencoded']]
    }, 'a=1&b=2');
    assert.equal(echoed.meta.status, 200);
    assert.equal(receivedPost.body, 'a=1&b=2');
    assert.equal(receivedPost.cl, '7');
    assert.equal(JSON.parse(echoed.body).echoed, 'a=1&b=2');
});

test('customSearchEngines validates http/https templates, rejects unsafe schemes, and falls back to bing on deletion', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHeaders = { origin, 'x-aurora-token': 'fixture-pass', 'content-type': 'application/json' };

    // Reject javascript: scheme
    const bad = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({
            customSearchEngines: [{ id: 'custom-xss', name: 'XSS', url: 'javascript:alert(%s)' }]
        })
    });
    assert.equal(bad.status, 400);

    // Save valid custom engine and activate it
    const saved = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({
            customSearchEngines: [{ id: 'custom-searx', name: 'SearXNG', url: 'https://search.example.com/search?q=%s' }],
            searchEngine: 'custom-searx'
        })
    });
    assert.equal(saved.status, 200);
    const savedJson = JSON.parse(saved.body);
    assert.equal(savedJson.searchEngine, 'custom-searx');
    assert.equal(savedJson.customSearchEngines.length, 1);
    assert.equal(savedJson.customSearchEngines[0].name, 'SearXNG');

    // Deleting active custom engine automatically falls back to bing
    const deleted = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ customSearchEngines: [] })
    });
    assert.equal(deleted.status, 200);
    const deletedJson = JSON.parse(deleted.body);
    assert.equal(deletedJson.searchEngine, 'bing');
    assert.deepEqual(deletedJson.customSearchEngines, []);
});

test('bookmark import deduplicates, rejects unsafe URLs, and wallpaper/UA/session settings validate strictly', async t => {
    const app = loadApp(t, 'fixture-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHeaders = { origin, 'x-aurora-token': 'fixture-pass', 'content-type': 'application/json' };

    // 1) Bookmark import: merges valid items, skips javascript: and duplicates
    const imp = await request(`${origin}/api/bookmarks/import`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
            mode: 'merge',
            items: [
                { title: 'FnOS', url: 'https://www.fnnas.com/', category: 'NAS' },
                { title: 'Duplicate FnOS', url: 'https://www.fnnas.com/', category: 'NAS' },
                { title: 'Bad JS', url: 'javascript:alert(1)', category: 'Bad' }
            ]
        })
    });
    assert.equal(imp.status, 200);
    const impJson = JSON.parse(imp.body);
    assert.equal(impJson.imported, 1);
    assert.equal(impJson.skipped, 2);
    assert.ok(impJson.bookmarks.some(b => b.url === 'https://www.fnnas.com/' && b.category === 'NAS'));

    // 2) Wallpaper validation: reject javascript: image and bad hex color
    const badWp = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ wallpaperMode: 'image', wallpaperImage: 'javascript:alert(1)' })
    });
    assert.equal(badWp.status, 400);

    const badColor = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ wallpaperColor: 'red' })
    });
    assert.equal(badColor.status, 400);

    // 3) Valid wallpaper, session restore, and UA sanitization (strips CRLF)
    const okSettings = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({
            wallpaperMode: 'color',
            wallpaperColor: '#1e293b',
            wallpaperBlur: 8,
            restoreSession: false,
            userAgentMode: 'custom',
            customUserAgent: 'AuroraTest/1.0\r\nX-Injected: bad'
        })
    });
    assert.equal(okSettings.status, 200);
    const okJson = JSON.parse(okSettings.body);
    assert.equal(okJson.wallpaperMode, 'color');
    assert.equal(okJson.wallpaperColor, '#1e293b');
    assert.equal(okJson.wallpaperBlur, 8);
    assert.equal(okJson.restoreSession, false);
    assert.equal(okJson.userAgentMode, 'custom');
    assert.equal(okJson.customUserAgent.includes('\r'), false);
    assert.equal(okJson.customUserAgent.includes('\n'), false);
});

test('TLS and ACME management APIs enforce auth/origin, validate PEMs, hot-reload custom certs, and mask ACME secrets', async t => {
    const { generateSelfSignedCertPair } = require('../app/server/tls');
    const app = loadApp(t, 'tls-secret-token', { realTls: true });
    const srv = http.createServer(app.requestHandler);
    const origin = await listen(srv);
    t.after(() => close(srv));

    const authHeaders = { origin, 'x-aurora-token': 'tls-secret-token', 'content-type': 'application/json' };

    // 1) Unauthenticated and cross-origin calls are rejected
    assert.equal((await request(`${origin}/api/tls/status`, { headers: { origin } })).status, 401);
    assert.equal((await request(`${origin}/api/tls/status`, { headers: { origin: 'https://evil.example', 'x-aurora-token': 'tls-secret-token' } })).status, 403);

    // 2) Authenticated status works
    const statusRes = await request(`${origin}/api/tls/status`, { headers: authHeaders });
    assert.equal(statusRes.status, 200);
    const statusBody = JSON.parse(statusRes.body);
    assert.equal(statusBody.ok, true);
    assert.ok(statusBody.tls && statusBody.acme);

    // 3) Invalid PEM is rejected with 400
    const badCert = await request(`${origin}/api/tls/custom`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ certPem: 'bad', keyPem: 'bad' })
    });
    assert.equal(badCert.status, 400);

    // 4) Valid PEM pair is accepted and then cleanly deleted
    const generated = generateSelfSignedCertPair(['lan.example.com'], 90);
    const goodCert = await request(`${origin}/api/tls/custom`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
            certPem: generated.certPem,
            keyPem: generated.keyPem
        })
    });
    assert.equal(goodCert.status, 200);
    const goodJson = JSON.parse(goodCert.body);
    assert.equal(goodJson.tls.mode, 'custom');
    assert.deepEqual(goodJson.tls.activeCert.domains, ['lan.example.com']);

    // 5) ACME config saves and never exposes plaintext secret
    const saveAcme = await request(`${origin}/api/tls/acme/config`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({
            domains: 'aurora.example.com',
            email: 'ops@example.com',
            provider: 'cloudflare',
            credentials: { apiToken: 'super-secret-cf-token' }
        })
    });
    assert.equal(saveAcme.status, 200);
    assert.equal(saveAcme.body.includes('super-secret-cf-token'), false);
    const acmeJson = JSON.parse(saveAcme.body);
    assert.equal(acmeJson.acme.config.credentials.hasApiToken, true);
    assert.deepEqual(acmeJson.acme.config.domains, ['aurora.example.com']);

    // 6) Deleting custom cert restores fallback cleanly
    const delCert = await request(`${origin}/api/tls/custom`, { method: 'DELETE', headers: authHeaders });
    assert.equal(delCert.status, 200);
    assert.equal(JSON.parse(delCert.body).tls.customCert, null);
});

test('bookmark edit API validates URLs/colors, preserves order, and settings accept bing wallpaper mode', async t => {
    const app = loadApp(t, 'edit-pass');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHeaders = { origin, 'x-aurora-token': 'edit-pass', 'content-type': 'application/json' };

    const created = await request(`${origin}/api/bookmarks`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ title: 'Router', url: 'http://192.168.1.1', category: '内网', color: '#165DFF' })
    });
    assert.equal(created.status, 201);
    const bm = JSON.parse(created.body);

    const badScheme = await request(`${origin}/api/bookmarks/${encodeURIComponent(bm.id)}`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ title: 'Bad', url: 'javascript:alert(1)' })
    });
    assert.equal(badScheme.status, 400);

    const edited = await request(`${origin}/api/bookmarks/${encodeURIComponent(bm.id)}`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ title: '主路由 OpenWrt', url: 'http://192.168.1.1/cgi-bin/luci', category: '路由器', color: '#10A37F' })
    });
    assert.equal(edited.status, 200);
    const editedJson = JSON.parse(edited.body);
    assert.equal(editedJson.id, bm.id);
    assert.equal(editedJson.title, '主路由 OpenWrt');
    assert.equal(editedJson.category, '路由器');
    assert.equal(editedJson.color, '#10A37F');

    const missing = await request(`${origin}/api/bookmarks/non-existent-id`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ title: 'X', url: 'https://example.com' })
    });
    assert.equal(missing.status, 404);

    const bingMode = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify({ wallpaperMode: 'bing' })
    });
    assert.equal(bingMode.status, 200);
    assert.equal(JSON.parse(bingMode.body).wallpaperMode, 'bing');
});
