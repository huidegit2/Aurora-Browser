'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');

const {
    createDownloadManager,
    parseContentDispositionFilename,
    sanitizeFilename,
    isPathInsideRoot
} = require('../app/server/downloads');

async function listen(server) {
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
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
            res.on('data', (c) => parts.push(c));
            res.on('error', reject);
            res.on('end', () => resolve({
                status: res.statusCode,
                headers: res.headers,
                buffer: Buffer.concat(parts),
                body: Buffer.concat(parts).toString('utf8')
            }));
        });
        req.on('error', reject);
        req.setTimeout(5000, () => req.destroy(new Error('test request timed out')));
        req.end(body);
    });
}

function loadApp(t, auth = 'dl-secret', envOverrides = {}) {
    const fixture = fs.mkdtempSync(path.join(__dirname, '.downloads-test-'));
    t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
    const filename = path.resolve(__dirname, '../app/server/index.js');
    const nativeRequire = createRequire(filename);
    const fakeServer = { on() { return this; }, listen() { return this; }, setSecureContext() {} };
    const sandbox = {
        require(name) {
            if (name === 'http') return { ...http, createServer: () => fakeServer };
            if (name === 'https') return { ...require('https'), createServer: () => fakeServer };
            if (name === './tls') {
                return {
                    VALID_TLS_MODES: new Set(['auto', 'custom', 'acme', 'fnos', 'ca']),
                    createTlsManager: () => ({
                        httpsStatus: { enabled: false, port: 0, mode: 'ca' },
                        initTlsMaterials: () => null,
                        getCaCertDer: () => null,
                        buildCaMobileConfig: () => ''
                    })
                };
            }
            if (name.startsWith('@mercuryworkshop/')) throw new Error('optional engine omitted');
            return nativeRequire(name);
        },
        process: {
            ...process,
            env: {
                ...process.env,
                DATA_DIR: fixture,
                HOST: '127.0.0.1',
                PORT: '0',
                HTTPS_PORT: '0',
                AUTH_TOKEN: auth,
                ALLOW_PRIVATE_NETWORK_PROXY: '',
                TRIM_DATA_SHARE_PATHS: '',
                TRIM_DATA_ACCESSIBLE_PATHS: '',
                DOWNLOAD_DIR: '',
                ...envOverrides
            }
        },
        __dirname: path.dirname(filename),
        Buffer, URL, URLSearchParams, setTimeout, clearTimeout, setInterval, clearInterval,
        console: { log() {}, error() {} }
    };
    const context = vm.createContext(sandbox);
    const handlers = vm.runInContext(
        fs.readFileSync(filename, 'utf8') + '\n;({requestHandler, upgradeHandler});',
        context,
        { filename }
    );
    return { ...handlers, fixture };
}

async function waitForDownload(origin, headers, id, predicate, timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const res = await request(`${origin}/api/downloads`, { headers });
        const snap = JSON.parse(res.body);
        const item = snap.items.find((d) => d.id === id);
        if (item && predicate(item)) return item;
        await new Promise((r) => setTimeout(r, 30));
    }
    throw new Error(`Timed out waiting for download ${id}`);
}

test('fnOS packaging config declares aurora/downloads share and isolates private app data', () => {
    const resource = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../config/resource'), 'utf8'));
    assert.ok(resource['data-share'] && Array.isArray(resource['data-share'].shares));
    assert.ok(resource['data-share'].shares.some((s) => s.name === 'aurora/downloads'));

    const mainScript = fs.readFileSync(path.resolve(__dirname, '../cmd/main'), 'utf8');
    assert.match(mainScript, /DATA_DIR="\$VAR_DIR\/data"/);
    assert.match(mainScript, /TRIM_DATA_SHARE_PATHS=/);
    assert.match(mainScript, /TRIM_DATA_ACCESSIBLE_PATHS=/);
});

test('filename parser and sanitizer handle RFC 5987 UTF-8, traversal attempts, and reserved names', () => {
    assert.equal(
        parseContentDispositionFilename("attachment; filename*=UTF-8''%E6%9E%81%E5%85%89%E6%B5%8B%E8%AF%95.zip"),
        '极光测试.zip'
    );
    assert.equal(parseContentDispositionFilename('attachment; filename="report 2026.pdf"'), 'report 2026.pdf');
    assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
    assert.equal(sanitizeFilename('bad:name*?<>|.txt'), 'bad_name_____.txt');
    assert.match(sanitizeFilename('CON.txt', 'text/plain'), /^download-\d+.*\.txt$/);
});

test('fnOS TRIM_DATA_SHARE_PATHS and TRIM_DATA_ACCESSIBLE_PATHS populate authorized targets only', async (t) => {
    const rootTmp = fs.mkdtempSync(path.join(__dirname, '.fnos-dirs-'));
    t.after(() => fs.rmSync(rootTmp, { recursive: true, force: true }));
    const shareDir = path.join(rootTmp, 'aurora', 'downloads');
    const moviesDir = path.join(rootTmp, 'Movies');
    const docsDir = path.join(rootTmp, 'Docs');
    fs.mkdirSync(shareDir, { recursive: true });
    fs.mkdirSync(moviesDir, { recursive: true });
    fs.mkdirSync(docsDir, { recursive: true });

    const delim = process.platform === 'win32' ? ';' : ':';
    const app = loadApp(t, 'dl-secret', {
        TRIM_DATA_SHARE_PATHS: shareDir,
        TRIM_DATA_ACCESSIBLE_PATHS: `${moviesDir}${delim}${docsDir}`
    });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const headers = { origin, 'x-aurora-token': 'dl-secret', 'content-type': 'application/json' };

    const res = await request(`${origin}/api/downloads`, { headers });
    assert.equal(res.status, 200);
    const snap = JSON.parse(res.body);
    assert.equal(snap.fnosManaged, true);
    assert.equal(snap.targets.length, 3);
    assert.equal(snap.targets[0].id, 'default');
    assert.equal(snap.targets[0].path, shareDir);
    assert.equal(snap.targets[0].source, 'share');
    assert.equal(snap.targets[1].source, 'accessible');
    assert.equal(snap.targets[2].source, 'accessible');

    // Switching downloadTargetId to an authorized fnOS accessible folder succeeds
    const moviesTarget = snap.targets.find((item) => item.path === moviesDir);
    const okPut = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ downloadTargetId: moviesTarget.id })
    });
    assert.equal(okPut.status, 200);
    assert.equal(JSON.parse(okPut.body).downloadTargetId, moviesTarget.id);

    // Arbitrary / unknown target ID is rejected
    const badPut = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ downloadTargetId: '/etc/shadow' })
    });
    assert.equal(badPut.status, 400);
});

test('URL download enforces private-network SSRF policy, streams to NAS folder, deduplicates names, serves file, and deletes safely', async (t) => {
    const shareRoot = fs.mkdtempSync(path.join(__dirname, '.fnos-share-'));
    t.after(() => fs.rmSync(shareRoot, { recursive: true, force: true }));

    const payload = Buffer.from('Aurora fnOS download payload 1234567890');
    const upstream = http.createServer((req, res) => {
        if (req.url === '/redirect') {
            res.writeHead(302, { Location: '/file' });
            return res.end();
        }
        res.writeHead(200, {
            'Content-Type': 'application/zip',
            'Content-Length': String(payload.length),
            'Content-Disposition': "attachment; filename*=UTF-8''%E6%B5%8B%E8%AF%95%E5%8C%85.zip"
        });
        res.end(payload);
    });
    const upstreamOrigin = await listen(upstream);
    t.after(() => close(upstream));

    // 1) With ALLOW_PRIVATE_NETWORK_PROXY=0, loopback URL download fails closed
    const lockedApp = loadApp(t, 'dl-secret', {
        ALLOW_PRIVATE_NETWORK_PROXY: '0',
        TRIM_DATA_SHARE_PATHS: shareRoot
    });
    const lockedServer = http.createServer(lockedApp.requestHandler);
    const lockedOrigin = await listen(lockedServer);
    t.after(() => close(lockedServer));
    const lockedHeaders = { origin: lockedOrigin, 'x-aurora-token': 'dl-secret', 'content-type': 'application/json' };

    const blockedStart = await request(`${lockedOrigin}/api/downloads`, {
        method: 'POST',
        headers: lockedHeaders,
        body: JSON.stringify({ url: `${upstreamOrigin}/redirect` })
    });
    assert.equal(blockedStart.status, 201);
    const blockedId = JSON.parse(blockedStart.body).id;
    const blockedDone = await waitForDownload(lockedOrigin, lockedHeaders, blockedId, (d) => d.status === 'failed');
    assert.match(blockedDone.error, /局域网目标访问已关闭/);
    assert.deepEqual(fs.readdirSync(shareRoot), []);

    // 2) With ALLOW_PRIVATE_NETWORK_PROXY=1, redirect download succeeds, deduplicates, serves, and deletes
    const app = loadApp(t, 'dl-secret', {
        ALLOW_PRIVATE_NETWORK_PROXY: '1',
        TRIM_DATA_SHARE_PATHS: shareRoot
    });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const headers = { origin, 'x-aurora-token': 'dl-secret', 'content-type': 'application/json' };

    const first = await request(`${origin}/api/downloads`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ url: `${upstreamOrigin}/redirect` })
    });
    assert.equal(first.status, 201);
    const firstItem = await waitForDownload(origin, headers, JSON.parse(first.body).id, (d) => d.status === 'completed');
    assert.equal(firstItem.filename, '测试包.zip');
    assert.equal(firstItem.totalBytes, payload.length);
    assert.equal(firstItem.receivedBytes, payload.length);
    assert.equal(firstItem.fileExists, true);
    assert.equal(fs.readFileSync(path.join(shareRoot, '测试包.zip')).equals(payload), true);

    // Second identical download auto-deduplicates to 测试包 (1).zip
    const second = await request(`${origin}/api/downloads`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ url: `${upstreamOrigin}/file` })
    });
    const secondItem = await waitForDownload(origin, headers, JSON.parse(second.body).id, (d) => d.status === 'completed');
    assert.equal(secondItem.filename, '测试包 (1).zip');
    assert.equal(fs.existsSync(path.join(shareRoot, '测试包 (1).zip')), true);

    // Download file back to client device via /api/downloads/:id/file
    const served = await request(`${origin}/api/downloads/${encodeURIComponent(firstItem.id)}/file`, {
        headers: { origin, 'x-aurora-token': 'dl-secret' }
    });
    assert.equal(served.status, 200);
    assert.equal(served.headers['x-content-type-options'], 'nosniff');
    assert.match(served.headers['content-disposition'], /attachment;/);
    assert.equal(served.buffer.equals(payload), true);

    // Delete record without deleteFile keeps disk file
    const delRecordOnly = await request(`${origin}/api/downloads/${encodeURIComponent(firstItem.id)}`, {
        method: 'DELETE',
        headers
    });
    assert.equal(delRecordOnly.status, 200);
    assert.equal(JSON.parse(delRecordOnly.body).deletedFile, false);
    assert.equal(fs.existsSync(path.join(shareRoot, '测试包.zip')), true);

    // Delete record with deleteFile=1 removes authorized disk file
    const delWithFile = await request(`${origin}/api/downloads/${encodeURIComponent(secondItem.id)}?deleteFile=1`, {
        method: 'DELETE',
        headers
    });
    assert.equal(delWithFile.status, 200);
    assert.equal(JSON.parse(delWithFile.body).deletedFile, true);
    assert.equal(fs.existsSync(path.join(shareRoot, '测试包 (1).zip')), false);
});

test('POST /api/downloads/ingest saves Scramjet-streamed attachments into fnOS folder and lite-proxy intercepts attachments in nas mode', async (t) => {
    const shareRoot = fs.mkdtempSync(path.join(__dirname, '.fnos-ingest-'));
    t.after(() => fs.rmSync(shareRoot, { recursive: true, force: true }));

    const app = loadApp(t, 'dl-secret', {
        ALLOW_PRIVATE_NETWORK_PROXY: '1',
        TRIM_DATA_SHARE_PATHS: shareRoot
    });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const authHeaders = { origin, 'x-aurora-token': 'dl-secret' };

    // 1) Direct Scramjet stream ingest
    const ingestedBytes = Buffer.from('openwrt-backup-tar-gz-bytes');
    const ingestRes = await request(
        `${origin}/api/downloads/ingest?filename=${encodeURIComponent('backup-openwrt.tar.gz')}&url=${encodeURIComponent('https://router.lan/backup')}`,
        {
            method: 'POST',
            headers: { ...authHeaders, 'content-type': 'application/octet-stream' },
            body: ingestedBytes
        }
    );
    assert.equal(ingestRes.status, 201);
    const ingestItem = JSON.parse(ingestRes.body);
    assert.equal(ingestItem.status, 'completed');
    assert.equal(ingestItem.filename, 'backup-openwrt.tar.gz');
    assert.equal(fs.readFileSync(path.join(shareRoot, 'backup-openwrt.tar.gz')).equals(ingestedBytes), true);

    // 2) Lite proxy intercepts Content-Disposition: attachment in nas mode and returns 204
    const attachmentBytes = Buffer.from('lite-proxy-attachment-content');
    const upstream = http.createServer((_req, res) => {
        res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(attachmentBytes.length),
            'Content-Disposition': 'attachment; filename="firmware.bin"'
        });
        res.end(attachmentBytes);
    });
    const upstreamOrigin = await listen(upstream);
    t.after(() => close(upstream));

    const encoded = Buffer.from(`${upstreamOrigin}/fw`, 'utf8').toString('base64url');
    const liteNasRes = await request(`${origin}/lite-proxy/${encoded}`, {
        headers: { 'x-aurora-token': 'dl-secret', 'sec-fetch-dest': 'iframe' }
    });
    assert.equal(liteNasRes.status, 204);
    assert.equal(liteNasRes.headers['x-aurora-download'], 'nas');

    // Wait briefly for stream finish and verify saved file on disk
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(fs.readFileSync(path.join(shareRoot, 'firmware.bin')).equals(attachmentBytes), true);

    // 3) Switching downloadMode to browser lets lite-proxy pass attachment through natively
    const switchRes = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers: { ...authHeaders, 'content-type': 'application/json' },
        body: JSON.stringify({ downloadMode: 'browser' })
    });
    assert.equal(switchRes.status, 200);
    const liteBrowserRes = await request(`${origin}/lite-proxy/${encoded}`, {
        headers: { 'x-aurora-token': 'dl-secret', 'sec-fetch-dest': 'iframe' }
    });
    assert.equal(liteBrowserRes.status, 200);
    assert.equal(liteBrowserRes.buffer.equals(attachmentBytes), true);
});

test('in-flight download can be cancelled (removing .aurora-part temp file) and retried', async (t) => {
    const shareRoot = fs.mkdtempSync(path.join(__dirname, '.fnos-cancel-'));
    t.after(() => fs.rmSync(shareRoot, { recursive: true, force: true }));

    let attempt = 0;
    const upstream = http.createServer((_req, res) => {
        attempt++;
        if (attempt === 1) {
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': '1048576',
                'Content-Disposition': 'attachment; filename="slow.bin"'
            });
            res.write(Buffer.alloc(4096, 65));
            // Hold open so cancel can interrupt cleanly
            return;
        }
        res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': '10',
            'Content-Disposition': 'attachment; filename="slow.bin"'
        });
        res.end('0123456789');
    });
    const upstreamOrigin = await listen(upstream);
    t.after(() => close(upstream));

    const app = loadApp(t, 'dl-secret', {
        ALLOW_PRIVATE_NETWORK_PROXY: '1',
        TRIM_DATA_SHARE_PATHS: shareRoot
    });
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const headers = { origin, 'x-aurora-token': 'dl-secret', 'content-type': 'application/json' };

    const created = await request(`${origin}/api/downloads`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ url: `${upstreamOrigin}/slow` })
    });
    const id = JSON.parse(created.body).id;
    await waitForDownload(origin, headers, id, (d) => d.status === 'downloading' && d.receivedBytes > 0);

    const cancelled = await request(`${origin}/api/downloads/${encodeURIComponent(id)}/cancel`, {
        method: 'POST',
        headers
    });
    assert.equal(cancelled.status, 200);
    assert.equal(JSON.parse(cancelled.body).status, 'cancelled');
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(fs.readdirSync(shareRoot).some((name) => name.startsWith('.aurora-part-')), false);

    // Retry succeeds on attempt 2
    const retried = await request(`${origin}/api/downloads/${encodeURIComponent(id)}/retry`, {
        method: 'POST',
        headers
    });
    assert.equal(retried.status, 200);
    const done = await waitForDownload(origin, headers, id, (d) => d.status === 'completed');
    assert.equal(done.receivedBytes, 10);
    assert.equal(fs.readFileSync(path.join(shareRoot, 'slow.bin'), 'utf8'), '0123456789');
});

test('isPathInsideRoot blocks parent traversal and out-of-root paths', (t) => {
    const tmp = fs.mkdtempSync(path.join(__dirname, '.path-check-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const root = path.join(tmp, 'share');
    fs.mkdirSync(root, { recursive: true });
    assert.equal(isPathInsideRoot(path.join(root, 'a.zip'), root), true);
    assert.equal(isPathInsideRoot(path.join(root, '..', 'outside.txt'), root), false);
    assert.equal(isPathInsideRoot(root, root), false);
});

test('Service Worker sw.js intercepts Scramjet attachment responses in nas mode and passes through in browser mode', async () => {
    const swPath = path.resolve(__dirname, '../app/www/sw.js');
    const swSource = fs.readFileSync(swPath, 'utf8');
    const listeners = {};
    const fetched = [];
    const posted = [];
    const waited = [];
    const sandbox = {
        URL, URLSearchParams, Headers, Response, TextEncoder, TextDecoder, ReadableStream, Blob,
        importScripts() {},
        bufferProxyRequestBody: async () => new ArrayBuffer(0),
        $scramjetController: {
            shouldRoute: () => true,
            route: async () => new Response('hello-attachment', {
                status: 200,
                headers: {
                    'Content-Type': 'application/zip',
                    'Content-Length': '16',
                    'Content-Disposition': 'attachment; filename="demo.zip"'
                }
            })
        },
        fetch: async (url, init) => {
            fetched.push({ url, init });
            return new Response(JSON.stringify({ ok: true }), { status: 201 });
        },
        self: {
            location: { origin: 'https://nas.local:18921' },
            clients: {
                get: async () => null,
                matchAll: async () => [{ url: 'https://nas.local:18921/', postMessage: (msg) => posted.push(msg) }]
            },
            addEventListener(name, fn) { listeners[name] = fn; },
            skipWaiting() {}
        }
    };
    vm.runInNewContext(swSource, sandbox, { filename: swPath });

    // Default mode is 'nas': attachment should return 204 and ingest to /api/downloads/ingest
    let responsePromise;
    listeners.fetch({
        request: {
            url: 'https://nas.local:18921/~/sj/https%3A%2F%2Fexample.com%2Fdemo.zip',
            method: 'GET',
            destination: 'iframe',
            referrer: '',
            headers: new Headers()
        },
        clientId: '',
        resultingClientId: '',
        respondWith(p) { responsePromise = p; },
        waitUntil(p) { waited.push(p); }
    });
    const resNas = await responsePromise;
    await Promise.all(waited);
    assert.equal(resNas.status, 204);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].type, 'aurora-download-intercepted');
    assert.equal(posted[0].filename, 'demo.zip');
    assert.equal(fetched.length, 1);
    assert.match(fetched[0].url, /^\/api\/downloads\/ingest\?/);
    assert.match(fetched[0].url, /filename=demo\.zip/);

    // Switch SW config to 'browser': attachment passes through with status 200
    listeners.message({ data: { type: 'aurora-download-config', mode: 'browser', targetId: 'default' } });
    let browserRespPromise;
    listeners.fetch({
        request: {
            url: 'https://nas.local:18921/~/sj/https%3A%2F%2Fexample.com%2Fdemo.zip',
            method: 'GET',
            destination: 'iframe',
            referrer: '',
            headers: new Headers()
        },
        clientId: '',
        resultingClientId: '',
        respondWith(p) { browserRespPromise = p; },
        waitUntil() {}
    });
    const resBrowser = await browserRespPromise;
    assert.equal(resBrowser.status, 200);
    assert.equal(await resBrowser.text(), 'hello-attachment');
});

test('Service Worker sw.js hands off GitHub release-assets downloads directly to /api/downloads without HTTP/1.1 duplex upload', async () => {
    const swPath = path.resolve(__dirname, '../app/www/sw.js');
    const swSource = fs.readFileSync(swPath, 'utf8');
    const listeners = {};
    const fetched = [];
    const posted = [];
    const waited = [];
    const sandbox = {
        URL, URLSearchParams, Headers, Response, TextEncoder, TextDecoder, ReadableStream, Blob,
        importScripts() {},
        bufferProxyRequestBody: async () => new ArrayBuffer(0),
        $scramjetController: {
            shouldRoute: () => true,
            route: async () => new Response('large-fpk-bytes', {
                status: 200,
                headers: {
                    'Content-Type': 'application/octet-stream',
                    'Content-Length': '50792147',
                    'Content-Disposition': 'attachment; filename=com.aurora.app-arm64.fpk'
                }
            })
        },
        fetch: async (url, init) => {
            fetched.push({ url, init });
            return new Response(JSON.stringify({ id: 'dl-gh-1' }), { status: 201 });
        },
        self: {
            location: { origin: 'https://nas.local:18921' },
            clients: {
                get: async () => null,
                matchAll: async () => [{ url: 'https://nas.local:18921/', postMessage: (msg) => posted.push(msg) }]
            },
            addEventListener(name, fn) { listeners[name] = fn; },
            skipWaiting() {}
        }
    };
    vm.runInNewContext(swSource, sandbox, { filename: swPath });

    const encodedGhAsset = encodeURIComponent('https://release-assets.githubusercontent.com/github-production-release-asset/com.aurora.app-arm64.fpk?X-Amz-Signature=abc');
    let responsePromise;
    listeners.fetch({
        request: {
            url: `https://nas.local:18921/~/sj/ctrl123/frame456/${encodedGhAsset}`,
            method: 'GET',
            destination: 'iframe',
            referrer: '',
            headers: new Headers()
        },
        clientId: '',
        resultingClientId: '',
        respondWith(p) { responsePromise = p; },
        waitUntil(p) { waited.push(p); }
    });
    const res = await responsePromise;
    await Promise.all(waited);
    assert.equal(res.status, 204);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].filename, 'com.aurora.app-arm64.fpk');
    assert.equal(fetched.length, 1);
    assert.equal(fetched[0].url, '/api/downloads');
    const body = JSON.parse(fetched[0].init.body);
    assert.equal(body.filename, 'com.aurora.app-arm64.fpk');
    assert.match(body.url, /^https:\/\/release-assets\.githubusercontent\.com\/.*X-Amz-Signature=abc$/);
});

test('frontend decodeProxyTargetUrl decodes /~/sj/ URLs and isLikelyDownloadUrl matches GitHub releases without false-positiving /blob/', () => {
    const html = fs.readFileSync(path.resolve(__dirname, '../app/www/index.html'), 'utf8');
    const script = html.slice(html.indexOf('<script>') + 8, html.lastIndexOf('</script>'));
    const start = script.indexOf('function decodeProxyTargetUrl(');
    const end = script.indexOf('function openTabFromFramePopup(', start);
    const ctx = vm.createContext({
        URL,
        location: { origin: 'https://nas.local:18921' },
        fromBase64Url: (b) => Buffer.from(b, 'base64url').toString('utf8')
    });
    vm.runInContext(script.slice(start, end), ctx);

    const frameWin = { location: { href: 'https://nas.local:18921/~/sj/ctrl99/frame88/' + encodeURIComponent('https://github.com/huidegit2/Aurora-Browser/releases') } };
    const decodedRel = ctx.decodeProxyTargetUrl('/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk', frameWin);
    assert.equal(decodedRel, 'https://github.com/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk');
    const frameWinRaw = { location: { href: 'https://nas.local:18921/~/sj/ctrl99/frame88/https://github.com/huidegit2/Aurora-Browser/releases' } };
    assert.equal(
        ctx.decodeProxyTargetUrl('/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk', frameWinRaw),
        'https://github.com/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk'
    );
    assert.equal(
        ctx.decodeProxyTargetUrl('/~/sj/ctrl99/frame88/https://github.com/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk', frameWinRaw),
        'https://github.com/huidegit2/Aurora-Browser/releases/download/v1.0.41/com.aurora.app-arm64.fpk'
    );
    assert.equal(ctx.isLikelyDownloadUrl(decodedRel), true);
    assert.equal(ctx.isLikelyDownloadUrl('https://github.com/huidegit2/Aurora-Browser/blob/main/package.zip'), false);
    assert.equal(ctx.isLikelyDownloadUrl('https://github.com/huidegit2/Aurora-Browser/releases/tag/v1.0.41'), false);
});

test('menuPopup stops click propagation, dlMoreMenu is fixed outside flyout without manual URL composer, and custom homepage settings validate strictly', async (t) => {
    const html = fs.readFileSync(path.resolve(__dirname, '../app/www/index.html'), 'utf8');
    assert.match(html, /document\.getElementById\('menuPopup'\)\.addEventListener\('click',\s*\(e\)\s*=>\s*\{[\s\S]{0,160}e\.stopPropagation\(\);/);
    assert.match(html, /composedPath/);
    assert.equal(html.includes('dlToggleComposerBtn'), false);
    assert.equal(html.includes('新建直链下载'), false);
    // Ensure #dlMoreMenu is placed after #downloadsFlyout closing div and uses fixed positioning
    const flyoutIdx = html.indexOf('id="downloadsFlyout"');
    const bodyIdx = html.indexOf('id="downloadsFlyoutBody"');
    const moreIdx = html.indexOf('id="dlMoreMenu"');
    assert.ok(flyoutIdx > 0 && bodyIdx > flyoutIdx && moreIdx > bodyIdx);

    const app = loadApp(t, 'home-secret');
    const server = http.createServer(app.requestHandler);
    const origin = await listen(server);
    t.after(() => close(server));
    const headers = { origin, 'x-aurora-token': 'home-secret', 'content-type': 'application/json' };

    const okHome = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
            homepageMode: 'custom',
            homepageUrl: 'cn.bing.com',
            showHeroClock: false,
            showHeroSearch: true,
            showHeroBookmarks: false
        })
    });
    assert.equal(okHome.status, 200);
    const saved = JSON.parse(okHome.body);
    assert.equal(saved.homepageMode, 'custom');
    assert.equal(saved.homepageUrl, 'https://cn.bing.com/');
    assert.equal(saved.showHeroClock, false);
    assert.equal(saved.showHeroBookmarks, false);

    const badScheme = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ homepageUrl: 'javascript:alert(1)' })
    });
    assert.equal(badScheme.status, 400);

    const badMode = await request(`${origin}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ homepageMode: 'invalid' })
    });
    assert.equal(badMode.status, 400);
});
