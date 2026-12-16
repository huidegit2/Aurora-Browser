const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const { URL } = require('url');

const { readJson, writeJson } = require('./storage');
const { createTlsManager } = require('./tls');
const { createLiteProxy } = require('./lite-proxy');
const { createTransportFetchHandler } = require('./transport-fetch');
const { configureWispPrivateNetwork, resolveTargetAddresses } = require('./network-policy');
const { isTrustedBrowserRequest, safeCookieValue } = require('./request-security');

const APP_VERSION = (() => {
    try {
        const manifest = fs.readFileSync(path.resolve(__dirname, '../../manifest'), 'utf8');
        const line = manifest.split(/\r?\n/).find((l) => /^version\s*=/.test(l));
        return line ? line.split('=')[1].trim() : '1.0.19';
    } catch {
        return '1.0.19';
    }
})();

const ENV_AUTH_TOKEN = process.env.AUTH_TOKEN || '';
const TOKEN_PARAM = '_aurora_token';
const MIN_AUTH_PASSWORD_LENGTH = 6;
const MAX_AUTH_PASSWORD_LENGTH = 128;
const AUTH_MAX_ATTEMPTS = 5;
const AUTH_LOCKOUT_MS = 60 * 1000;
const ENV_PRIVATE_NETWORK_PROXY = process.env.ALLOW_PRIVATE_NETWORK_PROXY;
const ENV_PRIVATE_NETWORK_PROXY_LOCKED = typeof ENV_PRIVATE_NETWORK_PROXY === 'string' && ENV_PRIVATE_NETWORK_PROXY.trim() !== '';
let allowPrivateNetworkProxy = ENV_PRIVATE_NETWORK_PROXY === '1';
let wispServerInstance = null;
const SESSION_COOKIE_NAME = 'aurora_session';
let activePasswordHash = '';
let activeSessionSecret = ENV_AUTH_TOKEN
    ? crypto.createHmac('sha256', ENV_AUTH_TOKEN).update('aurora-env-secret-v1').digest('hex')
    : '';
const authFailures = new Map();

function safeEqualString(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const ba = Buffer.from(a, 'utf8');
    const bb = Buffer.from(b, 'utf8');
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 32).toString('hex');
    return `scrypt$${salt}$${derived}`;
}

function verifyPasswordHash(password, storedHash) {
    if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const [, salt, hex] = parts;
    if (!salt || !hex) return false;
    try {
        const expected = Buffer.from(hex, 'hex');
        const actual = crypto.scryptSync(password, salt, expected.length);
        return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
    } catch {
        return false;
    }
}

function hasConfiguredAuth() {
    return Boolean(ENV_AUTH_TOKEN || activePasswordHash);
}

function verifySecret(candidate) {
    if (typeof candidate !== 'string' || !candidate) return false;
    if (ENV_AUTH_TOKEN) return safeEqualString(candidate, ENV_AUTH_TOKEN);
    if (activePasswordHash) return verifyPasswordHash(candidate, activePasswordHash);
    return false;
}

function validateNewPassword(raw) {
    if (typeof raw !== 'string') return { ok: false, error: '访问密码格式无效' };
    if (/[\r\n]/.test(raw)) return { ok: false, error: '访问密码不能包含换行符' };
    const password = raw.trim();
    if (password.length < MIN_AUTH_PASSWORD_LENGTH) {
        return { ok: false, error: `访问密码至少 ${MIN_AUTH_PASSWORD_LENGTH} 位，且不可关闭访问保护` };
    }
    if (password.length > MAX_AUTH_PASSWORD_LENGTH) {
        return { ok: false, error: `访问密码不能超过 ${MAX_AUTH_PASSWORD_LENGTH} 位` };
    }
    return { ok: true, password };
}

function authClientKey(req) {
    return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function getAuthLockoutRemainingMs(req) {
    const key = authClientKey(req);
    const rec = authFailures.get(key);
    if (!rec) return 0;
    if (rec.until && Date.now() < rec.until) return rec.until - Date.now();
    if (rec.until && Date.now() >= rec.until) authFailures.delete(key);
    return 0;
}

function recordAuthFailure(req) {
    const key = authClientKey(req);
    if (authFailures.size > 500) authFailures.clear();
    const rec = authFailures.get(key) || { count: 0, until: 0 };
    rec.count += 1;
    if (rec.count >= AUTH_MAX_ATTEMPTS) {
        rec.until = Date.now() + AUTH_LOCKOUT_MS;
        rec.count = 0;
    }
    authFailures.set(key, rec);
}

function clearAuthFailures(req) {
    authFailures.delete(authClientKey(req));
}

function sessionCookieFor(secret) {
    if (!secret) return '';
    return crypto.createHmac('sha256', secret).update('aurora-session-v1').digest('hex');
}

function buildSessionCookieHeader(req, secret) {
    const isHttps = Boolean(req.socket && req.socket.encrypted) || req.headers['x-forwarded-proto'] === 'https';
    if (!secret) {
        return [`${SESSION_COOKIE_NAME}=`, 'HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=0', isHttps ? 'Secure' : '']
            .filter(Boolean)
            .join('; ');
    }
    return [
        `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionCookieFor(secret))}`,
        'HttpOnly',
        'SameSite=Lax',
        'Path=/',
        'Max-Age=2592000',
        isHttps ? 'Secure' : ''
    ]
        .filter(Boolean)
        .join('; ');
}

function getCookie(req, name) {
    return safeCookieValue(req.headers.cookie, name);
}

function isAuthorized(req, parsedUrl) {
    if (!hasConfiguredAuth()) return false;
    const cookieVal = getCookie(req, SESSION_COOKIE_NAME);
    const expected = sessionCookieFor(activeSessionSecret);
    if (expected && safeEqualString(cookieVal, expected)) return true;
    const headerToken = req.headers['x-aurora-token'];
    if (typeof headerToken === 'string' && verifySecret(headerToken)) return true;
    const queryToken = parsedUrl && parsedUrl.searchParams ? parsedUrl.searchParams.get(TOKEN_PARAM) : null;
    if (typeof queryToken === 'string' && verifySecret(queryToken)) return true;
    return false;
}

const PORT = parseInt(process.env.PORT || '18920', 10);
const HTTPS_PORT = parseInt(process.env.HTTPS_PORT || '18921', 10);
const HOST = process.env.HOST || '0.0.0.0';
const WWW_DIR = process.env.WWW_DIR || path.resolve(__dirname, '../www');
const DATA_DIR = process.env.DATA_DIR || path.resolve(__dirname, '../../data');
const CACHE_DIR = process.env.CACHE_DIR || path.join(DATA_DIR, 'sessions');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(CACHE_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// 1. 本地持久化与模块装配
// ---------------------------------------------------------------------------
const BOOKMARKS_FILE = path.join(DATA_DIR, 'bookmarks.json');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');

const DEFAULT_BOOKMARKS = [
    { id: 'bm-1', title: '必应搜索', url: 'https://cn.bing.com', category: '常用网站', color: '#0FC6C2' },
    { id: 'bm-2', title: 'Bilibili', url: 'https://www.bilibili.com', category: '常用网站', color: '#FB7299' },
    { id: 'bm-3', title: 'GitHub', url: 'https://github.com', category: '常用网站', color: '#24292F' },
    { id: 'bm-4', title: 'OpenAI', url: 'https://openai.com', category: '常用网站', color: '#10A37F' },
    { id: 'bm-5', title: 'Gemini', url: 'https://gemini.google.com', category: '常用网站', color: '#4796E3' },
    { id: 'bm-6', title: 'Muse', url: 'https://muse.ai', category: '常用网站', color: '#7B61FF' }
];

const DEFAULT_SETTINGS = {
    searchEngine: 'bing',
    theme: 'system',
    homepageMode: 'dashboard',
    maxHistory: 200,
    allowPrivateNetworkProxy: false,
    autoSleepMinutes: 0
};

readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS);
readJson(HISTORY_FILE, []);
const initSettings = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
if (!ENV_PRIVATE_NETWORK_PROXY_LOCKED) allowPrivateNetworkProxy = initSettings.allowPrivateNetworkProxy === true;
if (!ENV_AUTH_TOKEN) {
    if (typeof initSettings.authPasswordHash === 'string' && initSettings.authPasswordHash.startsWith('scrypt$')) {
        activePasswordHash = initSettings.authPasswordHash;
        if (typeof initSettings.authSessionSecret === 'string' && initSettings.authSessionSecret.length >= 32) {
            activeSessionSecret = initSettings.authSessionSecret;
        } else {
            activeSessionSecret = crypto.randomBytes(32).toString('hex');
            try {
                writeJson(SETTINGS_FILE, { ...initSettings, authSessionSecret: activeSessionSecret });
            } catch {}
        }
    } else if (typeof initSettings.authPassword === 'string' && initSettings.authPassword.trim()) {
        // 自动将旧版明文 authPassword 迁移为 scrypt 盐值哈希
        activePasswordHash = hashPassword(initSettings.authPassword.trim());
        activeSessionSecret = crypto.randomBytes(32).toString('hex');
        const migrated = { ...initSettings, authPasswordHash: activePasswordHash, authSessionSecret: activeSessionSecret };
        delete migrated.authPassword;
        try {
            writeJson(SETTINGS_FILE, migrated);
        } catch {}
    }
}
const tlsManager = createTlsManager({
    dataDir: DATA_DIR,
    settingsFile: SETTINGS_FILE,
    defaultSettings: DEFAULT_SETTINGS,
    httpsPort: HTTPS_PORT,
    readJson
});

const handleLiteProxy = createLiteProxy({
    tokenParam: TOKEN_PARAM,
    allowPrivateNetworkProxy: () => allowPrivateNetworkProxy,
    resolveTarget: resolveTargetAddresses
});

const handleTransportFetch = createTransportFetchHandler({
    allowPrivateNetworkProxy: () => allowPrivateNetworkProxy,
    resolveTarget: resolveTargetAddresses
});

// ---------------------------------------------------------------------------
// 2. 加载代理内核：Scramjet（Mercury Workshop）+ Wisp 服务端
// ---------------------------------------------------------------------------
let engineMode = 'lite';
let sjAssetDirs = null;
let wispRouteRequest = null;

try {
    const { scramjetPath } = require('@mercuryworkshop/scramjet/path');
    const { controllerPath } = require('@mercuryworkshop/scramjet-controller/path');
    const utilsDir = path.dirname(require.resolve('@mercuryworkshop/scramjet-utils'));
    const epoxyDir = path.dirname(require.resolve('@mercuryworkshop/epoxy-transport'));
    wispServerInstance = require('@mercuryworkshop/wisp-js/server').server;
    if (typeof wispServerInstance.routeRequest !== 'function') {
        throw new Error('wisp-js server.routeRequest unavailable');
    }
    sjAssetDirs = {
        '/scramjet/': scramjetPath,
        '/controller/': controllerPath,
        '/utils/': utilsDir,
        '/epoxy/': epoxyDir
    };
    configureWispPrivateNetwork(wispServerInstance, allowPrivateNetworkProxy);
    wispRouteRequest = wispServerInstance.routeRequest.bind(wispServerInstance);
    engineMode = 'scramjet';
    console.log('[fn-browser] Scramjet + Wisp 内核已就绪');
} catch (err) {
    console.log(`[fn-browser] 未检测到 Scramjet 依赖，启用内置零依赖轻量代理内核（${err.message}）`);
}

const SJ_MIME_TYPES = {
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.wasm': 'application/wasm',
    '.json': 'application/json; charset=utf-8',
    '.map': 'application/json; charset=utf-8'
};

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2'
};

const CROSS_ORIGIN_ISOLATION_HEADERS = {
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'credentialless'
};

function serveFileFromDir(req, res, baseDir, relPath, extraHeaders = {}) {
    const safeRel = path.normalize(relPath).replace(/^(\.\.[\/\\])+/, '');
    const filePath = path.join(baseDir, safeRel);
    if (!filePath.startsWith(baseDir)) {
        res.writeHead(403);
        res.end('Forbidden');
        return true;
    }
    try {
        const stats = fs.statSync(filePath);
        if (!stats.isFile()) return false;
        const ext = path.extname(filePath).toLowerCase();
        const headers = {
            'Content-Type': SJ_MIME_TYPES[ext] || MIME_TYPES[ext] || 'application/octet-stream',
            'Cache-Control': 'public, max-age=3600',
            ...extraHeaders
        };
        res.writeHead(200, headers);
        fs.createReadStream(filePath).pipe(res);
        return true;
    } catch {
        return false;
    }
}

function serveScramjetAsset(req, res, pathname) {
    if (!sjAssetDirs) return false;
    for (const [prefix, dir] of Object.entries(sjAssetDirs)) {
        if (pathname.startsWith(prefix)) {
            return serveFileFromDir(req, res, dir, pathname.slice(prefix.length), CROSS_ORIGIN_ISOLATION_HEADERS);
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 3. REST API 路由
// ---------------------------------------------------------------------------
function sendJson(res, status, data, extraHeaders = {}) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
    res.end(JSON.stringify(data));
}

function parseBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', (chunk) => {
            body += chunk;
            if (body.length > 1024 * 1024) {
                reject(new Error('Payload too large'));
                req.destroy();
            }
        });
        req.on('end', () => {
            try {
                resolve(body ? JSON.parse(body) : {});
            } catch (e) {
                reject(e);
            }
        });
        req.on('error', reject);
    });
}

function historyUrlKey(url) {
    try {
        return new URL(url).href;
    } catch {
        return url;
    }
}

function readHistoryWithout(url) {
    // 旧版本可能同时保存了裸域名和带根路径斜杠的地址。
    const key = historyUrlKey(url);
    return readJson(HISTORY_FILE, []).filter((item) => historyUrlKey(item.url) !== key);
}

async function handleApi(req, res, pathname, parsedUrl) {
    // 查询访问鉴权状态（免鉴权）
    if (pathname === '/api/auth/status' && req.method === 'GET') {
        const configured = hasConfiguredAuth();
        return sendJson(res, 200, {
            authRequired: true,
            setupRequired: !configured,
            envLocked: Boolean(ENV_AUTH_TOKEN),
            authenticated: isAuthorized(req, parsedUrl)
        });
    }

    // 首次初始化设置访问密码（仅当尚未配置密码且未由环境变量锁定时允许）
    if (pathname === '/api/auth/setup' && req.method === 'POST') {
        if (ENV_AUTH_TOKEN) {
            return sendJson(res, 409, { error: '已通过环境变量 AUTH_TOKEN 锁定，无需初始化' });
        }
        if (hasConfiguredAuth()) {
            return sendJson(res, 409, { error: '已设置访问密码，请直接解锁' });
        }
        let body = {};
        try {
            body = await parseBody(req);
        } catch {}
        const checked = validateNewPassword(body && body.password);
        if (!checked.ok) {
            return sendJson(res, 400, { error: checked.error });
        }
        const nextHash = hashPassword(checked.password);
        const nextSecret = crypto.randomBytes(32).toString('hex');
        const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
        delete current.authPassword;
        const updated = { ...current, authPasswordHash: nextHash, authSessionSecret: nextSecret };
        writeJson(SETTINGS_FILE, updated);
        activePasswordHash = nextHash;
        activeSessionSecret = nextSecret;
        clearAuthFailures(req);
        return sendJson(
            res,
            200,
            { ok: true, authEnabled: true, setupRequired: false },
            { 'Set-Cookie': buildSessionCookieHeader(req, activeSessionSecret) }
        );
    }

    // 退出登录，清除 HttpOnly 会话 Cookie
    if (pathname === '/api/auth/logout' && req.method === 'POST') {
        return sendJson(
            res,
            200,
            { ok: true },
            { 'Set-Cookie': buildSessionCookieHeader(req, '') }
        );
    }

    // 鉴权交换 HttpOnly 会话 Cookie（支持请求头、URL 参数或表单密码）
    if (pathname === '/api/auth/session' && req.method === 'POST') {
        if (!hasConfiguredAuth()) {
            return sendJson(res, 401, { error: '请先设置访问密码', setupRequired: true });
        }
        const remainingMs = getAuthLockoutRemainingMs(req);
        if (remainingMs > 0) {
            const sec = Math.max(1, Math.ceil(remainingMs / 1000));
            return sendJson(res, 429, { error: `尝试次数过多，请 ${sec} 秒后再试` });
        }
        let bodyPass = '';
        try {
            const body = await parseBody(req);
            if (body && typeof body.password === 'string') bodyPass = body.password;
        } catch {}
        const ok = isAuthorized(req, parsedUrl) || verifySecret(bodyPass);
        if (!ok) {
            recordAuthFailure(req);
            return sendJson(res, 401, { error: '访问密码错误' });
        }
        clearAuthFailures(req);
        return sendJson(
            res,
            200,
            { ok: true, authEnabled: true },
            { 'Set-Cookie': buildSessionCookieHeader(req, activeSessionSecret) }
        );
    }

    if (!isAuthorized(req, parsedUrl)) {
        return sendJson(res, 401, { error: 'Unauthorized' });
    }

    if (pathname === '/api/status' && req.method === 'GET') {
        const hs = tlsManager.httpsStatus;
        return sendJson(res, 200, {
            ok: true,
            engine: engineMode,
            privateNetworkProxy: allowPrivateNetworkProxy,
            privateNetworkProxyLocked: ENV_PRIVATE_NETWORK_PROXY_LOCKED,
            https: { enabled: hs.enabled, port: hs.port, mode: hs.mode },
            version: APP_VERSION,
            uptime: Math.floor(process.uptime()),
            memoryMB: Math.round(process.memoryUsage().rss / 1024 / 1024)
        });
    }

    if (pathname === '/api/transport-fetch') {
        return await handleTransportFetch(req, res);
    }

    if (pathname === '/api/bookmarks') {
        if (req.method === 'GET') {
            return sendJson(res, 200, readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS));
        }
        if (req.method === 'POST') {
            const data = await parseBody(req);
            const list = readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS);
            const item = {
                id: `bm-${Date.now()}`,
                title: String(data.title || '未命名网页').slice(0, 40),
                url: String(data.url || '').trim(),
                category: String(data.category || '常用网站').slice(0, 20),
                color: typeof data.color === 'string' && /^#[0-9a-f]{6}$/i.test(data.color)
                    ? data.color
                    : '#165DFF'
            };
            if (!item.url) return sendJson(res, 400, { error: 'URL is required' });
            list.push(item);
            writeJson(BOOKMARKS_FILE, list);
            return sendJson(res, 201, item);
        }
    }

    if (pathname.startsWith('/api/bookmarks/') && req.method === 'DELETE') {
        const id = decodeURIComponent(pathname.slice('/api/bookmarks/'.length));
        const list = readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS).filter((b) => b.id !== id);
        writeJson(BOOKMARKS_FILE, list);
        return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/history/entry' && req.method === 'DELETE') {
        const data = await parseBody(req);
        if (typeof data?.url !== 'string' || !data.url.trim()) {
            return sendJson(res, 400, { error: 'URL is required' });
        }
        writeJson(HISTORY_FILE, readHistoryWithout(data.url));
        return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/history') {
        if (req.method === 'GET') {
            return sendJson(res, 200, readJson(HISTORY_FILE, []));
        }
        if (req.method === 'POST') {
            const data = await parseBody(req);
            if (!data.url || data.url.startsWith('fn://')) {
                return sendJson(res, 200, { ok: true });
            }
            const settings = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
            let list = readHistoryWithout(data.url);
            list.unshift({
                id: `his-${Date.now()}`,
                title: String(data.title || data.url).slice(0, 80),
                url: String(data.url),
                visitedAt: new Date().toISOString()
            });
            if (list.length > (settings.maxHistory || 200)) {
                list = list.slice(0, settings.maxHistory || 200);
            }
            writeJson(HISTORY_FILE, list);
            return sendJson(res, 201, { ok: true });
        }
        if (req.method === 'DELETE') {
            writeJson(HISTORY_FILE, []);
            return sendJson(res, 200, { ok: true });
        }
    }

    if (pathname === '/api/settings') {
        if (req.method === 'GET') {
            const { authPassword, authPasswordHash, authSessionSecret, downloadDir, ...safe } = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
            return sendJson(res, 200, {
                ...safe,
                allowPrivateNetworkProxy,
                privateNetworkProxyLocked: ENV_PRIVATE_NETWORK_PROXY_LOCKED,
                hasAuthPassword: hasConfiguredAuth(),
                envLocked: Boolean(ENV_AUTH_TOKEN)
            });
        }
        if (req.method === 'PUT') {
            const patch = await parseBody(req);
            const hasPrivateNetworkPatch = Object.prototype.hasOwnProperty.call(patch, 'allowPrivateNetworkProxy');
            if (hasPrivateNetworkPatch && typeof patch.allowPrivateNetworkProxy !== 'boolean') {
                return sendJson(res, 400, { error: 'allowPrivateNetworkProxy must be a boolean' });
            }
            if (hasPrivateNetworkPatch && ENV_PRIVATE_NETWORK_PROXY_LOCKED) {
                return sendJson(res, 400, { error: 'ALLOW_PRIVATE_NETWORK_PROXY is fixed by the server environment' });
            }
            const hasTabSleepPatch = Object.prototype.hasOwnProperty.call(patch, 'autoSleepMinutes');
            if (hasTabSleepPatch && ![0, 15, 30, 60].includes(patch.autoSleepMinutes)) {
                return sendJson(res, 400, { error: 'autoSleepMinutes must be 0, 15, 30 or 60' });
            }
            const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
            // Ignore the removed download preference and internal auth fields from client patches.
            delete patch.downloadDir;
            delete current.downloadDir;
            delete patch.authPasswordHash;
            delete patch.authSessionSecret;
            const extraHeaders = {};
            let nextHash = null;
            let nextSecret = null;
            if (Object.prototype.hasOwnProperty.call(patch, 'authPassword')) {
                if (ENV_AUTH_TOKEN) {
                    return sendJson(res, 400, { error: '已通过环境变量 AUTH_TOKEN 锁定，无法在界面修改' });
                }
                const checked = validateNewPassword(patch.authPassword);
                if (!checked.ok) {
                    return sendJson(res, 400, { error: checked.error });
                }
                nextHash = hashPassword(checked.password);
                nextSecret = crypto.randomBytes(32).toString('hex');
                delete patch.authPassword;
                patch.authPasswordHash = nextHash;
                patch.authSessionSecret = nextSecret;
                delete current.authPassword;
            }
            const updated = { ...current, ...patch };
            const previousPrivateNetworkPolicy = allowPrivateNetworkProxy;
            if (hasPrivateNetworkPatch && wispServerInstance) {
                configureWispPrivateNetwork(wispServerInstance, patch.allowPrivateNetworkProxy);
            }
            try {
                writeJson(SETTINGS_FILE, updated);
            } catch (err) {
                if (hasPrivateNetworkPatch && wispServerInstance) {
                    configureWispPrivateNetwork(wispServerInstance, previousPrivateNetworkPolicy);
                }
                throw err;
            }
            if (hasPrivateNetworkPatch) allowPrivateNetworkProxy = patch.allowPrivateNetworkProxy;
            if (nextHash && nextSecret) {
                activePasswordHash = nextHash;
                activeSessionSecret = nextSecret;
                extraHeaders['Set-Cookie'] = buildSessionCookieHeader(req, activeSessionSecret);
            }
            const { authPassword, authPasswordHash, authSessionSecret, ...safe } = updated;
            return sendJson(
                res,
                200,
                {
                    ...safe,
                    allowPrivateNetworkProxy,
                    privateNetworkProxyLocked: ENV_PRIVATE_NETWORK_PROXY_LOCKED,
                    hasAuthPassword: hasConfiguredAuth(),
                    envLocked: Boolean(ENV_AUTH_TOKEN)
                },
                extraHeaders
            );
        }
    }

    return sendJson(res, 404, { error: 'API route not found' });
}

function serveStatic(req, res, pathname) {
    let relPath = pathname === '/' ? '/index.html' : pathname;
    relPath = path.normalize(relPath).replace(/^(\.\.[\/\\])+/, '');
    const filePath = path.join(WWW_DIR, relPath);

    if (!filePath.startsWith(WWW_DIR)) {
        res.writeHead(403);
        return res.end('Forbidden');
    }

    fs.stat(filePath, (err, stats) => {
        if (err || !stats.isFile()) {
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end('404 Not Found');
        }
        const ext = path.extname(filePath).toLowerCase();
        const headers = { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' };
        if (relPath.replace(/\\/g, '/') === '/index.html') {
            Object.assign(headers, CROSS_ORIGIN_ISOLATION_HEADERS);
        }
        res.writeHead(200, headers);
        fs.createReadStream(filePath).pipe(res);
    });
}

// ---------------------------------------------------------------------------
// 4. 统一 HTTP & WebSocket 入口
// ---------------------------------------------------------------------------
const requestHandler = async (req, res) => {
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    try {
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const pathname = parsedUrl.pathname;

        // 免鉴权健康检查端点
        if (pathname === '/healthz' && req.method === 'GET') {
            return sendJson(res, 200, {
                status: 'ok',
                version: APP_VERSION,
                engine: engineMode,
                https: tlsManager.httpsStatus.enabled,
                uptime: Math.floor(process.uptime())
            }, { 'Access-Control-Allow-Origin': '*' });
        }

        if (pathname === '/sw.js') {
            return serveFileFromDir(req, res, WWW_DIR, 'sw.js', {
                'Cache-Control': 'no-cache',
                ...CROSS_ORIGIN_ISOLATION_HEADERS
            });
        }

        const caDer = tlsManager.getCaCertDer();
        if (pathname === '/aurora-ca.crt' && caDer) {
            res.writeHead(200, {
                'Content-Type': 'application/x-x509-ca-cert',
                'Content-Disposition': 'attachment; filename="aurora-ca.crt"',
                'Cache-Control': 'no-cache'
            });
            return res.end(caDer);
        }
        if (pathname === '/aurora-ca.mobileconfig' && caDer) {
            res.writeHead(200, {
                'Content-Type': 'application/x-apple-aspen-config',
                'Content-Disposition': 'attachment; filename="aurora-ca.mobileconfig"',
                'Cache-Control': 'no-cache'
            });
            return res.end(tlsManager.buildCaMobileConfig());
        }

        if (serveScramjetAsset(req, res, pathname)) {
            return;
        }

        if (pathname.startsWith('/lite-proxy/')) {
            if (!isAuthorized(req, parsedUrl)) {
                res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end('Unauthorized');
            }
            const encoded = pathname.slice('/lite-proxy/'.length);
            return handleLiteProxy(req, res, encoded, parsedUrl.search);
        }

        if (pathname.startsWith('/api/')) {
            res.setHeader('Cache-Control', 'no-store');
            if (!isTrustedBrowserRequest(req)) {
                return sendJson(res, 403, { error: '不允许来自其他页面的管理请求', code: 'UNTRUSTED_ORIGIN' });
            }
            return await handleApi(req, res, pathname, parsedUrl);
        }

        return serveStatic(req, res, pathname);
    } catch (err) {
        console.error('[fn-browser] Request error:', err);
        if (!res.headersSent) {
            res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
            res.end('Internal Server Error');
        }
    }
};

const upgradeHandler = (req, socket, head) => {
    try {
        const parsed = new URL(req.url || '/', 'http://localhost');
        if (parsed.pathname === '/wisp/' && wispRouteRequest) {
            if (!isTrustedBrowserRequest(req, { requireOrigin: true }) || !isAuthorized(req, parsed)) {
                return socket.destroy();
            }
            req.url = parsed.pathname;
            return wispRouteRequest(req, socket, head);
        }
    } catch (err) {
        console.error('[fn-browser] WebSocket upgrade error:', err);
    }
    socket.destroy();
};

const server = http.createServer(requestHandler);
server.on('upgrade', upgradeHandler);

server.listen(PORT, HOST, () => {
    console.log(`[fn-browser] 飞牛原生浏览器已启动: http://${HOST}:${PORT} (内核: ${engineMode})`);
});

try {
    const tlsMaterials = tlsManager.initTlsMaterials();
    if (tlsMaterials) {
        const httpsServer = https.createServer(
            { key: tlsMaterials.keyPem, cert: tlsMaterials.certPem },
            requestHandler
        );
        httpsServer.on('upgrade', upgradeHandler);
        httpsServer.on('error', (err) => {
            tlsManager.httpsStatus.enabled = false;
            console.log(`[fn-browser] HTTPS 监听异常，HTTPS 入口不可用（${err.message}）`);
        });
        httpsServer.listen(HTTPS_PORT, HOST, () => {
            tlsManager.httpsStatus.enabled = true;
            const certHint = tlsManager.httpsStatus.mode === 'custom'
                ? '使用自定义外部证书'
                : '根证书下载: /aurora-ca.crt';
            console.log(`[fn-browser] HTTPS 入口已启动: https://${HOST}:${HTTPS_PORT}（${certHint}）`);
        });
    }
} catch (err) {
    console.log(`[fn-browser] HTTPS 初始化失败，继续仅提供 HTTP（${err.message}）`);
}
