const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const { URL } = require('url');

const { readJson, writeJson } = require('./storage');
const { VALID_TLS_MODES, createTlsManager } = require('./tls');
const { createAcmeManager } = require('./acme');
const { createLiteProxy } = require('./lite-proxy');
const { createTransportFetchHandler } = require('./transport-fetch');
const { createDownloadManager, parseContentDispositionFilename } = require('./downloads');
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
    const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    const originHeader = String(req.headers.origin || '');
    const isHttps = Boolean(req.socket && req.socket.encrypted)
        || forwardedProto === 'https'
        || originHeader.startsWith('https://');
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
    customSearchEngines: [],
    theme: 'system',
    homepageMode: 'dashboard',
    homepageUrl: '',
    showHeroClock: true,
    showHeroSearch: true,
    showHeroBookmarks: true,
    wallpaperMode: 'default',
    wallpaperColor: '#0f172a',
    wallpaperImage: '',
    wallpaperBlur: 0,
    restoreSession: true,
    userAgentMode: 'auto',
    customUserAgent: '',
    maxHistory: 200,
    allowPrivateNetworkProxy: false,
    autoSleepMinutes: 0,
    downloadMode: 'nas',
    downloadTargetId: 'default',
    tabLayout: 'horizontal',
    verticalTabsCollapsed: false,
    preferredKernel: 'scramjet'
};

const VALID_DOWNLOAD_MODES = new Set(['nas', 'browser']);
const VALID_TAB_LAYOUTS = new Set(['horizontal', 'vertical']);
const VALID_PREFERRED_KERNELS = new Set(['scramjet', 'lite']);
let activeDownloadMode = 'nas';
let activeDownloadTargetId = 'default';

const USER_AGENT_PRESETS = {
    'desktop-chrome': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'desktop-safari': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    'mobile-iphone': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
    'mobile-android': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'
};
const VALID_UA_MODES = new Set(['auto', 'custom', ...Object.keys(USER_AGENT_PRESETS)]);
const VALID_HOMEPAGE_MODES = new Set(['dashboard', 'custom']);
const VALID_WALLPAPER_MODES = new Set(['default', 'bing', 'color', 'image']);
const MAX_WALLPAPER_IMAGE_LEN = 2 * 1024 * 1024;
const BING_WALLPAPER_TTL_MS = 6 * 60 * 60 * 1000;
const MAX_BING_IMAGE_BYTES = 4 * 1024 * 1024;
const BING_WALLPAPER_COUNT = 8;
let bingWallpaperCache = { fetchedAt: 0, items: [], images: new Map() };

function httpsGetBuffer(urlStr, maxBytes, timeoutMs = 7000) {
    return new Promise((resolve, reject) => {
        let settled = false;
        const done = (err, val) => {
            if (settled) return;
            settled = true;
            if (err) reject(err);
            else resolve(val);
        };
        const req = https.get(urlStr, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept-Language': 'zh-CN,zh;q=0.9'
            },
            timeout: timeoutMs
        }, (res) => {
            if (res.statusCode !== 200) {
                res.resume();
                return done(new Error(`HTTP ${res.statusCode}`));
            }
            const chunks = [];
            let total = 0;
            res.on('data', (chunk) => {
                total += chunk.length;
                if (total > maxBytes) {
                    req.destroy();
                    return done(new Error('Response too large'));
                }
                chunks.push(chunk);
            });
            res.on('end', () => done(null, {
                body: Buffer.concat(chunks),
                contentType: String(res.headers['content-type'] || 'application/octet-stream')
            }));
            res.on('error', (err) => done(err));
        });
        req.on('timeout', () => {
            req.destroy();
            done(new Error('Request timed out'));
        });
        req.on('error', (err) => done(err));
    });
}

async function getBingDailyWallpaper(needImage = false, requestedIdx = 0) {
    const now = Date.now();
    const fresh = Array.isArray(bingWallpaperCache.items) && bingWallpaperCache.items.length > 0
        && (now - bingWallpaperCache.fetchedAt) < BING_WALLPAPER_TTL_MS;
    if (!fresh) {
        const endpoints = [
            `https://cn.bing.com/HPImageArchive.aspx?format=js&idx=0&n=${BING_WALLPAPER_COUNT}&mkt=zh-CN`,
            `https://www.bing.com/HPImageArchive.aspx?format=js&idx=0&n=${BING_WALLPAPER_COUNT}&mkt=zh-CN`
        ];
        let parsedItems = [];
        let lastErr = null;
        for (const ep of endpoints) {
            try {
                const { body } = await httpsGetBuffer(ep, 256 * 1024, 6000);
                const json = JSON.parse(body.toString('utf8'));
                const list = Array.isArray(json?.images) ? json.images : [];
                if (!list.length) throw new Error('Invalid Bing payload');
                const origin = ep.startsWith('https://cn.bing.com') ? 'https://cn.bing.com' : 'https://www.bing.com';
                const collected = [];
                for (const img of list.slice(0, BING_WALLPAPER_COUNT)) {
                    if (!img || typeof img.url !== 'string') continue;
                    const fullUrl = new URL(img.url, origin);
                    if (fullUrl.protocol !== 'https:' || !/(^|\.)bing\.com$/i.test(fullUrl.hostname)) {
                        continue;
                    }
                    collected.push({
                        url: fullUrl.toString(),
                        title: String(img.title || '').slice(0, 80),
                        copyright: String(img.copyright || '').slice(0, 140),
                        startdate: String(img.startdate || new Date().toISOString().slice(0, 10)).replace(/[^0-9-]/g, '')
                    });
                }
                if (!collected.length) throw new Error('No valid Bing wallpaper entries');
                parsedItems = collected;
                break;
            } catch (err) {
                lastErr = err;
            }
        }
        if (!parsedItems.length) throw lastErr || new Error('Bing wallpaper fetch failed');
        const nextImages = new Map();
        for (const item of parsedItems) {
            if (bingWallpaperCache.images && bingWallpaperCache.images.has(item.url)) {
                nextImages.set(item.url, bingWallpaperCache.images.get(item.url));
            }
        }
        bingWallpaperCache = {
            fetchedAt: now,
            items: parsedItems,
            images: nextImages
        };
    }
    const count = bingWallpaperCache.items.length;
    const rawIdx = Number.parseInt(String(requestedIdx ?? 0), 10);
    const index = Number.isFinite(rawIdx) ? ((rawIdx % count) + count) % count : 0;
    const meta = bingWallpaperCache.items[index];
    let imgEntry = bingWallpaperCache.images.get(meta.url) || null;
    if (needImage && !imgEntry) {
        const { body, contentType } = await httpsGetBuffer(meta.url, MAX_BING_IMAGE_BYTES, 9000);
        if (!/^image\/(jpeg|jpg|png|webp)/i.test(contentType)) {
            throw new Error('Unexpected Bing image content-type');
        }
        imgEntry = { buf: body, type: contentType.split(';')[0].trim() };
        bingWallpaperCache.images.set(meta.url, imgEntry);
    }
    return {
        index,
        count,
        meta,
        imageBuf: imgEntry ? imgEntry.buf : null,
        imageType: imgEntry ? imgEntry.type : 'image/jpeg'
    };
}
let activeUserAgent = '';

function resolveEffectiveUserAgent(settings) {
    const mode = settings && typeof settings.userAgentMode === 'string' ? settings.userAgentMode : 'auto';
    if (mode === 'auto') return '';
    if (mode === 'custom') {
        return typeof settings.customUserAgent === 'string' ? settings.customUserAgent.replace(/[\r\n]+/g, ' ').trim().slice(0, 512) : '';
    }
    return USER_AGENT_PRESETS[mode] || '';
}

function validateWallpaperImage(raw) {
    if (typeof raw !== 'string') return { ok: false, error: '壁纸地址格式无效' };
    const value = raw.trim();
    if (!value) return { ok: true, value: '' };
    if (value.length > MAX_WALLPAPER_IMAGE_LEN) return { ok: false, error: '壁纸图片过大，请控制在 1.5MB 以内' };
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[a-zA-Z0-9+/=\s]+$/i.test(value)) {
        return { ok: true, value: value.replace(/\s+/g, '') };
    }
    try {
        const parsed = new URL(value);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            return { ok: true, value };
        }
    } catch {}
    return { ok: false, error: '壁纸仅支持 http(s) 图片链接或上传本地图片' };
}

const BUILTIN_SEARCH_ENGINES = new Set(['bing', 'baidu', 'google', 'duckduckgo']);

function normalizeCustomSearchEngines(list) {
    if (!Array.isArray(list)) return { ok: false, error: 'customSearchEngines must be an array' };
    if (list.length > 20) return { ok: false, error: '最多添加 20 个自定义搜索引擎' };
    const seen = new Set();
    const engines = [];
    for (const item of list) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
            return { ok: false, error: '自定义搜索引擎格式无效' };
        }
        const id = typeof item.id === 'string' ? item.id.trim() : '';
        const name = typeof item.name === 'string' ? item.name.trim() : '';
        const url = typeof item.url === 'string' ? item.url.trim() : '';
        if (!/^custom-[a-zA-Z0-9_-]{1,40}$/.test(id) || seen.has(id)) {
            return { ok: false, error: '自定义搜索引擎标识无效或重复' };
        }
        if (!name || name.length > 32) {
            return { ok: false, error: '搜索引擎名称需为 1-32 个字符' };
        }
        if (!url || url.length > 512) {
            return { ok: false, error: '搜索地址不能为空且不能超过 512 个字符' };
        }
        let parsed;
        try {
            const sample = url.replace(/%s|\{q\}/gi, 'aurora');
            parsed = new URL(sample);
        } catch {
            return { ok: false, error: `搜索地址格式无效：${name}` };
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return { ok: false, error: '搜索地址仅支持 http:// 或 https://' };
        }
        const keyword = typeof item.keyword === 'string' ? item.keyword.trim().toLowerCase() : '';
        if (keyword && !/^[a-z0-9_-]{1,12}$/.test(keyword)) {
            return { ok: false, error: '快捷关键字仅支持 1-12 位字母、数字、下划线或短横线' };
        }
        seen.add(id);
        engines.push(keyword ? { id, name, url, keyword } : { id, name, url });
    }
    return { ok: true, engines };
}

readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS);
readJson(HISTORY_FILE, []);
const initSettings = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
if (!ENV_PRIVATE_NETWORK_PROXY_LOCKED) allowPrivateNetworkProxy = initSettings.allowPrivateNetworkProxy === true;
activeUserAgent = resolveEffectiveUserAgent(initSettings);
activeDownloadMode = VALID_DOWNLOAD_MODES.has(initSettings.downloadMode) ? initSettings.downloadMode : 'nas';
activeDownloadTargetId = typeof initSettings.downloadTargetId === 'string' && initSettings.downloadTargetId.trim()
    ? initSettings.downloadTargetId.trim()
    : 'default';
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

const acmeManager = createAcmeManager({
    dataDir: DATA_DIR,
    tlsManager
});

const downloadManager = createDownloadManager({
    dataDir: DATA_DIR,
    env: process.env,
    getAllowPrivateNetworkProxy: () => allowPrivateNetworkProxy,
    getUserAgent: () => activeUserAgent,
    getActiveTargetId: () => activeDownloadTargetId,
    resolveTarget: resolveTargetAddresses
});

const handleLiteProxy = createLiteProxy({
    tokenParam: TOKEN_PARAM,
    allowPrivateNetworkProxy: () => allowPrivateNetworkProxy,
    getUserAgent: () => activeUserAgent,
    resolveTarget: resolveTargetAddresses,
    onAttachmentDownload: (stream, meta) => {
        if (activeDownloadMode !== 'nas') return false;
        const filename = parseContentDispositionFilename(meta.contentDisposition);
        downloadManager.ingestStream(stream, {
            sourceUrl: meta.sourceUrl,
            filename,
            mimeType: meta.mimeType,
            totalBytes: meta.totalBytes,
            targetId: activeDownloadTargetId,
            source: 'lite-proxy'
        }).catch(() => {});
        return true;
    }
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

function parseBody(req, maxBytes = 1024 * 1024) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', (chunk) => {
            body += chunk;
            if (body.length > maxBytes) {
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
        const tlsInfo = typeof tlsManager.getStatus === 'function'
            ? tlsManager.getStatus()
            : { ...(tlsManager.httpsStatus || { enabled: false, port: HTTPS_PORT, mode: 'ca' }), activeCert: null };
        return sendJson(res, 200, {
            ok: true,
            engine: engineMode,
            httpPort: PORT,
            privateNetworkProxy: allowPrivateNetworkProxy,
            privateNetworkProxyLocked: ENV_PRIVATE_NETWORK_PROXY_LOCKED,
            https: {
                enabled: Boolean(tlsInfo.enabled),
                port: tlsInfo.port || HTTPS_PORT,
                mode: tlsInfo.mode || 'ca',
                domains: tlsInfo.activeCert ? tlsInfo.activeCert.domains : [],
                daysRemaining: tlsInfo.activeCert ? tlsInfo.activeCert.daysRemaining : null
            },
            version: APP_VERSION,
            uptime: Math.floor(process.uptime()),
            memoryMB: Math.round(process.memoryUsage().rss / 1024 / 1024)
        });
    }

    if (pathname === '/api/tls/status' && req.method === 'GET') {
        return sendJson(res, 200, {
            ok: true,
            tls: tlsManager.getStatus(),
            acme: acmeManager.getState()
        });
    }

    if (pathname === '/api/tls/mode' && req.method === 'POST') {
        let data;
        try {
            data = await parseBody(req);
        } catch {
            return sendJson(res, 400, { error: '请求体 JSON 格式无效' });
        }
        const mode = String(data?.mode || '').trim().toLowerCase();
        if (!VALID_TLS_MODES.has(mode)) {
            return sendJson(res, 400, { error: '不支持的证书模式' });
        }
        const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
        writeJson(SETTINGS_FILE, { ...current, tlsMode: mode });
        const tls = tlsManager.reload(mode);
        return sendJson(res, 200, { ok: true, tls, acme: acmeManager.getState() });
    }

    if (pathname === '/api/tls/custom') {
        if (req.method === 'POST') {
            let data;
            try {
                data = await parseBody(req, 512 * 1024);
            } catch {
                return sendJson(res, 400, { error: '请求体过大或 JSON 格式无效' });
            }
            try {
                const tls = tlsManager.saveCustomCert({
                    certPem: data?.certPem,
                    keyPem: data?.keyPem
                });
                const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
                writeJson(SETTINGS_FILE, { ...current, tlsMode: 'custom' });
                return sendJson(res, 200, { ok: true, tls, acme: acmeManager.getState() });
            } catch (err) {
                return sendJson(res, 400, { error: err.message || '自定义证书校验失败' });
            }
        }
        if (req.method === 'DELETE') {
            const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
            if (current.tlsMode === 'custom') {
                writeJson(SETTINGS_FILE, { ...current, tlsMode: 'auto' });
            }
            const tls = tlsManager.clearCustomCert();
            return sendJson(res, 200, { ok: true, tls, acme: acmeManager.getState() });
        }
    }

    if (pathname === '/api/tls/fnos/refresh' && req.method === 'POST') {
        tlsManager.probeFnosCerts();
        const tls = tlsManager.reload();
        return sendJson(res, 200, { ok: true, tls, acme: acmeManager.getState() });
    }

    if (pathname === '/api/tls/acme/config' && req.method === 'PUT') {
        let data;
        try {
            data = await parseBody(req);
        } catch {
            return sendJson(res, 400, { error: '请求体 JSON 格式无效' });
        }
        try {
            acmeManager.saveConfig(data);
            return sendJson(res, 200, {
                ok: true,
                tls: tlsManager.getStatus(),
                acme: acmeManager.getState()
            });
        } catch (err) {
            return sendJson(res, 400, { error: err.message || 'ACME 配置无效' });
        }
    }

    if (pathname === '/api/tls/acme/issue' && req.method === 'POST') {
        let data = {};
        try {
            data = await parseBody(req);
        } catch {
            return sendJson(res, 400, { error: '请求体 JSON 格式无效' });
        }
        try {
            if (data && typeof data === 'object' && Object.keys(data).length > 0) {
                acmeManager.saveConfig(data);
            }
            const currentState = acmeManager.getState();
            if (currentState.job.status === 'running') {
                return sendJson(res, 409, { error: '已有证书申请任务正在进行中', acme: currentState });
            }
            // Validate synchronously before starting async issuance so obvious input errors fail fast.
            const cfg = acmeManager.readConfig();
            if (!cfg.domains.length) {
                return sendJson(res, 400, { error: '请先填写要申请证书的域名' });
            }
            acmeManager.issueCertificate().then(() => {
                try {
                    const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
                    writeJson(SETTINGS_FILE, { ...current, tlsMode: 'acme' });
                } catch {}
            }).catch((err) => {
                console.log(`[fn-browser] ACME 证书申请失败: ${err.message}`);
            });
            return sendJson(res, 202, {
                ok: true,
                tls: tlsManager.getStatus(),
                acme: acmeManager.getState()
            });
        } catch (err) {
            return sendJson(res, err.code === 'ACME_BUSY' ? 409 : 400, {
                error: err.message || 'ACME 启动失败'
            });
        }
    }

    if (pathname === '/api/tls/acme/cert' && req.method === 'DELETE') {
        const current = readJson(SETTINGS_FILE, DEFAULT_SETTINGS);
        if (current.tlsMode === 'acme') {
            writeJson(SETTINGS_FILE, { ...current, tlsMode: 'auto' });
        }
        const tls = tlsManager.clearAcmeCert();
        return sendJson(res, 200, { ok: true, tls, acme: acmeManager.getState() });
    }

    if (pathname === '/api/transport-fetch') {
        return await handleTransportFetch(req, res);
    }

    if (pathname === '/api/downloads/events' && req.method === 'GET') {
        return downloadManager.attachEventStream(req, res);
    }

    if (pathname === '/api/downloads/ingest' && req.method === 'POST') {
        const sp = parsedUrl.searchParams;
        const filename = sp.get('filename') || String(req.headers['x-aurora-filename'] || '');
        const sourceUrl = sp.get('url') || String(req.headers['x-aurora-source-url'] || '');
        const targetId = sp.get('targetId') || String(req.headers['x-aurora-target-id'] || '') || activeDownloadTargetId;
        const mimeType = sp.get('mimeType') || String(req.headers['x-aurora-mime-type'] || req.headers['content-type'] || '');
        const totalBytes = parseInt(sp.get('totalBytes') || req.headers['x-aurora-total-bytes'] || req.headers['content-length'] || '0', 10) || 0;
        try {
            const item = await downloadManager.ingestStream(req, {
                sourceUrl,
                filename,
                mimeType,
                totalBytes,
                targetId,
                source: 'scramjet'
            });
            return sendJson(res, 201, item);
        } catch (err) {
            return sendJson(res, err.statusCode || 500, { error: err.message || '保存下载文件失败' });
        }
    }

    if (pathname === '/api/downloads') {
        if (req.method === 'GET') {
            return sendJson(res, 200, downloadManager.getSnapshot({
                downloadMode: activeDownloadMode,
                downloadTargetId: activeDownloadTargetId
            }));
        }
        if (req.method === 'POST') {
            let data;
            try {
                data = await parseBody(req);
            } catch {
                return sendJson(res, 400, { error: '请求体 JSON 格式无效' });
            }
            try {
                const item = downloadManager.startUrlDownload({
                    url: data?.url,
                    filename: data?.filename || '',
                    targetId: data?.targetId || activeDownloadTargetId
                });
                return sendJson(res, 201, item);
            } catch (err) {
                return sendJson(res, err.statusCode || 400, { error: err.message || '创建下载任务失败' });
            }
        }
        if (req.method === 'DELETE') {
            return sendJson(res, 200, downloadManager.clearFinished());
        }
    }

    if (pathname.startsWith('/api/downloads/')) {
        const rest = pathname.slice('/api/downloads/'.length);
        const slashIdx = rest.indexOf('/');
        const id = decodeURIComponent(slashIdx === -1 ? rest : rest.slice(0, slashIdx));
        const action = slashIdx === -1 ? '' : rest.slice(slashIdx + 1);
        if (id && !action && req.method === 'DELETE') {
            const deleteFile = parsedUrl.searchParams.get('deleteFile') === '1';
            const result = downloadManager.deleteDownload(id, { deleteFile });
            if (!result) return sendJson(res, 404, { error: '下载记录不存在' });
            return sendJson(res, 200, result);
        }
        if (id && action === 'cancel' && req.method === 'POST') {
            const item = downloadManager.cancelDownload(id);
            if (!item) return sendJson(res, 404, { error: '下载记录不存在' });
            return sendJson(res, 200, item);
        }
        if (id && action === 'retry' && req.method === 'POST') {
            const result = downloadManager.retryDownload(id);
            if (result.error) return sendJson(res, result.statusCode || 400, { error: result.error });
            return sendJson(res, 200, result.item);
        }
        if (id && action === 'file' && (req.method === 'GET' || req.method === 'HEAD')) {
            return downloadManager.serveFile(id, req, res);
        }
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

    if (pathname === '/api/bookmarks/import' && req.method === 'POST') {
        const data = await parseBody(req, 3 * 1024 * 1024);
        const rawItems = Array.isArray(data?.items) ? data.items : null;
        if (!rawItems) return sendJson(res, 400, { error: 'items must be an array' });
        if (rawItems.length > 500) return sendJson(res, 400, { error: '单次最多导入 500 条书签' });
        const mode = data?.mode === 'replace' ? 'replace' : 'merge';
        const existing = mode === 'replace' ? [] : readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS);
        const seenUrls = new Set(existing.map((b) => String(b.url || '').trim().toLowerCase()));
        const palette = ['#165DFF', '#0FC6C2', '#FB7299', '#10A37F', '#4796E3', '#7B61FF', '#F59E0B'];
        let imported = 0;
        let skipped = 0;
        const now = Date.now();
        for (let i = 0; i < rawItems.length; i++) {
            const raw = rawItems[i];
            if (!raw || typeof raw !== 'object') { skipped++; continue; }
            const rawUrl = String(raw.url || '').trim();
            let parsed;
            try {
                parsed = new URL(rawUrl);
            } catch {
                skipped++;
                continue;
            }
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
                skipped++;
                continue;
            }
            const normalizedUrl = parsed.toString();
            const key = normalizedUrl.toLowerCase();
            if (seenUrls.has(key)) {
                skipped++;
                continue;
            }
            seenUrls.add(key);
            const title = String(raw.title || parsed.hostname || '未命名网页').trim().slice(0, 40) || parsed.hostname;
            const category = String(raw.category || '导入书签').trim().slice(0, 20) || '导入书签';
            const color = typeof raw.color === 'string' && /^#[0-9a-f]{6}$/i.test(raw.color)
                ? raw.color
                : palette[(existing.length + i) % palette.length];
            existing.push({
                id: `bm-${now}-${i}`,
                title,
                url: normalizedUrl,
                category,
                color
            });
            imported++;
        }
        writeJson(BOOKMARKS_FILE, existing);
        return sendJson(res, 200, { ok: true, imported, skipped, total: existing.length, bookmarks: existing });
    }

    if (pathname === '/api/wallpaper/bing' && req.method === 'GET') {
        try {
            const idx = parsedUrl.searchParams.get('idx') || '0';
            const cached = await getBingDailyWallpaper(false, idx);
            const tag = encodeURIComponent(cached.meta.startdate || 'today');
            return sendJson(res, 200, {
                ok: true,
                index: cached.index,
                count: cached.count,
                title: cached.meta.title,
                copyright: cached.meta.copyright,
                startdate: cached.meta.startdate,
                imageUrl: `/api/wallpaper/bing/image?idx=${cached.index}&d=${tag}`
            });
        } catch (err) {
            return sendJson(res, 502, { error: `获取必应每日壁纸失败：${err.message}` });
        }
    }

    if (pathname === '/api/wallpaper/bing/image' && req.method === 'GET') {
        try {
            const idx = parsedUrl.searchParams.get('idx') || '0';
            const cached = await getBingDailyWallpaper(true, idx);
            res.writeHead(200, {
                'Content-Type': cached.imageType || 'image/jpeg',
                'Cache-Control': 'private, max-age=21600',
                'Cross-Origin-Resource-Policy': 'same-origin'
            });
            return res.end(cached.imageBuf);
        } catch (err) {
            return sendJson(res, 502, { error: `加载必应壁纸图片失败：${err.message}` });
        }
    }

    if (pathname.startsWith('/api/bookmarks/') && req.method === 'PUT') {
        const id = decodeURIComponent(pathname.slice('/api/bookmarks/'.length));
        const data = await parseBody(req);
        const list = readJson(BOOKMARKS_FILE, DEFAULT_BOOKMARKS);
        const idx = list.findIndex((b) => b.id === id);
        if (idx === -1) return sendJson(res, 404, { error: 'Bookmark not found' });
        const rawUrl = String(data.url || '').trim();
        let parsed;
        try {
            parsed = new URL(rawUrl);
        } catch {
            return sendJson(res, 400, { error: 'URL 格式无效' });
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return sendJson(res, 400, { error: '仅支持 http:// 或 https:// 网址' });
        }
        const existing = list[idx];
        const updated = {
            ...existing,
            title: String(data.title || existing.title || '未命名网页').trim().slice(0, 40) || '未命名网页',
            url: parsed.toString(),
            category: String(data.category || existing.category || '常用网站').trim().slice(0, 20) || '常用网站',
            color: typeof data.color === 'string' && /^#[0-9a-f]{6}$/i.test(data.color)
                ? data.color
                : (typeof existing.color === 'string' && /^#[0-9a-f]{6}$/i.test(existing.color) ? existing.color : '#165DFF')
        };
        list[idx] = updated;
        writeJson(BOOKMARKS_FILE, list);
        return sendJson(res, 200, updated);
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
            const patch = await parseBody(req, 3 * 1024 * 1024);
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
            const hasCustomEnginesPatch = Object.prototype.hasOwnProperty.call(patch, 'customSearchEngines');
            if (hasCustomEnginesPatch) {
                const checkedEngines = normalizeCustomSearchEngines(patch.customSearchEngines);
                if (!checkedEngines.ok) {
                    return sendJson(res, 400, { error: checkedEngines.error });
                }
                patch.customSearchEngines = checkedEngines.engines;
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'restoreSession') && typeof patch.restoreSession !== 'boolean') {
                return sendJson(res, 400, { error: 'restoreSession must be a boolean' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'homepageMode') && !VALID_HOMEPAGE_MODES.has(patch.homepageMode)) {
                return sendJson(res, 400, { error: 'homepageMode must be dashboard or custom' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'homepageUrl')) {
                if (typeof patch.homepageUrl !== 'string' || patch.homepageUrl.length > 512) {
                    return sendJson(res, 400, { error: '自定义首页网址格式无效或过长' });
                }
                const trimmedHome = patch.homepageUrl.trim();
                if (trimmedHome) {
                    let parsedHome;
                    try {
                        parsedHome = new URL(/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmedHome) ? trimmedHome : `https://${trimmedHome}`);
                    } catch {
                        return sendJson(res, 400, { error: '自定义首页网址格式无效' });
                    }
                    if (parsedHome.protocol !== 'http:' && parsedHome.protocol !== 'https:') {
                        return sendJson(res, 400, { error: '自定义首页仅支持 http:// 或 https:// 网址' });
                    }
                    patch.homepageUrl = parsedHome.toString();
                } else {
                    patch.homepageUrl = '';
                }
            }
            for (const boolKey of ['showHeroClock', 'showHeroSearch', 'showHeroBookmarks']) {
                if (Object.prototype.hasOwnProperty.call(patch, boolKey) && typeof patch[boolKey] !== 'boolean') {
                    return sendJson(res, 400, { error: `${boolKey} must be a boolean` });
                }
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'wallpaperMode') && !VALID_WALLPAPER_MODES.has(patch.wallpaperMode)) {
                return sendJson(res, 400, { error: 'wallpaperMode must be default, color or image' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'wallpaperColor')) {
                if (typeof patch.wallpaperColor !== 'string' || !/^#[0-9a-f]{6}$/i.test(patch.wallpaperColor)) {
                    return sendJson(res, 400, { error: 'wallpaperColor must be a six-digit hex color' });
                }
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'wallpaperImage')) {
                const checkedImg = validateWallpaperImage(patch.wallpaperImage);
                if (!checkedImg.ok) {
                    return sendJson(res, 400, { error: checkedImg.error });
                }
                patch.wallpaperImage = checkedImg.value;
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'wallpaperBlur')) {
                const blur = Number(patch.wallpaperBlur);
                if (!Number.isFinite(blur) || blur < 0 || blur > 24) {
                    return sendJson(res, 400, { error: 'wallpaperBlur must be between 0 and 24' });
                }
                patch.wallpaperBlur = Math.round(blur);
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'userAgentMode') && !VALID_UA_MODES.has(patch.userAgentMode)) {
                return sendJson(res, 400, { error: 'userAgentMode is invalid' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'customUserAgent')) {
                if (typeof patch.customUserAgent !== 'string' || patch.customUserAgent.length > 512) {
                    return sendJson(res, 400, { error: 'customUserAgent must be a string up to 512 chars' });
                }
                patch.customUserAgent = patch.customUserAgent.replace(/[\r\n]+/g, ' ').trim();
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'downloadMode')) {
                if (!VALID_DOWNLOAD_MODES.has(patch.downloadMode)) {
                    return sendJson(res, 400, { error: 'downloadMode must be nas or browser' });
                }
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'tabLayout') && !VALID_TAB_LAYOUTS.has(patch.tabLayout)) {
                return sendJson(res, 400, { error: 'tabLayout must be horizontal or vertical' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'verticalTabsCollapsed') && typeof patch.verticalTabsCollapsed !== 'boolean') {
                return sendJson(res, 400, { error: 'verticalTabsCollapsed must be a boolean' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'preferredKernel') && !VALID_PREFERRED_KERNELS.has(patch.preferredKernel)) {
                return sendJson(res, 400, { error: 'preferredKernel must be scramjet or lite' });
            }
            if (Object.prototype.hasOwnProperty.call(patch, 'downloadTargetId')) {
                if (typeof patch.downloadTargetId !== 'string' || !downloadManager.isValidTargetId(patch.downloadTargetId)) {
                    return sendJson(res, 400, { error: '指定的下载目录不在飞牛授权目录范围内' });
                }
                patch.downloadTargetId = patch.downloadTargetId.trim();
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
            const validEngines = Array.isArray(updated.customSearchEngines) ? updated.customSearchEngines : [];
            if (
                typeof updated.searchEngine !== 'string' ||
                (!BUILTIN_SEARCH_ENGINES.has(updated.searchEngine) && !validEngines.some((e) => e.id === updated.searchEngine))
            ) {
                updated.searchEngine = 'bing';
            }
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
            activeUserAgent = resolveEffectiveUserAgent(updated);
            activeDownloadMode = VALID_DOWNLOAD_MODES.has(updated.downloadMode) ? updated.downloadMode : 'nas';
            activeDownloadTargetId = downloadManager.isValidTargetId(updated.downloadTargetId)
                ? updated.downloadTargetId
                : 'default';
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
            {
                key: tlsMaterials.keyPem,
                cert: tlsMaterials.certPem,
                SNICallback: tlsMaterials.SNICallback
            },
            requestHandler
        );
        if (typeof tlsManager.attachHttpsServer === 'function') tlsManager.attachHttpsServer(httpsServer);
        if (typeof tlsManager.startAutoRefresh === 'function') tlsManager.startAutoRefresh();
        acmeManager.startAutoRenewScheduler();
        httpsServer.on('upgrade', upgradeHandler);
        httpsServer.on('error', (err) => {
            tlsManager.httpsStatus.enabled = false;
            console.log(`[fn-browser] HTTPS 监听异常，HTTPS 入口不可用（${err.message}）`);
        });
        httpsServer.listen(HTTPS_PORT, HOST, () => {
            tlsManager.httpsStatus.enabled = true;
            const modeLabels = {
                acme: 'ACME 自动证书',
                custom: '自定义外部证书',
                fnos: '飞牛系统证书',
                env: '环境变量指定证书',
                ca: '根证书下载: /aurora-ca.crt'
            };
            const certHint = modeLabels[tlsManager.httpsStatus.mode] || modeLabels.ca;
            console.log(`[fn-browser] HTTPS 入口已启动: https://${HOST}:${HTTPS_PORT}（${certHint}）`);
        });
    }
} catch (err) {
    console.log(`[fn-browser] HTTPS 初始化失败，继续仅提供 HTTP（${err.message}）`);
}
