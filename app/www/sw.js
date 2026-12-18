// 极光 Aurora · Scramjet 服务工作线程
// controller.sw.js 提供 $scramjetController.shouldRoute / route：
// 命中 Scramjet 标签页前缀的请求会被转发给页面侧 Controller 处理，
// 其余请求（外壳、API、轻量代理）一律放行给网络。
importScripts('/controller/controller.sw.js', '/proxy-request-body.js');

const SCRAMJET_PREFIX = '/~/sj/';
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);
const DIRECT_ASSET_HOST_RE = /(?:^|\.)(?:githubusercontent\.com|github\.com|s3\.amazonaws\.com|r2\.cloudflarestorage\.com)$/i;
const DOWNLOADABLE_MIME_RE = /^(?:application\/(?:octet-stream|zip|x-zip-compressed|gzip|x-gzip|x-tar|x-7z-compressed|vnd\.rar|x-rar-compressed|vnd\.android\.package-archive|x-msdownload|x-apple-diskimage|x-iso9660-image|x-debian-package|x-rpm|x-bittorrent))/i;
const MAX_SW_BLOB_INGEST_BYTES = 16 * 1024 * 1024;
let auroraDownloadConfig = { mode: 'nas', targetId: 'default', token: '' };

function decodeScramjetSourceUrl(rawUrl) {
    if (!rawUrl) return '';
    try {
        const u = new URL(rawUrl, self.location.origin);
        if (!u.pathname.startsWith(SCRAMJET_PREFIX)) return '';
        const rawRest = u.pathname.slice(SCRAMJET_PREFIX.length) + (u.search || '');
        // Scramjet controller prefixes URLs as /~/sj/<controllerId>/<frameId>/<targetUrl>
        const match = rawRest.match(/(?:^|\/)(https?(?::\/\/|%3A%2F%2F)[\s\S]*)$/i);
        if (!match) return '';
        const target = match[1];
        let decoded = target;
        if (/^https?%3A/i.test(target)) {
            const qIdx = target.indexOf('?');
            if (qIdx >= 0) {
                const decodedPath = decodeURIComponent(target.slice(0, qIdx));
                decoded = decodedPath.includes('?') ? decodedPath : decodedPath + target.slice(qIdx);
            } else {
                decoded = decodeURIComponent(target);
            }
        }
        if (/^https?:\/\//i.test(decoded)) return decoded;
    } catch {}
    return '';
}

function isDirectAssetUrl(urlStr) {
    if (!urlStr) return false;
    try {
        const parsed = new URL(urlStr);
        return DIRECT_ASSET_HOST_RE.test(parsed.hostname);
    } catch {
        return false;
    }
}

function shouldInterceptDownloadResponse(response, destination) {
    if (auroraDownloadConfig.mode !== 'nas') return false;
    if (!response || response.status < 200 || response.status >= 300 || !response.headers) return false;
    if (destination !== 'iframe' && destination !== 'document') return false;
    const cd = response.headers.get('content-disposition') || '';
    if (/^\s*attachment\b/i.test(cd)) return true;
    const ct = (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    return DOWNLOADABLE_MIME_RE.test(ct);
}

function extractDispositionFilename(headerValue) {
    if (!headerValue) return '';
    const ext = headerValue.match(/filename\*\s*=\s*(?:UTF-8|utf-8)?''([^;]+)/i);
    if (ext && ext[1]) {
        const raw = ext[1].trim().replace(/^["']|["']$/g, '');
        try { return decodeURIComponent(raw); } catch { return raw; }
    }
    const quoted = headerValue.match(/filename\s*=\s*"([^"]+)"/i);
    if (quoted && quoted[1]) return quoted[1].trim();
    const bare = headerValue.match(/filename\s*=\s*([^;]+)/i);
    if (bare && bare[1]) return bare[1].trim().replace(/^["']|["']$/g, '');
    return '';
}

async function ingestScramjetAttachment(response, requestUrl) {
    const cd = response.headers.get('content-disposition') || '';
    const filename = extractDispositionFilename(cd);
    const sourceUrl = decodeScramjetSourceUrl(requestUrl);
    const mimeType = (response.headers.get('content-type') || '').split(';')[0].trim();
    const totalBytes = parseInt(response.headers.get('content-length') || '0', 10) || 0;
    const authHeaders = {};
    if (auroraDownloadConfig.token) authHeaders['X-Aurora-Token'] = auroraDownloadConfig.token;

    try {
        const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
        for (const win of windows) {
            if (!isProxiedUrl(win.url)) {
                win.postMessage({ type: 'aurora-download-intercepted', filename, sourceUrl });
            }
        }
    } catch {}

    // Large files or direct CDN/GitHub release assets: hand off directly to NAS backend
    // (full NAS bandwidth, real-time SSE progress, avoids Chromium HTTP/1.1 duplex fetch error).
    if (sourceUrl && (totalBytes > MAX_SW_BLOB_INGEST_BYTES || isDirectAssetUrl(sourceUrl))) {
        try {
            if (response.body && typeof response.body.cancel === 'function') {
                await response.body.cancel();
            }
        } catch {}
        try {
            const resp = await fetch('/api/downloads', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', ...authHeaders },
                body: JSON.stringify({
                    url: sourceUrl,
                    filename,
                    targetId: auroraDownloadConfig.targetId || 'default'
                })
            });
            if (resp && resp.ok) return;
        } catch {}
        return;
    }

    // Small authenticated attachments (e.g. OpenWrt config backup): read via blob()
    // which is 100% HTTP/1.1 compatible across Chrome, Edge, Safari, and Firefox.
    const params = new URLSearchParams();
    if (filename) params.set('filename', filename);
    if (sourceUrl) params.set('url', sourceUrl);
    if (auroraDownloadConfig.targetId) params.set('targetId', auroraDownloadConfig.targetId);
    if (mimeType) params.set('mimeType', mimeType);
    if (totalBytes > 0) params.set('totalBytes', String(totalBytes));
    const ingestUrl = `/api/downloads/ingest?${params.toString()}`;

    try {
        const blob = await response.blob();
        await fetch(ingestUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/octet-stream', ...authHeaders },
            body: blob
        });
    } catch {}
}
const BLOCKING_RESPONSE_HEADERS = [
    'x-frame-options',
    'content-security-policy',
    'content-security-policy-report-only',
    'cross-origin-resource-policy',
    'cross-origin-embedder-policy-report-only',
    'cross-origin-opener-policy-report-only',
    'document-policy',
    'document-policy-report-only',
    'document-isolation-policy',
    'document-isolation-policy-report-only',
    'integrity-policy',
    'integrity-policy-report-only',
    'origin-agent-cluster',
    'supports-loading-mode',
    'permissions-policy',
    'permissions-policy-report-only',
    'accept-ch',
    'critical-ch'
];

function isProxiedUrl(rawUrl) {
    if (!rawUrl) return false;
    try {
        return new URL(rawUrl, self.location.origin).pathname.startsWith(SCRAMJET_PREFIX);
    } catch {
        return false;
    }
}

// 清理 scramjet@2.1.0 尚未剥离的现代浏览器安全响应头（如 Gemini 等 Google 站点下发的
// Document-Policy / Document-Isolation-Policy / Integrity-Policy），并补齐与极光外壳
// 一致的 COEP/CORP 响应头，避免 Chromium 137+ 将代理页面或 500 错误拦成 ERR_BLOCKED_BY_RESPONSE。
function sanitizeProxyResponse(response, destination) {
    if (!response || response.type === 'error' || response.status < 200 || response.status > 599) {
        return response;
    }
    if (typeof Headers !== 'function' || typeof Response !== 'function') {
        return response;
    }
    const headers = new Headers(response.headers);
    for (const name of BLOCKING_RESPONSE_HEADERS) {
        headers.delete(name);
    }
    headers.set('Cross-Origin-Resource-Policy', 'same-origin');
    if (destination === 'iframe') {
        headers.delete('cross-origin-opener-policy');
    }
    if (
        destination === 'iframe' ||
        destination === 'document' ||
        destination === 'worker' ||
        destination === 'sharedworker'
    ) {
        headers.set('Cross-Origin-Embedder-Policy', 'credentialless');
    }
    const body = NULL_BODY_STATUSES.has(response.status) ? null : response.body;
    return new Response(body, {
        status: response.status,
        statusText: response.statusText,
        headers
    });
}

async function routeProxyRequest(event) {
    const req = event.request;
    const method = (req.method || 'GET').toUpperCase();
    const needsBodyBuffer = method !== 'GET' && method !== 'HEAD' && Boolean(req.body);

    // 极光外壳页发出的 iframe 顶层导航（如地址栏输入、书签点击、刷新）不应把宿主 NAS
    // 地址当作来源站点传给 scramjet@2.1.0，否则会被误判跨站而拦截 OpenWrt 等站点的
    // SameSite=strict 会话 Cookie。
    let nextClientId = event.clientId;
    let nextReferrer = req.referrer;
    let modified = false;

    if (event.clientId && (req.destination === 'iframe' || req.destination === 'document')) {
        try {
            const client = await self.clients.get(event.clientId);
            if (client && !isProxiedUrl(client.url)) {
                nextClientId = '';
                modified = true;
            }
        } catch {}
    }

    if (nextReferrer && !isProxiedUrl(nextReferrer)) {
        try {
            if (new URL(nextReferrer).origin === self.location.origin) {
                nextReferrer = '';
                modified = true;
            }
        } catch {}
    }

    // 复刻 Scramjet 上游 PR #132 修复：将带请求体的非 GET/HEAD 请求先读为 ArrayBuffer，
    // 1) 避免 Safari/WebKit 等浏览器经 MessagePort 传输 ReadableStream 失败；
    // 2) 让 Epoxy 拿到定长字节并发送标准 Content-Length（而非 Transfer-Encoding: chunked），
    //    修复 OpenWrt LuCI CGI 等依赖 CONTENT_LENGTH 的路由器/设备后台无法登录的问题。
    let nextBody = req.body;
    if (needsBodyBuffer) {
        try {
            nextBody = await bufferProxyRequestBody(req.body);
        } catch (error) {
            if (error && error.code === 'REQUEST_BODY_TOO_LARGE') {
                return sanitizeProxyResponse(new Response(error.message, {
                    status: 413,
                    headers: { 'Content-Type': 'text/plain; charset=utf-8' }
                }), req.destination);
            }
            throw error;
        }
        modified = true;
    }

    const routedResponse = !modified
        ? await $scramjetController.route(event)
        : await $scramjetController.route({
            clientId: nextClientId,
            resultingClientId: event.resultingClientId,
            request: {
                url: req.url,
                referrer: nextReferrer,
                destination: req.destination,
                mode: req.mode,
                method: req.method,
                cache: req.cache,
                headers: req.headers,
                body: nextBody
            }
        });

    if (shouldInterceptDownloadResponse(routedResponse, req.destination)) {
        const uploadTask = ingestScramjetAttachment(routedResponse, req.url);
        if (typeof event.waitUntil === 'function') event.waitUntil(uploadTask);
        return new Response(null, { status: 204 });
    }

    return sanitizeProxyResponse(routedResponse, req.destination);
}

self.addEventListener('install', () => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
    const data = event && event.data;
    if (!data || data.type !== 'aurora-download-config') return;
    if (data.mode === 'nas' || data.mode === 'browser') auroraDownloadConfig.mode = data.mode;
    if (typeof data.targetId === 'string' && data.targetId.trim()) auroraDownloadConfig.targetId = data.targetId.trim();
    if (typeof data.token === 'string') auroraDownloadConfig.token = data.token;
});

self.addEventListener('fetch', (event) => {
    if ($scramjetController.shouldRoute(event)) {
        event.respondWith(routeProxyRequest(event));
    }
});
