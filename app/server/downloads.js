'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const { URL } = require('url');
const { readJson, writeJson } = require('./storage');
const { isNonPublicAddress, resolveTargetAddresses } = require('./network-policy');

const MAX_RECORDS = 200;
const MAX_CONCURRENT = 4;
const MAX_REDIRECTS = 10;
const DEFAULT_TIMEOUT_MS = 30000;
const DNS_TIMEOUT_MS = 8000;
const PROGRESS_BROADCAST_MS = 350;
const PROGRESS_PERSIST_MS = 2500;
const RESERVED_WIN_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

const MIME_EXT_MAP = {
    'application/pdf': '.pdf',
    'application/zip': '.zip',
    'application/x-zip-compressed': '.zip',
    'application/gzip': '.gz',
    'application/x-gzip': '.gz',
    'application/x-tar': '.tar',
    'application/x-7z-compressed': '.7z',
    'application/vnd.rar': '.rar',
    'application/x-rar-compressed': '.rar',
    'application/vnd.android.package-archive': '.apk',
    'application/x-apple-diskimage': '.dmg',
    'application/x-iso9660-image': '.iso',
    'application/x-msdownload': '.exe',
    'application/json': '.json',
    'text/plain': '.txt',
    'text/csv': '.csv',
    'text/markdown': '.md',
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/webp': '.webp',
    'image/gif': '.gif',
    'image/svg+xml': '.svg',
    'video/mp4': '.mp4',
    'video/webm': '.webm',
    'video/x-matroska': '.mkv',
    'audio/mpeg': '.mp3',
    'audio/mp4': '.m4a',
    'audio/flac': '.flac',
    'audio/ogg': '.ogg'
};

function parseEnvPathList(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return [];
    // POSIX/fnOS uses ':' while Windows tests/dev use ';'.
    const delimiter = process.platform === 'win32'
        ? (raw.includes(';') ? ';' : (!raw.includes('\\') && !/^[a-zA-Z]:/.test(raw) && raw.includes(':') ? ':' : ';'))
        : ':';
    const seen = new Set();
    const out = [];
    for (const entry of raw.split(delimiter)) {
        const trimmed = entry.trim();
        if (!trimmed) continue;
        const resolved = path.resolve(trimmed);
        const key = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(resolved);
    }
    return out;
}

function stableTargetId(prefix, targetPath) {
    const hash = crypto.createHash('sha256').update(targetPath).digest('hex').slice(0, 10);
    return `${prefix}-${hash}`;
}

function checkDirStatus(dirPath) {
    try {
        const st = fs.statSync(dirPath);
        if (!st.isDirectory()) return { exists: false, writable: false };
        try {
            fs.accessSync(dirPath, fs.constants.W_OK | fs.constants.R_OK);
            return { exists: true, writable: true };
        } catch {
            return { exists: true, writable: false };
        }
    } catch {
        // Not created yet: check if nearest existing ancestor is writable.
        let cursor = path.dirname(dirPath);
        for (let i = 0; i < 6 && cursor && cursor !== path.dirname(cursor); i++) {
            try {
                const st = fs.statSync(cursor);
                if (st.isDirectory()) {
                    fs.accessSync(cursor, fs.constants.W_OK);
                    return { exists: false, writable: true };
                }
            } catch {}
            cursor = path.dirname(cursor);
        }
        return { exists: false, writable: false };
    }
}

function parseContentDispositionFilename(headerValue) {
    if (typeof headerValue !== 'string' || !headerValue.trim()) return '';
    // RFC 5987: filename*=UTF-8''encoded-name
    const extMatch = headerValue.match(/filename\*\s*=\s*(?:UTF-8|utf-8)?''([^;]+)/i);
    if (extMatch && extMatch[1]) {
        const raw = extMatch[1].trim().replace(/^["']|["']$/g, '');
        try {
            return decodeURIComponent(raw);
        } catch {
            return raw;
        }
    }
    const quotedMatch = headerValue.match(/filename\s*=\s*"([^"]+)"/i);
    if (quotedMatch && quotedMatch[1]) {
        return quotedMatch[1].trim();
    }
    const bareMatch = headerValue.match(/filename\s*=\s*([^;]+)/i);
    if (bareMatch && bareMatch[1]) {
        return bareMatch[1].trim().replace(/^["']|["']$/g, '');
    }
    return '';
}

function isAttachmentDisposition(headerValue) {
    if (typeof headerValue !== 'string') return false;
    return /^\s*attachment\b/i.test(headerValue);
}

function extractFilenameFromUrl(urlStr) {
    try {
        const parsed = new URL(urlStr);
        const segments = parsed.pathname.split('/').filter(Boolean);
        if (!segments.length) return '';
        const last = segments[segments.length - 1];
        try {
            return decodeURIComponent(last);
        } catch {
            return last;
        }
    } catch {
        return '';
    }
}

function extensionFromMime(mimeType) {
    const clean = String(mimeType || '').split(';')[0].trim().toLowerCase();
    return MIME_EXT_MAP[clean] || '';
}

function sanitizeFilename(rawName, mimeType = '') {
    let base = String(rawName || '').trim();
    base = base.replace(/\\/g, '/');
    if (base.includes('/')) {
        base = base.split('/').filter(Boolean).pop() || '';
    }
    base = base
        .replace(/[\x00-\x1f\x7f]/g, '')
        .replace(/[<>:"/\\|?*]/g, '_')
        .replace(/\s+/g, ' ')
        .trim()
        .replace(/^\.+/, '')
        .replace(/\.+$/, '')
        .trim();

    if (!base || base === '.' || base === '..' || RESERVED_WIN_NAMES.test(base)) {
        const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 15);
        const ext = extensionFromMime(mimeType);
        return `download-${stamp}${ext}`;
    }

    if (base.length > 160) {
        const ext = path.extname(base);
        const safeExt = ext.length <= 16 ? ext : '';
        const stem = base.slice(0, 160 - safeExt.length).trim() || 'download';
        base = stem + safeExt;
    }

    if (!path.extname(base)) {
        const ext = extensionFromMime(mimeType);
        if (ext) base += ext;
    }
    return base;
}

function encodeContentDispositionHeader(filename) {
    const clean = sanitizeFilename(filename);
    const asciiFallback = clean.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_') || 'download';
    const encoded = encodeURIComponent(clean).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

function isPathInsideRoot(candidatePath, rootPath) {
    if (!candidatePath || !rootPath) return false;
    try {
        const resolvedRoot = fs.existsSync(rootPath) ? fs.realpathSync(rootPath) : path.resolve(rootPath);
        let resolvedCandidate;
        if (fs.existsSync(candidatePath)) {
            resolvedCandidate = fs.realpathSync(candidatePath);
        } else {
            const parentDir = path.dirname(candidatePath);
            const resolvedParent = fs.existsSync(parentDir) ? fs.realpathSync(parentDir) : path.resolve(parentDir);
            resolvedCandidate = path.join(resolvedParent, path.basename(candidatePath));
        }
        const rel = path.relative(resolvedRoot, resolvedCandidate);
        return Boolean(rel) && !rel.startsWith('..') && !path.isAbsolute(rel);
    } catch {
        return false;
    }
}

function createDownloadManager({
    dataDir,
    env = process.env,
    getAllowPrivateNetworkProxy = () => false,
    getUserAgent = () => '',
    getActiveTargetId = () => 'default',
    resolveTarget = resolveTargetAddresses,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    dnsTimeoutMs = DNS_TIMEOUT_MS
}) {
    const recordsFile = path.join(dataDir, 'downloads.json');
    const activeControllers = new Map(); // id -> { cancel: fn, reservedPath: string }
    const queuedIds = [];
    const sseClients = new Set();
    let activeCount = 0;

    let records = loadInitialRecords();

    function loadInitialRecords() {
        if (!fs.existsSync(recordsFile)) return [];
        const loaded = readJson(recordsFile, []);
        if (!Array.isArray(loaded)) return [];
        let changed = false;
        const normalized = loaded
            .filter((item) => item && typeof item === 'object' && typeof item.id === 'string')
            .slice(0, MAX_RECORDS)
            .map((item) => {
                if (item.status === 'downloading' || item.status === 'queued') {
                    changed = true;
                    return {
                        ...item,
                        status: 'failed',
                        speedBytesPerSec: 0,
                        error: '服务重启，下载已中断，可点击重试',
                        updatedAt: new Date().toISOString()
                    };
                }
                return { ...item, speedBytesPerSec: 0 };
            });
        if (changed) {
            try {
                writeJson(recordsFile, normalized);
            } catch {}
        }
        return normalized;
    }

    function persistRecords() {
        try {
            if (records.length > MAX_RECORDS) {
                records = records.slice(0, MAX_RECORDS);
            }
            writeJson(recordsFile, records);
        } catch (err) {
            console.error('[fn-browser] Failed to persist downloads.json:', err.message);
        }
    }

    function listTargets() {
        const targets = [];
        const seenPaths = new Set();
        const addTarget = (entry) => {
            const key = process.platform === 'win32' ? entry.path.toLowerCase() : entry.path;
            if (seenPaths.has(key)) return;
            seenPaths.add(key);
            const st = checkDirStatus(entry.path);
            targets.push({ ...entry, exists: st.exists, writable: st.writable });
        };

        const explicitDir = typeof env.DOWNLOAD_DIR === 'string' ? env.DOWNLOAD_DIR.trim() : '';
        const sharePaths = parseEnvPathList(env.TRIM_DATA_SHARE_PATHS || '');
        const accessiblePaths = parseEnvPathList(env.TRIM_DATA_ACCESSIBLE_PATHS || '');

        if (explicitDir) {
            const resolved = path.resolve(explicitDir);
            addTarget({
                id: 'default',
                label: `默认下载目录 (${path.basename(resolved) || resolved})`,
                path: resolved,
                source: 'env',
                isDefault: true
            });
        } else if (sharePaths.length > 0) {
            sharePaths.forEach((sharePath, idx) => {
                const isFirst = idx === 0;
                const folderName = path.basename(sharePath) || 'downloads';
                addTarget({
                    id: isFirst ? 'default' : `share-${idx}`,
                    label: isFirst ? `飞牛共享目录 (aurora/${folderName})` : `飞牛共享目录 (${folderName})`,
                    path: sharePath,
                    source: 'share',
                    isDefault: isFirst
                });
            });
        } else {
            addTarget({
                id: 'default',
                label: '默认下载目录 (本地数据目录)',
                path: path.join(dataDir, 'downloads'),
                source: 'local',
                isDefault: true
            });
        }

        // Add user-authorized fnOS accessible directories (TRIM_DATA_ACCESSIBLE_PATHS).
        const baseNameCounts = new Map();
        for (const p of accessiblePaths) {
            const name = path.basename(p) || p;
            baseNameCounts.set(name, (baseNameCounts.get(name) || 0) + 1);
        }
        for (const accPath of accessiblePaths) {
            const base = path.basename(accPath) || accPath;
            const parent = path.basename(path.dirname(accPath));
            const displayLabel = (baseNameCounts.get(base) || 0) > 1 && parent
                ? `飞牛授权目录 (${parent}/${base})`
                : `飞牛授权目录 (${base})`;
            addTarget({
                id: stableTargetId('acc', accPath),
                label: displayLabel,
                path: accPath,
                source: 'accessible',
                isDefault: false
            });
        }

        return targets;
    }

    function isFnosManaged() {
        return Boolean(
            parseEnvPathList(env.TRIM_DATA_SHARE_PATHS || '').length ||
            parseEnvPathList(env.TRIM_DATA_ACCESSIBLE_PATHS || '').length
        );
    }

    function resolveTargetById(requestedId) {
        const targets = listTargets();
        const preferred = typeof requestedId === 'string' && requestedId.trim()
            ? requestedId.trim()
            : (typeof getActiveTargetId === 'function' ? String(getActiveTargetId() || 'default') : 'default');
        const matched = targets.find((t) => t.id === preferred);
        if (matched) return matched;
        return targets[0];
    }

    function isValidTargetId(targetId) {
        if (typeof targetId !== 'string' || !targetId.trim()) return false;
        return listTargets().some((t) => t.id === targetId.trim());
    }

    function isPathAuthorized(filePath) {
        if (!filePath) return false;
        const targets = listTargets();
        return targets.some((t) => isPathInsideRoot(filePath, t.path));
    }

    function allocateUniqueFilePath(dirPath, rawFilename, mimeType = '') {
        fs.mkdirSync(dirPath, { recursive: true });
        const safeName = sanitizeFilename(rawFilename, mimeType);
        const ext = path.extname(safeName);
        const stem = ext ? safeName.slice(0, -ext.length) : safeName;
        const inFlightPaths = new Set();
        for (const ctrl of activeControllers.values()) {
            if (ctrl.reservedPath) inFlightPaths.add(ctrl.reservedPath.toLowerCase());
        }

        for (let i = 0; i < 1000; i++) {
            const candidateName = i === 0 ? safeName : `${stem} (${i})${ext}`;
            const candidatePath = path.join(dirPath, candidateName);
            if (!isPathInsideRoot(candidatePath, dirPath)) continue;
            if (!fs.existsSync(candidatePath) && !inFlightPaths.has(candidatePath.toLowerCase())) {
                return { filename: candidateName, filePath: candidatePath };
            }
        }
        const fallbackName = `${stem}-${Date.now()}${ext}`;
        const fallbackPath = path.join(dirPath, fallbackName);
        return { filename: fallbackName, filePath: fallbackPath };
    }

    function sanitizePublicRecord(rec) {
        const fileExists = rec.status === 'completed' && Boolean(rec.savedPath) && fs.existsSync(rec.savedPath);
        return {
            id: rec.id,
            url: rec.url,
            filename: rec.filename,
            targetId: rec.targetId,
            targetLabel: rec.targetLabel,
            targetPath: rec.targetPath,
            mimeType: rec.mimeType || '',
            totalBytes: rec.totalBytes || 0,
            receivedBytes: rec.receivedBytes || 0,
            speedBytesPerSec: rec.speedBytesPerSec || 0,
            status: rec.status,
            error: rec.error || '',
            source: rec.source || 'nas',
            fileExists,
            createdAt: rec.createdAt,
            updatedAt: rec.updatedAt,
            completedAt: rec.completedAt || null
        };
    }

    function broadcast(eventName, payload) {
        if (!sseClients.size) return;
        const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
        for (const client of [...sseClients]) {
            try {
                if (client.writableEnded || client.destroyed) {
                    sseClients.delete(client);
                    continue;
                }
                client.write(data);
            } catch {
                sseClients.delete(client);
            }
        }
    }

    function attachEventStream(req, res) {
        res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-store',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        });
        res.write(`event: snapshot\ndata: ${JSON.stringify(getSnapshot())}\n\n`);
        sseClients.add(res);
        const heartbeat = setInterval(() => {
            if (res.writableEnded || res.destroyed) {
                clearInterval(heartbeat);
                sseClients.delete(res);
                return;
            }
            try {
                res.write(': ping\n\n');
            } catch {
                clearInterval(heartbeat);
                sseClients.delete(res);
            }
        }, 25000);
        if (typeof heartbeat.unref === 'function') heartbeat.unref();
        const cleanup = () => {
            clearInterval(heartbeat);
            sseClients.delete(res);
        };
        req.on('close', cleanup);
        res.on('close', cleanup);
    }

    function getSnapshot(extra = {}) {
        const targets = listTargets();
        const activeTarget = resolveTargetById();
        return {
            items: records.map(sanitizePublicRecord),
            targets,
            activeTargetId: activeTarget ? activeTarget.id : 'default',
            fnosManaged: isFnosManaged(),
            ...extra
        };
    }

    function findRecord(id) {
        return records.find((r) => r.id === id) || null;
    }

    function safeUnlink(filePath) {
        if (!filePath) return;
        try {
            if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
        } catch {}
    }

    function processQueue() {
        while (activeCount < MAX_CONCURRENT && queuedIds.length > 0) {
            const nextId = queuedIds.shift();
            const rec = findRecord(nextId);
            if (!rec || rec.status !== 'queued') continue;
            executeUrlDownload(rec);
        }
    }

    function resolveUrlWithPolicy(rawUrl) {
        let parsed;
        try {
            parsed = new URL(String(rawUrl || '').trim());
        } catch {
            const err = new Error('下载地址格式无效');
            err.statusCode = 400;
            throw err;
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            const err = new Error('仅支持 http:// 或 https:// 下载地址');
            err.statusCode = 400;
            throw err;
        }
        return parsed;
    }

    async function resolveTargetHost(hostname) {
        let timer;
        try {
            return await Promise.race([
                resolveTarget(hostname, {
                    allowPrivateNetworkProxy: Boolean(
                        typeof getAllowPrivateNetworkProxy === 'function' ? getAllowPrivateNetworkProxy() : getAllowPrivateNetworkProxy
                    )
                }),
                new Promise((_, reject) => {
                    timer = setTimeout(() => reject(Object.assign(new Error('目标域名解析超时'), { code: 'TARGET_DNS_TIMEOUT' })), dnsTimeoutMs);
                })
            ]);
        } finally {
            clearTimeout(timer);
        }
    }

    function startUrlDownload({ url, filename = '', targetId = '' }) {
        const parsed = resolveUrlWithPolicy(url);
        const target = resolveTargetById(targetId);
        if (!target) {
            const err = new Error('未找到可用的下载目录');
            err.statusCode = 400;
            throw err;
        }

        const now = new Date().toISOString();
        const id = `dl-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
        const initialName = sanitizeFilename(filename || extractFilenameFromUrl(parsed.toString()));
        const rec = {
            id,
            url: parsed.toString(),
            requestedFilename: typeof filename === 'string' ? filename.trim() : '',
            filename: initialName,
            targetId: target.id,
            targetLabel: target.label,
            targetPath: target.path,
            savedPath: '',
            mimeType: '',
            totalBytes: 0,
            receivedBytes: 0,
            speedBytesPerSec: 0,
            status: 'queued',
            error: '',
            source: 'nas',
            createdAt: now,
            updatedAt: now,
            completedAt: null
        };
        records.unshift(rec);
        if (records.length > MAX_RECORDS) records = records.slice(0, MAX_RECORDS);
        persistRecords();
        queuedIds.push(rec.id);
        broadcast('update', sanitizePublicRecord(rec));
        processQueue();
        return sanitizePublicRecord(rec);
    }

    function executeUrlDownload(rec) {
        activeCount++;
        let cancelled = false;
        let finished = false;
        let currentReq = null;
        let currentRes = null;
        let writeStream = null;
        let partPath = '';
        let finalPath = '';
        let lastBroadcastAt = 0;
        let lastPersistAt = 0;
        let speedWindowStart = Date.now();
        let speedWindowBytes = 0;

        const ctrl = {
            reservedPath: '',
            cancel() {
                if (finished) return;
                cancelled = true;
                cleanup(true);
                rec.status = 'cancelled';
                rec.speedBytesPerSec = 0;
                rec.error = '已取消下载';
                rec.updatedAt = new Date().toISOString();
                finishLifecycle();
            }
        };
        activeControllers.set(rec.id, ctrl);

        function cleanup(unlinkPart) {
            if (currentReq) {
                try { currentReq.destroy(); } catch {}
                currentReq = null;
            }
            if (currentRes) {
                try { currentRes.destroy(); } catch {}
                currentRes = null;
            }
            if (writeStream) {
                try { writeStream.destroy(); } catch {}
                writeStream = null;
            }
            if (unlinkPart && partPath) {
                safeUnlink(partPath);
            }
        }

        function finishLifecycle() {
            if (finished) return;
            finished = true;
            activeControllers.delete(rec.id);
            activeCount = Math.max(0, activeCount - 1);
            persistRecords();
            broadcast('update', sanitizePublicRecord(rec));
            processQueue();
        }

        function fail(message) {
            if (finished || cancelled) return;
            cleanup(true);
            rec.status = 'failed';
            rec.speedBytesPerSec = 0;
            rec.error = message || '下载失败';
            rec.updatedAt = new Date().toISOString();
            finishLifecycle();
        }

        const runHop = async (hopUrl, redirectsLeft) => {
            if (cancelled || finished) return;
            let parsed;
            try {
                parsed = resolveUrlWithPolicy(hopUrl);
            } catch (err) {
                return fail(err.message);
            }

            let targetResolution;
            try {
                targetResolution = await resolveTargetHost(parsed.hostname);
            } catch (err) {
                if (cancelled || finished) return;
                if (err && err.code === 'PRIVATE_NETWORK_DISABLED') {
                    return fail('局域网目标访问已关闭，请在「设置 → 安全与证书」中开启后重试');
                }
                if (err && err.code === 'TARGET_DNS_TIMEOUT') {
                    return fail('目标域名解析超时');
                }
                return fail('目标域名解析失败');
            }
            if (cancelled || finished) return;

            rec.status = 'downloading';
            rec.error = '';
            rec.updatedAt = new Date().toISOString();
            broadcast('update', sanitizePublicRecord(rec));

            const client = parsed.protocol === 'https:' ? https : http;
            const privateLanOnly = Boolean(
                typeof getAllowPrivateNetworkProxy === 'function' ? getAllowPrivateNetworkProxy() : getAllowPrivateNetworkProxy
            ) && targetResolution.addresses.every((entry) => isNonPublicAddress(entry.address));
            const overrideUa = typeof getUserAgent === 'function' ? String(getUserAgent() || '').trim() : '';
            const headers = {
                'User-Agent': overrideUa || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
                'Accept': '*/*'
            };

            currentReq = client.request(
                {
                    protocol: parsed.protocol,
                    hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
                    port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
                    path: parsed.pathname + parsed.search,
                    method: 'GET',
                    headers,
                    lookup: targetResolution.lookup,
                    rejectUnauthorized: !privateLanOnly,
                    timeout: timeoutMs
                },
                (res) => {
                    currentRes = res;
                    if (cancelled || finished) {
                        res.destroy();
                        return;
                    }
                    const status = res.statusCode || 0;
                    if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
                        res.resume();
                        if (redirectsLeft <= 0) {
                            return fail('重定向次数过多');
                        }
                        let nextUrl;
                        try {
                            nextUrl = new URL(res.headers.location, parsed).toString();
                        } catch {
                            return fail('目标返回了无效的跳转地址');
                        }
                        return runHop(nextUrl, redirectsLeft - 1);
                    }
                    if (status < 200 || status >= 300) {
                        res.resume();
                        return fail(`服务器返回 HTTP ${status}`);
                    }

                    const mimeType = String(res.headers['content-type'] || '').split(';')[0].trim();
                    const totalBytes = parseInt(res.headers['content-length'] || '0', 10) || 0;
                    const cdName = parseContentDispositionFilename(res.headers['content-disposition'] || '');
                    const urlName = extractFilenameFromUrl(parsed.toString());
                    const chosenRaw = rec.requestedFilename || cdName || urlName;

                    let allocated;
                    try {
                        allocated = allocateUniqueFilePath(rec.targetPath, chosenRaw, mimeType);
                        partPath = path.join(rec.targetPath, `.aurora-part-${rec.id}`);
                        if (!isPathInsideRoot(partPath, rec.targetPath) || !isPathInsideRoot(allocated.filePath, rec.targetPath)) {
                            throw new Error('目标路径超出授权目录范围');
                        }
                        finalPath = allocated.filePath;
                        ctrl.reservedPath = finalPath;
                        writeStream = fs.createWriteStream(partPath, { flags: 'wx' });
                    } catch (err) {
                        res.destroy();
                        return fail(`无法写入下载目录：${err.message}`);
                    }

                    rec.filename = allocated.filename;
                    rec.mimeType = mimeType;
                    rec.totalBytes = totalBytes;
                    rec.receivedBytes = 0;
                    rec.updatedAt = new Date().toISOString();
                    broadcast('update', sanitizePublicRecord(rec));

                    writeStream.on('error', (err) => fail(`写入磁盘失败：${err.message}`));
                    res.on('error', (err) => fail(`下载流中断：${err.message}`));
                    res.on('aborted', () => fail('远端提前断开连接'));

                    res.on('data', (chunk) => {
                        if (cancelled || finished) return;
                        rec.receivedBytes += chunk.length;
                        speedWindowBytes += chunk.length;
                        const now = Date.now();
                        const elapsed = now - speedWindowStart;
                        if (elapsed >= 400) {
                            rec.speedBytesPerSec = Math.round((speedWindowBytes * 1000) / elapsed);
                            speedWindowStart = now;
                            speedWindowBytes = 0;
                        }
                        if (now - lastBroadcastAt >= PROGRESS_BROADCAST_MS) {
                            lastBroadcastAt = now;
                            rec.updatedAt = new Date(now).toISOString();
                            broadcast('update', sanitizePublicRecord(rec));
                        }
                        if (now - lastPersistAt >= PROGRESS_PERSIST_MS) {
                            lastPersistAt = now;
                            persistRecords();
                        }
                    });

                    writeStream.on('finish', () => {
                        if (cancelled || finished) return;
                        try {
                            fs.renameSync(partPath, finalPath);
                            partPath = '';
                        } catch (err) {
                            return fail(`保存文件失败：${err.message}`);
                        }
                        const doneAt = new Date().toISOString();
                        rec.savedPath = finalPath;
                        rec.totalBytes = rec.totalBytes || rec.receivedBytes;
                        rec.speedBytesPerSec = 0;
                        rec.status = 'completed';
                        rec.error = '';
                        rec.updatedAt = doneAt;
                        rec.completedAt = doneAt;
                        finishLifecycle();
                    });

                    res.pipe(writeStream);
                }
            );

            currentReq.on('timeout', () => fail('连接超时，请稍后重试'));
            currentReq.on('error', (err) => fail(`连接目标失败：${err.message}`));
            currentReq.end();
        };

        runHop(rec.url, MAX_REDIRECTS).catch((err) => fail(err?.message || '下载启动失败'));
    }

    function ingestStream(inputStream, {
        sourceUrl = '',
        filename = '',
        mimeType = '',
        totalBytes = 0,
        targetId = '',
        source = 'browser-upload'
    } = {}) {
        return new Promise((resolve, reject) => {
            const target = resolveTargetById(targetId);
            if (!target) {
                const err = new Error('未找到可用的下载目录');
                err.statusCode = 400;
                return reject(err);
            }

            const now = new Date().toISOString();
            const id = `dl-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
            const rawName = filename || extractFilenameFromUrl(sourceUrl);
            let allocated;
            let partPath;
            let writeStream;
            try {
                allocated = allocateUniqueFilePath(target.path, rawName, mimeType);
                partPath = path.join(target.path, `.aurora-part-${id}`);
                if (!isPathInsideRoot(partPath, target.path) || !isPathInsideRoot(allocated.filePath, target.path)) {
                    throw new Error('目标路径超出授权目录范围');
                }
                writeStream = fs.createWriteStream(partPath, { flags: 'wx' });
            } catch (err) {
                err.statusCode = 500;
                return reject(err);
            }

            const rec = {
                id,
                url: String(sourceUrl || '').slice(0, 2048),
                requestedFilename: '',
                filename: allocated.filename,
                targetId: target.id,
                targetLabel: target.label,
                targetPath: target.path,
                savedPath: '',
                mimeType: String(mimeType || '').split(';')[0].trim(),
                totalBytes: Number(totalBytes) > 0 ? Number(totalBytes) : 0,
                receivedBytes: 0,
                speedBytesPerSec: 0,
                status: 'downloading',
                error: '',
                source,
                createdAt: now,
                updatedAt: now,
                completedAt: null
            };
            records.unshift(rec);
            if (records.length > MAX_RECORDS) records = records.slice(0, MAX_RECORDS);
            persistRecords();
            broadcast('update', sanitizePublicRecord(rec));

            let settled = false;
            let cancelled = false;
            let lastBroadcastAt = 0;
            let speedWindowStart = Date.now();
            let speedWindowBytes = 0;

            const finalize = (err) => {
                if (settled) return;
                settled = true;
                activeControllers.delete(id);
                persistRecords();
                broadcast('update', sanitizePublicRecord(rec));
                if (err) reject(err);
                else resolve(sanitizePublicRecord(rec));
            };

            activeControllers.set(id, {
                reservedPath: allocated.filePath,
                cancel() {
                    if (settled) return;
                    cancelled = true;
                    try { inputStream.destroy(); } catch {}
                    try { writeStream.destroy(); } catch {}
                    safeUnlink(partPath);
                    rec.status = 'cancelled';
                    rec.speedBytesPerSec = 0;
                    rec.error = '已取消下载';
                    rec.updatedAt = new Date().toISOString();
                    finalize(null);
                }
            });

            const fail = (message) => {
                if (settled || cancelled) return;
                try { writeStream.destroy(); } catch {}
                safeUnlink(partPath);
                rec.status = 'failed';
                rec.speedBytesPerSec = 0;
                rec.error = message;
                rec.updatedAt = new Date().toISOString();
                finalize(new Error(message));
            };

            writeStream.on('error', (err) => fail(`写入磁盘失败：${err.message}`));
            inputStream.on('error', (err) => fail(`接收数据中断：${err.message}`));
            inputStream.on('aborted', () => {
                if (!cancelled) fail('上传流提前中断');
            });

            inputStream.on('data', (chunk) => {
                if (settled || cancelled) return;
                rec.receivedBytes += chunk.length;
                speedWindowBytes += chunk.length;
                const ts = Date.now();
                const elapsed = ts - speedWindowStart;
                if (elapsed >= 400) {
                    rec.speedBytesPerSec = Math.round((speedWindowBytes * 1000) / elapsed);
                    speedWindowStart = ts;
                    speedWindowBytes = 0;
                }
                if (ts - lastBroadcastAt >= PROGRESS_BROADCAST_MS) {
                    lastBroadcastAt = ts;
                    rec.updatedAt = new Date(ts).toISOString();
                    broadcast('update', sanitizePublicRecord(rec));
                }
            });

            writeStream.on('finish', () => {
                if (settled || cancelled) return;
                try {
                    fs.renameSync(partPath, allocated.filePath);
                } catch (err) {
                    return fail(`保存文件失败：${err.message}`);
                }
                const doneAt = new Date().toISOString();
                rec.savedPath = allocated.filePath;
                rec.totalBytes = rec.totalBytes || rec.receivedBytes;
                rec.speedBytesPerSec = 0;
                rec.status = 'completed';
                rec.error = '';
                rec.updatedAt = doneAt;
                rec.completedAt = doneAt;
                finalize(null);
            });

            inputStream.pipe(writeStream);
        });
    }

    function cancelDownload(id) {
        const rec = findRecord(id);
        if (!rec) return null;
        const ctrl = activeControllers.get(id);
        if (ctrl) {
            ctrl.cancel();
            return sanitizePublicRecord(rec);
        }
        const qIdx = queuedIds.indexOf(id);
        if (qIdx >= 0) queuedIds.splice(qIdx, 1);
        if (rec.status === 'queued' || rec.status === 'downloading') {
            rec.status = 'cancelled';
            rec.speedBytesPerSec = 0;
            rec.error = '已取消下载';
            rec.updatedAt = new Date().toISOString();
            persistRecords();
            broadcast('update', sanitizePublicRecord(rec));
        }
        return sanitizePublicRecord(rec);
    }

    function retryDownload(id) {
        const rec = findRecord(id);
        if (!rec) return { error: '下载记录不存在', statusCode: 404 };
        if (rec.status === 'downloading' || rec.status === 'queued') {
            return { error: '任务正在下载中', statusCode: 400 };
        }
        if (!rec.url || !/^https?:\/\//i.test(rec.url)) {
            return { error: '该记录不支持重试（缺少原始下载地址）', statusCode: 400 };
        }
        const target = resolveTargetById(rec.targetId);
        rec.targetId = target.id;
        rec.targetLabel = target.label;
        rec.targetPath = target.path;
        rec.receivedBytes = 0;
        rec.speedBytesPerSec = 0;
        rec.status = 'queued';
        rec.error = '';
        rec.completedAt = null;
        rec.updatedAt = new Date().toISOString();
        persistRecords();
        queuedIds.push(rec.id);
        broadcast('update', sanitizePublicRecord(rec));
        processQueue();
        return { item: sanitizePublicRecord(rec) };
    }

    function deleteDownload(id, { deleteFile = false } = {}) {
        const idx = records.findIndex((r) => r.id === id);
        if (idx === -1) return null;
        const rec = records[idx];
        const ctrl = activeControllers.get(id);
        if (ctrl) ctrl.cancel();
        const qIdx = queuedIds.indexOf(id);
        if (qIdx >= 0) queuedIds.splice(qIdx, 1);

        let deletedFile = false;
        if (deleteFile && rec.savedPath && isPathAuthorized(rec.savedPath)) {
            try {
                if (fs.existsSync(rec.savedPath) && fs.statSync(rec.savedPath).isFile()) {
                    fs.unlinkSync(rec.savedPath);
                    deletedFile = true;
                }
            } catch {}
        }
        records.splice(idx, 1);
        persistRecords();
        broadcast('remove', { id });
        return { ok: true, deletedFile };
    }

    function clearFinished() {
        const before = records.length;
        records = records.filter((r) => r.status === 'downloading' || r.status === 'queued');
        const removed = before - records.length;
        persistRecords();
        broadcast('clear', { items: records.map(sanitizePublicRecord) });
        return { ok: true, removed };
    }

    function serveFile(id, req, res) {
        const rec = findRecord(id);
        if (!rec || rec.status !== 'completed' || !rec.savedPath) {
            res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
            return res.end(JSON.stringify({ error: '下载文件不存在或尚未完成' }));
        }
        if (!isPathAuthorized(rec.savedPath)) {
            res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
            return res.end(JSON.stringify({ error: '文件路径不在授权目录内' }));
        }
        let stats;
        try {
            stats = fs.statSync(rec.savedPath);
            if (!stats.isFile()) throw new Error('Not a file');
        } catch {
            res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
            return res.end(JSON.stringify({ error: '文件已被移动或删除' }));
        }

        res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': stats.size,
            'Content-Disposition': encodeContentDispositionHeader(rec.filename),
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control': 'no-store'
        });
        if (req.method === 'HEAD') return res.end();
        const stream = fs.createReadStream(rec.savedPath);
        stream.on('error', () => {
            if (!res.writableEnded) res.destroy();
        });
        stream.pipe(res);
    }

    return {
        listTargets,
        isFnosManaged,
        isValidTargetId,
        resolveTargetById,
        getSnapshot,
        attachEventStream,
        startUrlDownload,
        ingestStream,
        cancelDownload,
        retryDownload,
        deleteDownload,
        clearFinished,
        serveFile
    };
}

module.exports = {
    createDownloadManager,
    parseEnvPathList,
    parseContentDispositionFilename,
    isAttachmentDisposition,
    extractFilenameFromUrl,
    sanitizeFilename,
    encodeContentDispositionHeader,
    isPathInsideRoot
};
