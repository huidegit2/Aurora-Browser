'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const zlib = require('zlib');
const { URL } = require('url');
const { resolveTargetAddresses } = require('./network-policy');

const MAX_META_BYTES = 1024 * 1024;
const MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024;
// 允许两个完整请求帧，或一个分块请求及其合并时的临时副本。
const MAX_BUFFERED_REQUEST_BYTES = 2 * (4 + MAX_META_BYTES + MAX_REQUEST_BODY_BYTES);
const MAX_UPSTREAM_HEADER_SIZE = 256 * 1024;
const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);
const VALID_METHOD_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;
const STRIP_REQUEST_HEADERS = new Set([
    'host',
    'connection',
    'keep-alive',
    'transfer-encoding',
    'upgrade',
    'proxy-connection',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'accept-encoding',
    'content-length'
]);
const STRIP_RESPONSE_HEADERS = new Set([
    'connection',
    'keep-alive',
    'transfer-encoding',
    'upgrade',
    'proxy-connection'
]);

function sendJsonError(res, status, error, code) {
    if (res.headersSent || res.destroyed) return;
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
    });
    res.end(JSON.stringify({ error, code }));
}

function readRequestBuffer(req, maxBytes, timeoutMs, idleTimeoutMs, reserve) {
    return new Promise((resolve, reject) => {
        const declaredLength = req.headers['content-length'] === undefined ? null : Number(req.headers['content-length']);
        const chunks = [];
        let totalBytes = 0;
        let inputBuffer = null;
        let deadlineTimer;
        let idleTimer;

        const cleanup = () => {
            clearTimeout(deadlineTimer);
            clearTimeout(idleTimer);
            req.off('data', onData);
            req.off('error', onError);
            req.off('aborted', onAborted);
            req.off('end', onEnd);
        };
        const fail = (status, code, message) => {
            cleanup();
            reject(Object.assign(new Error(message), { status, code }));
        };
        const tooLarge = () => fail(413, 'PAYLOAD_TOO_LARGE', '请求体超过限制');
        const busy = () => fail(503, 'BUFFER_LIMIT', '请求缓冲区暂时繁忙');
        const invalidLength = () => fail(400, 'INVALID_ENVELOPE', '请求长度与 Content-Length 不一致');
        const requestTimedOut = () => fail(408, 'REQUEST_BODY_TIMEOUT', '请求体接收超时');
        const refreshIdleTimer = () => {
            if (idleTimeoutMs <= 0) return;
            clearTimeout(idleTimer);
            idleTimer = setTimeout(requestTimedOut, idleTimeoutMs);
        };
        const onData = (chunk) => {
            refreshIdleTimer();
            const nextBytes = totalBytes + chunk.length;
            if (nextBytes > maxBytes) return tooLarge();
            if (inputBuffer) {
                if (nextBytes > inputBuffer.length) return invalidLength();
                chunk.copy(inputBuffer, totalBytes);
            } else {
                if (!reserve(nextBytes)) return busy();
                chunks.push(chunk);
            }
            totalBytes = nextBytes;
        };
        const onError = (err) => fail(400, 'READ_ERROR', err.message || '读取请求失败');
        const onAborted = () => fail(499, 'CLIENT_ABORTED', '客户端已取消请求');
        const onEnd = () => {
            if (inputBuffer && totalBytes !== inputBuffer.length) return invalidLength();
            if (!inputBuffer) {
                if (!reserve(2 * totalBytes)) return busy();
                try {
                    inputBuffer = Buffer.concat(chunks, totalBytes);
                } catch {
                    return busy();
                }
                chunks.length = 0;
                reserve(totalBytes);
            }
            cleanup();
            resolve(inputBuffer);
        };

        if (declaredLength !== null) {
            if (declaredLength > maxBytes) return tooLarge();
            if (!Number.isSafeInteger(declaredLength) || declaredLength < 0) return invalidLength();
            if (!reserve(declaredLength)) return busy();
            try {
                inputBuffer = Buffer.allocUnsafe(declaredLength);
            } catch {
                return busy();
            }
        }
        if (timeoutMs > 0) deadlineTimer = setTimeout(requestTimedOut, timeoutMs);
        refreshIdleTimer();
        req.on('data', onData);
        req.once('error', onError);
        req.once('aborted', onAborted);
        req.once('end', onEnd);
    });
}

function decodeEnvelope(buf, maxMetaBytes, maxBodyBytes) {
    if (buf.length < 4) {
        throw Object.assign(new Error('缺少请求头帧'), { code: 'INVALID_ENVELOPE' });
    }
    const metaLen = buf.readUInt32BE(0);
    if (metaLen === 0 || metaLen > maxMetaBytes || buf.length < 4 + metaLen) {
        throw Object.assign(new Error('请求元信息格式无效'), { code: 'INVALID_ENVELOPE' });
    }
    const body = buf.subarray(4 + metaLen);
    if (body.length > maxBodyBytes) {
        throw Object.assign(new Error('请求体超过限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' });
    }
    try {
        const meta = JSON.parse(buf.toString('utf8', 4, 4 + metaLen));
        return { meta, body };
    } catch {
        throw Object.assign(new Error('请求元信息 JSON 解析失败'), { code: 'INVALID_META_JSON' });
    }
}

function buildUpstreamHeaders(rawHeaders, parsedUrl, bodyLen, method) {
    const out = {};
    const cookies = [];
    if (Array.isArray(rawHeaders)) {
        for (const pair of rawHeaders) {
            if (!Array.isArray(pair) || pair.length < 2) continue;
            const key = String(pair[0] || '').trim();
            if (!key || /[\r\n:]/.test(key)) continue;
            const lower = key.toLowerCase();
            if (STRIP_REQUEST_HEADERS.has(lower)) continue;
            const val = String(pair[1] == null ? '' : pair[1]).replace(/[\r\n]+/g, ' ');
            if (lower === 'cookie') {
                if (val) cookies.push(val);
                continue;
            }
            if (Object.prototype.hasOwnProperty.call(out, lower)) {
                out[lower] = Array.isArray(out[lower]) ? [...out[lower], val] : [out[lower], val];
            } else {
                out[lower] = val;
            }
        }
    }
    if (cookies.length > 0) {
        out.cookie = cookies.join('; ');
    }
    out.host = parsedUrl.host;
    out['accept-encoding'] = 'gzip, br, deflate';
    if (parsedUrl.protocol === 'http:') {
        out.connection = 'close';
    }
    if (!out['user-agent']) {
        out['user-agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    }
    if (bodyLen > 0 || method === 'POST' || method === 'PUT' || method === 'PATCH') {
        out['content-length'] = String(bodyLen);
    }
    return out;
}

function normalizeResponseHeaders(rawHeaders, decompressed) {
    const pairs = [];
    if (!Array.isArray(rawHeaders)) return pairs;
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
        const name = String(rawHeaders[i] || '');
        const value = String(rawHeaders[i + 1] == null ? '' : rawHeaders[i + 1]);
        const lower = name.toLowerCase();
        if (STRIP_RESPONSE_HEADERS.has(lower)) continue;
        if (decompressed && (lower === 'content-encoding' || lower === 'content-length')) continue;
        pairs.push([name, value]);
    }
    return pairs;
}

function createDecompressor(contentEncoding) {
    const enc = String(contentEncoding || '').trim().toLowerCase();
    if (!enc || enc === 'identity') return null;
    if (enc === 'gzip' || enc === 'x-gzip') return zlib.createGunzip();
    if (enc === 'br') return zlib.createBrotliDecompress();
    if (enc === 'deflate') return zlib.createInflate();
    return null;
}

function encodeMetaFrame(meta) {
    const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
    const frame = Buffer.allocUnsafe(4 + metaBuf.length);
    frame.writeUInt32BE(metaBuf.length, 0);
    metaBuf.copy(frame, 4);
    return frame;
}

function createTransportFetchHandler({
    timeoutMs = 25000,
    dnsTimeoutMs = 5000,
    requestBodyTimeoutMs = 120_000,
    requestBodyIdleTimeoutMs = 15_000,
    maxBufferedRequestBytes = MAX_BUFFERED_REQUEST_BYTES,
    maxMetaBytes = MAX_META_BYTES,
    maxRequestBodyBytes = MAX_REQUEST_BODY_BYTES,
    allowPrivateNetworkProxy = false,
    resolveTarget = resolveTargetAddresses
} = {}) {
    const maxEnvelopeBytes = 4 + maxMetaBytes + maxRequestBodyBytes;
    let bufferedRequestBytes = 0;

    return async function handleTransportFetch(req, res) {
        if (req.method !== 'POST') {
            return sendJsonError(res, 405, 'Method Not Allowed', 'METHOD_NOT_ALLOWED');
        }

        let reservedBytes = 0;
        const reserve = (bytes) => {
            const nextTotal = bufferedRequestBytes - reservedBytes + bytes;
            if (nextTotal > maxBufferedRequestBytes) return false;
            bufferedRequestBytes = nextTotal;
            reservedBytes = bytes;
            return true;
        };
        const release = () => reserve(0);
        let envelope;
        try {
            const buffer = await readRequestBuffer(
                req,
                maxEnvelopeBytes,
                requestBodyTimeoutMs,
                requestBodyIdleTimeoutMs,
                reserve
            );
            envelope = decodeEnvelope(buffer, maxMetaBytes, maxRequestBodyBytes);
        } catch (err) {
            release();
            if (req.aborted || res.destroyed) return;
            if (!req.readableEnded) {
                res.setHeader('Connection', 'close');
                req.resume();
            }
            return sendJsonError(res, err.status || 400, err.message || '请求解析失败', err.code || 'BAD_REQUEST');
        }

        return forwardEnvelope(req, res, envelope, release).finally(release);
    };

    async function forwardEnvelope(req, res, envelope, release) {
        const { meta } = envelope;
        if (!meta || typeof meta !== 'object' || typeof meta.url !== 'string') {
            return sendJsonError(res, 400, '缺少目标地址', 'INVALID_URL');
        }

        let parsed;
        try {
            parsed = new URL(meta.url);
        } catch {
            return sendJsonError(res, 400, '目标地址格式无效', 'INVALID_URL');
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return sendJsonError(res, 400, '仅支持 HTTP/HTTPS 目标地址', 'UNSUPPORTED_PROTOCOL');
        }

        const method = String(meta.method || 'GET').toUpperCase();
        if (!VALID_METHOD_RE.test(method) || method.length > 24) {
            return sendJsonError(res, 400, '不支持的 HTTP 方法', 'INVALID_METHOD');
        }

        let targetResolution;
        let dnsTimer;
        let responseCloseListener;
        try {
            targetResolution = await Promise.race([
                resolveTarget(parsed.hostname, {
                    allowPrivateNetworkProxy: typeof allowPrivateNetworkProxy === 'function'
                        ? Boolean(allowPrivateNetworkProxy())
                        : Boolean(allowPrivateNetworkProxy)
                }),
                new Promise((_, reject) => {
                    dnsTimer = setTimeout(
                        () => reject(Object.assign(new Error('目标域名解析超时'), { code: 'TARGET_DNS_TIMEOUT' })),
                        dnsTimeoutMs
                    );
                }),
                new Promise((resolve) => {
                    responseCloseListener = () => resolve(null);
                    res.once('close', responseCloseListener);
                })
            ]);
        } catch (err) {
            if (res.destroyed) return;
            const privateTarget = err && err.code === 'PRIVATE_NETWORK_DISABLED';
            const timedOut = err && err.code === 'TARGET_DNS_TIMEOUT';
            return sendJsonError(
                res,
                privateTarget ? 403 : timedOut ? 504 : 502,
                privateTarget
                    ? '局域网目标访问已关闭。请在 Aurora 设置的“安全与访问控制”中开启后重试。'
                    : timedOut
                        ? '目标域名解析超时，请检查 DNS 或稍后重试。'
                        : '目标域名解析失败，请检查地址或 DNS。',
                err && err.code ? err.code : 'TARGET_DNS_FAILED'
            );
        } finally {
            clearTimeout(dnsTimer);
            if (responseCloseListener) res.off('close', responseCloseListener);
        }

        if (!targetResolution || req.aborted || res.destroyed) return;

        const isHttps = parsed.protocol === 'https:';
        const client = isHttps ? https : http;
        const sendBody = method !== 'GET' && method !== 'HEAD' && envelope.body.length > 0;
        const upstreamHeaders = buildUpstreamHeaders(meta.headers, parsed, sendBody ? envelope.body.length : 0, method);

        await new Promise((resolve) => {
            const finish = () => {
                clearTimeout(headerTimer);
                res.off('close', abortUpstream);
                resolve();
            };
            const abortUpstream = () => {
                upstreamReq.destroy();
                finish();
            };

            const requestOptions = {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || (isHttps ? 443 : 80),
                path: `${parsed.pathname}${parsed.search}`,
                method,
                headers: upstreamHeaders,
                lookup: targetResolution.lookup,
                maxHeaderSize: MAX_UPSTREAM_HEADER_SIZE
            };
            if (isHttps) {
                const sniHost = parsed.hostname.replace(/^\[|\]$/g, '');
                if (net.isIP(sniHost) === 0) {
                    requestOptions.servername = sniHost;
                }
            }

            const upstreamReq = client.request(requestOptions, (upstreamRes) => {
                clearTimeout(headerTimer);
                const status = upstreamRes.statusCode || 502;
                const statusText = upstreamRes.statusMessage || '';
                const hasNoBody = method === 'HEAD' || NULL_BODY_STATUSES.has(status);
                const decompressor = hasNoBody ? null : createDecompressor(upstreamRes.headers['content-encoding']);
                const responseHeaders = normalizeResponseHeaders(upstreamRes.rawHeaders, Boolean(decompressor));

                res.writeHead(200, {
                    'Content-Type': 'application/octet-stream',
                    'Cache-Control': 'no-store',
                    'X-Accel-Buffering': 'no'
                });
                res.write(encodeMetaFrame({ status, statusText, headers: responseHeaders }));

                if (hasNoBody) {
                    upstreamRes.resume();
                    res.end();
                    finish();
                    return;
                }

                const stream = decompressor ? upstreamRes.pipe(decompressor) : upstreamRes;
                const onStreamError = () => {
                    upstreamReq.destroy();
                    if (!res.writableEnded) res.destroy();
                    finish();
                };
                upstreamRes.on('error', onStreamError);
                if (decompressor) decompressor.on('error', onStreamError);
                stream.on('end', finish);
                stream.pipe(res);
            });

            res.once('close', abortUpstream);
            const headerTimer = setTimeout(() => {
                upstreamReq.destroy(Object.assign(new Error('上游响应超时'), { code: 'UPSTREAM_TIMEOUT' }));
            }, timeoutMs);

            upstreamReq.on('error', (err) => {
                const timedOut = err && (err.code === 'UPSTREAM_TIMEOUT' || err.code === 'ETIMEDOUT');
                if (!res.headersSent) {
                    sendJsonError(
                        res,
                        timedOut ? 504 : 502,
                        timedOut ? '上游服务响应超时' : `上游连接失败: ${err.message || 'unknown'}`,
                        timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR'
                    );
                } else if (!res.writableEnded) {
                    res.destroy();
                }
                finish();
            });

            // 请求写完即可归还额度，响应流可能持续很久。
            upstreamReq.end(sendBody ? envelope.body : null, release);
            envelope.body = null;
        });
    }
}

module.exports = {
    MAX_META_BYTES,
    MAX_UPSTREAM_HEADER_SIZE,
    buildUpstreamHeaders,
    normalizeResponseHeaders,
    encodeMetaFrame,
    createTransportFetchHandler
};
