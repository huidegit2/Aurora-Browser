'use strict';

// Browser Origin/Fetch Metadata checks supplement authentication. Never infer a
// public hostname from X-Forwarded-Host supplied by an arbitrary client.
function isTrustedBrowserRequest(req, { requireOrigin = false } = {}) {
    const headers = req.headers || {};
    const origin = headers.origin;
    const site = headers['sec-fetch-site'];
    if (site === 'cross-site' || site === 'same-site') return false;
    const forwardedProto = String(headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    const protocol = (req.socket && req.socket.encrypted) || forwardedProto === 'https'
        ? 'https:' : 'http:';
    let expectedUrl;
    try {
        if (typeof headers.host !== 'string' || /[\s/@\\]/.test(headers.host)) return false;
        expectedUrl = new URL(`${protocol}//${headers.host}`);
    } catch {
        return false;
    }
    const expected = expectedUrl.origin;
    if (origin !== undefined) {
        if (typeof origin !== 'string' || origin === 'null') return false;
        try {
            const parsed = new URL(origin);
            if (parsed.pathname !== '/' || parsed.search || parsed.hash || parsed.username || parsed.password) {
                return false;
            }
            if (parsed.origin === expected) return true;
            // Behind reverse proxies (e.g. FN Connect / fnOS App) that terminate TLS and forward
            // to the HTTP port without X-Forwarded-Proto, browsers/WebViews still send an
            // https: Origin matching the preserved Host header (cross-site/same-site was already
            // rejected above, and Origin cannot be forged by untrusted web pages).
            if (parsed.protocol === 'https:' && parsed.host === expectedUrl.host) {
                return true;
            }
            return false;
        } catch {
            return false;
        }
    }
    if (requireOrigin) return false;
    // Older WebViews may omit Fetch Metadata and Origin on a same-origin GET.
    // When Referer is present, it must still name our actual origin.
    if (headers.referer !== undefined) {
        try {
            return new URL(headers.referer).origin === expected;
        } catch {
            return false;
        }
    }
    return true; // Non-browser clients still pass the independent auth check.
}

function safeCookieValue(raw, name) {
    if (typeof raw !== 'string') return '';
    for (const part of raw.split(';')) {
        const eq = part.indexOf('=');
        if (eq < 0 || part.slice(0, eq).trim() !== name) continue;
        try {
            return decodeURIComponent(part.slice(eq + 1).trim());
        } catch {
            return ''; // A malformed cookie must not turn every request into 500.
        }
    }
    return '';
}

module.exports = { isTrustedBrowserRequest, safeCookieValue };
