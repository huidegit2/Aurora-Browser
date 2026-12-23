use crate::auth::TOKEN_PARAM;
use crate::downloads::{is_attachment_disposition, parse_content_disposition_filename, DownloadManager};
use crate::http_client::{host_header_value, send_pinned_http_request};
use crate::security::{resolve_target_addresses, ResolveError};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use lol_html::{element, rewrite_str, RewriteStrSettings};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use url::Url;

const LITE_SANDBOX: &str = "sandbox allow-scripts allow-forms allow-downloads";
const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
const MAX_FAVICON_BYTES: usize = 256 * 1024;
const MAX_FAVICON_CACHE_ENTRIES: usize = 256;

#[derive(Clone)]
struct CachedFavicon {
    expires_at: Instant,
    content_type: Option<String>,
    body: Option<Bytes>,
}

static FAVICON_CACHE: Lazy<Mutex<HashMap<String, CachedFavicon>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn is_favicon_request(method: &Method, parsed: &Url) -> bool {
    if *method != Method::GET {
        return false;
    }
    let path = parsed.path().to_ascii_lowercase();
    path == "/favicon.ico"
        || path.ends_with("/favicon.ico")
        || path.starts_with("/apple-touch-icon")
}

fn favicon_cache_response(entry: &CachedFavicon) -> Response {
    match (&entry.body, &entry.content_type) {
        (Some(bytes), Some(ct)) => Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, ct.as_str())
            .header(http::header::CACHE_CONTROL, "public, max-age=3600")
            .header(http::header::REFERRER_POLICY, "no-referrer")
            .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(HeaderName::from_static("cross-origin-resource-policy"), "cross-origin")
            .body(Body::from(bytes.clone()))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(http::header::CACHE_CONTROL, "public, max-age=600")
            .header(http::header::REFERRER_POLICY, "no-referrer")
            .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .body(Body::empty())
            .unwrap(),
    }
}

fn cache_favicon_entry(key: String, content_type: Option<String>, body: Option<Bytes>) {
    let ttl = if body.is_some() {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(600)
    };
    let mut map = FAVICON_CACHE.lock().unwrap();
    if map.len() >= MAX_FAVICON_CACHE_ENTRIES {
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_FAVICON_CACHE_ENTRIES {
            map.clear();
        }
    }
    map.insert(
        key,
        CachedFavicon {
            expires_at: Instant::now() + ttl,
            content_type,
            body,
        },
    );
}

static CSS_URL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)url\(\s*(?:"([^"]+)"|'([^']+)'|([^'")\s]+))\s*\)"#).unwrap()
});

pub fn encode_lite_target(target_url: &str) -> String {
    URL_SAFE_NO_PAD.encode(target_url.as_bytes())
}

pub fn decode_lite_target(encoded: &str) -> Result<String, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded.as_bytes()))
        .map_err(|_| "Invalid base64url".to_string())?;
    String::from_utf8(bytes).map_err(|_| "Invalid UTF-8".to_string())
}

fn strip_token_from_query(query: Option<&str>) -> String {
    let q = match query {
        Some(s) if !s.is_empty() => s,
        _ => return String::new(),
    };
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(q.as_bytes())
        .filter(|(k, _)| k != TOKEN_PARAM)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        return String::new();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    format!("?{}", ser.finish())
}

fn wrap_url(raw: &str, base: &Url) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.to_ascii_lowercase().starts_with("data:")
        || trimmed.to_ascii_lowercase().starts_with("javascript:")
        || trimmed.to_ascii_lowercase().starts_with("mailto:")
        || trimmed.to_ascii_lowercase().starts_with("tel:")
        || trimmed.to_ascii_lowercase().starts_with("blob:")
    {
        return raw.to_string();
    }
    match base.join(trimmed) {
        Ok(resolved) => format!("/lite-proxy/{}", encode_lite_target(resolved.as_str())),
        Err(_) => raw.to_string(),
    }
}

pub fn rewrite_html_for_lite_proxy(html: &str, base_url: &str) -> String {
    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return html.to_string(),
    };
    let js_url = serde_json::to_string(base_url)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c");
    let js_host = serde_json::to_string(base.host_str().unwrap_or(""))
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c");

    let bridge_script = format!(
        r#"<script>
(function() {{
  try {{
    var tabId = (window.name || '').replace(/^aurora-/, '');
    window.parent.postMessage({{
      type: 'fn-browser-nav',
      tabId: tabId,
      url: {js_url},
      title: document.title || {js_host}
    }}, window.location.origin);
    window.addEventListener('load', function() {{
      window.parent.postMessage({{
        type: 'fn-browser-nav',
        tabId: tabId,
        url: {js_url},
        title: document.title || {js_host}
      }}, window.location.origin);
    }});
  }} catch (e) {{}}
}})();
</script>"#
    );

    let base_href = base.clone();
    let base_src = base.clone();
    let base_action = base.clone();
    let injected = std::rc::Rc::new(std::cell::Cell::new(false));
    let injected_cb = injected.clone();
    let script_ref = bridge_script.clone();

    let rewritten = rewrite_str(
        html,
        RewriteStrSettings {
            element_content_handlers: vec![
                element!("*[href]", move |el| {
                    if let Some(val) = el.get_attribute("href") {
                        let _ = el.set_attribute("href", &wrap_url(&val, &base_href));
                    }
                    Ok(())
                }),
                element!("*[src]", move |el| {
                    if let Some(val) = el.get_attribute("src") {
                        let _ = el.set_attribute("src", &wrap_url(&val, &base_src));
                    }
                    Ok(())
                }),
                element!("*[action]", move |el| {
                    if let Some(val) = el.get_attribute("action") {
                        let _ = el.set_attribute("action", &wrap_url(&val, &base_action));
                    }
                    Ok(())
                }),
                element!("head", move |el| {
                    if !injected_cb.get() {
                        injected_cb.set(true);
                        el.append(&script_ref, lol_html::html_content::ContentType::Html);
                    }
                    Ok(())
                }),
            ],
            ..RewriteStrSettings::default()
        },
    )
    .unwrap_or_else(|_| html.to_string());

    let css_rewritten = CSS_URL_RE.replace_all(&rewritten, |caps: &regex::Captures| {
        if let Some(m) = caps.get(1) {
            format!("url(\"{}\")", wrap_url(m.as_str(), &base))
        } else if let Some(m) = caps.get(2) {
            format!("url('{}')", wrap_url(m.as_str(), &base))
        } else if let Some(m) = caps.get(3) {
            format!("url({})", wrap_url(m.as_str(), &base))
        } else {
            caps[0].to_string()
        }
    });

    if injected.get() {
        css_rewritten.into_owned()
    } else {
        format!("{bridge_script}{css_rewritten}")
    }
}

fn plain_sandbox_response(status: StatusCode, msg: &str) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_SECURITY_POLICY, LITE_SANDBOX)
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(msg.to_string()))
        .unwrap()
}

pub async fn handle_lite_proxy(
    encoded_part: String,
    extra_query: Option<String>,
    method: Method,
    req_headers: HeaderMap,
    req_body: Body,
    allow_private: Arc<AtomicBool>,
    active_user_agent: Arc<RwLock<String>>,
    download_mode: Arc<RwLock<String>>,
    download_manager: Arc<DownloadManager>,
) -> Response {
    let mut target_url = match decode_lite_target(&encoded_part) {
        Ok(u) => u,
        Err(_) => return plain_sandbox_response(StatusCode::BAD_REQUEST, "Invalid proxy target URL"),
    };
    let clean_search = strip_token_from_query(extra_query.as_deref());
    if !clean_search.is_empty() && !target_url.contains('?') {
        target_url.push_str(&clean_search);
    }

    let parsed = match Url::parse(&target_url) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
        Ok(_) => return plain_sandbox_response(StatusCode::BAD_REQUEST, "Unsupported target protocol"),
        Err(_) => return plain_sandbox_response(StatusCode::BAD_REQUEST, "Malformed target URL"),
    };

    let is_favicon = is_favicon_request(&method, &parsed);
    let fav_key = parsed.as_str().to_string();
    if is_favicon {
        let cached = {
            let map = FAVICON_CACHE.lock().unwrap();
            map.get(&fav_key)
                .filter(|e| e.expires_at > Instant::now())
                .cloned()
        };
        if let Some(entry) = cached {
            return favicon_cache_response(&entry);
        }
    }

    let host = match parsed.host_str() {
        Some(h) => h,
        None => return plain_sandbox_response(StatusCode::BAD_REQUEST, "Malformed target URL"),
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    let allow_priv = allow_private.load(Ordering::Relaxed);
    let dns_timeout = if is_favicon {
        Duration::from_millis(2000)
    } else {
        Duration::from_secs(5)
    };
    let addrs = match resolve_target_addresses(host, port, allow_priv, dns_timeout).await {
        Ok(a) => a,
        Err(ResolveError::PrivateNetworkDisabled) => {
            return plain_sandbox_response(
                StatusCode::FORBIDDEN,
                "局域网目标访问已关闭。请在 Aurora 设置的“安全与访问控制”中开启后重试。",
            );
        }
        Err(ResolveError::DnsTimeout) => {
            if is_favicon {
                cache_favicon_entry(fav_key, None, None);
                return favicon_cache_response(&CachedFavicon {
                    expires_at: Instant::now(),
                    content_type: None,
                    body: None,
                });
            }
            return plain_sandbox_response(
                StatusCode::GATEWAY_TIMEOUT,
                "目标域名解析超时，请检查 DNS 或稍后重试。",
            );
        }
        Err(ResolveError::DnsFailed(_)) => {
            if is_favicon {
                cache_favicon_entry(fav_key, None, None);
                return favicon_cache_response(&CachedFavicon {
                    expires_at: Instant::now(),
                    content_type: None,
                    body: None,
                });
            }
            return plain_sandbox_response(
                StatusCode::BAD_GATEWAY,
                "目标域名解析失败，请检查地址或 DNS。",
            );
        }
    };

    let mut out_headers = HeaderMap::new();
    for (k, v) in req_headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "accept-encoding"
                | "cookie"
                | "authorization"
                | "proxy-authorization"
                | "x-aurora-token"
                | "referer"
                | "origin"
                | "forwarded"
                | "connection"
                | "transfer-encoding"
        ) || lower == TOKEN_PARAM
            || lower.starts_with("x-forwarded-")
            || lower.starts_with("x-trim-")
        {
            continue;
        }
        out_headers.append(k.clone(), v.clone());
    }
    if let Some(hv) = host_header_value(&parsed).and_then(|s| HeaderValue::from_str(&s).ok()) {
        out_headers.insert(http::header::HOST, hv);
    }
    let ua_override = active_user_agent.read().unwrap().trim().to_string();
    if !ua_override.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&ua_override) {
            out_headers.insert(http::header::USER_AGENT, hv);
        }
    } else if !out_headers.contains_key(http::header::USER_AGENT) {
        out_headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36"),
        );
    }

    let body_bytes = if method != Method::GET && method != Method::HEAD {
        match axum::body::to_bytes(req_body, 16 * 1024 * 1024).await {
            Ok(b) => b,
            Err(_) => return plain_sandbox_response(StatusCode::BAD_REQUEST, "请求体读取失败"),
        }
    } else {
        Bytes::new()
    };

    let http_timeout = if is_favicon {
        Duration::from_millis(2500)
    } else {
        Duration::from_secs(20)
    };
    let upstream = match send_pinned_http_request(
        &parsed,
        &addrs,
        method.clone(),
        out_headers,
        body_bytes,
        http_timeout,
        64 * 1024,
        false,
    )
    .await
    {
        Ok(r) => r,
        Err(msg) => {
            if is_favicon {
                cache_favicon_entry(fav_key, None, None);
                return favicon_cache_response(&CachedFavicon {
                    expires_at: Instant::now(),
                    content_type: None,
                    body: None,
                });
            }
            let st = if msg.contains("超时") {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return plain_sandbox_response(st, "连接目标站点失败，请检查地址、网络或站点证书。");
        }
    };

    if is_favicon {
        let st = upstream.status();
        let ct = upstream
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("image/x-icon")
            .to_string();
        if st.is_success() && !ct.to_ascii_lowercase().contains("text/html") {
            let mut body_stream = upstream.into_body().into_data_stream();
            let mut buf = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
            let mut ok = true;
            while let Ok(Some(chunk_res)) =
                tokio::time::timeout_at(deadline, body_stream.next()).await
            {
                match chunk_res {
                    Ok(c) if buf.len() + c.len() <= MAX_FAVICON_BYTES => buf.extend_from_slice(&c),
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && !buf.is_empty() {
                let bytes = Bytes::from(buf);
                cache_favicon_entry(fav_key, Some(ct.clone()), Some(bytes.clone()));
                return favicon_cache_response(&CachedFavicon {
                    expires_at: Instant::now(),
                    content_type: Some(ct),
                    body: Some(bytes),
                });
            }
        }
        cache_favicon_entry(fav_key, None, None);
        return favicon_cache_response(&CachedFavicon {
            expires_at: Instant::now(),
            content_type: None,
            body: None,
        });
    }

    let status = upstream.status();
    let mut resp_headers = HeaderMap::new();
    for (k, v) in upstream.headers().iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "x-frame-options"
                | "content-security-policy"
                | "content-security-policy-report-only"
                | "cross-origin-opener-policy"
                | "cross-origin-embedder-policy"
                | "cross-origin-resource-policy"
                | "strict-transport-security"
                | "set-cookie"
                | "set-cookie2"
                | "clear-site-data"
                | "service-worker-allowed"
                | "refresh"
                | "report-to"
                | "nel"
                | "access-control-allow-credentials"
                | "transfer-encoding"
                | "connection"
        ) {
            continue;
        }
        resp_headers.append(k.clone(), v.clone());
    }
    resp_headers.insert(http::header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(LITE_SANDBOX));
    resp_headers.insert(http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    resp_headers.insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(http::header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp_headers.insert(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp_headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    resp_headers.insert(
        HeaderName::from_static("cross-origin-embedder-policy"),
        HeaderValue::from_static("credentialless"),
    );

    // Handle redirects
    if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = upstream.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()) {
            match parsed.join(loc) {
                Ok(next) if next.scheme() == "http" || next.scheme() == "https" => {
                    resp_headers.remove(http::header::CONTENT_LENGTH);
                    if let Ok(hv) = HeaderValue::from_str(&format!("/lite-proxy/{}", encode_lite_target(next.as_str()))) {
                        resp_headers.insert(http::header::LOCATION, hv);
                    }
                    let mut rb = Response::builder().status(status);
                    *rb.headers_mut().unwrap() = resp_headers;
                    return rb.body(Body::empty()).unwrap();
                }
                _ => return plain_sandbox_response(StatusCode::BAD_GATEWAY, "目标站点返回了无效的跳转地址。"),
            }
        }
    }

    // Intercept attachment downloads in NAS mode
    let cd = upstream
        .headers()
        .get(http::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let fetch_dest = req_headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_nas_mode = download_mode.read().unwrap().as_str() == "nas";
    if is_nas_mode
        && method == Method::GET
        && status.is_success()
        && is_attachment_disposition(&cd)
        && (fetch_dest.is_empty() || fetch_dest == "iframe" || fetch_dest == "document")
    {
        let mime = upstream
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let total = upstream
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let filename = parse_content_disposition_filename(&cd);
        let dm = download_manager.clone();
        let src_url = parsed.to_string();
        let incoming = upstream.into_body();
        tokio::spawn(async move {
            let stream = incoming.into_data_stream().map(|r| {
                r.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            });
            let _ = dm
                .ingest_stream(stream, src_url, filename, mime, total, None, "lite-proxy".into())
                .await;
        });
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(http::header::CACHE_CONTROL, "no-store")
            .header("X-Aurora-Download", "nas")
            .body(Body::empty())
            .unwrap();
    }

    let content_type = upstream
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if content_type.contains("text/html") {
        resp_headers.remove(http::header::CONTENT_LENGTH);
        let mut body_stream = upstream.into_body().into_data_stream();
        let mut html_buf = Vec::new();
        while let Some(chunk_res) = body_stream.next().await {
            match chunk_res {
                Ok(c) => {
                    if html_buf.len() + c.len() > MAX_HTML_BYTES {
                        return plain_sandbox_response(
                            StatusCode::BAD_GATEWAY,
                            "页面内容过大，基础代理已停止加载。",
                        );
                    }
                    html_buf.extend_from_slice(&c);
                }
                Err(_) => {
                    return plain_sandbox_response(StatusCode::BAD_GATEWAY, "目标站点响应中断，请重试。");
                }
            }
        }
        let raw_html = String::from_utf8_lossy(&html_buf);
        let rewritten = rewrite_html_for_lite_proxy(&raw_html, parsed.as_str());
        resp_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        let mut rb = Response::builder().status(status);
        *rb.headers_mut().unwrap() = resp_headers;
        rb.body(Body::from(rewritten)).unwrap()
    } else {
        let stream = upstream.into_body().into_data_stream().map(|r| {
            r.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
        });
        let mut rb = Response::builder().status(status);
        *rb.headers_mut().unwrap() = resp_headers;
        rb.body(Body::from_stream(stream)).unwrap()
    }
}
