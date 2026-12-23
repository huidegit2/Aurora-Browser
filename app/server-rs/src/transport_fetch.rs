use crate::http_client::{host_header_value, send_pinned_http_request};
use crate::security::{resolve_target_addresses, ResolveError};
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;
use url::Url;

const MAX_META_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENVELOPE_BYTES: usize = 4 + MAX_META_BYTES + MAX_REQUEST_BODY_BYTES;
const MAX_BUFFERED_REQUEST_BYTES: usize = 2 * MAX_ENVELOPE_BYTES;
const MAX_UPSTREAM_HEADER_SIZE: usize = 256 * 1024;

#[derive(Deserialize)]
struct EnvelopeMeta {
    url: String,
    method: Option<String>,
    headers: Option<Vec<(String, serde_json::Value)>>,
}

#[derive(Serialize)]
struct ResponseMeta {
    status: u16,
    #[serde(rename = "statusText")]
    status_text: String,
    headers: Vec<(String, String)>,
}

pub struct TransportFetchState {
    pub allow_private: Arc<AtomicBool>,
    buffered_bytes: Arc<AtomicUsize>,
}

impl TransportFetchState {
    pub fn new(allow_private: Arc<AtomicBool>) -> Self {
        Self {
            allow_private,
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

fn json_error(status: StatusCode, error: &str, code: &str) -> Response {
    let body = serde_json::json!({ "error": error, "code": code }).to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
}

fn encode_meta_frame(meta: &ResponseMeta) -> Bytes {
    let json_bytes = serde_json::to_vec(meta).unwrap_or_default();
    let mut buf = BytesMut::with_capacity(4 + json_bytes.len());
    buf.put_u32(json_bytes.len() as u32);
    buf.put_slice(&json_bytes);
    buf.freeze()
}

fn is_strip_req_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "accept-encoding"
            | "content-length"
    )
}

fn is_strip_resp_header(lower: &str) -> bool {
    matches!(
        lower,
        "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "proxy-connection"
    )
}

struct BufferGuard {
    counter: Arc<AtomicUsize>,
    reserved: usize,
}

impl BufferGuard {
    fn try_reserve(counter: Arc<AtomicUsize>, bytes: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > MAX_BUFFERED_REQUEST_BYTES {
                return None;
            }
            match counter.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed) {
                Ok(_) => return Some(Self { counter, reserved: bytes }),
                Err(actual) => cur = actual,
            }
        }
    }
    fn release(&mut self) {
        if self.reserved > 0 {
            self.counter.fetch_sub(self.reserved, Ordering::SeqCst);
            self.reserved = 0;
        }
    }
}

impl Drop for BufferGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub async fn handle_transport_fetch(
    state: Arc<TransportFetchState>,
    method: Method,
    body: Body,
) -> Response {
    if method != Method::POST {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed", "METHOD_NOT_ALLOWED");
    }

    let mut stream = body.into_data_stream();
    let mut raw = Vec::new();
    let mut guards: Vec<BufferGuard> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);

    loop {
        let next_chunk = tokio::time::timeout(
            Duration::from_secs(15).min(deadline.saturating_duration_since(tokio::time::Instant::now())),
            stream.next(),
        )
        .await;
        match next_chunk {
            Err(_) => {
                return json_error(StatusCode::REQUEST_TIMEOUT, "请求体接收超时", "REQUEST_BODY_TIMEOUT");
            }
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                return json_error(StatusCode::BAD_REQUEST, &format!("读取请求失败: {e}"), "READ_ERROR");
            }
            Ok(Some(Ok(chunk))) => {
                if raw.len() + chunk.len() > MAX_ENVELOPE_BYTES {
                    return json_error(StatusCode::PAYLOAD_TOO_LARGE, "请求体超过限制", "PAYLOAD_TOO_LARGE");
                }
                match BufferGuard::try_reserve(state.buffered_bytes.clone(), chunk.len()) {
                    Some(g) => guards.push(g),
                    None => {
                        return json_error(StatusCode::SERVICE_UNAVAILABLE, "请求缓冲区暂时繁忙", "BUFFER_LIMIT");
                    }
                }
                raw.extend_from_slice(&chunk);
            }
        }
    }

    if raw.len() < 4 {
        return json_error(StatusCode::BAD_REQUEST, "缺少请求头帧", "INVALID_ENVELOPE");
    }
    let meta_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if meta_len == 0 || meta_len > MAX_META_BYTES || raw.len() < 4 + meta_len {
        return json_error(StatusCode::BAD_REQUEST, "请求元信息格式无效", "INVALID_ENVELOPE");
    }
    let body_slice = &raw[4 + meta_len..];
    if body_slice.len() > MAX_REQUEST_BODY_BYTES {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, "请求体超过限制", "PAYLOAD_TOO_LARGE");
    }
    let meta: EnvelopeMeta = match serde_json::from_slice(&raw[4..4 + meta_len]) {
        Ok(m) => m,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "请求元信息 JSON 解析失败", "INVALID_META_JSON"),
    };

    let parsed = match Url::parse(&meta.url) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
        Ok(_) => return json_error(StatusCode::BAD_REQUEST, "仅支持 HTTP/HTTPS 目标地址", "UNSUPPORTED_PROTOCOL"),
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "目标地址格式无效", "INVALID_URL"),
    };

    let req_method_str = meta.method.unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
    if req_method_str.len() > 24 {
        return json_error(StatusCode::BAD_REQUEST, "不支持的 HTTP 方法", "INVALID_METHOD");
    }
    let req_method = match Method::from_bytes(req_method_str.as_bytes()) {
        Ok(m) => m,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "不支持的 HTTP 方法", "INVALID_METHOD"),
    };

    let host = match parsed.host_str() {
        Some(h) => h,
        None => return json_error(StatusCode::BAD_REQUEST, "目标地址格式无效", "INVALID_URL"),
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    let allow_priv = state.allow_private.load(Ordering::Relaxed);
    let addrs = match resolve_target_addresses(host, port, allow_priv, Duration::from_secs(5)).await {
        Ok(a) => a,
        Err(ResolveError::PrivateNetworkDisabled) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "局域网目标访问已关闭。请在 Aurora 设置的“安全与访问控制”中开启后重试。",
                "PRIVATE_NETWORK_DISABLED",
            );
        }
        Err(ResolveError::DnsTimeout) => {
            return json_error(StatusCode::GATEWAY_TIMEOUT, "目标域名解析超时，请检查 DNS 或稍后重试。", "TARGET_DNS_TIMEOUT");
        }
        Err(ResolveError::DnsFailed(_)) => {
            return json_error(StatusCode::BAD_GATEWAY, "目标域名解析失败，请检查地址或 DNS。", "TARGET_DNS_FAILED");
        }
    };

    let send_body = req_method != Method::GET && req_method != Method::HEAD && !body_slice.is_empty();
    let req_body = if send_body { Bytes::copy_from_slice(body_slice) } else { Bytes::new() };
    // Release raw buffer & quota as soon as body is extracted.
    drop(raw);
    drop(guards);

    let mut upstream_headers = HeaderMap::new();
    let mut cookies = Vec::new();
    if let Some(pairs) = meta.headers {
        for (k, v) in pairs {
            let key = k.trim();
            if key.is_empty() || key.contains(['\r', '\n', ':']) {
                continue;
            }
            let lower = key.to_ascii_lowercase();
            if is_strip_req_header(&lower) {
                continue;
            }
            let val_str = match v {
                serde_json::Value::String(s) => s,
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            }
            .replace(['\r', '\n'], " ");
            if lower == "cookie" {
                if !val_str.is_empty() {
                    cookies.push(val_str);
                }
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(lower.as_bytes()),
                HeaderValue::from_str(&val_str),
            ) {
                upstream_headers.append(hn, hv);
            }
        }
    }
    if !cookies.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&cookies.join("; ")) {
            upstream_headers.insert(http::header::COOKIE, hv);
        }
    }
    if let Some(host_val) = host_header_value(&parsed) {
        if let Ok(hv) = HeaderValue::from_str(&host_val) {
            upstream_headers.insert(http::header::HOST, hv);
        }
    }
    upstream_headers.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, br, deflate"),
    );
    if parsed.scheme() == "http" {
        upstream_headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    if !upstream_headers.contains_key(http::header::USER_AGENT) {
        upstream_headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
        );
    }
    if !req_body.is_empty() || matches!(req_method, Method::POST | Method::PUT | Method::PATCH) {
        if let Ok(hv) = HeaderValue::from_str(&req_body.len().to_string()) {
            upstream_headers.insert(http::header::CONTENT_LENGTH, hv);
        }
    }

    let upstream_res = match send_pinned_http_request(
        &parsed,
        &addrs,
        req_method.clone(),
        upstream_headers,
        req_body,
        Duration::from_secs(25),
        MAX_UPSTREAM_HEADER_SIZE,
        false,
    )
    .await
    {
        Ok(r) => r,
        Err(msg) => {
            let timed_out = msg.contains("超时");
            return json_error(
                if timed_out { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::BAD_GATEWAY },
                &msg,
                if timed_out { "UPSTREAM_TIMEOUT" } else { "UPSTREAM_ERROR" },
            );
        }
    };

    let status_code = upstream_res.status().as_u16();
    let status_text = upstream_res
        .status()
        .canonical_reason()
        .unwrap_or("")
        .to_string();
    let null_body = req_method == Method::HEAD
        || matches!(status_code, 101 | 103 | 204 | 205 | 304);

    let content_encoding = upstream_res
        .headers()
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let decomp_mode = if null_body {
        ""
    } else {
        match content_encoding.as_str() {
            "gzip" | "x-gzip" => "gzip",
            "br" => "br",
            "deflate" => "deflate",
            _ => "",
        }
    };
    let decompressed = !decomp_mode.is_empty();

    let mut resp_header_pairs = Vec::new();
    for (k, v) in upstream_res.headers().iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if is_strip_resp_header(&lower) {
            continue;
        }
        if decompressed && (lower == "content-encoding" || lower == "content-length") {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            resp_header_pairs.push((k.as_str().to_string(), vs.to_string()));
        }
    }

    let meta_frame = encode_meta_frame(&ResponseMeta {
        status: status_code,
        status_text,
        headers: resp_header_pairs,
    });

    if null_body {
        return Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .header(http::header::CACHE_CONTROL, "no-store")
            .header("X-Accel-Buffering", "no")
            .body(Body::from(meta_frame))
            .unwrap()
            .into_response();
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let decomp_owned = decomp_mode.to_string();
    tokio::spawn(async move {
        if tx.send(Ok(meta_frame)).await.is_err() {
            return;
        }
        let incoming = upstream_res.into_body();
        if decomp_owned.is_empty() {
            let mut body_stream = incoming.into_data_stream();
            while let Some(item) = body_stream.next().await {
                match item {
                    Ok(chunk) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))).await;
                        return;
                    }
                }
            }
        } else {
            let byte_stream = incoming.into_data_stream().map(|res| {
                res.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            });
            let reader = StreamReader::new(byte_stream);
            let mut decoder: Box<dyn AsyncRead + Unpin + Send> = match decomp_owned.as_str() {
                "gzip" => Box::new(GzipDecoder::new(reader)),
                "br" => Box::new(BrotliDecoder::new(reader)),
                "deflate" => Box::new(ZlibDecoder::new(reader)),
                _ => unreachable!(),
            };
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match decoder.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                }
            }
        }
    });

    let out_stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let _unused: HashSet<&str> = HashSet::new();
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header("X-Accel-Buffering", "no")
        .body(Body::from_stream(out_stream))
        .unwrap()
}
