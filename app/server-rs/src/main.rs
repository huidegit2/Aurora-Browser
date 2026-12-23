mod acme;
mod auth;
mod downloads;
mod http_client;
mod lite_proxy;
mod mcp;
mod security;
mod storage;
mod tls_manager;
mod transport_fetch;
mod wisp;

use crate::acme::AcmeManager;
use crate::auth::{
    build_session_cookie_header, hash_password, random_hex, validate_new_password, AuthState,
    TOKEN_PARAM,
};
use crate::downloads::DownloadManager;
use crate::http_client::simple_https_request;
use crate::lite_proxy::handle_lite_proxy;
use crate::mcp::{handle_mcp_request, McpContext, McpManager};
use crate::security::is_trusted_browser_request;
use crate::storage::{read_json_value, write_json};
use crate::tls_manager::{is_valid_tls_mode, TlsManager};
use crate::transport_fetch::{handle_transport_fetch, TransportFetchState};
use crate::wisp::handle_wisp_socket;

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{OriginalUri, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::Router;
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::service::TowerToHyperService;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use url::Url;

const MAX_WALLPAPER_IMAGE_LEN: usize = 2 * 1024 * 1024;
const BING_WALLPAPER_TTL_SECS: u64 = 6 * 3600;
const MAX_BING_IMAGE_BYTES: usize = 4 * 1024 * 1024;
const BING_WALLPAPER_COUNT: usize = 8;

static HEX_COLOR_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^#[0-9a-f]{6}$").unwrap());
static CUSTOM_ENGINE_ID_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^custom-[a-zA-Z0-9_-]{1,40}$").unwrap());
static KEYWORD_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-z0-9_-]{1,12}$").unwrap());
static DATA_IMG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^data:image/(png|jpeg|jpg|webp|gif);base64,[a-zA-Z0-9+/=\s]+$").unwrap()
});
static SCHEME_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*:").unwrap());

#[derive(Clone)]
struct BingItem {
    url: String,
    title: String,
    copyright: String,
    startdate: String,
}

#[derive(Default)]
struct BingCache {
    fetched_at: Option<Instant>,
    items: Vec<BingItem>,
    images: HashMap<String, (Vec<u8>, String)>,
}

#[derive(Clone, Copy)]
struct ConnectionMeta {
    remote_addr: SocketAddr,
    is_tls: bool,
}

struct AppState {
    version: String,
    http_port: u16,
    https_port: u16,
    started_at: Instant,
    www_dir: PathBuf,
    vendor_dirs: Vec<(&'static str, PathBuf)>,
    engine_mode: String,
    bookmarks_file: PathBuf,
    history_file: PathBuf,
    settings_file: PathBuf,
    auth: Arc<AuthState>,
    allow_private: Arc<AtomicBool>,
    private_locked: bool,
    active_user_agent: Arc<RwLock<String>>,
    download_mode: Arc<RwLock<String>>,
    download_target_id: Arc<RwLock<String>>,
    tls_manager: Arc<TlsManager>,
    acme_manager: Arc<AcmeManager>,
    mcp_manager: Arc<McpManager>,
    download_manager: Arc<DownloadManager>,
    transport_fetch: Arc<TransportFetchState>,
    bing_cache: Mutex<BingCache>,
}

fn default_bookmarks_json() -> serde_json::Value {
    serde_json::json!([
        { "id": "bm-1", "title": "必应搜索", "url": "https://cn.bing.com", "category": "常用网站", "color": "#0FC6C2" },
        { "id": "bm-2", "title": "Bilibili", "url": "https://www.bilibili.com", "category": "常用网站", "color": "#FB7299" },
        { "id": "bm-3", "title": "GitHub", "url": "https://github.com", "category": "常用网站", "color": "#24292F" },
        { "id": "bm-4", "title": "OpenAI", "url": "https://openai.com", "category": "常用网站", "color": "#10A37F" },
        { "id": "bm-5", "title": "Gemini", "url": "https://gemini.google.com", "category": "常用网站", "color": "#4796E3" },
        { "id": "bm-6", "title": "Muse", "url": "https://muse.ai", "category": "常用网站", "color": "#7B61FF" }
    ])
}

fn default_settings_json() -> serde_json::Value {
    serde_json::json!({
        "searchEngine": "bing",
        "customSearchEngines": [],
        "theme": "system",
        "homepageMode": "dashboard",
        "homepageUrl": "",
        "showHeroClock": true,
        "showHeroSearch": true,
        "showHeroBookmarks": true,
        "wallpaperMode": "default",
        "wallpaperColor": "#0f172a",
        "wallpaperImage": "",
        "wallpaperBlur": 0,
        "restoreSession": true,
        "userAgentMode": "auto",
        "customUserAgent": "",
        "maxHistory": 200,
        "allowPrivateNetworkProxy": false,
        "autoSleepMinutes": 0,
        "downloadMode": "nas",
        "downloadTargetId": "default",
        "tabLayout": "horizontal",
        "verticalTabsCollapsed": false,
        "preferredKernel": "scramjet"
    })
}

fn resolve_effective_ua(settings: &serde_json::Value) -> String {
    let mode = settings
        .get("userAgentMode")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");
    match mode {
        "auto" => String::new(),
        "custom" => settings
            .get("customUserAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .replace(['\r', '\n'], " ")
            .trim()
            .chars()
            .take(512)
            .collect(),
        "desktop-chrome" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".into(),
        "desktop-safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15".into(),
        "mobile-iphone" => "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1".into(),
        "mobile-android" => "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36".into(),
        _ => String::new(),
    }
}

fn read_manifest_version(base_dir: &Path) -> String {
    let candidates = [
        base_dir.join("manifest"),
        base_dir.join("../manifest"),
        base_dir.join("../../manifest"),
    ];
    for p in candidates {
        if let Ok(raw) = std::fs::read_to_string(&p) {
            for line in raw.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "version" {
                        let ver = v.trim();
                        if !ver.is_empty() {
                            return ver.to_string();
                        }
                    }
                }
            }
        }
    }
    env!("CARGO_PKG_VERSION").to_string()
}

fn discover_vendor_dirs(www_dir: &Path) -> Vec<(&'static str, PathBuf)> {
    // Prefer dedicated app/vendor (Rust FPK layout), fallback to app/server/node_modules (dev layout).
    let app_dir = www_dir.parent().unwrap_or(www_dir);
    let vendor_root = std::env::var("VENDOR_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| app_dir.join("vendor"));
    let nm_root = app_dir.join("server").join("node_modules").join("@mercuryworkshop");

    let pairs: &[(&'static str, &str, &str)] = &[
        ("/scramjet/", "scramjet", "scramjet/dist"),
        ("/controller/", "controller", "scramjet-controller/dist"),
        ("/utils/", "utils", "scramjet-utils/dist"),
        ("/epoxy/", "epoxy", "epoxy-transport/dist"),
    ];

    let mut out = Vec::new();
    for &(prefix, vend_sub, nm_sub) in pairs {
        let p1 = vendor_root.join(vend_sub);
        let p2 = nm_root.join(nm_sub);
        if p1.is_dir() {
            out.push((prefix, p1));
        } else if p2.is_dir() {
            out.push((prefix, p2));
        }
    }
    out
}

fn read_rss_mb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    let kb: u64 = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    return (kb + 512) / 1024;
                }
            }
        }
    }
    0
}

fn json_resp(status: StatusCode, val: impl Serialize) -> Response {
    let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(body))
        .unwrap()
}

fn json_resp_with_cookie(status: StatusCode, val: impl Serialize, cookie: String) -> Response {
    let body = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(http::header::SET_COOKIE, cookie)
        .body(Body::from(body))
        .unwrap()
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn conn_meta(req_ext: Option<&ConnectionMeta>) -> (Option<std::net::IpAddr>, bool) {
    match req_ext {
        Some(m) => (Some(m.remote_addr.ip()), m.is_tls),
        None => (None, false),
    }
}

fn guard_api(
    state: &AppState,
    headers: &HeaderMap,
    is_tls: bool,
    query: Option<&str>,
    require_auth: bool,
) -> Option<Response> {
    if !is_trusted_browser_request(headers, is_tls, false) {
        return Some(json_resp(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "不允许来自其他页面的管理请求", "code": "UNTRUSTED_ORIGIN" }),
        ));
    }
    if require_auth {
        let qt = query_param(query, TOKEN_PARAM);
        if !state.auth.is_authorized(headers, qt.as_deref()) {
            return Some(json_resp(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "Unauthorized" }),
            ));
        }
    }
    None
}

async fn read_json_body(body: Body, max_bytes: usize) -> Result<serde_json::Value, String> {
    let bytes = axum::body::to_bytes(body, max_bytes)
        .await
        .map_err(|_| "请求体过大或读取失败".to_string())?;
    if bytes.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(&bytes).map_err(|_| "请求体 JSON 格式无效".to_string())
}

fn mime_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "wasm" => "application/wasm",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}

fn safe_join_dir(base: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim_start_matches('/');
    let mut out = base.to_path_buf();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if out.starts_with(base) {
        Some(out)
    } else {
        None
    }
}

async fn serve_file_path(
    file_path: &Path,
    cache_control: &str,
    cross_origin_isolated: bool,
) -> Option<Response> {
    let data = tokio::fs::read(file_path).await.ok()?;
    let mut rb = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, mime_for_path(file_path))
        .header(http::header::CACHE_CONTROL, cache_control)
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if cross_origin_isolated {
        rb = rb
            .header(HeaderName::from_static("cross-origin-opener-policy"), "same-origin")
            .header(HeaderName::from_static("cross-origin-embedder-policy"), "credentialless");
    }
    Some(rb.body(Body::from(data)).unwrap())
}

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------

async fn route_healthz(State(state): State<Arc<AppState>>) -> Response {
    let tls_status = state.tls_manager.get_status();
    let body = serde_json::json!({
        "status": "ok",
        "version": state.version,
        "engine": state.engine_mode,
        "runtime": "rust",
        "https": tls_status.enabled,
        "uptime": state.started_at.elapsed().as_secs()
    })
    .to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(body))
        .unwrap()
}

async fn route_ca_crt(State(state): State<Arc<AppState>>) -> Response {
    match state.tls_manager.get_ca_cert_der() {
        Some(der) => Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/x-x509-ca-cert")
            .header(http::header::CONTENT_DISPOSITION, "attachment; filename=\"aurora-ca.crt\"")
            .header(http::header::CACHE_CONTROL, "no-cache")
            .body(Body::from(der))
            .unwrap(),
        None => (StatusCode::NOT_FOUND, "CA not ready").into_response(),
    }
}

async fn route_ca_mobileconfig(State(state): State<Arc<AppState>>) -> Response {
    match state.tls_manager.build_ca_mobileconfig() {
        Some(xml) => Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/x-apple-aspen-config")
            .header(
                http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"aurora-ca.mobileconfig\"",
            )
            .header(http::header::CACHE_CONTROL, "no-cache")
            .body(Body::from(xml))
            .unwrap(),
        None => (StatusCode::NOT_FOUND, "CA not ready").into_response(),
    }
}

async fn route_wisp(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    let qt = query_param(uri.query(), TOKEN_PARAM);
    if !is_trusted_browser_request(&headers, is_tls, true)
        || !state.auth.is_authorized(&headers, qt.as_deref())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let allow_priv = state.allow_private.clone();
    ws.on_upgrade(move |socket| handle_wisp_socket(socket, allow_priv))
}

async fn route_lite_proxy(
    State(state): State<Arc<AppState>>,
    AxumPath(encoded): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let qt = query_param(uri.query(), TOKEN_PARAM);
    if !state.auth.is_authorized(&headers, qt.as_deref()) {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from("Unauthorized"))
            .unwrap();
    }
    handle_lite_proxy(
        encoded,
        uri.query().map(|s| s.to_string()),
        method,
        headers,
        body,
        state.allow_private.clone(),
        state.active_user_agent.clone(),
        state.download_mode.clone(),
        state.download_manager.clone(),
    )
    .await
}

async fn route_auth_status(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), false) {
        return err;
    }
    let qt = query_param(uri.query(), TOKEN_PARAM);
    let configured = state.auth.has_configured_auth();
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "authRequired": true,
            "setupRequired": !configured,
            "envLocked": state.auth.is_env_locked(),
            "authenticated": state.auth.is_authorized(&headers, qt.as_deref())
        }),
    )
}

async fn route_auth_setup(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (ip, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), false) {
        return err;
    }
    if state.auth.is_env_locked() {
        return json_resp(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "已通过环境变量 AUTH_TOKEN 锁定，无需初始化" }),
        );
    }
    if state.auth.has_configured_auth() {
        return json_resp(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "已设置访问密码，请直接解锁" }),
        );
    }
    let payload = read_json_body(body, 64 * 1024).await.unwrap_or_default();
    let raw_pw = payload.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let password = match validate_new_password(raw_pw) {
        Ok(p) => p,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let next_hash = hash_password(&password);
    let next_secret = random_hex(32);
    let mut current = read_json_value(&state.settings_file, default_settings_json());
    if let Some(obj) = current.as_object_mut() {
        obj.remove("authPassword");
        obj.insert("authPasswordHash".into(), serde_json::Value::String(next_hash.clone()));
        obj.insert("authSessionSecret".into(), serde_json::Value::String(next_secret.clone()));
    }
    if let Err(e) = write_json(&state.settings_file, &current) {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": format!("保存设置失败: {e}") }),
        );
    }
    state.auth.set_credentials(next_hash, next_secret.clone());
    state.auth.clear_failures(ip);
    let cookie = build_session_cookie_header(&headers, is_tls, &next_secret);
    json_resp_with_cookie(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "authEnabled": true, "setupRequired": false }),
        cookie,
    )
}

async fn route_auth_logout(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), false) {
        return err;
    }
    let cookie = build_session_cookie_header(&headers, is_tls, "");
    json_resp_with_cookie(StatusCode::OK, serde_json::json!({ "ok": true }), cookie)
}

async fn route_auth_session(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (ip, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), false) {
        return err;
    }
    if !state.auth.has_configured_auth() {
        return json_resp(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": "请先设置访问密码", "setupRequired": true }),
        );
    }
    let rem = state.auth.lockout_remaining_secs(ip);
    if rem > 0 {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({ "error": format!("尝试次数过多，请 {rem} 秒后再试") }),
        );
    }
    let payload = read_json_body(body, 64 * 1024).await.unwrap_or_default();
    let body_pass = payload.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let qt = query_param(uri.query(), TOKEN_PARAM);
    let ok = state.auth.is_authorized(&headers, qt.as_deref()) || state.auth.verify_secret(body_pass);
    if !ok {
        state.auth.record_failure(ip);
        return json_resp(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": "访问密码错误" }),
        );
    }
    state.auth.clear_failures(ip);
    let secret = state.auth.active_session_secret();
    let cookie = build_session_cookie_header(&headers, is_tls, &secret);
    json_resp_with_cookie(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "authEnabled": true }),
        cookie,
    )
}

async fn route_status(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let tls_info = state.tls_manager.get_status();
    let domains = tls_info
        .active_cert
        .as_ref()
        .map(|c| c.domains.clone())
        .unwrap_or_default();
    let days = tls_info.active_cert.as_ref().map(|c| c.days_remaining);
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "engine": state.engine_mode,
            "runtime": "rust",
            "httpPort": state.http_port,
            "privateNetworkProxy": state.allow_private.load(Ordering::Relaxed),
            "privateNetworkProxyLocked": state.private_locked,
            "https": {
                "enabled": tls_info.enabled,
                "port": tls_info.port,
                "mode": tls_info.mode,
                "domains": domains,
                "daysRemaining": days
            },
            "version": state.version,
            "uptime": state.started_at.elapsed().as_secs(),
            "memoryMB": read_rss_mb()
        }),
    )
}

// --- TLS & ACME API ---

async fn route_tls_status(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "tls": state.tls_manager.get_status(),
            "acme": state.acme_manager.get_state()
        }),
    )
}

async fn route_tls_mode(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 64 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let mode = data
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !is_valid_tls_mode(&mode) {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "不支持的证书模式" }));
    }
    let mut current = read_json_value(&state.settings_file, default_settings_json());
    if let Some(obj) = current.as_object_mut() {
        obj.insert("tlsMode".into(), serde_json::Value::String(mode.clone()));
    }
    let _ = write_json(&state.settings_file, &current);
    let tls = state
        .tls_manager
        .init_and_reload(Some(&mode))
        .unwrap_or_else(|_| state.tls_manager.get_status());
    json_resp(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "tls": tls, "acme": state.acme_manager.get_state() }),
    )
}

async fn route_tls_custom_post(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 512 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let cert_pem = data.get("certPem").and_then(|v| v.as_str()).unwrap_or("");
    let key_pem = data.get("keyPem").and_then(|v| v.as_str()).unwrap_or("");
    match state.tls_manager.save_custom_cert(cert_pem, key_pem) {
        Ok(tls) => {
            let mut current = read_json_value(&state.settings_file, default_settings_json());
            if let Some(obj) = current.as_object_mut() {
                obj.insert("tlsMode".into(), serde_json::Value::String("custom".into()));
            }
            let _ = write_json(&state.settings_file, &current);
            json_resp(
                StatusCode::OK,
                serde_json::json!({ "ok": true, "tls": tls, "acme": state.acme_manager.get_state() }),
            )
        }
        Err(e) => json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    }
}

async fn route_tls_custom_delete(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let mut current = read_json_value(&state.settings_file, default_settings_json());
    if current.get("tlsMode").and_then(|v| v.as_str()) == Some("custom") {
        if let Some(obj) = current.as_object_mut() {
            obj.insert("tlsMode".into(), serde_json::Value::String("auto".into()));
        }
        let _ = write_json(&state.settings_file, &current);
    }
    let tls = state
        .tls_manager
        .clear_custom_cert()
        .unwrap_or_else(|_| state.tls_manager.get_status());
    json_resp(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "tls": tls, "acme": state.acme_manager.get_state() }),
    )
}

async fn route_tls_fnos_refresh(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    state.tls_manager.probe_fnos_certs();
    let tls = state
        .tls_manager
        .init_and_reload(None)
        .unwrap_or_else(|_| state.tls_manager.get_status());
    json_resp(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "tls": tls, "acme": state.acme_manager.get_state() }),
    )
}

async fn route_acme_config(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 128 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    match state.acme_manager.save_config(&data) {
        Ok(_) => json_resp(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "tls": state.tls_manager.get_status(),
                "acme": state.acme_manager.get_state()
            }),
        ),
        Err(e) => json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    }
}

async fn route_acme_issue(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 128 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    if let Some(obj) = data.as_object() {
        if !obj.is_empty() {
            if let Err(e) = state.acme_manager.save_config(&data) {
                return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e }));
            }
        }
    }
    let cur = state.acme_manager.get_state();
    if cur.job.status == "running" {
        return json_resp(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "已有证书申请任务正在进行中", "acme": cur }),
        );
    }
    let cfg = state.acme_manager.read_config();
    if cfg.domains.is_empty() {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "请先填写要申请证书的域名" }),
        );
    }
    let acme = state.acme_manager.clone();
    let settings_file = state.settings_file.clone();
    tokio::spawn(async move {
        match acme.issue_certificate().await {
            Ok(_) => {
                let mut cur_s = read_json_value(&settings_file, default_settings_json());
                if let Some(obj) = cur_s.as_object_mut() {
                    obj.insert("tlsMode".into(), serde_json::Value::String("acme".into()));
                }
                let _ = write_json(&settings_file, &cur_s);
            }
            Err(e) => println!("[fn-browser] ACME 证书申请失败: {e}"),
        }
    });
    json_resp(
        StatusCode::ACCEPTED,
        serde_json::json!({
            "ok": true,
            "tls": state.tls_manager.get_status(),
            "acme": state.acme_manager.get_state()
        }),
    )
}

async fn route_acme_cert_delete(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let mut current = read_json_value(&state.settings_file, default_settings_json());
    if current.get("tlsMode").and_then(|v| v.as_str()) == Some("acme") {
        if let Some(obj) = current.as_object_mut() {
            obj.insert("tlsMode".into(), serde_json::Value::String("auto".into()));
        }
        let _ = write_json(&state.settings_file, &current);
    }
    let tls = state
        .tls_manager
        .clear_acme_cert()
        .unwrap_or_else(|_| state.tls_manager.get_status());
    json_resp(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "tls": tls, "acme": state.acme_manager.get_state() }),
    )
}

// --- MCP Server & Management API ---

async fn route_mcp_endpoint(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = McpContext {
        version: state.version.clone(),
        engine_mode: state.engine_mode.clone(),
        started_at: state.started_at,
        bookmarks_file: state.bookmarks_file.clone(),
        history_file: state.history_file.clone(),
        allow_private: state.allow_private.clone(),
        active_user_agent: state.active_user_agent.clone(),
        tls_manager: state.tls_manager.clone(),
        download_manager: state.download_manager.clone(),
        rss_mb_fn: read_rss_mb,
    };
    handle_mcp_request(state.mcp_manager.clone(), ctx, method, headers, body).await
}

async fn route_mcp_config_get(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let reveal = query_param(uri.query(), "reveal").as_deref() == Some("1");
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "mcp": state.mcp_manager.get_public_config(reveal)
        }),
    )
}

async fn route_mcp_config_put(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 64 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let Some(enabled) = data.get("enabled").and_then(|v| v.as_bool()) else {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "enabled must be a boolean" }));
    };
    match state.mcp_manager.set_enabled(enabled) {
        Ok(mcp) => json_resp(StatusCode::OK, serde_json::json!({ "ok": true, "mcp": mcp })),
        Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": e })),
    }
}

async fn route_mcp_token_rotate(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    match state.mcp_manager.rotate_token() {
        Ok(mcp) => json_resp(StatusCode::OK, serde_json::json!({ "ok": true, "mcp": mcp })),
        Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": e })),
    }
}

// --- Transport Fetch ---

async fn route_transport_fetch(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    handle_transport_fetch(state.transport_fetch.clone(), method, body).await
}

// --- Downloads API ---

async fn route_downloads_events(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    state.download_manager.attach_event_stream().into_response()
}

async fn route_downloads_ingest(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let filename = query_param(uri.query(), "filename")
        .or_else(|| headers.get("x-aurora-filename").and_then(|v| v.to_str().ok()).map(String::from))
        .unwrap_or_default();
    let source_url = query_param(uri.query(), "url")
        .or_else(|| headers.get("x-aurora-source-url").and_then(|v| v.to_str().ok()).map(String::from))
        .unwrap_or_default();
    let target_id = query_param(uri.query(), "targetId")
        .or_else(|| headers.get("x-aurora-target-id").and_then(|v| v.to_str().ok()).map(String::from))
        .unwrap_or_else(|| state.download_target_id.read().unwrap().clone());
    let mime_type = query_param(uri.query(), "mimeType")
        .or_else(|| headers.get("x-aurora-mime-type").and_then(|v| v.to_str().ok()).map(String::from))
        .or_else(|| headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(String::from))
        .unwrap_or_default();
    let total_bytes = query_param(uri.query(), "totalBytes")
        .or_else(|| headers.get("x-aurora-total-bytes").and_then(|v| v.to_str().ok()).map(String::from))
        .or_else(|| headers.get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).map(String::from))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let stream = body
        .into_data_stream()
        .map(|r| r.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string())));

    match state
        .download_manager
        .ingest_stream(
            stream,
            source_url,
            filename,
            mime_type,
            total_bytes,
            Some(&target_id),
            "scramjet".into(),
        )
        .await
    {
        Ok(item) => json_resp(StatusCode::CREATED, item),
        Err((st, msg)) => json_resp(st, serde_json::json!({ "error": msg })),
    }
}

async fn route_downloads_get(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let dm = state.download_mode.read().unwrap().clone();
    let tid = state.download_target_id.read().unwrap().clone();
    json_resp(StatusCode::OK, state.download_manager.get_snapshot(Some(&dm), Some(&tid)))
}

async fn route_downloads_post(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 64 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let url = data.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let filename = data.get("filename").and_then(|v| v.as_str()).unwrap_or("");
    let tid = data
        .get("targetId")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| state.download_target_id.read().unwrap().clone());
    match state.download_manager.start_url_download(url, filename, Some(&tid)) {
        Ok(item) => json_resp(StatusCode::CREATED, item),
        Err((st, msg)) => json_resp(st, serde_json::json!({ "error": msg })),
    }
}

async fn route_downloads_clear(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    json_resp(StatusCode::OK, state.download_manager.clear_finished())
}

async fn route_download_delete(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let delete_file = query_param(uri.query(), "deleteFile").as_deref() == Some("1");
    match state.download_manager.delete_download(&id, delete_file) {
        Some(res) => json_resp(StatusCode::OK, res),
        None => json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "error": "下载记录不存在" })),
    }
}

async fn route_download_cancel(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    match state.download_manager.cancel_download(&id) {
        Some(item) => json_resp(StatusCode::OK, item),
        None => json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "error": "下载记录不存在" })),
    }
}

async fn route_download_retry(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    match state.download_manager.retry_download(&id) {
        Ok(item) => json_resp(StatusCode::OK, item),
        Err((st, msg)) => json_resp(st, serde_json::json!({ "error": msg })),
    }
}

async fn route_download_file(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    state.download_manager.serve_file(&id, method == Method::HEAD).await
}

// --- Bing Wallpaper API ---

async fn fetch_bing_wallpaper(
    state: &AppState,
    need_image: bool,
    requested_idx: i32,
) -> Result<(usize, usize, BingItem, Option<(Vec<u8>, String)>), String> {
    let need_refresh = {
        let cache = state.bing_cache.lock().unwrap();
        cache.items.is_empty()
            || cache
                .fetched_at
                .map(|t| t.elapsed() >= Duration::from_secs(BING_WALLPAPER_TTL_SECS))
                .unwrap_or(true)
    };

    if need_refresh {
        let endpoints = [
            format!("https://cn.bing.com/HPImageArchive.aspx?format=js&idx=0&n={BING_WALLPAPER_COUNT}&mkt=zh-CN"),
            format!("https://www.bing.com/HPImageArchive.aspx?format=js&idx=0&n={BING_WALLPAPER_COUNT}&mkt=zh-CN"),
        ];
        let hdrs = vec![
            ("User-Agent".into(), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36".into()),
            ("Accept-Language".into(), "zh-CN,zh;q=0.9".into()),
        ];
        let mut parsed_items = Vec::new();
        let mut last_err = String::from("Bing wallpaper fetch failed");
        for ep in &endpoints {
            match simple_https_request(ep, Method::GET, &hdrs, Bytes::new(), 256 * 1024, Duration::from_secs(6)).await {
                Ok((200, _, bytes)) => {
                    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        let base_str = if ep.starts_with("https://cn.bing.com") {
                            "https://cn.bing.com"
                        } else {
                            "https://www.bing.com"
                        };
                        let base_url = Url::parse(base_str).unwrap();
                        if let Some(arr) = json.get("images").and_then(|v| v.as_array()) {
                            for img in arr.iter().take(BING_WALLPAPER_COUNT) {
                                let Some(rel) = img.get("url").and_then(|v| v.as_str()) else { continue };
                                let Ok(full) = base_url.join(rel) else { continue };
                                let host = full.host_str().unwrap_or("").to_ascii_lowercase();
                                if full.scheme() != "https" || !(host == "bing.com" || host.ends_with(".bing.com")) {
                                    continue;
                                }
                                let title: String = img.get("title").and_then(|v| v.as_str()).unwrap_or("").chars().take(80).collect();
                                let copyright: String = img.get("copyright").and_then(|v| v.as_str()).unwrap_or("").chars().take(140).collect();
                                let startdate: String = img
                                    .get("startdate")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .chars()
                                    .filter(|c| c.is_ascii_digit() || *c == '-')
                                    .collect();
                                parsed_items.push(BingItem {
                                    url: full.to_string(),
                                    title,
                                    copyright,
                                    startdate,
                                });
                            }
                        }
                        if !parsed_items.is_empty() {
                            break;
                        }
                    }
                }
                Ok((st, _, _)) => last_err = format!("HTTP {st}"),
                Err(e) => last_err = e,
            }
        }
        if parsed_items.is_empty() {
            return Err(last_err);
        }
        let mut cache = state.bing_cache.lock().unwrap();
        let mut next_imgs = HashMap::new();
        for item in &parsed_items {
            if let Some(v) = cache.images.get(&item.url) {
                next_imgs.insert(item.url.clone(), v.clone());
            }
        }
        cache.fetched_at = Some(Instant::now());
        cache.items = parsed_items;
        cache.images = next_imgs;
    }

    let (idx, count, meta, cached_img) = {
        let cache = state.bing_cache.lock().unwrap();
        let count = cache.items.len();
        if count == 0 {
            return Err("No Bing wallpapers available".into());
        }
        let index = requested_idx.rem_euclid(count as i32) as usize;
        let meta = cache.items[index].clone();
        let img = cache.images.get(&meta.url).cloned();
        (index, count, meta, img)
    };

    if need_image && cached_img.is_none() {
        let hdrs = vec![
            ("User-Agent".into(), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36".into()),
        ];
        let (st, resp_hdrs, body) = simple_https_request(
            &meta.url,
            Method::GET,
            &hdrs,
            Bytes::new(),
            MAX_BING_IMAGE_BYTES,
            Duration::from_secs(9),
        )
        .await?;
        if st != 200 {
            return Err(format!("HTTP {st}"));
        }
        let ct = resp_hdrs
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("image/jpeg")
            .split(';')
            .next()
            .unwrap_or("image/jpeg")
            .trim()
            .to_string();
        if !ct.to_ascii_lowercase().starts_with("image/") {
            return Err("Unexpected Bing image content-type".into());
        }
        let pair = (body, ct);
        state
            .bing_cache
            .lock()
            .unwrap()
            .images
            .insert(meta.url.clone(), pair.clone());
        return Ok((idx, count, meta, Some(pair)));
    }
    Ok((idx, count, meta, cached_img))
}

async fn route_bing_meta(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let idx = query_param(uri.query(), "idx")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);
    match fetch_bing_wallpaper(&state, false, idx).await {
        Ok((index, count, meta, _)) => {
            let tag = if meta.startdate.is_empty() { "today" } else { &meta.startdate };
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "index": index,
                    "count": count,
                    "title": meta.title,
                    "copyright": meta.copyright,
                    "startdate": meta.startdate,
                    "imageUrl": format!("/api/wallpaper/bing/image?idx={index}&d={tag}")
                }),
            )
        }
        Err(e) => json_resp(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": format!("获取必应每日壁纸失败：{e}") }),
        ),
    }
}

async fn route_bing_image(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let idx = query_param(uri.query(), "idx")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);
    match fetch_bing_wallpaper(&state, true, idx).await {
        Ok((_, _, _, Some((buf, ct)))) => Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, ct)
            .header(http::header::CACHE_CONTROL, "private, max-age=21600")
            .header(HeaderName::from_static("cross-origin-resource-policy"), "same-origin")
            .body(Body::from(buf))
            .unwrap(),
        Ok(_) => json_resp(StatusCode::BAD_GATEWAY, serde_json::json!({ "error": "壁纸图片为空" })),
        Err(e) => json_resp(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": format!("加载必应壁纸图片失败：{e}") }),
        ),
    }
}

// --- Bookmarks & History API ---

async fn route_bookmarks_get(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    json_resp(StatusCode::OK, read_json_value(&state.bookmarks_file, default_bookmarks_json()))
}

async fn route_bookmarks_post(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 256 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let url_str = data.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if url_str.is_empty() {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "URL is required" }));
    }
    let title: String = data
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("未命名网页")
        .chars()
        .take(40)
        .collect();
    let category: String = data
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("常用网站")
        .chars()
        .take(20)
        .collect();
    let color = data
        .get("color")
        .and_then(|v| v.as_str())
        .filter(|c| HEX_COLOR_RE.is_match(c))
        .unwrap_or("#165DFF")
        .to_string();
    let item = serde_json::json!({
        "id": format!("bm-{}", Utc::now().timestamp_millis()),
        "title": title,
        "url": url_str,
        "category": category,
        "color": color
    });
    let mut list = read_json_value(&state.bookmarks_file, default_bookmarks_json())
        .as_array()
        .cloned()
        .unwrap_or_default();
    list.push(item.clone());
    let _ = write_json(&state.bookmarks_file, &list);
    json_resp(StatusCode::CREATED, item)
}

async fn route_bookmarks_import(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 3 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let Some(raw_items) = data.get("items").and_then(|v| v.as_array()) else {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "items must be an array" }));
    };
    if raw_items.len() > 500 {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "单次最多导入 500 条书签" }));
    }
    let replace = data.get("mode").and_then(|v| v.as_str()) == Some("replace");
    let mut existing = if replace {
        Vec::new()
    } else {
        read_json_value(&state.bookmarks_file, default_bookmarks_json())
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let mut seen: HashSet<String> = existing
        .iter()
        .filter_map(|b| b.get("url").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let palette = ["#165DFF", "#0FC6C2", "#FB7299", "#10A37F", "#4796E3", "#7B61FF", "#F59E0B"];
    let now = Utc::now().timestamp_millis();
    let mut imported = 0usize;
    let mut skipped = 0usize;
    for (i, raw) in raw_items.iter().enumerate() {
        let Some(obj) = raw.as_object() else {
            skipped += 1;
            continue;
        };
        let raw_url = obj.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
        let Ok(parsed) = Url::parse(raw_url) else {
            skipped += 1;
            continue;
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            skipped += 1;
            continue;
        }
        let norm_url = parsed.to_string();
        let key = norm_url.to_ascii_lowercase();
        if !seen.insert(key) {
            skipped += 1;
            continue;
        }
        let host = parsed.host_str().unwrap_or("未命名网页");
        let title_raw = obj.get("title").and_then(|v| v.as_str()).unwrap_or(host).trim();
        let title: String = if title_raw.is_empty() { host } else { title_raw }.chars().take(40).collect();
        let cat_raw = obj.get("category").and_then(|v| v.as_str()).unwrap_or("导入书签").trim();
        let category: String = if cat_raw.is_empty() { "导入书签" } else { cat_raw }.chars().take(20).collect();
        let color = obj
            .get("color")
            .and_then(|v| v.as_str())
            .filter(|c| HEX_COLOR_RE.is_match(c))
            .unwrap_or(palette[(existing.len() + i) % palette.len()]);
        existing.push(serde_json::json!({
            "id": format!("bm-{now}-{i}"),
            "title": title,
            "url": norm_url,
            "category": category,
            "color": color
        }));
        imported += 1;
    }
    let _ = write_json(&state.bookmarks_file, &existing);
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "imported": imported,
            "skipped": skipped,
            "total": existing.len(),
            "bookmarks": existing
        }),
    )
}

async fn route_bookmark_put(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 256 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let mut list = read_json_value(&state.bookmarks_file, default_bookmarks_json())
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(idx) = list.iter().position(|b| b.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) else {
        return json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "error": "Bookmark not found" }));
    };
    let raw_url = data.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
    let Ok(parsed) = Url::parse(raw_url) else {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "URL 格式无效" }));
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "仅支持 http:// 或 https:// 网址" }));
    }
    let existing = list[idx].clone();
    let old_title = existing.get("title").and_then(|v| v.as_str()).unwrap_or("未命名网页");
    let old_cat = existing.get("category").and_then(|v| v.as_str()).unwrap_or("常用网站");
    let old_color = existing.get("color").and_then(|v| v.as_str()).filter(|c| HEX_COLOR_RE.is_match(c)).unwrap_or("#165DFF");
    let new_title_raw = data.get("title").and_then(|v| v.as_str()).unwrap_or(old_title).trim();
    let new_title: String = if new_title_raw.is_empty() { "未命名网页" } else { new_title_raw }.chars().take(40).collect();
    let new_cat_raw = data.get("category").and_then(|v| v.as_str()).unwrap_or(old_cat).trim();
    let new_cat: String = if new_cat_raw.is_empty() { "常用网站" } else { new_cat_raw }.chars().take(20).collect();
    let new_color = data.get("color").and_then(|v| v.as_str()).filter(|c| HEX_COLOR_RE.is_match(c)).unwrap_or(old_color).to_string();
    let mut updated = existing;
    if let Some(obj) = updated.as_object_mut() {
        obj.insert("title".into(), serde_json::Value::String(new_title));
        obj.insert("url".into(), serde_json::Value::String(parsed.to_string()));
        obj.insert("category".into(), serde_json::Value::String(new_cat));
        obj.insert("color".into(), serde_json::Value::String(new_color));
    }
    list[idx] = updated.clone();
    let _ = write_json(&state.bookmarks_file, &list);
    json_resp(StatusCode::OK, updated)
}

async fn route_bookmark_delete(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let mut list = read_json_value(&state.bookmarks_file, default_bookmarks_json())
        .as_array()
        .cloned()
        .unwrap_or_default();
    list.retain(|b| b.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
    let _ = write_json(&state.bookmarks_file, &list);
    json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
}

fn history_url_key(url: &str) -> String {
    Url::parse(url).map(|u| u.to_string()).unwrap_or_else(|_| url.to_string())
}

async fn route_history_get(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    json_resp(StatusCode::OK, read_json_value(&state.history_file, serde_json::json!([])))
}

async fn route_history_post(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 128 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let url = data.get("url").and_then(|v| v.as_str()).unwrap_or("");
    if url.is_empty() || url.starts_with("fn://") {
        return json_resp(StatusCode::OK, serde_json::json!({ "ok": true }));
    }
    let settings = read_json_value(&state.settings_file, default_settings_json());
    let max_hist = settings.get("maxHistory").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
    let key = history_url_key(url);
    let mut list = read_json_value(&state.history_file, serde_json::json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    list.retain(|item| {
        item.get("url")
            .and_then(|v| v.as_str())
            .map(history_url_key)
            .as_deref()
            != Some(key.as_str())
    });
    let title: String = data
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or(url)
        .chars()
        .take(80)
        .collect();
    list.insert(
        0,
        serde_json::json!({
            "id": format!("his-{}", Utc::now().timestamp_millis()),
            "title": title,
            "url": url,
            "visitedAt": Utc::now().to_rfc3339()
        }),
    );
    if list.len() > max_hist {
        list.truncate(max_hist);
    }
    let _ = write_json(&state.history_file, &list);
    json_resp(StatusCode::CREATED, serde_json::json!({ "ok": true }))
}

async fn route_history_clear(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let _ = write_json(&state.history_file, &serde_json::json!([]));
    json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
}

async fn route_history_delete_entry(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let data = match read_json_body(body, 64 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let url = data.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
    if url.is_empty() {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "URL is required" }));
    }
    let key = history_url_key(url);
    let mut list = read_json_value(&state.history_file, serde_json::json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    list.retain(|item| {
        item.get("url")
            .and_then(|v| v.as_str())
            .map(history_url_key)
            .as_deref()
            != Some(key.as_str())
    });
    let _ = write_json(&state.history_file, &list);
    json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
}

// --- Settings API ---

fn safe_settings_response(state: &AppState, mut raw: serde_json::Value) -> serde_json::Value {
    let mut merged = default_settings_json();
    if let (Some(dst), Some(src)) = (merged.as_object_mut(), raw.as_object_mut()) {
        for (k, v) in src.iter() {
            if matches!(k.as_str(), "authPassword" | "authPasswordHash" | "authSessionSecret" | "downloadDir") {
                continue;
            }
            dst.insert(k.clone(), v.clone());
        }
        dst.insert(
            "allowPrivateNetworkProxy".into(),
            serde_json::Value::Bool(state.allow_private.load(Ordering::Relaxed)),
        );
        dst.insert(
            "privateNetworkProxyLocked".into(),
            serde_json::Value::Bool(state.private_locked),
        );
        dst.insert(
            "hasAuthPassword".into(),
            serde_json::Value::Bool(state.auth.has_configured_auth()),
        );
        dst.insert(
            "envLocked".into(),
            serde_json::Value::Bool(state.auth.is_env_locked()),
        );
    }
    merged
}

async fn route_settings_get(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let raw = read_json_value(&state.settings_file, default_settings_json());
    json_resp(StatusCode::OK, safe_settings_response(&state, raw))
}

async fn route_settings_put(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    ext: axum::extract::Extension<ConnectionMeta>,
    body: Body,
) -> Response {
    let (_, is_tls) = conn_meta(Some(&ext.0));
    if let Some(err) = guard_api(&state, &headers, is_tls, uri.query(), true) {
        return err;
    }
    let mut patch_val = match read_json_body(body, 3 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let Some(patch) = patch_val.as_object_mut() else {
        return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "Invalid JSON object" }));
    };

    let mut priv_patch: Option<bool> = None;
    if let Some(v) = patch.get("allowPrivateNetworkProxy") {
        let Some(b) = v.as_bool() else {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "allowPrivateNetworkProxy must be a boolean" }));
        };
        if state.private_locked {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "ALLOW_PRIVATE_NETWORK_PROXY is fixed by the server environment" }));
        }
        priv_patch = Some(b);
    }
    if let Some(v) = patch.get("autoSleepMinutes") {
        let valid = v.as_u64().map(|n| matches!(n, 0 | 15 | 30 | 60)).unwrap_or(false);
        if !valid {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "autoSleepMinutes must be 0, 15, 30 or 60" }));
        }
    }
    if let Some(v) = patch.get("customSearchEngines").cloned() {
        match normalize_custom_engines(&v) {
            Ok(engines) => {
                patch.insert("customSearchEngines".into(), engines);
            }
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
        }
    }
    for bk in ["restoreSession", "showHeroClock", "showHeroSearch", "showHeroBookmarks", "verticalTabsCollapsed"] {
        if let Some(v) = patch.get(bk) {
            if !v.is_boolean() {
                return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": format!("{bk} must be a boolean") }));
            }
        }
    }
    if let Some(v) = patch.get("tabLayout") {
        if !matches!(v.as_str(), Some("horizontal" | "vertical")) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "tabLayout must be horizontal or vertical" }));
        }
    }
    if let Some(v) = patch.get("preferredKernel") {
        if !matches!(v.as_str(), Some("scramjet" | "lite")) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "preferredKernel must be scramjet or lite" }));
        }
    }
    if let Some(v) = patch.get("homepageMode") {
        if !matches!(v.as_str(), Some("dashboard" | "custom")) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "homepageMode must be dashboard or custom" }));
        }
    }
    if let Some(v) = patch.get("homepageUrl").cloned() {
        let Some(s) = v.as_str() else {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "自定义首页网址格式无效或过长" }));
        };
        if s.len() > 512 {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "自定义首页网址格式无效或过长" }));
        }
        let trimmed = s.trim();
        if trimmed.is_empty() {
            patch.insert("homepageUrl".into(), serde_json::Value::String(String::new()));
        } else {
            let candidate = if SCHEME_RE.is_match(trimmed) {
                trimmed.to_string()
            } else {
                format!("https://{trimmed}")
            };
            let Ok(parsed) = Url::parse(&candidate) else {
                return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "自定义首页网址格式无效" }));
            };
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "自定义首页仅支持 http:// 或 https:// 网址" }));
            }
            patch.insert("homepageUrl".into(), serde_json::Value::String(parsed.to_string()));
        }
    }
    if let Some(v) = patch.get("wallpaperMode") {
        if !matches!(v.as_str(), Some("default" | "bing" | "color" | "image")) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "wallpaperMode must be default, bing, color or image" }));
        }
    }
    if let Some(v) = patch.get("wallpaperColor") {
        if !v.as_str().map(|s| HEX_COLOR_RE.is_match(s)).unwrap_or(false) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "wallpaperColor must be a six-digit hex color" }));
        }
    }
    if let Some(v) = patch.get("wallpaperImage").cloned() {
        match validate_wallpaper_image(&v) {
            Ok(clean) => {
                patch.insert("wallpaperImage".into(), serde_json::Value::String(clean));
            }
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
        }
    }
    if let Some(v) = patch.get("wallpaperBlur") {
        let valid = v.as_f64().filter(|n| n.is_finite() && *n >= 0.0 && *n <= 24.0);
        match valid {
            Some(n) => {
                patch.insert("wallpaperBlur".into(), serde_json::json!(n.round() as i64));
            }
            None => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "wallpaperBlur must be between 0 and 24" })),
        }
    }
    if let Some(v) = patch.get("userAgentMode") {
        if !matches!(
            v.as_str(),
            Some("auto" | "custom" | "desktop-chrome" | "desktop-safari" | "mobile-iphone" | "mobile-android")
        ) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "userAgentMode is invalid" }));
        }
    }
    if let Some(v) = patch.get("customUserAgent").cloned() {
        let Some(s) = v.as_str() else {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "customUserAgent must be a string up to 512 chars" }));
        };
        if s.len() > 512 {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "customUserAgent must be a string up to 512 chars" }));
        }
        patch.insert(
            "customUserAgent".into(),
            serde_json::Value::String(s.replace(['\r', '\n'], " ").trim().to_string()),
        );
    }
    if let Some(v) = patch.get("downloadMode") {
        if !matches!(v.as_str(), Some("nas" | "browser")) {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "downloadMode must be nas or browser" }));
        }
    }
    if let Some(v) = patch.get("downloadTargetId").cloned() {
        let ok = v
            .as_str()
            .map(|s| state.download_manager.is_valid_target_id(s))
            .unwrap_or(false);
        if !ok {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "指定的下载目录不在飞牛授权目录范围内" }));
        }
        patch.insert(
            "downloadTargetId".into(),
            serde_json::Value::String(v.as_str().unwrap().trim().to_string()),
        );
    }

    patch.remove("downloadDir");
    patch.remove("authPasswordHash");
    patch.remove("authSessionSecret");

    let mut next_auth: Option<(String, String)> = None;
    if let Some(pw_val) = patch.remove("authPassword") {
        if state.auth.is_env_locked() {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "已通过环境变量 AUTH_TOKEN 锁定，无法在界面修改" }),
            );
        }
        let raw_pw = pw_val.as_str().unwrap_or("");
        let checked = match validate_new_password(raw_pw) {
            Ok(p) => p,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
        };
        let next_hash = hash_password(&checked);
        let next_secret = random_hex(32);
        patch.insert("authPasswordHash".into(), serde_json::Value::String(next_hash.clone()));
        patch.insert("authSessionSecret".into(), serde_json::Value::String(next_secret.clone()));
        next_auth = Some((next_hash, next_secret));
    }

    let mut current = read_json_value(&state.settings_file, default_settings_json());
    if let Some(cur_obj) = current.as_object_mut() {
        cur_obj.remove("downloadDir");
        if next_auth.is_some() {
            cur_obj.remove("authPassword");
        }
        for (k, v) in patch.iter() {
            cur_obj.insert(k.clone(), v.clone());
        }
        let valid_custom_ids: HashSet<String> = cur_obj
            .get("customSearchEngines")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|e| e.get("id").and_then(|v| v.as_str()).map(String::from))
            .collect();
        let se = cur_obj.get("searchEngine").and_then(|v| v.as_str()).unwrap_or("bing");
        if !matches!(se, "bing" | "baidu" | "google" | "duckduckgo") && !valid_custom_ids.contains(se) {
            cur_obj.insert("searchEngine".into(), serde_json::Value::String("bing".into()));
        }
    }

    if let Err(e) = write_json(&state.settings_file, &current) {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": format!("保存设置失败: {e}") }),
        );
    }

    if let Some(b) = priv_patch {
        state.allow_private.store(b, Ordering::Relaxed);
    }
    *state.active_user_agent.write().unwrap() = resolve_effective_ua(&current);
    let dm = current
        .get("downloadMode")
        .and_then(|v| v.as_str())
        .filter(|m| matches!(*m, "nas" | "browser"))
        .unwrap_or("nas")
        .to_string();
    *state.download_mode.write().unwrap() = dm;
    let dt = current
        .get("downloadTargetId")
        .and_then(|v| v.as_str())
        .filter(|id| state.download_manager.is_valid_target_id(id))
        .unwrap_or("default")
        .to_string();
    *state.download_target_id.write().unwrap() = dt;

    let mut cookie_hdr = None;
    if let Some((nh, ns)) = next_auth {
        state.auth.set_credentials(nh, ns.clone());
        cookie_hdr = Some(build_session_cookie_header(&headers, is_tls, &ns));
    }

    let safe = safe_settings_response(&state, current);
    match cookie_hdr {
        Some(c) => json_resp_with_cookie(StatusCode::OK, safe, c),
        None => json_resp(StatusCode::OK, safe),
    }
}

fn validate_wallpaper_image(v: &serde_json::Value) -> Result<String, String> {
    let s = v.as_str().ok_or("壁纸地址格式无效")?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_WALLPAPER_IMAGE_LEN {
        return Err("壁纸图片过大，请控制在 1.5MB 以内".into());
    }
    if DATA_IMG_RE.is_match(trimmed) {
        return Ok(trimmed.chars().filter(|c| !c.is_whitespace()).collect());
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        if parsed.scheme() == "http" || parsed.scheme() == "https" {
            return Ok(trimmed.to_string());
        }
    }
    Err("壁纸仅支持 http(s) 图片链接或上传本地图片".into())
}

fn normalize_custom_engines(v: &serde_json::Value) -> Result<serde_json::Value, String> {
    let arr = v.as_array().ok_or("customSearchEngines must be an array")?;
    if arr.len() > 20 {
        return Err("最多添加 20 个自定义搜索引擎".into());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        let obj = item.as_object().ok_or("自定义搜索引擎格式无效")?;
        let id = obj.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
        let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
        let url_str = obj.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
        if !CUSTOM_ENGINE_ID_RE.is_match(id) || !seen.insert(id.to_string()) {
            return Err("自定义搜索引擎标识无效或重复".into());
        }
        if name.is_empty() || name.chars().count() > 32 {
            return Err("搜索引擎名称需为 1-32 个字符".into());
        }
        if url_str.is_empty() || url_str.len() > 512 {
            return Err("搜索地址不能为空且不能超过 512 个字符".into());
        }
        let sample = url_str
            .replace("%s", "aurora")
            .replace("%S", "aurora")
            .replace("{q}", "aurora")
            .replace("{Q}", "aurora");
        let parsed = Url::parse(&sample).map_err(|_| format!("搜索地址格式无效：{name}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("搜索地址仅支持 http:// 或 https://".into());
        }
        let kw = obj
            .get("keyword")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !kw.is_empty() && !KEYWORD_RE.is_match(&kw) {
            return Err("快捷关键字仅支持 1-12 位字母、数字、下划线或短横线".into());
        }
        let entry = if kw.is_empty() {
            serde_json::json!({ "id": id, "name": name, "url": url_str })
        } else {
            serde_json::json!({ "id": id, "name": name, "url": url_str, "keyword": kw })
        };
        out.push(entry);
    }
    Ok(serde_json::Value::Array(out))
}

async fn route_fallback(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let pathname = uri.path();
    if pathname.starts_with("/api/") {
        return json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "error": "API route not found" }));
    }
    if pathname == "/sw.js" {
        if let Some(resp) = serve_file_path(&state.www_dir.join("sw.js"), "no-cache", true).await {
            return resp;
        }
    }
    for (prefix, dir) in &state.vendor_dirs {
        if let Some(rel) = pathname.strip_prefix(prefix) {
            if let Some(fp) = safe_join_dir(dir, rel) {
                if let Some(resp) = serve_file_path(&fp, "public, max-age=3600", true).await {
                    return resp;
                }
            }
            return (StatusCode::NOT_FOUND, "404 Not Found").into_response();
        }
    }
    let rel = if pathname == "/" { "index.html" } else { pathname.trim_start_matches('/') };
    if let Some(fp) = safe_join_dir(&state.www_dir, rel) {
        let isolated = rel == "index.html";
        if let Some(resp) = serve_file_path(&fp, "no-cache", isolated).await {
            return resp;
        }
    }
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("404 Not Found"))
        .unwrap()
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(route_healthz))
        .route("/aurora-ca.crt", get(route_ca_crt))
        .route("/aurora-ca.mobileconfig", get(route_ca_mobileconfig))
        .route("/wisp/", get(route_wisp))
        .route("/lite-proxy/*encoded", any(route_lite_proxy))
        .route("/api/auth/status", get(route_auth_status))
        .route("/api/auth/setup", post(route_auth_setup))
        .route("/api/auth/logout", post(route_auth_logout))
        .route("/api/auth/session", post(route_auth_session))
        .route("/api/status", get(route_status))
        .route("/api/tls/status", get(route_tls_status))
        .route("/api/tls/mode", post(route_tls_mode))
        .route("/api/tls/custom", post(route_tls_custom_post).delete(route_tls_custom_delete))
        .route("/api/tls/fnos/refresh", post(route_tls_fnos_refresh))
        .route("/api/tls/acme/config", put(route_acme_config))
        .route("/api/tls/acme/issue", post(route_acme_issue))
        .route("/api/tls/acme/cert", delete(route_acme_cert_delete))
        .route("/api/mcp", any(route_mcp_endpoint))
        .route("/api/mcp/config", get(route_mcp_config_get).put(route_mcp_config_put))
        .route("/api/mcp/token/rotate", post(route_mcp_token_rotate))
        .route("/api/transport-fetch", any(route_transport_fetch))
        .route("/api/downloads/events", get(route_downloads_events))
        .route("/api/downloads/ingest", post(route_downloads_ingest))
        .route("/api/downloads", get(route_downloads_get).post(route_downloads_post).delete(route_downloads_clear))
        .route("/api/downloads/:id", delete(route_download_delete))
        .route("/api/downloads/:id/cancel", post(route_download_cancel))
        .route("/api/downloads/:id/retry", post(route_download_retry))
        .route("/api/downloads/:id/file", get(route_download_file).head(route_download_file))
        .route("/api/wallpaper/bing", get(route_bing_meta))
        .route("/api/wallpaper/bing/image", get(route_bing_image))
        .route("/api/bookmarks", get(route_bookmarks_get).post(route_bookmarks_post))
        .route("/api/bookmarks/import", post(route_bookmarks_import))
        .route("/api/bookmarks/:id", put(route_bookmark_put).delete(route_bookmark_delete))
        .route("/api/history", get(route_history_get).post(route_history_post).delete(route_history_clear))
        .route("/api/history/entry", delete(route_history_delete_entry))
        .route("/api/settings", get(route_settings_get).put(route_settings_put))
        .fallback(route_fallback)
        .with_state(state)
}

fn normalize_h2_host(parts: &mut http::request::Parts) {
    // HTTP/2 carries the target host in the `:authority` pseudo-header (`uri.authority()`)
    // rather than an HTTP/1.1 `Host` header. Mirror it into `Host` so Origin/Referer checks
    // and handlers work identically across HTTP/1.1 and HTTP/2.
    if !parts.headers.contains_key(http::header::HOST) {
        if let Some(auth) = parts.uri.authority() {
            if let Ok(hv) = http::HeaderValue::from_str(auth.as_str()) {
                parts.headers.insert(http::header::HOST, hv);
            }
        }
    }
}

async fn serve_http_listener(listener: TcpListener, router: Router) {
    loop {
        let Ok((stream, remote_addr)) = listener.accept().await else { continue };
        let _ = stream.set_nodelay(true);
        let svc_router = router.clone();
        tokio::spawn(async move {
            let meta = ConnectionMeta { remote_addr, is_tls: false };
            let svc = tower::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                let mut r = svc_router.clone();
                req.extensions_mut().insert(meta);
                async move {
                    let (mut parts, body) = req.into_parts();
                    normalize_h2_host(&mut parts);
                    let axum_req = Request::from_parts(parts, Body::new(body));
                    r.call(axum_req).await
                }
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), TowerToHyperService::new(svc))
                .await;
        });
    }
}

async fn serve_https_listener(listener: TcpListener, acceptor: TlsAcceptor, router: Router) {
    loop {
        let Ok((stream, remote_addr)) = listener.accept().await else { continue };
        let _ = stream.set_nodelay(true);
        let acc = acceptor.clone();
        let svc_router = router.clone();
        tokio::spawn(async move {
            let Ok(tls_stream) = acc.accept(stream).await else { return };
            let meta = ConnectionMeta { remote_addr, is_tls: true };
            let svc = tower::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                let mut r = svc_router.clone();
                req.extensions_mut().insert(meta);
                async move {
                    let (mut parts, body) = req.into_parts();
                    normalize_h2_host(&mut parts);
                    let axum_req = Request::from_parts(parts, Body::new(body));
                    r.call(axum_req).await
                }
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls_stream), TowerToHyperService::new(svc))
                .await;
        });
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18920);
    let https_port: u16 = std::env::var("HTTPS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18921);

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let www_dir = std::env::var("WWW_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| exe_dir.join("../www"));
    let data_dir = std::env::var("DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| exe_dir.join("../../data"));
    let _ = std::fs::create_dir_all(&data_dir);

    let bookmarks_file = data_dir.join("bookmarks.json");
    let history_file = data_dir.join("history.json");
    let settings_file = data_dir.join("settings.json");

    let _ = read_json_value(&bookmarks_file, default_bookmarks_json());
    let _ = read_json_value(&history_file, serde_json::json!([]));
    let mut init_settings = read_json_value(&settings_file, default_settings_json());

    let env_auth_token = std::env::var("AUTH_TOKEN").unwrap_or_default();
    let env_priv = std::env::var("ALLOW_PRIVATE_NETWORK_PROXY").unwrap_or_default();
    let private_locked = !env_priv.trim().is_empty();
    let initial_priv = if private_locked {
        env_priv.trim() == "1"
    } else {
        init_settings
            .get("allowPrivateNetworkProxy")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };

    let mut initial_hash = String::new();
    let mut initial_secret = String::new();
    if env_auth_token.is_empty() {
        let saved_hash = init_settings
            .get("authPasswordHash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if saved_hash.starts_with("scrypt$") {
            initial_hash = saved_hash.to_string();
            let saved_sec = init_settings
                .get("authSessionSecret")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if saved_sec.len() >= 32 {
                initial_secret = saved_sec.to_string();
            } else {
                initial_secret = random_hex(32);
                if let Some(obj) = init_settings.as_object_mut() {
                    obj.insert("authSessionSecret".into(), serde_json::Value::String(initial_secret.clone()));
                }
                let _ = write_json(&settings_file, &init_settings);
            }
        } else if let Some(plain) = init_settings
            .get("authPassword")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            initial_hash = hash_password(plain);
            initial_secret = random_hex(32);
            if let Some(obj) = init_settings.as_object_mut() {
                obj.remove("authPassword");
                obj.insert("authPasswordHash".into(), serde_json::Value::String(initial_hash.clone()));
                obj.insert("authSessionSecret".into(), serde_json::Value::String(initial_secret.clone()));
            }
            let _ = write_json(&settings_file, &init_settings);
        }
    }

    let allow_private = Arc::new(AtomicBool::new(initial_priv));
    let active_ua = Arc::new(RwLock::new(resolve_effective_ua(&init_settings)));
    let dl_mode = init_settings
        .get("downloadMode")
        .and_then(|v| v.as_str())
        .filter(|m| matches!(*m, "nas" | "browser"))
        .unwrap_or("nas")
        .to_string();
    let dl_target = init_settings
        .get("downloadTargetId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();

    let download_mode = Arc::new(RwLock::new(dl_mode));
    let download_target_id = Arc::new(RwLock::new(dl_target));
    let auth = Arc::new(AuthState::new(env_auth_token, initial_hash, initial_secret));
    let tls_manager = TlsManager::new(&data_dir, settings_file.clone(), https_port);
    let acme_manager = AcmeManager::new(&data_dir, tls_manager.clone());
    let mcp_manager = McpManager::new(&data_dir);
    let download_manager = DownloadManager::new(
        data_dir.clone(),
        allow_private.clone(),
        active_ua.clone(),
        download_target_id.clone(),
    );
    let transport_fetch = Arc::new(TransportFetchState::new(allow_private.clone()));
    let vendor_dirs = discover_vendor_dirs(&www_dir);
    let engine_mode = if vendor_dirs.len() == 4 { "scramjet" } else { "lite" }.to_string();
    let version = read_manifest_version(&www_dir);

    if engine_mode == "scramjet" {
        println!("[fn-browser] Rust 原生 Scramjet + Wisp 内核已就绪");
    } else {
        println!("[fn-browser] 未检测到完整 Scramjet 静态资源，启用 Rust 轻量代理内核");
    }

    let state = Arc::new(AppState {
        version,
        http_port: port,
        https_port,
        started_at: Instant::now(),
        www_dir,
        vendor_dirs,
        engine_mode: engine_mode.clone(),
        bookmarks_file,
        history_file,
        settings_file,
        auth,
        allow_private,
        private_locked,
        active_user_agent: active_ua,
        download_mode,
        download_target_id,
        tls_manager: tls_manager.clone(),
        acme_manager: acme_manager.clone(),
        mcp_manager,
        download_manager,
        transport_fetch,
        bing_cache: Mutex::new(BingCache::default()),
    });

    let router = build_router(state);

    let http_addr = format!("{host}:{port}");
    let http_listener = TcpListener::bind(&http_addr)
        .await
        .unwrap_or_else(|e| panic!("HTTP 监听失败 ({http_addr}): {e}"));
    println!("[fn-browser] 极光浏览器 Rust 服务端已启动: http://{http_addr} (内核: {engine_mode})");

    // Start HTTPS listener with dynamic SNI hot-reloading
    if let Ok(tls_status) = tls_manager.init_and_reload(None) {
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(tls_manager.clone());
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let https_addr = format!("{host}:{https_port}");
        match TcpListener::bind(&https_addr).await {
            Ok(https_listener) => {
                tls_manager.set_https_enabled(true);
                acme_manager.start_auto_renew_scheduler();
                let tls_refresh = tls_manager.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let _ = tls_refresh.init_and_reload(None);
                    }
                });
                let hint = match tls_status.mode.as_str() {
                    "acme" => "ACME 自动证书",
                    "custom" => "自定义外部证书",
                    "fnos" => "飞牛系统证书",
                    "env" => "环境变量指定证书",
                    _ => "根证书下载: /aurora-ca.crt",
                };
                println!("[fn-browser] HTTPS 入口已启动: https://{https_addr}（{hint}）");
                let https_router = router.clone();
                tokio::spawn(async move {
                    serve_https_listener(https_listener, acceptor, https_router).await;
                });
            }
            Err(e) => {
                println!("[fn-browser] HTTPS 监听异常，HTTPS 入口不可用（{e}）");
            }
        }
    }

    serve_http_listener(http_listener, router).await;
}
