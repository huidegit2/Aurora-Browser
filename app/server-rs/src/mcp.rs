use crate::auth::{random_hex, safe_equal_str};
use crate::downloads::DownloadManager;
use crate::http_client::{host_header_value, send_pinned_http_request};
use crate::security::{resolve_target_addresses, ResolveError};
use crate::storage::{read_json_value, write_file_atomic, write_json};
use crate::tls_manager::TlsManager;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use lol_html::{element, rewrite_str, text, RewriteStrSettings};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use url::Url;

const MAX_FETCH_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMcpConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    token: String,
}

impl Default for StoredMcpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token: String::new(),
        }
    }
}

pub struct McpManager {
    config_path: PathBuf,
    state: Mutex<StoredMcpConfig>,
}

pub struct McpContext {
    pub version: String,
    pub engine_mode: String,
    pub started_at: Instant,
    pub bookmarks_file: PathBuf,
    pub history_file: PathBuf,
    pub allow_private: Arc<AtomicBool>,
    pub active_user_agent: Arc<RwLock<String>>,
    pub tls_manager: Arc<TlsManager>,
    pub download_manager: Arc<DownloadManager>,
    pub rss_mb_fn: fn() -> u64,
}

impl McpManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let config_path = data_dir.join("mcp.json");
        let loaded = fs::read_to_string(&config_path)
            .ok()
            .and_then(|s| serde_json::from_str::<StoredMcpConfig>(&s).ok())
            .unwrap_or_default();
        Arc::new(Self {
            config_path,
            state: Mutex::new(loaded),
        })
    }

    fn persist(&self, cfg: &StoredMcpConfig) -> Result<(), String> {
        let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        write_file_atomic(&self.config_path, json.as_bytes(), 0o600)
            .map_err(|e| format!("保存 MCP 配置失败: {e}"))
    }

    fn generate_token() -> String {
        format!("aurora_mcp_{}", random_hex(24))
    }

    pub fn get_public_config(&self, reveal_token: bool) -> serde_json::Value {
        let guard = self.state.lock().unwrap();
        let has_token = !guard.token.is_empty();
        let preview = if guard.token.len() > 16 {
            format!("{}••••{}", &guard.token[..14], &guard.token[guard.token.len() - 4..])
        } else if has_token {
            "••••".into()
        } else {
            String::new()
        };
        let mut obj = serde_json::json!({
            "enabled": guard.enabled,
            "hasToken": has_token,
            "tokenPreview": preview,
            "endpointPath": "/api/mcp",
            "protocolVersion": "2025-03-26",
            "toolsCount": 8
        });
        if reveal_token && has_token {
            if let Some(m) = obj.as_object_mut() {
                m.insert("token".into(), serde_json::Value::String(guard.token.clone()));
            }
        }
        obj
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<serde_json::Value, String> {
        let mut guard = self.state.lock().unwrap();
        guard.enabled = enabled;
        if enabled && guard.token.is_empty() {
            guard.token = Self::generate_token();
        }
        self.persist(&guard)?;
        drop(guard);
        Ok(self.get_public_config(enabled))
    }

    pub fn rotate_token(&self) -> Result<serde_json::Value, String> {
        let mut guard = self.state.lock().unwrap();
        guard.token = Self::generate_token();
        self.persist(&guard)?;
        drop(guard);
        Ok(self.get_public_config(true))
    }

    pub fn authorize_request(&self, headers: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
        if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if site == "cross-site" || site == "same-site" {
                return Err((StatusCode::FORBIDDEN, "不允许跨站浏览器调用 MCP 接口"));
            }
        }
        let guard = self.state.lock().unwrap();
        if !guard.enabled {
            return Err((StatusCode::FORBIDDEN, "MCP 智能体服务未开启，请在极光设置中启用"));
        }
        if guard.token.is_empty() {
            return Err((StatusCode::UNAUTHORIZED, "MCP 密钥未初始化"));
        }
        let bearer = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .map(str::trim);
        let alt = headers
            .get("x-aurora-mcp-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let candidate = bearer.or(alt).unwrap_or("");
        if candidate.is_empty() || !safe_equal_str(candidate, &guard.token) {
            return Err((StatusCode::UNAUTHORIZED, "MCP Bearer Token 无效"));
        }
        Ok(())
    }
}

fn json_rpc_response(status: StatusCode, val: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Body::from(val.to_string()))
        .unwrap()
}

fn rpc_ok(id: serde_json::Value, result: serde_json::Value) -> Response {
    json_rpc_response(
        StatusCode::OK,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        }),
    )
}

fn rpc_err(id: serde_json::Value, code: i64, message: &str) -> Response {
    json_rpc_response(
        StatusCode::OK,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    )
}

fn tool_text(text: String, is_error: bool) -> serde_json::Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn tool_definitions() -> serde_json::Value {
    serde_json::json!([
        {
            "name": "aurora_status",
            "description": "获取极光浏览器（fnOS Rust 原生服务）的运行状态、内存占用、HTTPS 证书域名与剩余天数、内网代理开关及下载目录数。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "aurora_fetch_page",
            "description": "通过飞牛 NAS 网络抓取指定 http(s) 网页，自动提取页面标题、纯文本正文和主要链接（严格遵循极光内网代理安全策略）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "要抓取的完整 http:// 或 https:// 网址" },
                    "maxChars": { "type": "integer", "description": "返回正文最大字符数（默认 12000，上限 40000）" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "aurora_list_bookmarks",
            "description": "列出极光浏览器中保存的书签，可按关键词或分类筛选。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "可选：按标题或网址模糊过滤" },
                    "category": { "type": "string", "description": "可选：按分类名称筛选" }
                }
            }
        },
        {
            "name": "aurora_add_bookmark",
            "description": "向极光浏览器添加一条快捷书签。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "description": "书签标题" },
                    "url": { "type": "string", "description": "书签 http(s) 网址" },
                    "category": { "type": "string", "description": "分类名（默认「常用网站」）" }
                },
                "required": ["title", "url"]
            }
        },
        {
            "name": "aurora_search_history",
            "description": "搜索或查看极光浏览器最近的浏览历史记录。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "可选：按标题或网址关键词搜索" },
                    "limit": { "type": "integer", "description": "返回条数上限（默认 20，上限 100）" }
                }
            }
        },
        {
            "name": "aurora_list_download_targets",
            "description": "列出飞牛 NAS 上极光浏览器可写入的下载目标目录（包括默认 aurora/downloads 与用户已授权共享目录）。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "aurora_download_url",
            "description": "让飞牛 NAS 直接下载指定 http(s) 文件到飞牛共享文件夹，并同步显示在极光浏览器下载浮窗中。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "要下载的 http:// 或 https:// 直链" },
                    "filename": { "type": "string", "description": "可选：自定义保存文件名" },
                    "targetId": { "type": "string", "description": "可选：目标目录 ID（可先通过 aurora_list_download_targets 获取，默认 default）" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "aurora_list_downloads",
            "description": "查询飞牛 NAS 下载队列与历史记录（含进度、速率、完成状态与目标目录）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "返回记录条数上限（默认 20，上限 100）" }
                }
            }
        }
    ])
}

pub async fn handle_mcp_request(
    mcp: Arc<McpManager>,
    ctx: McpContext,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Err((st, msg)) = mcp.authorize_request(&headers) {
        return json_rpc_response(st, serde_json::json!({ "error": msg }));
    }
    if method == Method::GET {
        return json_rpc_response(
            StatusCode::METHOD_NOT_ALLOWED,
            serde_json::json!({ "error": "Use POST with JSON-RPC 2.0 for Streamable HTTP MCP" }),
        );
    }
    if method != Method::POST {
        return json_rpc_response(
            StatusCode::METHOD_NOT_ALLOWED,
            serde_json::json!({ "error": "Method Not Allowed" }),
        );
    }

    let bytes = match axum::body::to_bytes(body, 512 * 1024).await {
        Ok(b) => b,
        Err(_) => return rpc_err(serde_json::Value::Null, -32700, "Failed to read request body"),
    };
    let req_val: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return rpc_err(serde_json::Value::Null, -32700, "Parse error: invalid JSON"),
    };

    let id = req_val.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let rpc_method = match req_val.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => return rpc_err(id, -32600, "Invalid Request: missing method"),
    };
    let params = req_val
        .get("params")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));

    // JSON-RPC notifications (no id) return 202 Accepted cleanly
    if rpc_method.starts_with("notifications/") {
        return Response::builder()
            .status(StatusCode::ACCEPTED)
            .body(Body::empty())
            .unwrap();
    }

    match rpc_method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26");
            rpc_ok(
                id,
                serde_json::json!({
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "aurora-browser",
                        "version": ctx.version
                    },
                    "instructions": "Aurora-Browser on fnOS: fetch web pages via NAS network, manage bookmarks/history, and trigger NAS file downloads to fnOS shared folders."
                }),
            )
        }
        "ping" => rpc_ok(id, serde_json::json!({})),
        "tools/list" => rpc_ok(id, serde_json::json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = match params.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => return rpc_err(id, -32602, "Invalid params: missing tool name"),
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let res = execute_tool(&ctx, name, &args).await;
            rpc_ok(id, res)
        }
        _ => rpc_err(id, -32601, &format!("Method not found: {rpc_method}")),
    }
}

async fn execute_tool(ctx: &McpContext, name: &str, args: &serde_json::Value) -> serde_json::Value {
    match name {
        "aurora_status" => {
            let tls = ctx.tls_manager.get_status();
            let targets = ctx.download_manager.list_targets();
            let out = serde_json::json!({
                "version": ctx.version,
                "runtime": "rust",
                "engine": ctx.engine_mode,
                "uptimeSeconds": ctx.started_at.elapsed().as_secs(),
                "memoryMB": (ctx.rss_mb_fn)(),
                "allowPrivateNetworkProxy": ctx.allow_private.load(Ordering::Relaxed),
                "https": {
                    "enabled": tls.enabled,
                    "port": tls.port,
                    "mode": tls.mode,
                    "domains": tls.active_cert.as_ref().map(|c| c.domains.clone()).unwrap_or_default(),
                    "daysRemaining": tls.active_cert.as_ref().map(|c| c.days_remaining)
                },
                "downloadTargetsCount": targets.len(),
                "fnosManaged": ctx.download_manager.is_fnos_managed()
            });
            tool_text(serde_json::to_string_pretty(&out).unwrap_or_default(), false)
        }
        "aurora_fetch_page" => {
            let raw_url = args.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .unwrap_or(12000)
                .clamp(200, 40000) as usize;
            match fetch_and_extract_page(ctx, raw_url, max_chars).await {
                Ok(summary) => tool_text(summary, false),
                Err(err) => tool_text(err, true),
            }
        }
        "aurora_list_bookmarks" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let cat = args
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let list = read_json_value(&ctx.bookmarks_file, serde_json::json!([]))
                .as_array()
                .cloned()
                .unwrap_or_default();
            let filtered: Vec<serde_json::Value> = list
                .into_iter()
                .filter(|b| {
                    let title = b.get("title").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    let url = b.get("url").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    let c = b.get("category").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    let ok_q = q.is_empty() || title.contains(&q) || url.contains(&q);
                    let ok_c = cat.is_empty() || c == cat;
                    ok_q && ok_c
                })
                .collect();
            tool_text(serde_json::to_string_pretty(&filtered).unwrap_or_default(), false)
        }
        "aurora_add_bookmark" => {
            let title: String = args
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .chars()
                .take(40)
                .collect();
            let raw_url = args.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
            let category: String = args
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("常用网站")
                .trim()
                .chars()
                .take(20)
                .collect();
            let parsed = match Url::parse(raw_url) {
                Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
                _ => return tool_text("书签网址无效，仅支持 http:// 或 https://".into(), true),
            };
            let final_title = if title.is_empty() {
                parsed.host_str().unwrap_or("未命名网页").to_string()
            } else {
                title
            };
            let item = serde_json::json!({
                "id": format!("bm-{}", chrono::Utc::now().timestamp_millis()),
                "title": final_title,
                "url": parsed.to_string(),
                "category": if category.is_empty() { "常用网站".into() } else { category },
                "color": "#165DFF"
            });
            let mut list = read_json_value(&ctx.bookmarks_file, serde_json::json!([]))
                .as_array()
                .cloned()
                .unwrap_or_default();
            list.push(item.clone());
            if let Err(e) = write_json(&ctx.bookmarks_file, &list) {
                return tool_text(format!("保存书签失败: {e}"), true);
            }
            tool_text(serde_json::to_string_pretty(&item).unwrap_or_default(), false)
        }
        "aurora_search_history" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let list = read_json_value(&ctx.history_file, serde_json::json!([]))
                .as_array()
                .cloned()
                .unwrap_or_default();
            let filtered: Vec<serde_json::Value> = list
                .into_iter()
                .filter(|item| {
                    if q.is_empty() {
                        return true;
                    }
                    let t = item.get("title").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    let u = item.get("url").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    t.contains(&q) || u.contains(&q)
                })
                .take(limit)
                .collect();
            tool_text(serde_json::to_string_pretty(&filtered).unwrap_or_default(), false)
        }
        "aurora_list_download_targets" => {
            let targets = ctx.download_manager.list_targets();
            tool_text(serde_json::to_string_pretty(&targets).unwrap_or_default(), false)
        }
        "aurora_download_url" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let filename = args.get("filename").and_then(|v| v.as_str()).unwrap_or("");
            let target_id = args.get("targetId").and_then(|v| v.as_str());
            match ctx.download_manager.start_url_download(url, filename, target_id) {
                Ok(item) => tool_text(serde_json::to_string_pretty(&item).unwrap_or_default(), false),
                Err((_, msg)) => tool_text(msg, true),
            }
        }
        "aurora_list_downloads" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let mut snap = ctx.download_manager.get_snapshot(None, None);
            if let Some(arr) = snap.get_mut("items").and_then(|v| v.as_array_mut()) {
                arr.truncate(limit);
            }
            tool_text(serde_json::to_string_pretty(&snap).unwrap_or_default(), false)
        }
        _ => tool_text(format!("未知工具: {name}"), true),
    }
}

async fn fetch_and_extract_page(
    ctx: &McpContext,
    raw_url: &str,
    max_chars: usize,
) -> Result<String, String> {
    let mut current_url = raw_url.to_string();
    for _ in 0..=5 {
        let parsed = Url::parse(&current_url)
            .map_err(|_| "网址格式无效，请提供完整 http:// 或 https:// 地址".to_string())?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("仅支持 http:// 或 https:// 协议".into());
        }
        let host = parsed.host_str().ok_or("缺少目标主机名")?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let allow_priv = ctx.allow_private.load(Ordering::Relaxed);
        let addrs = resolve_target_addresses(host, port, allow_priv, Duration::from_secs(6))
            .await
            .map_err(|e| match e {
                ResolveError::PrivateNetworkDisabled => {
                    "局域网目标访问默认关闭，请在极光设置「安全与证书」中开启「允许访问内网」后再抓取内网地址".to_string()
                }
                ResolveError::DnsTimeout => "目标域名解析超时".to_string(),
                ResolveError::DnsFailed(_) => "目标域名解析失败".to_string(),
            })?;

        let mut hdrs = HeaderMap::new();
        if let Some(hv) = host_header_value(&parsed).and_then(|s| HeaderValue::from_str(&s).ok()) {
            hdrs.insert(http::header::HOST, hv);
        }
        let ua = ctx.active_user_agent.read().unwrap().trim().to_string();
        let ua_str = if ua.is_empty() {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        } else {
            ua.as_str()
        };
        if let Ok(hv) = HeaderValue::from_str(ua_str) {
            hdrs.insert(http::header::USER_AGENT, hv);
        }
        hdrs.insert(http::header::ACCEPT, HeaderValue::from_static("text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.5"));
        hdrs.insert(http::header::CONNECTION, HeaderValue::from_static("close"));

        let resp = send_pinned_http_request(
            &parsed,
            &addrs,
            Method::GET,
            hdrs,
            Bytes::new(),
            Duration::from_secs(20),
            64 * 1024,
            false,
        )
        .await?;

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()) {
                if let Ok(next) = parsed.join(loc) {
                    current_url = next.to_string();
                    continue;
                }
            }
        }
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let mut stream = resp.into_body().into_data_stream();
        let mut buf = Vec::new();
        while let Some(item) = stream.next().await {
            let chunk = item.map_err(|e| format!("读取网页失败: {e}"))?;
            let remain = MAX_FETCH_BYTES.saturating_sub(buf.len());
            if remain == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..chunk.len().min(remain)]);
        }
        let raw_text = String::from_utf8_lossy(&buf);
        if !content_type.to_ascii_lowercase().contains("html") {
            let truncated: String = raw_text.chars().take(max_chars).collect();
            return Ok(serde_json::to_string_pretty(&serde_json::json!({
                "url": parsed.to_string(),
                "status": status,
                "contentType": content_type,
                "text": truncated
            }))
            .unwrap_or_default());
        }

        let title = Rc::new(RefCell::new(String::new()));
        let text_out = Rc::new(RefCell::new(String::new()));
        let links = Rc::new(RefCell::new(Vec::<serde_json::Value>::new()));

        let t_ref = title.clone();
        let body_ref = text_out.clone();
        let links_ref = links.clone();
        let base_for_links = parsed.clone();

        let _ = rewrite_str(
            &raw_text,
            RewriteStrSettings {
                element_content_handlers: vec![
                    element!("script, style, noscript, svg", |el| {
                        el.remove();
                        Ok(())
                    }),
                    text!("title", move |t| {
                        if t_ref.borrow().len() < 200 {
                            t_ref.borrow_mut().push_str(t.as_str());
                        }
                        Ok(())
                    }),
                    element!("a[href]", move |el| {
                        if links_ref.borrow().len() < 30 {
                            if let Some(href) = el.get_attribute("href") {
                                if let Ok(abs) = base_for_links.join(href.trim()) {
                                    if abs.scheme() == "http" || abs.scheme() == "https" {
                                        let url_s = abs.to_string();
                                        let mut arr = links_ref.borrow_mut();
                                        if !arr.iter().any(|x| x.as_str() == Some(url_s.as_str())) {
                                            arr.push(serde_json::Value::String(url_s));
                                        }
                                    }
                                }
                            }
                        }
                        Ok(())
                    }),
                    text!("body", move |t| {
                        let mut out = body_ref.borrow_mut();
                        if out.len() < max_chars * 4 {
                            let s = t.as_str().trim();
                            if !s.is_empty() {
                                if !out.is_empty() {
                                    out.push(' ');
                                }
                                out.push_str(s);
                            }
                        }
                        Ok(())
                    }),
                ],
                ..RewriteStrSettings::default()
            },
        );

        let clean_title = title.borrow().split_whitespace().collect::<Vec<_>>().join(" ");
        let clean_text: String = text_out
            .borrow()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(max_chars)
            .collect();
        let extracted_links = links.borrow().clone();

        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "url": parsed.to_string(),
            "status": status,
            "title": clean_title,
            "text": clean_text,
            "links": extracted_links
        }))
        .unwrap_or_default());
    }
    Err("重定向次数过多".into())
}
