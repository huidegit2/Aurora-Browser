use crate::http_client::send_pinned_http_request;
use crate::security::{is_non_public_ip, resolve_target_addresses, ResolveError};
use crate::storage::{read_json, write_json};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{Stream, StreamExt};
use http_body_util::BodyExt;
use once_cell::sync::Lazy;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, watch};
use tokio_util::io::ReaderStream;
use url::Url;

const MAX_RECORDS: usize = 200;
const MAX_CONCURRENT: usize = 4;
const MAX_REDIRECTS: usize = 10;
const PROGRESS_BROADCAST_MS: u128 = 350;
const PROGRESS_PERSIST_MS: u128 = 2500;

static RESERVED_WIN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)").unwrap());
static RFC5987_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)filename\*\s*=\s*(?:utf-8)?''([^;]+)").unwrap());
static QUOTED_FN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)filename\s*=\s*"([^"]+)""#).unwrap());
static BARE_FN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)filename\s*=\s*([^;]+)").unwrap());

const RFC5987_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadTarget {
    pub id: String,
    pub label: String,
    pub path: String,
    pub source: String,
    #[serde(rename = "isDefault")]
    pub is_default: bool,
    pub exists: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDownloadRecord {
    pub id: String,
    pub url: String,
    #[serde(rename = "requestedFilename", default)]
    pub requested_filename: String,
    pub filename: String,
    #[serde(rename = "targetId")]
    pub target_id: String,
    #[serde(rename = "targetLabel")]
    pub target_label: String,
    #[serde(rename = "targetPath")]
    pub target_path: String,
    #[serde(rename = "savedPath", default)]
    pub saved_path: String,
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(rename = "totalBytes", default)]
    pub total_bytes: u64,
    #[serde(rename = "receivedBytes", default)]
    pub received_bytes: u64,
    #[serde(rename = "speedBytesPerSec", default)]
    pub speed_bytes_per_sec: u64,
    pub status: String,
    #[serde(default)]
    pub error: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(rename = "completedAt")]
    pub completed_at: Option<String>,
}

fn default_source() -> String {
    "nas".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicDownloadRecord {
    pub id: String,
    pub url: String,
    pub filename: String,
    #[serde(rename = "targetId")]
    pub target_id: String,
    #[serde(rename = "targetLabel")]
    pub target_label: String,
    #[serde(rename = "targetPath")]
    pub target_path: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: u64,
    #[serde(rename = "receivedBytes")]
    pub received_bytes: u64,
    #[serde(rename = "speedBytesPerSec")]
    pub speed_bytes_per_sec: u64,
    pub status: String,
    pub error: String,
    pub source: String,
    #[serde(rename = "fileExists")]
    pub file_exists: bool,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(rename = "completedAt")]
    pub completed_at: Option<String>,
}

impl StoredDownloadRecord {
    pub fn to_public(&self) -> PublicDownloadRecord {
        let file_exists = self.status == "completed"
            && !self.saved_path.is_empty()
            && Path::new(&self.saved_path).is_file();
        PublicDownloadRecord {
            id: self.id.clone(),
            url: self.url.clone(),
            filename: self.filename.clone(),
            target_id: self.target_id.clone(),
            target_label: self.target_label.clone(),
            target_path: self.target_path.clone(),
            mime_type: self.mime_type.clone(),
            total_bytes: self.total_bytes,
            received_bytes: self.received_bytes,
            speed_bytes_per_sec: self.speed_bytes_per_sec,
            status: self.status.clone(),
            error: self.error.clone(),
            source: self.source.clone(),
            file_exists,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            completed_at: self.completed_at.clone(),
        }
    }
}

#[derive(Clone)]
struct ActiveController {
    cancel_tx: watch::Sender<bool>,
    reserved_path: String,
}

#[derive(Clone)]
struct SseMessage {
    event: String,
    data: String,
}

pub struct DownloadManager {
    data_dir: PathBuf,
    records_file: PathBuf,
    env_download_dir: String,
    env_share_paths: String,
    env_accessible_paths: String,
    allow_private: Arc<AtomicBool>,
    active_user_agent: Arc<RwLock<String>>,
    active_target_id: Arc<RwLock<String>>,
    records: Mutex<Vec<StoredDownloadRecord>>,
    controllers: Mutex<HashMap<String, ActiveController>>,
    queue: Mutex<VecDeque<String>>,
    active_count: Mutex<usize>,
    sse_tx: broadcast::Sender<SseMessage>,
}

pub fn parse_env_path_list(raw: &str) -> Vec<PathBuf> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let delim = if cfg!(windows) {
        if raw.contains(';') {
            ';'
        } else if !raw.contains('\\') && raw.contains(':') {
            ':'
        } else {
            ';'
        }
    } else {
        ':'
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in raw.split(delim) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resolved = normalize_path(Path::new(trimmed));
        let key = if cfg!(windows) {
            resolved.to_string_lossy().to_ascii_lowercase()
        } else {
            resolved.to_string_lossy().into_owned()
        };
        if seen.insert(key) {
            out.push(resolved);
        }
    }
    out
}

fn normalize_path(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(p)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn stable_target_id(prefix: &str, target_path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(target_path.to_string_lossy().as_bytes());
    let hex_str = hex::encode(hasher.finalize());
    format!("{prefix}-{}", &hex_str[..10])
}

fn check_dir_status(dir_path: &Path) -> (bool, bool) {
    if let Ok(meta) = fs::metadata(dir_path) {
        if !meta.is_dir() {
            return (false, false);
        }
        let writable = check_writable(dir_path);
        return (true, writable);
    }
    let mut cursor = dir_path.parent();
    for _ in 0..6 {
        let Some(p) = cursor else { break };
        if let Ok(meta) = fs::metadata(p) {
            if meta.is_dir() {
                return (false, check_writable(p));
            }
        }
        cursor = p.parent();
    }
    (false, false)
}

fn check_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".aurora-wprobe-{}-{}", std::process::id(), rand::random::<u32>()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn parse_content_disposition_filename(header_val: &str) -> String {
    if header_val.trim().is_empty() {
        return String::new();
    }
    if let Some(caps) = RFC5987_RE.captures(header_val) {
        let raw = caps[1].trim().trim_matches(|c| c == '"' || c == '\'');
        return percent_decode_str(raw)
            .decode_utf8()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| raw.to_string());
    }
    if let Some(caps) = QUOTED_FN_RE.captures(header_val) {
        return caps[1].trim().to_string();
    }
    if let Some(caps) = BARE_FN_RE.captures(header_val) {
        return caps[1].trim().trim_matches(|c| c == '"' || c == '\'').to_string();
    }
    String::new()
}

pub fn is_attachment_disposition(header_val: &str) -> bool {
    let trimmed = header_val.trim_start();
    if trimmed.len() < 10 {
        return false;
    }
    if !trimmed[..10].eq_ignore_ascii_case("attachment") {
        return false;
    }
    trimmed.len() == 10 || !trimmed.as_bytes()[10].is_ascii_alphanumeric()
}

pub fn extract_filename_from_url(url_str: &str) -> String {
    let Ok(parsed) = Url::parse(url_str) else {
        return String::new();
    };
    let last = parsed
        .path_segments()
        .and_then(|segs| segs.filter(|s| !s.is_empty()).last())
        .unwrap_or("");
    if last.is_empty() {
        return String::new();
    }
    percent_decode_str(last)
        .decode_utf8()
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| last.to_string())
}

fn extension_from_mime(mime: &str) -> &'static str {
    let clean = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match clean.as_str() {
        "application/pdf" => ".pdf",
        "application/zip" | "application/x-zip-compressed" => ".zip",
        "application/gzip" | "application/x-gzip" => ".gz",
        "application/x-tar" => ".tar",
        "application/x-7z-compressed" => ".7z",
        "application/vnd.rar" | "application/x-rar-compressed" => ".rar",
        "application/vnd.android.package-archive" => ".apk",
        "application/x-apple-diskimage" => ".dmg",
        "application/x-iso9660-image" => ".iso",
        "application/x-msdownload" => ".exe",
        "application/json" => ".json",
        "text/plain" => ".txt",
        "text/csv" => ".csv",
        "text/markdown" => ".md",
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "image/svg+xml" => ".svg",
        "video/mp4" => ".mp4",
        "video/webm" => ".webm",
        "video/x-matroska" => ".mkv",
        "audio/mpeg" => ".mp3",
        "audio/mp4" => ".m4a",
        "audio/flac" => ".flac",
        "audio/ogg" => ".ogg",
        _ => "",
    }
}

pub fn sanitize_filename(raw_name: &str, mime_type: &str) -> String {
    let replaced = raw_name.trim().replace('\\', "/");
    let mut base = replaced
        .split('/')
        .filter(|s| !s.is_empty())
        .last()
        .unwrap_or("")
        .to_string();

    base = base
        .chars()
        .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect::<String>();

    let collapsed = base.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut clean = collapsed.trim().trim_start_matches('.').trim_end_matches('.').trim().to_string();

    if clean.is_empty() || clean == "." || clean == ".." || RESERVED_WIN_RE.is_match(&clean) {
        let stamp = Utc::now().format("%Y%m%d%H%M%S");
        let ext = extension_from_mime(mime_type);
        return format!("download-{stamp}{ext}");
    }

    if clean.chars().count() > 160 {
        let ext = Path::new(&clean)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let safe_ext = if ext.len() <= 16 { ext } else { String::new() };
        let keep = 160usize.saturating_sub(safe_ext.chars().count());
        let stem: String = clean.chars().take(keep).collect();
        let stem = stem.trim();
        clean = format!("{}{}", if stem.is_empty() { "download" } else { stem }, safe_ext);
    }

    if Path::new(&clean).extension().is_none() {
        let ext = extension_from_mime(mime_type);
        if !ext.is_empty() {
            clean.push_str(ext);
        }
    }
    clean
}

pub fn encode_content_disposition_header(filename: &str) -> String {
    let clean = sanitize_filename(filename, "");
    let ascii_fallback: String = clean
        .chars()
        .map(|c| {
            if c.is_ascii() && (c as u32) >= 0x20 && (c as u32) <= 0x7e && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if ascii_fallback.is_empty() { "download".into() } else { ascii_fallback };
    let encoded = utf8_percent_encode(&clean, RFC5987_ENCODE_SET).to_string();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

pub fn is_path_inside_root(candidate: &Path, root: &Path) -> bool {
    let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| normalize_path(root));
    let resolved_cand = if candidate.exists() {
        match fs::canonicalize(candidate) {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else {
        let Some(parent) = candidate.parent() else { return false };
        let Some(name) = candidate.file_name() else { return false };
        let resolved_parent = fs::canonicalize(parent).unwrap_or_else(|_| normalize_path(parent));
        resolved_parent.join(name)
    };
    resolved_cand != resolved_root && resolved_cand.starts_with(&resolved_root)
}

impl DownloadManager {
    pub fn new(
        data_dir: PathBuf,
        allow_private: Arc<AtomicBool>,
        active_user_agent: Arc<RwLock<String>>,
        active_target_id: Arc<RwLock<String>>,
    ) -> Arc<Self> {
        let records_file = data_dir.join("downloads.json");
        let env_download_dir = std::env::var("DOWNLOAD_DIR").unwrap_or_default();
        let env_share_paths = std::env::var("TRIM_DATA_SHARE_PATHS").unwrap_or_default();
        let env_accessible_paths = std::env::var("TRIM_DATA_ACCESSIBLE_PATHS").unwrap_or_default();

        let mut loaded: Vec<StoredDownloadRecord> = if records_file.exists() {
            read_json(&records_file, &Vec::new())
        } else {
            Vec::new()
        };
        let mut changed = false;
        loaded.truncate(MAX_RECORDS);
        let now_iso = Utc::now().to_rfc3339();
        for item in &mut loaded {
            item.speed_bytes_per_sec = 0;
            if item.status == "downloading" || item.status == "queued" {
                item.status = "failed".into();
                item.error = "服务重启，下载已中断，可点击重试".into();
                item.updated_at = now_iso.clone();
                changed = true;
            }
        }
        if changed {
            let _ = write_json(&records_file, &loaded);
        }

        let (sse_tx, _) = broadcast::channel(128);
        Arc::new(Self {
            data_dir,
            records_file,
            env_download_dir,
            env_share_paths,
            env_accessible_paths,
            allow_private,
            active_user_agent,
            active_target_id,
            records: Mutex::new(loaded),
            controllers: Mutex::new(HashMap::new()),
            queue: Mutex::new(VecDeque::new()),
            active_count: Mutex::new(0),
            sse_tx,
        })
    }

    pub fn list_targets(&self) -> Vec<DownloadTarget> {
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        let mut push_target = |id: String, label: String, path: PathBuf, source: &str, is_default: bool| {
            let key = if cfg!(windows) {
                path.to_string_lossy().to_ascii_lowercase()
            } else {
                path.to_string_lossy().into_owned()
            };
            if !seen.insert(key) {
                return;
            }
            let (exists, writable) = check_dir_status(&path);
            targets.push(DownloadTarget {
                id,
                label,
                path: path.to_string_lossy().into_owned(),
                source: source.into(),
                is_default,
                exists,
                writable,
            });
        };

        let explicit = self.env_download_dir.trim();
        let share_paths = parse_env_path_list(&self.env_share_paths);
        let accessible_paths = parse_env_path_list(&self.env_accessible_paths);

        if !explicit.is_empty() {
            let resolved = normalize_path(Path::new(explicit));
            let base = resolved.file_name().and_then(|s| s.to_str()).unwrap_or(explicit);
            push_target(
                "default".into(),
                format!("默认下载目录 ({base})"),
                resolved,
                "env",
                true,
            );
        } else if !share_paths.is_empty() {
            for (idx, sp) in share_paths.into_iter().enumerate() {
                let is_first = idx == 0;
                let folder = sp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("downloads")
                    .to_string();
                let id = if is_first { "default".into() } else { format!("share-{idx}") };
                let label = if is_first {
                    format!("飞牛共享目录 (aurora/{folder})")
                } else {
                    format!("飞牛共享目录 ({folder})")
                };
                push_target(id, label, sp, "share", is_first);
            }
        } else {
            push_target(
                "default".into(),
                "默认下载目录 (本地数据目录)".into(),
                self.data_dir.join("downloads"),
                "local",
                true,
            );
        }

        let mut base_counts: HashMap<String, usize> = HashMap::new();
        for p in &accessible_paths {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            *base_counts.entry(name).or_insert(0) += 1;
        }
        for acc in accessible_paths {
            let base = acc
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| acc.to_string_lossy().into_owned());
            let parent = acc
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let label = if base_counts.get(&base).copied().unwrap_or(0) > 1 && !parent.is_empty() {
                format!("飞牛授权目录 ({parent}/{base})")
            } else {
                format!("飞牛授权目录 ({base})")
            };
            let id = stable_target_id("acc", &acc);
            push_target(id, label, acc, "accessible", false);
        }

        targets
    }

    pub fn is_fnos_managed(&self) -> bool {
        !parse_env_path_list(&self.env_share_paths).is_empty()
            || !parse_env_path_list(&self.env_accessible_paths).is_empty()
    }

    pub fn is_valid_target_id(&self, target_id: &str) -> bool {
        let trimmed = target_id.trim();
        !trimmed.is_empty() && self.list_targets().iter().any(|t| t.id == trimmed)
    }

    pub fn resolve_target_by_id(&self, requested_id: Option<&str>) -> Option<DownloadTarget> {
        let targets = self.list_targets();
        let preferred = requested_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.active_target_id.read().unwrap().clone());
        targets
            .iter()
            .find(|t| t.id == preferred)
            .cloned()
            .or_else(|| targets.into_iter().next())
    }

    fn is_path_authorized(&self, file_path: &Path) -> bool {
        self.list_targets()
            .iter()
            .any(|t| is_path_inside_root(file_path, Path::new(&t.path)))
    }

    fn persist_records(&self) {
        let mut guard = self.records.lock().unwrap();
        if guard.len() > MAX_RECORDS {
            guard.truncate(MAX_RECORDS);
        }
        let _ = write_json(&self.records_file, &*guard);
    }

    fn broadcast_event(&self, event: &str, payload: &impl Serialize) {
        if let Ok(data) = serde_json::to_string(payload) {
            let _ = self.sse_tx.send(SseMessage {
                event: event.into(),
                data,
            });
        }
    }

    fn allocate_unique_path(&self, dir_path: &Path, raw_filename: &str, mime_type: &str) -> Result<(String, PathBuf), String> {
        fs::create_dir_all(dir_path).map_err(|e| format!("无法创建目录: {e}"))?;
        let safe_name = sanitize_filename(raw_filename, mime_type);
        let ext = Path::new(&safe_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let stem = if ext.is_empty() {
            safe_name.clone()
        } else {
            safe_name[..safe_name.len() - ext.len()].to_string()
        };

        let in_flight: HashSet<String> = self
            .controllers
            .lock()
            .unwrap()
            .values()
            .map(|c| c.reserved_path.to_ascii_lowercase())
            .collect();

        for i in 0..1000 {
            let cand_name = if i == 0 {
                safe_name.clone()
            } else {
                format!("{stem} ({i}){ext}")
            };
            let cand_path = dir_path.join(&cand_name);
            if !is_path_inside_root(&cand_path, dir_path) {
                continue;
            }
            if !cand_path.exists()
                && !in_flight.contains(&cand_path.to_string_lossy().to_ascii_lowercase())
            {
                return Ok((cand_name, cand_path));
            }
        }
        let fallback = format!("{stem}-{}{ext}", Utc::now().timestamp_millis());
        let p = dir_path.join(&fallback);
        Ok((fallback, p))
    }

    pub fn get_snapshot(&self, download_mode: Option<&str>, download_target_id: Option<&str>) -> serde_json::Value {
        let targets = self.list_targets();
        let active_target = self.resolve_target_by_id(None);
        let items: Vec<PublicDownloadRecord> = self
            .records
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.to_public())
            .collect();
        let mut map = serde_json::Map::new();
        map.insert("items".into(), serde_json::to_value(items).unwrap());
        map.insert("targets".into(), serde_json::to_value(targets).unwrap());
        map.insert(
            "activeTargetId".into(),
            serde_json::Value::String(
                active_target.map(|t| t.id).unwrap_or_else(|| "default".into()),
            ),
        );
        map.insert("fnosManaged".into(), serde_json::Value::Bool(self.is_fnos_managed()));
        if let Some(m) = download_mode {
            map.insert("downloadMode".into(), serde_json::Value::String(m.into()));
        }
        if let Some(tid) = download_target_id {
            map.insert("downloadTargetId".into(), serde_json::Value::String(tid.into()));
        }
        serde_json::Value::Object(map)
    }

    pub fn attach_event_stream(&self) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
        let initial = self.get_snapshot(None, None).to_string();
        let rx = self.sse_tx.subscribe();
        let stream = async_stream_sse(initial, rx);
        Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(25)).text("ping"))
    }

    pub fn start_url_download(
        self: &Arc<Self>,
        raw_url: &str,
        filename: &str,
        target_id: Option<&str>,
    ) -> Result<PublicDownloadRecord, (StatusCode, String)> {
        let parsed = Url::parse(raw_url.trim())
            .map_err(|_| (StatusCode::BAD_REQUEST, "下载地址格式无效".to_string()))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err((StatusCode::BAD_REQUEST, "仅支持 http:// 或 https:// 下载地址".into()));
        }
        let target = self
            .resolve_target_by_id(target_id)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "未找到可用的下载目录".into()))?;

        let now = Utc::now().to_rfc3339();
        let id = format!("dl-{}-{}", Utc::now().timestamp_millis(), crate::auth::random_hex(3));
        let url_extracted = extract_filename_from_url(parsed.as_str());
        let initial_name = sanitize_filename(
            if filename.trim().is_empty() {
                &url_extracted
            } else {
                filename.trim()
            },
            "",
        );
        let rec = StoredDownloadRecord {
            id: id.clone(),
            url: parsed.to_string(),
            requested_filename: filename.trim().to_string(),
            filename: initial_name,
            target_id: target.id,
            target_label: target.label,
            target_path: target.path,
            saved_path: String::new(),
            mime_type: String::new(),
            total_bytes: 0,
            received_bytes: 0,
            speed_bytes_per_sec: 0,
            status: "queued".into(),
            error: String::new(),
            source: "nas".into(),
            created_at: now.clone(),
            updated_at: now,
            completed_at: None,
        };
        let pub_rec = rec.to_public();
        {
            let mut guard = self.records.lock().unwrap();
            guard.insert(0, rec);
            if guard.len() > MAX_RECORDS {
                guard.truncate(MAX_RECORDS);
            }
        }
        self.persist_records();
        self.queue.lock().unwrap().push_back(id);
        self.broadcast_event("update", &pub_rec);
        self.process_queue();
        Ok(pub_rec)
    }

    fn process_queue(self: &Arc<Self>) {
        loop {
            let next_id = {
                let mut ac = self.active_count.lock().unwrap();
                if *ac >= MAX_CONCURRENT {
                    return;
                }
                let mut q = self.queue.lock().unwrap();
                match q.pop_front() {
                    Some(id) => {
                        *ac += 1;
                        id
                    }
                    None => return,
                }
            };
            let valid = {
                let guard = self.records.lock().unwrap();
                guard.iter().any(|r| r.id == next_id && r.status == "queued")
            };
            if !valid {
                let mut ac = self.active_count.lock().unwrap();
                *ac = ac.saturating_sub(1);
                continue;
            }
            let dm = self.clone();
            tokio::spawn(async move {
                dm.execute_url_download(next_id).await;
            });
        }
    }

    fn update_record(&self, id: &str, f: impl FnOnce(&mut StoredDownloadRecord)) -> Option<PublicDownloadRecord> {
        let mut guard = self.records.lock().unwrap();
        let rec = guard.iter_mut().find(|r| r.id == id)?;
        f(rec);
        Some(rec.to_public())
    }

    async fn execute_url_download(self: Arc<Self>, id: String) {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        self.controllers.lock().unwrap().insert(
            id.clone(),
            ActiveController {
                cancel_tx,
                reserved_path: String::new(),
            },
        );

        let result = self.run_url_hops(&id, &mut cancel_rx).await;

        self.controllers.lock().unwrap().remove(&id);
        {
            let mut ac = self.active_count.lock().unwrap();
            *ac = ac.saturating_sub(1);
        }

        if let Err(err_msg) = result {
            let is_cancelled = *cancel_rx.borrow();
            if let Some(pub_rec) = self.update_record(&id, |r| {
                if is_cancelled {
                    r.status = "cancelled".into();
                    r.error = "已取消下载".into();
                } else {
                    r.status = "failed".into();
                    r.error = err_msg;
                }
                r.speed_bytes_per_sec = 0;
                r.updated_at = Utc::now().to_rfc3339();
            }) {
                self.persist_records();
                self.broadcast_event("update", &pub_rec);
            }
        }
        self.process_queue();
    }

    async fn run_url_hops(
        &self,
        id: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let (mut current_url, requested_filename, target_path) = {
            let guard = self.records.lock().unwrap();
            let rec = guard.iter().find(|r| r.id == id).ok_or("记录不存在")?;
            (rec.url.clone(), rec.requested_filename.clone(), PathBuf::from(&rec.target_path))
        };

        for hop in 0..=MAX_REDIRECTS {
            if *cancel_rx.borrow() {
                return Err("已取消下载".into());
            }
            let parsed = Url::parse(&current_url).map_err(|_| "下载地址格式无效".to_string())?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err("仅支持 http:// 或 https:// 下载地址".into());
            }
            let host = parsed.host_str().ok_or("缺少目标主机名")?;
            let port = parsed.port_or_known_default().unwrap_or(80);
            let allow_priv = self.allow_private.load(Ordering::Relaxed);

            let addrs = resolve_target_addresses(host, port, allow_priv, Duration::from_secs(8))
                .await
                .map_err(|e| -> String {
                    match e {
                        ResolveError::PrivateNetworkDisabled => {
                            "局域网目标访问已关闭，请在「设置 → 安全与证书」中开启后重试".to_string()
                        }
                        ResolveError::DnsTimeout => "目标域名解析超时".to_string(),
                        ResolveError::DnsFailed(_) => "目标域名解析失败".to_string(),
                    }
                })?;

            if let Some(pub_rec) = self.update_record(id, |r| {
                r.status = "downloading".into();
                r.error.clear();
                r.updated_at = Utc::now().to_rfc3339();
            }) {
                self.broadcast_event("update", &pub_rec);
            }

            let private_lan_only = allow_priv && addrs.iter().all(|a| is_non_public_ip(a.ip()));
            let mut headers = HeaderMap::new();
            let ua = self.active_user_agent.read().unwrap().trim().to_string();
            let ua_val = if ua.is_empty() {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            } else {
                ua.as_str()
            };
            if let Ok(hv) = HeaderValue::from_str(ua_val) {
                headers.insert(http::header::USER_AGENT, hv);
            }
            headers.insert(http::header::ACCEPT, HeaderValue::from_static("*/*"));
            headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));

            let resp = tokio::select! {
                _ = cancel_rx.changed() => return Err("已取消下载".into()),
                r = send_pinned_http_request(&parsed, &addrs, Method::GET, headers, Bytes::new(), Duration::from_secs(30), 64 * 1024, private_lan_only) => {
                    r.map_err(|e| format!("连接目标失败：{e}"))?
                }
            };

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = resp.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()) {
                    if hop >= MAX_REDIRECTS {
                        return Err("重定向次数过多".into());
                    }
                    let next = parsed.join(loc).map_err(|_| "目标返回了无效的跳转地址".to_string())?;
                    current_url = next.to_string();
                    continue;
                }
            }
            if !(200..300).contains(&status) {
                return Err(format!("服务器返回 HTTP {status}"));
            }

            let mime_type = resp
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let total_bytes = resp
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let cd_name = resp
                .headers()
                .get(http::header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok())
                .map(parse_content_disposition_filename)
                .unwrap_or_default();
            let url_name = extract_filename_from_url(parsed.as_str());
            let chosen_raw = if !requested_filename.is_empty() {
                requested_filename.clone()
            } else if !cd_name.is_empty() {
                cd_name
            } else {
                url_name
            };

            let (alloc_name, final_path) = self
                .allocate_unique_path(&target_path, &chosen_raw, &mime_type)
                .map_err(|e| format!("无法写入下载目录：{e}"))?;
            let part_path = target_path.join(format!(".aurora-part-{id}"));
            if !is_path_inside_root(&part_path, &target_path) || !is_path_inside_root(&final_path, &target_path) {
                return Err("目标路径超出授权目录范围".into());
            }
            if let Some(ctrl) = self.controllers.lock().unwrap().get_mut(id) {
                ctrl.reserved_path = final_path.to_string_lossy().into_owned();
            }

            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)
                .await
                .map_err(|e| format!("无法写入下载目录：{e}"))?;

            if let Some(pub_rec) = self.update_record(id, |r| {
                r.filename = alloc_name.clone();
                r.mime_type = mime_type.clone();
                r.total_bytes = total_bytes;
                r.received_bytes = 0;
                r.updated_at = Utc::now().to_rfc3339();
            }) {
                self.broadcast_event("update", &pub_rec);
            }

            let mut body_stream = resp.into_body().into_data_stream();
            let mut received: u64 = 0;
            let mut speed_window_start = Instant::now();
            let mut speed_window_bytes: u64 = 0;
            let mut last_broadcast = Instant::now();
            let mut last_persist = Instant::now();

            loop {
                let next_chunk = tokio::select! {
                    _ = cancel_rx.changed() => {
                        drop(file);
                        let _ = fs::remove_file(&part_path);
                        return Err("已取消下载".into());
                    }
                    c = tokio::time::timeout(Duration::from_secs(60), body_stream.next()) => c
                };
                match next_chunk {
                    Err(_) => {
                        drop(file);
                        let _ = fs::remove_file(&part_path);
                        return Err("下载超时，远端无数据响应".into());
                    }
                    Ok(None) => break,
                    Ok(Some(Err(e))) => {
                        drop(file);
                        let _ = fs::remove_file(&part_path);
                        return Err(format!("下载流中断：{e}"));
                    }
                    Ok(Some(Ok(chunk))) => {
                        if let Err(e) = file.write_all(&chunk).await {
                            drop(file);
                            let _ = fs::remove_file(&part_path);
                            return Err(format!("写入磁盘失败：{e}"));
                        }
                        let len = chunk.len() as u64;
                        received += len;
                        speed_window_bytes += len;
                        let elapsed_ms = speed_window_start.elapsed().as_millis();
                        let speed = if elapsed_ms >= 400 {
                            let s = ((speed_window_bytes as u128 * 1000) / elapsed_ms) as u64;
                            speed_window_start = Instant::now();
                            speed_window_bytes = 0;
                            Some(s)
                        } else {
                            None
                        };
                        if last_broadcast.elapsed().as_millis() >= PROGRESS_BROADCAST_MS {
                            last_broadcast = Instant::now();
                            if let Some(pub_rec) = self.update_record(id, |r| {
                                r.received_bytes = received;
                                if let Some(s) = speed {
                                    r.speed_bytes_per_sec = s;
                                }
                                r.updated_at = Utc::now().to_rfc3339();
                            }) {
                                self.broadcast_event("update", &pub_rec);
                            }
                        }
                        if last_persist.elapsed().as_millis() >= PROGRESS_PERSIST_MS {
                            last_persist = Instant::now();
                            self.persist_records();
                        }
                    }
                }
            }

            if let Err(e) = file.flush().await {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(format!("写入磁盘失败：{e}"));
            }
            drop(file);
            if let Err(e) = fs::rename(&part_path, &final_path) {
                let _ = fs::remove_file(&part_path);
                return Err(format!("保存文件失败：{e}"));
            }

            let done_at = Utc::now().to_rfc3339();
            if let Some(pub_rec) = self.update_record(id, |r| {
                r.saved_path = final_path.to_string_lossy().into_owned();
                r.received_bytes = received;
                if r.total_bytes == 0 {
                    r.total_bytes = received;
                }
                r.speed_bytes_per_sec = 0;
                r.status = "completed".into();
                r.error.clear();
                r.updated_at = done_at.clone();
                r.completed_at = Some(done_at);
            }) {
                self.persist_records();
                self.broadcast_event("update", &pub_rec);
            }
            return Ok(());
        }
        Err("重定向次数过多".into())
    }

    pub async fn ingest_stream<S>(
        &self,
        mut stream: S,
        source_url: String,
        filename: String,
        mime_type: String,
        total_bytes: u64,
        target_id: Option<&str>,
        source: String,
    ) -> Result<PublicDownloadRecord, (StatusCode, String)>
    where
        S: Stream<Item = Result<Bytes, std::io::Error>> + Unpin,
    {
        let target = self
            .resolve_target_by_id(target_id)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "未找到可用的下载目录".into()))?;

        let now = Utc::now().to_rfc3339();
        let id = format!("dl-{}-{}", Utc::now().timestamp_millis(), crate::auth::random_hex(3));
        let raw_name = if !filename.trim().is_empty() {
            filename
        } else {
            extract_filename_from_url(&source_url)
        };
        let target_dir = PathBuf::from(&target.path);
        let (alloc_name, final_path) = self
            .allocate_unique_path(&target_dir, &raw_name, &mime_type)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let part_path = target_dir.join(format!(".aurora-part-{id}"));
        if !is_path_inside_root(&part_path, &target_dir) || !is_path_inside_root(&final_path, &target_dir) {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "目标路径超出授权目录范围".into()));
        }

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("无法写入下载目录：{e}")))?;

        let clean_mime = mime_type.split(';').next().unwrap_or("").trim().to_string();
        let rec = StoredDownloadRecord {
            id: id.clone(),
            url: source_url.chars().take(2048).collect(),
            requested_filename: String::new(),
            filename: alloc_name,
            target_id: target.id,
            target_label: target.label,
            target_path: target.path,
            saved_path: String::new(),
            mime_type: clean_mime,
            total_bytes,
            received_bytes: 0,
            speed_bytes_per_sec: 0,
            status: "downloading".into(),
            error: String::new(),
            source,
            created_at: now.clone(),
            updated_at: now,
            completed_at: None,
        };
        let pub_rec = rec.to_public();
        {
            let mut guard = self.records.lock().unwrap();
            guard.insert(0, rec);
            if guard.len() > MAX_RECORDS {
                guard.truncate(MAX_RECORDS);
            }
        }
        self.persist_records();
        self.broadcast_event("update", &pub_rec);

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        self.controllers.lock().unwrap().insert(
            id.clone(),
            ActiveController {
                cancel_tx,
                reserved_path: final_path.to_string_lossy().into_owned(),
            },
        );

        let mut received: u64 = 0;
        let mut speed_window_start = Instant::now();
        let mut speed_window_bytes: u64 = 0;
        let mut last_broadcast = Instant::now();

        let write_res: Result<(), String> = async {
            loop {
                let item = tokio::select! {
                    _ = cancel_rx.changed() => return Err("已取消下载".into()),
                    next = stream.next() => next,
                };
                match item {
                    None => break,
                    Some(Err(e)) => return Err(format!("接收数据中断：{e}")),
                    Some(Ok(chunk)) => {
                        file.write_all(&chunk)
                            .await
                            .map_err(|e| format!("写入磁盘失败：{e}"))?;
                        let len = chunk.len() as u64;
                        received += len;
                        speed_window_bytes += len;
                        let elapsed_ms = speed_window_start.elapsed().as_millis();
                        let speed = if elapsed_ms >= 400 {
                            let s = ((speed_window_bytes as u128 * 1000) / elapsed_ms) as u64;
                            speed_window_start = Instant::now();
                            speed_window_bytes = 0;
                            Some(s)
                        } else {
                            None
                        };
                        if last_broadcast.elapsed().as_millis() >= PROGRESS_BROADCAST_MS {
                            last_broadcast = Instant::now();
                            if let Some(p) = self.update_record(&id, |r| {
                                r.received_bytes = received;
                                if let Some(s) = speed {
                                    r.speed_bytes_per_sec = s;
                                }
                                r.updated_at = Utc::now().to_rfc3339();
                            }) {
                                self.broadcast_event("update", &p);
                            }
                        }
                    }
                }
            }
            file.flush().await.map_err(|e| format!("写入磁盘失败：{e}"))?;
            Ok(())
        }
        .await;

        drop(file);
        self.controllers.lock().unwrap().remove(&id);

        if let Err(msg) = write_res {
            let _ = fs::remove_file(&part_path);
            let is_cancelled = *cancel_rx.borrow();
            let pub_out = self
                .update_record(&id, |r| {
                    r.status = if is_cancelled { "cancelled".into() } else { "failed".into() };
                    r.error = if is_cancelled { "已取消下载".into() } else { msg.clone() };
                    r.speed_bytes_per_sec = 0;
                    r.updated_at = Utc::now().to_rfc3339();
                })
                .unwrap_or(pub_rec);
            self.persist_records();
            self.broadcast_event("update", &pub_out);
            return if is_cancelled {
                Ok(pub_out)
            } else {
                Err((StatusCode::INTERNAL_SERVER_ERROR, msg))
            };
        }

        if let Err(e) = fs::rename(&part_path, &final_path) {
            let _ = fs::remove_file(&part_path);
            let msg = format!("保存文件失败：{e}");
            if let Some(p) = self.update_record(&id, |r| {
                r.status = "failed".into();
                r.error = msg.clone();
                r.speed_bytes_per_sec = 0;
                r.updated_at = Utc::now().to_rfc3339();
            }) {
                self.persist_records();
                self.broadcast_event("update", &p);
            }
            return Err((StatusCode::INTERNAL_SERVER_ERROR, msg));
        }

        let done_at = Utc::now().to_rfc3339();
        let pub_done = self
            .update_record(&id, |r| {
                r.saved_path = final_path.to_string_lossy().into_owned();
                r.received_bytes = received;
                if r.total_bytes == 0 {
                    r.total_bytes = received;
                }
                r.speed_bytes_per_sec = 0;
                r.status = "completed".into();
                r.error.clear();
                r.updated_at = done_at.clone();
                r.completed_at = Some(done_at);
            })
            .unwrap();
        self.persist_records();
        self.broadcast_event("update", &pub_done);
        Ok(pub_done)
    }

    pub fn cancel_download(&self, id: &str) -> Option<PublicDownloadRecord> {
        if let Some(ctrl) = self.controllers.lock().unwrap().get(id) {
            let _ = ctrl.cancel_tx.send(true);
        }
        {
            let mut q = self.queue.lock().unwrap();
            q.retain(|x| x != id);
        }
        let pub_rec = self.update_record(id, |r| {
            if r.status == "queued" || r.status == "downloading" {
                r.status = "cancelled".into();
                r.speed_bytes_per_sec = 0;
                r.error = "已取消下载".into();
                r.updated_at = Utc::now().to_rfc3339();
            }
        })?;
        self.persist_records();
        self.broadcast_event("update", &pub_rec);
        Some(pub_rec)
    }

    pub fn retry_download(self: &Arc<Self>, id: &str) -> Result<PublicDownloadRecord, (StatusCode, String)> {
        let target_id = {
            let guard = self.records.lock().unwrap();
            let rec = guard
                .iter()
                .find(|r| r.id == id)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "下载记录不存在".to_string()))?;
            if rec.status == "downloading" || rec.status == "queued" {
                return Err((StatusCode::BAD_REQUEST, "任务正在下载中".into()));
            }
            if !rec.url.to_ascii_lowercase().starts_with("http://")
                && !rec.url.to_ascii_lowercase().starts_with("https://")
            {
                return Err((StatusCode::BAD_REQUEST, "该记录不支持重试（缺少原始下载地址）".into()));
            }
            rec.target_id.clone()
        };
        let target = self
            .resolve_target_by_id(Some(&target_id))
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "未找到可用的下载目录".into()))?;
        let pub_rec = self
            .update_record(id, |r| {
                r.target_id = target.id;
                r.target_label = target.label;
                r.target_path = target.path;
                r.received_bytes = 0;
                r.speed_bytes_per_sec = 0;
                r.status = "queued".into();
                r.error.clear();
                r.completed_at = None;
                r.updated_at = Utc::now().to_rfc3339();
            })
            .ok_or_else(|| (StatusCode::NOT_FOUND, "下载记录不存在".into()))?;
        self.persist_records();
        self.queue.lock().unwrap().push_back(id.to_string());
        self.broadcast_event("update", &pub_rec);
        self.process_queue();
        Ok(pub_rec)
    }

    pub fn delete_download(&self, id: &str, delete_file: bool) -> Option<serde_json::Value> {
        if let Some(ctrl) = self.controllers.lock().unwrap().get(id) {
            let _ = ctrl.cancel_tx.send(true);
        }
        self.queue.lock().unwrap().retain(|x| x != id);

        let removed = {
            let mut guard = self.records.lock().unwrap();
            let idx = guard.iter().position(|r| r.id == id)?;
            guard.remove(idx)
        };
        let mut deleted_file = false;
        if delete_file && !removed.saved_path.is_empty() {
            let p = Path::new(&removed.saved_path);
            if self.is_path_authorized(p) && p.is_file() && fs::remove_file(p).is_ok() {
                deleted_file = true;
            }
        }
        self.persist_records();
        self.broadcast_event("remove", &serde_json::json!({ "id": id }));
        Some(serde_json::json!({ "ok": true, "deletedFile": deleted_file }))
    }

    pub fn clear_finished(&self) -> serde_json::Value {
        let (removed, remaining) = {
            let mut guard = self.records.lock().unwrap();
            let before = guard.len();
            guard.retain(|r| r.status == "downloading" || r.status == "queued");
            let removed = before - guard.len();
            let remaining: Vec<PublicDownloadRecord> = guard.iter().map(|r| r.to_public()).collect();
            (removed, remaining)
        };
        self.persist_records();
        self.broadcast_event("clear", &serde_json::json!({ "items": remaining }));
        serde_json::json!({ "ok": true, "removed": removed })
    }

    pub async fn serve_file(&self, id: &str, head_only: bool) -> Response {
        let rec = {
            let guard = self.records.lock().unwrap();
            guard.iter().find(|r| r.id == id).cloned()
        };
        let Some(rec) = rec else {
            return json_status(StatusCode::NOT_FOUND, "下载文件不存在或尚未完成");
        };
        if rec.status != "completed" || rec.saved_path.is_empty() {
            return json_status(StatusCode::NOT_FOUND, "下载文件不存在或尚未完成");
        }
        let path = PathBuf::from(&rec.saved_path);
        if !self.is_path_authorized(&path) {
            return json_status(StatusCode::FORBIDDEN, "文件路径不在授权目录内");
        }
        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) if m.is_file() => m,
            _ => return json_status(StatusCode::NOT_FOUND, "文件已被移动或删除"),
        };

        let cd = encode_content_disposition_header(&rec.filename);
        let builder = Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .header(http::header::CONTENT_LENGTH, meta.len().to_string())
            .header(http::header::CONTENT_DISPOSITION, cd)
            .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(http::header::CACHE_CONTROL, "no-store");

        if head_only {
            return builder.body(Body::empty()).unwrap();
        }
        match tokio::fs::File::open(&path).await {
            Ok(f) => builder.body(Body::from_stream(ReaderStream::new(f))).unwrap(),
            Err(_) => json_status(StatusCode::NOT_FOUND, "文件已被移动或删除"),
        }
    }
}

fn json_status(status: StatusCode, err: &str) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(serde_json::json!({ "error": err }).to_string()))
        .unwrap()
}

fn async_stream_sse(
    initial_snapshot: String,
    mut rx: broadcast::Receiver<SseMessage>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let (tx, stream_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);
    tokio::spawn(async move {
        if tx
            .send(Ok(Event::default().event("snapshot").data(initial_snapshot)))
            .await
            .is_err()
        {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if tx
                        .send(Ok(Event::default().event(msg.event).data(msg.data)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(stream_rx)
}
