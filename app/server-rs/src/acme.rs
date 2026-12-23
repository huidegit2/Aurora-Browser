use crate::http_client::simple_https_request;
use crate::storage::write_file_atomic;
use crate::tls_manager::{TlsManager, TlsStatusSnapshot};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use http::Method;
use once_cell::sync::Lazy;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const LETS_ENCRYPT_PROD: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const PUBLIC_DNS_SERVERS: &[&str] = &["223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"];
const RENEW_BEFORE_DAYS: i64 = 30;
const MAX_LOG_LINES: usize = 60;

static DOMAIN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$").unwrap()
});
static EMAIL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").unwrap());

const RFC3986_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcmeCredentials {
    #[serde(rename = "apiToken", default)]
    pub api_token: String,
    #[serde(rename = "accessKeyId", default)]
    pub access_key_id: String,
    #[serde(rename = "accessKeySecret", default)]
    pub access_key_secret: String,
    #[serde(rename = "secretId", default)]
    pub secret_id: String,
    #[serde(rename = "secretKey", default)]
    pub secret_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub staging: bool,
    #[serde(rename = "autoRenew", default = "default_true")]
    pub auto_renew: bool,
    #[serde(default)]
    pub credentials: AcmeCredentials,
}

fn default_provider() -> String {
    "cloudflare".into()
}
fn default_true() -> bool {
    true
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            domains: Vec::new(),
            email: String::new(),
            provider: "cloudflare".into(),
            staging: false,
            auto_renew: true,
            credentials: AcmeCredentials::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicAcmeCredentials {
    #[serde(rename = "hasApiToken")]
    pub has_api_token: bool,
    #[serde(rename = "accessKeyId")]
    pub access_key_id: String,
    #[serde(rename = "hasAccessKeySecret")]
    pub has_access_key_secret: bool,
    #[serde(rename = "secretId")]
    pub secret_id: String,
    #[serde(rename = "hasSecretKey")]
    pub has_secret_key: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicAcmeConfig {
    pub enabled: bool,
    pub domains: Vec<String>,
    pub email: String,
    pub provider: String,
    pub staging: bool,
    #[serde(rename = "autoRenew")]
    pub auto_renew: bool,
    pub credentials: PublicAcmeCredentials,
}

#[derive(Debug, Clone, Serialize)]
pub struct AcmeJobState {
    pub status: String,
    pub step: String,
    pub logs: Vec<String>,
    #[serde(rename = "lastRunAt")]
    pub last_run_at: Option<String>,
    #[serde(rename = "lastError")]
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AcmeStateSnapshot {
    pub config: PublicAcmeConfig,
    pub job: AcmeJobState,
}

pub struct AcmeManager {
    config_path: PathBuf,
    account_key_path: PathBuf,
    tls_manager: Arc<TlsManager>,
    job: Mutex<AcmeJobState>,
}

pub fn parse_domains_input(raw: &serde_json::Value) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    match raw {
        serde_json::Value::Array(arr) => {
            for v in arr {
                if let Some(s) = v.as_str() {
                    items.push(s.to_string());
                }
            }
        }
        serde_json::Value::String(s) => {
            for part in s.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                items.push(part.to_string());
            }
        }
        _ => {}
    }
    let mut list = Vec::new();
    for entry in items {
        let d = entry.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if d.is_empty() {
            continue;
        }
        if !DOMAIN_RE.is_match(&d) {
            return Err(format!(
                "无效域名格式：{d}（仅支持公网域名或泛域名，例如 aurora.example.com 或 *.lan.example.com）"
            ));
        }
        if !list.contains(&d) {
            list.push(d);
        }
    }
    if list.is_empty() {
        return Err("请至少填写一个有效域名".into());
    }
    if list.len() > 10 {
        return Err("单张证书最多支持 10 个域名".into());
    }
    Ok(list)
}

fn sha256_b64url(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(input))
}

fn mask_id(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        let prefix: String = s.chars().take(4).collect();
        format!("{prefix}****")
    }
}

fn split_candidate_zones(fqdn: &str) -> Vec<String> {
    let clean = fqdn.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
    let labels: Vec<&str> = clean.split('.').collect();
    let mut out = Vec::new();
    if labels.len() >= 3 {
        for i in 1..=(labels.len() - 2) {
            out.push(labels[i..].join("."));
        }
    }
    out
}

#[derive(Clone)]
struct TxtHandle {
    zone_or_domain: String,
    record_id: String,
}

async fn dns_create_txt(
    provider: &str,
    creds: &AcmeCredentials,
    fqdn: &str,
    value: &str,
) -> Result<TxtHandle, String> {
    match provider {
        "cloudflare" => cf_create_txt(creds, fqdn, value).await,
        "aliyun" => aliyun_create_txt(creds, fqdn, value).await,
        "tencent" => tencent_create_txt(creds, fqdn, value).await,
        _ => Err(format!("不支持的 DNS 服务商：{provider}")),
    }
}

async fn dns_delete_txt(provider: &str, creds: &AcmeCredentials, handle: &TxtHandle) {
    let _ = match provider {
        "cloudflare" => cf_delete_txt(creds, handle).await,
        "aliyun" => aliyun_delete_txt(creds, handle).await,
        "tencent" => tencent_delete_txt(creds, handle).await,
        _ => Ok(()),
    };
}

async fn cf_create_txt(creds: &AcmeCredentials, fqdn: &str, value: &str) -> Result<TxtHandle, String> {
    let token = creds.api_token.trim();
    if token.is_empty() {
        return Err("Cloudflare API Token 不能为空".into());
    }
    let headers = vec![
        ("Authorization".into(), format!("Bearer {token}")),
        ("Content-Type".into(), "application/json".into()),
    ];
    let mut zone_id = None;
    for cand in split_candidate_zones(fqdn) {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones?name={}&status=active",
            utf8_percent_encode(&cand, RFC3986_SET)
        );
        let (_, _, body) = simple_https_request(&url, Method::GET, &headers, Bytes::new(), 512 * 1024, Duration::from_secs(20)).await?;
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
            if let Some(id) = json
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(|v| v.as_str())
            {
                zone_id = Some(id.to_string());
                break;
            }
        }
    }
    let zid = zone_id.ok_or_else(|| {
        format!("Cloudflare 未找到匹配 {fqdn} 的活跃域名 Zone，请检查 API Token 权限（需 Zone:Read 与 DNS:Edit）")
    })?;
    let payload = serde_json::json!({
        "type": "TXT",
        "name": fqdn,
        "content": value,
        "ttl": 120
    })
    .to_string();
    let post_url = format!(
        "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
        utf8_percent_encode(&zid, RFC3986_SET)
    );
    let (status, _, body) = simple_https_request(&post_url, Method::POST, &headers, Bytes::from(payload), 256 * 1024, Duration::from_secs(20)).await?;
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    if json.get("success").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(rid) = json.get("result").and_then(|r| r.get("id")).and_then(|v| v.as_str()) {
            return Ok(TxtHandle {
                zone_or_domain: zid,
                record_id: rid.to_string(),
            });
        }
    }
    let msg = json
        .get("errors")
        .and_then(|e| e.as_array())
        .and_then(|a| a.first())
        .and_then(|o| o.get("message"))
        .and_then(|m| m.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("HTTP {status}"));
    Err(format!("Cloudflare 创建 TXT 记录失败：{msg}"))
}

async fn cf_delete_txt(creds: &AcmeCredentials, handle: &TxtHandle) -> Result<(), String> {
    let headers = vec![
        ("Authorization".into(), format!("Bearer {}", creds.api_token.trim())),
        ("Content-Type".into(), "application/json".into()),
    ];
    let url = format!(
        "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
        utf8_percent_encode(&handle.zone_or_domain, RFC3986_SET),
        utf8_percent_encode(&handle.record_id, RFC3986_SET)
    );
    let _ = simple_https_request(&url, Method::DELETE, &headers, Bytes::new(), 64 * 1024, Duration::from_secs(15)).await;
    Ok(())
}

async fn call_aliyun(creds: &AcmeCredentials, action: &str, extra: &[(&str, &str)]) -> Result<serde_json::Value, String> {
    let ak_id = creds.access_key_id.trim();
    let ak_sec = creds.access_key_secret.trim();
    if ak_id.is_empty() || ak_sec.is_empty() {
        return Err("阿里云 AccessKey ID 与 AccessKey Secret 不能为空".into());
    }
    let mut params = BTreeMap::new();
    params.insert("Format", "JSON".to_string());
    params.insert("Version", "2015-01-09".to_string());
    params.insert("AccessKeyId", ak_id.to_string());
    params.insert("SignatureMethod", "HMAC-SHA1".to_string());
    params.insert("Timestamp", Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    params.insert("SignatureVersion", "1.0".to_string());
    params.insert("SignatureNonce", crate::auth::random_hex(12));
    params.insert("Action", action.to_string());
    for &(k, v) in extra {
        params.insert(k, v.to_string());
    }
    let canonical_query = params
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, RFC3986_SET),
                utf8_percent_encode(v, RFC3986_SET)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("POST&%2F&{}", utf8_percent_encode(&canonical_query, RFC3986_SET));
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = HmacSha1::new_from_slice(format!("{ak_sec}&").as_bytes()).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = BASE64_STD.encode(mac.finalize().into_bytes());
    let body = format!("{canonical_query}&Signature={}", utf8_percent_encode(&sig, RFC3986_SET));
    let headers = vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())];
    let (status, _, resp_bytes) = simple_https_request(
        "https://alidns.aliyuncs.com/",
        Method::POST,
        &headers,
        Bytes::from(body),
        512 * 1024,
        Duration::from_secs(20),
    )
    .await?;
    let json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_default();
    if status >= 400 || json.get("Code").is_some() {
        let msg = json
            .get("Message")
            .or_else(|| json.get("Code"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(format!("阿里云 DNS API ({action}) 失败：{msg}"));
    }
    Ok(json)
}

async fn aliyun_create_txt(creds: &AcmeCredentials, fqdn: &str, value: &str) -> Result<TxtHandle, String> {
    let data = call_aliyun(creds, "DescribeDomains", &[("PageSize", "100")]).await?;
    let lower = fqdn.to_ascii_lowercase();
    let mut matched: Vec<String> = data
        .pointer("/Domains/Domain")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d.get("DomainName").and_then(|v| v.as_str()))
        .map(|s| s.to_ascii_lowercase())
        .filter(|name| lower == *name || lower.ends_with(&format!(".{name}")))
        .collect();
    matched.sort_by(|a, b| b.len().cmp(&a.len()));
    let domain_name = matched
        .into_iter()
        .next()
        .ok_or_else(|| format!("阿里云 DNS 账号下未找到匹配 {fqdn} 的域名"))?;
    let rr = if lower == domain_name {
        "@".to_string()
    } else {
        lower[..lower.len() - domain_name.len() - 1].to_string()
    };
    let res = call_aliyun(
        creds,
        "AddDomainRecord",
        &[
            ("DomainName", &domain_name),
            ("RR", &rr),
            ("Type", "TXT"),
            ("Value", value),
            ("TTL", "600"),
        ],
    )
    .await?;
    let rid = res
        .get("RecordId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "阿里云 DNS 未返回 RecordId".to_string())?;
    Ok(TxtHandle {
        zone_or_domain: domain_name,
        record_id: rid.to_string(),
    })
}

async fn aliyun_delete_txt(creds: &AcmeCredentials, handle: &TxtHandle) -> Result<(), String> {
    let _ = call_aliyun(creds, "DeleteDomainRecord", &[("RecordId", &handle.record_id)]).await;
    Ok(())
}

async fn call_tencent(creds: &AcmeCredentials, action: &str, payload: serde_json::Value) -> Result<serde_json::Value, String> {
    let sid = creds.secret_id.trim();
    let skey = creds.secret_key.trim();
    if sid.is_empty() || skey.is_empty() {
        return Err("腾讯云 SecretId 与 SecretKey 不能为空".into());
    }
    let payload_str = payload.to_string();
    let ts = Utc::now().timestamp();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let host = "dnspod.tencentcloudapi.com";
    let service = "dnspod";
    let content_type = "application/json; charset=utf-8";
    let canonical_headers = format!(
        "content-type:{content_type}\nhost:{host}\nx-tc-action:{}\n",
        action.to_ascii_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let payload_hash = hex::encode(Sha256::digest(payload_str.as_bytes()));
    let canonical_request = format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{ts}\n{credential_scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    type HmacSha256 = Hmac<Sha256>;
    let mut m1 = HmacSha256::new_from_slice(format!("TC3{skey}").as_bytes()).unwrap();
    m1.update(date.as_bytes());
    let secret_date = m1.finalize().into_bytes();
    let mut m2 = HmacSha256::new_from_slice(&secret_date).unwrap();
    m2.update(service.as_bytes());
    let secret_service = m2.finalize().into_bytes();
    let mut m3 = HmacSha256::new_from_slice(&secret_service).unwrap();
    m3.update(b"tc3_request");
    let secret_signing = m3.finalize().into_bytes();
    let mut m4 = HmacSha256::new_from_slice(&secret_signing).unwrap();
    m4.update(string_to_sign.as_bytes());
    let sig = hex::encode(m4.finalize().into_bytes());

    let headers = vec![
        ("Content-Type".into(), content_type.into()),
        ("Host".into(), host.into()),
        ("X-TC-Action".into(), action.into()),
        ("X-TC-Version".into(), "2021-03-23".into()),
        ("X-TC-Timestamp".into(), ts.to_string()),
        (
            "Authorization".into(),
            format!(
                "TC3-HMAC-SHA256 Credential={sid}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}"
            ),
        ),
    ];
    let (status, _, resp_bytes) = simple_https_request(
        "https://dnspod.tencentcloudapi.com/",
        Method::POST,
        &headers,
        Bytes::from(payload_str),
        512 * 1024,
        Duration::from_secs(20),
    )
    .await?;
    let json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_default();
    let body = json.get("Response").cloned().unwrap_or_default();
    if body.is_null() || body.get("Error").is_some() {
        let msg = body
            .get("Error")
            .map(|e| {
                format!(
                    "{}: {}",
                    e.get("Code").and_then(|v| v.as_str()).unwrap_or(""),
                    e.get("Message").and_then(|v| v.as_str()).unwrap_or("")
                )
            })
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(format!("腾讯云 DNSPod API ({action}) 失败：{msg}"));
    }
    Ok(body)
}

async fn tencent_create_txt(creds: &AcmeCredentials, fqdn: &str, value: &str) -> Result<TxtHandle, String> {
    let data = call_tencent(creds, "DescribeDomainList", serde_json::json!({ "Limit": 100 })).await?;
    let lower = fqdn.to_ascii_lowercase();
    let mut matched: Vec<String> = data
        .get("DomainList")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d.get("Name").and_then(|v| v.as_str()))
        .map(|s| s.to_ascii_lowercase())
        .filter(|name| lower == *name || lower.ends_with(&format!(".{name}")))
        .collect();
    matched.sort_by(|a, b| b.len().cmp(&a.len()));
    let domain = matched
        .into_iter()
        .next()
        .ok_or_else(|| format!("腾讯云 DNSPod 账号下未找到匹配 {fqdn} 的域名"))?;
    let sub_domain = if lower == domain {
        "@".to_string()
    } else {
        lower[..lower.len() - domain.len() - 1].to_string()
    };
    let res = call_tencent(
        creds,
        "CreateTXTRecord",
        serde_json::json!({
            "Domain": domain,
            "SubDomain": sub_domain,
            "RecordLine": "默认",
            "Value": value,
            "TTL": 600
        }),
    )
    .await?;
    let rid = res
        .get("RecordId")
        .and_then(|v| v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(|s| s.to_string())))
        .ok_or_else(|| "腾讯云 DNSPod 未返回 RecordId".to_string())?;
    Ok(TxtHandle {
        zone_or_domain: domain,
        record_id: rid,
    })
}

async fn tencent_delete_txt(creds: &AcmeCredentials, handle: &TxtHandle) -> Result<(), String> {
    if let Ok(rid) = handle.record_id.parse::<u64>() {
        let _ = call_tencent(
            creds,
            "DeleteRecord",
            serde_json::json!({ "Domain": handle.zone_or_domain, "RecordId": rid }),
        )
        .await;
    }
    Ok(())
}

/// Minimal pure-Rust UDP DNS TXT query against public DNS resolvers.
async fn query_public_txt(fqdn: &str) -> Vec<String> {
    let mut pkt = Vec::with_capacity(64);
    let tx_id: u16 = rand::random();
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in fqdn.trim_end_matches('.').split('.') {
        if label.len() > 63 {
            return Vec::new();
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // TYPE TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN

    for &srv in PUBLIC_DNS_SERVERS {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else { continue };
        if sock.send_to(&pkt, srv).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 2048];
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await else {
            continue;
        };
        let vals = parse_dns_txt_answers(&buf[..n]);
        if !vals.is_empty() {
            return vals;
        }
    }
    Vec::new()
}

fn skip_dns_name(buf: &[u8], mut idx: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if idx >= buf.len() || jumps > 20 {
            return None;
        }
        let len = buf[idx];
        if len == 0 {
            return Some(idx + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if idx + 2 <= buf.len() { Some(idx + 2) } else { None };
        }
        idx += 1 + (len as usize);
        jumps += 1;
    }
}

fn parse_dns_txt_answers(buf: &[u8]) -> Vec<String> {
    if buf.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut idx = 12;
    for _ in 0..qdcount {
        idx = match skip_dns_name(buf, idx) {
            Some(next) => next + 4,
            None => return Vec::new(),
        };
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        idx = match skip_dns_name(buf, idx) {
            Some(next) => next,
            None => break,
        };
        if idx + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[idx], buf[idx + 1]]);
        let rdlen = u16::from_be_bytes([buf[idx + 8], buf[idx + 9]]) as usize;
        idx += 10;
        if idx + rdlen > buf.len() {
            break;
        }
        if rtype == 16 {
            let mut pos = idx;
            let end = idx + rdlen;
            let mut joined = String::new();
            while pos < end {
                let slen = buf[pos] as usize;
                pos += 1;
                if pos + slen > end {
                    break;
                }
                if let Ok(s) = std::str::from_utf8(&buf[pos..pos + slen]) {
                    joined.push_str(s);
                }
                pos += slen;
            }
            if !joined.is_empty() {
                out.push(joined);
            }
        }
        idx += rdlen;
    }
    out
}

impl AcmeManager {
    pub fn new(data_dir: &Path, tls_manager: Arc<TlsManager>) -> Arc<Self> {
        let acme_dir = data_dir.join("tls").join("acme");
        Arc::new(Self {
            config_path: acme_dir.join("config.json"),
            account_key_path: acme_dir.join("account.key.pem"),
            tls_manager,
            job: Mutex::new(AcmeJobState {
                status: "idle".into(),
                step: String::new(),
                logs: Vec::new(),
                last_run_at: None,
                last_error: String::new(),
            }),
        })
    }

    pub fn read_config(&self) -> AcmeConfig {
        if let Ok(raw) = fs::read_to_string(&self.config_path) {
            if let Ok(mut cfg) = serde_json::from_str::<AcmeConfig>(&raw) {
                if !matches!(cfg.provider.as_str(), "cloudflare" | "aliyun" | "tencent") {
                    cfg.provider = "cloudflare".into();
                }
                return cfg;
            }
        }
        AcmeConfig::default()
    }

    pub fn get_public_config(&self) -> PublicAcmeConfig {
        let cfg = self.read_config();
        let c = &cfg.credentials;
        PublicAcmeConfig {
            enabled: cfg.enabled,
            domains: cfg.domains,
            email: cfg.email,
            provider: cfg.provider,
            staging: cfg.staging,
            auto_renew: cfg.auto_renew,
            credentials: PublicAcmeCredentials {
                has_api_token: !c.api_token.is_empty(),
                access_key_id: mask_id(&c.access_key_id),
                has_access_key_secret: !c.access_key_secret.is_empty(),
                secret_id: mask_id(&c.secret_id),
                has_secret_key: !c.secret_key.is_empty(),
            },
        }
    }

    pub fn get_state(&self) -> AcmeStateSnapshot {
        AcmeStateSnapshot {
            config: self.get_public_config(),
            job: self.job.lock().unwrap().clone(),
        }
    }

    pub fn save_config(&self, patch: &serde_json::Value) -> Result<PublicAcmeConfig, String> {
        let obj = patch.as_object().ok_or("ACME 配置格式无效")?;
        let current = self.read_config();
        let provider = match obj.get("provider").and_then(|v| v.as_str()) {
            Some(p) => p.trim().to_ascii_lowercase(),
            None => current.provider.clone(),
        };
        if !matches!(provider.as_str(), "cloudflare" | "aliyun" | "tencent") {
            return Err("不支持的 DNS 服务商，仅支持 cloudflare / aliyun / tencent".into());
        }
        let domains = match obj.get("domains") {
            Some(v) => parse_domains_input(v)?,
            None => current.domains.clone(),
        };
        let email = match obj.get("email") {
            Some(v) => v.as_str().unwrap_or("").trim().to_string(),
            None => current.email.clone(),
        };
        if !email.is_empty() && !EMAIL_RE.is_match(&email) {
            return Err("邮箱格式无效".into());
        }
        let mut next_creds = current.credentials.clone();
        if let Some(c) = obj.get("credentials").and_then(|v| v.as_object()) {
            if let Some(s) = c.get("apiToken").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                next_creds.api_token = s.to_string();
            }
            if let Some(s) = c.get("accessKeyId").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                next_creds.access_key_id = s.to_string();
            }
            if let Some(s) = c.get("accessKeySecret").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                next_creds.access_key_secret = s.to_string();
            }
            if let Some(s) = c.get("secretId").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                next_creds.secret_id = s.to_string();
            }
            if let Some(s) = c.get("secretKey").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                next_creds.secret_key = s.to_string();
            }
        }
        let next = AcmeConfig {
            enabled: obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            domains,
            email,
            provider,
            staging: obj.get("staging").and_then(|v| v.as_bool()).unwrap_or(current.staging),
            auto_renew: obj.get("autoRenew").and_then(|v| v.as_bool()).unwrap_or(current.auto_renew),
            credentials: next_creds,
        };
        let json = serde_json::to_string_pretty(&next).map_err(|e| e.to_string())?;
        write_file_atomic(&self.config_path, json.as_bytes(), 0o600)
            .map_err(|e| format!("保存 ACME 配置失败: {e}"))?;
        Ok(self.get_public_config())
    }

    fn push_log(&self, msg: &str) {
        let mut job = self.job.lock().unwrap();
        let line = format!("[{}] {msg}", Utc::now().format("%H:%M:%S"));
        job.step = msg.to_string();
        job.logs.push(line);
        if job.logs.len() > MAX_LOG_LINES {
            let excess = job.logs.len() - MAX_LOG_LINES;
            job.logs.drain(0..excess);
        }
    }

    fn load_or_create_account_key(&self) -> Result<SigningKey, String> {
        if let Ok(pem) = fs::read_to_string(&self.account_key_path) {
            if let Ok(sk) = SigningKey::from_pkcs8_pem(&pem) {
                return Ok(sk);
            }
        }
        let sk = SigningKey::random(&mut rand::thread_rng());
        let pem = sk
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("导出 ACME 账户密钥失败: {e}"))?;
        let _ = write_file_atomic(&self.account_key_path, pem.as_bytes(), 0o600);
        Ok(sk)
    }

    pub fn needs_renewal(&self) -> bool {
        let cfg = self.read_config();
        if !cfg.enabled || !cfg.auto_renew || cfg.domains.is_empty() {
            return false;
        }
        match self.tls_manager.get_acme_cert_info() {
            Some(info) => info.days_remaining < RENEW_BEFORE_DAYS,
            None => false,
        }
    }

    pub fn start_auto_renew_scheduler(self: &Arc<Self>) {
        let mgr = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(12 * 3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                if mgr.job.lock().unwrap().status == "running" {
                    continue;
                }
                if !mgr.needs_renewal() {
                    continue;
                }
                if let Err(e) = mgr.issue_certificate().await {
                    println!("[fn-browser] ACME 自动续期失败（{e}）");
                }
            }
        });
    }

    pub async fn issue_certificate(&self) -> Result<TlsStatusSnapshot, String> {
        {
            let mut job = self.job.lock().unwrap();
            if job.status == "running" {
                return Err("当前已有证书申请任务正在运行，请稍候".into());
            }
            job.status = "running".into();
            job.logs.clear();
            job.last_error.clear();
            job.last_run_at = Some(Utc::now().to_rfc3339());
        }

        let cfg = self.read_config();
        let res = self.run_issue_flow(&cfg).await;
        match &res {
            Ok(_) => {
                self.job.lock().unwrap().status = "success".into();
            }
            Err(e) => {
                {
                    let mut job = self.job.lock().unwrap();
                    job.status = "error".into();
                    job.last_error = e.clone();
                }
                self.push_log(&format!("申请失败：{e}"));
            }
        }
        res
    }

    async fn run_issue_flow(&self, cfg: &AcmeConfig) -> Result<TlsStatusSnapshot, String> {
        let domains = parse_domains_input(&serde_json::to_value(&cfg.domains).unwrap())?;
        let directory_url = if cfg.staging { LETS_ENCRYPT_STAGING } else { LETS_ENCRYPT_PROD };
        self.push_log(&format!(
            "准备申请证书（域名: {}，环境: {}）",
            domains.join(", "),
            if cfg.staging { "Let's Encrypt 测试" } else { "Let's Encrypt 正式" }
        ));

        let account_key = self.load_or_create_account_key()?;
        let pub_point = account_key.verifying_key().to_encoded_point(false);
        let x_b64 = URL_SAFE_NO_PAD.encode(pub_point.x().ok_or("无效公钥 X")?);
        let y_b64 = URL_SAFE_NO_PAD.encode(pub_point.y().ok_or("无效公钥 Y")?);
        let jwk = serde_json::json!({ "crv": "P-256", "kty": "EC", "x": x_b64, "y": y_b64 });
        let canonical_jwk = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
        let thumbprint = sha256_b64url(canonical_jwk.as_bytes());

        self.push_log("获取 ACME 目录与 Nonce…");
        let (st, _, dir_bytes) = simple_https_request(directory_url, Method::GET, &[], Bytes::new(), 128 * 1024, Duration::from_secs(20)).await?;
        let directory: serde_json::Value = serde_json::from_slice(&dir_bytes).map_err(|_| format!("无法获取 ACME 目录（HTTP {st}）"))?;
        let new_nonce_url = directory.get("newNonce").and_then(|v| v.as_str()).ok_or("ACME 目录缺少 newNonce")?;
        let new_account_url = directory.get("newAccount").and_then(|v| v.as_str()).ok_or("ACME 目录缺少 newAccount")?;
        let new_order_url = directory.get("newOrder").and_then(|v| v.as_str()).ok_or("ACME 目录缺少 newOrder")?;

        let (_, nonce_hdrs, _) = simple_https_request(new_nonce_url, Method::HEAD, &[], Bytes::new(), 4096, Duration::from_secs(15)).await?;
        let mut current_nonce = nonce_hdrs
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .ok_or("ACME 服务器未返回 Replay-Nonce")?
            .to_string();

        let sign_and_post = |url: &str, payload: Option<serde_json::Value>, kid: Option<&str>, nonce: &str| -> String {
            let protected = match kid {
                Some(k) => serde_json::json!({ "alg": "ES256", "nonce": nonce, "url": url, "kid": k }),
                None => serde_json::json!({ "alg": "ES256", "nonce": nonce, "url": url, "jwk": jwk }),
            };
            let prot_b64 = URL_SAFE_NO_PAD.encode(protected.to_string().as_bytes());
            let pay_b64 = match payload {
                Some(v) => URL_SAFE_NO_PAD.encode(v.to_string().as_bytes()),
                None => String::new(),
            };
            let signing_input = format!("{prot_b64}.{pay_b64}");
            let sig: Signature = account_key.sign(signing_input.as_bytes());
            serde_json::json!({
                "protected": prot_b64,
                "payload": pay_b64,
                "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes())
            })
            .to_string()
        };

        macro_rules! acme_post {
            ($url:expr, $payload:expr, $kid:expr) => {{
                let payload_opt: Option<serde_json::Value> = $payload;
                let mut attempt = 0;
                loop {
                    let body_str = sign_and_post($url, payload_opt.clone(), $kid, &current_nonce);
                    let hdrs = vec![("Content-Type".into(), "application/jose+json".into())];
                    let (status, resp_hdrs, resp_bytes) = simple_https_request(
                        $url,
                        Method::POST,
                        &hdrs,
                        Bytes::from(body_str),
                        512 * 1024,
                        Duration::from_secs(20),
                    )
                    .await?;
                    if let Some(n) = resp_hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                        current_nonce = n.to_string();
                    }
                    let resp_json: Option<serde_json::Value> = serde_json::from_slice(&resp_bytes).ok();
                    if status == 400
                        && attempt == 0
                        && resp_json
                            .as_ref()
                            .and_then(|j| j.get("type"))
                            .and_then(|v| v.as_str())
                            .map(|t| t.ends_with(":badNonce"))
                            .unwrap_or(false)
                    {
                        attempt += 1;
                        continue;
                    }
                    break (status, resp_hdrs, resp_bytes, resp_json);
                }
            }};
        }

        // 1. Register / retrieve account
        self.push_log("注册 / 验证 ACME 账户…");
        let acct_payload = if cfg.email.is_empty() {
            serde_json::json!({ "termsOfServiceAgreed": true })
        } else {
            serde_json::json!({
                "termsOfServiceAgreed": true,
                "contact": [format!("mailto:{}", cfg.email)]
            })
        };
        let (st, hdrs, _, json) = acme_post!(new_account_url, Some(acct_payload), None);
        let account_kid = hdrs
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        if (st != 200 && st != 201) || account_kid.is_none() {
            let detail = json.as_ref().and_then(|j| j.get("detail")).and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!("ACME 账户注册失败：{}", if detail.is_empty() { format!("HTTP {st}") } else { detail.into() }));
        }
        let kid = account_kid.unwrap();

        // 2. Create order
        self.push_log("创建证书订单…");
        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let (st, hdrs, _, json) = acme_post!(new_order_url, Some(serde_json::json!({ "identifiers": identifiers })), Some(kid.as_str()));
        let order_url = hdrs.get(http::header::LOCATION).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let Some(order) = json else {
            return Err(format!("ACME 订单创建失败（HTTP {st}）"));
        };
        if st != 201 || order_url.is_none() {
            let detail = order.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!("ACME 订单创建失败：{}", if detail.is_empty() { format!("HTTP {st}") } else { detail.into() }));
        }
        let order_url = order_url.unwrap();

        // 3. Process DNS-01 challenges with guaranteed cleanup
        let mut created_records: Vec<(String, TxtHandle)> = Vec::new();
        let flow_result: Result<TlsStatusSnapshot, String> = async {
            let authz_urls: Vec<String> = order
                .get("authorizations")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();

            let mut pending = Vec::new();
            for authz_url in authz_urls {
                let (st, _, _, a_json) = acme_post!(&authz_url, None::<serde_json::Value>, Some(kid.as_str()));
                let authz = a_json.ok_or_else(|| format!("获取域名授权失败（HTTP {st}）"))?;
                let dom_val = authz.pointer("/identifier/value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if authz.get("status").and_then(|v| v.as_str()) == Some("valid") {
                    self.push_log(&format!("域名 {dom_val} 授权已缓存有效，跳过验证"));
                    continue;
                }
                let ch = authz
                    .get("challenges")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .find(|c| c.get("type").and_then(|v| v.as_str()) == Some("dns-01"))
                    .ok_or_else(|| format!("域名 {dom_val} 不支持 DNS-01 验证"))?;
                let token = ch.get("token").and_then(|v| v.as_str()).ok_or("缺少 challenge token")?;
                let ch_url = ch.get("url").and_then(|v| v.as_str()).ok_or("缺少 challenge url")?.to_string();
                let fqdn = format!("_acme-challenge.{dom_val}");
                let txt_value = sha256_b64url(format!("{token}.{thumbprint}").as_bytes());
                self.push_log(&format!("通过 {} 添加 TXT 记录：{fqdn}", cfg.provider));
                let handle = dns_create_txt(&cfg.provider, &cfg.credentials, &fqdn, &txt_value).await?;
                created_records.push((fqdn.clone(), handle));
                pending.push((fqdn, txt_value, ch_url, authz_url));
            }

            // Wait for DNS propagation & trigger challenge
            for (fqdn, txt_value, ch_url, _) in &pending {
                self.push_log(&format!("等待 DNS 记录生效：{fqdn}…"));
                let deadline = Instant::now() + Duration::from_secs(90);
                let mut seen = false;
                while Instant::now() < deadline {
                    let vals = query_public_txt(fqdn).await;
                    if vals.iter().any(|v| v == txt_value) {
                        seen = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                if seen {
                    self.push_log(&format!("DNS TXT 已生效：{fqdn}"));
                } else {
                    self.push_log(&format!("公共 DNS 暂未刷新完成，仍尝试通知 Let's Encrypt 校验 {fqdn}…"));
                }
                let (st, _, _, j) = acme_post!(ch_url, Some(serde_json::json!({})), Some(kid.as_str()));
                if st >= 400 {
                    let detail = j.as_ref().and_then(|v| v.get("detail")).and_then(|v| v.as_str()).unwrap_or("");
                    return Err(format!("提交 DNS-01 校验失败：{}", if detail.is_empty() { format!("HTTP {st}") } else { detail.into() }));
                }
            }

            // Poll authorizations
            for (fqdn, _, _, authz_url) in &pending {
                let mut valid = false;
                for _ in 0..30 {
                    let (_, _, _, check) = acme_post!(authz_url, None::<serde_json::Value>, Some(kid.as_str()));
                    let st_str = check.as_ref().and_then(|j| j.get("status")).and_then(|v| v.as_str()).unwrap_or("");
                    if st_str == "valid" {
                        valid = true;
                        break;
                    }
                    if st_str == "invalid" {
                        let detail = check
                            .as_ref()
                            .and_then(|j| j.get("challenges"))
                            .and_then(|v| v.as_array())
                            .into_iter()
                            .flatten()
                            .find(|c| c.get("type").and_then(|v| v.as_str()) == Some("dns-01"))
                            .and_then(|c| c.pointer("/error/detail"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("DNS-01 验证未通过");
                        return Err(format!("ACME 域名验证失败 ({fqdn})：{detail}"));
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                if !valid {
                    return Err(format!("等待 ACME 验证超时 ({fqdn})"));
                }
            }

            // Generate CSR & finalize
            self.push_log("验证通过，生成私钥与 CSR 并签发证书…");
            let mut csr_params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, domains[0].clone());
            csr_params.distinguished_name = dn;
            for d in &domains {
                if let Ok(ia5) = d.clone().try_into() {
                    csr_params.subject_alt_names.push(SanType::DnsName(ia5));
                }
            }
            let cert_key = KeyPair::generate().map_err(|e| format!("生成证书私钥失败: {e}"))?;
            let csr = csr_params
                .serialize_request(&cert_key)
                .map_err(|e| format!("生成 CSR 失败: {e}"))?;
            let csr_b64 = URL_SAFE_NO_PAD.encode(csr.der());

            let finalize_url = order.get("finalize").and_then(|v| v.as_str()).ok_or("ACME 订单缺少 finalize URL")?;
            let (st, _, _, fin_json) = acme_post!(finalize_url, Some(serde_json::json!({ "csr": csr_b64 })), Some(kid.as_str()));
            if st >= 400 {
                let detail = fin_json.as_ref().and_then(|v| v.get("detail")).and_then(|v| v.as_str()).unwrap_or("");
                return Err(format!("ACME 签发请求失败：{}", if detail.is_empty() { format!("HTTP {st}") } else { detail.into() }));
            }

            let mut cert_url = fin_json
                .as_ref()
                .and_then(|j| j.get("certificate"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if cert_url.is_none() {
                for _ in 0..30 {
                    let (_, _, _, pol) = acme_post!(&order_url, None::<serde_json::Value>, Some(kid.as_str()));
                    if let Some(pj) = pol {
                        let st_str = pj.get("status").and_then(|v| v.as_str()).unwrap_or("");
                        if st_str == "valid" {
                            if let Some(u) = pj.get("certificate").and_then(|v| v.as_str()) {
                                cert_url = Some(u.to_string());
                                break;
                            }
                        } else if st_str == "invalid" {
                            return Err("ACME 订单最终状态无效".into());
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
            let cert_url = cert_url.ok_or("等待 ACME 下发证书超时")?;

            self.push_log("下载完整证书链并热启用…");
            let (st, _, cert_bytes, _) = acme_post!(&cert_url, None::<serde_json::Value>, Some(kid.as_str()));
            let cert_pem = String::from_utf8(cert_bytes).unwrap_or_default();
            if st != 200 || !cert_pem.contains("-----BEGIN CERTIFICATE-----") {
                return Err(format!("下载证书失败（HTTP {st}）"));
            }
            let tls_status = self.tls_manager.save_acme_cert(&cert_pem, &cert_key.serialize_pem())?;
            self.push_log(&format!("证书签发并热启用成功！（覆盖域名: {}）", domains.join(", ")));
            Ok(tls_status)
        }
        .await;

        for (fqdn, handle) in created_records {
            self.push_log(&format!("清理临时 TXT 记录：{fqdn}"));
            dns_delete_txt(&cfg.provider, &cfg.credentials, &handle).await;
        }
        flow_result
    }
}
