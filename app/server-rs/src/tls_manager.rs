use crate::storage::{read_json_value, write_file_atomic};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Serialize;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

const MAX_PEM_BYTES: usize = 256 * 1024;
const FNOS_CERT_CONF_DEFAULT: &str = "/usr/trim/etc/network_cert_all.conf";
const FNOS_CERT_DIR_DEFAULT: &str = "/usr/trim/var/trim_connect/ssls";

pub fn is_valid_tls_mode(mode: &str) -> bool {
    matches!(mode, "auto" | "custom" | "acme" | "fnos" | "ca")
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub domains: Vec<String>,
    #[serde(rename = "validFrom")]
    pub valid_from: String,
    #[serde(rename = "validTo")]
    pub valid_to: String,
    #[serde(rename = "daysRemaining")]
    pub days_remaining: i64,
    pub expired: bool,
    #[serde(rename = "selfSigned")]
    pub self_signed: bool,
    pub fingerprint256: String,
    #[serde(rename = "chainLength")]
    pub chain_length: usize,
}

#[derive(Clone)]
pub struct CertMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub certified_key: Arc<CertifiedKey>,
    pub info: CertInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct FnosProbe {
    pub available: bool,
    pub reason: String,
    pub count: usize,
    pub info: Option<CertInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalCaInfo {
    pub fingerprint: String,
    pub domains: Vec<String>,
    #[serde(rename = "validTo")]
    pub valid_to: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsStatusSnapshot {
    pub enabled: bool,
    pub port: u16,
    pub mode: String,
    #[serde(rename = "preferredMode")]
    pub preferred_mode: String,
    #[serde(rename = "envLocked")]
    pub env_locked: bool,
    #[serde(rename = "activeCert")]
    pub active_cert: Option<CertInfo>,
    #[serde(rename = "customCert")]
    pub custom_cert: Option<CertInfo>,
    #[serde(rename = "acmeCert")]
    pub acme_cert: Option<CertInfo>,
    #[serde(rename = "localCa")]
    pub local_ca: Option<LocalCaInfo>,
    #[serde(rename = "fnosProbe")]
    pub fnos_probe: FnosProbe,
}

pub fn hostname_matches_cert(servername: &str, domains: &[String]) -> bool {
    let host = servername
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if host.is_empty() || domains.is_empty() {
        return false;
    }
    for pat in domains {
        let p = pat.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if p.is_empty() {
            continue;
        }
        if p == host {
            return true;
        }
        if let Some(suffix) = p.strip_prefix('*') {
            // suffix starts with '.'
            if host.ends_with(suffix) && host.len() > suffix.len() {
                let label = &host[..host.len() - suffix.len()];
                if !label.is_empty() && !label.contains('.') {
                    return true;
                }
            }
        }
    }
    false
}

pub fn inspect_cert_pair(cert_pem: &str, key_pem: &str) -> Result<CertMaterial, String> {
    let clean_cert = cert_pem.trim();
    let clean_key = key_pem.trim();
    if clean_cert.is_empty() || clean_key.is_empty() {
        return Err("证书和私钥内容不能为空".into());
    }
    if clean_cert.len() > MAX_PEM_BYTES || clean_key.len() > MAX_PEM_BYTES {
        return Err("证书或私钥内容过大（上限 256 KB）".into());
    }
    if !clean_cert.contains("-----BEGIN CERTIFICATE-----") {
        return Err("未检测到有效的 PEM 证书块（-----BEGIN CERTIFICATE-----）".into());
    }
    if !clean_key.contains("PRIVATE KEY-----") {
        return Err("未检测到有效的 PEM 私钥块（-----BEGIN ... PRIVATE KEY-----）".into());
    }

    let mut cert_cursor = Cursor::new(clean_cert.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("证书解析失败：{e}"))?;
    if certs.is_empty() {
        return Err("未检测到有效的 PEM 证书块".into());
    }

    let mut key_cursor = Cursor::new(clean_key.as_bytes());
    let priv_key = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| format!("私钥解析失败：{e}"))?
        .ok_or_else(|| "未检测到有效的 PEM 私钥".to_string())?;

    let signing_key = any_supported_type(&priv_key)
        .map_err(|e| format!("私钥格式不支持：{e}"))?;

    // Parse leaf X.509 certificate
    let (_, x509) = X509Certificate::from_der(certs[0].as_ref())
        .map_err(|e| format!("X.509 证书解析失败：{e}"))?;

    // Verify public key / private key pairing by checking CertifiedKey::keys_match
    let ck = CertifiedKey::new(certs.clone(), signing_key);
    if ck.keys_match().is_err() {
        return Err("证书与私钥不匹配".into());
    }

    let subject = format_dn(x509.subject());
    let issuer = format_dn(x509.issuer());
    let self_signed = x509.subject() == x509.issuer();

    let mut domains = Vec::new();
    fn push_domain(domains: &mut Vec<String>, d: String) {
        let clean = d.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if !clean.is_empty() && !domains.contains(&clean) {
            domains.push(clean);
        }
    }
    if let Ok(Some(san)) = x509.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => push_domain(&mut domains, dns.to_string()),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        push_domain(&mut domains, std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string());
                    } else if bytes.len() == 16 {
                        let arr: [u8; 16] = (*bytes).try_into().unwrap();
                        push_domain(&mut domains, std::net::Ipv6Addr::from(arr).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if domains.is_empty() {
        for cn in x509.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                push_domain(&mut domains, s.to_string());
            }
        }
    }

    let nb_ts = x509.validity().not_before.timestamp();
    let na_ts = x509.validity().not_after.timestamp();
    let valid_from = DateTime::<Utc>::from_timestamp(nb_ts, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let valid_to = DateTime::<Utc>::from_timestamp(na_ts, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let now_ts = Utc::now().timestamp();
    let days_remaining = (na_ts - now_ts).div_euclid(86400);
    let expired = na_ts <= now_ts;

    let fp = Sha256::digest(certs[0].as_ref());
    let fingerprint256 = fp
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(CertMaterial {
        cert_pem: format!("{clean_cert}\n"),
        key_pem: format!("{clean_key}\n"),
        certified_key: Arc::new(ck),
        info: CertInfo {
            subject,
            issuer,
            domains,
            valid_from,
            valid_to,
            days_remaining,
            expired,
            self_signed,
            fingerprint256,
            chain_length: certs.len(),
        },
    })
}

fn format_dn(dn: &X509Name<'_>) -> String {
    let cn = dn.iter_common_name().next().and_then(|a| a.as_str().ok()).unwrap_or("");
    let org = dn.iter_organization().next().and_then(|a| a.as_str().ok()).unwrap_or("");
    if !cn.is_empty() && !org.is_empty() && cn != org {
        format!("{cn} ({org})")
    } else if !cn.is_empty() {
        cn.to_string()
    } else if !org.is_empty() {
        org.to_string()
    } else {
        dn.to_string()
    }
}

fn uuid_from_hex(hex_str: &str) -> String {
    let padded = format!("{hex_str}00000000000000000000000000000000");
    let h = &padded[..32];
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
        .to_ascii_uppercase()
}

fn parse_fnos_cert_conf(raw: &str) -> Vec<(PathBuf, PathBuf)> {
    let text = raw.trim();
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
        let items: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };
        for item in items {
            let cert = ["fullchain", "old_fullchain", "certificate", "cert", "crt", "old_crt"]
                .iter()
                .find_map(|k| item.get(*k).and_then(|v| v.as_str()));
            let key = ["privateKey", "private_key", "key", "old_key"]
                .iter()
                .find_map(|k| item.get(*k).and_then(|v| v.as_str()));
            if let (Some(c), Some(k)) = (cert, key) {
                out.push((PathBuf::from(c.trim()), PathBuf::from(k.trim())));
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    let mut kv = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let split = trimmed.split_once('=').or_else(|| trimmed.split_once(':'));
        if let Some((k, v)) = split {
            let v_clean = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
            kv.insert(k.trim().to_ascii_lowercase(), v_clean);
        }
    }
    let cert = ["fullchain", "old_fullchain", "cert", "crt", "old_crt", "certificate"]
        .iter()
        .find_map(|k| kv.get(*k));
    let key = ["key", "old_key", "private_key", "privatekey"]
        .iter()
        .find_map(|k| kv.get(*k));
    if let (Some(c), Some(k)) = (cert, key) {
        out.push((PathBuf::from(c), PathBuf::from(k)));
    }
    out
}

fn discover_fnos_certs(conf_path: &Path, ssl_dir: &Path) -> (FnosProbe, Option<CertMaterial>) {
    let mut saw_denied = false;
    let mut saw_any = false;
    let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();

    if conf_path.exists() {
        saw_any = true;
        match fs::read_to_string(conf_path) {
            Ok(raw) => pairs.extend(parse_fnos_cert_conf(&raw)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => saw_denied = true,
            Err(_) => {}
        }
    }

    if ssl_dir.exists() {
        saw_any = true;
        match fs::read_dir(ssl_dir) {
            Ok(entries) => {
                let mut leaf_dirs = Vec::new();
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_dir() {
                        continue;
                    }
                    match fs::read_dir(&p) {
                        Ok(subs) => {
                            let mut ts_dirs: Vec<PathBuf> = subs
                                .flatten()
                                .map(|e| e.path())
                                .filter(|sp| sp.is_dir())
                                .collect();
                            ts_dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
                            if let Some(latest) = ts_dirs.into_iter().next() {
                                leaf_dirs.push(latest);
                            } else {
                                leaf_dirs.push(p);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => saw_denied = true,
                        Err(_) => {}
                    }
                }
                for leaf in leaf_dirs {
                    match fs::read_dir(&leaf) {
                        Ok(files) => {
                            let names: Vec<String> = files
                                .flatten()
                                .filter_map(|f| f.file_name().to_str().map(|s| s.to_string()))
                                .collect();
                            let cert_f = names
                                .iter()
                                .find(|f| {
                                    let l = f.to_ascii_lowercase();
                                    l.contains("fullchain") && (l.ends_with(".crt") || l.ends_with(".pem"))
                                })
                                .or_else(|| {
                                    names.iter().find(|f| {
                                        let l = f.to_ascii_lowercase();
                                        (l.ends_with(".crt") || l.ends_with(".pem")) && !l.contains("key")
                                    })
                                });
                            let key_f = names.iter().find(|f| {
                                let l = f.to_ascii_lowercase();
                                l.ends_with(".key") || l.ends_with(".key.pem") || l == "privkey.pem"
                            });
                            if let (Some(c), Some(k)) = (cert_f, key_f) {
                                pairs.push((leaf.join(c), leaf.join(k)));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => saw_denied = true,
                        Err(_) => {}
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => saw_denied = true,
            Err(_) => {}
        }
    }

    let mut seen = HashSet::new();
    let mut valid = Vec::new();
    for (cp, kp) in pairs {
        let key = format!("{}|{}", cp.display(), kp.display());
        if !seen.insert(key) {
            continue;
        }
        let cert_pem = match fs::read_to_string(&cp) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                saw_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        let key_pem = match fs::read_to_string(&kp) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                saw_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        if let Ok(mat) = inspect_cert_pair(&cert_pem, &key_pem) {
            if !mat.info.expired {
                valid.push(mat);
            }
        }
    }
    valid.sort_by(|a, b| b.info.days_remaining.cmp(&a.info.days_remaining));
    let count = valid.len();
    let best = valid.into_iter().next();
    let reason = if count > 0 {
        "ok"
    } else if saw_denied {
        "permission-denied"
    } else if saw_any {
        "no-valid-cert"
    } else {
        "not-found"
    };
    let probe = FnosProbe {
        available: count > 0,
        reason: reason.into(),
        count,
        info: best.as_ref().map(|m| m.info.clone()),
    };
    (probe, best)
}

struct TlsInner {
    enabled: bool,
    active_mode: String,
    local_ca: Option<CertMaterial>,
    active_domain: Option<CertMaterial>,
    ca_der: Option<Vec<u8>>,
    ca_fingerprint: String,
    ca_cert_uuid: String,
    ca_profile_uuid: String,
    fnos_probe: FnosProbe,
}

#[derive(Debug)]
pub struct TlsManager {
    tls_dir: PathBuf,
    acme_dir: PathBuf,
    custom_cert_path: PathBuf,
    custom_key_path: PathBuf,
    acme_cert_path: PathBuf,
    acme_key_path: PathBuf,
    settings_file: PathBuf,
    https_port: u16,
    fnos_conf_path: PathBuf,
    fnos_ssl_dir: PathBuf,
    inner: RwLock<TlsInner>,
}

impl std::fmt::Debug for TlsInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsInner")
            .field("enabled", &self.enabled)
            .field("active_mode", &self.active_mode)
            .finish()
    }
}

impl ResolvesServerCert for TlsManager {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self.inner.read().ok()?;
        let sni = client_hello.server_name().unwrap_or("");
        if let Some(dom) = &guard.active_domain {
            if !sni.is_empty() && hostname_matches_cert(sni, &dom.info.domains) {
                return Some(dom.certified_key.clone());
            }
        }
        if let Some(ca) = &guard.local_ca {
            if !sni.is_empty() && hostname_matches_cert(sni, &ca.info.domains) {
                return Some(ca.certified_key.clone());
            }
        }
        if let Some(dom) = &guard.active_domain {
            return Some(dom.certified_key.clone());
        }
        guard.local_ca.as_ref().map(|c| c.certified_key.clone())
    }
}

impl TlsManager {
    pub fn new(data_dir: &Path, settings_file: PathBuf, https_port: u16) -> Arc<Self> {
        let tls_dir = data_dir.join("tls");
        let acme_dir = tls_dir.join("acme");
        let fnos_conf_path = PathBuf::from(
            std::env::var("FNOS_CERT_CONF_PATH").unwrap_or_else(|_| FNOS_CERT_CONF_DEFAULT.into()),
        );
        let fnos_ssl_dir = PathBuf::from(
            std::env::var("FNOS_CERT_DIR").unwrap_or_else(|_| FNOS_CERT_DIR_DEFAULT.into()),
        );
        Arc::new(Self {
            custom_cert_path: tls_dir.join("custom.crt.pem"),
            custom_key_path: tls_dir.join("custom.key.pem"),
            acme_cert_path: acme_dir.join("cert.pem"),
            acme_key_path: acme_dir.join("key.pem"),
            tls_dir,
            acme_dir,
            settings_file,
            https_port,
            fnos_conf_path,
            fnos_ssl_dir,
            inner: RwLock::new(TlsInner {
                enabled: false,
                active_mode: "ca".into(),
                local_ca: None,
                active_domain: None,
                ca_der: None,
                ca_fingerprint: String::new(),
                ca_cert_uuid: String::new(),
                ca_profile_uuid: String::new(),
                fnos_probe: FnosProbe {
                    available: false,
                    reason: "not-checked".into(),
                    count: 0,
                    info: None,
                },
            }),
        })
    }

    pub fn set_https_enabled(&self, enabled: bool) {
        self.inner.write().unwrap().enabled = enabled;
    }

    fn get_env_cert_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let c = std::env::var("TLS_CERT_PATH").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())?;
        let k = std::env::var("TLS_KEY_PATH").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())?;
        Some((PathBuf::from(c), PathBuf::from(k)))
    }

    fn get_preferred_mode(&self) -> String {
        let val = read_json_value(&self.settings_file, serde_json::json!({}));
        let raw = val
            .get("tlsMode")
            .and_then(|v| v.as_str())
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        if is_valid_tls_mode(&raw) {
            raw
        } else {
            "auto".into()
        }
    }

    fn collect_server_sans(&self) -> (Vec<IpAddr>, Vec<String>) {
        let mut ips: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
        ];
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if !iface.is_loopback() && !ips.contains(&iface.ip()) {
                    ips.push(iface.ip());
                }
            }
        }
        let mut dns_names: Vec<String> = vec!["localhost".into()];
        let mut push_dns = |raw: &str| {
            for part in raw.split(',') {
                let n = part.trim().to_ascii_lowercase();
                if !n.is_empty() && !dns_names.contains(&n) {
                    dns_names.push(n);
                }
            }
        };
        if let Ok(env_names) = std::env::var("AURORA_CERT_NAMES") {
            push_dns(&env_names);
        }
        let settings = read_json_value(&self.settings_file, serde_json::json!({}));
        if let Some(s) = settings.get("certNames").and_then(|v| v.as_str()) {
            push_dns(s);
        } else if let Some(arr) = settings.get("certNames").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_dns(s);
                }
            }
        }
        (ips, dns_names)
    }

    fn ensure_local_ca(&self) -> Result<(), String> {
        if self.inner.read().unwrap().local_ca.is_some() {
            return Ok(());
        }
        fs::create_dir_all(&self.tls_dir).map_err(|e| format!("创建 tls 目录失败: {e}"))?;
        let ca_key_path = self.tls_dir.join("ca.key.pem");
        let ca_crt_path = self.tls_dir.join("ca.crt.pem");
        let srv_key_path = self.tls_dir.join("server.key.pem");
        let srv_crt_path = self.tls_dir.join("server.crt.pem");

        let (ips, dns_names) = self.collect_server_sans();

        let (ca_cert, ca_key, ca_fresh) = if ca_key_path.exists() && ca_crt_path.exists() {
            let loaded = (|| -> Option<(rcgen::Certificate, KeyPair)> {
                let kp_pem = fs::read_to_string(&ca_key_path).ok()?;
                let crt_pem = fs::read_to_string(&ca_crt_path).ok()?;
                let inspected = inspect_cert_pair(&crt_pem, &kp_pem).ok()?;
                if inspected.info.days_remaining <= 30 {
                    return None;
                }
                let kp = KeyPair::from_pem(&kp_pem).ok()?;
                let params = CertificateParams::from_ca_cert_pem(&crt_pem).ok()?;
                let cert = params.self_signed(&kp).ok()?;
                Some((cert, kp))
            })();
            match loaded {
                Some((c, k)) => (c, k, false),
                None => {
                    let (c, k) = generate_ca_cert()?;
                    let _ = write_file_atomic(&ca_key_path, k.serialize_pem().as_bytes(), 0o600);
                    let _ = write_file_atomic(&ca_crt_path, c.pem().as_bytes(), 0o644);
                    (c, k, true)
                }
            }
        } else {
            let (c, k) = generate_ca_cert()?;
            let _ = write_file_atomic(&ca_key_path, k.serialize_pem().as_bytes(), 0o600);
            let _ = write_file_atomic(&ca_crt_path, c.pem().as_bytes(), 0o644);
            (c, k, true)
        };

        // Load original persisted CA PEM/DER (so reusing an existing CA preserves its exact fingerprint!)
        let ca_pem_disk = fs::read_to_string(&ca_crt_path).unwrap_or_else(|_| ca_cert.pem());
        let mut cur = Cursor::new(ca_pem_disk.as_bytes());
        let ca_der = rustls_pemfile::certs(&mut cur)
            .next()
            .and_then(|r| r.ok())
            .map(|c| c.to_vec())
            .unwrap_or_else(|| ca_cert.der().to_vec());

        // Check if existing server cert covers all current SANs
        let mut server_mat = None;
        if !ca_fresh && srv_key_path.exists() && srv_crt_path.exists() {
            if let (Ok(sc), Ok(sk)) = (fs::read_to_string(&srv_crt_path), fs::read_to_string(&srv_key_path)) {
                let full_chain = format!("{sc}\n{ca_pem_disk}");
                if let Ok(mat) = inspect_cert_pair(&full_chain, &sk) {
                    let missing = ips.iter().any(|ip| !mat.info.domains.contains(&ip.to_string().to_ascii_lowercase()))
                        || dns_names.iter().any(|d| !mat.info.domains.contains(d));
                    if !missing && mat.info.days_remaining > 30 {
                        server_mat = Some(mat);
                    }
                }
            }
        }

        let local_mat = match server_mat {
            Some(m) => m,
            None => {
                let (srv_cert, srv_key) = generate_server_cert(&ca_cert, &ca_key, &ips, &dns_names)?;
                let srv_pem = srv_cert.pem();
                let srv_key_pem = srv_key.serialize_pem();
                let _ = write_file_atomic(&srv_key_path, srv_key_pem.as_bytes(), 0o600);
                let _ = write_file_atomic(&srv_crt_path, srv_pem.as_bytes(), 0o644);
                let full_chain = format!("{srv_pem}\n{ca_pem_disk}");
                inspect_cert_pair(&full_chain, &srv_key_pem)?
            }
        };

        let sha1_hex = hex::encode(Sha1::digest(&ca_der));
        let sha256_hex = hex::encode(Sha256::digest(&ca_der));
        let ca_cert_uuid = uuid_from_hex(&sha1_hex);
        let ca_profile_uuid = uuid_from_hex(&sha256_hex);

        println!(
            "[fn-browser] 本地 CA 就绪（指纹 SHA1 {}…，{}），服务器证书 SAN: {} / {}",
            &sha1_hex[..16],
            if ca_fresh { "新生成" } else { "复用已存" },
            dns_names.join(", "),
            ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
        );

        let mut guard = self.inner.write().unwrap();
        guard.ca_der = Some(ca_der);
        guard.ca_fingerprint = sha1_hex;
        guard.ca_cert_uuid = ca_cert_uuid;
        guard.ca_profile_uuid = ca_profile_uuid;
        guard.local_ca = Some(local_mat);
        Ok(())
    }

    fn load_disk_cert(&self, cert_path: &Path, key_path: &Path) -> Option<CertMaterial> {
        if !cert_path.exists() || !key_path.exists() {
            return None;
        }
        let cp = fs::read_to_string(cert_path).ok()?;
        let kp = fs::read_to_string(key_path).ok()?;
        inspect_cert_pair(&cp, &kp).ok()
    }

    pub fn probe_fnos_certs(&self) -> (FnosProbe, Option<CertMaterial>) {
        let (probe, best) = discover_fnos_certs(&self.fnos_conf_path, &self.fnos_ssl_dir);
        self.inner.write().unwrap().fnos_probe = probe.clone();
        (probe, best)
    }

    pub fn init_and_reload(&self, preferred_override: Option<&str>) -> Result<TlsStatusSnapshot, String> {
        self.ensure_local_ca()?;
        let (mode, domain_mat) = self.resolve_active_cert(preferred_override);
        {
            let mut guard = self.inner.write().unwrap();
            guard.active_mode = mode.clone();
            guard.active_domain = domain_mat.clone();
        }
        if let Some(dom) = domain_mat {
            println!(
                "[fn-browser] 已启用 {} HTTPS 证书（域名: {}，剩余 {} 天）",
                mode.to_ascii_uppercase(),
                dom.info.domains.join(", "),
                dom.info.days_remaining
            );
        }
        Ok(self.get_status())
    }

    fn resolve_active_cert(&self, preferred_override: Option<&str>) -> (String, Option<CertMaterial>) {
        if let Some((cp, kp)) = self.get_env_cert_paths() {
            if let Some(mat) = self.load_disk_cert(&cp, &kp) {
                return ("env".into(), Some(mat));
            }
        }
        let preferred = preferred_override
            .filter(|m| is_valid_tls_mode(m))
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.get_preferred_mode());

        let custom_mat = self.load_disk_cert(&self.custom_cert_path, &self.custom_key_path);
        let acme_mat = self.load_disk_cert(&self.acme_cert_path, &self.acme_key_path);
        let (_, fnos_mat) = self.probe_fnos_certs();

        if preferred == "ca" {
            return ("ca".into(), None);
        }
        if preferred == "custom" {
            if let Some(m) = custom_mat {
                return ("custom".into(), Some(m));
            }
        }
        if preferred == "acme" {
            if let Some(m) = acme_mat {
                return ("acme".into(), Some(m));
            }
        }
        if preferred == "fnos" {
            if let Some(m) = fnos_mat {
                return ("fnos".into(), Some(m));
            }
        }

        if let Some(m) = acme_mat.as_ref().filter(|m| !m.info.expired) {
            return ("acme".into(), Some(m.clone()));
        }
        if let Some(m) = custom_mat.as_ref().filter(|m| !m.info.expired) {
            return ("custom".into(), Some(m.clone()));
        }
        if let Some(m) = fnos_mat.as_ref().filter(|m| !m.info.expired) {
            return ("fnos".into(), Some(m.clone()));
        }
        if let Some(m) = acme_mat {
            return ("acme".into(), Some(m));
        }
        if let Some(m) = custom_mat {
            return ("custom".into(), Some(m));
        }
        ("ca".into(), None)
    }

    pub fn save_custom_cert(&self, cert_pem: &str, key_pem: &str) -> Result<TlsStatusSnapshot, String> {
        let inspected = inspect_cert_pair(cert_pem, key_pem)?;
        fs::create_dir_all(&self.tls_dir).map_err(|e| format!("创建目录失败: {e}"))?;
        write_file_atomic(&self.custom_cert_path, inspected.cert_pem.as_bytes(), 0o644)
            .map_err(|e| format!("保存证书失败: {e}"))?;
        write_file_atomic(&self.custom_key_path, inspected.key_pem.as_bytes(), 0o600)
            .map_err(|e| format!("保存私钥失败: {e}"))?;
        self.init_and_reload(Some("custom"))
    }

    pub fn clear_custom_cert(&self) -> Result<TlsStatusSnapshot, String> {
        let _ = fs::remove_file(&self.custom_cert_path);
        let _ = fs::remove_file(&self.custom_key_path);
        self.init_and_reload(None)
    }

    pub fn save_acme_cert(&self, cert_pem: &str, key_pem: &str) -> Result<TlsStatusSnapshot, String> {
        let inspected = inspect_cert_pair(cert_pem, key_pem)?;
        fs::create_dir_all(&self.acme_dir).map_err(|e| format!("创建目录失败: {e}"))?;
        write_file_atomic(&self.acme_cert_path, inspected.cert_pem.as_bytes(), 0o644)
            .map_err(|e| format!("保存 ACME 证书失败: {e}"))?;
        write_file_atomic(&self.acme_key_path, inspected.key_pem.as_bytes(), 0o600)
            .map_err(|e| format!("保存 ACME 私钥失败: {e}"))?;
        self.init_and_reload(Some("acme"))
    }

    pub fn clear_acme_cert(&self) -> Result<TlsStatusSnapshot, String> {
        let _ = fs::remove_file(&self.acme_cert_path);
        let _ = fs::remove_file(&self.acme_key_path);
        self.init_and_reload(None)
    }

    pub fn get_acme_cert_info(&self) -> Option<CertInfo> {
        self.load_disk_cert(&self.acme_cert_path, &self.acme_key_path)
            .map(|m| m.info)
    }

    pub fn get_ca_cert_der(&self) -> Option<Vec<u8>> {
        self.inner.read().unwrap().ca_der.clone()
    }

    pub fn build_ca_mobileconfig(&self) -> Option<String> {
        let guard = self.inner.read().unwrap();
        let der = guard.ca_der.as_ref()?;
        let b64_raw = BASE64_STD.encode(der);
        let b64 = b64_raw
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        Some(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadIdentifier</key>
			<string>com.aurora.ca.certificate</string>
			<key>PayloadUUID</key>
			<string>{cert_uuid}</string>
			<key>PayloadDisplayName</key>
			<string>极光浏览器根证书</string>
			<key>PayloadContent</key>
			<data>
{b64}
			</data>
		</dict>
	</array>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadIdentifier</key>
	<string>com.aurora.ca</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadDisplayName</key>
	<string>极光浏览器根证书</string>
	<key>PayloadOrganization</key>
	<string>Aurora</string>
	<key>PayloadDescription</key>
	<string>安装极光浏览器的本地根证书，以便通过 HTTPS 安全打开并启用 Scramjet 内核。</string>
</dict>
</plist>
"#,
            cert_uuid = guard.ca_cert_uuid,
            profile_uuid = guard.ca_profile_uuid,
        ))
    }

    pub fn get_status(&self) -> TlsStatusSnapshot {
        let custom_mat = self.load_disk_cert(&self.custom_cert_path, &self.custom_key_path);
        let acme_mat = self.load_disk_cert(&self.acme_cert_path, &self.acme_key_path);
        let guard = self.inner.read().unwrap();
        let active_mat = guard.active_domain.as_ref().or(guard.local_ca.as_ref());
        TlsStatusSnapshot {
            enabled: guard.enabled,
            port: self.https_port,
            mode: guard.active_mode.clone(),
            preferred_mode: self.get_preferred_mode(),
            env_locked: self.get_env_cert_paths().is_some(),
            active_cert: active_mat.map(|m| m.info.clone()),
            custom_cert: custom_mat.map(|m| m.info),
            acme_cert: acme_mat.map(|m| m.info),
            local_ca: guard.local_ca.as_ref().map(|ca| LocalCaInfo {
                fingerprint: guard.ca_fingerprint.chars().take(16).collect(),
                domains: ca.info.domains.clone(),
                valid_to: ca.info.valid_to.clone(),
            }),
            fnos_probe: guard.fnos_probe.clone(),
        }
    }
}

fn generate_ca_cert() -> Result<(rcgen::Certificate, KeyPair), String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Aurora Local CA");
    dn.push(DnType::OrganizationName, "Aurora");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now - ::time::Duration::days(1);
    params.not_after = now + ::time::Duration::days(3650);
    let key_pair = KeyPair::generate().map_err(|e| format!("生成 CA 密钥失败: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("自签 CA 失败: {e}"))?;
    Ok((cert, key_pair))
}

fn generate_server_cert(
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
    ips: &[IpAddr],
    dns_names: &[String],
) -> Result<(rcgen::Certificate, KeyPair), String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Aurora");
    dn.push(DnType::OrganizationName, "Aurora");
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    for d in dns_names {
        if let Ok(ia5) = d.clone().try_into() {
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }
    for &ip in ips {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    }
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now - ::time::Duration::days(1);
    params.not_after = now + ::time::Duration::days(800);
    let key_pair = KeyPair::generate().map_err(|e| format!("生成服务端密钥失败: {e}"))?;
    let cert = params
        .signed_by(&key_pair, ca_cert, ca_key)
        .map_err(|e| format!("签发服务端证书失败: {e}"))?;
    Ok((cert, key_pair))
}
