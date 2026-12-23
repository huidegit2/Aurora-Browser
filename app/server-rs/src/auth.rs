use hmac::{Hmac, Mac};
use http::HeaderMap;
use rand::RngCore;
use scrypt::{scrypt, Params as ScryptParams};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "aurora_session";
pub const TOKEN_PARAM: &str = "_aurora_token";
pub const MIN_AUTH_PASSWORD_LENGTH: usize = 6;
pub const MAX_AUTH_PASSWORD_LENGTH: usize = 128;
const AUTH_MAX_ATTEMPTS: u32 = 5;
const AUTH_LOCKOUT_DURATION: Duration = Duration::from_secs(60);

#[derive(Default)]
struct FailureRecord {
    count: u32,
    until: Option<Instant>,
}

pub struct AuthState {
    pub env_token: String,
    password_hash: Mutex<String>,
    session_secret: Mutex<String>,
    failures: Mutex<HashMap<String, FailureRecord>>,
}

impl AuthState {
    pub fn new(env_token: String, initial_hash: String, initial_secret: String) -> Self {
        let secret = if !env_token.is_empty() {
            hmac_sha256_hex(env_token.as_bytes(), b"aurora-env-secret-v1")
        } else {
            initial_secret
        };
        Self {
            env_token,
            password_hash: Mutex::new(initial_hash),
            session_secret: Mutex::new(secret),
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_env_locked(&self) -> bool {
        !self.env_token.is_empty()
    }

    pub fn has_configured_auth(&self) -> bool {
        if !self.env_token.is_empty() {
            return true;
        }
        !self.password_hash.lock().unwrap().is_empty()
    }

    pub fn set_credentials(&self, next_hash: String, next_secret: String) {
        *self.password_hash.lock().unwrap() = next_hash;
        *self.session_secret.lock().unwrap() = next_secret;
    }

    pub fn active_session_secret(&self) -> String {
        self.session_secret.lock().unwrap().clone()
    }

    pub fn verify_secret(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        if !self.env_token.is_empty() {
            return safe_equal_str(candidate, &self.env_token);
        }
        let hash = self.password_hash.lock().unwrap().clone();
        if !hash.is_empty() {
            return verify_password_hash(candidate, &hash);
        }
        false
    }

    pub fn is_authorized(&self, headers: &HeaderMap, query_token: Option<&str>) -> bool {
        if !self.has_configured_auth() {
            return false;
        }
        let cookie_val = crate::security::safe_cookie_value(headers, SESSION_COOKIE_NAME);
        let secret = self.active_session_secret();
        let expected = session_cookie_for(&secret);
        if !expected.is_empty() && safe_equal_str(&cookie_val, &expected) {
            return true;
        }
        if let Some(hdr) = headers.get("x-aurora-token").and_then(|v| v.to_str().ok()) {
            if self.verify_secret(hdr) {
                return true;
            }
        }
        if let Some(qt) = query_token {
            if self.verify_secret(qt) {
                return true;
            }
        }
        false
    }

    pub fn lockout_remaining_secs(&self, client_ip: Option<IpAddr>) -> u64 {
        let key = client_ip.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into());
        let mut map = self.failures.lock().unwrap();
        if let Some(rec) = map.get(&key) {
            if let Some(until) = rec.until {
                let now = Instant::now();
                if now < until {
                    return until.duration_since(now).as_secs().max(1);
                }
            }
        }
        if let Some(rec) = map.get(&key) {
            if rec.until.map(|u| Instant::now() >= u).unwrap_or(false) {
                map.remove(&key);
            }
        }
        0
    }

    pub fn record_failure(&self, client_ip: Option<IpAddr>) {
        let key = client_ip.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into());
        let mut map = self.failures.lock().unwrap();
        if map.len() > 500 {
            map.clear();
        }
        let rec = map.entry(key).or_default();
        rec.count += 1;
        if rec.count >= AUTH_MAX_ATTEMPTS {
            rec.until = Some(Instant::now() + AUTH_LOCKOUT_DURATION);
            rec.count = 0;
        }
    }

    pub fn clear_failures(&self, client_ip: Option<IpAddr>) {
        let key = client_ip.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into());
        self.failures.lock().unwrap().remove(&key);
    }
}

pub fn safe_equal_str(a: &str, b: &str) -> bool {
    let ba = a.as_bytes();
    let bb = b.as_bytes();
    ba.len() == bb.len() && bool::from(ba.ct_eq(bb))
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 100% binary compatible with Node.js `crypto.scryptSync(password, saltHex, 32)`
/// (N=16384 -> log_n=14, r=8, p=1, keylen=32, salt passed as UTF-8 hex string bytes).
pub fn hash_password(password: &str) -> String {
    let salt = random_hex(16);
    let params = ScryptParams::new(14, 8, 1, 32).expect("valid scrypt params");
    let mut out = [0u8; 32];
    scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut out).expect("scrypt");
    format!("scrypt${salt}${}", hex::encode(out))
}

pub fn verify_password_hash(password: &str, stored_hash: &str) -> bool {
    let parts: Vec<&str> = stored_hash.split('$').collect();
    if parts.len() != 3 || parts[0] != "scrypt" {
        return false;
    }
    let salt = parts[1];
    let expected = match hex::decode(parts[2]) {
        Ok(b) if !b.is_empty() && b.len() <= 128 => b,
        _ => return false,
    };
    if salt.is_empty() {
        return false;
    }
    let params = match ScryptParams::new(14, 8, 1, expected.len()) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut actual = vec![0u8; expected.len()];
    if scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut actual).is_err() {
        return false;
    }
    bool::from(expected.as_slice().ct_eq(actual.as_slice()))
}

pub fn validate_new_password(raw: &str) -> Result<String, String> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err("访问密码不能包含换行符".into());
    }
    let trimmed = raw.trim();
    if trimmed.len() < MIN_AUTH_PASSWORD_LENGTH {
        return Err(format!(
            "访问密码至少 {MIN_AUTH_PASSWORD_LENGTH} 位，且不可关闭访问保护"
        ));
    }
    if trimmed.len() > MAX_AUTH_PASSWORD_LENGTH {
        return Err(format!("访问密码不能超过 {MAX_AUTH_PASSWORD_LENGTH} 位"));
    }
    Ok(trimmed.to_string())
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

pub fn session_cookie_for(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    hmac_sha256_hex(secret.as_bytes(), b"aurora-session-v1")
}

pub fn build_session_cookie_header(headers: &HeaderMap, is_tls: bool, secret: &str) -> String {
    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let origin = headers
        .get(http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_https = is_tls || forwarded_proto == "https" || origin.starts_with("https://");
    let secure = if is_https { "; Secure" } else { "" };

    if secret.is_empty() {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
    } else {
        let token = session_cookie_for(secret);
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{secure}"
        )
    }
}
