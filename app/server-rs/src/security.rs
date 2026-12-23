use http::HeaderMap;
use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use url::Url;

/// Check browser Origin / Fetch Metadata / Referer headers matching `request-security.js`.
pub fn is_trusted_browser_request(
    headers: &HeaderMap,
    is_tls: bool,
    require_origin: bool,
) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if site == "cross-site" || site == "same-site" {
            return false;
        }
    }

    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let protocol = if is_tls || forwarded_proto == "https" {
        "https:"
    } else {
        "http:"
    };

    let host = match headers.get(http::header::HOST).and_then(|v| v.to_str().ok()) {
        Some(h) if !h.is_empty() && !h.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '\\')) => h,
        _ => return false,
    };

    let expected_url = match Url::parse(&format!("{protocol}//{host}")) {
        Ok(u) => u,
        Err(_) => return false,
    };
    let expected_origin = expected_url.origin().ascii_serialization();
    let expected_host_port = format_host_port(&expected_url);

    if let Some(origin_val) = headers.get(http::header::ORIGIN) {
        let origin = match origin_val.to_str() {
            Ok(s) if !s.is_empty() && s != "null" => s,
            _ => return false,
        };
        let parsed = match Url::parse(origin) {
            Ok(u) => u,
            Err(_) => return false,
        };
        if parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return false;
        }
        if parsed.origin().ascii_serialization() == expected_origin {
            return true;
        }
        // Behind reverse proxies (e.g. FN Connect / fnOS App) terminating TLS without X-Forwarded-Proto.
        if parsed.scheme() == "https" && format_host_port(&parsed) == expected_host_port {
            return true;
        }
        return false;
    }

    if require_origin {
        return false;
    }

    if let Some(referer_val) = headers.get(http::header::REFERER) {
        let referer = match referer_val.to_str() {
            Ok(s) => s,
            Err(_) => return false,
        };
        return match Url::parse(referer) {
            Ok(u) => {
                u.origin().ascii_serialization() == expected_origin
                    || (u.scheme() == "https" && format_host_port(&u) == expected_host_port)
            }
            Err(_) => false,
        };
    }

    true
}

fn format_host_port(u: &Url) -> String {
    let host = u.host_str().unwrap_or("");
    match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

pub fn safe_cookie_value(headers: &HeaderMap, name: &str) -> String {
    // HTTP/2 (RFC 9113 §8.2.3) splits cookies across multiple `cookie:` header frames
    // (e.g. fnOS cookies + `aurora_session` on the same NAS IP). Always iterate `get_all`.
    for val in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for part in raw.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() != name {
                    continue;
                }
                return percent_decode_str(v.trim())
                    .decode_utf8()
                    .map(|c| c.into_owned())
                    .unwrap_or_default();
            }
        }
    }
    String::new()
}

pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let v = u32::from(ip);
    const RANGES: &[(u32, u32)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8
        (0x0a00_0000, 8),  // 10.0.0.0/8
        (0x6440_0000, 10), // 100.64.0.0/10
        (0x7f00_0000, 8),  // 127.0.0.0/8
        (0xa9fe_0000, 16), // 169.254.0.0/16
        (0xac10_0000, 12), // 172.16.0.0/12
        (0xc000_0000, 24), // 192.0.0.0/24
        (0xc000_0200, 24), // 192.0.2.0/24
        (0xc058_6300, 24), // 192.88.99.0/24
        (0xc0a8_0000, 16), // 192.168.0.0/16
        (0xc612_0000, 15), // 198.18.0.0/15
        (0xc633_6400, 24), // 198.51.100.0/24
        (0xcb00_7100, 24), // 203.0.113.0/24
        (0xe000_0000, 4),  // 224.0.0.0/4
        (0xf000_0000, 4),  // 240.0.0.0/4
    ];
    RANGES.iter().any(|&(net, prefix)| (v >> (32 - prefix)) == (net >> (32 - prefix)))
}

pub fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let seg = ip.segments();
    if seg.iter().all(|&s| s == 0) || (seg[..7].iter().all(|&s| s == 0) && seg[7] == 1) {
        return true;
    }
    if (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xff00) == 0xff00
    {
        return true;
    }
    // Permit only IPv6 global-unicast space and reject documentation/transition ranges.
    if (seg[0] & 0xe000) != 0x2000 {
        return true;
    }
    if seg[0] == 0x2001 && (seg[1] <= 0x01ff || seg[1] == 0x0db8) {
        return true;
    }
    if seg[0] == 0x2002 {
        return true;
    }
    if seg[0] == 0x3fff && (seg[1] & 0xfff0) == 0 {
        return true;
    }
    false
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

#[derive(Debug, Clone)]
pub enum ResolveError {
    DnsFailed(String),
    DnsTimeout,
    PrivateNetworkDisabled,
}

impl ResolveError {
    pub fn code(&self) -> &'static str {
        match self {
            ResolveError::DnsFailed(_) => "TARGET_DNS_FAILED",
            ResolveError::DnsTimeout => "TARGET_DNS_TIMEOUT",
            ResolveError::PrivateNetworkDisabled => "PRIVATE_NETWORK_DISABLED",
        }
    }
}

pub async fn resolve_target_addresses(
    hostname: &str,
    port: u16,
    allow_private: bool,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let clean = hostname.trim().trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = clean.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup_res = tokio::time::timeout(timeout, tokio::net::lookup_host((clean, port)))
            .await
            .map_err(|_| ResolveError::DnsTimeout)?;
        let iter = lookup_res.map_err(|e| ResolveError::DnsFailed(e.to_string()))?;
        iter.collect()
    };

    if addrs.is_empty() {
        return Err(ResolveError::DnsFailed("目标域名没有有效地址".into()));
    }
    if !allow_private && addrs.iter().any(|a| is_non_public_ip(a.ip())) {
        return Err(ResolveError::PrivateNetworkDisabled);
    }
    Ok(addrs)
}
