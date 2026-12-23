use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use once_cell::sync::Lazy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

static STRICT_TLS_CONFIG: Lazy<Arc<ClientConfig>> = Lazy::new(|| {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
});

static INSECURE_LAN_TLS_CONFIG: Lazy<Arc<ClientConfig>> = Lazy::new(|| {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyLanCert))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
});

#[derive(Debug)]
struct AcceptAnyLanCert;

impl ServerCertVerifier for AcceptAnyLanCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub async fn connect_first_addr(addrs: &[SocketAddr], timeout: Duration) -> std::io::Result<TcpStream> {
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "无法连接上游服务器",
        ));
    }
    // Prefer IPv4 first and race up to 4 candidates under ONE shared total timeout,
    // so multi-homed unreachable hosts never multiply the timeout by N addresses.
    let mut ordered: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    ordered.extend(addrs.iter().copied().filter(|a| a.is_ipv4()));
    ordered.extend(addrs.iter().copied().filter(|a| a.is_ipv6()));
    ordered.truncate(4);

    let mut set = tokio::task::JoinSet::new();
    for addr in ordered {
        set.spawn(async move {
            let s = TcpStream::connect(addr).await?;
            let _ = s.set_nodelay(true);
            Ok::<TcpStream, std::io::Error>(s)
        });
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = None;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            set.abort_all();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "连接上游超时",
            ));
        }
        match tokio::time::timeout(deadline - now, set.join_next()).await {
            Ok(Some(Ok(Ok(stream)))) => {
                set.abort_all();
                return Ok(stream);
            }
            Ok(Some(Ok(Err(e)))) => {
                last_err = Some(e);
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => {
                return Err(last_err.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::Other, "无法连接上游服务器")
                }));
            }
            Err(_) => {
                set.abort_all();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "连接上游超时",
                ));
            }
        }
    }
}

pub async fn send_pinned_http_request(
    parsed: &Url,
    addrs: &[SocketAddr],
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    timeout: Duration,
    max_header_buf: usize,
    allow_insecure_tls: bool,
) -> Result<Response<Incoming>, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let remaining = || -> Result<Duration, String> {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            Err("连接上游超时".to_string())
        } else {
            Ok(deadline - now)
        }
    };
    let tcp = connect_first_addr(addrs, remaining()?)
        .await
        .map_err(|e| format!("连接失败: {e}"))?;

    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let uri = if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query
    };

    let mut req_builder = Request::builder().method(method).uri(uri);
    {
        let req_headers = req_builder.headers_mut().ok_or("构建请求头失败")?;
        for (k, v) in headers.iter() {
            req_headers.append(k.clone(), v.clone());
        }
        if !req_headers.contains_key(http::header::HOST) {
            if let Some(host_str) = host_header_value(parsed) {
                if let Ok(hv) = HeaderValue::from_str(&host_str) {
                    req_headers.insert(http::header::HOST, hv);
                }
            }
        }
    }
    let req = req_builder
        .body(Full::new(body))
        .map_err(|e| format!("构建请求失败: {e}"))?;

    if parsed.scheme() == "https" {
        let host_clean = parsed
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server_name = if let Ok(ip) = host_clean.parse::<IpAddr>() {
            ServerName::from(ip)
        } else {
            ServerName::try_from(host_clean.to_string())
                .map_err(|_| "无效的 TLS SNI 主机名".to_string())?
        };
        let tls_cfg = if allow_insecure_tls {
            INSECURE_LAN_TLS_CONFIG.clone()
        } else {
            STRICT_TLS_CONFIG.clone()
        };
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = tokio::time::timeout(remaining()?, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS 握手超时".to_string())?
            .map_err(|e| format!("TLS 握手失败: {e}"))?;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(max_header_buf)
            .handshake(io)
            .await
            .map_err(|e| format!("HTTP 握手失败: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(remaining()?, sender.send_request(req))
            .await
            .map_err(|_| "上游响应超时".to_string())?
            .map_err(|e| format!("上游请求失败: {e}"))
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(max_header_buf)
            .handshake(io)
            .await
            .map_err(|e| format!("HTTP 握手失败: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(remaining()?, sender.send_request(req))
            .await
            .map_err(|_| "上游响应超时".to_string())?
            .map_err(|e| format!("上游请求失败: {e}"))
    }
}

pub fn host_header_value(parsed: &Url) -> Option<String> {
    let host = parsed.host_str()?;
    match parsed.port() {
        Some(p) => Some(format!("{host}:{p}")),
        None => Some(host.to_string()),
    }
}

/// Simple buffered HTTPS helper for trusted server-side calls (Bing wallpaper, ACME, DNS APIs).
pub async fn simple_https_request(
    url_str: &str,
    method: Method,
    extra_headers: &[(String, String)],
    body: Bytes,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(u16, HeaderMap, Vec<u8>), String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("URL 无效: {e}"))?;
    let host = parsed.host_str().ok_or("缺少主机名")?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = crate::security::resolve_target_addresses(host, port, true, Duration::from_secs(8))
        .await
        .map_err(|e| format!("DNS 解析失败: {:?}", e))?;
    let mut headers = HeaderMap::new();
    for (k, v) in extra_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.append(hn, hv);
        }
    }
    if !body.is_empty() && !headers.contains_key(http::header::CONTENT_LENGTH) {
        if let Ok(hv) = HeaderValue::from_str(&body.len().to_string()) {
            headers.insert(http::header::CONTENT_LENGTH, hv);
        }
    }
    if !headers.contains_key(http::header::CONNECTION) {
        headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    let resp = send_pinned_http_request(
        &parsed,
        &addrs,
        method,
        headers,
        body,
        timeout,
        64 * 1024,
        false,
    )
    .await?;
    let status = resp.status().as_u16();
    let resp_headers = resp.headers().clone();
    let mut body_stream = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = tokio::time::timeout(timeout, body_stream.frame())
        .await
        .map_err(|_| "读取响应体超时".to_string())?
    {
        let frame = frame_res.map_err(|e| format!("读取响应体失败: {e}"))?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > max_bytes {
                return Err("响应体过大".to_string());
            }
            out.extend_from_slice(data);
        }
    }
    Ok((status, resp_headers, out))
}
