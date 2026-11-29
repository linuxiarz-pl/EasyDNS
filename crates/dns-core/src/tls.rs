//! DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) client transports on rustls.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::client::{read_tcp_msg, write_tcp_msg};
use crate::{CoreError, CoreResult};

/// Maximum DoH response body we accept.
pub const MAX_DOH_BODY: usize = 65_535;

/// Details of the TLS session, for diagnostics tools.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TlsInfo {
    pub protocol: String,
    pub cipher_suite: String,
    pub alpn: Option<String>,
    pub connect_ms: f64,
    pub handshake_ms: f64,
    pub peer_certificates: usize,
}

/// Build a rustls client config with the Mozilla root store (webpki-roots), plus optional
/// extra PEM roots. `insecure` disables certificate verification (diagnostics only).
pub fn client_config(extra_roots_pem: Option<&[u8]>, insecure: bool, alpn: &[&[u8]]) -> CoreResult<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
    let mut cfg = if insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = extra_roots_pem {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| CoreError::Invalid(format!("bad CA PEM: {e}")))?;
                roots.add(c).map_err(|e| CoreError::Invalid(format!("bad CA cert: {e}")))?;
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn connect_tls(
    addr: SocketAddr,
    server_name: &str,
    cfg: Arc<ClientConfig>,
) -> CoreResult<(tokio_rustls::client::TlsStream<TcpStream>, f64, f64)> {
    let t0 = Instant::now();
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| CoreError::Invalid(format!("invalid TLS server name '{server_name}': {e}")))?;
    let t1 = Instant::now();
    let tls =
        TlsConnector::from(cfg).connect(name, tcp).await.map_err(|e| CoreError::Proto(format!("TLS handshake with {addr} failed: {e}")))?;
    Ok((tls, connect_ms, t1.elapsed().as_secs_f64() * 1000.0))
}

/// Open a TLS connection (TCP_NODELAY set), without timing details.
pub async fn connect_tls_stream(
    addr: SocketAddr,
    server_name: &str,
    cfg: Arc<ClientConfig>,
) -> CoreResult<tokio_rustls::client::TlsStream<TcpStream>> {
    connect_tls(addr, server_name, cfg).await.map(|(s, _, _)| s)
}

fn info(s: &tokio_rustls::client::TlsStream<TcpStream>, connect_ms: f64, handshake_ms: f64) -> TlsInfo {
    let (_, c) = s.get_ref();
    TlsInfo {
        protocol: c.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default(),
        cipher_suite: c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default(),
        alpn: c.alpn_protocol().map(|a| String::from_utf8_lossy(a).to_string()),
        connect_ms,
        handshake_ms,
        peer_certificates: c.peer_certificates().map(|p| p.len()).unwrap_or(0),
    }
}

/// One DoT exchange. Returns the raw response and TLS details.
pub async fn dot_exchange(
    addr: SocketAddr,
    server_name: &str,
    query: &[u8],
    timeout: Duration,
    cfg: Arc<ClientConfig>,
) -> CoreResult<(Vec<u8>, TlsInfo)> {
    let fut = async {
        let (mut s, c, h) = connect_tls(addr, server_name, cfg).await?;
        write_tcp_msg(&mut s, query).await?;
        let raw = read_tcp_msg(&mut s).await?;
        let i = info(&s, c, h);
        let _ = s.shutdown().await;
        Ok((raw, i))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
}

/// HTTP method used for DoH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DohMethod {
    Get,
    Post,
}

/// One DoH exchange over HTTP/1.1. Returns (status, raw body, TLS info).
pub async fn doh_exchange(
    addr: SocketAddr,
    server_name: &str,
    path: &str,
    query: &[u8],
    method: DohMethod,
    timeout: Duration,
    cfg: Arc<ClientConfig>,
) -> CoreResult<(u16, Vec<u8>, TlsInfo)> {
    let fut = async {
        let (mut s, c, h) = connect_tls(addr, server_name, cfg).await?;
        let req = match method {
            DohMethod::Post => {
                let mut r = format!(
                    "POST {path} HTTP/1.1\r\nHost: {server_name}\r\nUser-Agent: EasyDNS\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    query.len()
                )
                .into_bytes();
                r.extend_from_slice(query);
                r
            }
            DohMethod::Get => {
                // RFC 8484 section 4.1: use ID 0 for cache friendliness.
                let mut q = query.to_vec();
                if q.len() >= 2 {
                    q[0] = 0;
                    q[1] = 0;
                }
                let sep = if path.contains('?') { '&' } else { '?' };
                format!(
                    "GET {path}{sep}dns={} HTTP/1.1\r\nHost: {server_name}\r\nUser-Agent: EasyDNS\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n",
                    BASE64URL_NOPAD.encode(&q)
                )
                .into_bytes()
            }
        };
        s.write_all(&req).await?;
        s.flush().await?;
        let i = info(&s, c, h);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = match s.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => n,
                // Many servers close without close_notify after `Connection: close`.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            };
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_DOH_BODY + 16_384 {
                return Err(CoreError::Proto("DoH response too large".into()));
            }
            if let Some((status, body)) = parse_http_response(&buf)? {
                return Ok((status, body, i));
            }
        }
        match parse_http_response(&buf)? {
            Some((status, body)) => Ok((status, body, i)),
            None => Err(CoreError::Proto("incomplete HTTP response".into())),
        }
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
}

/// Parse a complete HTTP/1.1 response (Content-Length or chunked). `Ok(None)` = need more data.
pub fn parse_http_response(buf: &[u8]) -> CoreResult<Option<(u16, Vec<u8>)>> {
    parse_http_response_limited(buf, MAX_DOH_BODY)
}

/// Like [`parse_http_response`] with a custom body limit.
pub fn parse_http_response_limited(buf: &[u8], max_body: usize) -> CoreResult<Option<(u16, Vec<u8>)>> {
    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..hdr_end]).map_err(|_| CoreError::Proto("non-UTF8 HTTP headers".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| CoreError::Proto(format!("bad HTTP status line '{status_line}'")))?;
    let mut clen: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                clen = v.parse().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body = &buf[hdr_end + 4..];
    if chunked {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let Some(le) = rest.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
            let size_str = std::str::from_utf8(&rest[..le]).unwrap_or("").split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16).map_err(|_| CoreError::Proto("bad chunk size".into()))?;
            if size == 0 {
                return Ok(Some((status, out)));
            }
            if rest.len() < le + 2 + size + 2 {
                return Ok(None);
            }
            out.extend_from_slice(&rest[le + 2..le + 2 + size]);
            if out.len() > max_body {
                return Err(CoreError::Proto("HTTP body too large".into()));
            }
            rest = &rest[le + 2 + size + 2..];
        }
    }
    match clen {
        Some(n) if n > max_body => Err(CoreError::Proto("HTTP body too large".into())),
        Some(n) if body.len() >= n => Ok(Some((status, body[..n].to_vec()))),
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

/// Minimal HTTPS GET (HTTP/1.1, system resolver, webpki roots). Used for block lists,
/// root hints updates and RDAP. Returns (status, body).
pub async fn https_get(url: &str, timeout: Duration, max_body: usize) -> CoreResult<(u16, Vec<u8>)> {
    https_get_with(url, timeout, max_body, &[], None).await.map(|r| (r.status, r.body))
}

/// Response of [`https_get_with`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    /// Response headers, names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// HTTPS GET with extra request headers (e.g. `If-None-Match`) and optional extra CA roots.
/// Header values must not contain CR/LF (rejected).
pub async fn https_get_with(
    url: &str,
    timeout: Duration,
    max_body: usize,
    headers: &[(&str, &str)],
    extra_roots_pem: Option<&[u8]>,
) -> CoreResult<HttpResponse> {
    if headers.iter().any(|(k, v)| k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n'])) {
        return Err(CoreError::Invalid("invalid HTTP header".into()));
    }
    let rest = url.strip_prefix("https://").ok_or_else(|| CoreError::Invalid("only https:// URLs are supported".into()))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (h.trim_matches(['[', ']']), p.parse().unwrap_or(443)),
        _ => (hostport, 443u16),
    };
    let fut = async {
        let addr =
            tokio::net::lookup_host((host, port)).await?.next().ok_or_else(|| CoreError::Invalid(format!("cannot resolve {host}")))?;
        let cfg = client_config(extra_roots_pem, false, &[b"http/1.1"])?;
        let (mut s, _, _) = connect_tls(addr, host, cfg).await?;
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: EasyDNS\r\nAccept: */*\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            let n = match s.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            };
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > max_body + 65_536 {
                return Err(CoreError::Proto("HTTP response too large".into()));
            }
        }
        let p = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| CoreError::Proto("incomplete HTTP response".into()))?;
        let head = String::from_utf8_lossy(&buf[..p]);
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())))
            .collect();
        let (status, body) = match parse_http_response_limited(&buf, max_body)? {
            Some(r) => r,
            None => {
                // Connection: close without Content-Length: body is the rest of the stream.
                let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                if buf.len() - (p + 4) > max_body {
                    return Err(CoreError::Proto("HTTP response too large".into()));
                }
                (status, buf[p + 4..].to_vec())
            }
        };
        Ok(HttpResponse { status, headers, body })
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn http_parsing() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(parse_http_response(r).unwrap(), Some((200, b"abc".to_vec())));
        assert_eq!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab").unwrap(), None);
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(c).unwrap(), Some((200, b"abcde".to_vec())));
        assert!(parse_http_response(b"garbage\r\n\r\n").is_err());
    }
    #[test]
    fn config_builds() {
        assert!(client_config(None, false, &[b"h2"]).is_ok());
        assert!(client_config(None, true, &[]).is_ok());
    }
}
