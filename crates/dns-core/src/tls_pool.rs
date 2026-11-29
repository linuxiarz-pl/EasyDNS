//! Persistent encrypted upstream connections for the forwarder.
//!
//! Opening a TLS connection costs one TCP and one TLS round trip plus the handshake CPU;
//! doing it per query (as the one-shot helpers in [`crate::tls`] do) makes encrypted
//! forwarding several times slower than plain DNS. These clients keep connections open:
//!
//! * [`DotPool`] - DNS-over-TLS (RFC 7858): a small pool of idle connections, each used
//!   for one query at a time (RFC 7766 framing), reused while the server keeps it open.
//! * [`DohClient`] - DNS-over-HTTPS (RFC 8484) over **HTTP/2**: one multiplexed
//!   connection carries all concurrent queries; falls back to HTTP/1.1 when the server
//!   does not offer `h2` in ALPN.
//!
//! A reused connection that turns out to be closed is retried once on a fresh one.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;

use crate::client::{read_tcp_msg, write_tcp_msg};
use crate::tls::{DohMethod, connect_tls_stream, doh_exchange};
use crate::{CoreError, CoreResult};

/// Idle connections older than this are not reused (servers close idle DoT after ~10-30 s).
const MAX_IDLE: Duration = Duration::from_secs(20);
/// Largest accepted DoH response body.
const MAX_BODY: usize = 65_535;

fn with_alpn(base: &Arc<ClientConfig>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut c = (**base).clone();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(c)
}

/// Pool of DNS-over-TLS connections to one upstream.
pub struct DotPool {
    addr: SocketAddr,
    name: String,
    cfg: Arc<ClientConfig>,
    idle: Mutex<Vec<(TlsStream<TcpStream>, Instant)>>,
    max_idle: usize,
}

impl DotPool {
    pub fn new(addr: SocketAddr, tls_name: &str, base: &Arc<ClientConfig>, max_idle: usize) -> Self {
        Self { addr, name: tls_name.to_string(), cfg: with_alpn(base, &[b"dot"]), idle: Mutex::new(Vec::new()), max_idle: max_idle.max(1) }
    }

    async fn checkout(&self) -> Option<TlsStream<TcpStream>> {
        let mut idle = self.idle.lock().await;
        while let Some((s, t)) = idle.pop() {
            if t.elapsed() < MAX_IDLE {
                return Some(s);
            }
        }
        None
    }

    async fn checkin(&self, s: TlsStream<TcpStream>) {
        let mut idle = self.idle.lock().await;
        if idle.len() < self.max_idle {
            idle.push((s, Instant::now()));
        }
    }

    /// Number of idle pooled connections (for tests and status).
    pub async fn idle_connections(&self) -> usize {
        self.idle.lock().await.len()
    }

    /// Send one DNS message and return the raw response.
    pub async fn exchange(&self, query: &[u8], timeout: Duration) -> CoreResult<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        for attempt in 0..2 {
            let (mut s, reused) = match self.checkout().await {
                Some(s) if attempt == 0 => (s, true),
                _ => (connect_tls_stream(self.addr, &self.name, Arc::clone(&self.cfg)).await?, false),
            };
            let left = deadline.saturating_duration_since(Instant::now());
            let r = tokio::time::timeout(left, async {
                write_tcp_msg(&mut s, query).await?;
                read_tcp_msg(&mut s).await
            })
            .await;
            match r {
                Ok(Ok(raw)) => {
                    self.checkin(s).await;
                    return Ok(raw);
                }
                // the server closed an idle connection: try once more on a new one
                Ok(Err(_)) if reused => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(CoreError::Timeout(timeout)),
            }
        }
        Err(CoreError::Proto("DoT exchange failed".into()))
    }
}

enum DohConn {
    H2(http2::SendRequest<Full<Bytes>>),
    /// Server did not negotiate h2: use one HTTP/1.1 exchange per query.
    Http1,
}

/// DNS-over-HTTPS client for one upstream, multiplexing queries over HTTP/2.
pub struct DohClient {
    addr: SocketAddr,
    name: String,
    path: String,
    cfg: Arc<ClientConfig>,
    h1_cfg: Arc<ClientConfig>,
    conn: Mutex<Option<http2::SendRequest<Full<Bytes>>>>,
    http1_only: std::sync::atomic::AtomicBool,
}

impl DohClient {
    pub fn new(addr: SocketAddr, tls_name: &str, path: &str, base: &Arc<ClientConfig>) -> Self {
        Self {
            addr,
            name: tls_name.to_string(),
            path: if path.is_empty() { "/dns-query".into() } else { path.to_string() },
            cfg: with_alpn(base, &[b"h2", b"http/1.1"]),
            h1_cfg: with_alpn(base, &[b"http/1.1"]),
            conn: Mutex::new(None),
            http1_only: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether the last connection negotiated HTTP/2.
    pub fn uses_http2(&self) -> bool {
        !self.http1_only.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn sender(&self, fresh: bool) -> CoreResult<DohConn> {
        if self.http1_only.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(DohConn::Http1);
        }
        let mut slot = self.conn.lock().await;
        if !fresh {
            if let Some(s) = slot.as_ref().filter(|s| !s.is_closed()) {
                return Ok(DohConn::H2(s.clone()));
            }
        }
        let tls = connect_tls_stream(self.addr, &self.name, Arc::clone(&self.cfg)).await?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            self.http1_only.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(DohConn::Http1);
        }
        let (send, conn) = http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| CoreError::Proto(format!("HTTP/2 handshake with {} failed: {e}", self.addr)))?;
        let addr = self.addr;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(%addr, error = %e, "DoH HTTP/2 connection closed");
            }
        });
        *slot = Some(send.clone());
        Ok(DohConn::H2(send))
    }

    async fn h2_request(&self, mut send: http2::SendRequest<Full<Bytes>>, query: &[u8], method: DohMethod) -> CoreResult<(u16, Vec<u8>)> {
        let base = format!("https://{}{}", self.name, self.path);
        let req = match method {
            DohMethod::Post => hyper::Request::post(base)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(Full::new(Bytes::copy_from_slice(query))),
            DohMethod::Get => {
                let mut q = query.to_vec();
                if q.len() >= 2 {
                    q[0] = 0;
                    q[1] = 0; // RFC 8484 section 4.1: ID 0 for cache friendliness
                }
                let sep = if base.contains('?') { '&' } else { '?' };
                hyper::Request::get(format!("{base}{sep}dns={}", data_encoding::BASE64URL_NOPAD.encode(&q)))
                    .header("accept", "application/dns-message")
                    .body(Full::new(Bytes::new()))
            }
        }
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
        send.ready().await.map_err(|e| CoreError::Proto(format!("DoH connection: {e}")))?;
        let resp = send.send_request(req).await.map_err(|e| CoreError::Proto(format!("DoH request: {e}")))?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| CoreError::Proto(format!("DoH response body: {e}")))?
            .to_bytes();
        Ok((status, body.to_vec()))
    }

    /// One DoH exchange: (HTTP status, body).
    pub async fn exchange(&self, query: &[u8], method: DohMethod, timeout: Duration) -> CoreResult<(u16, Vec<u8>)> {
        let fut = async {
            for attempt in 0..2 {
                match self.sender(attempt > 0).await? {
                    DohConn::Http1 => {
                        let (st, body, _) =
                            doh_exchange(self.addr, &self.name, &self.path, query, method, timeout, Arc::clone(&self.h1_cfg)).await?;
                        return Ok((st, body));
                    }
                    DohConn::H2(send) => match self.h2_request(send, query, method).await {
                        Ok(r) => return Ok(r),
                        Err(e) if attempt == 0 => tracing::debug!(error = %e, "DoH: retrying on a new connection"),
                        Err(e) => return Err(e),
                    },
                }
            }
            Err(CoreError::Proto("DoH exchange failed".into()))
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
    }
}

impl std::fmt::Debug for DotPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DotPool").field("addr", &self.addr).field("name", &self.name).finish()
    }
}

impl std::fmt::Debug for DohClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DohClient").field("addr", &self.addr).field("name", &self.name).field("path", &self.path).finish()
    }
}
