//! DNS over QUIC (RFC 9250) and DNS over HTTP/3 (RFC 8484 on RFC 9114) clients.
//!
//! Both keep one QUIC connection per upstream and open a stream per query, so
//! concurrent queries never wait for each other (no head-of-line blocking) and the
//! handshake cost is paid once. A connection that the server closed is replaced
//! transparently and the query retried once.
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Connection, Endpoint, TransportConfig, VarInt};
use rustls::ClientConfig;
use tokio::sync::Mutex;

use crate::{CoreError, CoreResult};

/// ALPN token of DNS over QUIC.
pub const DOQ_ALPN: &[u8] = b"doq";
/// ALPN token of HTTP/3.
pub const H3_ALPN: &[u8] = b"h3";
/// RFC 9250 section 4.3: DOQ_NO_ERROR.
pub const DOQ_NO_ERROR: u32 = 0;
/// RFC 9250 section 4.3: DOQ_PROTOCOL_ERROR.
pub const DOQ_PROTOCOL_ERROR: u32 = 2;
/// Largest DNS message plus its 2-byte length prefix.
pub const MAX_DOQ_STREAM: usize = 2 + 65_535;

/// QUIC transport settings shared by clients and servers.
pub fn transport_config(idle: Duration, streams: u32) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok());
    t.keep_alive_interval(None);
    t.max_concurrent_bidi_streams(VarInt::from_u32(streams));
    t.max_concurrent_uni_streams(VarInt::from_u32(8)); // HTTP/3 control + QPACK streams
    Arc::new(t)
}

fn quinn_client(base: &Arc<ClientConfig>, alpn: &[u8]) -> CoreResult<QuinnClientConfig> {
    let mut c = (**base).clone();
    c.alpn_protocols = vec![alpn.to_vec()];
    c.enable_early_data = false; // no 0-RTT: queries are not replay-safe in general
    let q = QuicClientConfig::try_from(c).map_err(|e| CoreError::Invalid(format!("QUIC TLS config: {e}")))?;
    let mut qc = QuinnClientConfig::new(Arc::new(q));
    qc.transport_config(transport_config(Duration::from_secs(30), 256));
    Ok(qc)
}

fn client_endpoint(peer: SocketAddr) -> CoreResult<Endpoint> {
    let local: SocketAddr = if peer.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    Ok(Endpoint::client(local)?)
}

/// Shared connect-once logic of both clients.
struct QuicConn {
    addr: SocketAddr,
    name: String,
    cfg: QuinnClientConfig,
    /// Created on first use: binding a QUIC endpoint needs a running tokio reactor,
    /// and pools are also built by configuration checks outside one.
    state: Mutex<(Option<Endpoint>, Option<Connection>)>,
}

impl QuicConn {
    fn new(addr: SocketAddr, name: &str, base: &Arc<ClientConfig>, alpn: &[u8]) -> CoreResult<Self> {
        Ok(Self { addr, name: name.to_string(), cfg: quinn_client(base, alpn)?, state: Mutex::new((None, None)) })
    }

    /// The live connection, connecting if needed. `fresh` forces a new one.
    async fn get(&self, fresh: bool) -> CoreResult<(Connection, bool)> {
        let mut g = self.state.lock().await;
        if !fresh {
            if let Some(c) = g.1.as_ref().filter(|c| c.close_reason().is_none()) {
                return Ok((c.clone(), true));
            }
        }
        if g.0.is_none() {
            g.0 = Some(client_endpoint(self.addr)?);
        }
        let Some(ep) = g.0.as_ref() else { return Err(CoreError::Proto("QUIC endpoint".into())) };
        let c = ep
            .connect_with(self.cfg.clone(), self.addr, &self.name)
            .map_err(|e| CoreError::Proto(format!("QUIC connect to {}: {e}", self.addr)))?
            .await
            .map_err(|e| CoreError::Proto(format!("QUIC handshake with {} failed: {e}", self.addr)))?;
        g.1 = Some(c.clone());
        Ok((c, false))
    }
}

impl Drop for QuicConn {
    fn drop(&mut self) {
        if let Ok(g) = self.state.try_lock() {
            if let Some(ep) = &g.0 {
                ep.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
            }
        }
    }
}

/// DNS-over-QUIC client for one upstream.
pub struct DoqClient {
    q: QuicConn,
}

impl std::fmt::Debug for DoqClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoqClient").field("addr", &self.q.addr).field("name", &self.q.name).finish()
    }
}

impl DoqClient {
    /// `base` provides certificate verification (CA roots, pins); ALPN is set to `doq`.
    pub fn new(addr: SocketAddr, tls_name: &str, base: &Arc<ClientConfig>) -> CoreResult<Self> {
        Ok(Self { q: QuicConn::new(addr, tls_name, base, DOQ_ALPN)? })
    }

    /// Send one DNS message; returns the raw response with the caller's message ID.
    pub async fn exchange(&self, query: &[u8], timeout: Duration) -> CoreResult<Vec<u8>> {
        if query.len() < 12 || query.len() > 65_535 {
            return Err(CoreError::Invalid("DNS message size".into()));
        }
        let id = [query[0], query[1]];
        // RFC 9250 section 4.2.1: the message ID must be 0 on DoQ streams.
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&[0, 0]);
        framed.extend_from_slice(&query[2..]);
        let deadline = Instant::now() + timeout;
        for attempt in 0..2 {
            let left = deadline.saturating_duration_since(Instant::now());
            let r = tokio::time::timeout(left, async {
                let (conn, reused) = self.q.get(attempt > 0).await?;
                let r = async {
                    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    send.write_all(&framed).await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    send.finish().map_err(|e| CoreError::Proto(e.to_string()))?;
                    recv.read_to_end(MAX_DOQ_STREAM).await.map_err(|e| CoreError::Proto(e.to_string()))
                }
                .await;
                Ok::<_, CoreError>((r, reused))
            })
            .await;
            match r {
                Err(_) => return Err(CoreError::Timeout(timeout)),
                Ok(Err(e)) => return Err(e),
                Ok(Ok((Ok(buf), _))) => return unframe(buf, id),
                Ok(Ok((Err(_), true))) => continue, // stale connection: retry on a new one
                Ok(Ok((Err(e), false))) => return Err(e),
            }
        }
        Err(CoreError::Proto("DoQ exchange failed".into()))
    }
}

fn unframe(buf: Vec<u8>, id: [u8; 2]) -> CoreResult<Vec<u8>> {
    if buf.len() < 2 {
        return Err(CoreError::Proto("DoQ: empty response".into()));
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len != buf.len() - 2 || len < 12 {
        return Err(CoreError::Proto("DoQ: bad length prefix".into()));
    }
    let mut msg = buf;
    msg.drain(..2);
    msg[0] = id[0];
    msg[1] = id[1];
    Ok(msg)
}

type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// DNS-over-HTTP/3 client for one upstream (POST `application/dns-message`).
pub struct Doh3Client {
    q: QuicConn,
    path: String,
    authority: String,
    send: Mutex<Option<(H3Send, Connection)>>,
}

impl std::fmt::Debug for Doh3Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Doh3Client").field("addr", &self.q.addr).field("path", &self.path).finish()
    }
}

impl Doh3Client {
    pub fn new(addr: SocketAddr, tls_name: &str, path: &str, base: &Arc<ClientConfig>) -> CoreResult<Self> {
        let authority = if addr.port() == 443 { tls_name.to_string() } else { format!("{tls_name}:{}", addr.port()) };
        Ok(Self {
            q: QuicConn::new(addr, tls_name, base, H3_ALPN)?,
            path: if path.is_empty() { "/dns-query".into() } else { path.to_string() },
            authority,
            send: Mutex::new(None),
        })
    }

    async fn sender(&self, fresh: bool) -> CoreResult<(H3Send, bool)> {
        let mut g = self.send.lock().await;
        if !fresh {
            if let Some((s, c)) = g.as_ref() {
                if c.close_reason().is_none() {
                    return Ok((s.clone(), true));
                }
            }
        }
        let (conn, _) = self.q.get(fresh || g.is_some()).await?;
        let (mut driver, send) =
            h3::client::new(h3_quinn::Connection::new(conn.clone())).await.map_err(|e| CoreError::Proto(format!("HTTP/3: {e}")))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        *g = Some((send.clone(), conn));
        Ok((send, false))
    }

    /// Send one DNS message; returns the raw response.
    pub async fn exchange(&self, query: &[u8], timeout: Duration) -> CoreResult<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let uri = format!("https://{}{}", self.authority, self.path);
        for attempt in 0..2 {
            let left = deadline.saturating_duration_since(Instant::now());
            let r = tokio::time::timeout(left, async {
                let (mut send, reused) = self.sender(attempt > 0).await?;
                let req = http::Request::post(&uri)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .header(http::header::ACCEPT, "application/dns-message")
                    .body(())
                    .map_err(|e| CoreError::Invalid(e.to_string()))?;
                let r = async {
                    let mut s = send.send_request(req).await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    s.send_data(Bytes::copy_from_slice(query)).await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    s.finish().await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    let resp = s.recv_response().await.map_err(|e| CoreError::Proto(e.to_string()))?;
                    let mut body = Vec::new();
                    while let Some(mut chunk) = s.recv_data().await.map_err(|e| CoreError::Proto(e.to_string()))? {
                        if body.len() + chunk.remaining() > crate::tls::MAX_DOH_BODY {
                            return Err(CoreError::Proto("DoH3 response too large".into()));
                        }
                        while chunk.has_remaining() {
                            let c = chunk.chunk();
                            body.extend_from_slice(c);
                            let n = c.len();
                            chunk.advance(n);
                        }
                    }
                    if resp.status() != http::StatusCode::OK {
                        return Err(CoreError::Proto(format!("DoH3 HTTP status {}", resp.status())));
                    }
                    Ok(body)
                }
                .await;
                Ok::<_, CoreError>((r, reused))
            })
            .await;
            match r {
                Err(_) => return Err(CoreError::Timeout(timeout)),
                Ok(Err(e)) => return Err(e),
                Ok(Ok((Ok(b), _))) => return Ok(b),
                Ok(Ok((Err(_), true))) => continue,
                Ok(Ok((Err(e), false))) => return Err(e),
            }
        }
        Err(CoreError::Proto("DoH3 exchange failed".into()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn unframe_checks_length_and_restores_id() {
        let mut m = vec![0u8, 14, 0, 0];
        m.extend_from_slice(&[0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let out = unframe(m.clone(), [0xab, 0xcd]).unwrap();
        assert_eq!(&out[..2], &[0xab, 0xcd]);
        assert_eq!(out.len(), 14);
        m[1] = 20;
        assert!(unframe(m, [0, 0]).is_err());
        assert!(unframe(vec![0], [0, 0]).is_err());
    }
}
