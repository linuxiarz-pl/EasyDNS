//! DNS-over-QUIC (RFC 9250) and DNS-over-HTTP/3 listeners.
//!
//! Both use the DoT/DoH certificate store (reloaded when the files change). QUIC's
//! address validation and the 3x anti-amplification limit protect against spoofed
//! sources; 0-RTT is disabled, so queries are never replayed.
//!
//! Limits: connections share `server.max_tcp_connections`; each connection may have
//! at most [`MAX_STREAMS`] queries in flight; a stream must deliver its query within
//! [`crate::tls::BODY_TIMEOUT`]; idle connections close after `server.tcp_idle_timeout`
//! (at least 30 s).
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use dns_core::quic::{DOQ_ALPN, DOQ_NO_ERROR, DOQ_PROTOCOL_ERROR, H3_ALPN, MAX_DOQ_STREAM, transport_config};
use http_body_util::BodyExt;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, VarInt};
use tokio::sync::{Semaphore, watch};

use crate::handler::{Reply, Transport, handle};
use crate::runtime::Shared;
use crate::tls::{BODY_TIMEOUT, CertStore, HANDSHAKE_TIMEOUT, MAX_HTTP_BODY, dns_param, doh_answer, reply, server_config_with};

/// Concurrent queries (bidirectional streams) per QUIC connection.
pub const MAX_STREAMS: u32 = 100;

/// Bind a QUIC endpoint for one ALPN token.
pub fn bind(addr: SocketAddr, certs: Arc<CertStore>, alpn: &[u8], idle: Duration) -> Result<Endpoint, String> {
    let tls = server_config_with(certs, &[alpn])?;
    let mut tls = (*tls).clone();
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(tls).map_err(|e| format!("QUIC TLS config: {e}"))?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    sc.transport_config(transport_config(idle.max(Duration::from_secs(30)), MAX_STREAMS));
    Endpoint::server(sc, addr).map_err(|e| format!("bind QUIC {addr}: {e}"))
}

fn limits(shared: &Shared) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(shared.rt().cfg.server.max_tcp_connections))
}

/// Accept connections until shutdown; `serve` handles one established connection.
async fn accept_loop<F, Fut>(shared: Arc<Shared>, ep: Endpoint, mut shutdown: watch::Receiver<bool>, what: &'static str, serve: F)
where
    F: Fn(Arc<Shared>, quinn::Connection) -> Fut + Send + Sync + Copy + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let conns = limits(&shared);
    loop {
        let incoming = tokio::select! {
            i = ep.accept() => match i { Some(i) => i, None => break },
            _ = shutdown.changed() => break,
        };
        let Ok(permit) = Arc::clone(&conns).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let peer = incoming.remote_address();
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, async { incoming.accept()?.await }).await {
                Ok(Ok(conn)) => {
                    shared.metrics.tcp_connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    serve(Arc::clone(&shared), conn).await;
                    shared.metrics.tcp_connections.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "{what} handshake failed"),
                Err(_) => tracing::debug!(%peer, "{what} handshake timeout"),
            }
            drop(permit);
        });
    }
    ep.close(VarInt::from_u32(DOQ_NO_ERROR), b"shutdown");
}

/// Serve DNS over QUIC until shutdown.
pub async fn serve_doq(shared: Arc<Shared>, ep: Endpoint, shutdown: watch::Receiver<bool>) {
    accept_loop(shared, ep, shutdown, "DoQ", doq_connection).await;
}

async fn doq_connection(shared: Arc<Shared>, conn: quinn::Connection) {
    let peer = conn.remote_address();
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => return,
        };
        let (shared, conn) = (Arc::clone(&shared), conn.clone());
        tokio::spawn(async move {
            let buf = match tokio::time::timeout(BODY_TIMEOUT, recv.read_to_end(MAX_DOQ_STREAM)).await {
                Ok(Ok(b)) => b,
                _ => {
                    let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
                    return;
                }
            };
            // RFC 9250 section 4.2: one length-prefixed message per stream, message ID 0.
            let ok = buf.len() >= 14 && u16::from_be_bytes([buf[0], buf[1]]) as usize == buf.len() - 2 && buf[2] == 0 && buf[3] == 0;
            if !ok {
                conn.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), b"malformed DoQ query");
                return;
            }
            let out: Vec<Vec<u8>> = match handle(&shared, &buf[2..], peer, Transport::Doq).await {
                Reply::One(b) => vec![b],
                Reply::Many(v) => v,
                Reply::None => {
                    let _ = send.reset(VarInt::from_u32(DOQ_NO_ERROR));
                    return;
                }
            };
            for b in out {
                if b.len() > 65_535 {
                    break;
                }
                let mut framed = Vec::with_capacity(b.len() + 2);
                framed.extend_from_slice(&(b.len() as u16).to_be_bytes());
                framed.extend_from_slice(&b);
                if send.write_all(&framed).await.is_err() {
                    return;
                }
            }
            let _ = send.finish();
        });
    }
}

/// Serve DNS over HTTP/3 until shutdown.
pub async fn serve_doh3(shared: Arc<Shared>, ep: Endpoint, shutdown: watch::Receiver<bool>) {
    accept_loop(shared, ep, shutdown, "DoH3", doh3_connection).await;
}

async fn doh3_connection(shared: Arc<Shared>, conn: quinn::Connection) {
    let peer = conn.remote_address();
    let mut h3conn = match h3::server::builder().max_field_section_size(8 * 1024).build::<_, Bytes>(h3_quinn::Connection::new(conn)).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(%peer, error = %e, "HTTP/3 setup failed");
            return;
        }
    };
    loop {
        let resolver = match h3conn.accept().await {
            Ok(Some(r)) => r,
            _ => return,
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let (req, mut stream) = match tokio::time::timeout(BODY_TIMEOUT, resolver.resolve_request()).await {
                Ok(Ok(v)) => v,
                _ => return,
            };
            let resp = doh3_request(&shared, &req, &mut stream, peer).await;
            let (parts, body) = resp.into_parts();
            let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
            if stream.send_response(http::Response::from_parts(parts, ())).await.is_ok() {
                if !body.is_empty() {
                    let _ = stream.send_data(body).await;
                }
                let _ = stream.finish().await;
            }
        });
    }
}

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn doh3_request(shared: &Shared, req: &http::Request<()>, stream: &mut H3Stream, peer: SocketAddr) -> crate::tls::DohResponse {
    if req.uri().path() != "/dns-query" {
        return reply(404, "text/plain", "not found\n");
    }
    let peer = crate::tls::doh_client(&shared.rt(), req.headers(), peer);
    let msg = match *req.method() {
        http::Method::GET => match dns_param(req.uri().query()) {
            Ok(b) => b,
            Err(why) => return reply(400, "text/plain", why),
        },
        http::Method::POST => {
            let ct = req.headers().get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
            if !ct.trim().eq_ignore_ascii_case("application/dns-message") {
                return reply(415, "text/plain", "use application/dns-message\n");
            }
            let body = tokio::time::timeout(BODY_TIMEOUT, async {
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.ok()? {
                    if body.len() + chunk.remaining() > MAX_HTTP_BODY {
                        return None;
                    }
                    while chunk.has_remaining() {
                        let c = chunk.chunk();
                        let n = c.len();
                        body.extend_from_slice(c);
                        chunk.advance(n);
                    }
                }
                Some(body)
            })
            .await;
            match body {
                Ok(Some(b)) => b,
                _ => return reply(413, "text/plain", "payload too large or too slow\n"),
            }
        }
        _ => {
            let mut r = reply(405, "text/plain", "use GET or POST\n");
            r.headers_mut().insert(http::header::ALLOW, http::HeaderValue::from_static("GET, POST"));
            return r;
        }
    };
    doh_answer(shared, &msg, peer, Transport::Doh3).await
}

/// ALPN tokens, re-exported for the server start-up code.
pub const ALPN_DOQ: &[u8] = DOQ_ALPN;
pub const ALPN_H3: &[u8] = H3_ALPN;
