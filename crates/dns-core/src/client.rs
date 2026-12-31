//! Async DNS client: UDP with TCP fallback, TCP streams and zone transfers.
//!
//! Anti-spoofing measures: random 16-bit IDs, a fresh ephemeral UDP socket
//! (random source port) per exchange, `connect()`ed sockets so only the server
//! address is accepted, and question matching on every response.
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::tsig::{ResponseVerifier, TsigKey};
use crate::wire::{DEFAULT_EDNS_PAYLOAD, response_matches};
use crate::{CoreError, CoreResult};

/// Transport actually used for an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
}

/// Options for a single query.
#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub timeout: Duration,
    pub retries: u32,
    pub tcp_only: bool,
    /// Do not retry over TCP when the UDP answer is truncated.
    pub ignore_tc: bool,
    pub edns: bool,
    pub edns_payload: u16,
    pub dnssec_ok: bool,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub tsig: Option<TsigKey>,
    /// Send a DNS Cookie over UDP (RFC 7873); needs `edns`, not used together with `tsig`.
    pub cookies: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            retries: 2,
            tcp_only: false,
            ignore_tc: false,
            edns: true,
            edns_payload: DEFAULT_EDNS_PAYLOAD,
            dnssec_ok: false,
            recursion_desired: true,
            checking_disabled: false,
            tsig: None,
            cookies: false,
        }
    }
}

/// A completed exchange.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub server: SocketAddr,
    pub message: Message,
    pub transport: Transport,
    pub elapsed: Duration,
    pub size: usize,
    pub tsig_verified: bool,
}

/// Build a query message with a random ID.
pub fn build_query(name: &Name, rtype: RecordType, opts: &QueryOptions) -> Message {
    let mut m = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = opts.recursion_desired;
    m.metadata.checking_disabled = opts.checking_disabled;
    let mut q = Query::query(name.clone(), rtype);
    q.set_query_class(DNSClass::IN);
    m.add_query(q);
    if opts.edns {
        let mut e = Edns::new();
        e.set_max_payload(opts.edns_payload.max(512));
        e.set_dnssec_ok(opts.dnssec_ok);
        m.set_edns(e);
    }
    m
}

/// Query `server` for `name`/`rtype`.
pub async fn query(server: SocketAddr, name: &Name, rtype: RecordType, opts: &QueryOptions) -> CoreResult<Exchange> {
    let msg = build_query(name, rtype, opts);
    exchange(server, msg, opts).await
}

/// Send a prepared message (signing it with TSIG if configured), with retries and
/// automatic UDP->TCP fallback on truncation.
pub async fn exchange(server: SocketAddr, mut msg: Message, opts: &QueryOptions) -> CoreResult<Exchange> {
    let req_mac = match &opts.tsig {
        Some(k) => Some(k.sign_request(&mut msg)?),
        None => None,
    };
    let bytes = msg.to_vec()?;
    let start = Instant::now();
    let cookies = opts.cookies && !opts.tcp_only && opts.tsig.is_none() && msg.edns.is_some();
    let mut last_err = CoreError::Timeout(opts.timeout);
    let attempts = opts.retries + 1;
    for _ in 0..attempts {
        let res = if opts.tcp_only {
            tcp_exchange(server, &bytes, &msg, opts.timeout).await.map(|r| (r, Transport::Tcp))
        } else {
            let res = if cookies {
                cookie_exchange(server, &bytes, &msg, opts.timeout).await
            } else {
                udp_exchange(server, &bytes, &msg, None, opts.timeout).await
            };
            match res {
                Ok((_, m)) if m.metadata.truncation && !opts.ignore_tc => {
                    tcp_exchange(server, &bytes, &msg, opts.timeout).await.map(|r| (r, Transport::Tcp))
                }
                Ok(r) => Ok((r, Transport::Udp)),
                Err(e) => Err(e),
            }
        };
        match res {
            Ok(((raw, m), transport)) => {
                let mut verified = false;
                if let (Some(k), Some(mac)) = (&opts.tsig, &req_mac) {
                    let mut v = ResponseVerifier::new(k.clone(), mac.clone());
                    verified = v.verify(&raw, &m)?;
                    if !verified {
                        return Err(CoreError::Tsig("response is not signed".into()));
                    }
                }
                return Ok(Exchange { server, size: raw.len(), message: m, transport, elapsed: start.elapsed(), tsig_verified: verified });
            }
            Err(e @ CoreError::Tsig(_)) => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// UDP exchange with a DNS Cookie. A server that wants a newer cookie (BADCOOKIE) gets it,
/// then TCP; one that cannot handle the option is asked without it, now and later.
async fn cookie_exchange(server: SocketAddr, bytes: &[u8], query: &Message, timeout: Duration) -> CoreResult<(Vec<u8>, Message)> {
    for _ in 0..2 {
        let Some(sent) = crate::cookie::for_server(server) else { break };
        let mut with = bytes.to_vec();
        if !crate::cookie::append_option(&mut with, crate::cookie::OPTION, &sent) {
            break;
        }
        match udp_exchange(server, &with, query, Some(&sent), timeout).await {
            Ok((_, m)) if m.metadata.response_code == ResponseCode::BADCOOKIE => {}
            Ok((_, m)) if m.metadata.response_code == ResponseCode::FormErr => {
                crate::cookie::skip(server);
                break;
            }
            // it gave a cookie before and shows none now: perhaps somebody else's answer
            Ok((_, m)) if sent.len() > 8 && crate::cookie::option_of(&m).is_none() => {
                return tcp_exchange(server, bytes, query, timeout).await;
            }
            Err(e @ CoreError::Timeout(_)) => {
                crate::cookie::skip(server);
                return Err(e);
            }
            r => return r,
        }
        if crate::cookie::for_server(server).is_some_and(|c| c == sent) {
            return tcp_exchange(server, bytes, query, timeout).await; // nothing new was learned
        }
    }
    if crate::cookie::for_server(server).is_some() {
        return tcp_exchange(server, bytes, query, timeout).await;
    }
    udp_exchange(server, bytes, query, None, timeout).await
}

fn connected_udp(server: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    #[cfg(target_os = "linux")]
    let s = Socket::new(Domain::for_address(server), Type::DGRAM.nonblocking(), Some(Protocol::UDP))?;
    #[cfg(not(target_os = "linux"))]
    let s = Socket::new(Domain::for_address(server), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(not(target_os = "linux"))]
    s.set_nonblocking(true)?;
    s.connect(&server.into())?;
    Ok(s.into())
}

async fn udp_exchange(
    server: SocketAddr,
    bytes: &[u8],
    query: &Message,
    cookie: Option<&[u8]>,
    timeout: Duration,
) -> CoreResult<(Vec<u8>, Message)> {
    // Connecting picks a random free port, a `bind` before it would only be one more system call;
    // the query leaves before the socket is registered, which would first wait for "writable".
    let sock = connected_udp(server)?;
    let unsent = match sock.send(bytes) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
        Err(e) => return Err(e.into()),
    };
    let sock = UdpSocket::from_std(sock)?;
    if unsent {
        sock.send(bytes).await?;
    }
    let deadline = Instant::now() + timeout;
    // Servers keep to the size offered in the query; one byte more shows an answer that does not.
    let space = usize::from(query.edns.as_ref().map_or(0, Edns::max_payload)).max(4096) + 1;
    let mut buf: Vec<u8> = Vec::with_capacity(space);
    loop {
        buf.clear();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(CoreError::Timeout(timeout));
        }
        let n = match tokio::time::timeout(remaining, sock.recv_buf(&mut buf)).await {
            Ok(r) => r?,
            Err(_) => return Err(CoreError::Timeout(timeout)),
        };
        if n >= space {
            return tcp_exchange(server, bytes, query, timeout).await;
        }
        let raw = &buf[..n];
        let Ok(m) = Message::from_vec(raw) else { continue };
        if response_matches(query, &m) && cookie.is_none_or(|c| crate::cookie::accept(server, c, &m)) {
            return Ok((raw.to_vec(), m));
        }
        // Mismatched ID/question: ignore (possible spoofing attempt) and keep waiting.
        tracing::debug!(%server, "ignoring mismatched UDP response");
    }
}

async fn tcp_exchange(server: SocketAddr, bytes: &[u8], query: &Message, timeout: Duration) -> CoreResult<(Vec<u8>, Message)> {
    let fut = async {
        let mut s = TcpStream::connect(server).await?;
        s.set_nodelay(true)?;
        write_tcp_msg(&mut s, bytes).await?;
        let raw = read_tcp_msg(&mut s).await?;
        let m = Message::from_vec(&raw).map_err(|e| CoreError::Proto(e.to_string()))?;
        if !response_matches(query, &m) {
            return Err(CoreError::Mismatch("TCP response does not match query".into()));
        }
        Ok((raw, m))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
}

/// Write a 2-byte length-prefixed DNS message.
pub async fn write_tcp_msg<W: AsyncWriteExt + Unpin>(w: &mut W, bytes: &[u8]) -> CoreResult<()> {
    if bytes.len() > u16::MAX as usize {
        return Err(CoreError::Invalid("message too large for TCP".into()));
    }
    let mut buf = Vec::with_capacity(bytes.len() + 2);
    buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(bytes);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Read a 2-byte length-prefixed DNS message.
pub async fn read_tcp_msg<R: AsyncReadExt + Unpin>(r: &mut R) -> CoreResult<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len < 12 {
        return Err(CoreError::Proto("TCP message shorter than DNS header".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Kind of zone transfer.
#[derive(Debug, Clone)]
pub enum TransferKind {
    Axfr,
    /// IXFR from the given client SOA (RFC 1995: SOA goes in the authority section).
    Ixfr {
        current_soa: Box<Record>,
    },
}

/// Result of a zone transfer: the flat record stream as received.
#[derive(Debug, Clone)]
pub struct TransferStream {
    pub records: Vec<Record>,
    pub messages: usize,
    pub bytes: usize,
    pub tsig_verified: bool,
    pub elapsed: Duration,
}

/// Limits applied to an incoming transfer.
#[derive(Debug, Clone, Copy)]
pub struct TransferLimits {
    pub timeout: Duration,
    pub max_records: usize,
    pub max_bytes: usize,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self { timeout: Duration::from_secs(120), max_records: 2_000_000, max_bytes: 512 * 1024 * 1024 }
    }
}

fn soa_serial(r: &Record) -> Option<u32> {
    match &r.data {
        RData::SOA(s) => Some(s.serial),
        _ => None,
    }
}

/// TLS to a primary (RFC 9103); see [`crate::pin::transfer_client_config`].
#[derive(Debug, Clone)]
pub struct TlsTarget {
    /// Name the certificate must have (also sent as SNI).
    pub name: String,
    pub config: std::sync::Arc<rustls::ClientConfig>,
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

async fn connect(server: SocketAddr, tls: Option<&TlsTarget>) -> CoreResult<Box<dyn Stream>> {
    Ok(match tls {
        Some(t) => Box::new(crate::tls::connect_tls_stream(server, &t.name, t.config.clone()).await.map_err(|e| {
            // what `openssl req -x509` makes by default
            if e.to_string().contains("CaUsedAsEndEntity") {
                CoreError::Invalid(format!(
                    "{server}: the certificate is marked as a CA; issue one with basicConstraints=CA:FALSE, or trust its key with pin_sha256"
                ))
            } else {
                e
            }
        })?),
        None => {
            let s = TcpStream::connect(server).await?;
            s.set_nodelay(true)?;
            Box::new(s)
        }
    })
}

/// Send an encoded message over a new TCP or TLS connection and return the answer.
pub async fn stream_exchange_raw(server: SocketAddr, tls: Option<&TlsTarget>, bytes: &[u8], timeout: Duration) -> CoreResult<Vec<u8>> {
    let fut = async {
        let mut s = connect(server, tls).await?;
        write_tcp_msg(&mut s, bytes).await?;
        read_tcp_msg(&mut s).await
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| CoreError::Timeout(timeout))?
}

/// [`query`] over TLS.
pub async fn query_tls(server: SocketAddr, tls: &TlsTarget, name: &Name, rtype: RecordType, opts: &QueryOptions) -> CoreResult<Message> {
    let mut msg = build_query(name, rtype, opts);
    let mac = match &opts.tsig {
        Some(k) => Some((k, k.sign_request(&mut msg)?)),
        None => None,
    };
    let raw = stream_exchange_raw(server, Some(tls), &msg.to_vec()?, opts.timeout).await?;
    let m = Message::from_vec(&raw).map_err(|e| CoreError::Proto(e.to_string()))?;
    if !response_matches(&msg, &m) {
        return Err(CoreError::Mismatch("response does not match query".into()));
    }
    if let Some((k, mac)) = mac
        && !ResponseVerifier::new(k.clone(), mac).verify(&raw, &m)?
    {
        return Err(CoreError::Tsig("response is not signed".into()));
    }
    Ok(m)
}

/// Perform an AXFR/IXFR over TCP and return the record stream. The stream is
/// complete (terminating SOA seen) when this returns `Ok`.
pub async fn transfer(
    server: SocketAddr,
    zone: &Name,
    kind: &TransferKind,
    tsig: Option<&TsigKey>,
    limits: TransferLimits,
) -> CoreResult<TransferStream> {
    transfer_via(server, None, zone, kind, tsig, limits).await
}

/// [`transfer`], over TLS when `tls` is given.
pub async fn transfer_via(
    server: SocketAddr,
    tls: Option<&TlsTarget>,
    zone: &Name,
    kind: &TransferKind,
    tsig: Option<&TsigKey>,
    limits: TransferLimits,
) -> CoreResult<TransferStream> {
    let start = Instant::now();
    let rtype = match kind {
        TransferKind::Axfr => RecordType::AXFR,
        TransferKind::Ixfr { .. } => RecordType::IXFR,
    };
    let mut msg = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Query);
    msg.add_query(Query::query(zone.clone(), rtype));
    let client_serial = if let TransferKind::Ixfr { current_soa } = kind {
        let soa: &Record = current_soa;
        msg.add_authority(soa.clone());
        soa_serial(current_soa)
    } else {
        None
    };
    let req_mac = match tsig {
        Some(k) => Some(k.sign_request(&mut msg)?),
        None => None,
    };
    let bytes = msg.to_vec()?;
    let mut verifier = match (tsig, req_mac) {
        (Some(k), Some(mac)) => Some(ResponseVerifier::new(k.clone(), mac)),
        _ => None,
    };

    let fut = async {
        let mut s = connect(server, tls).await?;
        write_tcp_msg(&mut s, &bytes).await?;
        let mut records: Vec<Record> = Vec::new();
        let mut messages = 0usize;
        let mut total = 0usize;
        let mut final_serial: Option<u32> = None;
        let mut incremental: Option<bool> = None;
        let mut final_soa_seen = 0usize;
        loop {
            let raw = read_tcp_msg(&mut s).await?;
            total += raw.len();
            if total > limits.max_bytes {
                return Err(CoreError::Transfer("transfer exceeds byte limit".into()));
            }
            let m = Message::from_vec(&raw).map_err(|e| CoreError::Proto(e.to_string()))?;
            if m.metadata.id != msg.metadata.id || m.metadata.message_type != MessageType::Response {
                return Err(CoreError::Mismatch("transfer response id mismatch".into()));
            }
            if let Some(v) = verifier.as_mut() {
                v.verify(&raw, &m)?;
            }
            if m.metadata.response_code != ResponseCode::NoError {
                return Err(CoreError::Transfer(format!("server answered {}", m.metadata.response_code)));
            }
            messages += 1;
            for r in m.answers {
                if records.is_empty() {
                    let Some(s) = soa_serial(&r) else {
                        return Err(CoreError::Transfer("first transfer record is not SOA".into()));
                    };
                    final_serial = Some(s);
                    final_soa_seen = 1;
                } else {
                    if records.len() == 1 {
                        incremental = Some(rtype == RecordType::IXFR && r.record_type() == RecordType::SOA);
                    }
                    if soa_serial(&r) == final_serial {
                        final_soa_seen += 1;
                    }
                }
                records.push(r);
                if records.len() > limits.max_records {
                    return Err(CoreError::Transfer("transfer exceeds record limit".into()));
                }
            }
            // Termination conditions.
            let done = match (records.len(), incremental) {
                (0, _) => false,
                // Single SOA: IXFR "up to date" reply when serial is not newer.
                (1, _) => {
                    rtype == RecordType::IXFR
                        && match (final_serial, client_serial) {
                            (Some(f), Some(c)) => !crate::serial::is_newer(f, c),
                            _ => false,
                        }
                }
                (_, Some(true)) => final_soa_seen >= 3 && records.last().and_then(soa_serial) == final_serial,
                (_, _) => final_soa_seen >= 2 && records.last().and_then(soa_serial) == final_serial,
            };
            if done {
                if let Some(v) = &verifier {
                    v.finish()?;
                }
                return Ok(TransferStream { records, messages, bytes: total, tsig_verified: verifier.is_some(), elapsed: start.elapsed() });
            }
        }
    };
    tokio::time::timeout(limits.timeout, fut).await.map_err(|_| CoreError::Timeout(limits.timeout))?
}

/// Send a NOTIFY for `zone` (optionally carrying the new SOA) and wait for the ack.
pub async fn notify(
    server: SocketAddr,
    zone: &Name,
    soa: Option<&Record>,
    tsig: Option<&TsigKey>,
    timeout: Duration,
) -> CoreResult<ResponseCode> {
    let mut m = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Notify);
    m.metadata.authoritative = true;
    m.add_query(Query::query(zone.clone(), RecordType::SOA));
    if let Some(s) = soa {
        m.add_answer(s.clone());
    }
    let opts = QueryOptions { timeout, retries: 2, edns: false, recursion_desired: false, tsig: tsig.cloned(), ..Default::default() };
    let ex = exchange(server, m, &opts).await?;
    Ok(ex.message.metadata.response_code)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::{RData, Record};

    fn answer(q: &Message, last: u8, cookie: Option<Vec<u8>>) -> Vec<u8> {
        let mut m = crate::wire::response_for(q);
        m.answers.push(Record::from_rdata(q.queries[0].name().clone(), 60, RData::A(A::new(192, 0, 2, last))));
        if let Some(c) = cookie {
            m.edns.as_mut().unwrap().options_mut().insert(EdnsOption::Unknown(crate::cookie::OPTION, c));
        }
        m.to_vec().unwrap()
    }

    /// Once a server gave a cookie, an answer without one is asked for again over TCP.
    #[tokio::test]
    async fn answer_without_the_known_cookie_is_not_believed() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1500];
            for forged in [false, true] {
                let (n, from) = udp.recv_from(&mut b).await.unwrap();
                let q = Message::from_vec(&b[..n]).unwrap();
                let mut c = crate::cookie::option_of(&q).unwrap()[..8].to_vec();
                c.extend_from_slice(&[7; 16]);
                let r = if forged { answer(&q, 66, None) } else { answer(&q, 1, Some(c)) };
                udp.send_to(&r, from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            let (mut s, _) = tcp.accept().await.unwrap();
            let q = Message::from_vec(&read_tcp_msg(&mut s).await.unwrap()).unwrap();
            write_tcp_msg(&mut s, &answer(&q, 2, None)).await.unwrap();
        });
        let opts = QueryOptions { cookies: true, retries: 0, ..Default::default() };
        for want in ["192.0.2.1", "192.0.2.2"] {
            let ex = query(addr, &"a.test.".parse().unwrap(), RecordType::A, &opts).await.unwrap();
            assert_eq!(ex.message.answers[0].data.to_string(), want);
        }
    }

    /// A UDP answer larger than the offered size does not fit the buffer: TCP gives it whole.
    #[tokio::test]
    async fn answer_larger_than_offered_is_fetched_over_tcp() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        let big = |q: &Message, n: u8| {
            let mut m = Message::from_vec(&answer(q, 0, None)).unwrap();
            for _ in 0..30 {
                for i in 0..n {
                    m.answers.push(Record::from_rdata(q.queries[0].name().clone(), 60, RData::A(A::new(198, 51, 100, i))));
                }
            }
            m.to_vec().unwrap()
        };
        tokio::spawn(async move {
            let mut b = [0u8; 1500];
            let (n, from) = udp.recv_from(&mut b).await.unwrap();
            let r = big(&Message::from_vec(&b[..n]).unwrap(), 20);
            assert!(r.len() > 4097);
            udp.send_to(&r, from).await.unwrap();
        });
        tokio::spawn(async move {
            let (mut s, _) = tcp.accept().await.unwrap();
            let q = Message::from_vec(&read_tcp_msg(&mut s).await.unwrap()).unwrap();
            write_tcp_msg(&mut s, &big(&q, 20)).await.unwrap();
        });
        let opts = QueryOptions { cookies: false, retries: 0, ..Default::default() };
        let ex = query(addr, &"big.test.".parse().unwrap(), RecordType::A, &opts).await.unwrap();
        assert_eq!(ex.message.answers.len(), 601);
    }
}
