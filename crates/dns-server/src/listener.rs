//! UDP and TCP listeners with backpressure and graceful shutdown.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::handler::{Reply, Transport, handle};
use crate::runtime::{Runtime, Shared};

/// Max TCP queries pipelined on one connection before it is closed.
const MAX_QUERIES_PER_CONN: usize = 10_000;

/// Kernel socket buffer requested per UDP socket. The kernel caps it at
/// net.core.{r,w}mem_max; memory is only consumed while packets are queued.
const UDP_SOCKET_BUFFER: usize = 1 << 20;

/// Upper bound for `server.udp_sockets`.
const MAX_UDP_SOCKETS: usize = 64;

fn udp_socket(addr: SocketAddr, reuse_port: bool) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        // like BIND: `[::]` serves IPv6 only, so it can be listed next to `0.0.0.0`
        s.set_only_v6(true)?;
    }
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos", target_os = "cygwin"))))]
    if reuse_port {
        s.set_reuse_port(true)?;
    }
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos", target_os = "cygwin")))))]
    let _ = reuse_port;
    // best effort: a larger queue absorbs bursts instead of dropping them
    let _ = s.set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(UDP_SOCKET_BUFFER);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// Bind a TCP listener (SO_REUSEADDR for quick restarts, IPv6-only for `[::]` addresses).
pub fn bind_tcp(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    tokio::net::TcpListener::from_std(s.into())
}

/// Number of UDP sockets to open per address for `server.udp_sockets` (0 = auto).
pub fn udp_socket_count(configured: usize) -> usize {
    if configured > 0 {
        return configured.min(MAX_UDP_SOCKETS);
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 16)
}

/// Bind `count` UDP sockets on `addr` sharing one port via SO_REUSEPORT, so the kernel
/// load-balances queries across them and each socket gets its own receive loop.
/// Falls back to fewer sockets (at least one) when SO_REUSEPORT is unavailable.
pub fn bind_udp_group(addr: SocketAddr, count: usize) -> std::io::Result<Vec<UdpSocket>> {
    let count = count.clamp(1, MAX_UDP_SOCKETS);
    let first = match udp_socket(addr, count > 1) {
        Ok(s) => s,
        Err(e) if count > 1 => {
            tracing::warn!(%addr, error = %e, "SO_REUSEPORT unavailable, using a single UDP socket");
            return Ok(vec![UdpSocket::from_std(udp_socket(addr, false)?)?]);
        }
        Err(e) => return Err(e),
    };
    // with port 0 the kernel picked a port: the rest of the group must join that one
    let actual = first.local_addr()?;
    let mut socks = vec![UdpSocket::from_std(first)?];
    for _ in 1..count {
        match udp_socket(actual, true).and_then(UdpSocket::from_std) {
            Ok(s) => socks.push(s),
            Err(e) => {
                tracing::warn!(%actual, error = %e, opened = socks.len(), "could not open more UDP sockets");
                break;
            }
        }
    }
    Ok(socks)
}

/// Serve one UDP socket until shutdown. `inflight` is shared by all UDP sockets so
/// `server.max_inflight` stays a server-wide bound. On Linux packets are received and
/// cached answers sent in batches (`recvmmsg`/`sendmmsg`): one system call for up to
/// [`batch::BATCH`] packets instead of two per query.
pub async fn serve_udp(shared: Arc<Shared>, sock: Arc<UdpSocket>, inflight: Arc<Semaphore>, shutdown: watch::Receiver<bool>) {
    #[cfg(target_os = "linux")]
    {
        batch::serve(shared, sock, inflight, shutdown).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        serve_udp_simple(shared, sock, inflight, shutdown).await
    }
}

/// Hand one received packet to the fast path or a task. Returns a cached answer to send.
fn dispatch(shared: &Arc<Shared>, sock: &Arc<UdpSocket>, rt: &Runtime, inflight: &Arc<Semaphore>, pkt: &[u8], peer: SocketAddr, clock: &mut Instant) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let cookie = match crate::cookies::take(shared, pkt, peer, Transport::Udp) {
        crate::cookies::Taken::No => None,
        crate::cookies::Taken::Yes(r) => Some(r),
        crate::cookies::Taken::Done(b) => return Some(b),
    };
    let pkt = cookie.as_ref().map_or(pkt, |c| c.raw.as_slice());
    // response rate limiting is for clients whose address may be forged
    let finish = move |rt: &Runtime, cookie: &Option<crate::cookies::Request>, b: Vec<u8>| match cookie {
        Some(c) if c.valid => c.finish(b),
        Some(c) => crate::handler::rrl_filter(rt, peer, b).and_then(|b| c.finish(b)),
        None => crate::handler::rrl_filter(rt, peer, b),
    };
    let pre = match crate::handler::udp_fast_path(shared, rt, pkt, peer, clock) {
        crate::handler::FastPath::Hit(b) => return finish(rt, &cookie, b),
        crate::handler::FastPath::Miss(d) => d,
    };
    let Ok(permit) = Arc::clone(inflight).try_acquire_owned() else {
        // overloaded: shed load rather than queueing unboundedly
        shared.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let plain_query = pkt[2] & 0x78 == 0;
    let pkt = pkt.to_vec();
    let sh = Arc::clone(shared);
    let mut answer = Box::pin(async move {
        match crate::handler::handle_with(&sh, &pkt, peer, Transport::Udp, pre).await {
            Reply::One(b) => finish(&sh.rt(), &cookie, b),
            _ => None,
        }
    });
    // Most answers need no waiting (zones, the record cache, block lists): run the handler here,
    // so that they leave with the batch and not each through a task and a system call of its own.
    // The waker is of no use, because a task polls the handler again from the start of its wait.
    // Zone changes and transfers stay in a task: they may write to disk.
    if plain_query && let Poll::Ready(b) = answer.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        *clock = Instant::now();
        return b;
    }
    *clock = Instant::now();
    let shared = Arc::clone(shared);
    let sock = Arc::clone(sock);
    shared.metrics.inflight.fetch_add(1, Ordering::Relaxed);
    tokio::spawn(async move {
        if let Some(b) = answer.await {
            let _ = sock.send_to(&b, peer).await;
        }
        shared.metrics.inflight.fetch_sub(1, Ordering::Relaxed);
        drop(permit);
    });
    None
}

#[cfg(target_os = "linux")]
mod batch {
    use std::io::{IoSlice, IoSliceMut};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg, sendmmsg};
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::sync::{Semaphore, watch};

    use crate::runtime::Shared;

    /// Packets per system call.
    pub const BATCH: usize = 32;
    const BUF: usize = 4096;

    fn to_std(a: &SockaddrStorage) -> Option<SocketAddr> {
        if let Some(v4) = a.as_sockaddr_in() {
            return Some(SocketAddr::V4((*v4).into()));
        }
        a.as_sockaddr_in6().map(|v6| SocketAddr::V6((*v6).into()))
    }

    /// Receive up to BATCH packets without blocking: (length, sender) per packet.
    /// (Headers are built per call: they hold raw pointers and must not live across `await`.)
    fn recv_batch(fd: i32, bufs: &mut [Vec<u8>]) -> std::io::Result<Vec<(usize, Option<SocketAddr>)>> {
        let mut hdrs = MultiHeaders::<SockaddrStorage>::preallocate(bufs.len(), None);
        let mut iovs: Vec<[IoSliceMut<'_>; 1]> = bufs.iter_mut().map(|b| [IoSliceMut::new(&mut b[..])]).collect();
        let res = recvmmsg(fd, &mut hdrs, iovs.iter_mut(), MsgFlags::MSG_DONTWAIT, None).map_err(std::io::Error::from)?;
        Ok(res.map(|m| (m.bytes, m.address.as_ref().and_then(to_std))).collect())
    }

    /// Send as many replies as possible in one call; returns how many were sent.
    fn send_batch(fd: i32, out: &[(Vec<u8>, SocketAddr)]) -> std::io::Result<usize> {
        let mut hdrs = MultiHeaders::<SockaddrStorage>::preallocate(out.len(), None);
        let iovs: Vec<[IoSlice<'_>; 1]> = out.iter().map(|(b, _)| [IoSlice::new(b)]).collect();
        let addrs: Vec<Option<SockaddrStorage>> = out.iter().map(|(_, a)| Some(SockaddrStorage::from(*a))).collect();
        let res = sendmmsg(fd, &mut hdrs, iovs.iter(), addrs, [], MsgFlags::MSG_DONTWAIT).map_err(std::io::Error::from)?;
        Ok(res.count())
    }

    pub async fn serve(shared: Arc<Shared>, sock: Arc<UdpSocket>, inflight: Arc<Semaphore>, mut shutdown: watch::Receiver<bool>) {
        let fd = sock.as_raw_fd();
        let mut bufs: Vec<Vec<u8>> = (0..BATCH).map(|_| vec![0u8; BUF]).collect();
        let mut out: Vec<(Vec<u8>, SocketAddr)> = Vec::with_capacity(BATCH);
        loop {
            tokio::select! {
                r = sock.readable() => if r.is_err() { continue },
                _ = shutdown.changed() => break,
            }
            let got = match sock.try_io(Interest::READABLE, || recv_batch(fd, &mut bufs)) {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) if e.raw_os_error() == Some(nix::libc::ENOSYS) => {
                    tracing::warn!("recvmmsg unavailable; using one system call per packet");
                    return super::serve_udp_simple(shared, sock, inflight, shutdown).await;
                }
                Err(e) => {
                    // ICMP errors (e.g. connection refused) surface here on Linux; keep serving.
                    tracing::debug!(error = %e, "UDP recv error");
                    continue;
                }
            };
            let mut clock = Instant::now();
            let rt = shared.rt();
            for (i, (n, peer)) in got.into_iter().enumerate() {
                let Some(peer) = peer else { continue };
                if let Some(reply) = super::dispatch(&shared, &sock, &rt, &inflight, &bufs[i][..n], peer, &mut clock) {
                    out.push((reply, peer));
                }
            }
            // cached answers of this batch: one sendmmsg; whatever does not fit goes one by one
            let mut sent = 0;
            while sent < out.len() {
                match sock.try_io(Interest::WRITABLE, || send_batch(fd, &out[sent..])) {
                    Ok(0) => break,
                    Ok(k) => sent += k,
                    Err(_) => break,
                }
            }
            for (b, peer) in out.drain(..).skip(sent) {
                let _ = sock.send_to(&b, peer).await;
            }
            // Others wait for an upstream or a name server: let them run now. While packets keep
            // coming this loop would otherwise stop only after 128 batches.
            if shared.metrics.inflight.load(Ordering::Relaxed) > 0 {
                tokio::task::yield_now().await;
            }
        }
    }
}

/// One `recv_from`/`send_to` per packet (non-Linux, or kernels without `recvmmsg`).
async fn serve_udp_simple(shared: Arc<Shared>, sock: Arc<UdpSocket>, inflight: Arc<Semaphore>, mut shutdown: watch::Receiver<bool>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok(v) => v,
                Err(e) => {
                    // ICMP errors (e.g. connection refused) surface here on Linux; keep serving.
                    tracing::debug!(error = %e, "UDP recv error");
                    continue;
                }
            },
            _ = shutdown.changed() => break,
        };
        // fast path: repeated queries are answered inline from the packet cache
        if let Some(reply) = dispatch(&shared, &sock, &shared.rt(), &inflight, &buf[..n], peer, &mut Instant::now()) {
            let _ = sock.send_to(&reply, peer).await;
        }
    }
}

/// Handle one stream connection (TCP or TLS): length-prefixed messages. The idle timeout
/// also bounds each write, so a client that never reads cannot hold its connection slot.
pub async fn serve_stream<S>(shared: Arc<Shared>, mut stream: S, peer: SocketAddr, transport: Transport, idle: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    shared.metrics.tcp_connections.fetch_add(1, Ordering::Relaxed);
    for _ in 0..MAX_QUERIES_PER_CONN {
        let msg = match tokio::time::timeout(idle, dns_core::client::read_tcp_msg(&mut stream)).await {
            Ok(Ok(m)) => m,
            _ => break,
        };
        let reply = handle(&shared, &msg, peer, transport).await;
        let ok = match reply {
            Reply::None => true,
            Reply::One(b) => write_in_time(&mut stream, &b, idle).await,
            Reply::Many(v) => {
                let mut ok = true;
                for b in v {
                    if !write_in_time(&mut stream, &b, idle).await {
                        ok = false;
                        break;
                    }
                }
                ok
            }
        };
        if !ok {
            break;
        }
    }
    shared.metrics.tcp_connections.fetch_sub(1, Ordering::Relaxed);
}

async fn write_in_time<S: AsyncWrite + Unpin>(stream: &mut S, msg: &[u8], limit: Duration) -> bool {
    matches!(tokio::time::timeout(limit, dns_core::client::write_tcp_msg(stream, msg)).await, Ok(Ok(())))
}

/// Serve TCP until shutdown.
pub async fn serve_tcp(shared: Arc<Shared>, listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    let cfg = shared.rt().cfg.clone();
    let conns = Arc::new(Semaphore::new(cfg.server.max_tcp_connections));
    let idle = cfg.server.tcp_idle_timeout;
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "TCP accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = shutdown.changed() => break,
        };
        let Ok(permit) = Arc::clone(&conns).try_acquire_owned() else {
            drop(stream); // connection limit reached
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            serve_stream(shared, stream, peer, Transport::Tcp, idle).await;
            drop(permit);
        });
    }
}
