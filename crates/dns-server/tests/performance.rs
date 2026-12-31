//! Performance-related behaviour: query coalescing and the SO_REUSEPORT socket group.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use dns_core::proto::op::Message;
use dns_core::proto::rr::rdata::A;
use dns_core::proto::rr::{RData, Record, RecordType};
use tokio::net::UdpSocket;

/// Fake upstream: counts queries and answers each after `delay` with A 192.0.2.53.
async fn slow_upstream(delay: Duration) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
            let Ok(req) = Message::from_vec(&buf[..n]) else { continue };
            c.fetch_add(1, Ordering::SeqCst);
            let sock = Arc::clone(&sock);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut resp = dns_core::wire::response_for(&req);
                let qn = req.queries[0].name.clone();
                resp.answers.push(Record::from_rdata(qn, 60, RData::A(A::new(192, 0, 2, 53))));
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            });
        }
    });
    (addr, count)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_concurrent_misses_reach_upstream_once() {
    let (up, count) = slow_upstream(Duration::from_millis(300)).await;
    let dir = tmpdir("coalesce");
    let yaml = format!(
        r#"
server: {{ mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data, udp_sockets: 4 }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
upstreams: {{ strategy: failover, timeout: 2s, servers: ["{up}"] }}
resolution: {{ default: forward }}
"#
    );
    let h = start(&dir, &yaml).await;
    let s = h.bound.dns[0];
    let qs: Vec<_> = (0..40).map(|_| tokio::spawn(async move { q(s, "burst.example.", RecordType::A).await })).collect();
    for t in qs {
        assert_eq!(answers(&t.await.unwrap()), vec!["A 192.0.2.53"]);
    }
    assert_eq!(count.load(Ordering::SeqCst), 1, "40 identical misses must cost one upstream query");
    // a different name is its own resolution
    q(s, "other.example.", RecordType::A).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(h.shared.rt().router.flights.in_flight(), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reuseport_group_shares_one_port_and_answers() {
    let socks = dns_server::listener::bind_udp_group("127.0.0.1:0".parse().unwrap(), 4).unwrap();
    let ports: Vec<u16> = socks.iter().map(|s| s.local_addr().unwrap().port()).collect();
    assert!(!ports.is_empty() && ports.iter().all(|p| *p == ports[0]), "{ports:?}");
    #[cfg(target_os = "linux")]
    assert_eq!(socks.len(), 4);
    drop(socks);

    // the server answers through every socket of the group: many distinct client ports
    // are hashed by the kernel onto different sockets
    let dir = tmpdir("reuseport");
    write(&dir, "z.zone", "$TTL 60\n@ SOA ns hostmaster 1 60 60 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\n");
    let yaml = r#"
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data, udp_sockets: 4 }
api: { enabled: false }
rate_limit: { enabled: false }
zones: [ { name: example.test, type: primary, file: z.zone } ]
"#;
    let h = start(&dir, yaml).await;
    let s = h.bound.dns[0];
    let qs: Vec<_> = (0..64).map(|_| tokio::spawn(async move { q(s, "www.example.test.", RecordType::A).await })).collect();
    for t in qs {
        assert_eq!(answers(&t.await.unwrap()), vec!["A 192.0.2.80"]);
    }
    // one thread per socket, so that two of them never share a core while others are idle
    #[cfg(target_os = "linux")]
    {
        let names = std::fs::read_dir("/proc/self/task").unwrap().filter_map(|t| std::fs::read_to_string(t.unwrap().path().join("comm")).ok());
        assert!(names.filter(|n| n.trim() == "dns-udp").count() >= 4);
    }
    h.shutdown().await;
}

/// The encoded-answer cache must never serve stale or wrong-transport data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_cache_is_invalidated_and_transport_aware() {
    use dns_core::client::{QueryOptions, exchange};
    use dns_core::proto::op::ResponseCode;
    use dns_core::proto::rr::rdata::A;
    use dns_core::proto::rr::{RData, Record};
    let dir = tmpdir("answer-cache");
    let mut zone = String::from("$TTL 60\n@ SOA ns hostmaster 1 60 60 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\nalias CNAME www\n");
    for i in 0..60 {
        zone.push_str(&format!("big TXT \"padding-record-number-{i:03}-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n"));
    }
    write(&dir, "z.zone", &zone);
    let yaml = r#"
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
rate_limit: { enabled: false }
zones: [ { name: example.net, type: primary, file: z.zone, update_acl: ["127.0.0.1"] } ]
"#;
    let h = start(&dir, yaml).await;
    let s = h.bound.dns[0];
    let hits = || h.shared.packet_cache.stats.hits.load(Ordering::Relaxed);

    // second identical query (with a CNAME: other zone answers are not cached) is a cache hit, also with different letter case
    assert_eq!(answers(&q(s, "alias.example.net.", RecordType::A).await), ["A 192.0.2.80", "CNAME www.example.net."]);
    let before = hits();
    let m = q(s, "ALIAS.Example.NET.", RecordType::A).await;
    assert_eq!(answers(&m), ["A 192.0.2.80", "CNAME www.Example.NET."]);
    assert_eq!(m.queries[0].name.to_ascii(), "ALIAS.Example.NET.", "0x20 case must be echoed");
    assert!(hits() > before, "expected a cache hit");

    // a dynamic update is visible immediately (no stale cached answer)
    let zone_name = n("example.net.");
    let mut del = Record::update0(n("www.example.net."), 0, RecordType::A);
    del.dns_class = dns_core::proto::rr::DNSClass::ANY;
    let add = Record::from_rdata(n("www.example.net."), 60, RData::A(A::new(192, 0, 2, 99)));
    let m = dns_authoritative::update::build_update(&zone_name, vec![], vec![del, add]);
    assert_eq!(exchange(s, m, &QueryOptions::default()).await.unwrap().message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answers(&q(s, "alias.example.net.", RecordType::A).await), ["A 192.0.2.99", "CNAME www.example.net."]);

    // UDP answer is truncated, TCP answer is complete - never mixed up by the cache
    for _ in 0..2 {
        let udp = q_opts(s, "big.example.net.", RecordType::TXT, QueryOptions { ignore_tc: true, ..Default::default() }).await;
        let tcp = q_opts(s, "big.example.net.", RecordType::TXT, QueryOptions { tcp_only: true, ..Default::default() }).await;
        assert_eq!(tcp.answers.len(), 60);
        assert!(udp.metadata.truncation && udp.answers.len() < 60, "UDP answer must stay truncated");
        assert!(!tcp.metadata.truncation);
    }

    // reload invalidates
    let before_entries = h.shared.packet_cache.len();
    assert!(before_entries > 0);
    h.reload().unwrap();
    let before = hits();
    q(s, "alias.example.net.", RecordType::A).await;
    assert_eq!(hits(), before, "no hit right after a reload");
    h.shutdown().await;
}
