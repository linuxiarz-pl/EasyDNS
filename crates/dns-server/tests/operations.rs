//! Operations: persistent cache snapshots and the built-in block list scheduler.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use dns_core::answer::{Answer, Source};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::rdata::A;
use dns_core::proto::rr::{LowerName, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FWD: &str = r#"
server: { mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false }
cache: { persist: true, persist_interval: 0s }
upstreams: { servers: ["UPSTREAM"] }
resolution: { default: forward }
"#;

fn cache_key(h: &dns_server::ServerHandle) -> dns_cache::Key {
    let ns = h.shared.rt().router.default_ns;
    dns_cache::Key { ns, name: LowerName::new(&n("cached.example.")), rtype: RecordType::A, dnssec: false }
}

/// A split query logger must record both the first authoritative response and
/// a packet-cache hit in the zone file, without duplicating them in resolver
/// history. Non-zone replies use the separate resolver file.
#[tokio::test(flavor = "multi_thread")]
async fn authoritative_queries_and_packet_cache_use_zone_log_only() {
    let dir = tmpdir("zone-log-split");
    write(&dir, "zone.db", "$ORIGIN split.example.\n$TTL 60\n@ IN SOA ns.split.example. hostmaster.split.example. 1 3600 600 86400 60\n@ IN NS ns.split.example.\nns IN A 192.0.2.53\nwww IN A 192.0.2.42\nalias IN CNAME www\n");
    let h = start(&dir, r#"
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false }
cache: { answer_entries: 512, answer_max_age: 30s }
logging:
  resolver_query:
    enabled: true
    path: resolver.jsonl
    include: { allowed: true, blocked: true, cached: true, errors: true }
  zone_query:
    enabled: true
    path: zones.jsonl
    include: { allowed: true, cached: true, errors: true }
zones: [ { name: split.example, type: primary, file: zone.db } ]
"#).await;
    let dns = h.bound.dns[0];
    let a = q(dns, "alias.split.example.", RecordType::A).await;
    assert_eq!(a.metadata.response_code, ResponseCode::NoError);
    let hits_before = h.shared.packet_cache.stats.hits.load(Ordering::Relaxed);
    let b = q(dns, "alias.split.example.", RecordType::A).await;
    assert_eq!(b.metadata.response_code, ResponseCode::NoError);
    assert!(
        h.shared.packet_cache.stats.hits.load(Ordering::Relaxed) > hits_before,
        "second answer with a CNAME must come from packet cache"
    );
    let c = q(dns, "www.split.example.", RecordType::A).await; // copied from the zone, never cached
    assert_eq!(c.metadata.response_code, ResponseCode::NoError);
    let _ = q(dns, "other.example.", RecordType::A).await;
    h.shared.zone_query_log.reopen().unwrap();
    h.shared.resolver_query_log.reopen().unwrap();
    let zones = std::fs::read_to_string(dir.join("data/zones.jsonl")).unwrap();
    let resolver = std::fs::read_to_string(dir.join("data/resolver.jsonl")).unwrap();
    assert_eq!(zones.matches("alias.split.example.").count(), 2, "{zones}");
    assert_eq!(zones.matches("www.split.example.").count(), 1, "{zones}");
    assert!(zones.contains("\"source\":\"authoritative\""), "{zones}");
    assert!(zones.contains("\"cached\":true"), "cached authoritative response missing: {zones}");
    assert!(!resolver.contains("split.example."), "zones leaked into resolver log: {resolver}");
    assert!(resolver.contains("other.example."), "non-zone reply missing: {resolver}");
    h.shutdown().await;
}

/// Starting or updating zones on another Server must not invalidate our packet
/// cache. This also protects parallel integration tests from each other's zones.
#[tokio::test(flavor = "multi_thread")]
async fn other_server_zone_changes_do_not_invalidate_packet_cache() {
    let dir_a = tmpdir("cache-scope-a");
    write(&dir_a, "z.zone", "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.42\nalias IN CNAME www\n");
    let cfg = r#"
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false }
zones: [ { name: scope.example, type: primary, file: z.zone } ]
"#;
    let alias = vec!["A 192.0.2.42", "CNAME www.scope.example."];
    let a = start(&dir_a, cfg).await;
    let addr = a.bound.dns[0];
    assert_eq!(answers(&q(addr, "alias.scope.example.", RecordType::A).await), alias);
    assert!(a.shared.packet_cache.len() > 0, "first answer was not cached");
    let hits = || a.shared.packet_cache.stats.hits.load(Ordering::Relaxed);
    let before = hits();

    let dir_b = tmpdir("cache-scope-b");
    write(&dir_b, "z.zone", "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.77\nalias IN CNAME www\n");
    let b = start(&dir_b, cfg).await;
    assert_eq!(answers(&q(addr, "alias.scope.example.", RecordType::A).await), alias);
    assert!(hits() > before, "another server's initial zone load flushed our cache");

    write(&dir_b, "z.zone", "$TTL 60\n@ IN SOA ns hm 2 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.78\nalias IN CNAME www\n");
    b.reload().unwrap();
    let before = hits();
    assert_eq!(answers(&q(addr, "alias.scope.example.", RecordType::A).await), alias);
    assert!(hits() > before, "another server's reload flushed our cache");

    b.shutdown().await;
    a.shutdown().await;
}

/// Authoritative answers are not written into the resolver file, even when
/// zone_query is omitted (and therefore disabled by default).
#[tokio::test(flavor = "multi_thread")]
async fn disabled_zone_logger_never_falls_back_to_resolver_logger() {
    let dir = tmpdir("zone-log-always-disjoint");
    write(&dir, "zone.db", "$ORIGIN split.example.\n$TTL 60\n@ IN SOA ns.split.example. hostmaster.split.example. 1 3600 600 86400 60\n@ IN NS ns.split.example.\nns IN A 192.0.2.53\nwww IN A 192.0.2.42\n");
    let h = start(&dir, r#"
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false }
logging:
  resolver_query:
    enabled: true
    path: resolver.jsonl
    include: { allowed: true, blocked: true, cached: true, errors: true }
zones: [ { name: split.example, type: primary, file: zone.db } ]
"#).await;
    assert!(!h.shared.zone_query_log.status()["active"].as_bool().unwrap());
    let addr = h.bound.dns[0];
    assert_eq!(q(addr, "www.split.example.", RecordType::A).await.metadata.response_code, ResponseCode::NoError);
    assert_eq!(q(addr, "www.split.example.", RecordType::A).await.metadata.response_code, ResponseCode::NoError);
    let _ = q(addr, "other.example.", RecordType::A).await;
    h.shared.resolver_query_log.reopen().unwrap();
    let resolver = std::fs::read_to_string(dir.join("data/resolver.jsonl")).unwrap();
    assert!(!resolver.contains("www.split.example."), "zone events leaked into resolver stream: {resolver}");
    assert!(resolver.contains("other.example."), "non-zone event missing: {resolver}");
    assert!(!dir.join("data/zone-query.log").exists(), "inactive zone stream must not create a file");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_survives_restart_only_with_same_routing() {
    let dir = tmpdir("persist");
    let cfg = FWD.replace("UPSTREAM", "192.0.2.1");
    let h = start(&dir, &cfg).await;
    let mut a = Answer::new(ResponseCode::NoError, Source::Forward);
    a.answers.push(Record::from_rdata(n("cached.example."), 600, RData::A(A::new(192, 0, 2, 7))));
    h.shared.cache.insert_answer(cache_key(&h), &a);
    h.shutdown().await;
    let snap = dir.join("data/cache.snapshot");
    assert!(snap.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&snap).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // same configuration: the answer is back, with its remaining TTL
    let h = start(&dir, &cfg).await;
    let got = h.shared.cache.get(&cache_key(&h)).expect("restored");
    assert_eq!(got.answers[0].data, RData::A(A::new(192, 0, 2, 7)));
    assert!(got.answers[0].ttl <= 600);
    h.shutdown().await;

    // another upstream set: the snapshot belongs to a different route and is not used
    let h = start(&dir, &FWD.replace("UPSTREAM", "192.0.2.2")).await;
    assert!(h.shared.cache.get(&cache_key(&h)).is_none());
    h.shutdown().await;

    // a damaged file is ignored, the server starts anyway
    std::fs::write(&snap, b"EDNSCACHE\x01garbage").unwrap();
    let h = start(&dir, &cfg).await;
    assert_eq!(h.shared.cache.stats().entries, 0);
    h.shutdown().await;
}

/// Minimal HTTPS server: serves `body` with an ETag, answers 304 to a matching
/// `If-None-Match`, counts requests.
async fn list_server(dir: &std::path::Path, body: Arc<std::sync::Mutex<Vec<u8>>>, hits: Arc<AtomicUsize>) -> std::net::SocketAddr {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    write(dir, "list-ca.pem", &ck.cert.pem());
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (acceptor, body, hits) = (acceptor.clone(), body.clone(), hits.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(s).await else { return };
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&b[..n]);
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let body = body.lock().unwrap().clone();
                let etag = format!("\"{}\"", body.len());
                let text = String::from_utf8_lossy(&req).to_lowercase();
                let resp = if text.contains(&format!("if-none-match: {etag}")) {
                    format!("HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nConnection: close\r\n\r\n").into_bytes()
                } else {
                    let mut r = format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                        .into_bytes();
                    r.extend_from_slice(&body);
                    r
                };
                let _ = s.write_all(&resp).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn blocklist_scheduler_downloads_and_keeps_last_good_copy() {
    let dir = tmpdir("blsched");
    let body = Arc::new(std::sync::Mutex::new(b"0.0.0.0 ads.example\nbad.example\n".to_vec()));
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = list_server(&dir, body.clone(), hits.clone()).await;
    let yaml = format!(
        r#"
server: {{ mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
metrics: {{ enabled: false }}
rate_limit: {{ enabled: false }}
upstreams: {{ servers: ["127.0.0.1:9"], timeout: 200ms }}
resolution: {{ default: forward }}
policy:
  update_interval: 1h
  update_ca_file: list-ca.pem
  blocklists: [ {{ name: ads, url: "https://{addr}/ads.txt" }} ]
"#
    );
    let h = start(&dir, &yaml).await;
    let dns = h.bound.dns[0];
    let cfg = h.shared.rt().cfg.clone();
    let list = cfg.policy.blocklists[0].clone();
    // The first pass runs at start-up. Wait for a successful download first so
    // failed parsing/TLS is visible in the assertion instead of a generic timeout.
    let mut active = false;
    for _ in 0..200 {
        let st = dns_server::blocklists::load_state(&cfg, "ads");
        if st.ok && q(dns, "ads.example.", RecordType::A).await.metadata.response_code == ResponseCode::NXDomain {
            active = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let st = dns_server::blocklists::load_state(&cfg, "ads");
    assert!(active, "list not downloaded/active: state={st:?}, http_hits={}, active_rules={}",
        hits.load(Ordering::SeqCst), h.shared.rt().policy.rule_count());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(st.ok && st.etag.is_some() && st.bytes > 0, "{st:?}");
    assert_eq!(st.parsed, 2, "mixed hosts and domain entries should both be loaded: {st:?}");
    assert_eq!(q(dns, "bad.example.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain);

    // unchanged: conditional request, 304, nothing rewritten
    let o = dns_server::blocklists::update_list(&cfg, &list, false).await;
    assert!(o.ok && !o.changed, "{o:?}");
    assert_eq!(o.message, "not modified");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // the source breaks (an HTML error page): the previous copy stays in force
    *body.lock().unwrap() = b"<!DOCTYPE html><html>maintenance</html>".to_vec();
    let o = dns_server::blocklists::update_list(&cfg, &list, true).await;
    assert!(!o.ok && o.message.contains("previous copy kept"), "{o:?}");
    let on_disk = std::fs::read_to_string(dir.join("data/blocklists/ads.txt")).unwrap();
    assert!(on_disk.contains("ads.example"));
    assert!(!dns_server::blocklists::load_state(&cfg, "ads").ok);
    assert_eq!(q(dns, "ads.example.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain,
        "invalid update must not disable last known-good blocking rules");
    assert_eq!(q(dns, "bad.example.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain);

    // a new version is picked up and the policy rebuilt
    *body.lock().unwrap() = b"ads.example\nbad.example\nnew.example\n".to_vec();
    let o = dns_server::blocklists::update_list(&cfg, &list, false).await;
    assert!(o.ok && o.changed, "{o:?}");
    dns_server::blocklists::rebuild(&h.shared).unwrap();
    assert_eq!(q(dns, "new.example.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain);
    h.shutdown().await;
}

/// Response rate limiting: a flood of identical answers to one prefix is cut down to the
/// configured rate; every 2nd limited response is truncated (TC=1), the rest dropped.
#[tokio::test(flavor = "multi_thread")]
async fn response_rate_limiting() {
    let dir = tmpdir("rrl");
    write(&dir, "z.zone", "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.80\n");
    let h = start(
        &dir,
        r#"
server: { listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false, responses: { enabled: true, responses_per_second: 5, window: 2, slip: 2, exempt_clients: [] } }
zones: [ { name: example.test, type: primary, file: z.zone } ]
"#,
    )
    .await;
    let s = h.bound.dns[0];
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dns_core::client::build_query(&n("www.example.test."), RecordType::A, &Default::default()).to_vec().unwrap();
    for _ in 0..40 {
        sock.send_to(&q, s).await.unwrap();
    }
    let (mut full, mut tc) = (0, 0);
    let mut buf = [0u8; 4096];
    while let Ok(Ok((n, _))) = tokio::time::timeout(std::time::Duration::from_millis(300), sock.recv_from(&mut buf)).await {
        let m = dns_core::proto::op::Message::from_vec(&buf[..n]).unwrap();
        if m.metadata.truncation { tc += 1 } else { full += 1 }
    }
    assert!((5..=7).contains(&full), "full answers: {full}");
    assert!((15..=19).contains(&tc), "truncated: {tc}");
    // a different name is not affected
    assert_eq!(answers(&q_(s, "ns.example.test.").await), vec!["A 127.0.0.1"]);
    assert!(h.shared.rt().rrl.dropped.load(Ordering::Relaxed) >= 15);
    h.shutdown().await;
}

async fn q_(s: std::net::SocketAddr, name: &str) -> dns_core::proto::op::Message {
    q(s, name, RecordType::A).await
}

/// Response policy zones: QNAME, wildcard, passthru, local data, response-IP triggers.
#[tokio::test(flavor = "multi_thread")]
async fn response_policy_zones() {
    let dir = tmpdir("rpz");
    write(
        &dir,
        "up.zone",
        "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.80\nads IN A 192.0.2.81\nok.ads IN A 192.0.2.82\nevil IN A 198.51.100.66\nshop IN A 192.0.2.83\n",
    );
    let up = start(&dir, "server: { listen: [\"127.0.0.1:0\"], data_dir: data-up }\napi: { enabled: false }\nmetrics: { enabled: false }\nrate_limit: { enabled: false }\nzones: [ { name: example.net, type: primary, file: up.zone } ]\n").await;
    write(
        &dir,
        "rpz.zone",
        "$TTL 60\n@ SOA ns hm 1 3600 600 86400 60\n@ NS ns\nns A 127.0.0.1\n\
        ads.example.net CNAME .\n*.ads.example.net CNAME .\nok.ads.example.net CNAME rpz-passthru.\n\
        shop.example.net A 192.0.2.99\n32.66.100.51.198.rpz-ip CNAME *.\n",
    );
    let yaml = format!(
        r#"
server: {{ mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
metrics: {{ enabled: false }}
rate_limit: {{ enabled: false }}
cache: {{ enabled: false }}
upstreams: {{ servers: ["{}"] }}
resolution: {{ default: forward }}
zones: [ {{ name: rpz.local, type: primary, file: rpz.zone }} ]
policy: {{ rpz: [ {{ zone: rpz.local }} ] }}
"#,
        up.bound.dns[0]
    );
    let h = start(&dir, &yaml).await;
    let s = h.bound.dns[0];
    let rc = |m: &dns_core::proto::op::Message| m.metadata.response_code;
    assert_eq!(answers(&q(s, "www.example.net.", RecordType::A).await), vec!["A 192.0.2.80"]);
    assert_eq!(rc(&q(s, "ads.example.net.", RecordType::A).await), ResponseCode::NXDomain);
    assert_eq!(rc(&q(s, "x.y.ads.example.net.", RecordType::A).await), ResponseCode::NXDomain);
    assert_eq!(answers(&q(s, "ok.ads.example.net.", RecordType::A).await), vec!["A 192.0.2.82"], "passthru");
    assert_eq!(answers(&q(s, "shop.example.net.", RecordType::A).await), vec!["A 192.0.2.99"], "local data");
    // response IP trigger: the real answer contains a listed address -> NODATA
    let m = q(s, "evil.example.net.", RecordType::A).await;
    assert_eq!((rc(&m), m.answers.len()), (ResponseCode::NoError, 0));
    // the feed changes: the new rule applies without a reload
    write(&dir, "rpz.zone", "$TTL 60\n@ SOA ns hm 2 3600 600 86400 60\n@ NS ns\nns A 127.0.0.1\nwww.example.net CNAME .\n");
    h.reload().unwrap();
    eventually("rpz reloaded", || async { q(s, "www.example.net.", RecordType::A).await.metadata.response_code == ResponseCode::NXDomain })
        .await;
    assert_eq!(answers(&q(s, "ads.example.net.", RecordType::A).await), vec!["A 192.0.2.81"], "old rule gone");
    h.shutdown().await;
    up.shutdown().await;
}
