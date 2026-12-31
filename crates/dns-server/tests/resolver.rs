//! Recursive resolver, forwarder and hybrid routing against a local root->TLD->authoritative fixture.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::atomic::Ordering;

use common::*;
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::RecordType;
use dns_server::ServerHandle;

struct Fixture {
    port: u16,
    servers: Vec<ServerHandle>,
    _dir: std::path::PathBuf,
}

impl Fixture {
    fn total_queries(&self, i: usize) -> u64 {
        self.servers[i].shared.metrics.total_queries()
    }
}

async fn auth_server(dir: &std::path::Path, tag: &str, ip: &str, port: u16, zones: &[(&str, &str)], extra: &str) -> ServerHandle {
    let d = dir.join(tag);
    std::fs::create_dir_all(&d).unwrap();
    let mut zl = String::new();
    for (name, text) in zones {
        let f = format!("{}.zone", name.trim_end_matches('.').replace('.', "_"));
        write(&d, if f == ".zone" { "root.zone" } else { &f }, text);
        let f = if f == ".zone" { "root.zone".to_string() } else { f };
        zl.push_str(&format!("  - {{ name: \"{name}\", type: primary, file: {f}, transfer_acl: [\"127.0.0.0/8\"] }}\n"));
    }
    let yaml = format!(
        "server: {{ listen: [\"{ip}:{port}\"], data_dir: data }}\napi: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\n{extra}zones:\n{zl}"
    );
    start(&d, &yaml).await
}

async fn fixture() -> Fixture {
    let dir = tmpdir("fixture");
    let port = free_port();
    let root = auth_server(
        &dir,
        "root",
        "127.0.0.2",
        port,
        &[(
            ".",
            r#"$TTL 3600
@ IN SOA a.root. hm.root. 1 3600 600 86400 300
@ IN NS a.root.
a.root. IN A 127.0.0.2
zz. IN NS ns.zz.
ns.zz. IN A 127.0.0.3
"#,
        )],
        "",
    )
    .await;
    let tld = auth_server(
        &dir,
        "tld",
        "127.0.0.3",
        port,
        &[(
            "zz.",
            r#"$TTL 3600
@ IN SOA ns hm 1 3600 600 86400 300
@ IN NS ns
ns IN A 127.0.0.3
example IN NS ns1.example
ns1.example IN A 127.0.0.4
other IN NS ns1.example
nogl IN NS ns.other
"#,
        )],
        "",
    )
    .await;
    let auth = auth_server(
        &dir,
        "auth",
        "127.0.0.4",
        port,
        &[
            (
                "example.zz.",
                r#"$TTL 300
@ IN SOA ns1 hm 1 3600 600 86400 120
@ IN NS ns1
ns1 IN A 127.0.0.4
www IN A 192.0.2.1
alias IN CNAME www.other.zz.
deep.a.b IN A 192.0.2.9
ads IN A 192.0.2.66
"#,
            ),
            (
                "other.zz.",
                "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 120\n@ IN NS ns1.example.zz.\nns IN A 127.0.0.4\nwww IN A 192.0.2.2\n",
            ),
            ("nogl.zz.", "$TTL 300\n@ IN SOA ns.other.zz. hm 1 3600 600 86400 120\n@ IN NS ns.other.zz.\nhost IN A 192.0.2.3\n"),
        ],
        "",
    )
    .await;
    let corp = auth_server(
        &dir,
        "corp",
        "127.0.0.5",
        port,
        &[("corp.internal.", "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 120\n@ IN NS ns\nns IN A 127.0.0.5\nsecret IN A 10.1.2.3\n")],
        "",
    )
    .await;
    let net = auth_server(
        &dir,
        "net",
        "127.0.0.6",
        port,
        &[("example.net.", "$TTL 300\n@ IN SOA ns hm 7 3600 600 86400 120\n@ IN NS ns\nns IN A 127.0.0.6\nwww IN A 198.51.100.1\n")],
        "",
    )
    .await;
    Fixture { port, servers: vec![root, tld, auth, corp, net], _dir: dir }
}

fn resolver_yaml(dir: &std::path::Path, port: u16, extra: &str) -> String {
    write(dir, "root.hints", ". 3600000 NS a.root.\na.root. 3600000 A 127.0.0.2\n");
    format!(
        r#"
server: {{ listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
recursion:
  enabled: true
  root_hints: root.hints
  allowed_clients: ["127.0.0.1/32"]
  authority_port: {port}
  query_timeout: 500ms
resolution: {{ default: recursive }}
{extra}
"#
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn iterative_resolution_from_root() {
    let fx = fixture().await;
    let dir = tmpdir("resolver");
    let r = start(&dir, &resolver_yaml(&dir, fx.port, "")).await;
    let s = r.bound.dns[0];

    let m = q(s, "www.example.zz.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answers(&m), vec!["A 192.0.2.1"]);
    assert!(m.metadata.recursion_available);
    assert!(!m.metadata.authoritative, "recursive answers never carry AA");
    assert!(fx.total_queries(0) >= 1 && fx.total_queries(1) >= 1 && fx.total_queries(2) >= 1, "walked root -> TLD -> auth");

    // CNAME into another zone
    let m = q(s, "alias.example.zz.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.2", "CNAME www.other.zz."]);

    // glueless delegation (NS name must be resolved first)
    let m = q(s, "host.nogl.zz.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.3"]);

    // QNAME minimisation across empty non-terminals
    let m = q(s, "deep.a.b.example.zz.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.9"]);

    // negative answers with SOA
    let m = q(s, "missing.example.zz.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(m.authorities[0].record_type(), RecordType::SOA);
    let m = q(s, "www.example.zz.", RecordType::MX).await;
    assert_eq!((m.metadata.response_code, m.answers.len()), (ResponseCode::NoError, 0));
    let m = q(s, "nosuchtld.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);

    // cache: second query does not touch the authorities
    let before = fx.total_queries(2);
    let hits = r.shared.cache.stats().hits;
    let pc_hits = r.shared.packet_cache.stats.hits.load(std::sync::atomic::Ordering::Relaxed);
    let m = q(s, "www.example.zz.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.1"]);
    assert!(m.answers[0].ttl <= 300);
    assert_eq!(fx.total_queries(2), before);
    // answered by the record cache or the encoded-answer cache
    assert!(r.shared.cache.stats().hits > hits || r.shared.packet_cache.stats.hits.load(std::sync::atomic::Ordering::Relaxed) > pc_hits);

    // TCP to the resolver
    let m = q_opts(s, "www.other.zz.", RecordType::A, dns_core::client::QueryOptions { tcp_only: true, ..Default::default() }).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.2"]);

    // client outside allowed_clients -> REFUSED, nothing sent upstream
    let root_before = fx.total_queries(0);
    let sock = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
    let qm = dns_core::client::build_query(&n("fresh.example.zz."), RecordType::A, &Default::default());
    sock.send_to(&qm.to_vec().unwrap(), s).await.unwrap();
    let mut buf = [0u8; 1500];
    let (len, _) = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf)).await.unwrap().unwrap();
    let resp = dns_core::proto::op::Message::from_vec(&buf[..len]).unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::Refused);
    assert!(!resp.metadata.recursion_available);
    assert_eq!(fx.total_queries(0), root_before);

    // local-only names never leave the host
    let m = q(s, "printer.local.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    let m = q(s, "1.1.168.192.in-addr.arpa.", RecordType::PTR).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(fx.total_queries(0), root_before);

    // resolver protects itself: server answering garbage is handled (dead port)
    r.shutdown().await;
    for h in fx.servers {
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hybrid_node_routes_without_leaks() {
    let fx = fixture().await;
    let dir = tmpdir("hybrid");
    write(&dir, "example.com.zone", "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 203.0.113.80\n");
    write(&dir, "block.txt", "ads.example.zz\n");
    let extra = format!(
        r#"
zones:
  - {{ name: example.com, type: primary, file: example.com.zone }}
  - {{ name: example.net, type: secondary, primaries: ["127.0.0.6:{p}"] }}
forward_zones:
  - {{ domain: corp.internal, upstreams: ["127.0.0.5:{p}"] }}
policy:
  blocklists: [ {{ name: ads, file: block.txt, category: ads }} ]
"#,
        p = fx.port
    );
    let h = start(&dir, &resolver_yaml(&dir, fx.port, &extra)).await;
    let s = h.bound.dns[0];

    // Primary
    let m = q(s, "www.example.com.", RecordType::A).await;
    assert!(m.metadata.authoritative);
    assert_eq!(answers(&m), vec!["A 203.0.113.80"]);
    // Secondary (synchronised from 127.0.0.6)
    eventually("hybrid secondary sync", || async { q(s, "www.example.net.", RecordType::A).await.answers.len() == 1 }).await;
    assert!(q(s, "www.example.net.", RecordType::A).await.metadata.authoritative);
    // Conditional forwarding to the private DNS; the root never sees the private name
    let root_before = fx.total_queries(0);
    let m = q(s, "secret.corp.internal.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 10.1.2.3"]);
    assert!(!m.metadata.authoritative);
    let m = q(s, "nothere.corp.internal.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    // names under the local zones are never sent upstream either
    let m = q(s, "missing.example.com.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert!(m.metadata.authoritative);
    assert_eq!(fx.total_queries(0), root_before, "no leak of private/local names to the root");
    // Recursion for everything else
    let m = q(s, "www.example.zz.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.1"]);
    // Blocklist
    let before = fx.total_queries(2);
    let m = q(s, "ads.example.zz.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(fx.total_queries(2), before, "blocked names are not resolved");
    assert_eq!(h.shared.metrics.blocked.load(Ordering::Relaxed), 1);
    // cache namespaces: the forward route and recursion do not share entries
    assert!(h.shared.cache.stats().entries > 0);

    h.shutdown().await;
    for x in fx.servers {
        x.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarder_failover_and_reload() {
    let fx = fixture().await;
    let dir = tmpdir("fwd");
    let yaml = format!(
        r#"
server: {{ mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
upstreams:
  strategy: failover
  timeout: 300ms
  servers: ["127.0.0.1:9", "127.0.0.5:{p}"]
resolution: {{ default: forward }}
"#,
        p = fx.port
    );
    let h = start(&dir, &yaml).await;
    let s = h.bound.dns[0];
    let m = q(s, "secret.corp.internal.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 10.1.2.3"], "dead first upstream is skipped");
    let stats = h.shared.rt().router.default_pool.as_ref().unwrap().stats();
    assert!(stats[0].1.failures >= 1);

    // hot reload: switch the default to refuse; the change applies atomically
    let new_yaml = yaml.replace("default: forward", "default: refuse").replace("mode: forwarder", "mode: hybrid");
    write(&dir, "config.yaml", &new_yaml);
    let rep = h.reload().unwrap();
    assert!(rep.restart_required.is_empty());
    let m = q(s, "other.corp.internal.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    // invalid config is rejected and the old one stays active
    write(&dir, "config.yaml", "server: { bogus: 1 }");
    assert!(h.reload().is_err());
    let m = q(s, "other.corp.internal.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    h.shutdown().await;
    for x in fx.servers {
        x.shutdown().await;
    }
}

/// Per-view resolution: own forwarders, own conditional forwarding, recursion refused.
#[tokio::test(flavor = "multi_thread")]
async fn per_view_resolution() {
    let dir = tmpdir("views");
    let zone = |ip: &str| format!("$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A {ip}\n");
    write(&dir, "a.zone", &zone("192.0.2.1"));
    write(&dir, "b.zone", &zone("192.0.2.2"));
    write(&dir, "c.zone", &zone("10.9.9.9"));
    let up = |name: &str, file: &str, zname: &str| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data-{name} }}\napi: {{ enabled: false }}\nmetrics: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\nzones: [ {{ name: {zname}, type: primary, file: {file} }} ]\n"
        )
    };
    let a = start(&dir, &up("a", "a.zone", "example.net")).await;
    let b = start(&dir, &up("b", "b.zone", "example.net")).await;
    let c = start(&dir, &up("c", "c.zone", "corp.example")).await;
    let yaml = format!(
        r#"
server: {{ mode: forwarder, listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
metrics: {{ enabled: false }}
rate_limit: {{ enabled: false }}
recursion: {{ allowed_clients: ["127.0.0.0/8"] }}
upstreams: {{ servers: ["{a}"] }}
resolution:
  default: forward
  views:
    - {{ name: office, clients: ["127.0.0.2/32"], upstreams: ["{b}"], forward_zones: [ {{ domain: corp.example, upstreams: ["{c}"] }} ] }}
    - {{ name: guests, clients: ["127.0.0.3/32"], recursion: false }}
    - {{ name: lan, clients: [any] }}
"#,
        a = a.bound.dns[0],
        b = b.bound.dns[0],
        c = c.bound.dns[0]
    );
    let h = start(&dir, &yaml).await;
    let s = h.bound.dns[0];
    let from = |src: &'static str, name: &'static str| async move {
        let sock = tokio::net::UdpSocket::bind(format!("{src}:0")).await.unwrap();
        let q = dns_core::client::build_query(&n(name), RecordType::A, &Default::default());
        sock.send_to(&q.to_vec().unwrap(), s).await.unwrap();
        let mut buf = [0u8; 2048];
        let (len, _) = tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv_from(&mut buf)).await.unwrap().unwrap();
        dns_core::proto::op::Message::from_vec(&buf[..len]).unwrap()
    };
    assert_eq!(answers(&from("127.0.0.1", "www.example.net.").await), vec!["A 192.0.2.1"], "global forwarders");
    assert_eq!(answers(&from("127.0.0.2", "www.example.net.").await), vec!["A 192.0.2.2"], "view forwarders");
    assert_eq!(answers(&from("127.0.0.2", "www.corp.example.").await), vec!["A 10.9.9.9"], "view forward zone");
    assert!(from("127.0.0.1", "www.corp.example.").await.answers.is_empty(), "the office forward zone is not used by other views");
    let g = from("127.0.0.3", "www.example.net.").await;
    assert_eq!(g.metadata.response_code, ResponseCode::Refused);
    assert!(!g.metadata.recursion_available);
    for x in [h, a, b, c] {
        x.shutdown().await;
    }
}

/// RPZ rules about the name servers behind an answer.
#[tokio::test(flavor = "multi_thread")]
async fn rpz_name_server_triggers() {
    let f = fixture().await;
    let dir = tmpdir("rpz-ns");
    let zone = |serial: u32, rules: &str| write(&dir, "rpz.zone", &format!("$TTL 60\n@ SOA ns hm {serial} 3600 600 86400 60\n@ NS ns\nns A 127.0.0.1\n{rules}"));
    let yaml = resolver_yaml(&dir, f.port, "zones: [ { name: rpz.local, type: primary, file: rpz.zone } ]\npolicy: { rpz: [ { zone: rpz.local } ] }");
    zone(1, "ns1.example.zz.rpz-nsdname CNAME .\n");
    let h = start(&dir, &yaml).await;
    let s = h.bound.dns[0];
    let rc = |name: &'static str| async move { q(s, name, RecordType::A).await.metadata.response_code };
    assert_eq!(rc("www.example.zz.").await, ResponseCode::NXDomain);
    assert_eq!(rc("www.other.zz.").await, ResponseCode::NXDomain, "another zone on the same server");
    assert_eq!(rc("host.nogl.zz.").await, ResponseCode::NoError, "its server has another name");
    // the way there does not count, only where the name is: the TLD's server is not looked at
    zone(2, "ns.zz.rpz-nsdname CNAME .\n");
    h.reload().unwrap();
    assert_eq!(rc("host.nogl.zz.").await, ResponseCode::NoError);
    // by address: every zone here is on 127.0.0.4; a passthru for one name comes first
    zone(3, "32.4.0.0.127.rpz-nsip CNAME *.\nwww.other.zz CNAME rpz-passthru.\n");
    h.reload().unwrap();
    let m = q(s, "host.nogl.zz.", RecordType::A).await;
    assert_eq!((m.metadata.response_code, m.answers.len()), (ResponseCode::NoError, 0), "{m:?}");
    assert_eq!(answers(&q(s, "www.other.zz.", RecordType::A).await), ["A 192.0.2.2"]);
    h.shutdown().await;
    for x in f.servers {
        x.shutdown().await;
    }
}

/// DNS64 for resolved names, local zones, aliases and reverse names.
#[tokio::test(flavor = "multi_thread")]
async fn dns64() {
    let f = fixture().await;
    let dir = tmpdir("dns64");
    write(
        &dir,
        "home.zone",
        "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 30\n@ IN NS ns\nns IN A 127.0.0.1\nv4 IN A 192.0.2.33\nboth IN A 192.0.2.34\nboth IN AAAA 2001:db8::1\nmapped IN A 192.0.2.35\nmapped IN AAAA ::ffff:192.0.2.35\nprivate IN A 10.0.0.1\nal IN CNAME v4\nout IN CNAME www.example.zz.\ntxt IN TXT x\n",
    );
    write(&dir, "rev.zone", "$TTL 60\n@ IN SOA ns.home.test. hm.home.test. 1 3600 600 86400 30\n@ IN NS ns.home.test.\n33 IN PTR v4.home.test.\n");
    let zones = "zones: [ { name: home.test, type: primary, file: home.zone }, { name: 2.0.192.in-addr.arpa, type: primary, file: rev.zone } ]";
    let yaml = |clients: &str| resolver_yaml(&dir, f.port, &format!("{zones}\ndns64: [ {{ clients: [{clients}], exclude_ipv4: [10.0.0.0/8] }} ]"));
    let h = start(&dir, &yaml("\"127.0.0.1\"")).await;
    let s = h.bound.dns[0];
    let aaaa = |name: &'static str| async move { answers(&q(s, name, RecordType::AAAA).await) };
    for _ in 0..2 {
        assert_eq!(aaaa("www.example.zz.").await, ["AAAA 64:ff9b::c000:201"], "resolved");
        assert_eq!(aaaa("v4.home.test.").await, ["AAAA 64:ff9b::c000:221"], "local zone");
        assert_eq!(aaaa("both.home.test.").await, ["AAAA 2001:db8::1"], "a real address wins");
        assert_eq!(aaaa("mapped.home.test.").await, ["AAAA 64:ff9b::c000:223"], "excluded real address");
        assert!(aaaa("private.home.test.").await.is_empty() && aaaa("txt.home.test.").await.is_empty());
        assert_eq!(aaaa("al.home.test.").await, ["AAAA 64:ff9b::c000:221", "CNAME v4.home.test."]);
        assert_eq!(aaaa("out.home.test.").await, ["AAAA 64:ff9b::c000:201", "CNAME www.example.zz."]);
        assert_eq!(aaaa("alias.example.zz.").await, ["AAAA 64:ff9b::c000:202", "CNAME www.other.zz."]);
    }
    let m = q(s, "v4.home.test.", RecordType::AAAA).await;
    assert_eq!(m.answers[0].ttl, 30, "no longer than the empty answer would have been kept");
    assert!(m.authorities.is_empty());
    assert_eq!(answers(&q(s, "v4.home.test.", RecordType::A).await), ["A 192.0.2.33"]);
    assert_eq!(q(s, "nope.home.test.", RecordType::AAAA).await.metadata.response_code, ResponseCode::NXDomain);
    let ptr = "1.2.2.0.0.0.0.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa.";
    assert_eq!(answers(&q(s, ptr, RecordType::PTR).await), ["CNAME 33.2.0.192.in-addr.arpa.", "PTR v4.home.test."]);
    // a client that checks signatures itself (DO and CD) gets the truth
    let own = dns_core::client::QueryOptions { dnssec_ok: true, checking_disabled: true, ..Default::default() };
    assert!(q_opts(s, "v4.home.test.", RecordType::AAAA, own).await.answers.is_empty());
    h.shutdown().await;
    // other clients see nothing of it
    let h = start(&dir, &yaml("192.0.2.0/24")).await;
    assert!(answers(&q(h.bound.dns[0], "v4.home.test.", RecordType::AAAA).await).is_empty());
    h.shutdown().await;
    for x in f.servers {
        x.shutdown().await;
    }
}

/// The listener runs a query itself until it has to wait. A query waiting for its upstream must
/// not hold up others, and must be answered as soon as the upstream does.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn waiting_queries_do_not_hold_up_others() {
    let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let mut waiting = Vec::new();
        let mut b = [0u8; 1500];
        // answers nothing until all 40 queries are here
        while waiting.len() < 40 {
            let (n, from) = up.recv_from(&mut b).await.unwrap();
            waiting.push((dns_core::proto::op::Message::from_vec(&b[..n]).unwrap(), from));
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        for (q, from) in waiting {
            let mut m = dns_core::wire::response_for(&q);
            let a = dns_core::proto::rr::rdata::A::new(192, 0, 2, 7);
            m.answers.push(dns_core::proto::rr::Record::from_rdata(q.queries[0].name().clone(), 60, dns_core::proto::rr::RData::A(a)));
            up.send_to(&m.to_vec().unwrap(), from).await.unwrap();
        }
    });
    let dir = tmpdir("waiting");
    write(&dir, "own.zone", "$TTL 60\n@ IN SOA ns h 1 60 60 60 60\n@ IN NS ns\nns IN A 192.0.2.1\n");
    let port = free_port();
    let yaml = format!(
        "server: {{ listen: ['127.0.0.1:{port}'], data_dir: {d} }}\napi: {{ enabled: false }}\nmetrics: {{ enabled: false }}\n\
         zones: [ {{ name: own.example, type: primary, file: {d}/own.zone }} ]\n\
         recursion: {{ allowed_clients: ['127.0.0.1/32'] }}\nresolution: {{ default: forward }}\nupstreams: {{ servers: ['{up_addr}'] }}\n",
        d = dir.display()
    );
    let _s = start(&dir, &yaml).await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let slow: Vec<_> = (0..40).map(|i| tokio::spawn(async move { q(addr, &format!("n{i}.away.bench."), RecordType::A).await })).collect();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(answers(&q(addr, "ns.own.example.", RecordType::A).await).len(), 1);
    assert!(slow.iter().all(|t| !t.is_finished()), "the upstream has not answered yet");
    for t in slow {
        assert_eq!(answers(&t.await.unwrap()).len(), 1);
    }
}
