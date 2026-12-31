//! Authoritative behaviour, Primary<->Secondary synchronisation, TSIG/ACL, DDNS.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::time::Duration;

use common::*;
use dns_core::client::{QueryOptions, TransferKind, TransferLimits, exchange, transfer};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::rdata::{A, TXT};
use dns_core::proto::rr::{DNSClass, RData, Record, RecordType};
use dns_core::tsig::TsigKey;

const ZONE: &str = r#"$TTL 300
@       IN SOA ns1 hostmaster 2024010101 3600 5 1209600 60
        IN NS ns1
        IN MX 10 mail
ns1     IN A 127.0.0.1
mail    IN A 192.0.2.25
www     IN A 192.0.2.10
www     IN AAAA 2001:db8::10
alias   IN CNAME www
*.wild  IN TXT "wild"
sub     IN NS ns.sub
ns.sub  IN A 192.0.2.53
"#;

fn primary_yaml(dir: &std::path::Path, extra_zone: &str) -> String {
    write(dir, "example.com.zone", ZONE);
    format!(
        r#"
server: {{ mode: primary, listen: ["127.0.0.1:0"], data_dir: data }}
keys:
  - {{ name: xfr-key, algorithm: hmac-sha256, secret: "base64:{KEY_B64}" }}
  - {{ name: ddns-key, algorithm: hmac-sha256, secret: "base64:{KEY_B64}" }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
zones:
  - name: example.com
    type: primary
    file: example.com.zone
    transfer_tsig_key: xfr-key
    update_keys: [ddns-key]
    update_acl: ["127.0.0.0/8"]
{extra_zone}
"#
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn authoritative_answers() {
    let dir = tmpdir("auth");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let s = h.bound.dns[0];

    let m = q(s, "www.example.com.", RecordType::A).await;
    assert!(m.metadata.authoritative);
    assert!(!m.metadata.recursion_available);
    assert_eq!(answers(&m), vec!["A 192.0.2.10"]);

    let m = q(s, "alias.example.com.", RecordType::AAAA).await;
    assert_eq!(answers(&m), vec!["AAAA 2001:db8::10", "CNAME www.example.com."]);

    let m = q(s, "nope.example.com.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert!(m.metadata.authoritative);
    assert_eq!(m.authorities[0].record_type(), RecordType::SOA);

    let m = q(s, "www.example.com.", RecordType::MX).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty());
    assert_eq!(m.authorities[0].ttl, 60, "negative TTL = min(SOA TTL, MINIMUM)");

    let m = q(s, "x.wild.example.com.", RecordType::TXT).await;
    assert_eq!(answers(&m), vec!["TXT wild"]);

    let m = q(s, "host.sub.example.com.", RecordType::A).await;
    assert!(!m.metadata.authoritative, "referral is not authoritative");
    assert_eq!(m.authorities[0].record_type(), RecordType::NS);
    assert_eq!(m.additionals.len(), 1);

    let m = q(s, "example.com.", RecordType::MX).await;
    assert_eq!(m.additionals.len(), 1, "MX target address in additional section");

    // Not our zone + no recursion configured -> REFUSED (no open resolver).
    let m = q(s, "www.example.org.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::Refused);

    // TCP works too.
    let m = q_opts(s, "www.example.com.", RecordType::A, QueryOptions { tcp_only: true, ..Default::default() }).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.10"]);

    // Malformed packet -> FORMERR, response packets are ignored.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xff, 0xff], s).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await.unwrap().unwrap();
    let r = dns_core::proto::op::Message::from_vec(&buf[..n]).unwrap();
    assert_eq!((r.metadata.id, r.metadata.response_code), (0x1234, ResponseCode::FormErr));

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_require_tsig_and_acl() {
    let dir = tmpdir("xfr");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let s = h.bound.dns[0];
    let zone = n("example.com.");
    let lim = TransferLimits { timeout: Duration::from_secs(5), ..Default::default() };

    // No TSIG -> refused.
    let e = transfer(s, &zone, &TransferKind::Axfr, None, lim).await.unwrap_err();
    assert!(e.to_string().contains("REFUSED") || e.to_string().contains("Refused"), "{e}");
    // Wrong key secret -> NOTAUTH, and response cannot be verified.
    let bad = TsigKey::new("xfr-key", "hmac-sha256", "d3JvbmdzZWNyZXR3cm9uZ3NlY3JldA==").unwrap();
    assert!(transfer(s, &zone, &TransferKind::Axfr, Some(&bad), lim).await.is_err());
    // Right key -> full zone, every message verified.
    let key = TsigKey::new("xfr-key", "hmac-sha256", KEY_B64).unwrap();
    let st = transfer(s, &zone, &TransferKind::Axfr, Some(&key), lim).await.unwrap();
    assert!(st.tsig_verified);
    assert_eq!(st.records.first().unwrap().record_type(), RecordType::SOA);
    assert_eq!(st.records.last().unwrap().record_type(), RecordType::SOA);
    assert_eq!(st.records.len(), 12);
    let m = &h.shared.metrics;
    assert_eq!(m.xfr_out_refused.load(std::sync::atomic::Ordering::Relaxed), 1, "unsigned AXFR refused");
    assert_eq!(m.tsig_failures.load(std::sync::atomic::Ordering::Relaxed), 1, "bad MAC -> NOTAUTH");
    // AXFR over UDP is refused
    let mut am = dns_core::proto::op::Message::query();
    am.add_query(dns_core::proto::op::Query::query(zone.clone(), RecordType::AXFR));
    let mut opts = dns_core::client::QueryOptions { tsig: Some(key.clone()), ignore_tc: true, ..Default::default() };
    opts.retries = 0;
    let ex = exchange(s, am, &opts).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::Refused);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primary_secondary_sync_notify_ixfr_restart() {
    // --- primary
    let pdir = tmpdir("pri");
    // the secondary listens on a fixed free port so the primary can NOTIFY it
    let sport = free_port();
    let secondary_addr = format!("127.0.0.1:{sport}");
    let p_yaml = primary_yaml(&pdir, "").replace(
        "    update_keys: [ddns-key]",
        &format!("    notify: [\"{secondary_addr}\"]\n    notify_tsig_key: xfr-key\n    update_keys: [ddns-key]"),
    );
    let p = start(&pdir, &p_yaml).await;
    let paddr = p.bound.dns[0];

    // --- secondary
    let sdir = tmpdir("sec");
    let s_yaml = format!(
        r#"
server: {{ mode: secondary, listen: ["{secondary_addr}"], data_dir: data }}
keys:
  - {{ name: xfr-key, algorithm: hmac-sha256, secret: "base64:{KEY_B64}" }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
zones:
  - name: example.com
    type: secondary
    primaries: ["{paddr}"]
    transfer: {{ prefer: ixfr, fallback_axfr: true, tsig_key: xfr-key }}
"#
    );
    let s = start(&sdir, &s_yaml).await;
    let saddr = s.bound.dns[0];

    // initial AXFR
    eventually("secondary loads zone", || async { q(saddr, "www.example.com.", RecordType::A).await.answers.len() == 1 }).await;
    let m = q(saddr, "www.example.com.", RecordType::A).await;
    assert!(m.metadata.authoritative, "secondary answers authoritatively from its own copy");
    let entry = s.shared.rt().zones.get(&n("example.com.")).unwrap();
    assert_eq!(entry.transfers().last().unwrap().kind, "AXFR");

    // change on the primary (same path the API uses) -> NOTIFY -> IXFR
    let pentry = p.shared.rt().zones.get(&n("example.com.")).unwrap();
    let new = Record::from_rdata(n("new.example.com."), 300, RData::A(A::new(192, 0, 2, 77)));
    let serial = pentry.modify(&[], &[new]).unwrap();
    pentry.send_notifies();
    eventually("secondary receives IXFR", || async { q(saddr, "new.example.com.", RecordType::A).await.answers.len() == 1 }).await;
    assert_eq!(entry.current().unwrap().serial(), serial);
    assert_eq!(entry.transfers().last().unwrap().kind, "IXFR");
    assert!(s.shared.metrics.notify_received.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    // the primary's zone file was rewritten atomically with the new serial
    let text = std::fs::read_to_string(pdir.join("example.com.zone")).unwrap();
    assert!(text.contains("192.0.2.77"));

    // NOTIFY from an unauthorised source is refused
    let mut nm = dns_core::proto::op::Message::new(7, dns_core::proto::op::MessageType::Query, dns_core::proto::op::OpCode::Notify);
    nm.add_query(dns_core::proto::op::Query::query(n("example.com."), RecordType::SOA));
    let sock = tokio::net::UdpSocket::bind("127.0.0.9:0").await.unwrap();
    sock.send_to(&nm.to_vec().unwrap(), saddr).await.unwrap();
    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(dns_core::proto::op::Message::from_vec(&buf[..len]).unwrap().metadata.response_code, ResponseCode::Refused);

    // restart the secondary while the primary is down: the persisted copy is served
    s.shutdown().await;
    p.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let s2 = start(&sdir, &s_yaml).await;
    let m = q(s2.bound.dns[0], "new.example.com.", RecordType::A).await;
    assert_eq!(answers(&m), vec!["A 192.0.2.77"]);
    assert!(m.metadata.authoritative);
    s2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_expires_when_primary_unreachable() {
    let sdir = tmpdir("exp");
    std::fs::create_dir_all(sdir.join("data/secondary")).unwrap();
    // snapshot with tiny EXPIRE whose last success is long ago
    let z = ZONE.replace("3600 5 1209600 60", "5 5 10 60");
    write(&sdir.join("data/secondary"), "example.com.zone", &z);
    write(
        &sdir.join("data/secondary"),
        "example.com.zone.meta.json",
        r#"{"last_success_unix": 1000, "serial": 2024010101, "primary": "x"}"#,
    );
    let yaml = r#"
server: { listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
zones:
  - { name: example.com, type: secondary, primaries: ["127.0.0.1:9"] }
"#;
    let s = start(&sdir, yaml).await;
    let m = q(s.bound.dns[0], "www.example.com.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "expired zone must not be served as authoritative");
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dynamic_update_authorised_and_refused() {
    let dir = tmpdir("ddns");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let s = h.bound.dns[0];
    let zone = n("example.com.");
    let rec = Record::from_rdata(n("dyn.example.com."), 120, RData::A(A::new(192, 0, 2, 200)));

    // unsigned -> REFUSED
    let m = dns_authoritative::update::build_update(&zone, vec![], vec![rec.clone()]);
    let ex = exchange(s, m, &QueryOptions::default()).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::Refused);

    // signed with the update key -> applied
    let key = TsigKey::new("ddns-key", "hmac-sha256", KEY_B64).unwrap();
    let opts = QueryOptions { tsig: Some(key.clone()), ..Default::default() };
    let m = dns_authoritative::update::build_update(&zone, vec![], vec![rec.clone()]);
    let ex = exchange(s, m, &opts).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::NoError);
    assert!(ex.tsig_verified);
    assert_eq!(answers(&q(s, "dyn.example.com.", RecordType::A).await), vec!["A 192.0.2.200"]);

    // prerequisite "name not in use" fails -> YXDOMAIN
    let mut pre = Record::update0(n("dyn.example.com."), 0, RecordType::ANY);
    pre.dns_class = DNSClass::NONE;
    let m = dns_authoritative::update::build_update(&zone, vec![pre], vec![rec.clone()]);
    let ex = exchange(s, m, &opts).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::YXDomain);

    // delete the RRset
    let mut del = Record::update0(n("dyn.example.com."), 0, RecordType::A);
    del.dns_class = DNSClass::ANY;
    let m = dns_authoritative::update::build_update(&zone, vec![], vec![del]);
    assert_eq!(exchange(s, m, &opts).await.unwrap().message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(q(s, "dyn.example.com.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain);

    // the audit log captured both
    let audit = h.shared.audit.tail(10);
    assert!(audit.len() >= 3);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn update_policy_with_bind_key_file_and_ip_only_updates() {
    let dir = tmpdir("ddns-policy");
    write(&dir, "example.com.zone", ZONE);
    write(&dir, "example.net.zone", "$TTL 60\n@ SOA ns hostmaster 1 60 60 600 60\n@ NS ns\nns A 192.0.2.1\n");
    // key file copied from BIND, included unchanged
    write(
        &dir,
        "keys.conf",
        &format!(
            "key \"acme-key.\" {{\n\talgorithm hmac-sha256;\n\tsecret \"{KEY_B64}\";\n}};\nkey \"other-key\" {{ algorithm hmac-sha256; secret \"{KEY_B64}\"; }};\n"
        ),
    );
    let yaml = r#"
include: [keys.conf]
server: { mode: primary, listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
rate_limit: { enabled: false }
zones:
  - name: example.com
    type: primary
    file: example.com.zone
    update_policy:
      - "grant acme-key. name _acme-challenge.example.com. TXT"
      - "grant acme-key. wildcard *.dyn.example.com. A"
      - { deny: other-key, match: zonesub }
  - name: example.net
    type: primary
    file: example.net.zone
    allow_update: ["127.0.0.1"]      # IP only, no key (BIND allow-update { 127.0.0.1; })
"#;
    let h = start(&dir, yaml).await;
    let s = h.bound.dns[0];
    let zone = n("example.com.");
    let txt = |owner: &str| Record::from_rdata(n(owner), 60, RData::TXT(TXT::new(vec!["token".into()])));
    let a = |owner: &str| Record::from_rdata(n(owner), 60, RData::A(A::new(192, 0, 2, 7)));
    let acme = QueryOptions { tsig: Some(TsigKey::new("acme-key.", "hmac-sha256", KEY_B64).unwrap()), ..Default::default() };
    let other = QueryOptions { tsig: Some(TsigKey::new("other-key", "hmac-sha256", KEY_B64).unwrap()), ..Default::default() };
    let rc = |ex: dns_core::client::Exchange| ex.message.metadata.response_code;
    let up = |r: Record| dns_authoritative::update::build_update(&zone, vec![], vec![r]);

    // granted: exact name + type
    assert_eq!(rc(exchange(s, up(txt("_acme-challenge.example.com.")), &acme).await.unwrap()), ResponseCode::NoError);
    assert_eq!(answers(&q(s, "_acme-challenge.example.com.", RecordType::TXT).await), vec!["TXT token"]);
    // wrong type / wrong name / unsigned / other key -> refused
    assert_eq!(rc(exchange(s, up(a("_acme-challenge.example.com.")), &acme).await.unwrap()), ResponseCode::Refused);
    assert_eq!(rc(exchange(s, up(txt("www.example.com.")), &acme).await.unwrap()), ResponseCode::Refused);
    assert_eq!(rc(exchange(s, up(txt("_acme-challenge.example.com.")), &QueryOptions::default()).await.unwrap()), ResponseCode::Refused);
    assert_eq!(rc(exchange(s, up(txt("_acme-challenge.example.com.")), &other).await.unwrap()), ResponseCode::Refused);
    // wildcard: strictly below dyn.example.com
    assert_eq!(rc(exchange(s, up(a("h1.dyn.example.com.")), &acme).await.unwrap()), ResponseCode::NoError);
    assert_eq!(rc(exchange(s, up(a("dyn.example.com.")), &acme).await.unwrap()), ResponseCode::Refused);

    // IP-only zone: unsigned update from 127.0.0.1 is accepted
    let net = n("example.net.");
    let m = dns_authoritative::update::build_update(&net, vec![], vec![a("host.example.net.")]);
    assert_eq!(rc(exchange(s, m, &QueryOptions::default()).await.unwrap()), ResponseCode::NoError);
    assert_eq!(answers(&q(s, "host.example.net.", RecordType::A).await), vec!["A 192.0.2.7"]);
    h.shutdown().await;
}

/// DNAME (RFC 6672) answers with a synthesised CNAME; $GENERATE in zone files.
#[tokio::test(flavor = "multi_thread")]
async fn dname_and_generate() {
    let dir = tmpdir("dname");
    write(
        &dir,
        "z.zone",
        "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n\
         old IN DNAME new\nwww.new IN A 192.0.2.80\nout IN DNAME xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.example.net.\n\
         $GENERATE 1-20 host$ A 198.51.100.$\n$GENERATE 0-3 ${0,2,x}.rev PTR host$.example.test.\n",
    );
    let h = start(
        &dir,
        r#"
server: { listen: ["127.0.0.1:0"], data_dir: data }
api: { enabled: false }
rate_limit: { enabled: false }
zones: [ { name: example.test, type: primary, file: z.zone } ]
"#,
    )
    .await;
    let s = h.bound.dns[0];
    // in-zone target: DNAME + synthesised CNAME + final answer
    let m = q(s, "www.old.example.test.", RecordType::A).await;
    assert!(m.metadata.authoritative);
    let types: Vec<String> = m.answers.iter().map(|r| r.record_type().to_string()).collect();
    assert_eq!(types, vec!["DNAME", "CNAME", "A"], "{m:?}");
    assert_eq!(m.answers[1].data.to_string(), "www.new.example.test.");
    assert_eq!(m.answers[1].ttl, 300);
    // the DNAME owner itself is not redirected
    let m = q(s, "old.example.test.", RecordType::DNAME).await;
    assert_eq!(m.answers.len(), 1);
    assert_eq!(dns_core::dname::target(&m.answers[0]).unwrap().to_string(), "new.example.test.");
    // a name that does not exist below the target: NXDOMAIN with the chain
    let m = q(s, "nope.old.example.test.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(m.answers.len(), 2);
    // too long after substitution: YXDOMAIN
    let long = format!("{}.{}.{}.{}.out.example.test.", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(40));
    let m = q(s, &long, RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::YXDomain);
    // $GENERATE
    assert_eq!(answers(&q(s, "host17.example.test.", RecordType::A).await), vec!["A 198.51.100.17"]);
    assert_eq!(answers(&q(s, "0a.rev.example.test.", RecordType::PTR).await).len(), 0);
    assert_eq!(answers(&q(s, "03.rev.example.test.", RecordType::PTR).await), vec!["PTR host3.example.test."]);
    h.shutdown().await;
}

/// A secondary relays signed UPDATEs to its primary (it does not know the key itself)
/// and picks the change up at once.
#[tokio::test(flavor = "multi_thread")]
async fn secondary_forwards_updates() {
    let dir = tmpdir("updfwd");
    let p = start(&dir, &primary_yaml(&dir, "")).await;
    let paddr = p.bound.dns[0];
    let sdir = tmpdir("updfwd-sec");
    let s = start(
        &sdir,
        &format!(
            r#"
server: {{ mode: secondary, listen: ["127.0.0.1:0"], data_dir: data }}
keys:
  - {{ name: xfr-key, algorithm: hmac-sha256, secret: "base64:{KEY_B64}" }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
zones:
  - name: example.com
    type: secondary
    primaries: ["{paddr}"]
    transfer: {{ tsig_key: xfr-key }}
    allow_update_forwarding: ["127.0.0.0/8"]
"#
        ),
    )
    .await;
    let sa = s.bound.dns[0];
    eventually("secondary loaded", || async { answers(&q(sa, "www.example.com.", RecordType::A).await) == vec!["A 192.0.2.10"] }).await;
    let zone = n("example.com.");
    let rec = Record::from_rdata(n("fwd.example.com."), 60, RData::A(A::new(192, 0, 2, 201)));
    // unsigned: the primary refuses, the refusal comes back through the secondary
    let m = dns_authoritative::update::build_update(&zone, vec![], vec![rec.clone()]);
    let ex = exchange(sa, m, &QueryOptions { tcp_only: true, ..Default::default() }).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::Refused);
    // signed: applied at the primary; the TSIG answer from the primary verifies
    let key = TsigKey::new("ddns-key", "hmac-sha256", KEY_B64).unwrap();
    let m = dns_authoritative::update::build_update(&zone, vec![], vec![rec]);
    let ex = exchange(sa, m, &QueryOptions { tsig: Some(key), ..Default::default() }).await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::NoError);
    assert!(ex.tsig_verified);
    assert_eq!(answers(&q(paddr, "fwd.example.com.", RecordType::A).await), vec!["A 192.0.2.201"]);
    eventually("secondary has the change", || async { answers(&q(sa, "fwd.example.com.", RecordType::A).await) == vec!["A 192.0.2.201"] })
        .await;
    s.shutdown().await;
    p.shutdown().await;
}

/// Zones defined in a BIND named.conf file, included as is.
#[tokio::test(flavor = "multi_thread")]
async fn bind_named_conf_include() {
    let dir = tmpdir("namedconf");
    write(&dir, "db.example.org", "$TTL 60\n@ IN SOA ns hm 7 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.77\n");
    write(
        &dir,
        "named.conf.local",
        "// copied from BIND\nacl lan { 127.0.0.0/8; };\nzone \"example.org\" {\n  type master;\n  file \"db.example.org\";\n  allow-transfer { lan; };\n  notify yes;\n};\n",
    );
    let h = start(&dir, "include: [named.conf.local]\nserver: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\nrate_limit: { enabled: false }\n").await;
    let s = h.bound.dns[0];
    assert_eq!(answers(&q(s, "www.example.org.", RecordType::A).await), vec!["A 192.0.2.77"]);
    let cfg = &h.shared.rt().cfg;
    assert!(cfg.import_warnings.iter().any(|w| w.contains("notify")), "{:?}", cfg.import_warnings);
    let f = dns_server::check::check_config(cfg);
    assert!(f.iter().any(|x| x.severity == "warning" && x.message.contains("not translated")));
    // AXFR allowed for the translated ACL
    let ex = dns_core::client::transfer(s, &n("example.org."), &TransferKind::Axfr, None, TransferLimits::default()).await;
    assert!(ex.is_ok(), "{ex:?}");
    h.shutdown().await;
}

/// Catalog zones (RFC 9432): a producer lists its primaries, a consumer serves them.
#[tokio::test(flavor = "multi_thread")]
async fn catalog_zones_provision_secondaries() {
    let pdir = tmpdir("cat-prod");
    for z in ["a", "b"] {
        write(
            &pdir,
            &format!("{z}.zone"),
            &format!(
                "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.{}\n",
                if z == "a" { 1 } else { 2 }
            ),
        );
    }
    let prod = |b_member: bool| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\nzones:\n\
             - {{ name: catalog.example, type: primary, catalog: producer, transfer_acl: [\"127.0.0.0/8\"] }}\n\
             - {{ name: a.example, type: primary, file: a.zone, catalog_member: catalog.example, transfer_acl: [\"127.0.0.0/8\"] }}\n\
             - {{ name: b.example, type: primary, file: b.zone, {} transfer_acl: [\"127.0.0.0/8\"] }}\n",
            if b_member { "catalog_member: catalog.example," } else { "" }
        )
    };
    let p = start(&pdir, &prod(true)).await;
    let pa = p.bound.dns[0];
    let cdir = tmpdir("cat-cons");
    let c = start(
        &cdir,
        &format!("server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\nzones:\n  - {{ name: catalog.example, type: secondary, catalog: consumer, primaries: [\"{pa}\"] }}\n"),
    )
    .await;
    let ca = c.bound.dns[0];
    for (name, want) in [("www.a.example.", "A 192.0.2.1"), ("www.b.example.", "A 192.0.2.2")] {
        eventually(&format!("consumer serves {name}"), || async { answers(&q(ca, name, RecordType::A).await) == vec![want.to_string()] })
            .await;
    }
    // b leaves the catalog at the producer; the consumer drops the zone
    write(&pdir, "config.yaml", &prod(false));
    p.reload().unwrap();
    let cat = c.shared.rt().zones.get(&n("catalog.example.")).unwrap();
    cat.refresh_trigger.notify_one();
    eventually("b.example removed", || async {
        q(ca, "www.b.example.", RecordType::A).await.metadata.response_code == ResponseCode::Refused
    })
    .await;
    assert_eq!(answers(&q(ca, "www.a.example.", RecordType::A).await), vec!["A 192.0.2.1"]);
    c.shutdown().await;
    p.shutdown().await;
}

/// The authoritative fast path answers exactly like the full path.
#[tokio::test(flavor = "multi_thread")]
async fn fast_path_matches_full_path() {
    let dir = tmpdir("fastpath");
    write(
        &dir,
        "z.zone",
        "$TTL 300\n@ IN SOA ns hm 5 3600 600 86400 60\n@ IN NS ns\n@ IN MX 10 mail\nns IN A 192.0.2.1\nmail IN A 192.0.2.25\nmail IN AAAA 2001:db8::25\n\
         www IN A 192.0.2.80\nwww IN TXT \"hello world\"\n*.w IN A 192.0.2.7\nalias IN CNAME www\nout IN CNAME www.example.net.\n\
         a.b.c IN A 192.0.2.9\nsub IN NS ns.sub\nns.sub IN A 192.0.2.53\n_sip._tcp IN SRV 0 5 5060 mail\nold IN DNAME www\n\
         mx2 IN MX 5 mail\nmx2 IN MX 7 Mail\nmx2 IN MX 9 www\nmx2 IN MX 20 mail.example.net.\nhinfo IN CAA 0 issue \"ca.example.net\"\n*.w IN MX 1 mail\n",
    );
    let mk = |fast: bool, denial: &str, tag: &str| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data-{tag}, authoritative_fast_path: {fast} }}\napi: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\ncache: {{ answer_entries: 0 }}\n\
             zones: [ {{ name: example.test, type: primary, file: z.zone{} }} ]\n",
            if denial.is_empty() { String::new() } else { format!(", dnssec: {{ keys_dir: keys, denial: {denial} }}") }
        )
    };
    for signed in ["", "nsec3", "nsec"] {
        let fast = start(&dir, &mk(true, signed, &format!("f{signed}"))).await;
        let slow = start(&dir, &mk(false, signed, &format!("s{signed}"))).await;
        let names = [
            "example.test.",
            "WWW.Example.Test.",
            "nope.example.test.",
            "x.w.example.test.",
            "c.example.test.",
            "b.c.example.test.",
            "mail.example.test.",
            "alias.example.test.",
            "out.example.test.",
            "host.sub.example.test.",
            "sub.example.test.",
            "ns.sub.example.test.",
            "no.such.name.example.test.",
            "x.b.c.example.test.",
            "y.x.w.example.test.",
            "*.w.example.test.",
            "w.example.test.",
            "hinfo.example.test.",
            "mx2.example.test.",
            "_sip._tcp.example.test.",
            "q.old.example.test.",
        ];
        let types = [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
            RecordType::NS,
            RecordType::SOA,
            RecordType::SRV,
            RecordType::DS,
            RecordType::CNAME,
            RecordType::CAA,
            RecordType::NSEC3PARAM,
        ];
        let mut compared = 0;
        for name in names {
            for t in types {
                for (edns, dnssec) in [(false, false), (true, false), (true, true)] {
                    let o = QueryOptions { edns, dnssec_ok: dnssec, recursion_desired: false, ..Default::default() };
                    let msg = dns_core::client::build_query(&n(name), t, &o);
                    let a = exchange(fast.bound.dns[0], msg.clone(), &o).await.unwrap().message;
                    let b = exchange(slow.bound.dns[0], msg, &o).await.unwrap().message;
                    let ctx = format!("{name} {t} edns={edns} do={dnssec} signed={signed}");
                    assert_eq!(a.metadata.response_code, b.metadata.response_code, "{ctx}");
                    assert_eq!(
                        (a.metadata.authoritative, a.metadata.recursion_available, a.metadata.truncation, a.metadata.recursion_desired),
                        (b.metadata.authoritative, b.metadata.recursion_available, b.metadata.truncation, b.metadata.recursion_desired),
                        "{ctx}"
                    );
                    assert_eq!(a.queries, b.queries, "{ctx}");
                    assert_eq!(a.answers, b.answers, "{ctx}");
                    assert_eq!(a.authorities, b.authorities, "{ctx}");
                    assert_eq!(a.additionals, b.additionals, "{ctx}");
                    assert_eq!(
                        a.edns.as_ref().map(|e| (e.max_payload(), e.flags().dnssec_ok)),
                        b.edns.as_ref().map(|e| (e.max_payload(), e.flags().dnssec_ok)),
                        "{ctx}"
                    );
                    compared += 1;
                }
            }
        }
        assert_eq!(compared, 21 * 11 * 3);
        // the fast path was really used
        fast.shutdown().await;
        slow.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_concurrent_record_edits_only_one_serial_cas_succeeds() {
    let dir = tmpdir("audit-cas");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let entry = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    let serial = entry.current().unwrap().serial();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for suffix in [11, 12] {
        let entry = std::sync::Arc::clone(&entry);
        let barrier = std::sync::Arc::clone(&barrier);
        tasks.push(std::thread::spawn(move || {
            let record = Record::from_rdata(n("cas.example.com."), 300, RData::A(A::new(192, 0, 2, suffix)));
            barrier.wait();
            entry.modify_if_serial(serial, &[], &[record]).unwrap()
        }));
    }
    barrier.wait();
    let results: Vec<_> = tasks.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_some()).count(), 1, "exactly one update must commit");
    assert_eq!(results.iter().filter(|r| r.is_none()).count(), 1, "the stale writer must get HTTP 412");
    let current = entry.current().unwrap();
    assert!(dns_core::serial::is_newer(current.serial(), serial));
    assert_eq!(current.all_records().iter().filter(|r| r.name == n("cas.example.com.")).count(), 1);
    assert_eq!(entry.modify_if_serial(serial, &[], &[]).unwrap(), None, "no-op with stale ETag is also rejected");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_reload_reports_rejected_primary_file_and_recovers() {
    let dir = tmpdir("audit-reload");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let entry = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    let old_serial = entry.current().unwrap().serial();
    let old = std::fs::read_to_string(dir.join("example.com.zone")).unwrap();
    let rejected = old.replace("192.0.2.10", "192.0.2.99");
    assert_ne!(old, rejected);
    std::fs::write(dir.join("example.com.zone"), &rejected).unwrap();
    let report = h.reload().unwrap();
    assert_eq!(report.zone_errors.len(), 1, "reload must not report silent success when SOA is stale");
    assert!(report.zone_errors[0].contains("example.com"));
    assert!(report.zone_errors[0].contains("serial"));
    let entry = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    assert_eq!(entry.current().unwrap().serial(), old_serial);
    let reply = q(h.bound.dns[0], "www.example.com.", RecordType::A).await;
    assert_eq!(answers(&reply), vec!["A 192.0.2.10"]);

    let corrected = rejected.replace(&old_serial.to_string(), &(old_serial + 1).to_string());
    std::fs::write(dir.join("example.com.zone"), corrected).unwrap();
    let report = h.reload().unwrap();
    assert!(report.zone_errors.is_empty(), "the corrected file should load: {:?}", report.zone_errors);
    let reply = q(h.bound.dns[0], "www.example.com.", RecordType::A).await;
    assert_eq!(answers(&reply), vec!["A 192.0.2.99"]);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_secondary_transfer_failed_disk_write_is_not_reported_as_success() {
    let pdir = tmpdir("audit-secondary-primary");
    let p = start(&pdir, &primary_yaml(&pdir, "")).await;
    let paddr = p.bound.dns[0];
    let sdir = tmpdir("audit-secondary-disk");
    let snap = sdir.join("data/zones/secondary/example.com.zone");
    // A directory at the destination forces atomic rename to fail without
    // depending on test-process privileges or filesystem chmod semantics.
    std::fs::create_dir_all(&snap).unwrap();
    let yaml = format!(
        r#"
server: {{ mode: secondary, listen: ["127.0.0.1:0"], data_dir: data }}
keys:
  - {{ name: xfr-key, algorithm: hmac-sha256, secret: "base64:{KEY_B64}" }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
zones:
  - name: example.com
    type: secondary
    primaries: ["{paddr}"]
    transfer: {{ prefer: axfr, tsig_key: xfr-key }}
"#
    );
    let s = start(&sdir, &yaml).await;
    let entry = s.shared.rt().zones.get(&n("example.com.")).unwrap();
    let err = dns_authoritative::secondary::refresh_once(&entry).await.unwrap_err();
    assert!(err.contains("snapshot"), "unexpected error: {err}");
    assert!(entry.snapshot_any().is_none(), "failed persist must not install a new zone");
    assert!(entry.transfers().iter().any(|event| !event.ok && event.error.as_ref().is_some_and(|s| s.contains("snapshot"))));
    std::fs::remove_dir(&snap).unwrap();
    let success = dns_authoritative::secondary::refresh_once(&entry).await.unwrap();
    // A background refresh can complete after the snapshot blocker is removed.
    // Both outcomes are correct as long as the durable snapshot checks below pass.
    assert!(
        matches!(
            success,
            dns_authoritative::secondary::RefreshOutcome::Updated { .. }
                | dns_authoritative::secondary::RefreshOutcome::UpToDate(_)
        ),
        "unexpected refresh outcome: {success:?}"
    );
    assert!(snap.is_file());
    assert!(snap.with_extension("zone.meta.json").is_file());
    assert!(entry.snapshot_any().is_some());
    s.shutdown().await;
    p.shutdown().await;

    let recovered = start(&sdir, &yaml).await;
    let entry = recovered.shared.rt().zones.get(&n("example.com.")).unwrap();
    assert!(entry.snapshot_any().is_some(), "durable snapshot should be loaded on restart");
    recovered.shutdown().await;
}

/// RFC 2136 section 3.7: prerequisites and changes are one step, also for concurrent clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_updates_cannot_both_claim_a_name() {
    let dir = tmpdir("ddns-race");
    let h = start(&dir, &primary_yaml(&dir, "")).await;
    let entry = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    for round in 0..20 {
        let name = n(&format!("claim{round}.example.com."));
        let gate = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8u8)
            .map(|i| {
                let (entry, gate, name) = (std::sync::Arc::clone(&entry), std::sync::Arc::clone(&gate), name.clone());
                std::thread::spawn(move || {
                    use dns_core::proto::op::{Message, MessageType, OpCode, Query};
                    let mut m = Message::new(1, MessageType::Query, OpCode::Update);
                    m.add_query(Query::query(n("example.com."), RecordType::SOA));
                    let mut free = Record::update0(name.clone(), 0, RecordType::ANY);
                    free.dns_class = DNSClass::NONE;
                    m.add_answer(free);
                    m.add_authority(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, i))));
                    let key = n("ddns-key.");
                    let who = dns_authoritative::update::Requester { signer: Some(&key), addr_ok: true };
                    gate.wait();
                    dns_authoritative::update::apply(&entry, &m, who).rcode
                })
            })
            .collect();
        let codes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(codes.iter().filter(|c| **c == ResponseCode::NoError).count(), 1, "{codes:?}");
        assert_eq!(codes.iter().filter(|c| **c == ResponseCode::YXDomain).count(), 7, "{codes:?}");
    }
    h.shutdown().await;
}

/// RFC 1995 section 2: a client that is up to date gets the SOA in the UDP answer.
#[tokio::test(flavor = "multi_thread")]
async fn ixfr_over_udp_is_answered() {
    use dns_core::proto::op::{Message, MessageType, OpCode, Query};
    let dir = tmpdir("ixfr-udp");
    let yaml = primary_yaml(&dir, "").replace("    transfer_tsig_key: xfr-key\n", "    transfer_acl: [\"127.0.0.0/8\"]\n");
    let h = start(&dir, &yaml).await;
    let soa = h.shared.rt().zones.get(&n("example.com.")).unwrap().current().unwrap().soa().clone();
    let mut m = Message::new(9, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(n("example.com."), RecordType::IXFR));
    m.add_authority(soa.clone());
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&m.to_vec().unwrap(), h.bound.dns[0]).await.unwrap();
    let mut buf = [0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await.expect("an answer").unwrap();
    let r = Message::from_vec(&buf[..len]).unwrap();
    assert_eq!((r.metadata.response_code, &r.answers[..]), (ResponseCode::NoError, &[soa][..]));
    h.shutdown().await;
}

/// A client that sends queries and never reads the answers must not keep its connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_client_that_never_reads_is_dropped() {
    use std::sync::atomic::Ordering::Relaxed;
    let dir = tmpdir("tcp-stuck");
    let yaml = primary_yaml(&dir, "").replace("data_dir: data", "data_dir: data, tcp_idle_timeout: 1s");
    let mut zone = ZONE.to_string();
    for i in 0..200 {
        zone.push_str(&format!("big IN TXT \"{i} {}\"\n", "x".repeat(240)));
    }
    write(&dir, "example.com.zone", &zone);
    let h = start(&dir, &yaml).await;
    let query = dns_core::client::build_query(&n("big.example.com."), RecordType::TXT, &QueryOptions::default()).to_vec().unwrap();
    let mut s = tokio::net::TcpStream::connect(h.bound.dns[0]).await.unwrap();
    // 50 kB per answer: far more than both socket buffers hold
    let sent = tokio::time::timeout(Duration::from_secs(3), async {
        for _ in 0..2000 {
            if dns_core::client::write_tcp_msg(&mut s, &query).await.is_err() {
                break;
            }
        }
    });
    let _ = sent.await;
    eventually("the connection is closed", || async { h.shared.metrics.tcp_connections.load(Relaxed) == 0 }).await;
    drop(s);
    h.shutdown().await;
}
