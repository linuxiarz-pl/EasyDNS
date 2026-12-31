//! DNS Cookies (RFC 7873, 9018), Extended DNS Errors (RFC 8914), transfers over TLS
//! (RFC 9103), ANAME records and TSIG with HMAC-MD5.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use common::*;
use dns_core::client::{QueryOptions, TlsTarget, TransferKind, TransferLimits, build_query, exchange, transfer, transfer_via};
use dns_core::proto::op::{Message, ResponseCode};
use dns_core::proto::rr::{RData, Record, RecordType, rdata::A};
use dns_core::tsig::TsigKey;
use dns_core::{cookie, ede};

const ZONE: &str = "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.80\n";

fn opts(cookies: bool) -> QueryOptions {
    QueryOptions { timeout: Duration::from_secs(3), retries: 0, cookies, ..Default::default() }
}

async fn udp(server: std::net::SocketAddr, b: &[u8]) -> Message {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(b, server).await.unwrap();
    let mut buf = vec![0; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), s.recv(&mut buf)).await.expect("no reply").unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

fn with_cookie(name: &str, data: &[u8]) -> Vec<u8> {
    let mut b = build_query(&n(name), RecordType::A, &opts(false)).to_vec().unwrap();
    assert!(cookie::append_option(&mut b, cookie::OPTION, data));
    b
}

#[tokio::test(flavor = "multi_thread")]
async fn cookies() {
    let dir = tmpdir("cookies");
    write(&dir, "z.zone", ZONE);
    let yaml = |extra: &str| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data, cookies: {{ secret: \"base64:AAECAwQFBgcICQoLDA0ODw==\"{extra} }} }}\napi: {{ enabled: false }}\nzones: [ {{ name: example.test, type: primary, file: z.zone }} ]\n"
        )
    };
    let h = start(&dir, &yaml("")).await;
    let s = h.bound.dns[0];
    let m = &h.shared.metrics;
    let client = [7u8; 8];
    // twice, so that both the first answer and the ready-made one carry the cookie
    let mut server_cookie = Vec::new();
    for _ in 0..2 {
        let r = udp(s, &with_cookie("www.example.test.", &client)).await;
        assert_eq!(answers(&r), vec!["A 192.0.2.80"]);
        server_cookie = cookie::option_of(&r).expect("cookie").to_vec();
        assert_eq!((server_cookie.len(), &server_cookie[..8]), (24, &client[..]));
    }
    assert_eq!((m.cookies_valid.load(Relaxed), m.cookies_unverified.load(Relaxed)), (0, 2));
    let r = udp(s, &with_cookie("www.example.test.", &server_cookie)).await;
    assert_eq!(answers(&r), vec!["A 192.0.2.80"]);
    assert_eq!(m.cookies_valid.load(Relaxed), 1);
    // another client's cookie is not left in an answer for a client without one
    let plain = build_query(&n("www.example.test."), RecordType::A, &opts(false)).to_vec().unwrap();
    assert!(cookie::option_of(&udp(s, &plain).await).is_none());
    // malformed
    let r = udp(s, &with_cookie("www.example.test.", &[1, 2, 3])).await;
    assert_eq!(r.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(m.cookies_malformed.load(Relaxed), 1);
    h.shutdown().await;

    // a server that insists: BADCOOKIE once, then the answer
    let h = start(&dir, &yaml(", require: true")).await;
    let s = h.bound.dns[0];
    let r = udp(s, &with_cookie("www.example.test.", &client)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::BADCOOKIE);
    assert!(r.answers.is_empty() && cookie::option_of(&r).is_some());
    let ex = exchange(s, build_query(&n("www.example.test."), RecordType::A, &opts(true)), &opts(true)).await.unwrap();
    assert_eq!(answers(&ex.message), vec!["A 192.0.2.80"]);
    // clients that do not know cookies are served
    assert_eq!(answers(&udp(s, &plain).await), vec!["A 192.0.2.80"]);
    h.shutdown().await;

    let h = start(&dir, &yaml(", enabled: false")).await;
    let r = udp(h.bound.dns[0], &with_cookie("www.example.test.", &client)).await;
    assert_eq!(answers(&r), vec!["A 192.0.2.80"]);
    assert!(cookie::option_of(&r).is_none());
    h.shutdown().await;
}

/// Response rate limiting is against forged addresses; a valid cookie proves the address.
#[tokio::test(flavor = "multi_thread")]
async fn valid_cookies_skip_response_rate_limiting() {
    let dir = tmpdir("cookies-rrl");
    write(&dir, "z.zone", ZONE);
    let h = start(
        &dir,
        "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\nrate_limit: { enabled: false, responses: { enabled: true, responses_per_second: 1, slip: 0 } }\nzones: [ { name: example.test, type: primary, file: z.zone } ]\n",
    )
    .await;
    let s = h.bound.dns[0];
    let first = udp(s, &with_cookie("www.example.test.", &[9; 8])).await;
    let good = with_cookie("www.example.test.", cookie::option_of(&first).unwrap());
    for _ in 0..50 {
        assert_eq!(answers(&udp(s, &good).await), vec!["A 192.0.2.80"]);
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn extended_errors() {
    let dir = tmpdir("ede");
    write(&dir, "ads.txt", "ads.example.net\n");
    write(&dir, "z.zone", ZONE);
    let yaml = |on: bool| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data, extended_errors: {on} }}\napi: {{ enabled: false }}\nrecursion: {{ enabled: true, allowed_clients: [\"127.0.0.1/32\"] }}\nresolution: {{ default: recursive }}\npolicy: {{ blocklists: [ {{ name: ads, file: ads.txt }} ] }}\nzones: [ {{ name: example.test, type: primary, file: z.zone, transfer_acl: [\"192.0.2.1/32\"] }} ]\n"
        )
    };
    let h = start(&dir, &yaml(true)).await;
    let s = h.bound.dns[0];
    let r = q(s, "x.ads.example.net.", RecordType::A).await;
    assert_eq!(ede::of(&r).expect("blocked").code, ede::BLOCKED);
    let axfr = build_query(&n("example.test."), RecordType::AXFR, &opts(false));
    let r = exchange(s, axfr, &QueryOptions { tcp_only: true, ..opts(false) }).await.unwrap().message;
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert_eq!(ede::of(&r).expect("refused transfer").code, ede::PROHIBITED);
    assert!(ede::of(&q(s, "www.example.test.", RecordType::A).await).is_none());
    // without EDNS in the query there is no place for it
    let r = q_opts(s, "x.ads.example.net.", RecordType::A, QueryOptions { edns: false, ..opts(false) }).await;
    assert!(r.edns.is_none());
    h.shutdown().await;
    let h = start(&dir, &yaml(false)).await;
    assert!(ede::of(&q(h.bound.dns[0], "x.ads.example.net.", RecordType::A).await).is_none());
    h.shutdown().await;
}

fn cert(dir: &std::path::Path) -> (Vec<u8>, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["ns1.test".to_string()]).unwrap();
    write(dir, "cert.pem", &ck.cert.pem());
    write(dir, "key.pem", &ck.signing_key.serialize_pem());
    let pin = dns_core::pin::spki_sha256(ck.cert.der()).unwrap();
    (ck.cert.pem().into_bytes(), format!("sha256/{}", data_encoding::BASE64.encode(&pin)))
}

#[tokio::test(flavor = "multi_thread")]
async fn transfer_over_tls() {
    let dir = tmpdir("xot-p");
    let (ca, pin) = cert(&dir);
    write(&dir, "z.zone", ZONE);
    let p = start(
        &dir,
        "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\ntls: { cert_file: cert.pem, key_file: key.pem, dot_listen: [\"127.0.0.1:0\"] }\nzones: [ { name: example.test, type: primary, file: z.zone, transfer_acl: [\"127.0.0.1/32\"], transfer_require_tls: true } ]\n",
    )
    .await;
    let (plain, dot) = (p.bound.dns[0], p.bound.dot[0]);
    let zone = n("example.test.");
    // the zone leaves only encrypted
    let e = transfer(plain, &zone, &TransferKind::Axfr, None, TransferLimits::default()).await.unwrap_err();
    assert!(e.to_string().to_lowercase().contains("refused"), "{e}");
    let tls = |name: &str, ca: Option<&[u8]>, pins: &[dns_core::pin::SpkiPin]| TlsTarget {
        name: name.into(),
        config: dns_core::pin::transfer_client_config(ca, pins).unwrap(),
    };
    let lim = TransferLimits::default();
    let good = dns_core::pin::parse_pin(&pin).unwrap();
    for t in [tls("ns1.test", Some(&ca), &[]), tls("ns1.test", Some(&ca), &[good]), tls("anything", None, &[good])] {
        assert_eq!(transfer_via(dot, Some(&t), &zone, &TransferKind::Axfr, None, lim).await.unwrap().records.len(), 5);
    }
    for t in [tls("other.test", Some(&ca), &[]), tls("ns1.test", None, &[]), tls("ns1.test", None, &[[0; 32]]), tls("ns1.test", Some(&ca), &[[0; 32]])] {
        assert!(transfer_via(dot, Some(&t), &zone, &TransferKind::Axfr, None, lim).await.is_err());
    }

    // a secondary, by CA and name, and by pin alone
    for (i, tls) in ["name: ns1.test, ca_file: ca.pem".to_string(), format!("name: whatever, pin_sha256: [\"{pin}\"]")].iter().enumerate() {
        let sdir = tmpdir(&format!("xot-s{i}"));
        std::fs::write(sdir.join("ca.pem"), &ca).unwrap();
        let s = start(&sdir, &format!("server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\nzones: [ {{ name: example.test, type: secondary, primaries: [\"{dot}\"], transfer: {{ tls: {{ {tls} }} }} }} ]\n")).await;
        let sa = s.bound.dns[0];
        eventually("zone over TLS", || async { answers(&q(sa, "www.example.test.", RecordType::A).await) == vec!["A 192.0.2.80"] }).await;
        assert!(s.shared.rt().zones.all()[0].transfers().iter().any(|t| t.ok && t.peer.ends_with("(TLS)")));
        // IXFR over TLS too
        let e = p.shared.rt().zones.all()[0].clone();
        let name = format!("new{i}.example.test.");
        e.modify(&[], &[Record::from_rdata(n(&name), 60, RData::A(A::new(192, 0, 2, 81)))]).unwrap();
        s.shared.rt().zones.all()[0].refresh_trigger.notify_one();
        eventually("change over TLS", || async { !q(sa, &name, RecordType::A).await.answers.is_empty() }).await;
        assert!(s.shared.rt().zones.all()[0].transfers().iter().any(|t| t.ok && t.kind.contains("IXFR")));
        s.shutdown().await;
    }
    p.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn aname() {
    // the target lives on another server
    let tdir = tmpdir("aname-t");
    write(&tdir, "z.zone", "$TTL 5\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\ncdn IN CNAME real\nreal IN A 198.51.100.1\nreal IN AAAA 2001:db8::1\n");
    let t = start(&tdir, "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\nzones: [ { name: target.test, type: primary, file: z.zone } ]\n").await;
    let dir = tmpdir("aname-p");
    write(&dir, "z.zone", "; hand written\n$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\n@ 300 IN ALIAS cdn.target.test.\n@ IN MX 10 ns\nns IN A 127.0.0.1\nhere IN ANAME ns\n");
    let source = std::fs::read_to_string(dir.join("z.zone")).unwrap();
    for signed in [false, true] {
        let _ = std::fs::remove_dir_all(dir.join("data"));
        write(&dir, "z.zone", &source);
        let extra = if signed { ", dnssec: { keys_dir: keys }" } else { "" };
        let yaml = format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\nalias: {{ resolvers: [\"{}\"], min_interval: 5s }}\nzones: [ {{ name: example.test, type: primary, file: z.zone, transfer_acl: [\"127.0.0.1/32\"]{extra} }} ]\n",
            t.bound.dns[0]
        );
        let h = start(&dir, &yaml).await;
        let s = h.bound.dns[0];
        eventually("addresses at the apex", || async { answers(&q(s, "example.test.", RecordType::A).await) == vec![format!("A 198.51.100.{}", if signed { 2 } else { 1 })] }).await;
        assert_eq!(answers(&q(s, "example.test.", RecordType::AAAA).await), vec!["AAAA 2001:db8::1"]);
        assert_eq!(q(s, "example.test.", RecordType::A).await.answers[0].ttl, 300);
        assert_eq!(answers(&q(s, "example.test.", RecordType::MX).await).len(), 1);
        if signed {
            let r = q_opts(s, "example.test.", RecordType::A, QueryOptions { dnssec_ok: true, ..opts(false) }).await;
            assert!(r.answers.iter().any(|r| r.record_type() == RecordType::RRSIG));
        }
        assert_eq!(answers(&q(s, "here.example.test.", RecordType::A).await), vec!["A 127.0.0.1"]);
        // the hand-written file is left alone
        assert!(std::fs::read_to_string(dir.join("z.zone")).unwrap().starts_with("; hand written"));
        // transfers have addresses, no ANAME
        let x = transfer(s, &n("example.test."), &TransferKind::Axfr, None, TransferLimits::default()).await.unwrap();
        assert!(x.records.iter().all(|r| r.record_type() != RecordType::ANAME));
        assert_eq!(x.records.iter().filter(|r| r.record_type() == RecordType::A).count(), 3);
        let e = h.shared.rt().zones.all()[0].clone();
        let before = e.current().unwrap();
        // the address of the target changes
        let last = if signed { 2 } else { 1 };
        let real = |last| Record::from_rdata(n("real.target.test."), 5, RData::A(A::new(198, 51, 100, last)));
        t.shared.rt().zones.all()[0].modify(&[real(last)], &[real(last + 1)]).unwrap();
        eventually("new address", || async { answers(&q(s, "example.test.", RecordType::A).await) == vec![format!("A 198.51.100.{}", last + 1)] }).await;
        let after = e.current().unwrap().serial();
        assert!(after > before.serial());
        let kind = TransferKind::Ixfr { current_soa: Box::new(before.soa().clone()) };
        let x = transfer(s, &n("example.test."), &kind, None, TransferLimits::default()).await.unwrap();
        let plain = x.records.iter().filter(|r| r.record_type() != RecordType::RRSIG).count();
        assert_eq!(plain, 6, "{:?}", x.records); // SOA, (SOA, A), (SOA, A), SOA
        assert!(e.journal.lock().unwrap().newest_first().next().unwrap().is_alias_refresh());
        // editors see the ANAME record; adding a record next to it goes to the file
        let v = e.editing_view().unwrap();
        assert_eq!((v.records_of_type(RecordType::ANAME).len(), v.serial()), (2, after));
        e.modify(&[], &[Record::from_rdata(n("x.example.test."), 60, RData::A(A::new(192, 0, 2, 9)))]).unwrap();
        let file = std::fs::read_to_string(dir.join("z.zone")).unwrap();
        assert!(file.contains("ANAME cdn.target.test.") && !file.contains("198.51.100"), "{file}");
        let err = e.modify(&[], &[Record::from_rdata(n("example.test."), 60, RData::A(A::new(192, 0, 2, 9)))]).unwrap_err();
        assert!(err.contains("ANAME"), "{err}");
        let serial = e.current().unwrap().serial();
        h.shutdown().await;
        t.shared.rt().zones.all()[0].set_expired(true); // the target cannot be resolved
        // a restart publishes the same version at once
        let h = start(&dir, &yaml).await;
        let s = h.bound.dns[0];
        assert_eq!(answers(&q(s, "example.test.", RecordType::A).await), vec![format!("A 198.51.100.{}", last + 1)]);
        let e = h.shared.rt().zones.all()[0].clone();
        assert_eq!(e.current().unwrap().serial(), serial);
        eventually("error noted", || async { e.alias_status()[0].error.is_some() || e.alias_status()[1].error.is_some() }).await;
        assert_eq!(answers(&q(s, "example.test.", RecordType::A).await), vec![format!("A 198.51.100.{}", last + 1)]);
        // replaced by a plain address
        let a = e.editing_view().unwrap().records_of_type(RecordType::ANAME);
        e.modify(&a, &[Record::from_rdata(n("example.test."), 60, RData::A(A::new(192, 0, 2, 10)))]).unwrap();
        assert_eq!(answers(&q(s, "example.test.", RecordType::A).await), vec!["A 192.0.2.10"]);
        assert!(e.alias_status().is_empty() && !dir.join("data/zones/alias/example.test.json").exists());
        h.shutdown().await;
        t.shared.rt().zones.all()[0].set_expired(false);
    }
    t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn md5_updates_only_for_a_marked_key() {
    let dir = tmpdir("md5");
    write(&dir, "z.zone", ZONE);
    let yaml = |allow: &str| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\nkeys: [ {{ name: router, algorithm: hmac-md5, secret: \"base64:{KEY_B64}\"{allow} }}, {{ name: modern, secret: \"base64:{KEY_B64}\" }} ]\nzones: [ {{ name: example.test, type: primary, file: z.zone, update_policy: [ \"grant router name home.example.test A\" ] }} ]\n"
        )
    };
    let path = write(&dir, "bad.yaml", &yaml(""));
    let cfg = dns_config::Config::load(&path).unwrap();
    assert!(dns_server::check::check_config(&cfg).iter().any(|f| f.severity == "error" && f.message.contains("allow_md5")));
    let h = start(&dir, &yaml(", allow_md5: true")).await;
    let s = h.bound.dns[0];
    let rec = |name: &str| Record::from_rdata(n(name), 60, RData::A(A::new(203, 0, 113, 7)));
    let send = |key: &str, alg: &str, name: &str| {
        let m = dns_authoritative::update::build_update(&n("example.test."), vec![], vec![rec(name)]);
        let o = QueryOptions { tsig: Some(TsigKey::new_allowing_md5(key, alg, KEY_B64).unwrap()), ..opts(false) };
        async move { exchange(s, m, &o).await }
    };
    let ex = send("router", "hmac-md5", "home.example.test.").await.unwrap();
    assert_eq!(ex.message.metadata.response_code, ResponseCode::NoError);
    assert!(ex.tsig_verified);
    assert_eq!(answers(&q(s, "home.example.test.", RecordType::A).await), vec!["A 203.0.113.7"]);
    // the policy still limits it, and MD5 does not work for other keys
    assert_eq!(send("router", "hmac-md5", "www.example.test.").await.unwrap().message.metadata.response_code, ResponseCode::Refused);
    let r = send("modern", "hmac-md5", "home.example.test.").await;
    assert!(r.is_err() || r.unwrap().message.metadata.response_code == ResponseCode::NotAuth);
    h.shutdown().await;
}

/// The address of a DoH client behind a reverse proxy.
#[tokio::test(flavor = "multi_thread")]
async fn doh_client_behind_a_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tmpdir("doh-proxy");
    write(&dir, "in.zone", ZONE);
    write(&dir, "out.zone", &ZONE.replace("192.0.2.80", "198.51.100.80"));
    let yaml = |tls: &str| {
        format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ enabled: false }}\ntls: {{ doh_listen: [\"127.0.0.1:0\"], doh_plaintext_behind_proxy: true{tls} }}\nresolution: {{ views: [ {{ name: in, clients: [10.0.0.0/8, 127.0.0.1] }}, {{ name: out, clients: [any] }} ] }}\nzones: [ {{ name: example.test, type: primary, file: in.zone, views: [in] }}, {{ name: example.test, type: primary, file: out.zone, views: [out] }} ]\n"
        )
    };
    async fn ask(doh: std::net::SocketAddr, headers: &str) -> Vec<String> {
        let q = build_query(&n("www.example.test."), RecordType::A, &opts(false)).to_vec().unwrap();
        let mut s = tokio::net::TcpStream::connect(doh).await.unwrap();
        let head = format!("POST /dns-query HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n{headers}\r\n", q.len());
        s.write_all(&[head.as_bytes(), &q].concat()).await.unwrap();
        let mut b = Vec::new();
        s.read_to_end(&mut b).await.unwrap();
        let at = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        answers(&Message::from_vec(&b[at..]).unwrap())
    }
    let (inside, outside) = (["A 192.0.2.80"], ["A 198.51.100.80"]);
    let h = start(&dir, &yaml("")).await;
    assert_eq!(ask(h.bound.doh[0], "X-Forwarded-For: 203.0.113.9\r\n").await, inside, "nobody is trusted");
    h.shutdown().await;
    let h = start(&dir, &yaml(", doh_trusted_proxies: [127.0.0.1, 192.0.2.1]")).await;
    let doh = h.bound.doh[0];
    for (headers, want) in [
        ("", inside),
        ("X-Forwarded-For: 203.0.113.9\r\n", outside),
        ("X-Forwarded-For: 203.0.113.9:4711\r\n", outside),
        ("X-Forwarded-For: [2001:db8::1]:4711\r\n", outside),
        ("X-Forwarded-For: 10.1.1.1\r\n", inside),
        // what the client sent itself stands on the left and does not count
        ("X-Forwarded-For: 10.1.1.1, 203.0.113.9\r\n", outside),
        ("X-Forwarded-For: 10.1.1.1\r\nX-Forwarded-For: 203.0.113.9, 192.0.2.1\r\n", outside),
        // not understood: nothing to the left of it is believed either
        ("X-Forwarded-For: 203.0.113.9, unknown\r\n", inside),
        ("X-Real-IP: 203.0.113.9\r\n", inside),
    ] {
        assert_eq!(ask(doh, headers).await, want, "{headers}");
    }
    h.shutdown().await;
    let h = start(&dir, &yaml(", doh_trusted_proxies: [127.0.0.1], doh_client_header: x-real-ip")).await;
    assert_eq!(ask(h.bound.doh[0], "X-Real-IP: 203.0.113.9\r\nX-Forwarded-For: 10.1.1.1\r\n").await, outside);
    h.shutdown().await;
}
