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
    // the first pass runs at start-up: the list is downloaded and enforced
    eventually("list downloaded and active", || async {
        q(dns, "ads.example.", RecordType::A).await.metadata.response_code == ResponseCode::NXDomain
    })
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let cfg = h.shared.rt().cfg.clone();
    let list = cfg.policy.blocklists[0].clone();
    let st = dns_server::blocklists::load_state(&cfg, "ads");
    assert!(st.ok && st.etag.is_some() && st.bytes > 0, "{st:?}");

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

    // a new version is picked up and the policy rebuilt
    *body.lock().unwrap() = b"ads.example\nbad.example\nnew.example\n".to_vec();
    let o = dns_server::blocklists::update_list(&cfg, &list, false).await;
    assert!(o.ok && o.changed, "{o:?}");
    dns_server::blocklists::rebuild(&h.shared).unwrap();
    assert_eq!(q(dns, "new.example.", RecordType::A).await.metadata.response_code, ResponseCode::NXDomain);
    h.shutdown().await;
}
