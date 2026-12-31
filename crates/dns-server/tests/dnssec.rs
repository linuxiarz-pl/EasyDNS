//! DNSSEC end-to-end: online signing on primaries + validating recursive resolver.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::path::Path;
use std::sync::atomic::Ordering;

use common::*;
use dns_core::client::QueryOptions;
use dns_core::dnssec::{KeyAlgorithm, ZoneKey, key_file_contents};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::RecordType;
use dns_server::ServerHandle;

/// Generate a CSK for `zone` into `dir`; returns (DS line, DNSKEY line).
fn keygen(dir: &Path, zone: &str) -> (String, String) {
    let z = n(zone);
    let (pk, key) = ZoneKey::generate(KeyAlgorithm::Ed25519, true).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    let prefix = if zone == "." { "root.".to_string() } else { zone.to_string() };
    std::fs::write(dir.join(format!("{prefix}{}.csk.key", key.tag)), key_file_contents(KeyAlgorithm::Ed25519, true, &pk)).unwrap();
    let ds = key.ds_record(&z, 3600).unwrap();
    let dk = key.dnskey_record(&z, 3600);
    (format!("{} 3600 IN DS {}", ds.name, ds.data), format!("{} 3600 IN DNSKEY {}", dk.name, dk.data))
}

async fn server(dir: &Path, tag: &str, ip: &str, port: u16, zones: &[(&str, String, bool)]) -> ServerHandle {
    let d = dir.join(tag);
    std::fs::create_dir_all(&d).unwrap();
    let mut zl = String::new();
    for (name, text, signed) in zones {
        let f = format!("{}.zone", if *name == "." { "root" } else { name.trim_end_matches('.') });
        write(&d, &f, text);
        let dnssec = if *signed {
            format!(
                ", dnssec: {{ keys_dir: \"{}\", auto_generate: false{} }}",
                dir.join("keys").join(name.trim_end_matches('.').replace('.', "_")).display(),
                if name.starts_with("n3.") {
                    ", denial: nsec3"
                } else if name.starts_with("opt.") {
                    ", denial: nsec3, nsec3_opt_out: true"
                } else {
                    ""
                }
            )
        } else {
            String::new()
        };
        zl.push_str(&format!("  - {{ name: \"{name}\", type: primary, file: \"{f}\"{dnssec} }}\n"));
    }
    let yaml = format!(
        "server: {{ listen: [\"{ip}:{port}\"], data_dir: data }}\napi: {{ enabled: false }}\nrate_limit: {{ enabled: false }}\nzones:\n{zl}"
    );
    start(&d, &yaml).await
}

fn kdir(dir: &Path, zone: &str) -> std::path::PathBuf {
    dir.join("keys").join(zone.trim_end_matches('.').replace('.', "_"))
}

#[tokio::test(flavor = "multi_thread")]
async fn validating_resolver_secure_insecure_bogus() {
    let dir = tmpdir("dnssec");
    let port = free_port();
    let (_, root_key) = keygen(&kdir(&dir, "."), ".");
    let (zz_ds, _) = keygen(&kdir(&dir, "zz."), "zz.");
    let (ex_ds, _) = keygen(&kdir(&dir, "example.zz."), "example.zz.");
    // bogus.zz: the parent publishes a DS for a key the child does not use
    let (bogus_ds, _) = keygen(&dir.join("unused"), "bogus.zz.");
    let _ = keygen(&kdir(&dir, "bogus.zz."), "bogus.zz.");
    let (n3_ds, _) = keygen(&kdir(&dir, "n3.zz."), "n3.zz.");

    let root = server(&dir, "root", "127.0.0.2", port, &[(".", format!(
        "$TTL 3600\n@ IN SOA a.root. hm.root. 1 3600 600 86400 300\n@ IN NS a.root.\na.root. IN A 127.0.0.2\nzz. IN NS ns.zz.\nns.zz. IN A 127.0.0.3\n{zz_ds}\n"), true)]).await;
    let tld = server(&dir, "tld", "127.0.0.3", port, &[("zz.", format!(
        "$TTL 3600\n@ IN SOA ns hm 1 3600 600 86400 300\n@ IN NS ns\nns IN A 127.0.0.3\nexample IN NS ns1.example\nns1.example IN A 127.0.0.4\n{ex_ds}\ninsecure IN NS ns1.example\nbogus IN NS ns1.example\n{bogus_ds}\nn3 IN NS ns1.example\n{n3_ds}\n"), true)]).await;
    let auth = server(&dir, "auth", "127.0.0.4", port, &[
        ("example.zz.", "$TTL 300\n@ IN SOA ns1 hm 1 3600 600 86400 120\n@ IN NS ns1\nns1 IN A 127.0.0.4\nwww IN A 192.0.2.1\n*.w IN A 192.0.2.7\nalias IN CNAME www\nold IN DNAME new\nwww.new IN A 192.0.2.9\n".into(), true),
        ("insecure.zz.", "$TTL 300\n@ IN SOA ns1.example.zz. hm 1 3600 600 86400 120\n@ IN NS ns1.example.zz.\nwww IN A 192.0.2.2\n".into(), false),
        ("n3.zz.", "$TTL 300\n@ IN SOA ns1.example.zz. hm 1 3600 600 86400 120\n@ IN NS ns1.example.zz.\nwww IN A 192.0.2.4\nmail IN A 192.0.2.5\nold IN DNAME www.n3.zz.\n".into(), true),
        ("bogus.zz.", "$TTL 300\n@ IN SOA ns1.example.zz. hm 1 3600 600 86400 120\n@ IN NS ns1.example.zz.\nwww IN A 192.0.2.3\n".into(), true),
    ]).await;

    // authoritative side: signed answers and NSEC proofs with DO=1
    let do_opts = QueryOptions { dnssec_ok: true, recursion_desired: false, ..Default::default() };
    let m = q_opts(auth.bound.dns[0], "www.example.zz.", RecordType::A, do_opts.clone()).await;
    assert!(m.answers.iter().any(|r| r.record_type() == RecordType::RRSIG));
    let m = q_opts(auth.bound.dns[0], "nope.example.zz.", RecordType::A, do_opts.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert!(m.authorities.iter().any(|r| r.record_type() == RecordType::NSEC));
    let m = q(auth.bound.dns[0], "www.example.zz.", RecordType::A).await;
    assert!(m.answers.iter().all(|r| r.record_type() != RecordType::RRSIG), "no RRSIG without DO");

    // validating resolver anchored at the fixture root key
    let rdir = tmpdir("validator");
    write(&rdir, "root.hints", ". 3600000 NS a.root.\na.root. 3600000 A 127.0.0.2\n");
    write(&rdir, "anchors", &format!("{root_key}\n"));
    let yaml = format!(
        r#"
server: {{ listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
recursion: {{ enabled: true, root_hints: root.hints, trust_anchors: anchors, dnssec_validation: true, allowed_clients: ["127.0.0.1/32"], authority_port: {port}, query_timeout: 800ms }}
resolution: {{ default: recursive }}
"#
    );
    let r = start(&rdir, &yaml).await;
    let s = r.bound.dns[0];
    let ad = QueryOptions { dnssec_ok: true, ..Default::default() };

    let m = q_opts(s, "www.example.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{m:?}");
    assert!(m.metadata.authentic_data, "secure answer must have AD");
    assert_eq!(answers(&m).iter().filter(|a| a.starts_with("A ")).count(), 1);

    let m = q_opts(s, "alias.example.zz.", RecordType::A, ad.clone()).await;
    assert!(m.metadata.authentic_data, "secure CNAME chain");

    // DNAME (RFC 6672): the synthesised CNAME is unsigned but follows from the signed DNAME
    let m = q_opts(s, "www.old.example.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(answers(&m).iter().filter(|a| a.starts_with("A ")).cloned().collect::<Vec<_>>(), vec!["A 192.0.2.9"], "{m:?}");
    assert!(m.metadata.authentic_data, "secure DNAME redirection");
    let m = q_opts(s, "nope.example.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert!(m.metadata.authentic_data, "validated NXDOMAIN");
    // DNAME chains ending in a negative answer: the proof is for the target, not the qname
    let m = q_opts(s, "nope.old.example.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain, "{m:?}");
    assert!(m.metadata.authentic_data, "DNAME -> NXDOMAIN (NSEC) is secure");
    let m = q_opts(s, "www.old.example.zz.", RecordType::MX, ad.clone()).await;
    assert_eq!((m.metadata.response_code, m.answers.iter().any(|r| r.record_type() == RecordType::MX)), (ResponseCode::NoError, false));
    assert!(m.metadata.authentic_data, "DNAME -> NODATA (NSEC) is secure");
    // RFC 8198: other names in the same NSEC spans are answered from the cached proofs,
    // without a query to the authoritative servers
    let res = r.shared.rt().resolver.clone().unwrap();
    // The first name falls into a gap that has not been seen yet: it is
    // resolved (and its validated NSEC proof learned) the normal way.
    let m = q_opts(s, "nz.example.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    let sent = res.queries_sent.load(Ordering::Relaxed);
    for name in ["nzz.example.zz.", "nza.example.zz.", "nzb.example.zz."] {
        let m = q_opts(s, name, RecordType::A, ad.clone()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain, "{name}");
        assert!(m.metadata.authentic_data, "{name}: synthesised answer is secure");
        assert!(m.authorities.iter().any(|r| r.record_type() == RecordType::NSEC), "{name}: proof included");
    }
    assert_eq!(res.queries_sent.load(Ordering::Relaxed), sent, "no upstream queries");
    assert!(res.aggressive.answers.load(Ordering::Relaxed) >= 3);

    // the same with an NSEC3 zone: after one learning query, the proof records cached
    // for the zone answer further random names whose hashes fall into known spans
    let m = q_opts(s, "www.n3.zz.", RecordType::A, ad.clone()).await;
    assert!(m.metadata.authentic_data, "NSEC3 zone is secure");
    let m = q_opts(s, "x.old.n3.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain, "{m:?}");
    assert!(m.metadata.authentic_data, "DNAME -> NXDOMAIN (NSEC3) is secure");
    let mut synthesised = 0;
    for i in 0..40 {
        let name = format!("rnd{i}.n3.zz.");
        let before = res.queries_sent.load(Ordering::Relaxed);
        let m = q_opts(s, &name, RecordType::A, ad.clone()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain, "{name}");
        assert!(m.metadata.authentic_data, "{name}: secure");
        let n3 = m.authorities.iter().filter(|r| r.record_type() == RecordType::NSEC3).count();
        assert!((1..=3).contains(&n3), "{name}: minimal NSEC3 proof, got {n3}");
        if res.queries_sent.load(Ordering::Relaxed) == before {
            synthesised += 1;
        }
    }
    // a 4-name zone has 4 NSEC3 spans: after a few misses every name is synthesised
    assert!(synthesised >= 30, "NSEC3 aggressive answers: {synthesised}/40");

    let m = q_opts(s, "www.example.zz.", RecordType::MX, ad.clone()).await;
    assert_eq!((m.metadata.response_code, m.answers.len()), (ResponseCode::NoError, 0));
    assert!(m.metadata.authentic_data, "validated NODATA");

    let m = q_opts(s, "x.w.example.zz.", RecordType::A, ad.clone()).await;
    assert!(m.metadata.authentic_data, "validated wildcard expansion");

    let m = q_opts(s, "www.insecure.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(!m.metadata.authentic_data, "provably insecure delegation: no AD");
    assert_eq!(answers(&m), vec!["A 192.0.2.2"]);

    let m = q_opts(s, "www.bogus.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "bogus data is not returned");
    assert!(m.answers.is_empty());
    let cd = QueryOptions { dnssec_ok: true, checking_disabled: true, ..Default::default() };
    let m = q_opts(s, "www.bogus.zz.", RecordType::A, cd).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError, "CD=1 returns unvalidated data");
    assert!(!m.metadata.authentic_data);

    // a negative trust anchor (RFC 7646): the domain counts as unsigned, others do not
    let with_nta = |list: &str, until: Option<u64>| {
        let text = yaml.replace("dnssec_validation: true", &format!("dnssec_validation: true{list}"));
        let mut cfg = dns_config::Config::from_str_any(&text, "nta").unwrap();
        cfg.server.base_dir = Some(rdir.clone());
        cfg.recursion.api_negative_trust_anchors.extend(until.map(|u| dns_config::NegativeTrustAnchor {
            domain: "Bogus.ZZ".into(),
            until: Some(u),
            reason: None,
            created: 0,
        }));
        cfg
    };
    r.reload_with(with_nta(", negative_trust_anchors: [bogus.zz]", None)).unwrap();
    for _ in 0..2 {
        let m = q_opts(s, "www.bogus.zz.", RecordType::A, ad.clone()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{m:?}");
        assert!(!m.metadata.authentic_data && !m.answers.is_empty());
        let m = q_opts(s, "nope.bogus.zz.", RecordType::A, ad.clone()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain, "negative answers too");
    }
    assert!(q_opts(s, "www.example.zz.", RecordType::A, ad.clone()).await.metadata.authentic_data);
    // gone: what was answered without checking must not live on in a cache
    r.reload_with(with_nta("", None)).unwrap();
    assert_eq!(q_opts(s, "www.bogus.zz.", RecordType::A, ad.clone()).await.metadata.response_code, ResponseCode::ServFail);
    // one with an end, which comes without anybody doing anything
    r.reload_with(with_nta("", Some(dns_core::tsig::now() + 3))).unwrap();
    assert_eq!(q_opts(s, "www.bogus.zz.", RecordType::A, ad.clone()).await.metadata.response_code, ResponseCode::NoError);
    eventually("the end of the negative trust anchor", || async {
        q_opts(s, "www.bogus.zz.", RecordType::A, ad.clone()).await.metadata.response_code == ResponseCode::ServFail
    })
    .await;

    // clients without DO still get validated (AD only when requested)
    let m = q(s, "www.example.zz.", RecordType::A).await;
    assert!(m.answers.iter().all(|r| r.record_type() != RecordType::RRSIG));
    assert!(r.shared.metrics.dnssec_bogus.load(std::sync::atomic::Ordering::Relaxed) >= 1);

    for h in [r, root, tld, auth] {
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_zone_changes_are_resigned_and_persisted() {
    let dir = tmpdir("sign-persist");
    keygen(&kdir(&dir, "example.com."), "example.com.");
    let port = free_port();
    let zone = "$TTL 300\n@ IN SOA ns hm 10 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.1\n".to_string();
    let h = server(&dir, "p", "127.0.0.2", port, &[("example.com.", zone.clone(), true)]).await;
    let e = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    let s1 = e.current().unwrap().serial();
    assert_eq!(s1, 10);
    let rec = dns_core::proto::rr::Record::from_rdata(
        n("new.example.com."),
        300,
        dns_core::proto::rr::RData::A(dns_core::proto::rr::rdata::A::new(192, 0, 2, 9)),
    );
    let s2 = e.modify(&[], &[rec]).unwrap();
    assert!(dns_core::serial::is_newer(s2, s1));
    let z = e.current().unwrap();
    assert!(z.all_records().iter().any(|r| r.name == n("new.example.com.") && r.record_type() == RecordType::RRSIG));
    assert!(z.all_records().iter().any(|r| r.name == n("new.example.com.") && r.record_type() == RecordType::NSEC));
    // the source file stays unsigned
    let src = std::fs::read_to_string(dir.join("p").join("example.com.zone")).unwrap();
    assert!(!src.contains("RRSIG") && src.contains("192.0.2.9"));
    let sigs_before: Vec<String> =
        z.all_records().iter().filter(|r| r.record_type() == RecordType::RRSIG).map(|r| r.data.to_string()).collect();
    h.shutdown().await;
    // restart: the persisted signed zone is reused (same serial, same signatures),
    // so secondaries never see different signatures under an unchanged serial.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let yaml = std::fs::read_to_string(dir.join("p").join("config.yaml")).unwrap();
    let h2 = start(&dir.join("p"), &yaml).await;
    let z2 = h2.shared.rt().zones.get(&n("example.com.")).unwrap().current().unwrap();
    assert_eq!(z2.serial(), s2);
    let sigs_after: Vec<String> =
        z2.all_records().iter().filter(|r| r.record_type() == RecordType::RRSIG).map(|r| r.data.to_string()).collect();
    assert_eq!(sigs_before, sigs_after);
    // DS for the parent is available
    assert_eq!(h2.shared.rt().zones.get(&n("example.com.")).unwrap().ds_records().len(), 1);
    h2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_dnssec_cache_write_failure_keeps_source_and_live_zone() {
    let dir = tmpdir("audit-dnssec-commit");
    keygen(&kdir(&dir, "example.com."), "example.com.");
    let zone = "$TTL 300\n@ IN SOA ns hm 10 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n".to_string();
    let h = server(&dir, "p", "127.0.0.2", free_port(), &[("example.com.", zone, true)]).await;
    let entry = h.shared.rt().zones.get(&n("example.com.")).unwrap();
    let old_serial = entry.current().unwrap().serial();
    let src = dir.join("p/example.com.zone");
    let old_source = std::fs::read_to_string(&src).unwrap();
    let signed = dir.join("p/data/zones/signed/example.com.zone");
    assert!(signed.is_file());
    std::fs::remove_file(&signed).unwrap();
    std::fs::create_dir(&signed).unwrap();
    let rec = dns_core::proto::rr::Record::from_rdata(
        n("blocked.example.com."),
        300,
        dns_core::proto::rr::RData::A(dns_core::proto::rr::rdata::A::new(192, 0, 2, 55)),
    );
    let err = entry.modify_if_serial(old_serial, &[], &[rec]).unwrap_err();
    assert!(err.contains("persist DNSSEC"), "unexpected error: {err}");
    assert_eq!(entry.current().unwrap().serial(), old_serial);
    assert_eq!(std::fs::read_to_string(&src).unwrap(), old_source, "failed signed-cache write must not change source");
    std::fs::remove_dir(&signed).unwrap();
    h.shutdown().await;
}

/// Forged data must stay bogus whatever signer, SOA owner or old proof the forger attaches,
/// and names below a delegation must not be denied with the parent's proofs.
#[tokio::test(flavor = "multi_thread")]
async fn forged_signers_and_parent_proofs_do_not_bypass_validation() {
    use dns_core::answer::{Answer, Security, Source};
    use dns_core::proto::rr::{RData, Record, rdata::A};

    let dir = tmpdir("forged");
    let port = free_port();
    let (_, root_key) = keygen(&kdir(&dir, "."), ".");
    let (zz_ds, _) = keygen(&kdir(&dir, "zz."), "zz.");
    let (ex_ds, _) = keygen(&kdir(&dir, "example.zz."), "example.zz.");
    let (opt_ds, _) = keygen(&kdir(&dir, "opt.zz."), "opt.zz.");
    let (sub_ds, _) = keygen(&kdir(&dir, "signed.opt.zz."), "signed.opt.zz.");
    let root = server(&dir, "root", "127.0.0.2", port, &[(".", format!(
        "$TTL 3600\n@ IN SOA a.root. hm.root. 1 3600 600 86400 300\n@ IN NS a.root.\na.root. IN A 127.0.0.2\nzz. IN NS ns.zz.\nns.zz. IN A 127.0.0.3\n{zz_ds}\n"), true)]).await;
    let tld = server(&dir, "tld", "127.0.0.3", port, &[("zz.", format!(
        "$TTL 3600\n@ IN SOA ns hm 1 3600 600 86400 300\n@ IN NS ns\nns IN A 127.0.0.3\nauth IN A 127.0.0.4\nexample IN NS auth\n{ex_ds}\ninsecure IN NS auth\nopt IN NS auth\n{opt_ds}\n"), true)]).await;
    let auth = server(&dir, "auth", "127.0.0.4", port, &[
        ("example.zz.", "$TTL 300\n@ IN SOA auth.zz. hm 1 3600 600 86400 120\n@ IN NS auth.zz.\nwww IN A 192.0.2.1\nalias IN CNAME www\n*.w IN CNAME www.insecure.zz.\n*.v IN A 192.0.2.8\na.ent IN A 192.0.2.3\n".into(), true),
        ("insecure.zz.", "$TTL 300\n@ IN SOA auth.zz. hm 1 3600 600 86400 120\n@ IN NS auth.zz.\nwww IN A 192.0.2.2\nalias IN CNAME www.example.zz.\n".into(), false),
        ("opt.zz.", format!("$TTL 300\n@ IN SOA auth.zz. hm 1 3600 600 86400 120\n@ IN NS auth.zz.\nwww IN A 192.0.2.4\n*.v IN A 192.0.2.8\nplain IN NS auth.zz.\nsigned IN NS auth.zz.\n{sub_ds}\n"), true),
        ("signed.opt.zz.", "$TTL 300\n@ IN SOA auth.zz. hm 1 3600 600 86400 120\n@ IN NS auth.zz.\nwww IN A 192.0.2.5\n".into(), true),
        ("plain.opt.zz.", "$TTL 300\n@ IN SOA auth.zz. hm 1 3600 600 86400 120\n@ IN NS auth.zz.\nwww IN A 192.0.2.6\n".into(), false),
    ]).await;

    let rdir = tmpdir("forged-res");
    write(&rdir, "root.hints", ". 3600000 NS a.root.\na.root. 3600000 A 127.0.0.2\n");
    write(&rdir, "anchors", &format!("{root_key}\n"));
    let yaml = format!(
        r#"
server: {{ listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ enabled: false }}
rate_limit: {{ enabled: false }}
recursion: {{ enabled: true, root_hints: root.hints, trust_anchors: anchors, dnssec_validation: true, allowed_clients: ["127.0.0.1/32"], authority_port: {port}, query_timeout: 800ms }}
resolution: {{ default: recursive }}
"#
    );
    let r = start(&rdir, &yaml).await;
    let s = r.bound.dns[0];
    let res = r.shared.rt().resolver.clone().unwrap();
    let ad = QueryOptions { dnssec_ok: true, ..Default::default() };
    let mut wrong: Vec<String> = Vec::new();

    // names under a delegation whose parent proofs are already cached
    let m = q_opts(s, "nothing.zz.", RecordType::A, ad.clone()).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    for i in 0..12 {
        let _ = q_opts(s, &format!("f{i}.zz."), RecordType::A, ad.clone()).await;
        let _ = q_opts(s, &format!("example{i}.zz."), RecordType::A, ad.clone()).await;
    }
    // honest answers: (name, type, rcode, AD)
    for (name, t, rc, secure) in [
        ("www.example.zz.", RecordType::A, ResponseCode::NoError, true),
        ("alias.example.zz.", RecordType::CNAME, ResponseCode::NoError, true),
        ("x.w.example.zz.", RecordType::A, ResponseCode::NoError, false),
        ("x.w.example.zz.", RecordType::CNAME, ResponseCode::NoError, true),
        ("x.v.example.zz.", RecordType::MX, ResponseCode::NoError, true),
        ("x.v.opt.zz.", RecordType::MX, ResponseCode::NoError, false),
        ("ent.example.zz.", RecordType::A, ResponseCode::NoError, true),
        ("www.insecure.zz.", RecordType::A, ResponseCode::NoError, false),
        ("alias.insecure.zz.", RecordType::A, ResponseCode::NoError, false),
        ("no.insecure.zz.", RecordType::A, ResponseCode::NXDomain, false),
        ("www.opt.zz.", RecordType::A, ResponseCode::NoError, true),
        ("www.signed.opt.zz.", RecordType::A, ResponseCode::NoError, true),
        ("www.plain.opt.zz.", RecordType::A, ResponseCode::NoError, false),
        ("example.zz.", RecordType::DS, ResponseCode::NoError, true),
        ("insecure.zz.", RecordType::DS, ResponseCode::NoError, true),
        ("www.example.zz.", RecordType::DS, ResponseCode::NoError, true),
        ("example.zz.", RecordType::ANY, ResponseCode::NoError, true),
    ] {
        let m = q_opts(s, name, t, ad.clone()).await;
        if (m.metadata.response_code, m.metadata.authentic_data) != (rc, secure) {
            wrong.push(format!("honest {name} {t}: {} ad={}", m.metadata.response_code, m.metadata.authentic_data));
        }
    }

    // forged answers
    let addr = |name: &str| Record::from_rdata(n(name), 300, RData::A(A::new(203, 0, 113, 66)));
    let raw = QueryOptions { dnssec_ok: true, recursion_desired: false, ..Default::default() };
    let sigs = |m: &dns_core::proto::op::Message| -> Vec<Record> {
        m.answers.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect()
    };
    let honest = q_opts(auth.bound.dns[0], "www.example.zz.", RecordType::A, raw.clone()).await;
    // the genuine RRSIG with another signer name, as a forger would write it
    let resigned = |signer: &str, owner: &str| -> Vec<Record> {
        use dns_core::proto::dnssec::rdata::{DNSSECRData, RRSIG};
        sigs(&honest)
            .into_iter()
            .map(|mut r| {
                if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data {
                    let mut input = sig.input().clone();
                    input.signer_name = n(signer);
                    r.data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig.sig().to_vec())));
                }
                r.name = n(owner);
                r
            })
            .collect()
    };
    let ins_soa = q_opts(auth.bound.dns[0], "insecure.zz.", RecordType::SOA, raw.clone()).await.answers;
    let mut forged: Vec<(String, &str, Answer)> = Vec::new();
    let mut add = |what: &str, qname: &'static str, rc: ResponseCode, answers: Vec<Record>, authority: Vec<Record>| {
        let mut a = Answer::new(rc, Source::Recursive);
        a.answers = answers;
        a.authority = authority;
        forged.push((what.to_string(), qname, a));
    };
    let ok = ResponseCode::NoError;
    add("unsigned", "www.example.zz.", ok, vec![addr("www.example.zz.")], vec![]);
    for signer in ["insecure.zz.", "www.example.zz.", "zz.", "example.zz.", "nowhere.zz."] {
        let mut v = vec![addr("www.example.zz.")];
        v.extend(resigned(signer, "www.example.zz."));
        add(&format!("signer {signer}"), "www.example.zz.", ok, v, vec![]);
    }
    let mut v = vec![addr("www.example.zz.")];
    v.extend(resigned("insecure.zz.", "www.insecure.zz."));
    add("signature of another owner", "www.example.zz.", ok, v, vec![]);
    add("signed zone below opt-out", "www.signed.opt.zz.", ok, vec![addr("www.signed.opt.zz.")], vec![]);
    add("SOA of an insecure zone", "www.example.zz.", ResponseCode::NXDomain, vec![], ins_soa.clone());
    add("NODATA with SOA of an insecure zone", "www.example.zz.", ok, vec![], ins_soa);
    add("no proof at all", "www.example.zz.", ResponseCode::NXDomain, vec![], vec![]);
    for (what, qname, a) in &forged {
        let (sec, note) = res.validate(&n(qname), RecordType::A, a).await;
        if sec != Security::Bogus {
            wrong.push(format!("forged ({what}) {qname}: {sec:?} {note:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for h in [r, root, tld, auth] {
        h.shutdown().await;
    }
}
