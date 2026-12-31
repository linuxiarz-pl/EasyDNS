//! REST API: record data, batches, zone history and the extended statistics.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

struct Api {
    addr: SocketAddr,
    dir: PathBuf,
    server: Arc<dns_server::ServerHandle>,
}

fn http(addr: SocketAddr, method: &str, path: &str, body: Option<Value>, if_match: Option<String>) -> (u16, Value) {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let cond = if_match.map(|v| format!("If-Match: \"{v}\"\r\n")).unwrap_or_default();
    write!(
        s,
        "{method} /api/v1{path} HTTP/1.0\r\nHost: x\r\nAuthorization: Bearer admin-secret\r\n{cond}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.split_whitespace().nth(1).unwrap().parse().unwrap(), serde_json::from_str(body).unwrap_or(Value::Null))
}

impl Api {
    async fn start(tag: &str, extra: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("easydns-api-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("z.zone"),
            "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.1\nold IN A 192.0.2.2\n",
        )
        .unwrap();
        std::fs::write(dir.join("admin.token"), "admin-secret").unwrap();
        let yaml = format!(
            "server: {{ listen: [\"127.0.0.1:0\"], data_dir: data }}\napi: {{ listen: \"127.0.0.1:0\", tokens: [ {{ name: admin, role: admin, token: \"file:admin.token\" }} ] }}\nzones: [ {{ name: example.test, type: primary, file: z.zone, serial_strategy: increment{extra} }} ]\n"
        );
        let path = dir.join("config.yaml");
        std::fs::write(&path, yaml).unwrap();
        let cfg = dns_config::Config::load(&path).unwrap();
        let auth = dns_api::Auth::from_config(&cfg).unwrap();
        let server = Arc::new(dns_server::Server::start(cfg.clone(), Some(path), Default::default()).await.unwrap());
        let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
        let addr = dns_api::serve_api(st, cfg.api.listen, server.shutdown_signal()).await.unwrap();
        Self { addr, dir, server }
    }

    async fn call(&self, method: &'static str, path: &str, body: Option<Value>, if_match: Option<u64>) -> (u16, Value) {
        let (addr, path) = (self.addr, path.to_string());
        tokio::task::spawn_blocking(move || http(addr, method, &path, body, if_match.map(|v| v.to_string()))).await.unwrap()
    }

    async fn records(&self) -> Vec<(String, String, String)> {
        let (s, v) = self.call("GET", "/zones/example.test/records?per_page=1000", None, None).await;
        assert_eq!(s, 200, "{v}");
        let f = |r: &Value, k: &str| r[k].as_str().unwrap().to_string();
        let mut out: Vec<_> = v["items"].as_array().unwrap().iter().map(|r| (f(r, "name"), f(r, "type"), f(r, "data"))).collect();
        out.sort();
        out
    }

    async fn id(&self, name: &str) -> String {
        let (_, v) = self.call("GET", "/zones/example.test/records?per_page=1000", None, None).await;
        v["items"].as_array().unwrap().iter().find(|r| r["name"] == name && r["type"] == "A").unwrap()["id"].as_str().unwrap().to_string()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_text_from_the_api_cannot_read_server_files() {
    let a = Api::start("include", "").await;
    let secret = a.dir.join("secret.txt");
    std::fs::write(&secret, "leak IN TXT \"top-secret\"\n").unwrap();
    for directive in ["$INCLUDE", "$include", "  $INCLUDE"] {
        let text =
            format!("$TTL 60\n@ IN SOA ns hm 9 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n{directive} {}\n", secret.display());
        let (s, v) = a.call("PUT", "/zones/example.test", Some(json!({ "zone_file": text })), None).await;
        assert_eq!(s, 422, "{directive}: {v}");
        assert!(!v.to_string().contains("top-secret"), "{v}");
        let (s, v) = a.call("POST", "/zones", Some(json!({ "name": "new.test", "zone_file": text })), None).await;
        assert_eq!(s, 422, "{directive}: {v}");
    }
    assert!(!a.records().await.iter().any(|(n, _, _)| n.starts_with("leak")));
}

#[tokio::test(flavor = "multi_thread")]
async fn relative_names_in_record_data_belong_to_the_zone() {
    let a = Api::start("relative", "").await;
    for (name, t, data, want) in [
        ("@", "MX", "10 mail", "10 mail.example.test."),
        ("sub", "NS", "ns1.other", "ns1.other.example.test."),
        ("_sip._tcp", "SRV", "1 2 5060 sip", "1 2 5060 sip.example.test."),
        ("ptr", "PTR", "host", "host.example.test."),
        ("alias", "CNAME", "www", "www.example.test."),
        ("ext", "CNAME", "www.other.test.", "www.other.test."),
        ("svc", "HTTPS", "1 web alpn=h2", "web.example.test."),
    ] {
        let (s, v) =
            a.call("POST", "/zones/example.test/records", Some(json!({ "name": name, "type": t, "ttl": 60, "data": data })), None).await;
        assert_eq!(s, 201, "{name} {t}: {v}");
        assert!(v["records"][0]["data"].as_str().unwrap().contains(want), "{name} {t}: {v}");
    }
    // what is in memory is what a restart reads back
    let before = a.records().await;
    let text = std::fs::read_to_string(a.dir.join("z.zone")).unwrap();
    let origin = dns_core::names::parse_name("example.test").unwrap();
    let mut disk: Vec<_> = dns_core::zonefile::parse_str(&text, &origin, None)
        .unwrap()
        .iter()
        .map(|r| (r.name.to_string(), r.record_type().to_string(), dns_core::zonefile::rdata_text(r)))
        .collect();
    disk.sort();
    assert_eq!(before, disk);
}

#[tokio::test(flavor = "multi_thread")]
async fn text_records_survive_being_read_and_saved() {
    let a = Api::start("txt", "").await;
    let long = "k".repeat(300);
    for (name, data, want) in [
        ("spf", "v=spf1 mx -all".to_string(), "\"v=spf1 mx -all\"".to_string()),
        ("two", "\"a b\" \"c d\"".into(), "\"a b\" \"c d\"".into()),
        ("esc", r#""say \"hi\" \\ ;""#.into(), r#""say \"hi\" \\ ;""#.into()),
        ("semi", "v=DKIM1; p=abc".into(), "\"v=DKIM1; p=abc\"".into()),
        ("back", r"a\b".into(), r#""a\\b""#.into()),
        ("long", long.clone(), format!("\"{}\" \"{}\"", &long[..255], &long[255..])),
    ] {
        let body = |d: &str| Some(json!({ "name": name, "type": "TXT", "ttl": 60, "data": d }));
        let (s, v) = a.call("POST", "/zones/example.test/records", body(&data), None).await;
        assert_eq!((s, v["records"][0]["data"].as_str()), (201, Some(&want[..])), "{name}: {v}");
        // what an editor does: read, change the TTL, save
        let id = v["records"][0]["id"].as_str().unwrap().to_string();
        let edited = json!({ "name": name, "type": "TXT", "ttl": 90, "data": want });
        let (s, v) = a.call("PUT", &format!("/zones/example.test/records/{id}"), Some(edited), None).await;
        assert_eq!((s, v["records"][0]["data"].as_str()), (200, Some(&want[..])), "{name}: {v}");
    }
    for bad in ["\"a\"\n$INCLUDE /etc/passwd", "\"a\"\nx IN A 192.0.2.1", "\"unfinished"] {
        let (s, v) = a
            .call("POST", "/zones/example.test/records", Some(json!({ "name": "bad", "type": "TXT", "ttl": 60, "data": bad })), None)
            .await;
        assert_eq!(s, 400, "{bad}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_is_one_change_or_none() {
    let a = Api::start("batch", "").await;
    let (www, old) = (a.id("www.example.test.").await, a.id("old.example.test.").await);
    let before = a.records().await;
    let path = "/zones/example.test/records/batch";
    // one wrong change refuses all of them, and says which
    for (bad, code) in [
        (json!({ "op": "add", "name": "x", "type": "A", "ttl": 60, "data": "nonsense" }), 400),
        (json!({ "op": "add", "name": "x.other.", "type": "A", "ttl": 60, "data": "192.0.2.9" }), 400),
        (json!({ "op": "delete", "id": "ffffffffffffffff" }), 404),
        (json!({ "op": "delete", "id": old }), 404),
        (json!({ "op": "add", "name": "www", "type": "CNAME", "ttl": 60, "data": "ns" }), 422),
    ] {
        let (s, v) = a.call("POST", path, Some(json!({ "changes": [ { "op": "delete", "id": old }, bad ] })), None).await;
        assert_eq!(s, code, "{bad}: {v}");
        if code != 422 {
            assert!(v.to_string().contains("change 2"), "{v}");
        }
        assert_eq!(a.records().await, before);
    }
    assert_eq!(a.call("POST", path, Some(json!({ "changes": [] })), None).await.0, 400);
    let good = json!({ "changes": [
        { "op": "delete", "id": old },
        { "op": "update", "id": www, "name": "www", "type": "A", "ttl": 90, "data": "192.0.2.7" },
        { "op": "add", "name": "mail", "type": "A", "ttl": 60, "data": "192.0.2.8" },
        { "op": "add", "name": "@", "type": "MX", "ttl": 60, "data": "10 mail" } ] });
    let (s, v) = a.call("POST", path, Some(good.clone()), Some(77)).await;
    assert_eq!(s, 412, "{v}");
    let (s, v) = a.call("POST", path, Some(good), Some(1)).await;
    assert!(s == 200 || s == 201, "{s} {v}");
    assert_eq!(v["serial"], 2, "one serial for the whole batch: {v}");
    let now = a.records().await;
    assert!(now.iter().any(|(n, _, d)| n == "www.example.test." && d == "192.0.2.7"));
    assert!(!now.iter().any(|(n, _, _)| n == "old.example.test."));
    assert!(now.iter().any(|(_, t, d)| t == "MX" && d == "10 mail.example.test."));
}

async fn history_and_restore(tag: &str, extra: &str) {
    let a = Api::start(tag, extra).await;
    let (_, z) = a.call("GET", "/zones/example.test", None, None).await;
    let first = z["serial"].as_u64().unwrap();
    let original = plain(a.records().await);
    let ds = "12345 13 2 0F0E0D0C0B0A090807060504030201000F0E0D0C0B0A09080706050403020100";
    for body in [
        json!({ "name": "one", "type": "A", "ttl": 60, "data": "192.0.2.51" }),
        json!({ "name": "child", "type": "NS", "ttl": 60, "data": "ns" }),
        json!({ "name": "child", "type": "DS", "ttl": 60, "data": ds }),
    ] {
        let (s, v) = a.call("POST", "/zones/example.test/records", Some(body), None).await;
        assert_eq!(s, 201, "{v}");
    }
    let with_ds = plain(a.records().await);
    let id = a.id("www.example.test.").await;
    let ttl = json!({ "name": "www", "type": "A", "ttl": 999, "data": "192.0.2.1" });
    assert_eq!(a.call("PUT", &format!("/zones/example.test/records/{id}"), Some(ttl), None).await.0, 200);
    let (s, h) = a.call("GET", "/zones/example.test/history", None, None).await;
    assert_eq!(s, 200, "{h}");
    let items = h["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "{h}");
    assert_eq!(items[3]["added"][0]["data"], "192.0.2.51");
    assert_eq!(items[1]["added"][0]["type"], "DS", "a DS is the operator's record: {h}");
    assert_eq!((items[0]["removed"][0]["ttl"].as_u64(), items[0]["added"][0]["ttl"].as_u64()), (Some(60), Some(999)));
    assert!(items[0]["time_unix"].as_u64().unwrap() > 1_700_000_000);
    let before_ttl = items[0]["from_serial"].as_u64().unwrap();
    let latest = items[0]["serial"].as_u64().unwrap();
    // back over the TTL change only, then back to the beginning
    let restore = |serial: u64| json!({ "serial": serial });
    let (s, v) = a.call("POST", "/zones/example.test/restore", Some(restore(before_ttl)), Some(latest + 5)).await;
    assert_eq!(s, 412, "{v}");
    let (s, v) = a.call("POST", "/zones/example.test/restore", Some(restore(before_ttl)), None).await;
    assert!(s == 200 || s == 201, "{s} {v}");
    assert!(v["serial"].as_u64().unwrap() > latest);
    assert_eq!(plain(a.records().await), with_ds);
    let (s, v) = a.call("POST", "/zones/example.test/restore", Some(restore(first)), None).await;
    assert!(s == 200 || s == 201, "{s} {v}");
    assert_eq!(plain(a.records().await), original);
    assert_eq!(a.call("POST", "/zones/example.test/restore", Some(restore(4242)), None).await.0, 404);
}

fn plain(v: Vec<(String, String, String)>) -> Vec<(String, String, String)> {
    let generated = ["SOA", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY"];
    v.into_iter().filter(|(_, t, _)| !generated.contains(&t.as_str())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn history_and_restore_of_a_plain_zone() {
    history_and_restore("history", "").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn history_and_restore_of_a_signed_zone() {
    history_and_restore("history-signed", ", dnssec: { }").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn statistics_name_types_transports_and_zones() {
    let a = Api::start("stats", "").await;
    let dns = a.server.bound.dns[0];
    let name = dns_core::names::parse_name("www.example.test").unwrap();
    for _ in 0..3 {
        // the first is computed, the others come from the encoded-answer cache
        dns_core::client::query(dns, &name, dns_core::proto::rr::RecordType::A, &Default::default()).await.unwrap();
    }
    let (_, v) = a.call("GET", "/stats", None, None).await;
    assert_eq!(
        (v["types"]["A"].as_u64(), v["transports"]["udp"].as_u64(), v["responses"]["noerror"].as_u64()),
        (Some(3), Some(3), Some(3)),
        "{v}"
    );
    for k in ["answer_cache", "response_rate_limit", "dnssec", "upstream", "transfers", "notify", "updates"] {
        assert!(v[k].is_object(), "{k}: {v}");
    }
    let (_, z) = a.call("GET", "/zones", None, None).await;
    assert_eq!(z["items"][0]["queries"], 3, "{z}");
    a.server.reload().unwrap();
    let (_, z) = a.call("GET", "/zones", None, None).await;
    assert_eq!(z["items"][0]["queries"], 3, "kept across a reload: {z}");
    assert_eq!(a.call("GET", "/query?name=www.example.test&type=NOPE", None, None).await.0, 400);
    assert_eq!(a.call("GET", "/zones?page=18446744073709551615&per_page=1000", None, None).await.0, 200);
}

/// A server with two zones that share an address.
async fn two_zones(tag: &str) -> Api {
    let a = Api::start(tag, "").await;
    let text = "$TTL 60\n@ IN SOA ns hm 7 3600 600 86400 60\n@ IN NS ns.example.test.\n@ IN MX 10 www.example.test.\n@ IN TXT \"v=spf1 ip4:192.0.2.1 -all\"\nweb IN A 192.0.2.1\nweb10 IN A 192.0.2.10\n";
    let (s, v) = a.call("POST", "/zones", Some(json!({ "name": "second.test", "zone_file": text })), None).await;
    assert_eq!(s, 201, "{v}");
    a
}

#[tokio::test(flavor = "multi_thread")]
async fn records_are_found_in_all_zones() {
    let a = two_zones("search").await;
    let (s, v) = a.call("GET", "/records/search?q=192.0.2.1", None, None).await;
    assert_eq!((s, v["total"].as_u64()), (200, Some(4)), "{v}");
    let zones: std::collections::BTreeSet<_> = v["items"].as_array().unwrap().iter().map(|r| r["zone"].as_str().unwrap()).collect();
    assert_eq!(zones.into_iter().collect::<Vec<_>>(), ["example.test.", "second.test."]);
    assert!(v["items"].as_array().unwrap().iter().all(|r| r["editable"] == true && r["id"].is_string()));
    let (_, v) = a.call("GET", "/records/search?q=WWW&type=mx&limit=1", None, None).await;
    assert_eq!((v["total"].as_u64(), v["items"][0]["type"].as_str()), (Some(1), Some("MX")), "{v}");
    for bad in ["/records/search?q=", "/records/search?q=a&type=nonsense"] {
        assert_eq!(a.call("GET", bad, None, None).await.0, 400, "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_is_replaced_everywhere() {
    let a = two_zones("replace").await;
    let body = |dry: bool, zones: Value| json!({ "from": "192.0.2.1", "to": "198.51.100.9", "dry_run": dry, "zones": zones });
    let before = a.records().await;
    let (s, v) = a.call("POST", "/records/replace", Some(body(true, Value::Null)), None).await;
    assert_eq!((s, v["records"].as_u64(), v["zones"].as_array().unwrap().len()), (200, Some(2), 2), "{v}");
    assert_eq!((v["other"].as_array().unwrap().len(), v["other"][0]["type"].as_str()), (1, Some("TXT")), "{v}");
    assert_eq!(a.records().await, before, "a preview must not change anything");

    // one zone changed since the preview: only the other one is written
    let zones = json!([{ "name": "example.test", "serial": 1 }, { "name": "second.test", "serial": 6 }]);
    let (_, v) = a.call("POST", "/records/replace", Some(body(false, zones)), None).await;
    assert_eq!((v["records"].as_u64(), v["failed"].as_u64()), (Some(1), Some(1)), "{v}");
    let find = |q: &'static str| a.call("GET", q, None, None);
    let (_, v) = find("/records/search?q=198.51.100.9").await;
    assert_eq!((v["total"].as_u64(), v["items"][0]["name"].as_str()), (Some(1), Some("www.example.test.")), "{v}");

    let (_, v) = a.call("POST", "/records/replace", Some(body(false, Value::Null)), None).await;
    assert_eq!((v["records"].as_u64(), v["zones"][0]["new_serial"].as_u64()), (Some(1), Some(8)), "{v}");
    let (_, v) = find("/records/search?q=192.0.2.10").await;
    assert_eq!(v["total"].as_u64(), Some(1), "a longer address must stay: {v}");

    let host = json!({ "from": "www.example.test", "to": "mail.example.test." });
    let (_, v) = a.call("POST", "/records/replace", Some(host), None).await;
    assert_eq!(v["zones"][0]["records"][0]["after"]["data"].as_str(), Some("10 mail.example.test."), "{v}");
    for (from, to) in [("192.0.2.1", "2001:db8::1"), ("192.0.2.1", "host.test"), ("192.0.2.1", "192.0.2.1"), ("A.test", "a.test."), ("", "a.test")] {
        let (s, v) = a.call("POST", "/records/replace", Some(json!({ "from": from, "to": to })), None).await;
        assert_eq!(s, 400, "{from} {to}: {v}");
    }
    let unknown = json!({ "from": "192.0.2.1", "to": "192.0.2.3", "zones": [{ "name": "none.test" }] });
    assert_eq!(a.call("POST", "/records/replace", Some(unknown), None).await.0, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_names_the_mistakes() {
    let a = Api::start("check", "").await;
    for (name, t, data) in [
        ("@", "MX", "10 mail"),
        ("gone", "CNAME", "nowhere"),
        ("alias", "CNAME", "www"),
        ("sub", "NS", "alias"),
        ("@", "TXT", "\"v=spf1 mx -all\""),
        ("@", "TXT", "\"v=spf1 -all\""),
    ] {
        let (s, v) = a.call("POST", "/zones/example.test/records", Some(json!({ "name": name, "type": t, "ttl": 60, "data": data })), None).await;
        assert_eq!(s, 201, "{v}");
    }
    let (s, v) = a.call("GET", "/zones/example.test/check", None, None).await;
    assert_eq!(s, 200, "{v}");
    let codes: Vec<_> = v["findings"].as_array().unwrap().iter().map(|f| f["code"].as_str().unwrap()).collect();
    for want in ["target-no-address", "target-missing", "target-is-cname", "spf-twice", "dmarc-missing", "caa-missing", "one-ns"] {
        assert!(codes.contains(&want), "{want} not in {v}");
    }
    assert!(!codes.contains(&"soa-retry") && v["errors"].as_u64() >= Some(3), "{v}");
    assert_eq!((v["nameservers"][0]["name"].as_str(), v["signed"].as_bool()), (Some("ns.example.test."), Some(false)));
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_can_be_paused_and_top_lists_are_kept() {
    let a = Api::start("pause", " } ]\nforward_zones: [ { domain: ads.example, upstreams: [\"127.0.0.1:9\"]").await;
    let (s, v) = a.call("POST", "/blocklists", Some(json!({ "rule": "ads.example" })), None).await;
    assert!(s < 300, "{v}");
    let asked = || async { a.call("GET", "/query?name=ads.example", None, None).await.1 };
    let blocked = || async { a.call("GET", "/stats", None, None).await.1["blocked"].as_u64().unwrap() };
    asked().await;
    asked().await; // from the answer cache
    let n = blocked().await;
    assert!(n >= 1);
    assert_eq!(a.call("POST", "/policies/pause", Some(json!({ "minutes": 0 })), None).await.0, 400);
    let (s, v) = a.call("POST", "/policies/pause", Some(json!({ "minutes": 5 })), None).await;
    assert_eq!(s, 200, "{v}");
    for path in ["/policies", "/status"] {
        assert!(a.call("GET", path, None, None).await.1["blocking"]["paused_until"].is_u64(), "{path}");
    }
    asked().await;
    assert_eq!(blocked().await, n, "still blocked during the pause");
    // a reload in the meantime does not end it
    assert_eq!(a.call("POST", "/config/reload", None, None).await.0, 200);
    assert!(a.server.shared.blocking_paused_until().is_some());
    assert_eq!(a.call("DELETE", "/policies/pause", None, None).await.0, 200);
    asked().await;
    assert_eq!(blocked().await, n + 1);

    let (s, v) = a.call("GET", "/stats/top?minutes=5&limit=5", None, None).await;
    assert_eq!((s, v["names"][0]["name"].as_str(), v["names"][0]["count"].as_u64()), (200, Some("ads.example."), Some(4)), "{v}");
    assert_eq!((v["blocked"][0]["count"].as_u64(), v["clients"][0]["client"].as_str()), (Some(3), Some("127.0.0.0/24")), "{v}");

    a.server.shared.pause_blocking(1); // already over
    assert!(a.server.shared.blocking_paused_until().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn aname_records() {
    let api = Api::start("aname", "").await;
    // added with its address at once, so the name never exists without one
    let (st, r) = api.call("POST", "/zones/example.test/records", Some(json!({ "name": "@", "type": "ALIAS", "ttl": 120, "data": "www" })), None).await;
    assert_eq!(st, 201, "{r}");
    assert_eq!((r["records"][0]["type"].as_str(), r["records"][0]["data"].as_str()), (Some("ANAME"), Some("www.example.test.")));
    let (_, q) = api.call("GET", "/query?name=example.test&type=A", None, None).await;
    assert_eq!(q["answers"][0]["data"], "192.0.2.1", "{q}");
    let (_, z) = api.call("GET", "/zones/example.test", None, None).await;
    assert_eq!((z["aliases"][0]["target"].as_str(), z["aliases"][0]["addresses"][0].as_str()), (Some("www.example.test."), Some("192.0.2.1")));
    // the editor lists the ANAME record and not the address that stands for it
    let (_, l) = api.call("GET", "/zones/example.test/records", None, None).await;
    let at_apex: Vec<&str> = l["items"].as_array().unwrap().iter().filter(|r| r["name"] == "example.test.").filter_map(|r| r["type"].as_str()).collect();
    assert!(at_apex.contains(&"ANAME") && !at_apex.contains(&"A"), "{at_apex:?}");
    let id = l["items"].as_array().unwrap().iter().find(|r| r["type"] == "ANAME").unwrap()["id"].as_str().unwrap().to_string();
    let serial = l["serial"].as_u64().unwrap();
    // conflicts are refused in plain words
    let (st, e) = api.call("POST", "/zones/example.test/records", Some(json!({ "name": "@", "type": "A", "data": "192.0.2.9" })), None).await;
    assert_eq!(st, 422);
    assert!(e.to_string().contains("ANAME"), "{e}");
    // history shows the edit as it was made, and undoing it works
    let (_, h) = api.call("GET", "/zones/example.test/history", None, None).await;
    assert_eq!((h["items"][0]["added"][0]["type"].as_str(), h["items"][0]["alias_refresh"].as_bool()), (Some("ANAME"), Some(false)), "{h}");
    let (st, r) = api.call("PUT", &format!("/zones/example.test/records/{id}"), Some(json!({ "name": "@", "type": "ANAME", "data": "old" })), Some(serial)).await;
    assert_eq!(st, 200, "{r}");
    let (_, q) = api.call("GET", "/query?name=example.test&type=A", None, None).await;
    assert_eq!(q["answers"][0]["data"], "192.0.2.2");
    let (st, r) = api.call("POST", "/zones/example.test/restore", Some(json!({ "serial": serial })), None).await;
    assert_eq!(st, 200, "{r}");
    let (_, q) = api.call("GET", "/query?name=example.test&type=A", None, None).await;
    assert_eq!(q["answers"][0]["data"], "192.0.2.1");
    // search finds it, and the full-zone editor keeps it
    let (_, f) = api.call("GET", "/records/search?q=www&type=ALIAS", None, None).await;
    assert_eq!(f["total"], 1, "{f}");
    let (_, f) = api.call("GET", "/zones/example.test/file", None, None).await;
    assert!(f["zone_file"].as_str().unwrap().contains("ANAME www.example.test."));
}

#[tokio::test(flavor = "multi_thread")]
async fn transfer_settings_keep_tls_unless_told() {
    let api = Api::start("xot-settings", "").await;
    let transfer = |tls: Value| json!({ "prefer": "ixfr", "fallback_axfr": true, "timeout": "5s", "max_records": 1000, "tls": tls });
    let tls = json!({ "name": "ns1.example.net" });
    let new = json!({ "name": "sec.test", "kind": "secondary", "primaries": ["127.0.0.1:1"], "transfer": transfer(tls.clone()) });
    let (st, r) = api.call("POST", "/zones", Some(new), None).await;
    assert_eq!(st, 201, "{r}");
    let current = || async { api.call("GET", "/zones/sec.test", None, None).await.1["config"]["transfer"]["tls"].clone() };
    assert_eq!(current().await["name"], "ns1.example.net");
    let mut old_client = transfer(Value::Null);
    old_client.as_object_mut().unwrap().remove("tls");
    let (st, r) = api.call("PUT", "/zones/sec.test/settings", Some(json!({ "transfer": old_client })), None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(current().await["name"], "ns1.example.net");
    let (st, _) = api.call("PUT", "/zones/sec.test/settings", Some(json!({ "transfer": transfer(json!({ "name": "" })) })), None).await;
    assert_ne!(st, 200, "a name is needed to check the certificate");
    let (st, _) = api.call("PUT", "/zones/sec.test/settings", Some(json!({ "transfer": transfer(Value::Null) })), None).await;
    assert_eq!((st, current().await), (200, Value::Null));
}

fn update(a: &Api, key: &str, secret: &str, name: &str) -> impl Future<Output = bool> {
    use dns_core::proto::rr::{RData, Record, rdata::A};
    let rec = Record::from_rdata(dns_core::names::parse_name(name).unwrap(), 60, RData::A(A::new(203, 0, 113, 7)));
    let m = dns_authoritative::update::build_update(&dns_core::names::parse_name("example.test.").unwrap(), vec![], vec![rec]);
    let key = dns_core::tsig::TsigKey::new(key, "hmac-sha256", secret).unwrap();
    let (s, o) = (a.server.bound.dns[0], dns_core::client::QueryOptions { tsig: Some(key), ..Default::default() });
    async move { dns_core::client::exchange(s, m, &o).await.is_ok_and(|x| x.message.metadata.response_code == dns_core::proto::op::ResponseCode::NoError) }
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_and_update_rules_for_a_zone_from_a_file() {
    let a = Api::start("keys", "").await;
    let (s, v) = a.call("POST", "/keys", Some(json!({ "name": "Router.example.test." })), None).await;
    assert_eq!((s, v["name"].as_str(), v["algorithm"].as_str()), (201, Some("router.example.test"), Some("hmac-sha256")), "{v}");
    let secret = v["secret"].as_str().unwrap().to_string();
    assert_eq!(a.call("POST", "/keys", Some(json!({ "name": "router.example.test" })), None).await.0, 409);
    assert_eq!(a.call("POST", "/keys", Some(json!({ "name": "old", "algorithm": "hmac-md5" })), None).await.0, 400);
    assert_eq!(a.call("POST", "/keys", Some(json!({ "name": "old", "algorithm": "hmac-md5", "allow_md5": true })), None).await.0, 201);
    assert_eq!(a.call("POST", "/keys", Some(json!({ "name": "x", "secret": "not base64!" })), None).await.0, 400);
    // the secret is shown once and stands in a file of its own
    let (_, v) = a.call("GET", "/keys", None, None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert!(!v.to_string().contains(&secret) && !v.to_string().contains("file:"), "{v}");
    let dir = a.dir.join("data/tsig-keys");
    let files = || std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>();
    assert_eq!(files().len(), 2);
    #[cfg(unix)]
    for f in files() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(!std::fs::read_to_string(a.dir.join("data/api-overlay.yaml")).unwrap().contains(&secret));

    // rules
    let rules = "/zones/example.test/update-rules";
    for wrong in ["grant * name www.example.test A", "grant router.example.test name www.other.test A", "grant nobody name www.example.test A", "x"] {
        assert_eq!(a.call("PUT", rules, Some(json!({ "rules": [wrong] })), None).await.0, 400, "{wrong}");
    }
    let (s, v) = a.call("PUT", rules, Some(json!({ "rules": ["grant router.example.test. name www.example.test. a"] })), None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["items"][0]["source"], "api");
    assert!(update(&a, "router.example.test", &secret, "www.example.test.").await);
    assert!(!update(&a, "router.example.test", &secret, "old.example.test.").await);
    assert_eq!(a.call("DELETE", "/keys/router.example.test", None, None).await.0, 409, "in use");
    let (_, v) = a.call("GET", "/keys", None, None).await;
    assert_eq!(v["items"][0]["used_by"], json!([{ "zone": "example.test", "use": "update-rules" }]));
    // a new secret counts at once, the old one no more
    let (s, v) = a.call("POST", "/keys/router.example.test/rotate", None, None).await;
    assert_eq!(s, 200, "{v}");
    let fresh = v["secret"].as_str().unwrap().to_string();
    assert_ne!(fresh, secret);
    assert!(!update(&a, "router.example.test", &secret, "www.example.test.").await);
    assert!(update(&a, "router.example.test", &fresh, "www.example.test.").await);
    assert_eq!(files().len(), 2);
    assert_eq!(a.call("PUT", rules, Some(json!({ "rules": [] })), None).await.0, 200);
    assert_eq!(a.call("DELETE", "/keys/router.example.test", None, None).await.0, 204);
    assert_eq!(a.call("DELETE", "/keys/router.example.test", None, None).await.0, 404);
    assert_eq!(files().len(), 1);
    a.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dnssec_on_change_and_off() {
    let a = Api::start("dnssec", "").await;
    let path = "/zones/example.test/dnssec";
    let ask = |t| {
        let s = a.server.bound.dns[0];
        async move { dns_core::client::query(s, &dns_core::names::parse_name("example.test.").unwrap(), t, &Default::default()).await.unwrap().message }
    };
    use dns_core::proto::rr::{RData, RecordType};
    let serial = |m: dns_core::proto::op::Message| m.answers.iter().find_map(|r| if let RData::SOA(s) = &r.data { Some(s.serial) } else { None }).unwrap();
    let (_, v) = a.call("GET", path, None, None).await;
    assert_eq!((v["enabled"].as_bool(), v["available"].as_bool()), (Some(false), Some(true)));
    assert_eq!(serial(ask(RecordType::SOA).await), 1);
    let (s, v) = a.call("PUT", path, Some(json!({ "ksk_lifetime_days": 1 })), None).await;
    assert_eq!(s, 400, "{v}");
    let (s, v) = a.call("PUT", path, Some(json!({})), None).await;
    assert_eq!((s, v["source"].as_str(), v["settings"]["algorithm"].as_str()), (200, Some("api"), Some("ecdsap256")), "{v}");
    assert_eq!((v["parent"][0]["algorithm"].as_u64(), v["parent"][0]["digest_type"].as_u64()), (Some(13), Some(2)));
    assert!(v["parent"][0]["public_key"].is_string() && v["parent"][0]["digest"].as_str().unwrap().len() == 64);
    assert_eq!(ask(RecordType::DNSKEY).await.answers.len(), 1);
    // secondaries have to notice, and get the difference
    assert_eq!(serial(ask(RecordType::SOA).await), 2);
    let entry = || a.server.shared.rt().zones.all()[0].clone();
    let (diff, incremental) = {
        let e = entry();
        let j = e.journal.lock().unwrap();
        dns_authoritative::xfr::ixfr_records(&e.current().unwrap(), &j, 1)
    };
    assert!(incremental && diff.iter().any(|r| r.record_type() == RecordType::DNSKEY));
    // records can still be edited
    let (s, v) = a.call("POST", "/zones/example.test/records", Some(json!({ "name": "new", "type": "A", "ttl": 60, "data": "192.0.2.9" })), None).await;
    assert!(s < 300, "{v}");
    assert_eq!(serial(ask(RecordType::SOA).await), 3);
    // another algorithm: the new key signs at once and is not shown yet
    let (s, v) = a.call("PUT", path, Some(json!({ "algorithm": "ed25519" })), None).await;
    let keys = v["status"]["keys"].as_array().unwrap().clone();
    assert_eq!((s, keys.len()), (200, 2), "{v}");
    assert!(keys.iter().any(|k| k["state"] == "signing"), "{v}");
    assert_eq!((v["parent"][0]["algorithm"].as_u64(), v["waiting_for_ds"].as_array().unwrap().len()), (Some(13), 0));
    assert_eq!(ask(RecordType::DNSKEY).await.answers.len(), 1);
    assert_eq!(a.call("POST", "/zones/example.test/dnssec/ds-seen", Some(json!({ "tag": 1 })), None).await.0, 409);
    // off, with a serial that goes on
    let before = serial(ask(RecordType::SOA).await);
    assert_eq!(a.call("DELETE", path, None, None).await.0, 409);
    let (s, v) = a.call("DELETE", "/zones/example.test/dnssec?ds_removed=true", None, None).await;
    assert_eq!((s, v["enabled"].as_bool()), (200, Some(false)), "{v}");
    assert!(ask(RecordType::DNSKEY).await.answers.is_empty());
    assert!(serial(ask(RecordType::SOA).await) > before);
    assert!(!entry().current().unwrap().is_signed());
    assert!(a.records().await.iter().any(|(n, _, _)| n.starts_with("new")));
    a.call("POST", "/config/reload", None, None).await;
    assert!(serial(ask(RecordType::SOA).await) > before, "also after a reload");
    let (s, v) = a.call("POST", "/zones/example.test/records", Some(json!({ "name": "new2", "type": "A", "ttl": 60, "data": "192.0.2.9" })), None).await;
    assert!(s < 300, "{v}");
    a.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn negative_trust_anchors() {
    let a = Api::start("nta", "").await;
    let list = "/dnssec/negative-trust-anchors";
    assert_eq!(a.call("PUT", "/dnssec/negative-trust-anchors/.", Some(json!({})), None).await.0, 400);
    let (s, v) = a.call("PUT", "/dnssec/negative-trust-anchors/Broken.example", Some(json!({ "minutes": 60, "reason": "expired signatures" })), None).await;
    assert_eq!((s, v["items"][0]["domain"].as_str(), v["validation"].as_bool()), (200, Some("broken.example."), Some(false)), "{v}");
    assert!(v["items"][0]["until"].as_u64().unwrap() > dns_core::tsig::now() + 3500);
    let (_, v) = a.call("PUT", "/dnssec/negative-trust-anchors/broken.example", Some(json!({})), None).await;
    assert_eq!((v["items"].as_array().unwrap().len(), v["items"][0]["until"].is_null()), (1, true), "replaced");
    assert_eq!(a.call("DELETE", "/dnssec/negative-trust-anchors/broken.example", None, None).await.0, 204);
    assert_eq!(a.call("DELETE", "/dnssec/negative-trust-anchors/broken.example", None, None).await.0, 404);
    assert_eq!(a.call("GET", list, None, None).await.1["items"], json!([]));
    a.server.shutdown().await;
}
