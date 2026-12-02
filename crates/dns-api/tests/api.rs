//! REST API: authentication, roles, record management with ETags, zone lifecycle, reload.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Value, json};

fn http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<Value>, extra: &str) -> (u16, Value, String) {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    // axum may use chunked encoding
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut rest = body;
        while let Some((size, tail)) = rest.split_once("\r\n") {
            let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
            if n == 0 {
                break;
            }
            out.push_str(&tail[..n]);
            rest = &tail[n + 2..];
        }
        out
    } else {
        body.to_string()
    };
    (status, serde_json::from_str(&body).unwrap_or(Value::Null), head.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn api_end_to_end() {
    let dir = std::env::temp_dir().join(format!("easydns-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("z.zone"), "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n").unwrap();
    std::fs::write(dir.join("admin.token"), "admin-secret").unwrap();
    let ro_hash = dns_api::hash_token("reader-secret");
    let yaml = format!(
        r#"
server: {{ listen: ["127.0.0.1:0"], data_dir: data }}
api: {{ listen: "127.0.0.1:0", tokens: [ {{ name: admin, role: admin, token: "file:admin.token" }}, {{ name: ro, role: read-only, token: "sha256:{ro_hash}" }} ] }}
zones: [ {{ name: example.test, type: primary, file: z.zone }} ]
"#
    );
    std::fs::write(dir.join("config.yaml"), &yaml).unwrap();
    let cfg = dns_config::Config::load(&dir.join("config.yaml")).unwrap();
    let auth = dns_api::Auth::from_config(&cfg).unwrap();
    let server = Arc::new(dns_server::Server::start(cfg.clone(), Some(dir.join("config.yaml")), Default::default()).await.unwrap());
    let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
    let api = dns_api::serve_api(st, cfg.api.listen, server.shutdown_signal()).await.unwrap();
    let a = |m: &'static str, p: String, t: Option<&'static str>, b: Option<Value>, e: &'static str| {
        let p = p.clone();
        tokio::task::spawn_blocking(move || http(api, m, &p, t, b, e))
    };

    // health is public, everything else needs a token
    assert_eq!(a("GET", "/healthz".into(), None, None, "").await.unwrap().0, 200);
    assert_eq!(a("GET", "/api/v1/zones".into(), None, None, "").await.unwrap().0, 401);
    assert_eq!(a("GET", "/api/v1/zones".into(), Some("wrong"), None, "").await.unwrap().0, 401);
    // Two dedicated logging streams replace the old query wrapper and routes.
    let (s, logging, _) = a("GET", "/api/v1/logging".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200, "{logging}");
    assert!(logging["resolver_query"].is_object() && logging["zone_query"].is_object(), "{logging}");
    assert!(logging["resolver_status"].is_object() && logging["zone_status"].is_object(), "{logging}");
    assert!(logging.get("query").is_none() && logging.get("split_zones").is_none());
    assert_eq!(a("GET", "/api/v1/logging/query".into(), Some("admin-secret"), None, "").await.unwrap().0, 404);
    assert_eq!(a("GET", "/api/v1/logging/zones".into(), Some("admin-secret"), None, "").await.unwrap().0, 404);
    assert_eq!(a("GET", "/api/v1/logging/resolver-query/status".into(), Some("reader-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(a("GET", "/api/v1/logging/zone-query/status".into(), Some("reader-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(a("GET", "/api/v1/logging/zone-query/stats".into(), Some("reader-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(a("PUT", "/api/v1/logging/resolver-query".into(), Some("reader-secret"), Some(logging["resolver_query"].clone()), "").await.unwrap().0, 403);
    let (s, v, _) = a("GET", "/api/v1/zones".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!((s, v["pagination"]["total"].as_u64()), (200, Some(1)));
    // read-only cannot modify
    let rec = json!({"name": "www", "type": "A", "ttl": 120, "data": "192.0.2.5"});
    assert_eq!(a("POST", "/api/v1/zones/example.test/records".into(), Some("reader-secret"), Some(rec.clone()), "").await.unwrap().0, 403);
    // admin adds a record; ETag = serial
    let (s, v, head) = a("POST", "/api/v1/zones/example.test/records".into(), Some("admin-secret"), Some(rec), "").await.unwrap();
    assert_eq!(s, 201, "{v}");
    assert!(head.contains("etag: \"2\"") || head.contains("ETag: \"2\""), "{head}");
    let id = v["records"][0]["id"].as_str().unwrap().to_string();
    // the DNS listener serves it
    let m = dns_core::client::query(
        server.bound.dns[0],
        &"www.example.test.".parse().unwrap(),
        dns_core::proto::rr::RecordType::A,
        &Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(m.message.answers.len(), 1);
    // stale If-Match is rejected
    let upd = json!({"name": "www", "type": "A", "ttl": 120, "data": "192.0.2.6"});
    assert_eq!(
        a("PUT", format!("/api/v1/zones/example.test/records/{id}"), Some("admin-secret"), Some(upd.clone()), "If-Match: \"1\"\r\n")
            .await
            .unwrap()
            .0,
        412
    );
    let (s, v, _) =
        a("PUT", format!("/api/v1/zones/example.test/records/{id}"), Some("admin-secret"), Some(upd), "If-Match: \"2\"\r\n").await.unwrap();
    assert_eq!((s, v["serial"].as_u64()), (200, Some(3)));
    // invalid data
    let bad = json!({"name": "x", "type": "A", "data": "not-an-ip"});
    assert_eq!(a("POST", "/api/v1/zones/example.test/records".into(), Some("admin-secret"), Some(bad), "").await.unwrap().0, 400);
    // list with filter + pagination
    let (_, v, _) = a("GET", "/api/v1/zones/example.test/records?type=A&per_page=1".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    // New GET-by-record endpoint has the same stable record ID and ETag.
    let (s, v, head) = a("GET", format!("/api/v1/zones/example.test/records/{id}"), Some("reader-secret"), None, "").await.unwrap();
    // The old record ID has been replaced, so it must no longer exist.
    assert_eq!(s, 404, "{v} {head}");
    let (_, records, _) = a("GET", "/api/v1/zones/example.test/records?type=A".into(), Some("reader-secret"), None, "").await.unwrap();
    let id2 = records["items"].as_array().unwrap().iter().find(|r| r["name"] == "www.example.test.").unwrap()["id"].as_str().unwrap();
    let (s, v, _) = a("GET", format!("/api/v1/zones/example.test/records/{id2}"), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!((s, v["type"].as_str()), (200, Some("A")));
    // A snapshot can be exported but cannot be used to overwrite file-owned settings.
    let (s, v, _) = a("GET", "/api/v1/zones/example.test/file".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200);
    assert!(v["zone_file"].as_str().unwrap().contains("$ORIGIN example.test."));
    assert_eq!(
        a("PUT", "/api/v1/zones/example.test/settings".into(), Some("admin-secret"), Some(json!({"transfer_acl": ["0.0.0.0/0"]})), "")
            .await
            .unwrap()
            .0,
        409
    );

    // Full replacement must preserve edited SOA fields (including TTL and
    // refresh timers), not just the non-SOA record diff. It must persist in
    // the configured source file, survive reload and reject stale edits.
    let updated = "$ORIGIN example.test.\n@ 120 IN SOA ns.example.test. hostmaster.example.test. 3 7200 1800 1209600 600\n@ 60 IN NS ns.example.test.\nns.example.test. 60 IN A 127.0.0.1\nwww.example.test. 120 IN A 192.0.2.77\n";
    let (s, v, _) =
        a("PUT", "/api/v1/zones/example.test".into(), Some("admin-secret"), Some(json!({"zone_file": updated})), "If-Match: \"3\"\r\n")
            .await
            .unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!((v["serial"].as_u64(), v["unchanged"].as_bool()), (Some(4), Some(false)));
    let (s, v, _) = a("GET", "/api/v1/zones/example.test/file".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200, "{v}");
    let exported = v["zone_file"].as_str().unwrap().to_string();
    assert!(exported.contains("192.0.2.77") && exported.contains(" 7200 1800 1209600 600"), "{exported}");
    assert!(std::fs::read_to_string(dir.join("z.zone")).unwrap().contains("192.0.2.77"));
    assert_eq!(
        a("PUT", "/api/v1/zones/example.test".into(), Some("admin-secret"), Some(json!({"zone_file": updated})), "If-Match: \"3\"\r\n")
            .await
            .unwrap()
            .0,
        412
    );
    let (s, v, _) =
        a("PUT", "/api/v1/zones/example.test".into(), Some("admin-secret"), Some(json!({"zone_file": exported})), "If-Match: \"4\"\r\n")
            .await
            .unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!((v["serial"].as_u64(), v["unchanged"].as_bool()), (Some(4), Some(true)));
    assert_eq!(
        a(
            "PUT",
            "/api/v1/zones/example.test".into(),
            Some("admin-secret"),
            Some(json!({"zone_file": "$ORIGIN example.test.\n@ 60 IN NS ns.example.test.\n"})),
            "If-Match: \"4\"\r\n"
        )
        .await
        .unwrap()
        .0,
        422
    );
    // Updating SOA alone (without changes to any other record) is a real
    // replacement and cannot be silently ignored.
    let soa_only = exported.replace(" 4 7200 1800", " 4 3600 900");
    assert_ne!(soa_only, exported);
    let (s, v, _) =
        a("PUT", "/api/v1/zones/example.test".into(), Some("admin-secret"), Some(json!({"zone_file": soa_only})), "If-Match: \"4\"\r\n")
            .await
            .unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["serial"], 5);
    let persisted = std::fs::read_to_string(dir.join("z.zone")).unwrap();
    assert!(persisted.contains(" 3600 900 1209600 600"), "{persisted}");
    assert_eq!(a("POST", "/api/v1/config/reload".into(), Some("admin-secret"), None, "").await.unwrap().0, 200);
    let (s, v, _) = a("GET", "/api/v1/zones/example.test/file".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200, "{v}");
    assert!(v["zone_file"].as_str().unwrap().contains(" 3600 900 1209600 600"));
    let manual_serial = v["zone_file"].as_str().unwrap().replace(" 5 3600 900", " 16 3600 900");
    assert!(manual_serial.contains(" 16 3600 900"));
    let (s, v, _) = a(
        "PUT",
        "/api/v1/zones/example.test".into(),
        Some("admin-secret"),
        Some(json!({"zone_file": manual_serial})),
        "If-Match: \"5\"\r\n",
    )
    .await
    .unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["serial"], 16, "a manually increased SOA serial must be respected");
    assert_eq!(
        a("PUT", "/api/v1/zones/example.test".into(), Some("admin-secret"), Some(json!({"zone_file": soa_only})), "If-Match: \"16\"\r\n")
            .await
            .unwrap()
            .0,
        422,
        "an older manual SOA serial must not silently overwrite the active zone"
    );

    // API-owned policy operations are admin-only and do not rewrite config.yaml.
    assert_eq!(
        a("PUT", "/api/v1/policies/acls/trusted".into(), Some("reader-secret"), Some(json!({"clients":["192.0.2.0/24"]})), "")
            .await
            .unwrap()
            .0,
        403
    );
    let (status, response, _) =
        a("PUT", "/api/v1/policies/acls/trusted".into(), Some("admin-secret"), Some(json!({"clients":["192.0.2.0/24"]})), "")
            .await
            .unwrap();
    assert_eq!(status, 201, "ACL create failed: {response}");
    let (_, pol, _) = a("GET", "/api/v1/policies".into(), Some("reader-secret"), None, "").await.unwrap();
    assert!(pol["api_managed_acls"].to_string().contains("trusted"));
    assert_eq!(a("DELETE", "/api/v1/policies/acls/trusted".into(), Some("admin-secret"), None, "").await.unwrap().0, 204);
    assert_eq!(
        a(
            "PUT",
            "/api/v1/policies/views/office".into(),
            Some("admin-secret"),
            Some(json!({"name":"office","clients":["192.0.2.0/24"],"forward_zones":[],"upstreams":[]})),
            ""
        )
        .await
        .unwrap()
        .0,
        201
    );
    assert_eq!(a("DELETE", "/api/v1/policies/views/office".into(), Some("admin-secret"), None, "").await.unwrap().0, 204);

    // API-owned blocklist rules have opaque IDs and full CRUD, unlike remote feeds.
    let (s, v, _) =
        a("POST", "/api/v1/blocklists".into(), Some("admin-secret"), Some(json!({"rule":"blocked.invalid"})), "").await.unwrap();
    assert_eq!(s, 201, "{v}");
    let rid = v["id"].as_str().unwrap().to_string();
    let (_, v, _) = a("GET", "/api/v1/blocklists/rules".into(), Some("reader-secret"), None, "").await.unwrap();
    assert!(v["items"].to_string().contains("blocked.invalid"));
    assert_eq!(
        a("PUT", format!("/api/v1/blocklists/rules/{rid}"), Some("admin-secret"), Some(json!({"rule":"replaced.invalid"})), "")
            .await
            .unwrap()
            .0,
        200
    );
    let (s, v, _) = a("GET", "/api/v1/blocklists/rules".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200);
    let next = v["items"][0]["id"].as_str().unwrap();
    assert_eq!(a("DELETE", format!("/api/v1/blocklists/rules/{next}"), Some("admin-secret"), None, "").await.unwrap().0, 204);

    // create + delete an API zone
    let (s, _, _) =
        a("POST", "/api/v1/zones".into(), Some("admin-secret"), Some(json!({"name": "new.test", "ns": ["ns1.example.test."]})), "")
            .await
            .unwrap();
    assert_eq!(s, 201);
    assert_eq!(a("GET", "/api/v1/zones/new.test".into(), Some("reader-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(
        a(
            "PUT",
            "/api/v1/zones/new.test/settings".into(),
            Some("admin-secret"),
            Some(json!({"transfer_acl":["192.0.2.1/32"],"notify":[]})),
            ""
        )
        .await
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        a("PUT", "/api/v1/zones/new.test/settings".into(), Some("reader-secret"), Some(json!({"transfer_acl":[]})), "").await.unwrap().0,
        403
    );
    // Zone settings have their own ETag, independent of the SOA serial.
    let (s, v, _) = a("GET", "/api/v1/zones/new.test".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200);
    let settings_tag = v["settings_etag"].as_str().unwrap().to_string();
    assert!(settings_tag.starts_with("\"cfg-"));
    assert_eq!(
        a(
            "PUT",
            "/api/v1/zones/new.test/settings".into(),
            Some("admin-secret"),
            Some(json!({"transfer_acl":["192.0.2.2/32"]})),
            "If-Match: \"cfg-stale\"\r\n"
        )
        .await
        .unwrap()
        .0,
        412
    );
    let (s, _, _) = tokio::task::spawn_blocking(move || {
        http(
            api,
            "PUT",
            "/api/v1/zones/new.test/settings",
            Some("admin-secret"),
            Some(json!({"transfer_acl":["192.0.2.2/32"]})),
            &format!("If-Match: {settings_tag}\r\n"),
        )
    })
    .await
    .unwrap();
    assert_eq!(s, 200);
    // Secondary definitions are API-owned, but records are populated only by AXFR/IXFR.
    assert_eq!(
        a(
            "POST",
            "/api/v1/zones".into(),
            Some("admin-secret"),
            Some(json!({"name":"copy.test", "kind":"secondary", "primaries":["192.0.2.53:53"]})),
            ""
        )
        .await
        .unwrap()
        .0,
        201
    );
    let (s, v, _) = a("GET", "/api/v1/zones/copy.test".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["api_managed"], true);
    assert_eq!(a("DELETE", "/api/v1/zones/copy.test".into(), Some("admin-secret"), None, "").await.unwrap().0, 204);
    assert_eq!(a("DELETE", "/api/v1/zones/example.test".into(), Some("admin-secret"), None, "").await.unwrap().0, 409);
    assert_eq!(a("DELETE", "/api/v1/zones/new.test".into(), Some("admin-secret"), None, "").await.unwrap().0, 204);
    assert_eq!(a("GET", "/api/v1/zones/new.test".into(), Some("reader-secret"), None, "").await.unwrap().0, 404);
    // reload, cache, stats, audit, openapi
    assert_eq!(a("POST", "/api/v1/config/reload".into(), Some("admin-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(a("DELETE", "/api/v1/cache".into(), Some("admin-secret"), None, "").await.unwrap().0, 200);
    assert_eq!(a("GET", "/api/v1/stats".into(), Some("reader-secret"), None, "").await.unwrap().0, 200);
    let (s, preflight, _) = a("GET", "/api/v1/config/check".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(s, 200);
    assert!(preflight["valid"].is_boolean(), "{preflight}");
    assert!(preflight["issues"].is_array(), "{preflight}");
    let (_, v, _) = a("GET", "/api/v1/audit".into(), Some("reader-secret"), None, "").await.unwrap();
    assert!(v["items"].as_array().unwrap().len() >= 5);
    let (_, v, _) = a("GET", "/api/v1/openapi.json".into(), Some("reader-secret"), None, "").await.unwrap();
    assert_eq!(v["openapi"], "3.0.3");
    server.shutdown().await;
}

/// Raw HTTP/1.1 over the control socket (no token).
#[cfg(unix)]
fn unix_http(sock: &std::path::Path, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    // chunked bodies: take the JSON between the first '{' and the last '}'
    let json = match (body.find(['{', '[']), body.rfind(['}', ']'])) {
        (Some(a), Some(b)) if b >= a => serde_json::from_str(&body[a..=b]).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    (status, json)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn control_socket_without_token() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("easydns-api-sock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("z.zone"), "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n").unwrap();
    // TCP API off: the socket is the only way in, and it needs no token
    let yaml = "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { tcp: false }\nzones: [ { name: example.test, type: primary, file: z.zone } ]\n";
    std::fs::write(dir.join("config.yaml"), yaml).unwrap();
    let cfg = dns_config::Config::load(&dir.join("config.yaml")).unwrap();
    let sock = cfg.control_socket_path().unwrap();
    assert!(sock.ends_with("data/control.sock"));
    // a stale socket file from a crashed server is replaced
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    let auth = dns_api::Auth::from_config(&cfg).unwrap();
    let server = Arc::new(dns_server::Server::start(cfg.clone(), Some(dir.join("config.yaml")), Default::default()).await.unwrap());
    let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
    dns_api::serve_unix(Arc::clone(&st), sock.clone(), server.shutdown_signal()).await.unwrap();
    let meta = std::fs::metadata(&sock).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o660, "owner and group only");
    // a second server on the same socket is refused
    let err = dns_api::serve_unix(st, sock.clone(), server.shutdown_signal()).await.unwrap_err();
    assert!(err.contains("another server"), "{err}");

    let s2 = sock.clone();
    let call = move |m: &'static str, p: &'static str, b: Option<Value>| {
        let s = s2.clone();
        tokio::task::spawn_blocking(move || unix_http(&s, m, p, b))
    };
    let (s, v) = call("GET", "/api/v1/zones", None).await.unwrap();
    assert_eq!((s, v["pagination"]["total"].as_u64()), (200, Some(1)), "{v}");
    let rec = json!({"name": "www", "type": "A", "ttl": 120, "data": "192.0.2.5"});
    assert_eq!(call("POST", "/api/v1/zones/example.test/records", Some(rec)).await.unwrap().0, 201, "admin without a token");
    let (_, v) = call("GET", "/api/v1/audit", None).await.unwrap();
    let uid = std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap_or(0);
    assert!(v.to_string().contains(&format!("unix:uid={uid}")), "audit names the caller's UID: {v}");
    server.shutdown().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!sock.exists(), "socket removed at shutdown");
}

/// A signed zone must expose an editable *unsigned* snapshot. The full replace
/// operation then re-signs the new data and persists the unsigned source.
#[tokio::test(flavor = "multi_thread")]
async fn signed_zone_full_replacement_persists() {
    use dns_core::dnssec::{KeyAlgorithm, ZoneKey, key_file_contents};

    let dir = std::env::temp_dir().join(format!("easydns-api-replace-signed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    let (private, key) = ZoneKey::generate(KeyAlgorithm::Ed25519, true).unwrap();
    let key_file = dir.join("keys").join(format!("example.test.{}.csk.key", key.tag));
    std::fs::write(&key_file, key_file_contents(KeyAlgorithm::Ed25519, true, &private)).unwrap();
    std::fs::write(
        dir.join("z.zone"),
        "$TTL 300\n@ IN SOA ns hm 1 3600 900 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n",
    )
    .unwrap();
    std::fs::write(dir.join("admin.token"), "admin-secret").unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        r#"
server: { listen: ["127.0.0.1:0"], data_dir: data }
api: { listen: "127.0.0.1:0", tokens: [ { name: admin, role: admin, token: "file:admin.token" } ] }
zones:
  - name: example.test
    type: primary
    file: z.zone
    dnssec: { keys_dir: keys, auto_generate: false }
"#,
    )
    .unwrap();

    let cfg = dns_config::Config::load(&dir.join("config.yaml")).unwrap();
    let auth = dns_api::Auth::from_config(&cfg).unwrap();
    let server = Arc::new(dns_server::Server::start(cfg.clone(), Some(dir.join("config.yaml")), Default::default()).await.unwrap());
    let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
    let addr = dns_api::serve_api(st, cfg.api.listen, server.shutdown_signal()).await.unwrap();
    let call = |method: &'static str, path: &'static str, body: Option<Value>, tag: String| {
        tokio::task::spawn_blocking(move || http(addr, method, path, Some("admin-secret"), body, &tag))
    };

    let (status, before, _) = call("GET", "/api/v1/zones/example.test/file", None, String::new()).await.unwrap();
    assert_eq!(status, 200, "{before}");
    let snapshot = before["zone_file"].as_str().unwrap();
    assert!(snapshot.contains("192.0.2.2"));
    for managed in ["RRSIG", "DNSKEY", "NSEC", "NSEC3"] {
        assert!(!snapshot.contains(&format!(" IN {managed} ")), "editable snapshot contains {managed}: {snapshot}");
    }
    let desired = snapshot.replace("192.0.2.2", "192.0.2.55");
    let initial_serial = before["serial"].as_u64().unwrap() as u32;
    let tag = format!("If-Match: \"{initial_serial}\"\r\n");
    let (status, replaced, _) = call("PUT", "/api/v1/zones/example.test", Some(json!({"zone_file": desired})), tag).await.unwrap();
    assert_eq!(status, 200, "{replaced}");
    assert_eq!(replaced["unchanged"], false);
    let (status, after, _) = call("GET", "/api/v1/zones/example.test/file", None, String::new()).await.unwrap();
    assert_eq!(status, 200, "{after}");
    assert!(after["zone_file"].as_str().unwrap().contains("192.0.2.55"));
    assert!(std::fs::read_to_string(dir.join("z.zone")).unwrap().contains("192.0.2.55"));

    let (status, dnskey, _) = call("GET", "/api/v1/zones/example.test/records?type=DNSKEY", None, String::new()).await.unwrap();
    assert_eq!(status, 200, "{dnskey}");
    assert!(!dnskey["items"].as_array().unwrap().is_empty(), "zone wasn't re-signed: {dnskey}");
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_overlay_name_collision_cannot_claim_success() {
    let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("easydns-audit-owners-{}-{id}", std::process::id()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::write(dir.join("z.zone"), "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n").unwrap();
    std::fs::write(dir.join("admin.token"), "admin-secret").unwrap();
    std::fs::write(
        dir.join("data/api-overlay.yaml"),
        r#"
acls:
  shared: ["192.0.2.0/24"]
views:
  - name: shared
    clients: ["192.0.2.0/24"]
"#,
    )
    .unwrap();
    let yaml = r#"
server: { listen: ["127.0.0.1:0"], data_dir: data }
api: { listen: "127.0.0.1:0", tokens: [ { name: admin, role: admin, token: "file:admin.token" } ] }
zones: [ { name: example.test, type: primary, file: z.zone } ]
acls:
  shared: ["127.0.0.0/8"]
resolution:
  views:
    - name: shared
      clients: ["127.0.0.0/8"]
"#;
    let path = dir.join("config.yaml");
    std::fs::write(&path, yaml).unwrap();
    let cfg = dns_config::Config::load(&path).unwrap();
    assert!(cfg.file_acls.contains("shared"));
    assert!(cfg.file_views.contains("shared"));
    assert_eq!(cfg.acls["shared"], vec!["127.0.0.0/8"]);
    let auth = dns_api::Auth::from_config(&cfg).unwrap();
    let server = Arc::new(dns_server::Server::start(cfg.clone(), Some(path), Default::default()).await.unwrap());
    let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
    let addr = dns_api::serve_api(st, cfg.api.listen, server.shutdown_signal()).await.unwrap();
    for (method, endpoint, payload) in [
        ("PUT", "/api/v1/policies/acls/shared", Some(json!({"clients":["203.0.113.0/24"]}))),
        ("DELETE", "/api/v1/policies/acls/shared", None),
        ("PUT", "/api/v1/policies/views/shared", Some(json!({"name":"shared","clients":["203.0.113.0/24"]}))),
        ("DELETE", "/api/v1/policies/views/shared", None),
    ] {
        let endpoint = endpoint.to_string();
        let (status, body, _) =
            tokio::task::spawn_blocking(move || http(addr, method, &endpoint, Some("admin-secret"), payload, "")).await.unwrap();
        assert_eq!(status, 409, "file-owned resource {method} must not report success: {body}");
    }
    let saved = std::fs::read_to_string(dir.join("data/api-overlay.yaml")).unwrap();
    assert!(saved.contains("192.0.2.0/24"), "rejected writes must leave the overlay intact");
    server.shutdown().await;
}
