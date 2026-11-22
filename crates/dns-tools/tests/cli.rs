//! Run the tool binaries against a local EasyDNS server and check output + exit codes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

fn run(bin: &str, args: &[&str]) -> (i32, String) {
    let out = Command::new(bin).args(args).env("NO_COLOR", "1").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_against_local_server() {
    let dir = std::env::temp_dir().join(format!("easydns-tools-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("z.zone"),
        "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\n@ IN MX 10 mail\nns IN A 127.0.0.1\nmail IN A 192.0.2.25\nwww IN A 192.0.2.10\nwww IN AAAA 2001:db8::10\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("r.zone"),
        "$TTL 60\n@ IN SOA ns.example.test. hm 1 3600 600 86400 60\n@ IN NS ns.example.test.\n10 IN PTR www.example.test.\n",
    )
    .unwrap();
    let yaml = "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\nzones:\n  - { name: example.test, type: primary, file: z.zone, transfer_acl: [\"127.0.0.1/32\"] }\n  - { name: 2.0.192.in-addr.arpa, type: primary, file: r.zone }\n";
    std::fs::write(dir.join("config.yaml"), yaml).unwrap();
    let cfg = dns_config::Config::load(&dir.join("config.yaml")).unwrap();
    let h = dns_server::Server::start(cfg, None, Default::default()).await.unwrap();
    let port = h.bound.dns[0].port().to_string();
    let srv = "@127.0.0.1".to_string();
    let ed = env!("CARGO_BIN_EXE_ed");

    let p = port.clone();
    let (s, ed_out, short, json, nx, ax, eh_out, ens, eptr, ezone, econf, ediff, bad) = tokio::task::spawn_blocking({
        let srv = srv.clone();
        let dir = dir.clone();
        move || {
            (
                0,
                run(ed, &[&srv, "-p", &p, "www.example.test", "A"]),
                run(ed, &[&srv, "-p", &p, "www.example.test", "AAAA", "+short"]),
                run(ed, &[&srv, "-p", &p, "example.test", "MX", "--json"]),
                run(ed, &[&srv, "-p", &p, "nope.example.test"]),
                run(ed, &[&srv, "-p", &p, "example.test", "AXFR"]),
                run(env!("CARGO_BIN_EXE_eh"), &["-p", &p, "www.example.test", "127.0.0.1"]),
                run(env!("CARGO_BIN_EXE_ens"), &[&format!("-port={p}"), "www.example.test", "127.0.0.1"]),
                run(env!("CARGO_BIN_EXE_eptr"), &["-s", "127.0.0.1", "-p", &p, "192.0.2.10", "--json"]),
                run(env!("CARGO_BIN_EXE_ezone"), &["check", dir.join("z.zone").to_str().unwrap(), "--origin", "example.test"]),
                run(env!("CARGO_BIN_EXE_econf"), &["check", dir.join("config.yaml").to_str().unwrap()]),
                run(env!("CARGO_BIN_EXE_ediff"), &["www.example.test", "A", &format!("127.0.0.1:{p}"), &format!("127.0.0.1:{p}")]),
                run(ed, &["+nonsense"]),
            )
        }
    })
    .await
    .unwrap();
    let _ = s;
    assert_eq!(ed_out.0, 0, "{}", ed_out.1);
    assert!(
        ed_out.1.contains("status: NOERROR") && ed_out.1.contains("192.0.2.10") && ed_out.1.contains("flags: qr aa rd"),
        "{}",
        ed_out.1
    );
    assert_eq!(short.1.trim(), "2001:db8::10");
    let v: serde_json::Value = serde_json::from_str(&json.1).unwrap();
    assert_eq!(v["header"]["status"], "NOERROR");
    assert_eq!(v["answer"][0]["data"], "10 mail.example.test.");
    assert!(nx.0 == 0 && nx.1.contains("NXDOMAIN"), "dig semantics: NXDOMAIN is still exit 0");
    assert!(ax.1.contains("XFR size") && ax.0 == 0, "{}", ax.1);
    assert!(
        eh_out.1.contains("www.example.test has address 192.0.2.10") && eh_out.1.contains("has IPv6 address 2001:db8::10"),
        "{}",
        eh_out.1
    );
    assert!(ens.1.contains("Address: 192.0.2.10"), "{}", ens.1);
    let v: serde_json::Value = serde_json::from_str(&eptr.1).unwrap();
    assert_eq!(v[0]["ptr"][0], "www.example.test.");
    assert_eq!(ezone.0, 0, "{}", ezone.1);
    assert!(ezone.1.contains("serial 1"));
    assert_eq!(econf.0, 0, "{}", econf.1);
    assert_eq!(ediff.0, 0, "{}", ediff.1);
    assert!(ediff.1.contains("all servers agree"));
    assert_eq!(bad.0, 1, "usage error exit code");

    // a broken zone file fails validation with exit 1
    std::fs::write(dir.join("bad.zone"), "@ IN SOA ns hm 1 2 3 4 5\nx IN CNAME y\nx IN A 192.0.2.1\n").unwrap();
    let (code, out) = run(env!("CARGO_BIN_EXE_ezone"), &["check", dir.join("bad.zone").to_str().unwrap(), "-o", "example.test"]);
    assert_eq!(code, 1, "{out}");
    // timeout -> exit 9
    let (code, _) = run(ed, &["@127.0.0.1", "-p", "9", "example.test", "--timeout", "300ms", "+tries=1"]);
    assert_eq!(code, 9);
    h.shutdown().await;
}
