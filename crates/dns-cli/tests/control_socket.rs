//! The `easydns` CLI talks to a running server over the control socket: no TCP port and
//! no token needed.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn cli_uses_control_socket_without_port_or_token() {
    let dir = std::env::temp_dir().join(format!("easydns-cli-sock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("z.zone"), "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 127.0.0.1\n").unwrap();
    let cfg = dir.join("config.yaml");
    std::fs::write(
        &cfg,
        "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { tcp: false }\nmetrics: { enabled: false }\nzones: [ { name: example.test, type: primary, file: z.zone } ]\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_easydns");
    let mut server = Command::new(bin).args(["run", "--config"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let sock = dir.join("data/control.sock");
    let t0 = Instant::now();
    while !sock.exists() && t0.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(sock.exists(), "control socket created");
    assert!(!dir.join("data/control.token").exists(), "no token file without the TCP API");

    let out = Command::new(bin).args(["--config"]).arg(&cfg).arg("status").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "status over the socket: {text} {}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("example.test") || text.contains("zones"), "{text}");
    let out = Command::new(bin).args(["--config"]).arg(&cfg).arg("reload").output().unwrap();
    assert!(out.status.success(), "admin action without a token: {}", String::from_utf8_lossy(&out.stderr));

    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
