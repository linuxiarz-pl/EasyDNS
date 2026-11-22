//! `edot` / `easydot` – DNS-over-TLS diagnostics.
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use dns_core::client::{QueryOptions, build_query};
use dns_core::proto::op::Message;
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "edot", version = VERSION, about = "EasyDoT – test a DNS-over-TLS server")]
pub struct Args {
    /// Server IP[:port] (default port 853)
    pub server: String,
    pub name: String,
    #[arg(default_value = "A")]
    pub rtype: String,
    /// TLS server name (SNI and certificate check); defaults to the server argument
    #[arg(long)]
    pub tls_name: Option<String>,
    /// Extra CA certificate (PEM) to trust
    #[arg(long)]
    pub ca: Option<std::path::PathBuf>,
    /// Skip certificate verification (diagnostics only!)
    #[arg(long)]
    pub insecure: bool,
    #[arg(long, default_value = "5s")]
    pub timeout: String,
    #[arg(long)]
    pub json: bool,
}

pub fn main() -> ExitCode {
    block_on(run(Args::parse()))
}

pub async fn run(a: Args) -> ExitCode {
    let addr = match server_addr(&a.server, 853).await {
        Ok(x) => x,
        Err(e) => return fail("edot", EXIT_USAGE, e),
    };
    let (Ok(name), Some(t)) = (name_arg(&a.name), parse_type(&a.rtype)) else { return fail("edot", EXIT_USAGE, "invalid name or type") };
    let timeout = parse_duration(&a.timeout).unwrap_or(Duration::from_secs(5));
    let ca = match &a.ca {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => return fail("edot", EXIT_USAGE, format!("{}: {e}", p.display())),
        },
        None => None,
    };
    let cfg = match dns_core::tls::client_config(ca.as_deref(), a.insecure, &[b"dot"]) {
        Ok(c) => c,
        Err(e) => return fail("edot", EXIT_USAGE, e),
    };
    let sni = a.tls_name.clone().unwrap_or_else(|| addr.ip().to_string());
    let q = build_query(&name, t, &QueryOptions::default());
    let bytes = match q.to_vec() {
        Ok(b) => b,
        Err(e) => return fail("edot", EXIT_INTERNAL, e),
    };
    let start = std::time::Instant::now();
    match dns_core::tls::dot_exchange(addr, &sni, &bytes, timeout, cfg).await {
        Ok((raw, info)) => {
            let total = start.elapsed().as_secs_f64() * 1000.0;
            let m = match Message::from_vec(&raw) {
                Ok(m) => m,
                Err(e) => return fail("edot", EXIT_INTERNAL, format!("invalid DNS response: {e}")),
            };
            if a.json {
                print_structured(
                    &json!({ "server": addr.to_string(), "tls_name": sni, "tls": info, "total_ms": total, "status": rcode_str(m.metadata.response_code),
                    "answer": m.answers.iter().map(rr_json).collect::<Vec<_>>(), "certificate_verified": !a.insecure }),
                    false,
                );
            } else {
                println!(";; DoT {addr} (SNI {sni})");
                println!(
                    ";; TLS {} {} ALPN {:?}, {} peer certificate(s){}",
                    info.protocol,
                    info.cipher_suite,
                    info.alpn,
                    info.peer_certificates,
                    if a.insecure { " — NOT VERIFIED" } else { ", verified" }
                );
                println!(";; connect {:.1} ms, handshake {:.1} ms, total {total:.1} ms", info.connect_ms, info.handshake_ms);
                println!(";; status {}  flags: {}", rcode_str(m.metadata.response_code), flags_str(&m));
                for r in &m.answers {
                    println!("{}", rr_line(r));
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => net_error("edot", &e),
    }
}
