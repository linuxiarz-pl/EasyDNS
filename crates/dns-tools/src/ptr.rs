//! `eptr` / `easyptr` - reverse DNS for IPv4/IPv6 (several addresses at once).
use std::net::IpAddr;
use std::process::ExitCode;

use clap::Parser;
use dns_core::client::{QueryOptions, query};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{RData, RecordType};
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "eptr", version = VERSION, about = "EasyPTR - reverse DNS lookups")]
pub struct Args {
    /// IPv4/IPv6 addresses
    #[arg(required = true)]
    pub addresses: Vec<String>,
    /// Server (default: system resolver)
    #[arg(short, long)]
    pub server: Option<String>,
    #[arg(short, long, default_value_t = 53)]
    pub port: u16,
    /// Also verify forward-confirmed reverse DNS (PTR -> A/AAAA matches)
    #[arg(long)]
    pub verify: bool,
    #[arg(long)]
    pub json: bool,
}

pub fn main() -> ExitCode {
    block_on(run(Args::parse()))
}

pub async fn run(a: Args) -> ExitCode {
    let server = match &a.server {
        Some(s) => match server_addr(s, a.port).await {
            Ok(x) => x,
            Err(e) => return fail("eptr", EXIT_USAGE, e),
        },
        None => std::net::SocketAddr::new(system_resolver(), a.port),
    };
    let opts = QueryOptions::default();
    let mut results = Vec::new();
    let mut code = ExitCode::SUCCESS;
    for addr in &a.addresses {
        let Ok(ip) = addr.parse::<IpAddr>() else {
            return fail("eptr", EXIT_USAGE, format!("not an IP address: {addr}"));
        };
        let rname = dns_core::names::reverse_name(ip);
        let res = match query(server, &rname, RecordType::PTR, &opts).await {
            Ok(ex) => ex,
            Err(e) => return net_error("eptr", &e),
        };
        let ptrs: Vec<String> = res
            .message
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::PTR(p) => Some(p.0.to_string()),
                _ => None,
            })
            .collect();
        let mut fcrdns = None;
        if a.verify {
            let mut ok = false;
            for p in &ptrs {
                let Ok(n) = name_arg(p) else { continue };
                let t = if ip.is_ipv4() { RecordType::A } else { RecordType::AAAA };
                if let Ok(ex) = query(server, &n, t, &opts).await {
                    ok |= ex.message.answers.iter().any(|r| r.data.ip_addr() == Some(ip));
                }
            }
            fcrdns = Some(ok);
        }
        let rc = res.message.metadata.response_code;
        if rc != ResponseCode::NoError || ptrs.is_empty() {
            code = ExitCode::from(1);
        }
        if a.json {
            results.push(
                json!({ "address": addr, "reverse_name": rname.to_string(), "status": rcode_str(rc), "ptr": ptrs, "fcrdns": fcrdns }),
            );
        } else if ptrs.is_empty() {
            println!("{addr}\t{} ({})", rcode_str(rc), rname);
        } else {
            for p in &ptrs {
                let v = match fcrdns {
                    Some(true) => "  [forward-confirmed]",
                    Some(false) => "  [NOT forward-confirmed]",
                    None => "",
                };
                println!("{addr}\t{p}{v}");
            }
        }
    }
    if a.json {
        print_structured(&json!(results), false);
    }
    code
}
