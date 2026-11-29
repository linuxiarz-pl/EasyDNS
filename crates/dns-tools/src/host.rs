//! `eh` / `easyhost` - host replacement.
use std::net::IpAddr;
use std::process::ExitCode;

use clap::Parser;
use dns_core::client::{QueryOptions, query};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{RData, RecordType};
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "eh", version = VERSION, about = "EasyHost - simple DNS lookups (host replacement)")]
pub struct Args {
    /// Name or IP address (IP -> reverse lookup)
    pub target: String,
    /// Server to query
    pub server: Option<String>,
    /// Query type
    #[arg(short = 't', long = "type")]
    pub rtype: Option<String>,
    /// Query common types (A, AAAA, MX, NS, TXT, SOA, CAA)
    #[arg(short = 'a', long = "all")]
    pub all: bool,
    /// Use TCP
    #[arg(short = 'T', long)]
    pub tcp: bool,
    /// Port
    #[arg(short, long, default_value_t = 53)]
    pub port: u16,
    /// Timeout (e.g. 2s)
    #[arg(short = 'W', long, default_value = "5s")]
    pub timeout: String,
    /// Retries
    #[arg(short = 'R', long, default_value_t = 1)]
    pub retries: u32,
    /// Verbose (dig-like) output
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long)]
    pub json: bool,
}

fn describe(r: &dns_core::proto::rr::Record) -> String {
    let owner = r.name.to_string();
    let n = owner.trim_end_matches('.');
    match &r.data {
        RData::A(a) => format!("{n} has address {a}"),
        RData::AAAA(a) => format!("{n} has IPv6 address {a}"),
        RData::MX(mx) => format!("{n} mail is handled by {} {}", mx.preference, mx.exchange),
        RData::CNAME(c) => format!("{n} is an alias for {}", c.0),
        RData::PTR(p) => format!("{n} domain name pointer {}", p.0),
        RData::NS(ns) => format!("{n} name server {}", ns.0),
        RData::TXT(_) => format!("{n} descriptive text {}", r.data),
        RData::SOA(_) => format!("{n} has SOA record {}", r.data),
        RData::SRV(_) => format!("{n} has SRV record {}", r.data),
        RData::CAA(_) => format!("{n} has CAA record {}", r.data),
        other => format!("{n} has {} record {other}", r.record_type()),
    }
}

pub fn main() -> ExitCode {
    let a = Args::parse();
    block_on(run(a))
}

pub async fn run(a: Args) -> ExitCode {
    let timeout = match parse_duration(&a.timeout) {
        Ok(t) => t,
        Err(e) => return fail("eh", EXIT_USAGE, e),
    };
    let server = match &a.server {
        Some(s) => match server_addr(s, a.port).await {
            Ok(x) => x,
            Err(e) => return fail("eh", EXIT_USAGE, e),
        },
        None => std::net::SocketAddr::new(system_resolver(), a.port),
    };
    let (name, types): (_, Vec<RecordType>) = if let Ok(ip) = a.target.parse::<IpAddr>() {
        (dns_core::names::reverse_name(ip), vec![RecordType::PTR])
    } else {
        let n = match name_arg(&a.target) {
            Ok(n) => n,
            Err(e) => return fail("eh", EXIT_USAGE, e),
        };
        let t = if let Some(t) = &a.rtype {
            match parse_type(t) {
                Some(t) => vec![t],
                None => return fail("eh", EXIT_USAGE, format!("invalid type: {t}")),
            }
        } else if a.all {
            vec![RecordType::A, RecordType::AAAA, RecordType::MX, RecordType::NS, RecordType::TXT, RecordType::SOA, RecordType::CAA]
        } else {
            vec![RecordType::A, RecordType::AAAA, RecordType::MX]
        };
        (n, t)
    };
    let opts = QueryOptions { timeout, retries: a.retries, tcp_only: a.tcp, ..Default::default() };
    let mut out = Vec::new();
    let mut code = ExitCode::SUCCESS;
    let mut seen_cname = std::collections::HashSet::new();
    if a.server.is_some() && !a.json {
        println!(
            "Using domain server:\nName: {}\nAddress: {}#{}\nAliases: \n",
            a.server.as_deref().unwrap_or(""),
            server.ip(),
            server.port()
        );
    }
    for t in &types {
        let ex = match query(server, &name, *t, &opts).await {
            Ok(ex) => ex,
            Err(e) => {
                if !a.json {
                    println!(";; connection timed out; no servers could be reached ({e})");
                }
                return net_error("eh", &e);
            }
        };
        let m = &ex.message;
        match m.metadata.response_code {
            ResponseCode::NoError => {}
            rc => {
                if a.json {
                    out.push(json!({ "type": t.to_string(), "status": rcode_str(rc) }));
                } else {
                    println!("Host {} not found: {}({})", a.target, u16::from(rc), rcode_str(rc));
                }
                code = ExitCode::from(1);
                break;
            }
        }
        if a.verbose && !a.json {
            println!("Trying \"{name}\" ({t})");
            for r in &m.answers {
                println!("{}", rr_line(r));
            }
            println!("Received {} bytes from {} in {} ms\n", ex.size, ex.server, ex.elapsed.as_millis());
            continue;
        }
        for r in &m.answers {
            if r.record_type() == RecordType::CNAME && !seen_cname.insert(r.data.to_string()) {
                continue;
            }
            if a.json {
                out.push(rr_json(r));
            } else {
                println!("{}", describe(r));
            }
        }
        if m.answers.is_empty() && a.rtype.is_some() && !a.json {
            println!("{} has no {} record", name.to_string().trim_end_matches('.'), t);
        }
    }
    if a.json {
        print_structured(&json!({ "name": name.to_string(), "server": server.to_string(), "records": out }), false);
    }
    code
}
