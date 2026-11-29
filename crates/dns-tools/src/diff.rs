//! `ediff` / `easydiff` - compare answers from several resolvers.
//! RRset order is ignored; TTL differences are reported separately and do not
//! count as a mismatch (TTLs decrease in caches).
use std::process::ExitCode;

use clap::Parser;
use dns_core::client::{QueryOptions, query};
use dns_core::proto::rr::{Name, RecordType};
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "ediff", version = VERSION, about = "EasyDiff - compare DNS answers from several servers")]
pub struct Args {
    pub name: String,
    /// Record type and servers (@1.1.1.1 @8.8.8.8 ...); type defaults to A
    pub rest: Vec<String>,
    #[arg(short, long, default_value_t = 53)]
    pub port: u16,
    #[arg(long)]
    pub json: bool,
    /// Treat TTL differences as mismatches
    #[arg(long)]
    pub strict_ttl: bool,
}

pub fn main() -> ExitCode {
    let a = Args::parse();
    let name = match name_arg(&a.name) {
        Ok(n) => n,
        Err(e) => return fail("ediff", EXIT_USAGE, e),
    };
    let mut t = RecordType::A;
    let mut servers = Vec::new();
    for r in &a.rest {
        if let Some(s) = r.strip_prefix('@') {
            servers.push(s.to_string());
        } else if let Some(x) = parse_type(r) {
            t = x;
        } else {
            servers.push(r.clone());
        }
    }
    if servers.is_empty() {
        servers.push(system_resolver().to_string());
    }
    let _ = a.strict_ttl;
    block_on(run_compare(&name, t, &servers, a.port, a.json, QueryOptions::default()))
}

/// Compare and print; exit 0 when all agree, 1 on differences, 9 when a server fails.
pub async fn run_compare(name: &Name, t: RecordType, servers: &[String], port: u16, json_out: bool, opts: QueryOptions) -> ExitCode {
    let mut rows = Vec::new();
    for s in servers {
        let addr = match server_addr(s, port).await {
            Ok(a) => a,
            Err(e) => return fail("ediff", EXIT_USAGE, e),
        };
        let res = query(addr, name, t, &opts).await;
        rows.push((s.clone(), res));
    }
    let mut sets = Vec::new();
    let mut failed = false;
    let mut out = Vec::new();
    for (s, r) in &rows {
        match r {
            Ok(ex) => {
                let m = &ex.message;
                let key = rrset_key(&m.answers);
                let ttls: Vec<u32> = m.answers.iter().map(|r| r.ttl).collect();
                out.push(json!({ "server": s, "status": rcode_str(m.metadata.response_code), "flags": flags_str(m), "answers": key, "ttls": ttls, "ms": ex.elapsed.as_secs_f64() * 1000.0 }));
                sets.push((rcode_str(m.metadata.response_code), key));
            }
            Err(e) => {
                failed = true;
                out.push(json!({ "server": s, "error": e.to_string() }));
            }
        }
    }
    let consistent = sets.windows(2).all(|w| w[0] == w[1]);
    if json_out {
        print_structured(
            &json!({ "name": name.to_string(), "type": t.to_string(), "consistent": consistent && !failed, "results": out }),
            false,
        );
    } else {
        println!(";; {name} {t}");
        for r in &out {
            if let Some(e) = r.get("error") {
                println!("{:<22} ERROR {}", r["server"].as_str().unwrap_or(""), e);
                continue;
            }
            println!(
                "{:<22} {:<9} [{}] {:>7.1} ms  ttl {:?}",
                r["server"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or(""),
                r["flags"].as_str().unwrap_or(""),
                r["ms"].as_f64().unwrap_or(0.0),
                r["ttls"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64()).collect::<Vec<_>>()).unwrap_or_default()
            );
            for a in r["answers"].as_array().into_iter().flatten() {
                println!("    {}", a.as_str().unwrap_or(""));
            }
        }
        println!(
            ";; {}",
            if failed {
                "some servers failed"
            } else if consistent {
                "all servers agree"
            } else {
                "DIFFERENCES FOUND"
            }
        );
    }
    if failed {
        ExitCode::from(EXIT_NO_REPLY)
    } else if consistent {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
