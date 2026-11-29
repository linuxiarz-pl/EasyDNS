//! `etrace` / `easytrace` - follow delegations from the root (dig +trace).
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use dns_core::proto::rr::{Name, RecordType};
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "etrace", version = VERSION, about = "EasyTrace - trace the delegation path root -> TLD -> authoritative")]
pub struct Args {
    pub name: String,
    #[arg(default_value = "A")]
    pub rtype: String,
    /// Also show DS/DNSKEY presence for each zone cut
    #[arg(long)]
    pub dnssec: bool,
    /// Root hints file (default: built-in)
    #[arg(long)]
    pub root_hints: Option<std::path::PathBuf>,
    /// Port of authoritative servers (testing)
    #[arg(long, default_value_t = 53, hide = true)]
    pub port: u16,
    /// Maximum referrals to follow
    #[arg(long, default_value_t = 30)]
    pub max_depth: u32,
    /// Use IPv6 transport too
    #[arg(short = '6', long)]
    pub ipv6: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub no_color: bool,
}

pub fn main() -> ExitCode {
    let a = Args::parse();
    let Some(t) = parse_type(&a.rtype) else { return fail("etrace", EXIT_USAGE, format!("unknown type {}", a.rtype)) };
    let name = match name_arg(&a.name) {
        Ok(n) => n,
        Err(e) => return fail("etrace", EXIT_USAGE, e),
    };
    block_on(trace_with(
        &name,
        t,
        a.json,
        false,
        a.dnssec,
        Colors::detect(a.no_color),
        a.root_hints.as_deref(),
        a.port,
        a.max_depth,
        a.ipv6,
    ))
}

/// Entry used by `ed +trace`.
pub async fn run_trace(name: &Name, t: RecordType, json_out: bool, yaml: bool, dnssec: bool, c: Colors) -> ExitCode {
    trace_with(name, t, json_out, yaml, dnssec, c, None, 53, 30, false).await
}

#[allow(clippy::too_many_arguments)]
pub async fn trace_with(
    name: &Name,
    t: RecordType,
    json_out: bool,
    yaml: bool,
    dnssec: bool,
    c: Colors,
    hints: Option<&std::path::Path>,
    port: u16,
    max_depth: u32,
    ipv6: bool,
) -> ExitCode {
    let hints = match dns_recursive::hints::load(hints) {
        Ok(h) => h,
        Err(e) => return fail("etrace", EXIT_USAGE, e),
    };
    let cache = Arc::new(dns_cache::Cache::new(&dns_config::CacheConfig { max_entries: 10_000, ..Default::default() }));
    let settings = dns_recursive::Settings {
        max_depth,
        max_queries: 200,
        max_cname: 8,
        query_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(30),
        port,
        qname_minimization: false,
        ipv6,
        max_subqueries_depth: 4,
        dnssec,
        aggressive_nsec: false, // diagnostics always ask the servers
    };
    let r = match dns_recursive::Resolver::new(settings, hints, cache, 0) {
        Ok(r) => r,
        Err(e) => return fail("etrace", EXIT_INTERNAL, e),
    };
    let (ans, steps) = r.resolve_traced(name, t).await;
    let mut ds_info = Vec::new();
    if dnssec {
        let mut zones: Vec<String> = steps.iter().map(|s| s.zone.clone()).collect();
        zones.dedup();
        for z in zones {
            let zn = name_arg(&z).unwrap_or_else(|_| Name::root());
            let dnskey = r.resolve(&zn, RecordType::DNSKEY).await;
            let ds = if zn.is_root() { None } else { Some(r.resolve(&zn, RecordType::DS).await) };
            ds_info.push((
                z,
                dnskey.answers.iter().filter(|x| x.record_type() == RecordType::DNSKEY).count(),
                ds.map(|d| d.answers.iter().filter(|x| x.record_type() == RecordType::DS).count()),
            ));
        }
    }
    if json_out {
        print_structured(
            &json!({
                "name": name.to_string(), "type": t.to_string(), "status": rcode_str(ans.rcode),
                "steps": steps,
                "answer": ans.answers.iter().map(rr_json).collect::<Vec<_>>(),
                "note": ans.note,
                "dnssec": ds_info.iter().map(|(z, k, d)| json!({"zone": z, "dnskeys": k, "ds": d})).collect::<Vec<_>>(),
            }),
            yaml,
        );
    } else {
        println!("\n; <<>> EasyTrace {VERSION} <<>> {name} {t}");
        let mut last_zone = String::new();
        for s in &steps {
            if s.zone != last_zone {
                println!("\n{}", c.bold(&format!(";; zone {}", s.zone)));
                last_zone = s.zone.clone();
            }
            println!(
                ";;   {:<40} {:<22} {:>7.1} ms  {:<9} {}",
                format!("{} ({})", s.server_name.as_deref().unwrap_or("?"), s.server),
                format!("{} {}", s.qname, s.qtype),
                s.elapsed_ms,
                s.rcode,
                s.outcome
            );
        }
        if !ds_info.is_empty() {
            println!("\n{}", c.bold(";; DNSSEC"));
            for (z, k, d) in &ds_info {
                println!(
                    ";;   {z:<30} DNSKEY: {k:<3} DS in parent: {}",
                    d.map(|x| x.to_string()).unwrap_or_else(|| "(trust anchor)".into())
                );
            }
        }
        println!("\n;; status: {}  queries: {}", c.rcode(ans.rcode), steps.len());
        for rr in &ans.answers {
            println!("{}", rr_line(rr));
        }
        if let Some(n) = &ans.note {
            println!(";; note: {n}");
        }
    }
    if ans.rcode == dns_core::proto::op::ResponseCode::ServFail { ExitCode::from(EXIT_NO_REPLY) } else { ExitCode::SUCCESS }
}
