//! `ednssec` / `easydnssec` - DNSSEC chain-of-trust diagnostics (delv-like).
//!
//! Resolves iteratively from the root with validation and reports, for every zone cut on
//! the way to the name, its DS/DNSKEY key tags and key state, then the validation result
//! of the answer: secure, insecure, bogus (with the reason) or indeterminate.
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use dns_core::answer::Security;
use dns_core::proto::rr::{Name, RecordType};
use dns_recursive::validator::KeyState;
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "ednssec", version = VERSION, about = "EasyDNSSEC - validate a name and show the chain of trust")]
pub struct Args {
    pub name: String,
    #[arg(default_value = "A")]
    pub rtype: String,
    /// Trust anchor file (DS/DNSKEY records); default: built-in IANA root KSKs
    #[arg(long)]
    pub anchors: Option<std::path::PathBuf>,
    #[arg(long)]
    pub root_hints: Option<std::path::PathBuf>,
    #[arg(long, default_value_t = 53, hide = true)]
    pub port: u16,
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub no_color: bool,
}

pub fn main() -> ExitCode {
    block_on(run(Args::parse()))
}

fn state_str(s: &KeyState) -> (&'static str, String) {
    match s {
        KeyState::Secure(_, k) => (
            "secure",
            format!(
                "{} DNSKEY(s): {}",
                k.len(),
                k.iter().filter_map(|k| k.calculate_key_tag().ok()).map(|t| t.to_string()).collect::<Vec<_>>().join(", ")
            ),
        ),
        KeyState::Insecure => ("insecure", "no DS in parent (provably unsigned) or unsupported algorithm".into()),
        KeyState::Bogus(e) => ("bogus", e.clone()),
    }
}

pub async fn run(a: Args) -> ExitCode {
    let c = Colors::detect(a.no_color);
    let (Ok(name), Some(t)) = (name_arg(&a.name), parse_type(&a.rtype)) else { return fail("ednssec", EXIT_USAGE, "invalid name or type") };
    let hints = match dns_recursive::hints::load(a.root_hints.as_deref()) {
        Ok(h) => h,
        Err(e) => return fail("ednssec", EXIT_USAGE, e),
    };
    let cache = Arc::new(dns_cache::Cache::new(&dns_config::CacheConfig { max_entries: 20_000, ..Default::default() }));
    let settings = dns_recursive::Settings {
        max_depth: 30,
        max_queries: 300,
        max_cname: 8,
        query_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(30),
        port: a.port,
        qname_minimization: true,
        ipv6: false,
        max_subqueries_depth: 4,
        dnssec: true,
        aggressive_nsec: false, // diagnostics always ask the servers
    };
    let mut r = match dns_recursive::Resolver::new(settings, hints, cache, 0) {
        Ok(r) => r,
        Err(e) => return fail("ednssec", EXIT_INTERNAL, e),
    };
    if let Some(p) = &a.anchors {
        let recs = match dns_core::zonefile::parse_file(p, &Name::root()) {
            Ok(r) => r,
            Err(e) => return fail("ednssec", EXIT_USAGE, e),
        };
        if let Err(e) = r.set_trust_anchors(&recs) {
            return fail("ednssec", EXIT_USAGE, e);
        }
    }
    let ans = r.resolve(&name, t).await;
    // zone cuts on the path (ancestors that have an SOA at their apex)
    let mut zones: Vec<Name> = Vec::new();
    let mut anc: Vec<Name> = dns_core::names::ancestors(&name).collect();
    anc.reverse();
    for z in anc {
        let soa = r.resolve(&z, RecordType::SOA).await;
        if soa.answers.iter().any(|x| x.record_type() == RecordType::SOA && x.name.eq_ignore_root_case(&z)) {
            zones.push(z);
        }
    }
    let mut chain = Vec::new();
    for z in &zones {
        let st = r.zone_key_state(z).await;
        let ds = if z.is_root() {
            Vec::new()
        } else {
            r.resolve(z, RecordType::DS).await.answers.iter().filter_map(dns_core::dnssec::ds_of).map(|d| d.key_tag()).collect()
        };
        let (s, detail) = state_str(&st);
        chain.push((z.to_string(), s, detail, ds));
    }
    let sec = ans.security;
    let label = match sec {
        Security::Secure => "secure",
        Security::Insecure => "insecure",
        Security::Bogus => "bogus",
        Security::Indeterminate => "indeterminate",
    };
    if a.json {
        print_structured(
            &json!({
                "name": name.to_string(), "type": t.to_string(), "status": rcode_str(ans.rcode), "validation": label, "reason": ans.note,
                "chain": chain.iter().map(|(z, s, d, ds)| json!({"zone": z, "state": s, "detail": d, "ds_key_tags": ds})).collect::<Vec<_>>(),
                "answer": ans.answers.iter().filter(|r| a.verbose || r.record_type() != RecordType::RRSIG).map(rr_json).collect::<Vec<_>>(),
            }),
            false,
        );
    } else {
        println!("; EasyDNSSEC {VERSION}  {name} {t}\n");
        println!("{}", c.bold(";; chain of trust"));
        for (z, s, d, ds) in &chain {
            let col = match *s {
                "secure" => c.paint("32", s),
                "insecure" => c.paint("33", s),
                _ => c.paint("31", s),
            };
            let ds_s = if z == "." {
                "trust anchor".to_string()
            } else if ds.is_empty() {
                "no DS".into()
            } else {
                format!("DS {ds:?}")
            };
            println!(";;   {z:<32} {col:<10} {ds_s:<22} {d}");
        }
        println!();
        let verdict = match sec {
            Security::Secure => c.paint("32", "; fully validated"),
            Security::Insecure => c.paint("33", "; unsigned answer (insecure)"),
            Security::Bogus => c.paint("31", &format!("; validation FAILED: {}", ans.note.clone().unwrap_or_default())),
            Security::Indeterminate => c.paint("31", &format!("; could not validate: {}", ans.note.clone().unwrap_or_default())),
        };
        println!("{verdict}");
        println!(";; status {}", rcode_str(ans.rcode));
        for rr in ans.answers.iter().filter(|r| a.verbose || r.record_type() != RecordType::RRSIG) {
            println!("{}", rr_line(rr));
        }
    }
    match sec {
        Security::Secure | Security::Insecure => ExitCode::SUCCESS,
        Security::Bogus => ExitCode::from(2),
        Security::Indeterminate => ExitCode::from(EXIT_NO_REPLY),
    }
}
