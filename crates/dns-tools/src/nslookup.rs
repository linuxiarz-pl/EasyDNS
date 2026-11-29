//! `ens` / `easynslookup` - nslookup replacement with interactive mode.
use std::io::{BufRead, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use dns_core::client::{QueryOptions, query};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{RData, RecordType};

use crate::common::*;

struct State {
    server: SocketAddr,
    rtype: RecordType,
    port: u16,
    timeout: Duration,
    recurse: bool,
    tcp: bool,
}

fn usage() -> &'static str {
    "Usage: ens [-type=T] [-port=N] [-timeout=S] [-norecurse] [-vc] [name] [server]\n       ens --interactive"
}

async fn lookup(st: &State, target: &str) -> bool {
    let (name, t) = match target.parse::<IpAddr>() {
        Ok(ip) => (dns_core::names::reverse_name(ip), RecordType::PTR),
        Err(_) => match name_arg(target) {
            Ok(n) => (n, st.rtype),
            Err(e) => {
                println!("*** invalid name {target}: {e}");
                return false;
            }
        },
    };
    let opts = QueryOptions { timeout: st.timeout, retries: 1, recursion_desired: st.recurse, tcp_only: st.tcp, ..Default::default() };
    println!("Server:\t\t{}\nAddress:\t{}#{}\n", st.server.ip(), st.server.ip(), st.server.port());
    let types = if t == RecordType::A && st.rtype == RecordType::A { vec![RecordType::A, RecordType::AAAA] } else { vec![t] };
    let mut ok = true;
    let mut printed_header = false;
    for t in types {
        match query(st.server, &name, t, &opts).await {
            Ok(ex) => {
                let m = &ex.message;
                if m.metadata.response_code != ResponseCode::NoError {
                    println!("** server can't find {}: {}", name.to_string().trim_end_matches('.'), rcode_str(m.metadata.response_code));
                    ok = false;
                    break;
                }
                if !m.metadata.authoritative && !printed_header && !m.answers.is_empty() {
                    println!("Non-authoritative answer:");
                    printed_header = true;
                }
                for r in &m.answers {
                    let n = r.name.to_string();
                    let n = n.trim_end_matches('.');
                    match &r.data {
                        RData::A(a) => println!("Name:\t{n}\nAddress: {a}"),
                        RData::AAAA(a) => println!("Name:\t{n}\nAddress: {a}"),
                        RData::CNAME(c) => println!("{n}\tcanonical name = {}", c.0),
                        RData::PTR(p) => println!("{n}\tname = {}", p.0),
                        RData::MX(mx) => println!("{n}\tmail exchanger = {} {}", mx.preference, mx.exchange),
                        RData::NS(ns) => println!("{n}\tnameserver = {}", ns.0),
                        RData::TXT(_) => println!("{n}\ttext = {}", r.data),
                        RData::SOA(s) => println!(
                            "{n}\n\torigin = {}\n\tmail addr = {}\n\tserial = {}\n\trefresh = {}\n\tretry = {}\n\texpire = {}\n\tminimum = {}",
                            s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
                        ),
                        other => println!("{n}\t{} = {other}", r.record_type()),
                    }
                }
                if m.answers.is_empty() && t == st.rtype {
                    println!("*** No {t} records available for {}", name.to_string().trim_end_matches('.'));
                }
            }
            Err(e) => {
                println!(";; connection timed out; no servers could be reached ({e})");
                return false;
            }
        }
    }
    println!();
    ok
}

fn apply_set(st: &mut State, arg: &str) -> Result<(), String> {
    let a = arg.trim_start_matches('-');
    let (k, v) = a.split_once('=').map(|(k, v)| (k.to_ascii_lowercase(), Some(v))).unwrap_or((a.to_ascii_lowercase(), None));
    match (k.as_str(), v) {
        ("type" | "querytype" | "q" | "ty", Some(v)) => st.rtype = parse_type(v).ok_or_else(|| format!("unknown type {v}"))?,
        ("port" | "po", Some(v)) => st.port = v.parse().map_err(|_| "invalid port")?,
        ("timeout" | "ti", Some(v)) => st.timeout = Duration::from_secs(v.parse().map_err(|_| "invalid timeout")?),
        ("norecurse" | "norec", None) => st.recurse = false,
        ("recurse" | "rec", None) => st.recurse = true,
        ("vc", None) => st.tcp = true,
        ("novc", None) => st.tcp = false,
        _ => return Err(format!("unknown option {arg}")),
    }
    st.server.set_port(st.port);
    Ok(())
}

pub fn main() -> ExitCode {
    block_on(run(std::env::args().skip(1).collect()))
}

pub async fn run(args: Vec<String>) -> ExitCode {
    let mut st = State {
        server: SocketAddr::new(system_resolver(), 53),
        rtype: RecordType::A,
        port: 53,
        timeout: Duration::from_secs(5),
        recurse: true,
        tcp: false,
    };
    let mut interactive = false;
    let mut pos = Vec::new();
    for a in &args {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("EasyNSLookup {VERSION}");
                return ExitCode::SUCCESS;
            }
            "--interactive" | "-i" => interactive = true,
            s if s.starts_with('-') && s.len() > 1 => {
                if let Err(e) = apply_set(&mut st, s) {
                    return fail("ens", EXIT_USAGE, format!("{e}\n{}", usage()));
                }
            }
            s => pos.push(s.to_string()),
        }
    }
    if pos.len() > 1 {
        match server_addr(&pos[1], st.port).await {
            Ok(a) => st.server = a,
            Err(e) => return fail("ens", EXIT_USAGE, e),
        }
    }
    if pos.is_empty() {
        interactive = true;
    }
    if !interactive {
        return if lookup(&st, &pos[0]).await { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }
    let stdin = std::io::stdin();
    loop {
        print!("> ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            return ExitCode::SUCCESS;
        }
        let line = line.trim();
        let mut parts = line.split_whitespace();
        match parts.next() {
            None => continue,
            Some("exit" | "quit") => return ExitCode::SUCCESS,
            Some("server" | "lserver") => match parts.next() {
                Some(s) => match server_addr(s, st.port).await {
                    Ok(a) => {
                        st.server = a;
                        println!("Default server: {s}\nAddress: {}#{}", a.ip(), a.port());
                    }
                    Err(e) => println!("*** {e}"),
                },
                None => println!("Default server: {}", st.server),
            },
            Some("set") => match parts.next() {
                Some("all") => println!(
                    "Default server: {}\n  type = {}\n  port = {}\n  timeout = {:?}\n  {}recurse\n  {}vc",
                    st.server,
                    st.rtype,
                    st.port,
                    st.timeout,
                    if st.recurse { "" } else { "no" },
                    if st.tcp { "" } else { "no" }
                ),
                Some(opt) => {
                    if let Err(e) = apply_set(&mut st, opt) {
                        println!("*** {e}");
                    }
                }
                None => println!("*** set requires an option"),
            },
            Some("help" | "?") => {
                println!("Commands: NAME, server IP, set type=T, set port=N, set timeout=S, set [no]recurse, set [no]vc, set all, exit")
            }
            Some(name) => {
                if let Some(srv) = parts.next() {
                    let mut tmp =
                        State { server: st.server, rtype: st.rtype, port: st.port, timeout: st.timeout, recurse: st.recurse, tcp: st.tcp };
                    if let Ok(a) = server_addr(srv, st.port).await {
                        tmp.server = a;
                    }
                    lookup(&tmp, name).await;
                } else {
                    lookup(&st, name).await;
                }
            }
        }
    }
}
