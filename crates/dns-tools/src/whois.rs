//! `ewhois` / `easywhois` – RDAP (preferred) and WHOIS lookups.
//!
//! This is a separate component from the DNS engine: RDAP uses the IANA bootstrap
//! registry over HTTPS; classic WHOIS (TCP/43) is used with `--whois` or as fallback.
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "ewhois", version = VERSION, about = "EasyWhois – RDAP/WHOIS lookups for domains and IP addresses")]
pub struct Args {
    pub query: String,
    /// Use classic WHOIS (port 43) instead of RDAP
    #[arg(long)]
    pub whois: bool,
    /// WHOIS server (default: whois.iana.org with referral)
    #[arg(long)]
    pub server: Option<String>,
    #[arg(long, default_value = "15s")]
    pub timeout: String,
    #[arg(long)]
    pub json: bool,
}

async fn rdap(q: &str, timeout: Duration) -> Result<Value, String> {
    let (registry, key) = match q.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => ("https://data.iana.org/rdap/ipv4.json", q.to_string()),
        Ok(IpAddr::V6(_)) => ("https://data.iana.org/rdap/ipv6.json", q.to_string()),
        Err(_) => ("https://data.iana.org/rdap/dns.json", q.trim_end_matches('.').rsplit('.').next().unwrap_or("").to_ascii_lowercase()),
    };
    let (st, body) = dns_core::tls::https_get(registry, timeout, 4 * 1024 * 1024).await.map_err(|e| format!("RDAP bootstrap: {e}"))?;
    if st != 200 {
        return Err(format!("RDAP bootstrap HTTP {st}"));
    }
    let boot: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let mut base = None;
    for svc in boot["services"].as_array().into_iter().flatten() {
        let keys = svc[0].as_array().cloned().unwrap_or_default();
        let hit = keys.iter().filter_map(Value::as_str).any(|k| match q.parse::<IpAddr>() {
            Ok(ip) => k.parse::<ipnet_lite::Net>().map(|n| n.contains(ip)).unwrap_or(false),
            Err(_) => k.eq_ignore_ascii_case(&key),
        });
        if hit {
            base = svc[1].as_array().and_then(|u| u.iter().filter_map(Value::as_str).find(|u| u.starts_with("https://"))).map(String::from);
            break;
        }
    }
    let base = base.ok_or("no RDAP service found for this query")?;
    let kind = if q.parse::<IpAddr>().is_ok() { "ip" } else { "domain" };
    let url = format!("{}/{kind}/{}", base.trim_end_matches('/'), q.trim_end_matches('.'));
    let (st, body) = dns_core::tls::https_get(&url, timeout, 4 * 1024 * 1024).await.map_err(|e| format!("{url}: {e}"))?;
    if st == 404 {
        return Err("not found".into());
    }
    if st != 200 {
        return Err(format!("{url}: HTTP {st}"));
    }
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

mod ipnet_lite {
    use std::net::IpAddr;
    pub struct Net(IpAddr, u8);
    impl std::str::FromStr for Net {
        type Err = ();
        fn from_str(s: &str) -> Result<Self, ()> {
            let (a, p) = s.split_once('/').ok_or(())?;
            Ok(Net(a.parse().map_err(|_| ())?, p.parse().map_err(|_| ())?))
        }
    }
    impl Net {
        pub fn contains(&self, ip: IpAddr) -> bool {
            match (self.0, ip) {
                (IpAddr::V4(n), IpAddr::V4(i)) => self.1 <= 32 && (self.1 == 0 || (u32::from(n) ^ u32::from(i)) >> (32 - self.1) == 0),
                (IpAddr::V6(n), IpAddr::V6(i)) => self.1 <= 128 && (self.1 == 0 || (u128::from(n) ^ u128::from(i)) >> (128 - self.1) == 0),
                _ => false,
            }
        }
    }
}

async fn whois43(server: &str, q: &str, timeout: Duration) -> Result<String, String> {
    let fut = async {
        let mut s = tokio::net::TcpStream::connect((server, 43)).await.map_err(|e| format!("{server}: {e}"))?;
        s.write_all(format!("{q}\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        s.take(1024 * 1024).read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf).to_string())
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| format!("{server}: timeout"))?
}

fn summarise(v: &Value) {
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("-").to_string();
    println!("Handle:   {}", s("/handle"));
    if let Some(n) = v.get("ldhName").and_then(Value::as_str) {
        println!("Domain:   {n}");
    }
    if let (Some(a), Some(b)) = (v.get("startAddress").and_then(Value::as_str), v.get("endAddress").and_then(Value::as_str)) {
        println!("Range:    {a} - {b}");
    }
    if let Some(n) = v.get("name").and_then(Value::as_str) {
        println!("Name:     {n}");
    }
    for st in v["status"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        println!("Status:   {st}");
    }
    for ev in v["events"].as_array().into_iter().flatten() {
        println!("Event:    {:<20} {}", ev["eventAction"].as_str().unwrap_or(""), ev["eventDate"].as_str().unwrap_or(""));
    }
    for ns in v["nameservers"].as_array().into_iter().flatten() {
        println!("NS:       {}", ns["ldhName"].as_str().unwrap_or(""));
    }
    for e in v["entities"].as_array().into_iter().flatten() {
        let roles: Vec<&str> = e["roles"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let fname = e
            .pointer("/vcardArray/1")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|x| x[0] == "fn"))
            .and_then(|x| x[3].as_str())
            .unwrap_or("-");
        println!("Entity:   {:<30} {}", fname, roles.join(","));
    }
}

pub fn main() -> ExitCode {
    block_on(run(Args::parse()))
}

pub async fn run(a: Args) -> ExitCode {
    let timeout = parse_duration(&a.timeout).unwrap_or(Duration::from_secs(15));
    if !a.whois {
        match rdap(&a.query, timeout).await {
            Ok(v) => {
                if a.json {
                    print_structured(&v, false);
                } else {
                    summarise(&v);
                }
                return ExitCode::SUCCESS;
            }
            Err(e) if e == "not found" => return fail("ewhois", 1, "no match"),
            Err(e) => eprintln!("ewhois: RDAP failed ({e}); falling back to WHOIS"),
        }
    }
    let first = a.server.clone().unwrap_or_else(|| "whois.iana.org".into());
    let mut text = match whois43(&first, &a.query, timeout).await {
        Ok(t) => t,
        Err(e) => return fail("ewhois", EXIT_NO_REPLY, e),
    };
    if a.server.is_none()
        && let Some(refer) =
            text.lines().find_map(|l| l.strip_prefix("refer:").or_else(|| l.strip_prefix("whois:")).map(|s| s.trim().to_string()))
        && let Ok(t) = whois43(&refer, &a.query, timeout).await
    {
        text = t;
    }
    if a.json {
        print_structured(&serde_json::json!({ "query": a.query, "whois": text }), false);
    } else {
        print!("{text}");
    }
    ExitCode::SUCCESS
}
