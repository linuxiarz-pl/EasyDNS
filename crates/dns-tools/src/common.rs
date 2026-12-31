//! Shared helpers: resolver discovery, argument helpers, formatting, colours, JSON.
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use dns_core::client::Exchange;
use dns_core::proto::op::{Message, ResponseCode};
use dns_core::proto::rr::{Name, Record, RecordType};
use serde_json::{Value, json};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const EXIT_OK: u8 = 0;
pub const EXIT_USAGE: u8 = 1;
pub const EXIT_NO_REPLY: u8 = 9;
pub const EXIT_INTERNAL: u8 = 10;

/// Build a current-thread Tokio runtime and run `f`.
pub fn block_on<F: std::future::Future<Output = ExitCode>>(f: F) -> ExitCode {
    dns_core::quiet_broken_pipe();
    match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(rt) => rt.block_on(f),
        Err(e) => {
            eprintln!("cannot start runtime: {e}");
            ExitCode::from(EXIT_INTERNAL)
        }
    }
}

/// First nameserver from /etc/resolv.conf (or 127.0.0.1).
pub fn system_resolver() -> IpAddr {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|t| {
            t.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver"))
                .filter_map(|v| v.trim().split('%').next().and_then(|a| a.parse().ok()))
                .next()
        })
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

/// Resolve a server argument (IP, IP:port, [v6]:port, or host name via the system resolver).
pub async fn server_addr(s: &str, port: u16) -> Result<SocketAddr, String> {
    let s = s.trim_start_matches('@');
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    // dig syntax 1.2.3.4#5353
    if let Some((h, p)) = s.split_once('#')
        && let (Ok(ip), Ok(p)) = (h.parse::<IpAddr>(), p.parse::<u16>())
    {
        return Ok(SocketAddr::new(ip, p));
    }
    tokio::net::lookup_host((s, port))
        .await
        .map_err(|e| format!("cannot resolve server '{s}': {e}"))?
        .next()
        .ok_or_else(|| format!("cannot resolve server '{s}'"))
}

/// Parse a record type name or TYPEnnn.
pub fn parse_type(s: &str) -> Option<RecordType> {
    let u = s.to_ascii_uppercase();
    if let Some(n) = u.strip_prefix("TYPE") {
        return n.parse::<u16>().ok().map(RecordType::from);
    }
    u.parse::<RecordType>().ok().filter(|t| !matches!(t, RecordType::Unknown(_)))
}

/// Parse durations like `2s`, `500ms`, `5` (seconds).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    dns_config::duration::parse(s)
}

/// ANSI colours only on a TTY and when not disabled.
#[derive(Clone, Copy)]
pub struct Colors {
    pub on: bool,
}

impl Colors {
    pub fn detect(no_color: bool) -> Self {
        Self { on: !no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal() }
    }
    pub fn paint(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn rcode(&self, r: ResponseCode) -> String {
        let code = match r {
            ResponseCode::NoError => "32",
            ResponseCode::NXDomain => "33",
            _ => "31",
        };
        self.paint(code, &rcode_str(r))
    }
}

pub fn rcode_str(r: ResponseCode) -> String {
    match r {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::YXDomain => "YXDOMAIN".into(),
        ResponseCode::NotAuth => "NOTAUTH".into(),
        ResponseCode::NotZone => "NOTZONE".into(),
        ResponseCode::BADVERS => "BADVERS".into(),
        ResponseCode::BADCOOKIE => "BADCOOKIE".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

pub fn flags_str(m: &Message) -> String {
    let md = &m.metadata;
    let mut f = Vec::new();
    if md.message_type == dns_core::proto::op::MessageType::Response {
        f.push("qr");
    }
    for (on, n) in [
        (md.authoritative, "aa"),
        (md.truncation, "tc"),
        (md.recursion_desired, "rd"),
        (md.recursion_available, "ra"),
        (md.authentic_data, "ad"),
        (md.checking_disabled, "cd"),
    ] {
        if on {
            f.push(n);
        }
    }
    f.join(" ")
}

/// Zone-file style line for a record (dig formatting).
pub fn rr_line(r: &Record) -> String {
    let name = r.name.to_string();
    let pad = if name.len() < 24 { 24 - name.len() } else { 1 };
    format!("{name}{}{}\t{}\t{}\t{}", " ".repeat(pad), r.ttl, r.dns_class, r.record_type(), r.data)
}

pub fn rr_json(r: &Record) -> Value {
    json!({ "name": r.name.to_string(), "ttl": r.ttl, "class": r.dns_class.to_string(), "type": r.record_type().to_string(), "data": r.data.to_string() })
}

/// Structured representation of an exchange (for --json / --yaml).
pub fn exchange_json(ex: &Exchange) -> Value {
    let m = &ex.message;
    json!({
        "server": ex.server.to_string(),
        "transport": ex.transport,
        "query_time_ms": (ex.elapsed.as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
        "message_size": ex.size,
        "tsig_verified": ex.tsig_verified,
        "header": {
            "id": m.metadata.id,
            "opcode": format!("{:?}", m.metadata.op_code).to_uppercase(),
            "status": rcode_str(m.metadata.response_code),
            "flags": flags_str(m).split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>(),
        },
        "edns": m.edns.as_ref().map(|e| json!({ "version": e.version(), "udp_size": e.max_payload(), "do": e.flags().dnssec_ok })),
        "ede": dns_core::ede::of(m).map(|e| json!({ "code": e.code, "name": dns_core::ede::name(e.code), "text": e.text })),
        "cookie": dns_core::cookie::option_of(m).map(|c| data_encoding::HEXLOWER.encode(c)),
        "question": m.queries.iter().map(|q| json!({ "name": q.name.to_string(), "class": q.query_class.to_string(), "type": q.query_type.to_string() })).collect::<Vec<_>>(),
        "answer": m.answers.iter().map(rr_json).collect::<Vec<_>>(),
        "authority": m.authorities.iter().map(rr_json).collect::<Vec<_>>(),
        "additional": m.additionals.iter().map(rr_json).collect::<Vec<_>>(),
    })
}

/// Print JSON or YAML.
pub fn print_structured(v: &Value, yaml: bool) {
    if yaml {
        print!("{}", serde_norway::to_string(v).unwrap_or_default());
    } else {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    }
}

/// Parse a name, accepting IDN input.
pub fn name_arg(s: &str) -> Result<Name, String> {
    dns_core::names::parse_name(s).map_err(|e| e.to_string())
}

/// Error helper.
pub fn fail(tool: &str, code: u8, msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{tool}: {msg}");
    ExitCode::from(code)
}

/// Exit code for a transport error.
pub fn net_error(tool: &str, e: &dns_core::CoreError) -> ExitCode {
    match e {
        dns_core::CoreError::Timeout(_) | dns_core::CoreError::Io(_) => fail(tool, EXIT_NO_REPLY, format!("communications error: {e}")),
        _ => fail(tool, EXIT_INTERNAL, e),
    }
}

/// Order-insensitive set of (type, data) for comparisons.
pub fn rrset_key(records: &[Record]) -> Vec<String> {
    let mut v: Vec<String> = records.iter().map(|r| format!("{} {} {}", r.name.to_lowercase(), r.record_type(), r.data)).collect();
    v.sort();
    v.dedup();
    v
}

/// Percentile of sorted samples.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// TLS client config for the diagnostics tools: CA (+ extra roots) and optional SPKI pins,
/// or no verification with `--insecure`.
pub fn tool_tls_config(
    ca: Option<&[u8]>,
    insecure: bool,
    pins: &[String],
    alpn: &[&[u8]],
) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    if insecure {
        return dns_core::tls::client_config(ca, true, alpn).map_err(|e| e.to_string());
    }
    let pins = pins.iter().map(|p| dns_core::pin::parse_pin(p)).collect::<Result<Vec<_>, _>>()?;
    dns_core::pin::pinned_client_config(ca, &pins, alpn).map_err(|e| e.to_string())
}

/// Print a DoQ / DoH3 answer in the tools' common style.
pub fn print_quic_answer(tool: &str, what: &str, raw: &[u8], total_ms: f64, json: bool) -> std::process::ExitCode {
    let m = match dns_core::proto::op::Message::from_vec(raw) {
        Ok(m) => m,
        Err(e) => return fail(tool, EXIT_INTERNAL, format!("invalid DNS response: {e}")),
    };
    if json {
        print_structured(
            &serde_json::json!({ "transport": what, "total_ms": total_ms, "status": rcode_str(m.metadata.response_code),
                "answer": m.answers.iter().map(rr_json).collect::<Vec<_>>() }),
            false,
        );
    } else {
        println!(";; {what}, total {total_ms:.1} ms");
        println!(";; status {}  flags: {}", rcode_str(m.metadata.response_code), flags_str(&m));
        for r in &m.answers {
            println!("{}", rr_line(r));
        }
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helpers() {
        assert_eq!(parse_type("mx"), Some(RecordType::MX));
        assert_eq!(parse_type("TYPE65"), Some(RecordType::HTTPS));
        assert_eq!(parse_type("bogus"), None);
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 0.5), 3.0);
        assert_eq!(parse_duration("2s").unwrap().as_secs(), 2);
    }
    #[tokio::test]
    async fn server_parsing() {
        assert_eq!(server_addr("@1.1.1.1", 53).await.unwrap().port(), 53);
        assert_eq!(server_addr("127.0.0.1#5353", 53).await.unwrap().port(), 5353);
        assert_eq!(server_addr("[::1]:54", 53).await.unwrap().port(), 54);
    }
}
