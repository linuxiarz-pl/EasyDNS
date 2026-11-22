//! Root hints: built-in copy and file loading.
use std::net::IpAddr;
use std::path::Path;

use dns_core::proto::rr::{Name, RData, Record};

/// Built-in root hints (same content as `config/root.hints`).
pub const BUILTIN: &str = include_str!("../../../config/root.hints");

/// Parse root hints text.
pub fn parse(text: &str) -> Result<Vec<Record>, String> {
    dns_core::zonefile::parse_str(text, &Name::root(), None).map_err(|e| e.to_string())
}

/// Load root hints from a file, or the built-in copy.
pub fn load(path: Option<&Path>) -> Result<Vec<Record>, String> {
    match path {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            parse(&text)
        }
        None => parse(BUILTIN),
    }
}

/// Extract (NS name, addresses) for the root zone.
pub fn root_servers(hints: &[Record]) -> Result<Vec<(Name, Vec<IpAddr>)>, String> {
    let mut out: Vec<(Name, Vec<IpAddr>)> = Vec::new();
    for r in hints {
        if let RData::NS(ns) = &r.data {
            if r.name.is_root() {
                out.push((ns.0.clone(), Vec::new()));
            }
        }
    }
    for r in hints {
        if let Some(ip) = r.data.ip_addr() {
            if let Some(e) = out.iter_mut().find(|(n, _)| n.eq_ignore_root_case(&r.name)) {
                e.1.push(ip);
            }
        }
    }
    out.retain(|(_, a)| !a.is_empty());
    if out.is_empty() {
        return Err("root hints contain no usable root server addresses".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn builtin_hints() {
        let r = super::root_servers(&super::load(None).unwrap()).unwrap();
        assert_eq!(r.len(), 13);
        assert!(r.iter().all(|(_, a)| a.len() == 2));
    }
}
