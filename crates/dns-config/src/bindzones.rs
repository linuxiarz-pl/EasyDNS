//! Reading BIND `named.conf` files directly: `zone`, `acl`, `key`, `masters`/`primaries`
//! lists, `include` and `options { directory ... }`.
//!
//! ```text
//! acl internal { 10.0.0.0/8; 192.168.0.0/16; };
//! zone "example.com" {
//!     type primary;                        // master | primary | slave | secondary | forward
//!     file "db.example.com";              // relative to options.directory or this file
//!     allow-transfer { 192.0.2.2; key xfr-key; };
//!     also-notify { 192.0.2.2; };
//!     allow-update { key ddns-key; };      // or update-policy { grant ... ; };
//! };
//! zone "example.net" { type secondary; primaries { 192.0.2.1 port 5353 key xfr-key; }; };
//! ```
//!
//! Options that EasyDNS does not translate are reported as warnings (logged when the file is
//! loaded), never silently changed in meaning. Constructs whose meaning cannot be kept -
//! negated ACL elements (`!10.1.2.3`), `view` - are errors.
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::bindconf::{Tok, tokenize};
use crate::include::IncludeFile;
use crate::update_policy::UpdateRule;
use crate::{ForwardZoneConfig, ZoneConfig, ZoneType};

/// A statement: words, then an optional `{ ... }` block of statements.
#[derive(Debug, Clone)]
struct Stmt {
    words: Vec<String>,
    block: Option<Vec<Stmt>>,
    line: usize,
}

type Err = (usize, String);

fn parse_block(toks: &[(Tok, usize)], i: &mut usize, nested: bool) -> Result<Vec<Stmt>, Err> {
    let mut out = Vec::new();
    loop {
        let Some((t, line)) = toks.get(*i) else {
            return if nested { Err((toks.last().map_or(0, |t| t.1), "missing '}'".into())) } else { Ok(out) };
        };
        let line = *line;
        match t {
            Tok::Close if nested => {
                *i += 1;
                return Ok(out);
            }
            Tok::Close => return Err((line, "unexpected '}'".into())),
            Tok::Semi => {
                *i += 1;
                continue;
            }
            _ => {}
        }
        let mut s = Stmt { words: Vec::new(), block: None, line };
        loop {
            let Some((t, l)) = toks.get(*i) else { return Err((line, "missing ';'".into())) };
            match t {
                Tok::Word(w) | Tok::Str(w) => {
                    s.words.push(w.clone());
                    *i += 1;
                }
                Tok::Open => {
                    *i += 1;
                    s.block = Some(parse_block(toks, i, true)?);
                    // trailing words after the block (`primaries { ... } ;`) are not used
                }
                Tok::Semi => {
                    *i += 1;
                    break;
                }
                Tok::Close => return Err((*l, "missing ';' before '}'".into())),
            }
        }
        out.push(s);
    }
}

const TOP: &[&str] = &[
    "key",
    "zone",
    "acl",
    "options",
    "include",
    "masters",
    "primaries",
    "logging",
    "controls",
    "view",
    "server",
    "statistics-channels",
    "trust-anchors",
    "managed-keys",
    "dnssec-policy",
    "tls",
    "http",
    "remote-servers",
];

/// True when `text` starts with a named.conf statement other than only `key` statements
/// (key-only files keep using the simpler key reader).
pub(crate) fn looks_like_named_conf(text: &str) -> bool {
    let Ok(t) = tokenize(text) else { return false };
    let mut words = t.iter().filter_map(|(t, _)| match t {
        Tok::Word(w) => Some(w.as_str()),
        _ => None,
    });
    let first = words.next();
    first.is_some_and(|w| TOP.contains(&w)) && t.iter().any(|(t, _)| matches!(t, Tok::Word(w) if w != "key" && TOP.contains(&w.as_str())))
}

/// Address-match list -> ACL strings (and keys mentioned with `key name`).
fn match_list(items: &[Stmt], what: &str) -> Result<(Vec<String>, Vec<String>), Err> {
    let (mut acl, mut keys) = (Vec::new(), Vec::new());
    for it in items {
        let w: Vec<&str> = it.words.iter().map(String::as_str).collect();
        match w.as_slice() {
            ["key", k] => keys.push((*k).to_string()),
            [x] if x.starts_with('!') => return Err((it.line, format!("{what}: negated element '{x}' cannot be translated safely"))),
            ["any"] => acl.push("any".into()),
            ["none"] => {}
            ["localhost"] => acl.extend(["127.0.0.0/8".to_string(), "::1/128".to_string()]),
            ["localnets"] => return Err((it.line, format!("{what}: 'localnets' depends on the host's interfaces; list the networks"))),
            [x] if x.parse::<IpAddr>().is_ok() || x.parse::<ipnet::IpNet>().is_ok() => acl.push((*x).to_string()),
            [name] => acl.push(format!("acl:{name}")),
            _ if it.block.is_some() => return Err((it.line, format!("{what}: nested lists are not supported"))),
            _ => return Err((it.line, format!("{what}: cannot read '{}'", w.join(" ")))),
        }
    }
    Ok((acl, keys))
}

/// `ip [port N] [key K]` entries; named lists are resolved through `lists`.
fn servers(items: &[Stmt], lists: &BTreeMap<String, Vec<Stmt>>, what: &str, depth: u32) -> Result<(Vec<SocketAddr>, Option<String>), Err> {
    let (mut out, mut key) = (Vec::new(), None);
    for it in items {
        let w: Vec<&str> = it.words.iter().map(String::as_str).collect();
        let Some(first) = w.first() else { continue };
        let Ok(ip) = first.parse::<IpAddr>() else {
            // reference to a `primaries name { ... };` list
            let list = lists.get(*first).ok_or_else(|| (it.line, format!("{what}: unknown server list '{first}'")))?;
            if depth > 4 {
                return Err((it.line, format!("{what}: server lists nested too deeply")));
            }
            let (a, k) = servers(list, lists, what, depth + 1)?;
            out.extend(a);
            key = key.or(k);
            continue;
        };
        let mut port = 53u16;
        let mut j = 1;
        while j < w.len() {
            match (w[j], w.get(j + 1)) {
                ("port", Some(p)) => port = p.parse().map_err(|_| (it.line, format!("{what}: bad port '{p}'")))?,
                ("key", Some(k)) => key = Some((*k).to_string()),
                (other, _) => return Err((it.line, format!("{what}: unsupported '{other}'"))),
            }
            j += 2;
        }
        out.push(SocketAddr::new(ip, port));
    }
    Ok((out, key))
}

fn block<'a>(s: &'a Stmt, what: &str) -> Result<&'a [Stmt], Err> {
    s.block.as_deref().ok_or_else(|| (s.line, format!("{what}: expected '{{ ... }}'")))
}

/// Parse a named.conf-style file. `path` locates relative zone files; `warnings` collects
/// options that were not translated.
pub(crate) fn parse(text: &str, path: &Path, warnings: &mut Vec<String>) -> Result<IncludeFile, Err> {
    let toks = tokenize(text)?;
    let mut i = 0;
    let stmts = parse_block(&toks, &mut i, false)?;
    let mut inc = IncludeFile::default();
    let mut directory: Option<PathBuf> = None;
    let mut lists: BTreeMap<String, Vec<Stmt>> = BTreeMap::new();
    let here = path.parent().map(Path::to_path_buf).unwrap_or_default();
    // first pass: options, named server lists, keys
    for s in &stmts {
        match s.words.first().map(String::as_str) {
            Some("options") => {
                for o in block(s, "options")? {
                    if o.words.first().map(String::as_str) == Some("directory") {
                        directory = o.words.get(1).map(PathBuf::from);
                    } else {
                        warnings.push(format!(
                            "line {}: options {} is not translated (use the EasyDNS configuration)",
                            o.line,
                            o.words.join(" ")
                        ));
                    }
                }
            }
            Some("masters" | "primaries" | "remote-servers") if s.words.len() >= 2 && s.block.is_some() => {
                lists.insert(s.words[1].clone(), s.block.clone().unwrap_or_default());
            }
            _ => {}
        }
    }
    let base = match &directory {
        Some(d) if d.is_absolute() => d.clone(),
        Some(d) => here.join(d),
        None => here.clone(),
    };
    for s in &stmts {
        let kw = s.words.first().map(String::as_str).unwrap_or("");
        match kw {
            "options" | "masters" | "primaries" | "remote-servers" => {}
            "key" => {
                // reuse the key reader on this statement's source
                let name = s.words.get(1).ok_or((s.line, "key: expected a name".to_string()))?;
                let (mut alg, mut secret) = (None, None);
                for o in block(s, "key")? {
                    match (o.words.first().map(String::as_str), o.words.get(1)) {
                        (Some("algorithm"), Some(v)) => alg = Some(v.to_ascii_lowercase()),
                        (Some("secret"), Some(v)) => secret = Some(v.split_whitespace().collect::<String>()),
                        _ => return Err((o.line, format!("key \"{name}\": unsupported option '{}'", o.words.join(" ")))),
                    }
                }
                let (Some(algorithm), Some(secret)) = (alg, secret) else {
                    return Err((s.line, format!("key \"{name}\": needs algorithm and secret")));
                };
                inc.keys.push(crate::KeyConfig {
                    name: name.clone(),
                    algorithm,
                    secret: format!("base64:{secret}"),
                    allow_md5: false,
                    imported_from: Some(path.display().to_string()),
                    from_api: false,
                });
            }
            "acl" => {
                let name = s.words.get(1).ok_or((s.line, "acl: expected a name".to_string()))?;
                let (acl, keys) = match_list(block(s, "acl")?, &format!("acl {name}"))?;
                if !keys.is_empty() {
                    return Err((s.line, format!("acl {name}: keys inside ACLs are not supported")));
                }
                inc.acls.insert(name.clone(), acl);
            }
            "include" => {
                let f = s.words.get(1).ok_or((s.line, "include: expected a file".to_string()))?;
                let p = Path::new(f);
                inc.include.push(if p.is_absolute() { f.clone() } else { here.join(p).display().to_string() });
            }
            "zone" => zone(s, &base, &lists, &mut inc, warnings)?,
            "view" => return Err((s.line, "BIND views are not translated: define EasyDNS views and the zones' `views:`".into())),
            other => warnings.push(format!("line {}: statement '{other}' is ignored", s.line)),
        }
    }
    Ok(inc)
}

fn zone(s: &Stmt, base: &Path, lists: &BTreeMap<String, Vec<Stmt>>, inc: &mut IncludeFile, warnings: &mut Vec<String>) -> Result<(), Err> {
    let name = s.words.get(1).cloned().ok_or((s.line, "zone: expected a name".to_string()))?;
    if let Some(class) = s.words.get(2).filter(|c| !c.eq_ignore_ascii_case("IN")) {
        return Err((s.line, format!("zone {name}: class {class} is not supported")));
    }
    let what = format!("zone {name}");
    let opts = block(s, &what)?;
    let get = |k: &str| opts.iter().find(|o| o.words.first().map(String::as_str) == Some(k));
    let ztype =
        get("type").and_then(|o| o.words.get(1)).map(|t| t.to_ascii_lowercase()).ok_or((s.line, format!("{what}: missing type")))?;
    if ztype == "forward" {
        let fw = get("forwarders").ok_or((s.line, format!("{what}: forward zone without forwarders")))?;
        let (addrs, _) = servers(block(fw, &what)?, lists, &what, 0)?;
        inc.forward_zones.push(ForwardZoneConfig {
            domain: name,
            upstreams: addrs.iter().map(|a| a.to_string()).collect(),
            strategy: Default::default(),
            clients: Vec::new(),
            fallback_recursion: get("forward").and_then(|o| o.words.get(1)).is_none_or(|v| v != "only"),
        });
        return Ok(());
    }
    let zone_type = match ztype.as_str() {
        "master" | "primary" => ZoneType::Primary,
        "slave" | "secondary" => ZoneType::Secondary,
        "hint" => {
            warnings.push(format!("line {}: {what}: hint zones are replaced by recursion.root_hints", s.line));
            return Ok(());
        }
        other => return Err((s.line, format!("{what}: type {other} is not supported"))),
    };
    let mut z: ZoneConfig = serde_json::from_value(
        serde_json::json!({ "name": name, "type": if zone_type == ZoneType::Primary { "primary" } else { "secondary" } }),
    )
    .map_err(|e| (s.line, e.to_string()))?;
    for o in opts {
        let key = o.words.first().map(String::as_str).unwrap_or("");
        let arg = o.words.get(1).map(String::as_str);
        match key {
            "type" => {}
            "file" => {
                let f = arg.ok_or((o.line, format!("{what}: file needs a path")))?;
                let p = Path::new(f);
                z.file = Some(if p.is_absolute() { p.to_path_buf() } else { base.join(p) });
            }
            "masters" | "primaries" => {
                let (addrs, k) = servers(block(o, &what)?, lists, &what, 0)?;
                z.primaries = addrs;
                if k.is_some() {
                    z.transfer.tsig_key = k;
                }
            }
            "allow-transfer" => {
                let (acl, keys) = match_list(block(o, &what)?, &format!("{what} allow-transfer"))?;
                z.transfer_acl = if acl.is_empty() && !keys.is_empty() { vec!["any".into()] } else { acl };
                z.transfer_tsig_key = keys.into_iter().next();
            }
            "also-notify" => z.notify = servers(block(o, &what)?, lists, &what, 0)?.0,
            "allow-notify" => z.allow_notify = match_list(block(o, &what)?, &format!("{what} allow-notify"))?.0,
            "allow-update" => {
                let (acl, keys) = match_list(block(o, &what)?, &format!("{what} allow-update"))?;
                z.update_acl = acl;
                z.update_keys = keys;
            }
            "allow-update-forwarding" => {
                z.allow_update_forwarding = match_list(block(o, &what)?, &format!("{what} allow-update-forwarding"))?.0
            }
            "update-policy" => {
                if arg == Some("local") {
                    warnings.push(format!("line {}: {what}: update-policy local is not translated", o.line));
                    continue;
                }
                for r in block(o, &what)? {
                    let text = r.words.join(" ");
                    let rule = UpdateRule::parse(&text).map_err(|e| (r.line, format!("{what}: update-policy '{text}': {e}")))?;
                    z.update_policy.push(rule);
                }
            }
            "notify" if arg.is_some_and(|v| v == "no") => z.notify.clear(),
            "notify" | "check-names" | "zone-statistics" | "journal" | "max-journal-size" | "ixfr-from-differences" => {
                warnings.push(format!("line {}: {what}: '{}' not translated (EasyDNS default applies)", o.line, o.words.join(" ")));
            }
            "dnssec-policy" | "inline-signing" | "auto-dnssec" | "key-directory" => {
                warnings.push(format!(
                    "line {}: {what}: DNSSEC settings are not translated; add a `dnssec:` block (keys cannot be imported)",
                    o.line
                ));
            }
            other => warnings.push(format!("line {}: {what}: option '{other}' is not translated", o.line)),
        }
    }
    if zone_type == ZoneType::Primary && z.file.is_none() {
        return Err((s.line, format!("{what}: primary zone without file")));
    }
    if zone_type == ZoneType::Secondary && z.primaries.is_empty() {
        return Err((s.line, format!("{what}: secondary zone without primaries")));
    }
    inc.zones.push(z);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CONF: &str = r#"
options { directory "/var/cache/bind"; recursion no; };
key "xfr-key" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };
acl internal { 10.0.0.0/8; 192.168.1.5; };
primaries upstream { 192.0.2.1; 192.0.2.9 port 5353; };
zone "example.com" IN {
    type master;
    file "db.example.com";
    allow-transfer { internal; key xfr-key; };
    also-notify { 192.0.2.2; 198.51.100.7 port 5300; };
    update-policy { grant ddns-key zonesub ANY; grant certbot. name _acme-challenge.example.com. TXT; };
    notify yes;
};
zone "example.net" { type slave; masters { upstream; 203.0.113.4 key xfr-key; }; file "/var/lib/bind/example.net"; allow-update-forwarding { internal; }; };
zone "corp" { type forward; forward only; forwarders { 10.1.1.1; 10.1.1.2 port 5353; }; };
zone "." { type hint; file "root.hints"; };
include "/etc/bind/named.conf.local";
logging { channel x { file "/dev/null"; }; };
"#;

    #[test]
    fn translates_named_conf() {
        assert!(looks_like_named_conf(CONF));
        assert!(!looks_like_named_conf("key \"a\" { algorithm hmac-sha256; secret \"eA==\"; };"));
        let mut w = Vec::new();
        let inc = parse(CONF, Path::new("/etc/bind/named.conf"), &mut w).unwrap();
        assert_eq!(inc.keys.len(), 1);
        assert_eq!(inc.acls["internal"], vec!["10.0.0.0/8", "192.168.1.5"]);
        assert_eq!(inc.zones.len(), 2);
        let p = &inc.zones[0];
        assert_eq!(p.zone_type, ZoneType::Primary);
        assert_eq!(p.file.as_deref(), Some(Path::new("/var/cache/bind/db.example.com")));
        assert_eq!(p.transfer_acl, vec!["acl:internal"]);
        assert_eq!(p.transfer_tsig_key.as_deref(), Some("xfr-key"));
        assert_eq!(p.notify.len(), 2);
        assert_eq!(p.notify[1].port(), 5300);
        assert_eq!(p.update_policy.len(), 2);
        let s = &inc.zones[1];
        assert_eq!(s.primaries.iter().map(|a| a.to_string()).collect::<Vec<_>>(), vec!["192.0.2.1:53", "192.0.2.9:5353", "203.0.113.4:53"]);
        assert_eq!(s.transfer.tsig_key.as_deref(), Some("xfr-key"));
        assert_eq!(s.allow_update_forwarding, vec!["acl:internal"]);
        assert_eq!(inc.forward_zones[0].upstreams, vec!["10.1.1.1:53", "10.1.1.2:5353"]);
        assert!(!inc.forward_zones[0].fallback_recursion, "forward only");
        assert_eq!(inc.include, vec!["/etc/bind/named.conf.local"]);
        assert!(
            w.iter().any(|x| x.contains("recursion")) && w.iter().any(|x| x.contains("hint")) && w.iter().any(|x| x.contains("logging"))
        );
    }

    #[test]
    fn refuses_what_cannot_be_kept() {
        let mut w = Vec::new();
        let e = parse("zone \"a\" { type master; file \"a\"; allow-transfer { !10.0.0.1; any; }; };", Path::new("x"), &mut w).unwrap_err();
        assert!(e.1.contains("negated"), "{e:?}");
        assert!(parse("view x { };", Path::new("x"), &mut w).is_err());
        assert!(parse("zone \"a\" { type slave; };", Path::new("x"), &mut w).unwrap_err().1.contains("primaries"));
        assert!(parse("zone \"a\" { type master; file \"a\" };", Path::new("x"), &mut w).is_err());
        assert!(parse("zone \"a\" { type stub; };", Path::new("x"), &mut w).is_err());
    }
}
