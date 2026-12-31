//! Zone-file pre-processor for record types the hickory text parser does not accept:
//! DNSKEY, CDNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, DNAME and RFC 3597 generic syntax
//! (`TYPE65534 \# 3 abcdef`, or `\#` RDATA for any type).
//!
//! Every record line is re-emitted with an explicit owner so that removing a special
//! line never changes which owner a following continuation line inherits.
use data_encoding::{BASE32_DNSSEC, BASE64, HEXUPPER_PERMISSIVE};
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, Nsec3HashAlgorithm, PublicKey as _, PublicKeyBuf};
use hickory_proto::rr::rdata::NULL;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::binary::{BinDecoder, Restrict};

use crate::{CoreError, CoreResult};

const SPECIAL: &[&str] = &["DNSKEY", "CDNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNAME", "CDS"];

/// Split text into logical lines: comments removed, parenthesised continuations joined.
/// Yields (starts_with_whitespace, tokens) per line, keeping quoted strings intact. An
/// iterator, so a large file is never held as one list of tokens.
fn logical_lines(text: &str) -> LogicalLines<'_> {
    LogicalLines { chars: text.chars().peekable(), done: false }
}

struct LogicalLines<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    done: bool,
}

impl Iterator for LogicalLines<'_> {
    type Item = (bool, Vec<String>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut tokens: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut depth = 0i32;
        let mut in_quote = false;
        let mut escaped = false;
        let mut line_start_ws: Option<bool> = None;
        let flush_tok = |cur: &mut String, tokens: &mut Vec<String>| {
            if !cur.is_empty() {
                tokens.push(std::mem::take(cur));
            }
        };
        let chars = &mut self.chars;
        while let Some(c) = chars.next() {
            if line_start_ws.is_none() && c != '\n' {
                line_start_ws = Some(c == ' ' || c == '\t');
            }
            if in_quote {
                cur.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_quote = false;
                }
                continue;
            }
            match c {
                '"' => {
                    in_quote = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push(c);
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                }
                ';' => {
                    while let Some(&n) = chars.peek() {
                        if n == '\n' {
                            break;
                        }
                        chars.next();
                    }
                }
                '(' => {
                    flush_tok(&mut cur, &mut tokens);
                    depth += 1;
                }
                ')' => {
                    flush_tok(&mut cur, &mut tokens);
                    depth -= 1;
                }
                '\n' => {
                    flush_tok(&mut cur, &mut tokens);
                    if depth <= 0 {
                        depth = 0;
                        if !tokens.is_empty() {
                            return Some((line_start_ws.unwrap_or(false), tokens));
                        }
                        line_start_ws = None;
                    }
                }
                ' ' | '\t' | '\r' => flush_tok(&mut cur, &mut tokens),
                _ => cur.push(c),
            }
        }
        self.done = true;
        flush_tok(&mut cur, &mut tokens);
        (!tokens.is_empty()).then(|| (line_start_ws.unwrap_or(false), tokens))
    }
}

fn absolute(s: &str, origin: &Name) -> CoreResult<Name> {
    if s == "@" {
        return Ok(origin.clone());
    }
    let n = crate::names::from_ascii_lenient(s).map_err(|e| CoreError::ZoneFile(format!("bad name '{s}': {e}")))?;
    if s.ends_with('.') { Ok(n) } else { n.append_domain(origin).map_err(|e| CoreError::ZoneFile(e.to_string())) }
}

/// Common record types read here directly: much faster than the generic parser, which
/// keeps every record in a sorted map keyed by name. `None` (escapes, unusual syntax,
/// other types) leaves the line to the generic parser, so the result is the same.
fn fast(tu: &str, rd: &[String], origin: &Name) -> Option<RData> {
    use hickory_proto::rr::rdata::{A, AAAA, ANAME, CNAME, MX, NS, PTR, SRV, TXT};
    let name = |s: &str| -> Option<Name> { if s.contains('\\') { None } else { absolute(s, origin).ok() } };
    match (tu, rd) {
        ("A", [a]) => a.parse::<std::net::Ipv4Addr>().ok().map(|a| RData::A(A(a))),
        ("AAAA", [a]) => a.parse::<std::net::Ipv6Addr>().ok().map(|a| RData::AAAA(AAAA(a))),
        ("NS", [n]) => name(n).map(|n| RData::NS(NS(n))),
        ("CNAME", [n]) => name(n).map(|n| RData::CNAME(CNAME(n))),
        ("ANAME" | "ALIAS", [n]) => name(n).map(|n| RData::ANAME(ANAME(n))),
        ("PTR", [n]) => name(n).map(|n| RData::PTR(PTR(n))),
        ("MX", [p, n]) => Some(RData::MX(MX::new(p.parse().ok()?, name(n)?))),
        ("SOA", [m, r, serial, refresh, retry, expire, minimum]) => {
            let t = |s: &str| crate::proto::serialize::txt::parse_ttl(s).ok();
            Some(RData::SOA(hickory_proto::rr::rdata::SOA::new(
                name(m)?,
                name(r)?,
                serial.parse().ok()?,
                i32::try_from(t(refresh)?).ok()?,
                i32::try_from(t(retry)?).ok()?,
                i32::try_from(t(expire)?).ok()?,
                t(minimum)?,
            )))
        }
        ("SRV", [p, w, port, n]) => Some(RData::SRV(SRV::new(p.parse().ok()?, w.parse().ok()?, port.parse().ok()?, name(n)?))),
        ("TXT", toks) if !toks.is_empty() => {
            let mut v = Vec::with_capacity(toks.len());
            for t in toks {
                if t.contains('\\') {
                    return None;
                }
                let s = match t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
                    Some(inner) if !inner.contains('"') => inner,
                    _ if t.contains('"') => return None,
                    _ => t.as_str(),
                };
                if s.len() > 255 {
                    return None;
                }
                v.push(s.to_string());
            }
            Some(RData::TXT(TXT::new(v)))
        }
        _ => None,
    }
}

fn is_ttl(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit()) && crate::proto::serialize::txt::parse_ttl(s).is_ok()
}

fn is_class(s: &str) -> bool {
    ["IN", "CH", "HS", "NONE", "ANY"].iter().any(|c| s.eq_ignore_ascii_case(c))
}

fn parse_alg(s: &str) -> CoreResult<Algorithm> {
    if let Ok(n) = s.parse::<u8>() {
        return Ok(Algorithm::from_u8(n));
    }
    let n = match s.to_ascii_uppercase().as_str() {
        "RSASHA1" => 5,
        "RSASHA1-NSEC3-SHA1" | "NSEC3RSASHA1" => 7,
        "RSASHA256" => 8,
        "RSASHA512" => 10,
        "ECDSAP256SHA256" => 13,
        "ECDSAP384SHA384" => 14,
        "ED25519" => 15,
        "ED448" => 16,
        other => return Err(CoreError::ZoneFile(format!("unknown DNSSEC algorithm {other}"))),
    };
    Ok(Algorithm::from_u8(n))
}

/// RRSIG times: YYYYMMDDHHmmSS or a plain integer.
fn parse_time(s: &str) -> CoreResult<u32> {
    if s.len() == 14 && s.chars().all(|c| c.is_ascii_digit()) {
        let p = |a: usize, b: usize| s[a..b].parse::<i64>().unwrap_or(0);
        let (y, mo, d, h, mi, se) = (p(0, 4), p(4, 6), p(6, 8), p(8, 10), p(10, 12), p(12, 14));
        // days from civil (H. Hinnant)
        let y2 = if mo <= 2 { y - 1 } else { y };
        let era = y2.div_euclid(400);
        let yoe = y2 - era * 400;
        let mp = (mo + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        return Ok((days * 86_400 + h * 3600 + mi * 60 + se) as u32);
    }
    s.parse::<u32>().map_err(|_| CoreError::ZoneFile(format!("bad RRSIG time '{s}'")))
}

fn parse_types(toks: &[String]) -> CoreResult<Vec<RecordType>> {
    toks.iter()
        .map(|t| {
            let u = t.to_ascii_uppercase();
            if let Some(n) = u.strip_prefix("TYPE") {
                return n.parse::<u16>().map(RecordType::from).map_err(|_| CoreError::ZoneFile(format!("bad type {t}")));
            }
            u.parse::<RecordType>().map_err(|_| CoreError::ZoneFile(format!("bad type {t}")))
        })
        .collect()
}

fn generic(rtype: RecordType, rd: &[String]) -> CoreResult<RData> {
    // \# <len> <hex...>
    let len: usize = rd.get(1).and_then(|l| l.parse().ok()).ok_or_else(|| CoreError::ZoneFile("bad \\# length".into()))?;
    let hex: String = rd[2..].concat();
    let bytes = HEXUPPER_PERMISSIVE.decode(hex.as_bytes()).map_err(|_| CoreError::ZoneFile("bad \\# hex data".into()))?;
    if bytes.len() != len {
        return Err(CoreError::ZoneFile(format!("\\# length {len} does not match data ({} bytes)", bytes.len())));
    }
    if matches!(rtype, RecordType::Unknown(_)) {
        return Ok(RData::Unknown { code: rtype, rdata: NULL::with(bytes) });
    }
    let mut d = BinDecoder::new(&bytes);
    RData::read(&mut d, rtype, Restrict::new(len as u16)).map_err(|e| CoreError::ZoneFile(format!("invalid {rtype} RDATA: {e}")))
}

fn special(rtype: &str, rd: &[String], origin: &Name) -> CoreResult<RData> {
    let need = |n: usize| -> CoreResult<()> {
        if rd.len() < n { Err(CoreError::ZoneFile(format!("{rtype}: expected at least {n} fields"))) } else { Ok(()) }
    };
    let num = |s: &String| -> CoreResult<u32> { s.parse::<u32>().map_err(|_| CoreError::ZoneFile(format!("{rtype}: bad number '{s}'"))) };
    Ok(match rtype {
        "DNAME" => {
            need(1)?;
            let t = if rd[0] == "@" {
                origin.clone()
            } else {
                Name::parse(&rd[0], Some(origin)).map_err(|e| CoreError::ZoneFile(format!("DNAME: {e}")))?
            };
            return crate::dname::record(Name::root(), 0, &t).map(|r| r.data);
        }
        "CDS" => {
            need(4)?;
            let tag = num(&rd[0])? as u16;
            let alg = parse_alg(&rd[1])?;
            let dt = num(&rd[2])? as u8;
            let digest = HEXUPPER_PERMISSIVE.decode(rd[3..].concat().as_bytes()).map_err(|_| CoreError::ZoneFile("CDS: bad hex".into()))?;
            let alg = (alg != Algorithm::Unknown(0)).then_some(alg);
            RData::DNSSEC(DNSSECRData::CDS(hickory_proto::dnssec::rdata::CDS::new(
                tag,
                alg,
                hickory_proto::dnssec::DigestType::from(dt),
                digest,
            )))
        }
        "DNSKEY" | "CDNSKEY" => {
            need(4)?;
            let flags = num(&rd[0])? as u16;
            let alg = parse_alg(&rd[2])?;
            let key = BASE64.decode(rd[3..].concat().as_bytes()).map_err(|_| CoreError::ZoneFile("DNSKEY: bad base64".into()))?;
            let k = DNSKEY::with_flags(flags, PublicKeyBuf::new(key, alg));
            if rtype == "DNSKEY" {
                RData::DNSSEC(DNSSECRData::DNSKEY(k))
            } else {
                // RFC 8078 delete request: algorithm 0
                let alg = (alg != Algorithm::Unknown(0)).then_some(alg);
                let pk = k.public_key().public_bytes().to_vec();
                RData::DNSSEC(DNSSECRData::CDNSKEY(hickory_proto::dnssec::rdata::CDNSKEY::with_flags(flags, alg, pk)))
            }
        }
        "RRSIG" => {
            need(9)?;
            let covered = parse_types(&rd[0..1])?[0];
            let input = SigInput {
                type_covered: covered,
                algorithm: parse_alg(&rd[1])?,
                num_labels: num(&rd[2])? as u8,
                original_ttl: num(&rd[3])?,
                sig_expiration: SerialNumber::new(parse_time(&rd[4])?),
                sig_inception: SerialNumber::new(parse_time(&rd[5])?),
                key_tag: num(&rd[6])? as u16,
                signer_name: absolute(&rd[7], origin)?,
            };
            let sig = BASE64.decode(rd[8..].concat().as_bytes()).map_err(|_| CoreError::ZoneFile("RRSIG: bad base64".into()))?;
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig)))
        }
        "NSEC" => {
            need(1)?;
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(absolute(&rd[0], origin)?, parse_types(&rd[1..])?)))
        }
        "NSEC3" => {
            need(5)?;
            let alg = Nsec3HashAlgorithm::try_from(num(&rd[0])? as u8).map_err(|e| CoreError::ZoneFile(e.to_string()))?;
            let flags = num(&rd[1])?;
            let salt = if rd[3] == "-" {
                Vec::new()
            } else {
                HEXUPPER_PERMISSIVE.decode(rd[3].as_bytes()).map_err(|_| CoreError::ZoneFile("NSEC3: bad salt".into()))?
            };
            let next = BASE32_DNSSEC
                .decode(rd[4].to_ascii_lowercase().as_bytes())
                .map_err(|_| CoreError::ZoneFile("NSEC3: bad next hash".into()))?;
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(alg, flags & 1 == 1, num(&rd[2])? as u16, salt, next, parse_types(&rd[5..])?)))
        }
        "NSEC3PARAM" => {
            need(4)?;
            let alg = Nsec3HashAlgorithm::try_from(num(&rd[0])? as u8).map_err(|e| CoreError::ZoneFile(e.to_string()))?;
            let salt = if rd[3] == "-" {
                Vec::new()
            } else {
                HEXUPPER_PERMISSIVE.decode(rd[3].as_bytes()).map_err(|_| CoreError::ZoneFile("NSEC3PARAM: bad salt".into()))?
            };
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(NSEC3PARAM::new(alg, num(&rd[1])? & 1 == 1, num(&rd[2])? as u16, salt)))
        }
        _ => return Err(CoreError::ZoneFile(format!("unsupported type {rtype}"))),
    })
}

/// Pre-process: returns text for the hickory parser plus records parsed here.
pub fn extract(text: &str, origin: &Name, default_ttl: u32) -> CoreResult<(String, Vec<Record>)> {
    let mut extra = Vec::new();
    let pass = extract_with(text, origin, default_ttl, &mut |r| {
        extra.push(r);
        Ok(())
    })?;
    Ok((pass, extra))
}

/// Pre-process: returns text for the hickory parser; records parsed here go to `sink`.
pub fn extract_with(text: &str, origin: &Name, default_ttl: u32, sink: &mut dyn FnMut(Record) -> CoreResult<()>) -> CoreResult<String> {
    let mut origin = origin.clone();
    let mut ttl = default_ttl;
    let mut last_owner: Option<Name> = None;
    // RFC 2308 / BIND: after a `$TTL` directive, records without a TTL get the
    // current `$TTL`; before any `$TTL`, the last explicitly given TTL (RFC 1035).
    let mut has_ttl_directive = false;
    let mut last_explicit_ttl: Option<u32> = None;
    let mut pass = String::new();
    for (ws, toks) in logical_lines(text) {
        if toks[0].starts_with('$') {
            let first = toks[0].to_ascii_uppercase();
            match first.as_str() {
                "$ORIGIN" => {
                    if let Some(o) = toks.get(1) {
                        origin = absolute(o, &origin)?;
                    }
                }
                "$TTL" => {
                    if let Some(t) = toks.get(1) {
                        ttl = crate::proto::serialize::txt::parse_ttl(t).map_err(|e| CoreError::ZoneFile(e.to_string()))?;
                        has_ttl_directive = true;
                    }
                }
                _ => {}
            }
            if first == "$ORIGIN" {
                // absolute, so the text can be parsed in independent chunks
                pass.push_str(&format!("$ORIGIN {origin}\n"));
                continue;
            }
            pass.push_str(&toks.join(" "));
            pass.push('\n');
            continue;
        }
        let (owner, mut i) = if ws {
            (last_owner.clone().ok_or_else(|| CoreError::ZoneFile("record without owner".into()))?, 0)
        } else {
            (absolute(&toks[0], &origin)?, 1)
        };
        let mut rec_ttl: Option<u32> = None;
        let mut class = DNSClass::IN;
        while i < toks.len() {
            if is_ttl(&toks[i]) && rec_ttl.is_none() {
                rec_ttl = crate::proto::serialize::txt::parse_ttl(&toks[i]).ok();
                i += 1;
            } else if is_class(&toks[i]) {
                class = toks[i].to_ascii_uppercase().parse().unwrap_or(DNSClass::IN);
                i += 1;
            } else {
                break;
            }
        }
        let Some(tname) = toks.get(i) else {
            return Err(CoreError::ZoneFile(format!("{owner}: missing record type")));
        };
        let tu = tname.to_ascii_uppercase();
        let rd = &toks[i + 1..];
        let generic_syntax = rd.first().is_some_and(|t| t == "\\#");
        let record_ttl = match rec_ttl {
            Some(t) => {
                last_explicit_ttl = Some(t);
                t
            }
            None if has_ttl_directive => ttl,
            None => last_explicit_ttl.unwrap_or(ttl),
        };
        last_owner = Some(owner.clone());
        if !generic_syntax && let Some(data) = fast(&tu, rd, &origin) {
            let mut r = Record::from_rdata(owner, record_ttl, data);
            r.dns_class = class;
            sink(r)?;
            continue;
        }
        let rtype_generic = tu.strip_prefix("TYPE").and_then(|n| n.parse::<u16>().ok()).map(RecordType::from);
        if SPECIAL.contains(&tu.as_str()) || generic_syntax || rtype_generic.is_some() {
            let data = if generic_syntax {
                let rt = match rtype_generic {
                    Some(t) => t,
                    None => tu.parse::<RecordType>().map_err(|_| CoreError::ZoneFile(format!("unknown type {tname}")))?,
                };
                generic(rt, rd)?
            } else if let Some(t) = rtype_generic {
                return Err(CoreError::ZoneFile(format!("{owner} {t}: unknown types must use RFC 3597 \\# syntax")));
            } else {
                special(&tu, rd, &origin).map_err(|e| CoreError::ZoneFile(format!("{owner}: {e}")))?
            };
            let mut r = Record::from_rdata(owner, record_ttl, data);
            r.dns_class = class;
            sink(r)?;
            continue;
        }
        // pass through with explicit owner/TTL/class; a bare `@` in the data (BIND:
        // `www CNAME @`, `MX 10 @`) means the current origin, which the parser lacks
        let tname = if tu == "ALIAS" { "ANAME" } else { tname.as_str() };
        pass.push_str(&format!("{owner} {record_ttl} {class} {tname}"));
        for t in rd {
            pass.push(' ');
            if t == "@" {
                pass.push_str(&origin.to_string());
            } else {
                pass.push_str(t);
            }
        }
        pass.push('\n');
    }
    Ok(pass)
}

/// RFC 3597 presentation of RDATA (`\# len hex`).
pub fn generic_rdata(data: &RData) -> Option<String> {
    use crate::proto::serialize::binary::BinEncodable;
    let b = data.to_bytes().ok()?;
    Some(format!("\\# {} {}", b.len(), data_encoding::HEXLOWER.encode(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_lines_and_comments() {
        let l: Vec<_> = logical_lines("a IN TXT \"x ; not comment\" ; comment\n  IN SOA ns hm (\n 1 2 ; c\n 3 4 5 )\n").collect();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].1, vec!["a", "IN", "TXT", "\"x ; not comment\""]);
        assert!(l[1].0);
        assert_eq!(l[1].1.len(), 9);
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("20260101000000").unwrap(), 1_767_225_600);
        assert_eq!(parse_time("1767225600").unwrap(), 1_767_225_600);
    }
}
