//! BIND-compatible zone file parsing and emitting.
//!
//! Parsing is delegated to the (RFC 1035 master-file) parser in hickory-proto,
//! including `$ORIGIN`, `$TTL` and `$INCLUDE`; `$GENERATE` is expanded first
//! ([`crate::generate`]). This module flattens the result
//! into a list of records and offers a stable, sorted text serialisation.
use std::path::Path;

use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;

use crate::{CoreError, CoreResult};

/// Default TTL used when a zone file lacks `$TTL`.
pub const DEFAULT_TTL: u32 = 3600;

/// Records parsed per chunk (bounds the parser's temporary memory).
const PARSE_CHUNK_LINES: usize = 20_000;

/// Maximum accepted zone file size (bytes) to protect against resource exhaustion.
pub const MAX_ZONE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Parse zone file text. `path` is used to resolve relative `$INCLUDE`s; without it (text
/// from the API) `$INCLUDE` is an error, or a request could read any file of the service.
///
/// When the file has no `$TTL` directive, records without an explicit TTL get
/// [`DEFAULT_TTL`] (BIND would use the SOA MINIMUM field and warn).
pub fn parse_str(text: &str, origin: &Name, path: Option<&Path>) -> CoreResult<Vec<Record>> {
    let mut out = Vec::new();
    parse_str_with(text, origin, path, &mut |r| {
        out.push(r);
        Ok(())
    })?;
    out.shrink_to_fit();
    Ok(out)
}

/// Parse zone file text and hand every record to `sink` as soon as it is read, so a large
/// zone never exists as one list of `Record`s (the caller can store it compactly).
pub fn parse_str_with(text: &str, origin: &Name, path: Option<&Path>, sink: &mut dyn FnMut(Record) -> CoreResult<()>) -> CoreResult<()> {
    let where_ = || path.map(|p| p.display().to_string()).unwrap_or_else(|| "<text>".into());
    let text = crate::generate::expand(text).map_err(|e| CoreError::ZoneFile(format!("{}: {e}", where_())))?;
    let text: &str = &text;
    let pass = crate::zonefile_ext::extract_with(text, origin, DEFAULT_TTL, sink)
        .map_err(|e| CoreError::ZoneFile(format!("{}: {e}", path.map(|p| p.display().to_string()).unwrap_or_else(|| "<text>".into()))))?;
    // Every pre-processed line carries its owner, TTL and class and `$ORIGIN` lines are
    // absolute, so the text is parsed in chunks: the parser's intermediate structures
    // (several copies of every name) then exist for one chunk at a time, not for the
    // whole zone - this bounds peak memory for large zones.
    let mut cur_origin = origin.to_string();
    let mut chunk = String::with_capacity(1 << 20);
    let mut lines = 0usize;
    let mut records = 0usize; // lines left to the generic parser in this chunk
    let mut flush = |chunk: &mut String, start_origin: &str, records: usize| -> CoreResult<()> {
        if records == 0 {
            chunk.clear(); // only directives: nothing for the generic parser to do
            return Ok(());
        }
        let text = format!("$TTL {DEFAULT_TTL}\n$ORIGIN {start_origin}\n{chunk}");
        let parser = Parser::new(text.as_str(), path.map(Path::to_path_buf), Some(origin.clone()));
        let (_origin, sets) = parser.parse().map_err(|e| CoreError::ZoneFile(format!("{}: {e}", where_())))?;
        for (_k, set) in sets {
            for rec in set {
                sink(rec)?; // records and their RRSIGs, moved (no copies)
            }
        }
        chunk.clear();
        Ok(())
    };
    let mut chunk_origin = cur_origin.clone();
    for line in pass.lines() {
        if path.is_none() && line.trim_start().get(..8).is_some_and(|d| d.eq_ignore_ascii_case("$INCLUDE")) {
            return Err(CoreError::ZoneFile("<text>: $INCLUDE is only allowed in zone files on disk".into()));
        }
        if let Some(o) = line.strip_prefix("$ORIGIN ") {
            cur_origin = o.trim().to_string();
        }
        chunk.push_str(line);
        chunk.push('\n');
        lines += 1;
        if !line.starts_with('$') {
            records += 1;
        }
        if lines >= PARSE_CHUNK_LINES {
            flush(&mut chunk, &chunk_origin, records)?;
            chunk_origin = cur_origin.clone();
            lines = 0;
            records = 0;
        }
    }
    flush(&mut chunk, &chunk_origin, records)
}

/// Read and parse a zone file from disk.
pub fn parse_file(path: &Path, origin: &Name) -> CoreResult<Vec<Record>> {
    let text = read_zone_file(path)?;
    parse_str(&text, origin, Some(path))
}

/// Read and parse a zone file, handing each record to `sink` ([`parse_str_with`]).
pub fn parse_file_with(path: &Path, origin: &Name, sink: &mut dyn FnMut(Record) -> CoreResult<()>) -> CoreResult<()> {
    let text = read_zone_file(path)?;
    parse_str_with(&text, origin, Some(path), sink)
}

fn read_zone_file(path: &Path) -> CoreResult<String> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_ZONE_FILE_BYTES {
        return Err(CoreError::ZoneFile(format!("{}: file too large ({} bytes)", path.display(), meta.len())));
    }
    Ok(std::fs::read_to_string(path)?)
}

/// Serialise records as zone file text: SOA first, then sorted by owner/type.
pub fn emit(origin: &Name, records: &[Record]) -> String {
    let mut recs: Vec<&Record> = records.iter().collect();
    recs.sort_by(|a, b| {
        let a_soa = a.record_type() == RecordType::SOA;
        let b_soa = b.record_type() == RecordType::SOA;
        b_soa
            .cmp(&a_soa)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| u16::from(a.record_type()).cmp(&u16::from(b.record_type())))
            .then_with(|| a.data.to_string().cmp(&b.data.to_string()))
    });
    let mut s = format!("; zone {origin} written by EasyDNS\n$ORIGIN {origin}\n");
    for r in recs {
        let data = rdata_text(r);
        let t = match r.record_type() {
            RecordType::Unknown(c) => format!("TYPE{c}"),
            t => t.to_string(),
        };
        s.push_str(&format!("{} {} {} {} {}\n", r.name, r.ttl, r.dns_class, t, data));
    }
    s
}

/// Record data as written in a zone file; reading it back gives the same data. hickory's
/// `Display` does not promise that.
pub fn rdata_text(r: &Record) -> String {
    match &r.data {
        RData::Unknown { .. } if r.record_type() == RecordType::DNAME => match crate::dname::target(r) {
            Some(t) => t.to_string(),
            None => crate::zonefile_ext::generic_rdata(&r.data).unwrap_or_default(),
        },
        RData::Unknown { .. } => crate::zonefile_ext::generic_rdata(&r.data).unwrap_or_default(),
        // hickory's Display joins TXT strings without quotes, which does not parse back
        RData::TXT(t) => t.txt_data.iter().map(|s| quote_character_string(s)).collect::<Vec<_>>().join(" "),
        RData::HINFO(h) => format!("{} {}", quote_character_string(&h.cpu), quote_character_string(&h.os)),
        // hickory prints SvcParam lists with a trailing comma (`alpn=h3,h2,`), which
        // other software (e.g. BIND reading a file written here) rejects
        RData::SVCB(_) | RData::HTTPS(_) => {
            let d = r.data.to_string();
            d.split(' ').map(|p| p.strip_suffix(',').unwrap_or(p)).collect::<Vec<_>>().join(" ")
        }
        d => d.to_string(),
    }
}

/// RFC 1035 section 5.1 <character-string> in quotes: `"` and `\\` escaped, control bytes as
/// `\DDD`. Valid UTF-8 text is written as is (the zone parser reads it back byte-exact;
/// it would misread `\DDD` escapes above 127).
fn quote_character_string(s: &[u8]) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    match std::str::from_utf8(s) {
        Ok(text) => {
            for c in text.chars() {
                match c {
                    '"' | '\\' => {
                        o.push('\\');
                        o.push(c);
                    }
                    c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\{:03}", c as u32)),
                    c => o.push(c),
                }
            }
        }
        Err(_) => {
            for &b in s {
                match b {
                    b'"' | b'\\' => {
                        o.push('\\');
                        o.push(b as char);
                    }
                    0x20..=0x7e => o.push(b as char),
                    _ => o.push_str(&format!("\\{b:03}")),
                }
            }
        }
    }
    o.push('"');
    o
}

/// Atomically write `contents` to `path` (temp file + fsync + rename + dir fsync).
pub fn atomic_write(path: &Path, contents: &[u8]) -> CoreResult<()> {
    use std::io::Write;
    // a bare file name has the parent ""
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let file_name = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| "zone".into());
    let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_file_name_is_written_to_the_current_directory() {
        let p = std::path::PathBuf::from(format!("atomic-write-test-{}", std::process::id()));
        let r = atomic_write(&p, b"x");
        let text = std::fs::read(&p);
        let _ = std::fs::remove_file(&p);
        r.unwrap();
        assert_eq!(text.unwrap(), b"x");
    }

    const ZONE: &str = r#"
$TTL 3600
@   IN SOA ns1 hostmaster 2024010101 7200 3600 1209600 300
    IN NS ns1
    IN NS ns2.example.net.
ns1 IN A 192.0.2.1
www 300 IN A 192.0.2.10
www IN AAAA 2001:db8::10
*.wild IN TXT "wildcard"
mail IN MX 10 mx.example.com.
"#;

    /// The fast path for common types gives the same records as the generic parser.
    #[test]
    fn fast_path_matches_generic_parser() {
        let text = r#"$TTL 300
$ORIGIN example.com.
@        IN SOA ns1 hostmaster 1 3600 600 86400 120
@        IN NS  ns1
@        IN NS  ns2.other.net.
@        IN MX  10 mail
@        IN MX  0 .
ns1      IN A   192.0.2.1
ns1      IN AAAA 2001:db8::1
WWW      600 IN A 192.0.2.2
alias    IN CNAME www
ext      IN CNAME www.example.net.
self     IN CNAME example.com.
_sip._tcp IN SRV 10 20 5060 sip
1.2.0.192.in-addr.arpa. IN PTR host.example.com.
t1       IN TXT "hello world"
t2       IN TXT "a" "b c" plain
t3       IN TXT ""
t4       IN TXT "with \"quote\""
t5       IN TXT "semi ; colon"
         IN A 192.0.2.3
$ORIGIN sub.example.com.
x        IN A 192.0.2.4
y        IN MX 5 x
"#;
        let origin = Name::from_ascii("example.com.").unwrap();
        let ours = parse_str(text, &origin, None).unwrap();
        let parser = Parser::new(text, None, Some(origin));
        let (_, sets) = parser.parse().unwrap();
        let generic: Vec<Record> = sets.into_values().flat_map(|s| s.into_iter()).collect();
        let key = |v: &[Record]| {
            let mut k: Vec<String> =
                v.iter().map(|r| format!("{} {} {} {} {}", r.name.to_lowercase(), r.ttl, r.dns_class, r.record_type(), r.data)).collect();
            k.sort();
            k
        };
        assert_eq!(key(&ours), key(&generic));
    }

    #[test]
    fn parse_and_roundtrip() {
        let origin = Name::from_ascii("example.com.").unwrap();
        let recs = parse_str(ZONE, &origin, None).unwrap();
        assert_eq!(recs.len(), 8);
        let text = emit(&origin, &recs);
        assert!(text.lines().nth(2).unwrap().contains("SOA"));
        let again = parse_str(&text, &origin, None).unwrap();
        assert_eq!(again.len(), recs.len());
    }

    #[test]
    fn dnssec_and_generic_types_roundtrip() {
        let origin = Name::from_ascii("example.").unwrap();
        let text = r#"$TTL 300
@ IN SOA ns hm 1 2 3 4 5
  IN NS ns
@ 3600 IN DNSKEY 257 3 15 ( l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )
@ IN RRSIG DNSKEY 15 1 3600 20261231000000 20261101000000 12345 example. ( dGVzdHNpZ25hdHVyZQ== )
www IN NSEC example. A RRSIG NSEC
x IN TYPE65280 \# 3 abcdef
y IN A \# 4 c0000201
1 IN NSEC3 1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A RRSIG
@ IN NSEC3PARAM 1 0 12 aabbccdd
"#;
        let recs = parse_str(text, &origin, None).unwrap();
        assert_eq!(recs.len(), 9);
        let out = emit(&origin, &recs);
        let again = parse_str(&out, &origin, None).unwrap();
        let mut a: Vec<String> = recs.iter().map(|r| format!("{} {} {}", r.name, r.record_type(), r.data)).collect();
        let mut b: Vec<String> = again.iter().map(|r| format!("{} {} {}", r.name, r.record_type(), r.data)).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert!(out.contains("TYPE65280 \\# 3 abcdef"));
        assert!(recs.iter().any(|r| r.name.to_string() == "y.example." && r.data.to_string() == "192.0.2.1"));
    }

    #[test]
    fn ttl_directive_changes_apply_to_following_records() {
        // BIND `named-compilezone -s relative` output: `$TTL` changes mid-file and
        // owner-less lines; each record must get the `$TTL` in force at its line.
        let origin = Name::from_ascii("example.org.").unwrap();
        let text = "$ORIGIN .\n$TTL 3600\nexample.org IN SOA ns hm 1 2 3 4 5\n$TTL 600\n\
                    \t\tNS ns1.example.net.\n$TTL 60\n\t\tA 192.0.2.1\n$ORIGIN example.org.\n\
                    www 300 A 192.0.2.2\n\tAAAA 2001:db8::2\n";
        let recs = parse_str(text, &origin, None).unwrap();
        let ttl = |t: RecordType, n: &str| recs.iter().find(|r| r.record_type() == t && r.name.to_string() == n).unwrap().ttl;
        assert_eq!(ttl(RecordType::SOA, "example.org."), 3600);
        assert_eq!(ttl(RecordType::NS, "example.org."), 600);
        assert_eq!(ttl(RecordType::A, "example.org."), 60);
        assert_eq!(ttl(RecordType::A, "www.example.org."), 300);
        assert_eq!(ttl(RecordType::AAAA, "www.example.org."), 60);
    }

    #[test]
    fn ttl_without_directive_follows_last_explicit_ttl() {
        let origin = Name::from_ascii("example.org.").unwrap();
        let text = "@ 900 IN SOA ns hm 1 2 3 4 5\n  IN NS ns1.example.net.\nwww A 192.0.2.1\n";
        let recs = parse_str(text, &origin, None).unwrap();
        assert!(recs.iter().all(|r| r.ttl == 900));
    }

    #[test]
    fn parse_error_is_reported() {
        let origin = Name::from_ascii("example.com.").unwrap();
        assert!(parse_str("@ IN A not-an-ip\n", &origin, None).is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod roundtrip_tests {
    use super::*;

    fn roundtrip(src: &str, origin: &str) {
        let origin = Name::from_ascii(origin).unwrap();
        let mut a = parse_str(src, &origin, None).unwrap();
        let text = emit(&origin, &a);
        let mut b = parse_str(&text, &origin, None).unwrap_or_else(|e| panic!("emitted zone does not parse: {e}\n{text}"));
        let key = |r: &Record| format!("{} {} {:?}", r.name, r.record_type(), r.data);
        a.sort_by_key(key);
        b.sort_by_key(key);
        assert!(!text.contains(", ") && !text.contains(",\n"), "trailing comma in SvcParams:\n{text}");
        let only_a: Vec<_> = a.iter().filter(|r| !b.contains(r)).collect();
        let only_b: Vec<_> = b.iter().filter(|r| !a.contains(r)).collect();
        assert!(only_a.is_empty() && only_b.is_empty(), "round trip changed records:\nbefore: {only_a:?}\nafter: {only_b:?}\n{text}");
    }

    #[test]
    fn txt_strings_survive_writing() {
        roundtrip(
            "$TTL 300\n@ SOA ns hm 1 1 1 1 1\n@ NS ns\n@ TXT \"v=spf1 include:_spf.example.net -all\"\n\
             @ TXT \"a\" \"b c\"\nx TXT \"quote \\\"inside\\\" and ; semicolon \\\\ backslash\"\n\
             y TXT \"za\u{17c}\u{f3}\u{142}\u{107} g\u{119}\u{15b}l\u{105} ja\u{17a}\u{144} \\009tab\"\nz TXT \"\"\n\
             dkim._domainkey TXT \"v=DKIM1; k=rsa; \" \"p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\"\n",
            "example.com.",
        );
    }

    #[test]
    fn other_types_survive_writing() {
        roundtrip(
            "$TTL 300\n@ SOA ns hm 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\nns AAAA 2001:db8::1\n@ MX 10 mail\nmail A 192.0.2.2\n\
             www CNAME @\nalias MX 5 @\n_sip._tcp SRV 10 60 5060 sip\nsip A 192.0.2.3\n@ CAA 0 issue \"letsencrypt.org\"\n\
             @ CAA 128 iodef \"mailto:security@example.com\"\nh HINFO \"Intel x86\" \"Linux 6.1\"\n\
             @ NAPTR 100 10 \"U\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .\n\
             @ SSHFP 4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\
             _443._tcp TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\
             @ HTTPS 1 . alpn=h2,h3 ipv4hint=192.0.2.1,192.0.2.2\nsvc SVCB 1 web.example.com. port=8443\n\
             sub NS ns.sub\nns.sub A 192.0.2.9\nsub DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n\
             4.2.0.192.in-addr.arpa. PTR host.example.com.\n",
            "example.com.",
        );
    }

    #[test]
    fn new_types_round_trip() {
        use crate::proto::dnssec::rdata::{CDNSKEY, CDS, DNSSECRData, NSEC3, NSEC3PARAM};
        use crate::proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm};
        let o = Name::from_ascii("example.").unwrap();
        let recs = vec![
            crate::dname::record(Name::from_ascii("old.example.").unwrap(), 300, &Name::from_ascii("new.example.net.").unwrap()).unwrap(),
            Record::from_rdata(
                o.clone(),
                3600,
                RData::DNSSEC(DNSSECRData::CDS(CDS::new(12345, Some(Algorithm::ED25519), DigestType::SHA256, vec![0xab; 32]))),
            ),
            Record::from_rdata(
                o.clone(),
                3600,
                RData::DNSSEC(DNSSECRData::CDNSKEY(CDNSKEY::new(true, true, false, Some(Algorithm::ED25519), vec![7; 32]))),
            ),
            Record::from_rdata(
                o.clone(),
                0,
                RData::DNSSEC(DNSSECRData::NSEC3PARAM(NSEC3PARAM::new(Nsec3HashAlgorithm::SHA1, false, 0, vec![]))),
            ),
            Record::from_rdata(
                Name::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.").unwrap(),
                60,
                RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                    Nsec3HashAlgorithm::SHA1,
                    true,
                    0,
                    vec![0xaa],
                    vec![1; 20],
                    [RecordType::A, RecordType::RRSIG],
                ))),
            ),
        ];
        let text = emit(&o, &recs);
        let back = parse_str(&text, &o, None).unwrap_or_else(|e| panic!("{e}\n{text}"));
        for r in &recs {
            assert!(back.iter().any(|b| b.name == r.name && b.record_type() == r.record_type() && b.data == r.data), "lost {r}\n{text}");
        }
    }
}
