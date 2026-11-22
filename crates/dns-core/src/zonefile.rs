//! BIND-compatible zone file parsing and emitting.
//!
//! Parsing is delegated to the (RFC 1035 master-file) parser in hickory-proto,
//! including `$ORIGIN`, `$TTL` and `$INCLUDE`. This module flattens the result
//! into a list of records and offers a stable, sorted text serialisation.
use std::path::Path;

use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;

use crate::{CoreError, CoreResult};

/// Default TTL used when a zone file lacks `$TTL`.
pub const DEFAULT_TTL: u32 = 3600;

/// Maximum accepted zone file size (bytes) to protect against resource exhaustion.
pub const MAX_ZONE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Parse zone file text. `path` is used to resolve relative `$INCLUDE`s.
///
/// When the file has no `$TTL` directive, records without an explicit TTL get
/// [`DEFAULT_TTL`] (BIND would use the SOA MINIMUM field and warn).
pub fn parse_str(text: &str, origin: &Name, path: Option<&Path>) -> CoreResult<Vec<Record>> {
    let (pass, extra) = crate::zonefile_ext::extract(text, origin, DEFAULT_TTL)
        .map_err(|e| CoreError::ZoneFile(format!("{}: {e}", path.map(|p| p.display().to_string()).unwrap_or_else(|| "<text>".into()))))?;
    let text = format!("$TTL {DEFAULT_TTL}\n$ORIGIN {origin}\n{pass}");
    let parser = Parser::new(text.as_str(), path.map(Path::to_path_buf), Some(origin.clone()));
    let (_origin, sets) = parser
        .parse()
        .map_err(|e| CoreError::ZoneFile(format!("{}: {e}", path.map(|p| p.display().to_string()).unwrap_or_else(|| "<text>".into()))))?;
    let mut out = extra;
    for (_k, set) in sets {
        for r in set.records_without_rrsigs() {
            out.push(r.clone());
        }
        for r in set.rrsigs() {
            out.push(r.clone());
        }
    }
    Ok(out)
}

/// Read and parse a zone file from disk.
pub fn parse_file(path: &Path, origin: &Name) -> CoreResult<Vec<Record>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_ZONE_FILE_BYTES {
        return Err(CoreError::ZoneFile(format!("{}: file too large ({} bytes)", path.display(), meta.len())));
    }
    let text = std::fs::read_to_string(path)?;
    parse_str(&text, origin, Some(path))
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
        let data = match &r.data {
            RData::Unknown { .. } => crate::zonefile_ext::generic_rdata(&r.data).unwrap_or_default(),
            d => d.to_string(),
        };
        let t = match r.record_type() {
            RecordType::Unknown(c) => format!("TYPE{c}"),
            t => t.to_string(),
        };
        s.push_str(&format!("{} {} {} {} {}\n", r.name, r.ttl, r.dns_class, t, data));
    }
    s
}

/// Atomically write `contents` to `path` (temp file + fsync + rename + dir fsync).
pub fn atomic_write(path: &Path, contents: &[u8]) -> CoreResult<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let file_name = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| "zone".into());
    let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn parse_error_is_reported() {
        let origin = Name::from_ascii("example.com.").unwrap();
        assert!(parse_str("@ IN A not-an-ip\n", &origin, None).is_err());
    }
}
