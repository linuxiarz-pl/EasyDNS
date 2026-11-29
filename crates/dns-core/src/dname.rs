//! DNAME (RFC 6672): redirection of a whole subtree.
//!
//! hickory has the type code but no RDATA type, so a DNAME is kept as
//! `RData::Unknown { code: DNAME }` holding the uncompressed wire form of the target
//! (what hickory itself produces when it reads a DNAME from the wire).
use hickory_proto::rr::rdata::{CNAME, NULL};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

use crate::{CoreError, CoreResult};

/// Target of a DNAME record.
pub fn target(r: &Record) -> Option<Name> {
    if r.record_type() != RecordType::DNAME {
        return None;
    }
    match &r.data {
        RData::Unknown { rdata, .. } => Name::from_bytes(&rdata.anything).ok(),
        _ => None,
    }
}

/// Build a DNAME record.
pub fn record(owner: Name, ttl: u32, target: &Name) -> CoreResult<Record> {
    let bytes = target.to_bytes().map_err(|e| CoreError::Invalid(e.to_string()))?;
    Ok(Record::from_rdata(owner, ttl, RData::Unknown { code: RecordType::DNAME, rdata: NULL::with(bytes) }))
}

/// The substituted name would exceed 255 octets (answer YXDOMAIN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

/// RFC 6672 section 2.2: replace the `owner` suffix of `qname` (strictly below it) with `target`.
/// `Ok(None)` when `qname` is not below `owner`; `Err` when the result is too long
/// (the server answers YXDOMAIN).
pub fn substitute(qname: &Name, owner: &Name, target: &Name) -> Result<Option<Name>, TooLong> {
    if !owner.zone_of(qname) || owner.eq_ignore_root_case(qname) {
        return Ok(None);
    }
    let keep = qname.num_labels() - owner.num_labels();
    let mut labels: Vec<Vec<u8>> = qname.iter().take(keep as usize).map(<[u8]>::to_vec).collect();
    labels.extend(target.iter().map(<[u8]>::to_vec));
    let mut n = Name::from_labels(labels).map_err(|_| TooLong)?;
    n.set_fqdn(true);
    if n.len() > 255 {
        return Err(TooLong);
    }
    Ok(Some(n))
}

/// The CNAME a server synthesises for `qname` below a DNAME (TTL of the DNAME).
pub fn synthesize(qname: &Name, dname: &Record) -> Result<Option<Record>, TooLong> {
    let Some(t) = target(dname) else { return Ok(None) };
    Ok(substitute(qname, &dname.name, &t)?.map(|to| Record::from_rdata(qname.clone(), dname.ttl, RData::CNAME(CNAME(to)))))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn substitution() {
        let d = record(n("old.example."), 300, &n("new.example.net.")).unwrap();
        assert_eq!(target(&d).unwrap(), n("new.example.net."));
        let c = synthesize(&n("a.b.old.example."), &d).unwrap().unwrap();
        assert_eq!(c.data, RData::CNAME(CNAME(n("a.b.new.example.net."))));
        assert_eq!(c.ttl, 300);
        assert!(synthesize(&n("old.example."), &d).unwrap().is_none(), "the owner itself is not redirected");
        assert!(synthesize(&n("x.other.example."), &d).unwrap().is_none());
        // too long -> YXDOMAIN
        let long = format!("{}.old.example.", ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join("."));
        let big = record(n("old.example."), 1, &n(&format!("{}.net.", "d".repeat(60)))).unwrap();
        assert!(synthesize(&n(&long), &big).is_err());
        // wire round trip as hickory reads it
        let bytes = d.to_bytes().unwrap();
        let back = Record::from_bytes(&bytes).unwrap();
        assert_eq!(target(&back).unwrap(), n("new.example.net."));
    }
}
