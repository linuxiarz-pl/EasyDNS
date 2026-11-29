//! Zone transfer responses (server side) and transfer stream application (client side).
use dns_core::proto::op::{Message, MessageType};
use dns_core::proto::rr::{Name, Record, RecordType};
use dns_core::proto::serialize::binary::BinEncodable;

use crate::journal::{Diff, Journal, soa_serial};
use crate::zone::{Zone, ZoneError};

/// Soft limit for a single transfer message (bytes); TCP allows 64 KiB.
pub const MESSAGE_BUDGET: usize = 16 * 1024;

fn new_response(req: &Message) -> Message {
    let mut m = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
    m.metadata.authoritative = true;
    m.queries = req.queries.clone();
    m
}

/// Split a record stream into response messages of at most ~[`MESSAGE_BUDGET`] bytes.
pub fn chunk(req: &Message, records: Vec<Record>) -> Vec<Message> {
    let mut out = Vec::new();
    let mut cur = new_response(req);
    let mut size = 64usize;
    for r in records {
        let rs = r.to_bytes().map(|b| b.len()).unwrap_or(512);
        if size + rs > MESSAGE_BUDGET && !cur.answers.is_empty() {
            out.push(std::mem::replace(&mut cur, new_response(req)));
            cur.queries.clear(); // question only in the first message (RFC 5936 section 2.2)
            size = 64;
        }
        size += rs;
        cur.answers.push(r);
    }
    out.push(cur);
    out
}

/// Full AXFR record stream: SOA, records..., SOA.
pub fn axfr_records(zone: &Zone) -> Vec<Record> {
    let mut v = zone.all_records();
    v.push(zone.soa().clone());
    v
}

/// IXFR record stream for a client at `client_serial` (RFC 1995).
/// Falls back to AXFR-style when the journal cannot bridge the gap.
pub fn ixfr_records(zone: &Zone, journal: &Journal, client_serial: u32) -> (Vec<Record>, bool) {
    if !dns_core::serial::is_newer(zone.serial(), client_serial) {
        return (vec![zone.soa().clone()], true);
    }
    match journal.since(client_serial) {
        Some(chain) if chain.last().map(|d| d.to_serial()) == Some(zone.serial()) => {
            let mut v = vec![zone.soa().clone()];
            for d in chain {
                v.push(d.from_soa.clone());
                v.extend(d.removed.iter().cloned());
                v.push(d.to_soa.clone());
                v.extend(d.added.iter().cloned());
            }
            v.push(zone.soa().clone());
            (v, true)
        }
        _ => (axfr_records(zone), false),
    }
}

/// Outcome of applying a received transfer.
#[derive(Debug)]
pub enum Applied {
    UpToDate,
    Full(Zone),
    Incremental(Zone, Vec<Diff>),
}

/// Build a zone from an AXFR (or AXFR-style IXFR) record stream.
pub fn zone_from_axfr(origin: &Name, records: &[Record], limit: usize) -> Result<Zone, String> {
    let (Some(first), Some(last)) = (records.first(), records.last()) else {
        return Err("empty transfer".into());
    };
    if first.record_type() != RecordType::SOA || last.record_type() != RecordType::SOA || records.len() < 2 {
        return Err("transfer is not framed by SOA records".into());
    }
    if first.data != last.data {
        return Err("first and last SOA differ (zone changed during transfer)".into());
    }
    if !first.name.eq_ignore_root_case(origin) {
        return Err(format!("SOA owner {} does not match zone {origin}", first.name));
    }
    let body = records[..records.len() - 1].to_vec();
    Zone::from_records_limited(origin, body, limit).map_err(|e| e.to_string())
}

/// Apply an IXFR/AXFR stream on top of `current` (if any).
pub fn apply_transfer(origin: &Name, current: Option<&Zone>, records: &[Record], limit: usize) -> Result<Applied, String> {
    if records.len() == 1 {
        return Ok(Applied::UpToDate);
    }
    let incremental = records.len() >= 2 && records[1].record_type() == RecordType::SOA;
    if !incremental {
        return zone_from_axfr(origin, records, limit).map(Applied::Full);
    }
    let Some(cur) = current else {
        return Err("incremental transfer received but no local zone to apply it to".into());
    };
    let final_serial = soa_serial(&records[0]);
    let mut zone = cur.clone();
    let mut diffs = Vec::new();
    let mut i = 1;
    let body_end = records.len() - 1; // last record is the closing SOA
    while i < body_end {
        let from = &records[i];
        if from.record_type() != RecordType::SOA {
            return Err("malformed IXFR: expected SOA at start of difference sequence".into());
        }
        if soa_serial(from) != zone.serial() {
            return Err(format!("IXFR difference starts at serial {} but local zone has {}", soa_serial(from), zone.serial()));
        }
        i += 1;
        let mut removed = Vec::new();
        while i < body_end && records[i].record_type() != RecordType::SOA {
            removed.push(records[i].clone());
            i += 1;
        }
        if i >= body_end {
            return Err("malformed IXFR: missing new SOA in difference sequence".into());
        }
        let to = records[i].clone();
        i += 1;
        let mut added = Vec::new();
        while i < body_end && records[i].record_type() != RecordType::SOA {
            added.push(records[i].clone());
            i += 1;
        }
        zone = zone.apply(&removed, &added, to.clone(), limit).map_err(|e: ZoneError| e.to_string())?;
        diffs.push(Diff { from_soa: from.clone(), to_soa: to, removed, added });
    }
    if zone.serial() != final_serial || records[body_end].data != records[0].data {
        return Err("IXFR did not end at the announced serial".into());
    }
    Ok(Applied::Incremental(zone, diffs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::zonefile::parse_str;

    const Z1: &str = "$TTL 60\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.10\n";

    fn z(text: &str) -> Zone {
        let o = Name::from_ascii("example.com.").unwrap();
        Zone::from_records(&o, parse_str(text, &o, None).unwrap()).unwrap()
    }

    #[test]
    fn axfr_roundtrip_and_chunking() {
        let mut text = Z1.to_string();
        for i in 0..2000 {
            text.push_str(&format!("h{i} IN TXT \"{:0>100}\"\n", i));
        }
        let zone = z(&text);
        let recs = axfr_records(&zone);
        let req = Message::query();
        let msgs = chunk(&req, recs.clone());
        assert!(msgs.len() > 5);
        for m in &msgs {
            assert!(m.to_vec().unwrap().len() <= MESSAGE_BUDGET + 600);
        }
        let flat: Vec<Record> = msgs.into_iter().flat_map(|m| m.answers).collect();
        let o = Name::from_ascii("example.com.").unwrap();
        let back = zone_from_axfr(&o, &flat, usize::MAX).unwrap();
        assert_eq!(back.record_count(), zone.record_count());
        // truncated stream is rejected
        assert!(zone_from_axfr(&o, &flat[..flat.len() - 1], usize::MAX).is_err());
    }

    #[test]
    fn ixfr_incremental_and_fallback() {
        let z1 = z(Z1);
        let z2 = z(&Z1.replace("hm 1 ", "hm 2 ").replace("192.0.2.10", "192.0.2.11"));
        let z3 = z(&Z1.replace("hm 1 ", "hm 3 ").replace("192.0.2.10", "192.0.2.12"));
        let mut j = Journal::in_memory(10);
        for (a, b) in [(&z1, &z2), (&z2, &z3)] {
            let (rm, add) = a.diff(b);
            j.push(Diff { from_soa: a.soa().clone(), to_soa: b.soa().clone(), removed: rm, added: add });
        }
        let (recs, incr) = ixfr_records(&z3, &j, 1);
        assert!(incr);
        let o = Name::from_ascii("example.com.").unwrap();
        match apply_transfer(&o, Some(&z1), &recs, usize::MAX).unwrap() {
            Applied::Incremental(z, diffs) => {
                assert_eq!(z.serial(), 3);
                assert_eq!(diffs.len(), 2);
                assert!(z.diff(&z3).0.is_empty());
            }
            o => panic!("{o:?}"),
        }
        // up to date
        let (recs, _) = ixfr_records(&z3, &j, 3);
        assert!(matches!(apply_transfer(&o, Some(&z3), &recs, usize::MAX).unwrap(), Applied::UpToDate));
        // unknown serial -> AXFR style
        let (recs, incr) = ixfr_records(&z3, &j, 0);
        assert!(!incr);
        assert!(matches!(apply_transfer(&o, Some(&z1), &recs, usize::MAX).unwrap(), Applied::Full(_)));
        // applying an incremental stream to the wrong base fails
        let (recs, _) = ixfr_records(&z3, &j, 2);
        assert!(apply_transfer(&o, Some(&z1), &recs, usize::MAX).is_err());
    }
}
