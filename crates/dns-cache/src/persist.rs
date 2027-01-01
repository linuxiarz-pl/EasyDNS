//! Cache snapshots: keep resolver/forwarder answers across restarts.
//!
//! The snapshot stores every live entry with its remaining TTL and the wall-clock time
//! of the snapshot; on load the downtime is subtracted, so nothing is served longer than
//! its TTL allows. A snapshot is used only when its *fingerprint* matches: the caller
//! derives it from the server version and the routing/validation configuration, so a
//! changed forward zone, upstream set or trust anchor discards the old data instead of
//! answering one route with another route's data.
//!
//! Format (all integers big-endian):
//! `"EDNSCACHE" 0x01 | u16 fp_len | fp | u64 unix_secs | u32 count |`
//! `count x { u16 ns | u8 name_len | name (ASCII) | u16 rtype | u8 do | u16 rcode | u8 security |`
//! `          u8 rank | u32 ttl | u16 n_ans | n_ans x (u16 len | record) | u16 n_auth | ... }`
//! Records are DNS wire format without name compression. A damaged file is rejected
//! as a whole and never panics the loader.
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dns_core::answer::Security;
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{LowerName, Name, Record, RecordType};
use dns_core::proto::serialize::binary::{BinDecodable, BinEncodable};

use crate::packed::{Records, StoredKey};
use crate::{Cache, Entry, Key, Rank};

const MAGIC: &[u8; 10] = b"EDNSCACHE\x01";
/// Entries with less TTL left than this are not worth writing.
const MIN_TTL_LEFT: u32 = 5;

fn sec_u8(s: Security) -> u8 {
    match s {
        Security::Secure => 1,
        Security::Insecure => 2,
        Security::Bogus => 3,
        Security::Indeterminate => 0,
    }
}

fn u8_sec(v: u8) -> Option<Security> {
    Some(match v {
        0 => Security::Indeterminate,
        1 => Security::Secure,
        2 => Security::Insecure,
        _ => return None, // bogus data is never cached
    })
}

fn rank_of(v: u8) -> Option<Rank> {
    Some(match v {
        1 => Rank::Glue,
        2 => Rank::Authority,
        3 => Rank::Answer,
        _ => return None,
    })
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Result of loading a snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Restored {
    pub loaded: usize,
    pub expired: usize,
}

impl Cache {
    /// Write all live entries. Locks are held only to clone entry handles.
    pub fn save_snapshot(&self, w: &mut impl Write, fingerprint: &str) -> std::io::Result<usize> {
        let mut live: Vec<(StoredKey, Arc<Entry>)> = Vec::new();
        for s in &*self.shards {
            let c = Self::lock(s);
            live.extend(c.iter().map(|(k, e)| (k.clone(), Arc::clone(e))));
        }
        let mut out = Vec::with_capacity(64 + live.len() * 128);
        out.extend_from_slice(MAGIC);
        let fp = fingerprint.as_bytes();
        out.extend_from_slice(&(fp.len().min(u16::MAX as usize) as u16).to_be_bytes());
        out.extend_from_slice(&fp[..fp.len().min(u16::MAX as usize)]);
        out.extend_from_slice(&now_unix().to_be_bytes());
        let count_at = out.len();
        out.extend_from_slice(&0u32.to_be_bytes());
        let mut n = 0u32;
        let mut rec = Vec::new();
        'entries: for (stored, e) in live {
            let k = stored.unpack();
            let age = (e.stored.elapsed().as_secs().min(u64::from(u32::MAX)) as u32).min(e.ttl);
            let left = e.ttl - age;
            let name = k.name.to_string();
            if left < MIN_TTL_LEFT || name.len() > 255 {
                continue;
            }
            rec.clear();
            rec.extend_from_slice(&k.ns.to_be_bytes());
            rec.push(name.len() as u8);
            rec.extend_from_slice(name.as_bytes());
            rec.extend_from_slice(&u16::from(k.rtype).to_be_bytes());
            rec.push(u8::from(k.dnssec));
            rec.extend_from_slice(&u16::from(e.rcode).to_be_bytes());
            rec.push(sec_u8(e.security));
            rec.push(e.rank as u8);
            rec.extend_from_slice(&left.to_be_bytes());
            let (answers, authority) = e.records.unpack(StoredKey::name(stored.as_slice()), |ttl| ttl.saturating_sub(age).min(left));
            if (answers.len(), authority.len()) != e.records.len() {
                continue;
            }
            for set in [answers, authority] {
                rec.extend_from_slice(&(set.len() as u16).to_be_bytes());
                for r in set.iter() {
                    let Ok(b) = r.to_bytes() else { continue 'entries };
                    if b.len() > u16::MAX as usize {
                        continue 'entries;
                    }
                    rec.extend_from_slice(&(b.len() as u16).to_be_bytes());
                    rec.extend_from_slice(&b);
                }
            }
            out.extend_from_slice(&rec);
            n += 1;
        }
        out[count_at..count_at + 4].copy_from_slice(&n.to_be_bytes());
        w.write_all(&out)?;
        Ok(n as usize)
    }

    /// Load a snapshot written by [`Cache::save_snapshot`]. Returns `Ok(None)` when the
    /// fingerprint differs (the snapshot belongs to another configuration).
    pub fn load_snapshot(&self, r: &mut impl Read, fingerprint: &str, max_bytes: u64) -> Result<Option<Restored>, String> {
        let mut buf = Vec::new();
        r.take(max_bytes).read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let mut p = Parser { b: &buf, i: 0 };
        if p.take(MAGIC.len())? != MAGIC {
            return Err("not an EasyDNS cache snapshot".into());
        }
        let fl = p.u16()? as usize;
        if p.take(fl)? != fingerprint.as_bytes() {
            return Ok(None);
        }
        let written = p.u64()?;
        let down = now_unix().saturating_sub(written).min(u64::from(u32::MAX)) as u32;
        let count = p.u32()?;
        // Parse everything first: a damaged file must not leave half its data behind.
        let mut items = Vec::new();
        let mut res = Restored::default();
        for _ in 0..count {
            let ns = p.u16()?;
            let nl = p.u8()? as usize;
            let name = std::str::from_utf8(p.take(nl)?).map_err(|_| "bad name")?;
            let name = Name::from_ascii(name).map_err(|e| e.to_string())?;
            let rtype = RecordType::from(p.u16()?);
            let dnssec = p.u8()? != 0;
            let rcode_v = p.u16()?;
            let rcode = ResponseCode::from((rcode_v >> 4) as u8, (rcode_v & 0xf) as u8);
            let security = u8_sec(p.u8()?).ok_or("bad security state")?;
            let rank = rank_of(p.u8()?).ok_or("bad rank")?;
            let ttl = p.u32()?;
            let mut sets: [Vec<Record>; 2] = [Vec::new(), Vec::new()];
            for set in &mut sets {
                let n = p.u16()?;
                for _ in 0..n {
                    let l = p.u16()? as usize;
                    let mut rr = Record::from_bytes(p.take(l)?).map_err(|e| e.to_string())?;
                    rr.ttl = rr.ttl.saturating_sub(down);
                    set.push(rr);
                }
            }
            let left = ttl.saturating_sub(down);
            if left == 0 {
                res.expired += 1;
                continue;
            }
            let [answers, authority] = sets;
            let key = Key { ns, name: LowerName::new(&name), rtype, dnssec };
            items.push((key, rcode, security, rank, left, answers, authority));
        }
        if p.i != buf.len() {
            return Err("trailing data in cache snapshot".into());
        }
        let now = Instant::now();
        for (key, rcode, security, rank, ttl, answers, authority) in items {
            let packed = key.pack();
            let key = packed.as_slice();
            let Some(records) = Records::pack(&answers, &authority, StoredKey::name(key), u32::MAX) else { continue };
            let e = Entry {
                rcode,
                records,
                security,
                rank,
                stored: now,
                ttl,
                hits: Default::default(),
                prefetching: Default::default(),
            };
            self.put(key, e);
            res.loaded += 1;
        }
        self.inserts.fetch_sub(res.loaded as u64, Relaxed); // restored entries are not new inserts
        Ok(Some(res))
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated cache snapshot")?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::answer::{Answer, Source};
    use dns_core::proto::rr::RData;
    use dns_core::proto::rr::rdata::A;

    fn cache() -> Cache {
        Cache::new(&dns_config::CacheConfig { max_entries: 1000, ..Default::default() })
    }

    fn fill(c: &Cache) {
        for i in 0..50u8 {
            let name = Name::from_ascii(format!("h{i}.example.com.")).unwrap();
            let mut a = Answer::new(ResponseCode::NoError, Source::Cache);
            a.answers.push(Record::from_rdata(name.clone(), 300, RData::A(A::new(192, 0, 2, i))));
            a.security = if i % 2 == 0 { Security::Secure } else { Security::Insecure };
            c.insert_answer(Key { ns: u16::from(i % 3), name: LowerName::new(&name), rtype: RecordType::A, dnssec: i % 2 == 0 }, &a);
        }
    }

    #[test]
    fn roundtrip_keeps_answers_and_namespaces() {
        let c = cache();
        fill(&c);
        let mut buf = Vec::new();
        assert_eq!(c.save_snapshot(&mut buf, "fp1").unwrap(), 50);
        let d = cache();
        let r = d.load_snapshot(&mut buf.as_slice(), "fp1", 1 << 20).unwrap().unwrap();
        assert_eq!(r, Restored { loaded: 50, expired: 0 });
        let name = Name::from_ascii("h4.example.com.").unwrap();
        let k = Key { ns: 1, name: LowerName::new(&name), rtype: RecordType::A, dnssec: true };
        let a = d.get(&k).unwrap();
        assert_eq!(a.answers[0].data, RData::A(A::new(192, 0, 2, 4)));
        assert_eq!(a.security, Security::Secure);
        assert!(a.answers[0].ttl <= 300);
        // the same name in another namespace is not there
        assert!(d.get(&Key { ns: 0, ..k }).is_none());
    }

    #[test]
    fn other_fingerprint_is_ignored_and_damage_is_rejected() {
        let c = cache();
        fill(&c);
        let mut buf = Vec::new();
        c.save_snapshot(&mut buf, "fp1").unwrap();
        let d = cache();
        assert_eq!(d.load_snapshot(&mut buf.as_slice(), "fp2", 1 << 20).unwrap(), None);
        for n in [0, 5, 20, buf.len() / 2, buf.len() - 1] {
            assert!(d.load_snapshot(&mut &buf[..n], "fp1", 1 << 20).is_err(), "truncated at {n}");
        }
        assert_eq!(d.stats().entries, 0, "nothing is loaded from a damaged file");
        let mut bad = buf.clone();
        bad.push(0);
        assert!(d.load_snapshot(&mut bad.as_slice(), "fp1", 1 << 20).is_err());
        // size limit
        assert!(d.load_snapshot(&mut buf.as_slice(), "fp1", 100).is_err());
    }

    #[test]
    fn downtime_is_subtracted() {
        let c = cache();
        fill(&c);
        let mut buf = Vec::new();
        c.save_snapshot(&mut buf, "fp").unwrap();
        // pretend the snapshot was written 290 s ago, then 400 s ago
        let at = MAGIC.len() + 2 + 2;
        let t = u64::from_be_bytes(buf[at..at + 8].try_into().unwrap());
        buf[at..at + 8].copy_from_slice(&(t - 290).to_be_bytes());
        let d = cache();
        d.load_snapshot(&mut buf.as_slice(), "fp", 1 << 20).unwrap().unwrap();
        let name = Name::from_ascii("h4.example.com.").unwrap();
        let a = d.get(&Key { ns: 1, name: LowerName::new(&name), rtype: RecordType::A, dnssec: true }).unwrap();
        assert!(a.answers[0].ttl <= 10, "{}", a.answers[0].ttl);
        buf[at..at + 8].copy_from_slice(&(t - 400).to_be_bytes());
        let e = cache();
        assert_eq!(e.load_snapshot(&mut buf.as_slice(), "fp", 1 << 20).unwrap().unwrap(), Restored { loaded: 0, expired: 50 });
    }
}
