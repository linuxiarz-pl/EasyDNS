//! Keys and records of the cache in wire form.
//!
//! A `Record` takes about 300 bytes and a `LowerName` about 90, whatever they hold. Here a key is
//! `[namespace: u16][type: u16][DO: u8][name]`, and the records of an entry are one block:
//! `[owner][type: u16][class: u16][ttl: u32][length: u16][rdata]` for each, with uncompressed
//! names. The owner is a single 0xFF where it is the name of the key, as it nearly always is.
use std::borrow::Borrow;

use dns_core::names::{Suffixes, from_suffix};
use dns_core::proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
use dns_core::proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder, NameEncoding, Restrict};

use crate::Key;

/// Instead of an owner: the name of the key. No label is that long.
const KEY_NAME: u8 = 0xFF;
/// Bytes of a key before the name.
const FIXED: usize = 5;

/// A key packed for a look-up, without an allocation.
pub(crate) struct PackedKey {
    buf: [u8; FIXED + 255],
    len: usize,
}

impl PackedKey {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Key {
    pub(crate) fn pack(&self) -> PackedKey {
        let name = Suffixes::new(&self.name);
        let name = name.full();
        let mut buf = [0; FIXED + 255];
        buf[..2].copy_from_slice(&self.ns.to_be_bytes());
        buf[2..4].copy_from_slice(&u16::from(self.rtype).to_be_bytes());
        buf[4] = u8::from(self.dnssec);
        buf[FIXED..FIXED + name.len()].copy_from_slice(name);
        PackedKey { buf, len: FIXED + name.len() }
    }
}

/// A key as the cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct StoredKey(Box<[u8]>);

impl Borrow<[u8]> for StoredKey {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl StoredKey {
    pub fn new(packed: &[u8]) -> Self {
        Self(packed.into())
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    /// The name in a packed key: lower-cased labels without the root.
    pub fn name(packed: &[u8]) -> &[u8] {
        &packed[FIXED..]
    }
    pub fn unpack(&self) -> Key {
        let k = &self.0;
        Key {
            ns: u16::from_be_bytes([k[0], k[1]]),
            rtype: RecordType::from(u16::from_be_bytes([k[2], k[3]])),
            dnssec: k[4] != 0,
            name: LowerName::new(&from_suffix(Self::name(k))),
        }
    }
}

/// The records of an entry: `answers` for the answer section, the others for the authority section.
#[derive(Debug)]
pub(crate) struct Records {
    data: Box<[u8]>,
    answers: u16,
    authority: u16,
}

/// Is `name` spelled exactly like the packed name `key`?
fn is_key(name: &Name, key: &[u8]) -> bool {
    let mut rest = key;
    for l in name.iter() {
        match rest.split_first() {
            Some((&n, r)) if usize::from(n) == l.len() && r.starts_with(l) => rest = &r[l.len()..],
            _ => return false,
        }
    }
    rest.is_empty()
}

impl Records {
    /// Pack records with TTLs of at most `ttl`. `None`: too many, or data that cannot be encoded.
    pub fn pack(answers: &[Record], authority: &[Record], key: &[u8], ttl: u32) -> Option<Self> {
        let (na, nu) = (u16::try_from(answers.len()).ok()?, u16::try_from(authority.len()).ok()?);
        let mut out = Vec::with_capacity(256);
        for r in answers.iter().chain(authority) {
            if is_key(&r.name, key) {
                out.push(KEY_NAME);
            } else {
                for l in r.name.iter() {
                    out.push(l.len() as u8);
                    out.extend_from_slice(l);
                }
                out.push(0);
            }
            out.extend_from_slice(&u16::from(r.record_type()).to_be_bytes());
            out.extend_from_slice(&u16::from(r.dns_class).to_be_bytes());
            out.extend_from_slice(&r.ttl.min(ttl).to_be_bytes());
            let len_at = out.len();
            out.extend_from_slice(&[0, 0]);
            {
                let mut e = BinEncoder::with_offset(&mut out, (len_at + 2) as u32);
                e.set_name_encoding(NameEncoding::Uncompressed);
                r.data.emit(&mut e).ok()?;
            }
            let len = u16::try_from(out.len() - len_at - 2).ok()?;
            out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
        }
        // a new block of the right size: shrinking this one would leave gaps
        Some(Self { data: out[..].into(), answers: na, authority: nu })
    }

    pub fn len(&self) -> (usize, usize) {
        (usize::from(self.answers), usize::from(self.authority))
    }

    /// Rebuild answer and authority records; `ttl` gives the new TTL for the stored one.
    pub fn unpack(&self, key: &[u8], ttl: impl Fn(u32) -> u32) -> (Vec<Record>, Vec<Record>) {
        let mut rest = &self.data[..];
        let mut owner = None;
        let mut take = |n: u16| -> Vec<Record> {
            let mut v = Vec::with_capacity(usize::from(n));
            for _ in 0..n {
                let Some(r) = record(&mut rest, key, &mut owner, &ttl) else { break };
                v.push(r);
            }
            v
        };
        (take(self.answers), take(self.authority))
    }
}

/// Read one record and move `rest` behind it. `owner`: the name of the key, once it was needed.
fn record(rest: &mut &[u8], key: &[u8], owner: &mut Option<Name>, ttl: &impl Fn(u32) -> u32) -> Option<Record> {
    let name = if rest.first() == Some(&KEY_NAME) {
        *rest = &rest[1..];
        owner.get_or_insert_with(|| from_suffix(key)).clone()
    } else {
        let mut d = BinDecoder::new(rest);
        let n = Name::read(&mut d).ok()?;
        *rest = &rest[d.index()..];
        n
    };
    let (h, r) = rest.split_first_chunk::<10>()?;
    let rtype = RecordType::from(u16::from_be_bytes([h[0], h[1]]));
    let (rd, r) = r.split_at_checked(usize::from(u16::from_be_bytes([h[8], h[9]])))?;
    *rest = r;
    let data = match (rtype, rd) {
        (RecordType::A, &[a, b, c, d]) => RData::A(std::net::Ipv4Addr::new(a, b, c, d).into()),
        _ => RData::read(&mut BinDecoder::new(rd), rtype, Restrict::new(rd.len() as u16)).ok()?,
    };
    let mut rec = Record::from_rdata(name, ttl(u32::from_be_bytes([h[4], h[5], h[6], h[7]])), data);
    rec.dns_class = DNSClass::from(u16::from_be_bytes([h[2], h[3]]));
    Some(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_come_back_as_they_were() {
        let origin = Name::from_ascii("example.test.").unwrap();
        let text = "a 300 IN A 192.0.2.1\na 300 IN CNAME B.Example.TEST.\nB 60 IN AAAA 2001:db8::1\n@ 9000 IN MX 10 Mail\n\
                    @ 300 IN TXT \"Some Text\" \"\"\n_x._tcp 300 IN SRV 1 2 3 a\n@ 300 IN SOA ns h 1 2 3 4 5\n\
                    @ 300 IN CAA 0 issue \"ca.test\"\n@ 300 IN TYPE65280 \\# 3 010203\n\
                    @ 300 IN DS 1 13 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n";
        let recs = dns_core::zonefile::parse_str(text, &origin, None).unwrap();
        assert_eq!(recs.len(), 10);
        let key = Key { ns: 7, name: LowerName::new(&Name::from_ascii("A.example.test.").unwrap()), rtype: RecordType::A, dnssec: true };
        let packed = key.pack();
        assert_eq!(StoredKey::new(packed.as_slice()).unpack(), key);
        let p = Records::pack(&recs[..4], &recs[4..], StoredKey::name(packed.as_slice()), 1000).unwrap();
        assert_eq!(p.len(), (4, 6));
        let (a, b) = p.unpack(StoredKey::name(packed.as_slice()), |t| t - 1);
        let got: Vec<Record> = a.into_iter().chain(b).collect();
        assert_eq!(got.len(), recs.len());
        for (x, y) in got.iter().zip(&recs) {
            assert_eq!((x.name.to_string(), &x.data, x.ttl, x.dns_class), (y.name.to_string(), &y.data, y.ttl.min(1000) - 1, y.dns_class));
            assert!(x.name.is_fqdn());
        }
        let root = Key { ns: 0, name: LowerName::new(&Name::root()), rtype: RecordType::NS, dnssec: false };
        assert_eq!(StoredKey::new(root.pack().as_slice()).unpack(), root);
    }
}
