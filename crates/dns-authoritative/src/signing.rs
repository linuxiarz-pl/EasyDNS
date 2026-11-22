//! Online DNSSEC signing of primary zones (NSEC, RFC 4033–4035).
//!
//! Keys live in `keys_dir` as `<zone>.<tag>.<ksk|zsk|csk>.key` (PKCS#8). A KSK (flag 257)
//! signs the DNSKEY RRset, ZSKs sign everything else, a CSK does both. Rollover is done by
//! adding the new key file, reloading (both keys are published), and removing the old file
//! after the DNSKEY TTL (+ DS TTL for KSKs) has passed.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use dns_config::DnssecZoneConfig;
use dns_core::dnssec::{ZoneKey, is_dnssec_type, key_file_contents, nsec_record, parse_key_file, rrsig_info};
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};

use crate::zone::Zone;

pub struct ZoneSigner {
    pub keys: Vec<ZoneKey>,
    pub validity: u32,
    pub resign_before: u32,
    pub keys_dir: PathBuf,
}

impl std::fmt::Debug for ZoneSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneSigner").field("keys", &self.keys).finish()
    }
}

fn zone_prefix(zone: &Name) -> String {
    let s = zone.to_ascii().to_ascii_lowercase();
    if s == "." { "root.".into() } else { s }
}

impl ZoneSigner {
    /// Load keys for `zone`, generating a CSK when allowed and none exist.
    pub fn load(cfg: &DnssecZoneConfig, keys_dir: &Path, zone: &Name) -> Result<Self, String> {
        let prefix = zone_prefix(zone);
        let mut keys = Vec::new();
        if let Ok(rd) = std::fs::read_dir(keys_dir) {
            let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            files.sort();
            for f in files {
                let fname = f.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                if !fname.starts_with(&prefix) || !fname.ends_with(".key") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                keys.push(parse_key_file(&text).map_err(|e| format!("{}: {e}", f.display()))?);
            }
        }
        if keys.is_empty() {
            if !cfg.auto_generate {
                return Err(format!("no DNSSEC keys for {zone} in {}", keys_dir.display()));
            }
            let (pk, key) = ZoneKey::generate(cfg.algorithm, true).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(keys_dir).map_err(|e| format!("{}: {e}", keys_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(keys_dir, std::fs::Permissions::from_mode(0o700));
            }
            let path = keys_dir.join(format!("{prefix}{}.csk.key", key.tag));
            dns_core::zonefile::atomic_write(&path, key_file_contents(cfg.algorithm, true, &pk).as_bytes()).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            if let Ok(ds) = key.ds_record(zone, 3600) {
                tracing::warn!(zone = %zone, key_tag = key.tag, ds = %ds.data, "generated new DNSSEC key: publish this DS record in the parent zone");
            }
            keys.push(key);
        }
        if !keys.iter().any(|k| k.ksk) {
            return Err(format!("{zone}: at least one KSK/CSK (flags 257) is required"));
        }
        Ok(Self {
            keys,
            validity: cfg.signature_validity.as_secs() as u32,
            resign_before: cfg.resign_before.as_secs() as u32,
            keys_dir: keys_dir.to_path_buf(),
        })
    }

    fn zsks(&self) -> Vec<&ZoneKey> {
        let z: Vec<&ZoneKey> = self.keys.iter().filter(|k| !k.ksk).collect();
        if z.is_empty() { self.keys.iter().collect() } else { z }
    }

    /// DS records for the parent.
    pub fn ds_records(&self, zone: &Name) -> Vec<Record> {
        self.keys.iter().filter(|k| k.ksk).filter_map(|k| k.ds_record(zone, 3600).ok()).collect()
    }

    /// Sign the unsigned `source` zone, producing a new zone with DNSKEY, NSEC and RRSIG records.
    pub fn sign(&self, source: &Zone, now: u32) -> Result<Zone, String> {
        let origin = source.origin().clone();
        let (_, _, _, minimum) = source.soa_timers();
        let neg_ttl = source.soa().ttl.min(minimum);
        let inception = now.saturating_sub(3600);
        let expiration = now.saturating_add(self.validity);
        let mut records: Vec<Record> = source.all_records().into_iter().filter(|r| !is_dnssec_type(r.record_type())).collect();
        let dnskey_ttl = source.soa().ttl;
        for k in &self.keys {
            records.push(k.dnskey_record(&origin, dnskey_ttl));
        }
        // group RRsets
        let mut sets: BTreeMap<(Name, u16), Vec<Record>> = BTreeMap::new();
        for r in &records {
            sets.entry((r.name.to_lowercase(), u16::from(r.record_type()))).or_default().push(r.clone());
        }
        let olabels = origin.num_labels();
        let cuts: HashSet<LowerName> = sets
            .keys()
            .filter(|(n, t)| *t == u16::from(RecordType::NS) && n.num_labels() > olabels)
            .map(|(n, _)| LowerName::new(n))
            .collect();
        let below_cut =
            |n: &Name| -> bool { (olabels + 1..n.num_labels()).any(|l| cuts.contains(&LowerName::new(&n.trim_to(l as usize)))) };
        // NSEC chain over authoritative names + delegation points (canonical order)
        let mut names: BTreeMap<Name, BTreeSet<u16>> = BTreeMap::new();
        for (n, t) in sets.keys() {
            if below_cut(n) {
                continue;
            }
            names.entry(n.clone()).or_default().insert(*t);
        }
        let ordered: Vec<Name> = names.keys().cloned().collect();
        let mut out: Vec<Record> = records.clone();
        for (i, n) in ordered.iter().enumerate() {
            let next = &ordered[(i + 1) % ordered.len()];
            let mut types: Vec<RecordType> = names[n].iter().map(|t| RecordType::from(*t)).collect();
            types.push(RecordType::NSEC);
            types.push(RecordType::RRSIG);
            let nsec = nsec_record(n, next, types, neg_ttl);
            sets.insert((n.clone(), u16::from(RecordType::NSEC)), vec![nsec.clone()]);
            out.push(nsec);
        }
        // signatures
        for ((n, t), set) in &sets {
            let rtype = RecordType::from(*t);
            if below_cut(n) {
                continue; // glue / occluded data is not signed
            }
            let at_cut = cuts.contains(&LowerName::new(n));
            if at_cut && !matches!(rtype, RecordType::DS | RecordType::NSEC) {
                continue; // delegation NS is not signed
            }
            let signers: Vec<&ZoneKey> =
                if rtype == RecordType::DNSKEY { self.keys.iter().filter(|k| k.ksk).collect() } else { self.zsks() };
            for k in signers {
                out.push(k.sign(&origin, set, inception, expiration).map_err(|e| format!("signing {n} {rtype}: {e}"))?);
            }
        }
        Zone::from_records(&origin, out).map_err(|e| e.to_string())
    }

    /// Earliest RRSIG expiration in a signed zone.
    pub fn min_expiration(zone: &Zone) -> Option<u32> {
        zone.all_records()
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::RRSIG(s)) => Some(s.input().sig_expiration.get()),
                _ => None,
            })
            .min()
    }

    /// Does the zone need re-signing at `now`?
    pub fn needs_resign(&self, zone: &Zone, now: u32) -> bool {
        match Self::min_expiration(zone) {
            Some(exp) => !dns_core::serial::is_newer(exp, now.saturating_add(self.resign_before)),
            None => true,
        }
    }

    /// Are all key tags used in the zone still present in the key set?
    pub fn keys_match(&self, zone: &Zone) -> bool {
        let tags: BTreeSet<u16> = self.keys.iter().map(|k| k.tag).collect();
        let used: BTreeSet<u16> = zone.all_records().iter().filter_map(rrsig_info).map(|(_, _, t)| t).collect();
        used == tags || (used.is_subset(&tags) && self.keys.len() == 1)
    }
}

/// Strip DNSSEC records (to compare a signed zone with its unsigned source).
pub fn unsigned_view(z: &Zone) -> Vec<Record> {
    z.all_records().into_iter().filter(|r| !is_dnssec_type(r.record_type())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::zonefile::parse_str;

    #[test]
    fn sign_zone_and_validate_every_rrset() {
        let origin = Name::from_ascii("example.").unwrap();
        let text = "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n*.w IN TXT \"x\"\nsub IN NS ns.sub\nns.sub IN A 192.0.2.3\nsec IN NS ns.sub\nsec IN DS 1 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-keys-{}", rand::random::<u32>()));
        let cfg = DnssecZoneConfig::default();
        let s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s.keys.len(), 1);
        let now = 1_800_000_000;
        let signed = s.sign(&src, now).unwrap();
        let keys: Vec<_> = s.keys.iter().map(|k| k.dnskey.clone()).collect();
        let all = signed.all_records();
        let sigs: Vec<Record> = all.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut sets: BTreeMap<(Name, RecordType), Vec<Record>> = BTreeMap::new();
        for r in all.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
            sets.entry((r.name.clone(), r.record_type())).or_default().push(r.clone());
        }
        let mut signed_sets = 0;
        for ((n, t), set) in &sets {
            let unsigned_expected =
                (*t == RecordType::NS && n.num_labels() > 1) || n.to_string().ends_with("sub.example.") && *t == RecordType::A;
            let res = dns_core::dnssec::verify_rrset(n, set, &sigs, &keys, &origin, now);
            if unsigned_expected {
                assert!(res.is_err(), "{n} {t} must not be signed");
            } else {
                res.unwrap_or_else(|e| panic!("{n} {t}: {e}"));
                signed_sets += 1;
            }
        }
        assert!(signed_sets >= 8);
        // the NSEC chain is closed and excludes glue
        let nsecs = all.iter().filter(|r| r.record_type() == RecordType::NSEC).count();
        assert_eq!(nsecs, 6); // example, ns, sec, sub, www, *.w
        // reloading keys gives the same tag; needs_resign logic
        let s2 = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s2.keys[0].tag, s.keys[0].tag);
        assert!(!s.needs_resign(&signed, now));
        assert!(s.needs_resign(&signed, now + 8 * 86_400));
        assert_eq!(unsigned_view(&signed).len(), src.all_records().len());
        let _ = std::fs::remove_dir_all(dir);
    }
}
