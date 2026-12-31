//! DNSSEC primitives shared by the signer (primary) and the validator (resolver, ednssec):
//! key generation/loading, RRset signing, RRSIG verification, DS matching and
//! NSEC/NSEC3 denial-of-existence checks (RFC 4033-4035, RFC 5155).
use std::collections::BTreeSet;

use data_encoding::{BASE32_DNSSEC, BASE64};
use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm, PublicKey as _, SigningKey, TBS, Verifier};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use rustls::pki_types::PrivatePkcs8KeyDer;

use crate::{CoreError, CoreResult};

/// Supported signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum KeyAlgorithm {
    #[default]
    Ed25519,
    Ecdsap256,
    Ecdsap384,
    /// Algorithm 16 (RFC 8080); not every resolver validates it yet.
    Ed448,
}

impl KeyAlgorithm {
    pub fn dnssec(self) -> Algorithm {
        match self {
            KeyAlgorithm::Ed25519 => Algorithm::ED25519,
            KeyAlgorithm::Ecdsap256 => Algorithm::ECDSAP256SHA256,
            KeyAlgorithm::Ecdsap384 => Algorithm::ECDSAP384SHA384,
            KeyAlgorithm::Ed448 => crate::ed448::algorithm(),
        }
    }

    pub fn from_dnssec(a: Algorithm) -> Option<Self> {
        [Self::Ed25519, Self::Ecdsap256, Self::Ecdsap384, Self::Ed448].into_iter().find(|k| k.dnssec() == a)
    }
}

/// A private key with its public DNSKEY.
pub struct ZoneKey {
    pub dnskey: DNSKEY,
    pub tag: u16,
    pub ksk: bool,
    signing: Box<dyn SigningKey>,
}

impl std::fmt::Debug for ZoneKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ZoneKey(tag {}, {}, {:?})", self.tag, if self.ksk { "KSK" } else { "ZSK" }, self.dnskey.algorithm())
    }
}

fn signer(alg: KeyAlgorithm, pkcs8: &[u8]) -> CoreResult<Box<dyn SigningKey>> {
    let der = PrivatePkcs8KeyDer::from(pkcs8.to_vec());
    let k: Box<dyn SigningKey> = match alg {
        KeyAlgorithm::Ed25519 => Box::new(Ed25519SigningKey::from_pkcs8(&der).map_err(|e| CoreError::Invalid(e.to_string()))?),
        KeyAlgorithm::Ed448 => Box::new(crate::ed448::Ed448Key::from_pkcs8(pkcs8)?),
        a => Box::new(EcdsaSigningKey::from_pkcs8(&der, a.dnssec()).map_err(|e| CoreError::Invalid(e.to_string()))?),
    };
    Ok(k)
}

impl ZoneKey {
    pub fn algorithm(&self) -> KeyAlgorithm {
        // keys are only ever made from a `KeyAlgorithm`
        KeyAlgorithm::from_dnssec(self.dnskey.algorithm()).unwrap_or_default()
    }

    /// Generate a new key; returns the PKCS#8 private key bytes and the key.
    pub fn generate(alg: KeyAlgorithm, ksk: bool) -> CoreResult<(Vec<u8>, Self)> {
        if alg == KeyAlgorithm::Ed448 {
            let bytes = crate::ed448::generate_pkcs8()?;
            let k = Self::from_pkcs8(alg, &bytes, ksk)?;
            return Ok((bytes, k));
        }
        let der = match alg {
            KeyAlgorithm::Ed25519 => Ed25519SigningKey::generate_pkcs8(),
            a => EcdsaSigningKey::generate_pkcs8(a.dnssec()),
        }
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
        let bytes = der.secret_pkcs8_der().to_vec();
        let k = Self::from_pkcs8(alg, &bytes, ksk)?;
        Ok((bytes, k))
    }

    pub fn from_pkcs8(alg: KeyAlgorithm, pkcs8: &[u8], ksk: bool) -> CoreResult<Self> {
        let signing = signer(alg, pkcs8)?;
        let public = signing.to_public_key().map_err(|e| CoreError::Invalid(e.to_string()))?;
        let dnskey = DNSKEY::new(true, ksk, false, public);
        let tag = dnskey.calculate_key_tag().map_err(|e| CoreError::Invalid(e.to_string()))?;
        Ok(Self { dnskey, tag, ksk, signing })
    }

    /// Set the REVOKE bit (RFC 5011 section 3); the key tag changes accordingly.
    pub fn revoke(&mut self) -> CoreResult<()> {
        let pk = self.dnskey.public_key().clone();
        self.dnskey = DNSKEY::new(true, self.ksk, true, pk);
        self.tag = self.dnskey.calculate_key_tag().map_err(|e| CoreError::Invalid(e.to_string()))?;
        Ok(())
    }

    /// DNSKEY record for the zone apex.
    pub fn dnskey_record(&self, zone: &Name, ttl: u32) -> Record {
        Record::from_rdata(zone.clone(), ttl, RData::DNSSEC(DNSSECRData::DNSKEY(self.dnskey.clone())))
    }

    /// DS record (SHA-256) to publish in the parent zone.
    pub fn ds_record(&self, zone: &Name, ttl: u32) -> CoreResult<Record> {
        let digest = self.dnskey.to_digest(zone, DigestType::SHA256).map_err(|e| CoreError::Invalid(e.to_string()))?;
        let ds = DS::new(self.tag, self.dnskey.algorithm(), DigestType::SHA256, digest.as_ref().to_vec());
        Ok(Record::from_rdata(zone.clone(), ttl, RData::DNSSEC(DNSSECRData::DS(ds))))
    }

    /// Sign an RRset (all records must share owner/type/class). `zone` is the signer name.
    pub fn sign(&self, zone: &Name, rrset: &[Record], inception: u32, expiration: u32) -> CoreResult<Record> {
        let first = rrset.first().ok_or_else(|| CoreError::Invalid("empty RRset".into()))?;
        // Hickory's num_labels() already excludes a leading wildcard label.
        // Subtracting another label produces an invalid RRSIG for *.zone.
        // (RFC 4034, section 3.1.3.)
        let labels = first.name.num_labels();
        let ttl = rrset.iter().map(|r| r.ttl).min().unwrap_or(first.ttl);
        let input = SigInput {
            type_covered: first.record_type(),
            algorithm: self.dnskey.algorithm(),
            num_labels: labels,
            original_ttl: ttl,
            sig_expiration: SerialNumber::new(expiration),
            sig_inception: SerialNumber::new(inception),
            key_tag: self.tag,
            signer_name: zone.clone(),
        };
        let tbs = TBS::from_input(&first.name, first.dns_class, &input, rrset.iter()).map_err(|e| CoreError::Invalid(e.to_string()))?;
        let sig = self.signing.sign(&tbs).map_err(|e| CoreError::Invalid(e.to_string()))?;
        let rrsig = RRSIG::from_sig(input, sig);
        let mut r = Record::from_rdata(first.name.clone(), ttl, RData::DNSSEC(DNSSECRData::RRSIG(rrsig)));
        r.dns_class = first.dns_class;
        Ok(r)
    }
}

/// Serialise a private key for storage (`<zone>.<tag>.<ksk|zsk>.key`).
pub fn key_file_contents(alg: KeyAlgorithm, ksk: bool, pkcs8: &[u8]) -> String {
    format!(
        "; EasyDNS DNSSEC private key - keep secret\nalgorithm: {}\nflags: {}\npkcs8: {}\n",
        serde_json::to_value(alg).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
        if ksk { 257 } else { 256 },
        BASE64.encode(pkcs8)
    )
}

/// Parse a stored private key.
pub fn parse_key_file(text: &str) -> CoreResult<ZoneKey> {
    let mut alg = None;
    let mut ksk = false;
    let mut pk = None;
    for l in text.lines().map(str::trim).filter(|l| !l.starts_with(';') && !l.is_empty()) {
        let Some((k, v)) = l.split_once(':') else { continue };
        match k.trim() {
            "algorithm" => alg = serde_json::from_value::<KeyAlgorithm>(serde_json::Value::String(v.trim().into())).ok(),
            "flags" => ksk = v.trim() == "257",
            "pkcs8" => pk = BASE64.decode(v.trim().as_bytes()).ok(),
            _ => {}
        }
    }
    let (Some(alg), Some(pk)) = (alg, pk) else {
        return Err(CoreError::Invalid("key file must contain algorithm and pkcs8".into()));
    };
    ZoneKey::from_pkcs8(alg, &pk, ksk)
}

fn rrsig_of(r: &Record) -> Option<&RRSIG> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s),
        _ => None,
    }
}

pub fn dnskey_of(r: &Record) -> Option<&DNSKEY> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k),
        _ => None,
    }
}

pub fn ds_of(r: &Record) -> Option<&DS> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::DS(d)) => Some(d),
        _ => None,
    }
}

/// Signer name and covered type of an RRSIG record.
pub fn rrsig_info(r: &Record) -> Option<(Name, RecordType, u16)> {
    rrsig_of(r).map(|s| (s.input().signer_name.clone(), s.input().type_covered, s.input().key_tag))
}

/// Algorithms we can verify.
pub fn algorithm_supported(a: Algorithm) -> bool {
    matches!(a, Algorithm::RSASHA256 | Algorithm::RSASHA512 | Algorithm::ECDSAP256SHA256 | Algorithm::ECDSAP384SHA384 | Algorithm::ED25519)
        || a == crate::ed448::algorithm()
}

/// Signature checks spent on one RRset. Honest zones need one or two; without a bound a
/// response full of signatures and keys with equal tags keeps the CPU busy (CVE-2023-50387).
const MAX_SIGNATURE_CHECKS: u32 = 8;

/// Verify that `rrset` is signed by one of `rrsigs` using one of `keys`, at time `now`.
/// Returns the key tag that validated. RFC 4035 section 5.3.
pub fn verify_rrset(owner: &Name, rrset: &[Record], rrsigs: &[Record], keys: &[DNSKEY], signer: &Name, now: u32) -> Result<u16, String> {
    verify_rrset_inner(owner, rrset, rrsigs, keys, signer, now, false)
}

/// Like [`verify_rrset`], but keys with the REVOKE bit count too (RFC 5011: a revoked
/// key proves its revocation by signing the DNSKEY RRset itself).
pub fn verify_rrset_revoked(
    owner: &Name,
    rrset: &[Record],
    rrsigs: &[Record],
    keys: &[DNSKEY],
    signer: &Name,
    now: u32,
) -> Result<u16, String> {
    verify_rrset_inner(owner, rrset, rrsigs, keys, signer, now, true)
}

fn verify_rrset_inner(
    owner: &Name,
    rrset: &[Record],
    rrsigs: &[Record],
    keys: &[DNSKEY],
    signer: &Name,
    now: u32,
    allow_revoked: bool,
) -> Result<u16, String> {
    let Some(first) = rrset.first() else { return Err("empty RRset".into()) };
    let rtype = first.record_type();
    let mut errors = Vec::new();
    let mut checks = 0;
    for r in rrsigs {
        let Some(sig) = rrsig_of(r) else { continue };
        let i = sig.input();
        if i.type_covered != rtype || !r.name.eq_ignore_root(owner) {
            continue;
        }
        if !i.signer_name.eq_ignore_root(signer) || !signer.zone_of(owner) {
            errors.push(format!("RRSIG signer {} is not the zone {signer}", i.signer_name));
            continue;
        }
        let (inc, exp) = (i.sig_inception.get(), i.sig_expiration.get());
        if crate::serial::is_newer(inc, now) {
            errors.push(format!("RRSIG not yet valid (inception {inc})"));
            continue;
        }
        if crate::serial::is_newer(now, exp) {
            errors.push(format!("RRSIG expired (expiration {exp})"));
            continue;
        }
        if u32::from(i.num_labels) > owner.num_labels() as u32 {
            errors.push("RRSIG labels field larger than owner".into());
            continue;
        }
        for k in keys.iter().filter(|k| k.zone_key() && (allow_revoked || !k.revoke()) && k.algorithm() == i.algorithm) {
            if k.calculate_key_tag().ok() != Some(i.key_tag) {
                continue;
            }
            checks += 1;
            if checks > MAX_SIGNATURE_CHECKS {
                return Err(format!("more than {MAX_SIGNATURE_CHECKS} signature checks needed for {owner} {rtype}"));
            }
            // RFC 4035 section 5.3.3: verify using the original TTL, owner per labels field.
            let mut set: Vec<Record> = rrset.to_vec();
            for x in &mut set {
                x.ttl = i.original_ttl;
            }
            if i.algorithm == crate::ed448::algorithm() {
                // hickory cannot verify Ed448: build the signed data and check it here
                let ok = TBS::from_input(owner, first.dns_class, i, set.iter())
                    .is_ok_and(|tbs| crate::ed448::verify(k.public_key().public_bytes(), sig.sig(), tbs.as_ref()));
                if ok {
                    return Ok(i.key_tag);
                }
                errors.push(format!("Ed448 signature by key {} invalid", i.key_tag));
                continue;
            }
            match k.verify_rrsig(owner, first.dns_class, sig, set.iter()) {
                Ok(()) => return Ok(i.key_tag),
                Err(e) => errors.push(format!("signature by key {} invalid: {e}", i.key_tag)),
            }
        }
    }
    if errors.is_empty() { Err(format!("no usable RRSIG for {owner} {rtype}")) } else { Err(errors.join("; ")) }
}

/// Does `ds` match `key` for zone `owner`?
pub fn ds_matches(ds: &DS, owner: &Name, key: &DNSKEY) -> bool {
    ds.key_tag() == key.calculate_key_tag().unwrap_or(0) && ds.algorithm() == key.algorithm() && ds.covers(owner, key).unwrap_or(false)
}

/// RFC 4034 section 6.1 canonical ordering helper: is `name` strictly between `owner` and `next`
/// (taking the wrap-around at the end of the chain into account)?
pub fn nsec_covers(owner: &Name, next: &Name, name: &Name) -> bool {
    if owner < next {
        owner < name && name < next
    } else {
        // last NSEC in the chain: covers everything after owner (or before next)
        name > owner || name < next
    }
}

/// Outcome of a denial-of-existence check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// The name does not exist (NXDOMAIN proven).
    NxDomain,
    /// The name exists but not the type (NODATA proven).
    NoData,
    /// Insecure delegation (no DS) / opt-out proven.
    InsecureDelegation,
    /// Records do not prove the claim.
    Unproven(String),
}

fn nsec_of(r: &Record) -> Option<&NSEC> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::NSEC(n)) => Some(n),
        _ => None,
    }
}

fn nsec3_of(r: &Record) -> Option<&NSEC3> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::NSEC3(n)) => Some(n),
        _ => None,
    }
}

/// Does an NSEC/NSEC3 with these types sit where another zone, or a DNAME target, takes
/// over? Such a record says nothing about the names below it (RFC 6840 section 4.1).
fn hands_over_below(types: &BTreeSet<RecordType>) -> bool {
    types.contains(&RecordType::DNAME) || (types.contains(&RecordType::NS) && !types.contains(&RecordType::SOA))
}

/// Check NSEC records (already signature-verified) for qname/qtype. `zone` is the signer.
pub fn check_nsec(records: &[Record], qname: &Name, qtype: RecordType, zone: &Name) -> Denial {
    let nsecs: Vec<(&Record, &NSEC)> = records.iter().filter_map(|r| nsec_of(r).map(|n| (r, n))).collect();
    if nsecs.is_empty() {
        return Denial::Unproven("no NSEC records".into());
    }
    // NODATA: NSEC at qname without the type (and without CNAME)
    if let Some((_, n)) = nsecs.iter().find(|(r, _)| r.name.eq_ignore_root(qname)) {
        let types: BTreeSet<RecordType> = n.type_bit_maps().collect();
        if qtype == RecordType::DS {
            return if types.contains(&RecordType::DS) {
                Denial::Unproven("NSEC shows DS exists".into())
            } else if types.contains(&RecordType::NS) && !types.contains(&RecordType::SOA) {
                Denial::InsecureDelegation
            } else {
                Denial::NoData
            };
        }
        if types.contains(&qtype) || types.contains(&RecordType::CNAME) {
            return Denial::Unproven(format!("NSEC shows {qtype} exists"));
        }
        // An NSEC from the parent side of a delegation cannot prove NODATA below the cut.
        if types.contains(&RecordType::NS) && !types.contains(&RecordType::SOA) && !qname.eq_ignore_root(zone) {
            return Denial::Unproven("NSEC from delegation point".into());
        }
        return Denial::NoData;
    }
    // NXDOMAIN: an NSEC covers qname, and an NSEC covers the wildcard at the closest encloser.
    let covering = nsecs.iter().find(|(r, n)| nsec_covers(&r.name, n.next_domain_name(), qname));
    let Some((cov, cov_n)) = covering else {
        return Denial::Unproven(format!("no NSEC covers {qname}"));
    };
    if cov.name.zone_of(qname) && hands_over_below(&cov_n.type_bit_maps().collect()) {
        return Denial::Unproven(format!("{qname} is below the delegation or DNAME at {}", cov.name));
    }
    // An empty non-terminal has no NSEC of its own, but the next name is below it.
    if qname.zone_of(cov_n.next_domain_name()) {
        return Denial::NoData;
    }
    // closest encloser = longest common ancestor of qname with owner/next of the covering NSEC
    let common = |a: &Name, b: &Name| -> usize {
        let la: Vec<_> = a.iter().rev().collect();
        let lb: Vec<_> = b.iter().rev().collect();
        la.iter().zip(lb.iter()).take_while(|(x, y)| x.eq_ignore_ascii_case(y)).count()
    };
    let ce_labels = common(qname, &cov.name).max(common(qname, cov_n.next_domain_name())).max(zone.num_labels() as usize);
    let ce = qname.trim_to(ce_labels);
    let Ok(wc) = Name::from_ascii("*").and_then(|w| w.append_domain(&ce)) else {
        return Denial::Unproven("bad wildcard".into());
    };
    // The wildcard exists but not with this type: NODATA (RFC 4035 section 3.1.3.4).
    if let Some((_, n)) = nsecs.iter().find(|(r, _)| r.name.eq_ignore_root(&wc)) {
        let denied = !n.type_bit_maps().any(|t| t == qtype || t == RecordType::CNAME);
        return if denied { Denial::NoData } else { Denial::Unproven("wildcard not denied".into()) };
    }
    let wc_denied = nsecs.iter().any(|(r, n)| nsec_covers(&r.name, n.next_domain_name(), &wc));
    if wc_denied { Denial::NxDomain } else { Denial::Unproven("wildcard not denied".into()) }
}

/// RFC 5155 hash of a name, base32hex (lowercase) label.
pub fn nsec3_hash(name: &Name, salt: &[u8], iterations: u16) -> Option<String> {
    let d = Nsec3HashAlgorithm::SHA1.hash(salt, name, iterations).ok()?;
    Some(BASE32_DNSSEC.encode(d.as_ref()).to_ascii_lowercase())
}

/// The same for a lower-cased wire name without its root label (see [`crate::names::Suffixes`]).
pub fn nsec3_hash_wire(name: &[u8], salt: &[u8], iterations: u16) -> [u8; 20] {
    let sha1 = &ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
    let mut c = ring::digest::Context::new(sha1);
    c.update(name);
    c.update(&[0]);
    c.update(salt);
    let mut d = c.finish();
    for _ in 0..iterations {
        let mut c = ring::digest::Context::new(sha1);
        c.update(d.as_ref());
        c.update(salt);
        d = c.finish();
    }
    let mut out = [0; 20];
    out.copy_from_slice(d.as_ref());
    out
}

/// Check NSEC3 records (already signature-verified). Iterations above 150 are treated as
/// insecure per RFC 9276.
pub fn check_nsec3(records: &[Record], qname: &Name, qtype: RecordType, zone: &Name) -> Denial {
    let n3: Vec<(String, &NSEC3)> = records
        .iter()
        .filter_map(|r| {
            nsec3_of(r).map(|n| (r.name.iter().next().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).unwrap_or_default(), n))
        })
        .collect();
    let Some((_, p)) = n3.first() else { return Denial::Unproven("no NSEC3 records".into()) };
    if p.iterations() > 150 {
        return Denial::InsecureDelegation;
    }
    let (salt, it) = (p.salt().to_vec(), p.iterations());
    let hash = |n: &Name| nsec3_hash(n, &salt, it).unwrap_or_default();
    let next_of = |n: &NSEC3| BASE32_DNSSEC.encode(n.next_hashed_owner_name()).to_ascii_lowercase();
    let matching = |h: &str| n3.iter().find(|(o, _)| o == h).map(|(_, n)| *n);
    let covering = |h: &str| {
        n3.iter()
            .find(|(o, n)| {
                let nx = next_of(n);
                if o.as_str() < nx.as_str() { o.as_str() < h && h < nx.as_str() } else { h > o.as_str() || h < nx.as_str() }
            })
            .map(|(_, n)| *n)
    };
    let qh = hash(qname);
    if let Some(m) = matching(&qh) {
        let types: BTreeSet<RecordType> = m.type_bit_maps().collect();
        if qtype == RecordType::DS {
            if types.contains(&RecordType::DS) {
                return Denial::Unproven("NSEC3 shows DS exists".into());
            }
            return if types.contains(&RecordType::NS) && !types.contains(&RecordType::SOA) {
                Denial::InsecureDelegation
            } else {
                Denial::NoData
            };
        }
        if types.contains(&qtype) || types.contains(&RecordType::CNAME) {
            return Denial::Unproven(format!("NSEC3 shows {qtype} exists"));
        }
        if types.contains(&RecordType::NS) && !types.contains(&RecordType::SOA) {
            return Denial::Unproven("NSEC3 from delegation point".into());
        }
        return Denial::NoData;
    }
    // closest encloser proof
    let mut ce: Option<Name> = None;
    for anc in crate::names::ancestors(qname).skip(1) {
        if !zone.zone_of(&anc) {
            break;
        }
        if let Some(m) = matching(&hash(&anc)) {
            // RFC 5155 section 8.3
            if hands_over_below(&m.type_bit_maps().collect()) {
                return Denial::Unproven(format!("{qname} is below the delegation or DNAME at {anc}"));
            }
            ce = Some(anc);
            break;
        }
    }
    let Some(ce) = ce else { return Denial::Unproven("no closest encloser".into()) };
    let next_closer = qname.trim_to(ce.num_labels() as usize + 1);
    let Some(nc) = covering(&hash(&next_closer)) else { return Denial::Unproven("next closer name not covered".into()) };
    // An opt-out span may hide unsigned delegations: the answer cannot be called secure
    // (RFC 5155 section 9.2).
    if nc.opt_out() {
        return Denial::InsecureDelegation;
    }
    let Ok(wc) = Name::from_ascii("*").and_then(|w| w.append_domain(&ce)) else { return Denial::Unproven("bad wildcard".into()) };
    let wh = hash(&wc);
    if matching(&wh).is_some_and(|m| !m.type_bit_maps().any(|t| t == qtype || t == RecordType::CNAME)) {
        Denial::NoData // RFC 5155 section 8.7
    } else if matching(&wh).is_none() && covering(&wh).is_some() {
        Denial::NxDomain
    } else {
        Denial::Unproven("wildcard not denied".into())
    }
}

/// Build an NSEC record.
pub fn nsec_record(owner: &Name, next: &Name, types: impl IntoIterator<Item = RecordType>, ttl: u32) -> Record {
    Record::from_rdata(owner.clone(), ttl, RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next.clone(), types))))
}

/// DNSSEC-related record type? (In signed zones these are produced by the signer.)
pub fn is_dnssec_type(t: RecordType) -> bool {
    matches!(
        t,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::DNSKEY
            | RecordType::CDS
            | RecordType::CDNSKEY
    )
}

/// The class used everywhere.
pub const CLASS: DNSClass = DNSClass::IN;

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn sign_verify_and_ds() {
        for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::Ecdsap256] {
            let zone = n("example.");
            let (pk, key) = ZoneKey::generate(alg, true).unwrap();
            let again = parse_key_file(&key_file_contents(alg, true, &pk)).unwrap();
            assert_eq!(again.tag, key.tag);
            let rrset = vec![
                Record::from_rdata(n("www.example."), 300, RData::A(A::new(192, 0, 2, 1))),
                Record::from_rdata(n("www.example."), 300, RData::A(A::new(192, 0, 2, 2))),
            ];
            let now = 1_800_000_000u32;
            let sig = key.sign(&zone, &rrset, now - 100, now + 1000).unwrap();
            let keys = [key.dnskey.clone()];
            assert!(verify_rrset(&n("www.example."), &rrset, std::slice::from_ref(&sig), &keys, &zone, now).is_ok());
            // order and TTL decrements do not matter
            let mut rev = rrset.clone();
            rev.reverse();
            rev[0].ttl = 10;
            assert!(verify_rrset(&n("www.example."), &rev, std::slice::from_ref(&sig), &keys, &zone, now).is_ok());
            // tampering is detected
            let mut bad = rrset.clone();
            bad[0].data = RData::A(A::new(192, 0, 2, 99));
            assert!(verify_rrset(&n("www.example."), &bad, std::slice::from_ref(&sig), &keys, &zone, now).is_err());
            // expired
            assert!(verify_rrset(&n("www.example."), &rrset, &[sig], &keys, &zone, now + 5000).is_err());
            let ds = key.ds_record(&zone, 3600).unwrap();
            assert!(ds_matches(ds_of(&ds).unwrap(), &zone, &key.dnskey));
            assert!(!ds_matches(ds_of(&ds).unwrap(), &n("other."), &key.dnskey));
        }
    }

    #[test]
    fn ecdsa_p256_wildcard_rrsig_labels_and_denial() {
        // Regression: Hickory's num_labels() excludes '*'. A second subtraction
        // produced Labels=2 for *.h.example.test., rather than RFC 4034's 3.
        let zone = n("example.test.");
        let wildcard = n("*.h.example.test.");
        let expanded = n("rp.h.example.test.");
        let (_, key) = ZoneKey::generate(KeyAlgorithm::Ecdsap256, true).unwrap();
        let now = 1_800_000_000u32;
        let cname = Record::from_rdata(wildcard.clone(), 300, RData::CNAME(hickory_proto::rr::rdata::CNAME(n("target.example.test."))));
        let nsec = nsec_record(&wildcard, &n("h.example.test."), [RecordType::CNAME, RecordType::RRSIG, RecordType::NSEC], 300);
        for rr in [&cname, &nsec] {
            let sig = key.sign(&zone, std::slice::from_ref(rr), now - 60, now + 3600).unwrap();
            let RData::DNSSEC(DNSSECRData::RRSIG(s)) = &sig.data else { panic!("not an RRSIG") };
            assert_eq!(u8::from(s.input().algorithm), 13);
            assert_eq!(s.input().key_tag, key.tag);
            assert_eq!(s.input().num_labels, 3);
            assert_eq!(s.input().original_ttl, 300);
            assert_eq!(s.input().sig_inception.get(), now - 60);
            assert_eq!(s.input().sig_expiration.get(), now + 3600);
            let keys = [key.dnskey.clone()];
            verify_rrset(&wildcard, std::slice::from_ref(rr), std::slice::from_ref(&sig), &keys, &zone, now).unwrap();
            if rr.record_type() == RecordType::CNAME {
                // DNS wildcard expansion keeps RRSIG RDATA, but replaces its owner.
                let mut answer = rr.clone();
                answer.name = expanded.clone();
                let mut expanded_sig = sig.clone();
                expanded_sig.name = expanded.clone();
                verify_rrset(&expanded, &[answer], &[expanded_sig], &keys, &zone, now).unwrap();
            }
        }
    }

    #[test]
    fn nsec_logic() {
        let z = n("example.");
        assert!(nsec_covers(&n("a.example."), &n("c.example."), &n("b.example.")));
        assert!(!nsec_covers(&n("a.example."), &n("c.example."), &n("d.example.")));
        assert!(nsec_covers(&n("x.example."), &n("example."), &n("z.example.")));
        let recs = vec![
            nsec_record(&n("example."), &n("a.example."), [RecordType::SOA, RecordType::NS], 300),
            nsec_record(&n("a.example."), &n("example."), [RecordType::A], 300),
        ];
        assert_eq!(check_nsec(&recs, &n("b.example."), RecordType::A, &z), Denial::NxDomain);
        assert_eq!(check_nsec(&recs, &n("a.example."), RecordType::MX, &z), Denial::NoData);
        assert!(matches!(check_nsec(&recs, &n("a.example."), RecordType::A, &z), Denial::Unproven(_)));
        let deleg = vec![nsec_record(&n("sub.example."), &n("example."), [RecordType::NS], 300)];
        assert_eq!(check_nsec(&deleg, &n("sub.example."), RecordType::DS, &z), Denial::InsecureDelegation);
    }

    #[test]
    fn proofs_stop_at_delegations_and_know_empty_names_and_wildcards() {
        let z = n("example.");
        let rec = |o: &str, next: &str, t: &[RecordType]| nsec_record(&n(o), &n(next), t.iter().copied(), 300);
        use RecordType::{A, DNAME, DS, MX, NS, SOA};
        let deleg = [rec("sub.example.", "tub.example.", &[NS, DS])];
        for t in [A, DS] {
            assert!(matches!(check_nsec(&deleg, &n("www.sub.example."), t, &z), Denial::Unproven(_)), "{t} below a delegation");
        }
        let dname = [rec("old.example.", "z.example.", &[DNAME])];
        assert!(matches!(check_nsec(&dname, &n("www.old.example."), A, &z), Denial::Unproven(_)));
        // empty non-terminal: the next name is below the one asked for
        let ent = [rec("example.", "a.example.", &[SOA, NS]), rec("a.example.", "x.ent.example.", &[A])];
        assert_eq!(check_nsec(&ent, &n("ent.example."), A, &z), Denial::NoData);
        assert_eq!(check_nsec(&ent, &n("b.example."), A, &z), Denial::NxDomain);
        // wildcard without the type
        let wild = [rec("*.w.example.", "z.example.", &[A]), rec("example.", "*.w.example.", &[SOA, NS])];
        assert_eq!(check_nsec(&wild, &n("x.w.example."), MX, &z), Denial::NoData);
        assert!(matches!(check_nsec(&wild, &n("x.w.example."), A, &z), Denial::Unproven(_)));
    }

    #[test]
    fn signature_checks_are_bounded() {
        let z = n("example.");
        let (_, key) = ZoneKey::generate(KeyAlgorithm::Ed25519, false).unwrap();
        let dk = dnskey_of(&key.dnskey_record(&z, 60)).unwrap().clone();
        let set = [Record::from_rdata(z.clone(), 60, RData::A(crate::proto::rr::rdata::A::new(192, 0, 2, 1)))];
        let good = key.sign(&z, &set, 1000, 5000).unwrap();
        let bad = {
            let other = [Record::from_rdata(z.clone(), 60, RData::A(crate::proto::rr::rdata::A::new(192, 0, 2, 2)))];
            key.sign(&z, &other, 1000, 5000).unwrap()
        };
        let few: Vec<Record> = std::iter::repeat_n(bad.clone(), 3).chain([good.clone()]).collect();
        assert!(verify_rrset(&z, &set, &few, std::slice::from_ref(&dk), &z, 2000).is_ok());
        let many: Vec<Record> = std::iter::repeat_n(bad, 500).chain([good]).collect();
        let e = verify_rrset(&z, &set, &many, &[dk], &z, 2000).unwrap_err();
        assert!(e.contains("signature checks"), "{e}");
    }

    #[test]
    fn nsec3_hash_vector() {
        // RFC 5155 Appendix A: H(example) = 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom (salt aabbccdd, 12 iterations)
        let h = nsec3_hash(&n("example."), &[0xaa, 0xbb, 0xcc, 0xdd], 12).unwrap();
        assert_eq!(h, "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
    }
}
