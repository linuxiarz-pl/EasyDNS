//! TSIG (RFC 8945) helpers built on hickory-proto's HMAC primitives.
//!
//! * [`TsigKey::sign_request`] - client side request signing.
//! * [`verify_request`] - server side verification of a signed request.
//! * [`ResponseSigner`] - server side signing of (multi-message) responses.
//! * [`ResponseVerifier`] - client side verification of (multi-message) responses,
//!   including the RFC 8945 section 5.3.1 rule that intermediate messages may be unsigned.
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record, signed_bitmessage_to_buf};
use hickory_proto::rr::{Name, TSigner};
use hickory_proto::serialize::binary::BinEncoder;

use crate::{CoreError, CoreResult};

/// Default allowed clock skew in seconds.
pub const DEFAULT_FUDGE: u16 = 300;
/// RFC 8945 section 5.3.1: at most 99 unsigned messages between signed ones.
pub const MAX_UNSIGNED_RUN: usize = 99;

/// Current UNIX time in seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A named shared secret. The secret is never printed by `Debug`.
#[derive(Clone)]
pub struct TsigKey {
    pub name: Name,
    pub algorithm: TsigAlgorithm,
    secret: Vec<u8>,
    signer: TSigner,
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name.to_string())
            .field("algorithm", &self.algorithm.to_string())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Parse an algorithm name (`hmac-sha256`, `hmac-sha512`, ...).
pub fn parse_algorithm(s: &str) -> CoreResult<TsigAlgorithm> {
    let n = Name::from_ascii(s.trim_end_matches('.')).map_err(|e| CoreError::Tsig(format!("bad algorithm {s}: {e}")))?;
    let alg = TsigAlgorithm::from_name(n);
    if !alg.supported() || matches!(alg, TsigAlgorithm::HmacMd5) {
        return Err(CoreError::Tsig(format!("unsupported TSIG algorithm '{s}'")));
    }
    Ok(alg)
}

impl TsigKey {
    /// Build a key from its name, algorithm and base64 secret.
    pub fn new(name: &str, algorithm: &str, secret_b64: &str) -> CoreResult<Self> {
        let secret = BASE64
            .decode(secret_b64.trim().as_bytes())
            .map_err(|e| CoreError::Tsig(format!("key {name}: secret is not valid base64: {e}")))?;
        if secret.len() < 16 {
            return Err(CoreError::Tsig(format!("key {name}: secret too short (<128 bits)")));
        }
        let mut kname = crate::names::parse_name(name)?;
        kname.set_fqdn(true);
        let algorithm = parse_algorithm(algorithm)?;
        let signer =
            TSigner::new(secret.clone(), algorithm.clone(), kname.clone(), DEFAULT_FUDGE).map_err(|e| CoreError::Tsig(e.to_string()))?;
        Ok(Self { name: kname, algorithm, secret, signer })
    }

    /// Secret length (for diagnostics only).
    pub fn secret_len(&self) -> usize {
        self.secret.len()
    }

    fn mac(&self, tbs: &[u8]) -> CoreResult<Vec<u8>> {
        self.signer.sign(tbs).map_err(|e| CoreError::Tsig(e.to_string()))
    }

    /// Sign a request in place; returns the request MAC (needed to verify the response).
    pub fn sign_request(&self, msg: &mut Message) -> CoreResult<Vec<u8>> {
        msg.signature = None;
        let (rec, _) = self.signer.sign_message(msg, now()).map_err(|e| CoreError::Tsig(e.to_string()))?;
        let mac = rec.data.mac.clone();
        msg.signature = Some(rec);
        Ok(mac)
    }
}

/// Collection of keys indexed by (lower-case) key name.
#[derive(Clone, Debug, Default)]
pub struct KeyRing {
    keys: HashMap<String, TsigKey>,
}

impl KeyRing {
    pub fn insert(&mut self, key: TsigKey) {
        self.keys.insert(key.name.to_lowercase().to_string(), key);
    }
    pub fn get(&self, name: &Name) -> Option<&TsigKey> {
        self.keys.get(&name.to_lowercase().to_string())
    }
    pub fn get_str(&self, name: &str) -> Option<&TsigKey> {
        let n = crate::names::parse_name(name).ok()?;
        self.get(&n)
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Result of checking a request's TSIG.
#[derive(Debug, Clone)]
pub enum TsigStatus {
    /// Request carries no TSIG.
    Unsigned,
    /// Valid signature by `key`; `mac` must be used when signing the response.
    Valid { key: TsigKey, mac: Vec<u8> },
    /// Signature present but invalid (unknown key, bad MAC, bad time).
    Invalid(String),
}

/// Verify the TSIG (if any) of a raw request.
pub fn verify_request(raw: &[u8], msg: &Message, ring: &KeyRing) -> TsigStatus {
    let Some(sig) = &msg.signature else {
        return TsigStatus::Unsigned;
    };
    let Some(key) = ring.get(&sig.name) else {
        return TsigStatus::Invalid(format!("unknown key {}", sig.name));
    };
    match key.signer.verify_message_byte(raw, None, true) {
        Ok((mac, _time, range)) => {
            let n = now();
            if range.contains(&n) || range.end == n {
                TsigStatus::Valid { key: key.clone(), mac }
            } else {
                TsigStatus::Invalid("signature time outside fudge window (BADTIME)".into())
            }
        }
        Err(e) => TsigStatus::Invalid(format!("bad signature: {e}")),
    }
}

/// Signs a sequence of response messages (e.g. an AXFR stream).
pub struct ResponseSigner {
    key: TsigKey,
    prev_mac: Vec<u8>,
    first: bool,
    pending: Vec<u8>,
}

impl ResponseSigner {
    pub fn new(key: TsigKey, request_mac: Vec<u8>) -> Self {
        Self { key, prev_mac: request_mac, first: true, pending: Vec::new() }
    }

    /// Encode an intermediate message without a signature (RFC 8945 section 5.3.1).
    /// The next signed message covers it.
    pub fn emit_unsigned(&mut self, msg: &mut Message) -> CoreResult<Vec<u8>> {
        if self.first {
            return Err(CoreError::Tsig("first message must be signed".into()));
        }
        msg.signature = None;
        let raw = msg.to_vec()?;
        self.pending.extend_from_slice(&raw);
        Ok(raw)
    }

    /// Sign `msg` (which must not already carry a signature) and return the encoded bytes.
    pub fn sign(&mut self, msg: &mut Message) -> CoreResult<Vec<u8>> {
        msg.signature = None;
        let unsigned = msg.to_vec()?;
        let time = now();
        let stub = TSIG::new(self.key.algorithm.clone(), time, DEFAULT_FUDGE, Vec::new(), msg.metadata.id, None, Vec::new());
        let mut tbs = Vec::with_capacity(unsigned.len() + 128);
        {
            let mut enc = BinEncoder::new(&mut tbs);
            enc.emit_u16(self.prev_mac.len() as u16)?;
            enc.emit_vec(&self.prev_mac)?;
            enc.emit_vec(&self.pending)?;
            enc.emit_vec(&unsigned)?;
            if self.first {
                stub.emit_tsig_for_mac(&mut enc, &self.key.name)?;
            } else {
                enc.emit_u16((time >> 32) as u16)?;
                enc.emit_u32(time as u32)?;
                enc.emit_u16(DEFAULT_FUDGE)?;
            }
        }
        let mac = self.key.mac(&tbs)?;
        let rec = make_tsig_record(self.key.name.clone(), stub.set_mac(mac.clone()));
        msg.signature = Some(Box::new(rec));
        self.prev_mac = mac;
        self.first = false;
        self.pending.clear();
        Ok(msg.to_vec()?)
    }
}

/// Verifies a sequence of TSIG-signed response messages.
pub struct ResponseVerifier {
    key: TsigKey,
    prev_mac: Vec<u8>,
    first: bool,
    unsigned: Vec<u8>,
    unsigned_run: usize,
}

impl ResponseVerifier {
    pub fn new(key: TsigKey, request_mac: Vec<u8>) -> Self {
        Self { key, prev_mac: request_mac, first: true, unsigned: Vec::new(), unsigned_run: 0 }
    }

    /// Feed the next raw message. Returns `Ok(true)` if it was signed and verified,
    /// `Ok(false)` if it was an allowed unsigned intermediate message.
    pub fn verify(&mut self, raw: &[u8], parsed: &Message) -> CoreResult<bool> {
        if parsed.signature.is_none() {
            if self.first {
                return Err(CoreError::Tsig("first response message is not signed".into()));
            }
            self.unsigned_run += 1;
            if self.unsigned_run > MAX_UNSIGNED_RUN {
                return Err(CoreError::Tsig("too many unsigned messages in a row".into()));
            }
            self.unsigned.extend_from_slice(raw);
            return Ok(false);
        }
        let (body, rec) = signed_bitmessage_to_buf(raw, None, self.first)?;
        if rec.name != self.key.name || rec.data.algorithm != self.key.algorithm {
            return Err(CoreError::Tsig("response signed with unexpected key".into()));
        }
        let mut tbs = Vec::with_capacity(body.len() + self.unsigned.len() + 64);
        tbs.extend_from_slice(&(self.prev_mac.len() as u16).to_be_bytes());
        tbs.extend_from_slice(&self.prev_mac);
        tbs.extend_from_slice(&self.unsigned);
        tbs.extend_from_slice(&body);
        self.key.signer.verify(&tbs, &rec.data.mac).map_err(|_| CoreError::Tsig("response MAC verification failed (BADSIG)".into()))?;
        let t = rec.data.time;
        let n = now();
        let fudge = u64::from(rec.data.fudge);
        if n + fudge < t || t + fudge < n {
            return Err(CoreError::Tsig("response time outside fudge window (BADTIME)".into()));
        }
        self.prev_mac = rec.data.mac.clone();
        self.first = false;
        self.unsigned.clear();
        self.unsigned_run = 0;
        Ok(true)
    }

    /// The last message of a stream must be signed.
    pub fn finish(&self) -> CoreResult<()> {
        if self.unsigned_run > 0 || self.first {
            return Err(CoreError::Tsig("last response message is not signed".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

    fn key() -> TsigKey {
        TsigKey::new("xfr-key", "hmac-sha256", "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0").unwrap()
    }

    #[test]
    fn request_roundtrip_and_tamper() {
        let k = key();
        let mut ring = KeyRing::default();
        ring.insert(k.clone());
        let mut q = Message::query();
        q.add_query(Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::AXFR));
        let mac = k.sign_request(&mut q).unwrap();
        let raw = q.to_vec().unwrap();
        let parsed = Message::from_vec(&raw).unwrap();
        match verify_request(&raw, &parsed, &ring) {
            TsigStatus::Valid { mac: m, .. } => assert_eq!(m, mac),
            other => panic!("{other:?}"),
        }
        let mut bad = raw.clone();
        bad[13] ^= 0x20; // flip case of a question byte -> MAC invalid
        let parsed = Message::from_vec(&bad).unwrap();
        assert!(matches!(verify_request(&bad, &parsed, &ring), TsigStatus::Invalid(_)));
        let other = KeyRing::default();
        let parsed = Message::from_vec(&raw).unwrap();
        assert!(matches!(verify_request(&raw, &parsed, &other), TsigStatus::Invalid(_)));
    }

    #[test]
    fn multi_message_chain() {
        let k = key();
        let mut q = Message::query();
        q.add_query(Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::AXFR));
        let mac = k.sign_request(&mut q).unwrap();
        let mut signer = ResponseSigner::new(k.clone(), mac.clone());
        let mut verifier = ResponseVerifier::new(k.clone(), mac);
        for i in 0..3u8 {
            let mut m = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
            m.add_answer(Record::from_rdata(Name::from_ascii("a.example.com.").unwrap(), 60, RData::A(A::new(192, 0, 2, i))));
            let raw = if i == 1 { signer.emit_unsigned(&mut m).unwrap() } else { signer.sign(&mut m).unwrap() };
            let parsed = Message::from_vec(&raw).unwrap();
            assert_eq!(verifier.verify(&raw, &parsed).unwrap(), i != 1);
        }
        verifier.finish().unwrap();
    }
}
