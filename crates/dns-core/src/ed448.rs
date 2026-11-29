//! Ed448 for DNSSEC (algorithm 16, RFC 8080): signing and verification ("pure" Ed448,
//! RFC 8032, empty context). hickory and ring lack Ed448; this fills the gap.
use ed448_goldilocks_plus::{Signature, SigningKey as EdSigningKey, VerifyingKey};
use hickory_proto::dnssec::{Algorithm, DnsSecResult, PublicKeyBuf, SigningKey, TBS};

use crate::{CoreError, CoreResult};

/// DNSSEC algorithm number.
pub const ALGORITHM: u8 = 16;
pub const PUBLIC_KEY_LEN: usize = 57;
pub const SIGNATURE_LEN: usize = 114;
/// PKCS#8 (RFC 8410) prefix of an Ed448 private key; the 57-byte seed follows.
const PKCS8_PREFIX: [u8; 16] = [0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b, 0x04, 0x39];

pub fn algorithm() -> Algorithm {
    Algorithm::from_u8(ALGORITHM)
}

/// Verify an Ed448 signature (RFC 8080).
pub fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; PUBLIC_KEY_LEN]>::try_from(public_key), <[u8; SIGNATURE_LEN]>::try_from(signature)) else {
        return false;
    };
    let (Ok(vk), Ok(sig)) = (VerifyingKey::from_bytes(&pk), Signature::from_bytes(&sig)) else { return false };
    vk.verify_raw(&sig, message).is_ok()
}

/// New private key as PKCS#8 DER.
pub fn generate_pkcs8() -> CoreResult<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut seed = [0u8; PUBLIC_KEY_LEN];
    ring::rand::SystemRandom::new().fill(&mut seed).map_err(|_| CoreError::Invalid("no randomness".into()))?;
    let mut der = PKCS8_PREFIX.to_vec();
    der.extend_from_slice(&seed);
    Ok(der)
}

/// Ed448 DNSSEC signer.
pub struct Ed448Key {
    sk: EdSigningKey,
}

impl Ed448Key {
    pub fn from_pkcs8(der: &[u8]) -> CoreResult<Self> {
        let seed = der
            .strip_prefix(&PKCS8_PREFIX[..])
            .filter(|s| s.len() == PUBLIC_KEY_LEN)
            .ok_or_else(|| CoreError::Invalid("not an Ed448 PKCS#8 key".into()))?;
        let secret = ed448_goldilocks_plus::SecretKey::try_from(seed).map_err(|_| CoreError::Invalid("bad Ed448 key length".into()))?;
        Ok(Self { sk: EdSigningKey::from_bytes(&secret) })
    }
}

impl SigningKey for Ed448Key {
    fn sign(&self, tbs: &TBS) -> DnsSecResult<Vec<u8>> {
        Ok(self.sk.sign_raw(tbs.as_ref()).to_bytes().to_vec())
    }
    fn to_public_key(&self) -> DnsSecResult<PublicKeyBuf> {
        Ok(PublicKeyBuf::new(self.sk.verifying_key().to_bytes().to_vec(), algorithm()))
    }
    fn algorithm(&self) -> Algorithm {
        algorithm()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::PublicKey;

    /// RFC 8032 section 7.4, "1 octet" test vector.
    #[test]
    fn rfc8032_vector() {
        let h = |s: &str| data_encoding::HEXLOWER.decode(s.as_bytes()).unwrap();
        let seed = h("c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e");
        let public =
            h("43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480");
        let sig = h(
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        );
        let mut der = PKCS8_PREFIX.to_vec();
        der.extend_from_slice(&seed);
        let k = Ed448Key::from_pkcs8(&der).unwrap();
        assert_eq!(k.to_public_key().unwrap().public_bytes(), public.as_slice());
        assert_eq!(k.sk.sign_raw(&[0x03]).to_bytes().to_vec(), sig);
        assert!(verify(&public, &sig, &[0x03]));
        assert!(!verify(&public, &sig, &[0x04]));
        assert!(!verify(&public[..56], &sig, &[0x03]));
    }
}
