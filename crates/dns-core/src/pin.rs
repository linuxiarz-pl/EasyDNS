//! Upstream certificate pinning (SPKI SHA-256, the RFC 7469 pin format).
//!
//! A pinned upstream must pass the normal CA/name verification **and** present a
//! certificate in its chain whose SubjectPublicKeyInfo hashes to one of the pins.
//! Pinning a key (not a certificate) survives certificate renewals that keep the key;
//! pinning an intermediate CA key survives leaf key changes.
use std::sync::Arc;

use data_encoding::BASE64;
use ring::digest::{SHA256, digest};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::{CoreError, CoreResult};

/// A SHA-256 hash of a DER SubjectPublicKeyInfo.
pub type SpkiPin = [u8; 32];

/// Parse `sha256/BASE64` (also accepted: `pin-sha256="BASE64"`, `sha256:BASE64`).
pub fn parse_pin(s: &str) -> Result<SpkiPin, String> {
    let s = s.trim();
    let b64 = s
        .strip_prefix("sha256/")
        .or_else(|| s.strip_prefix("sha256:"))
        .or_else(|| s.strip_prefix("pin-sha256="))
        .ok_or_else(|| format!("pin '{s}': expected sha256/<base64>"))?
        .trim_matches('"');
    let raw = BASE64.decode(b64.as_bytes()).map_err(|e| format!("pin '{s}': {e}"))?;
    raw.try_into().map_err(|_| format!("pin '{s}': a SHA-256 hash is 32 bytes"))
}

/// Format a pin as `sha256/BASE64`.
pub fn format_pin(p: &SpkiPin) -> String {
    format!("sha256/{}", BASE64.encode(p))
}

/// Read one DER TLV at `b[pos..]`: returns (tag, header length, content length).
fn tlv(b: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(pos)?;
    let first = *b.get(pos + 1)? as usize;
    if first < 0x80 {
        return Some((tag, 2, first));
    }
    let n = first & 0x7f;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | *b.get(pos + 2 + i)? as usize;
    }
    Some((tag, 2 + n, len))
}

/// The DER SubjectPublicKeyInfo of an X.509 certificate.
pub fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL,
    //   serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... } }
    let (t, h, _) = tlv(cert, 0)?;
    if t != 0x30 {
        return None;
    }
    let tbs = h;
    let (t, h, l) = tlv(cert, tbs)?;
    if t != 0x30 {
        return None;
    }
    let end = tbs.checked_add(h)?.checked_add(l)?;
    let mut pos = tbs + h;
    let (t, h, l) = tlv(cert, pos)?;
    if t == 0xa0 {
        pos += h + l; // explicit version
    }
    for _ in 0..5 {
        // serial, signature algorithm, issuer, validity, subject
        let (_, h, l) = tlv(cert, pos)?;
        pos = pos.checked_add(h)?.checked_add(l)?;
    }
    let (t, h, l) = tlv(cert, pos)?;
    let stop = pos.checked_add(h)?.checked_add(l)?;
    if t != 0x30 || stop > end || stop > cert.len() {
        return None;
    }
    Some(&cert[pos..stop])
}

/// SHA-256 of a certificate's SPKI.
pub fn spki_sha256(cert: &[u8]) -> Option<SpkiPin> {
    let spki = spki_of(cert)?;
    digest(&SHA256, spki).as_ref().try_into().ok()
}

/// Verifier: normal WebPKI verification, then an SPKI pin match anywhere in the chain.
#[derive(Debug)]
pub struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<SpkiPin>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ok = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        let matched =
            std::iter::once(end_entity).chain(intermediates.iter()).filter_map(|c| spki_sha256(c)).any(|h| self.pins.contains(&h)); // pins are public: no constant-time compare needed
        if matched { Ok(ok) } else { Err(rustls::Error::General("upstream certificate does not match any configured SPKI pin".into())) }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Accepts a server by its key alone, whatever its certificate says (RFC 7858 section 4.2,
/// out-of-band key-pinned profile): for servers with a self-signed certificate.
#[derive(Debug)]
struct KeyOnlyVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: Vec<SpkiPin>,
}

impl ServerCertVerifier for KeyOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if spki_sha256(end_entity).is_some_and(|h| self.pins.contains(&h)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("server key does not match any configured pin".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Client config for zone transfers over TLS (RFC 9103): TLS 1.3 only, ALPN `dot`. The
/// server is checked against the CAs (public ones and `ca_pem`) and its name; with pins as
/// well, both must match; with pins and no `ca_pem`, the key alone decides.
pub fn transfer_client_config(ca_pem: Option<&[u8]>, pins: &[SpkiPin]) -> CoreResult<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
    let verifier: Arc<dyn ServerCertVerifier> = if !pins.is_empty() && ca_pem.is_none() {
        Arc::new(KeyOnlyVerifier { provider, pins: pins.to_vec() })
    } else {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store(ca_pem)?), provider)
            .build()
            .map_err(|e| CoreError::Invalid(e.to_string()))?;
        if pins.is_empty() { inner } else { Arc::new(PinnedVerifier { inner, pins: pins.to_vec() }) }
    };
    let mut cfg = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    Ok(Arc::new(cfg))
}

/// Root store: Mozilla roots plus optional extra PEM roots.
pub fn root_store(extra_roots_pem: Option<&[u8]>) -> CoreResult<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_roots_pem {
        use rustls::pki_types::pem::PemObject;
        for c in CertificateDer::pem_slice_iter(pem) {
            let c = c.map_err(|e| CoreError::Invalid(format!("bad CA PEM: {e}")))?;
            roots.add(c).map_err(|e| CoreError::Invalid(format!("bad CA cert: {e}")))?;
        }
    }
    Ok(roots)
}

/// Client config that verifies against the CA store and requires one of `pins`.
/// With no pins this is the ordinary CA-verified config.
pub fn pinned_client_config(extra_roots_pem: Option<&[u8]>, pins: &[SpkiPin], alpn: &[&[u8]]) -> CoreResult<Arc<ClientConfig>> {
    if pins.is_empty() {
        return crate::tls::client_config(extra_roots_pem, false, alpn);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store(extra_roots_pem)?), provider.clone())
        .build()
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Invalid(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier { inner, pins: pins.to_vec() }))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn spki_matches_key() {
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        let spki = spki_of(ck.cert.der()).unwrap();
        let pem = ck.signing_key.public_key_pem();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert_eq!(spki, BASE64.decode(b64.as_bytes()).unwrap().as_slice());
        let pin = spki_sha256(ck.cert.der()).unwrap();
        assert_eq!(parse_pin(&format_pin(&pin)).unwrap(), pin);
        assert!(spki_of(&[0x30, 0x03, 0x30, 0x01, 0x00]).is_none());
        assert!(spki_of(&[]).is_none());
    }

    #[test]
    fn pin_syntax() {
        let b = BASE64.encode(&[7u8; 32]);
        for s in [format!("sha256/{b}"), format!("sha256:{b}"), format!("pin-sha256=\"{b}\"")] {
            assert_eq!(parse_pin(&s).unwrap(), [7u8; 32]);
        }
        assert!(parse_pin("sha1/AAAA").is_err());
        assert!(parse_pin(&format!("sha256/{}", BASE64.encode(&[1u8; 20]))).is_err());
    }

    #[test]
    fn truncated_certificates_do_not_panic() {
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        let der = ck.cert.der().to_vec();
        for n in 0..der.len() {
            let _ = spki_of(&der[..n]);
        }
    }
}
