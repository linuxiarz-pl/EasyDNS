//! Extended DNS Errors (RFC 8914): why a query was refused, blocked or could not be
//! answered, as an EDNS option next to the RCODE. A client that does not know it ignores it.
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::opt::EdnsOption;

/// EDNS option code.
pub const OPTION: u16 = 15;
/// Longest EXTRA-TEXT sent.
const MAX_TEXT: usize = 120;

/// INFO-CODE and EXTRA-TEXT.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Ede {
    pub code: u16,
    pub text: String,
}

pub const OTHER: u16 = 0;
pub const STALE_ANSWER: u16 = 3;
pub const DNSSEC_BOGUS: u16 = 6;
pub const SIGNATURE_EXPIRED: u16 = 7;
pub const SIGNATURE_NOT_YET_VALID: u16 = 8;
pub const DNSKEY_MISSING: u16 = 9;
pub const RRSIGS_MISSING: u16 = 10;
pub const NSEC_MISSING: u16 = 12;
pub const NOT_READY: u16 = 14;
pub const BLOCKED: u16 = 15;
pub const PROHIBITED: u16 = 18;
pub const STALE_NXDOMAIN: u16 = 19;
pub const NOT_AUTHORITATIVE: u16 = 20;
pub const NOT_SUPPORTED: u16 = 21;
pub const NO_REACHABLE_AUTHORITY: u16 = 22;
pub const NETWORK_ERROR: u16 = 23;
pub const INVALID_DATA: u16 = 24;
pub const SYNTHESIZED: u16 = 29;

/// Names of the registered codes (IANA "Extended DNS Error Codes").
const NAMES: [&str; 31] = [
    "Other Error",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDOMAIN Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
    "Signature Expired before Valid",
    "Too Early",
    "Unsupported NSEC3 Iterations Value",
    "Unable to conform to policy",
    "Synthesized",
    "Invalid Query Type",
];

/// Registered name of a code.
pub fn name(code: u16) -> &'static str {
    NAMES.get(usize::from(code)).copied().unwrap_or("Unassigned")
}

impl Ede {
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        let mut text: String = text.into();
        if text.len() > MAX_TEXT {
            let cut = (0..=MAX_TEXT).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
            text.truncate(cut);
        }
        Self { code, text }
    }

    /// The most precise code for the reason DNSSEC validation failed.
    pub fn dnssec(reason: &str) -> Self {
        let r = reason.to_ascii_lowercase();
        let code = if r.contains("expired") {
            SIGNATURE_EXPIRED
        } else if r.contains("not yet valid") {
            SIGNATURE_NOT_YET_VALID
        } else if r.contains("no dnskey") || r.contains("fetch dnskey") {
            DNSKEY_MISSING
        } else if r.contains("no usable rrsig") {
            RRSIGS_MISSING
        } else if r.contains("nsec") || r.contains("not proven") {
            NSEC_MISSING
        } else {
            DNSSEC_BOGUS
        };
        Self::new(code, reason)
    }

    fn option(&self) -> EdnsOption {
        let mut d = self.code.to_be_bytes().to_vec();
        d.extend_from_slice(self.text.as_bytes());
        EdnsOption::Unknown(OPTION, d)
    }

    /// Put it in a response; nothing happens when the client did not use EDNS.
    pub fn add_to(&self, m: &mut Message) {
        if let Some(e) = m.edns.as_mut() {
            e.options_mut().insert(self.option());
        }
    }
}

/// The first extended error in a message.
pub fn of(m: &Message) -> Option<Ede> {
    let d = crate::cookie::option_data(m, OPTION)?;
    let code = u16::from_be_bytes([*d.first()?, *d.get(1)?]);
    Some(Ede { code, text: String::from_utf8_lossy(&d[2..]).trim_end_matches('\0').to_string() })
}

/// `EDE: 15 (Blocked): text`, as dig prints it.
impl std::fmt::Display for Ede {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.code, name(self.code))?;
        if !self.text.is_empty() {
            // text from another server: control characters must not reach a terminal
            write!(f, ": {}", self.text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>())?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hickory_proto::op::Edns;

    #[test]
    fn round_trip() {
        let mut m = Message::query();
        Ede::new(BLOCKED, "list ads").add_to(&mut m);
        assert!(of(&m).is_none(), "no EDNS, no option");
        m.edns = Some(Edns::new());
        Ede::new(BLOCKED, "list ads").add_to(&mut m);
        let back = of(&Message::from_vec(&m.to_vec().unwrap()).unwrap()).unwrap();
        assert_eq!(back.to_string(), "15 (Blocked): list ads");
        assert_eq!(Ede::new(OTHER, "\u{17c}".repeat(100)).text.len(), MAX_TEXT);
        assert_eq!(name(999), "Unassigned");
        assert_eq!(name(SYNTHESIZED), "Synthesized");
    }

    #[test]
    fn dnssec_reasons() {
        for (r, c) in [
            ("signature expired at 2020", SIGNATURE_EXPIRED),
            ("signature not yet valid", SIGNATURE_NOT_YET_VALID),
            ("no usable RRSIG for a. A", RRSIGS_MISSING),
            ("no DNSKEY of a. matches its DS", DNSKEY_MISSING),
            ("missing DS for a. not proven: x", NSEC_MISSING),
            ("bad signature", DNSSEC_BOGUS),
        ] {
            assert_eq!(Ede::dnssec(r).code, c, "{r}");
        }
    }
}
