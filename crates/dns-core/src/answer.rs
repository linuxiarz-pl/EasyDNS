//! Resolution result shared by the cache, recursive resolver, forwarder and server.
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::Record;

/// DNSSEC validation state (RFC 4035 section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    Secure,
    Insecure,
    Bogus,
    #[default]
    Indeterminate,
}

/// Where an answer came from (for logging/metrics; low cardinality).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Authoritative,
    Cache,
    Recursive,
    Forward,
    Blocked,
    Local,
    Refused,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Authoritative => "authoritative",
            Source::Cache => "cache",
            Source::Recursive => "recursive",
            Source::Forward => "forward",
            Source::Blocked => "blocked",
            Source::Local => "local",
            Source::Refused => "refused",
        }
    }
}

/// A resolved answer.
#[derive(Debug, Clone)]
pub struct Answer {
    pub rcode: ResponseCode,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub security: Security,
    pub source: Source,
    /// Free-form note (upstream used, block reason) for logs.
    pub note: Option<String>,
    /// Extended DNS Error to give the client (RFC 8914).
    pub ede: Option<crate::ede::Ede>,
}

impl Answer {
    pub fn new(rcode: ResponseCode, source: Source) -> Self {
        Self {
            rcode,
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            security: Security::Indeterminate,
            source,
            note: None,
            ede: None,
        }
    }
    pub fn servfail(source: Source, note: impl Into<String>) -> Self {
        let mut a = Self::new(ResponseCode::ServFail, source);
        a.note = Some(note.into());
        a
    }
}
