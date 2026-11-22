//! Common error type.
use thiserror::Error;

/// Errors produced by the core library.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(String),
    #[error("zone file error: {0}")]
    ZoneFile(String),
    #[error("timeout after {0:?}")]
    Timeout(std::time::Duration),
    #[error("TSIG error: {0}")]
    Tsig(String),
    #[error("response mismatch: {0}")]
    Mismatch(String),
    #[error("transfer error: {0}")]
    Transfer(String),
    #[error("invalid input: {0}")]
    Invalid(String),
}

impl From<hickory_proto::ProtoError> for CoreError {
    fn from(e: hickory_proto::ProtoError) -> Self {
        CoreError::Proto(e.to_string())
    }
}

/// Result alias.
pub type CoreResult<T> = Result<T, CoreError>;
