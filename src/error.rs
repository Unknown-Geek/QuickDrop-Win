#![allow(dead_code)] // Remaining variants are wired into NearbyConnection in Step 3+.

//! Errors shared by the protocol, transport, and UI layers.
//!
//! The variants intentionally track `NearbyError` from QuickDrop's Swift
//! implementation so user-facing messages and cancellation semantics stay the
//! same.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellationReason {
    UserRejected,
    UserCanceled,
    NotEnoughSpace,
    UnsupportedType,
    TimedOut,
}

impl CancellationReason {
    pub fn description(self) -> &'static str {
        match self {
            Self::UserRejected => "Transfer declined",
            Self::UserCanceled => "Transfer canceled",
            Self::NotEnoughSpace => "Not enough space",
            Self::UnsupportedType => "Unsupported type",
            Self::TimedOut => "Transfer timed out",
        }
    }
}

impl std::fmt::Display for CancellationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description())
    }
}

#[derive(Debug, Error)]
pub enum NearbyError {
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("required field missing: {0}")]
    RequiredFieldMissing(&'static str),
    #[error("UKEY2 handshake failed")]
    Ukey2,
    #[error("packet filter rejected the encrypted message")]
    PacketFilter,
    #[error("firewall blocked the connection")]
    Firewall,
    #[error("I/O error: {0}")]
    InputOutput(String),
    #[error("notification sync is not trusted")]
    NotificationSyncNotTrusted,
    #[error("{0}")]
    Canceled(CancellationReason),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("malformed wire data: {0}")]
    Wire(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl NearbyError {
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }

    pub fn wire(message: impl Into<String>) -> Self {
        Self::Wire(message.into())
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto(message.into())
    }

    pub fn is_canceled(&self) -> bool {
        matches!(self, Self::Canceled(_))
    }
}

pub type Result<T> = std::result::Result<T, NearbyError>;
