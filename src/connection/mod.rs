#![allow(dead_code)] // Outbound/file-chunk/QR helpers are kept ready for future flows.

//! Nearby Connections session handshake and encrypted transport, split into:
//!
//! * [`transport`] â€” framing, `SecureMessage`, keep-alive, disconnection
//! * [`payload`] â€” `PayloadTransferFrame` dispatch and `BYTES` reassembly
//! * [`inbound`] â€” server-side handshake (`InboundNearbyConnection.swift`)
//! * [`outbound`] â€” client-side handshake (`OutboundNearbyConnection.swift`)

mod inbound;
mod outbound;
mod payload;
mod transport;

pub use inbound::InboundSession;
pub use outbound::OutboundSession;
#[doc(hidden)]
pub use transport::NearbyTransport;

use crate::error::{NearbyError, Result};
use crate::identity::IdentityManager;
use crate::model::RemoteDeviceInfo;
use crate::proto::nearby_connections::{
    connection_response_frame::ResponseStatus, offline_frame, os_info, v1_frame,
    ConnectionResponseFrame, OfflineFrame, OsInfo, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    paired_key_result_frame::Status as PairedKeyStatus, v1_frame as sharing_v1_frame,
    CertificateInfoFrame, Frame as SharingFrame, PairedKeyEncryptionFrame, PairedKeyResultFrame,
    V1Frame as SharingV1Frame,
};

/// Policy governing how an outbound connection authenticates the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverAuthenticationPolicy {
    None,
    TrustedReceiver { fingerprint: String },
    BootstrapReceiverTrust { fingerprint: String },
}

impl ReceiverAuthenticationPolicy {
    pub(crate) fn expected_fingerprint(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::TrustedReceiver { fingerprint }
            | Self::BootstrapReceiverTrust { fingerprint } => {
                let normalized = fingerprint.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    None
                } else {
                    Some(normalized)
                }
            }
        }
    }

    pub(crate) fn allows_trust_bootstrap(&self) -> bool {
        matches!(self, Self::BootstrapReceiverTrust { .. })
    }

    pub(crate) fn requires_auth(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Metadata emitted when an outbound `BootstrapReceiverTrust` handshake
/// verifies a receiver that is not yet pinned in `TrustStore`.
#[derive(Debug, Clone)]
pub struct PendingReceiverTrust {
    pub certificate_data: Vec<u8>,
    pub device: RemoteDeviceInfo,
    pub fingerprint: String,
}

/// Event yielded by an encrypted session after handshake completion.
#[derive(Debug)]
pub enum SessionEvent {
    /// A decoded `sharing.nearby.Frame` carried inside a `BYTES` payload.
    TransferSetup(Box<SharingFrame>),
    /// A raw `BYTES` payload (e.g., text/URL/Wi-Fi payload after `Introduction`).
    BytesPayload { id: i64, data: Vec<u8> },
    /// A `FILE` `PayloadTransferFrame` chunk (handled by the file receiver).
    FileChunk(PayloadTransferFrame),
    /// Peer sent `DISCONNECTION` or closed the stream cleanly.
    Disconnected,
}

/// Result returned when an inbound handshake reaches the introduction phase.
#[derive(Debug)]
pub struct InboundHandshakeOutcome {
    /// Present when a legacy peer sent `Introduction` before finishing the
    /// `PairedKeyEncryption` / `PairedKeyResult` exchange.
    pub pending_setup_frame: Option<SharingFrame>,
}

/// Result returned when an outbound handshake finishes paired-key exchange.
#[derive(Debug)]
pub struct OutboundHandshakeOutcome {
    /// Populated for `BootstrapReceiverTrust` when the receiver's certificate
    /// was valid but not yet stored in `TrustStore`.
    pub pending_receiver_trust: Option<PendingReceiverTrust>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundState {
    Initial,
    ReceivedConnectionRequest,
    SentUkeyServerInit,
    ReceivedUkeyClientFinish,
    SentConnectionResponse,
    SentPairedKeyResult,
    ReceivedPairedKeyResult,
    Ready,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundState {
    Initial,
    SentUkeyClientInit,
    SentUkeyClientFinish,
    SentPairedKeyEncryption,
    SentPairedKeyResult,
    Ready,
    Disconnected,
}

#[doc(hidden)]
#[allow(deprecated)] // Matches Swift: sets legacy ConnectionResponse.status = 0.
pub fn build_connection_response() -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(os_info::OsType::Windows as i32),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

#[doc(hidden)]
#[allow(deprecated)] // Matches Swift: attaches QuickDrop cert in certificate_info.
pub fn build_paired_key_encryption(
    identity: &IdentityManager,
    auth_key: Option<&[u8; 32]>,
    qr_code_signing_key: Option<&p256::ecdsa::SigningKey>,
) -> Result<SharingFrame> {
    let auth_key = auth_key
        .ok_or_else(|| NearbyError::protocol("missing auth key for paired key encryption"))?;
    let cert = identity.public_certificate()?;
    let secret_id = cert.secret_id.clone().unwrap_or_default();
    let signed_data = identity.sign(auth_key);

    let qr_code_handshake_data = qr_code_signing_key.map(|qr_key| {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = qr_key.sign(auth_key);
        sig.to_bytes().to_vec()
    });

    Ok(SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                signed_data: Some(signed_data),
                secret_id_hash: Some(secret_id),
                optional_signed_data: None,
                qr_code_handshake_data,
            }),
            certificate_info: Some(CertificateInfoFrame {
                public_certificate: vec![cert],
            }),
            // Matches Swift: QuickDrop sets pairedKeyResult.status = SUCCESS
            // inside the PairedKeyEncryption frame alongside certificateInfo.
            paired_key_result: Some(PairedKeyResultFrame {
                status: Some(PairedKeyStatus::Success as i32),
                os_type: None,
            }),
            ..Default::default()
        }),
    })
}

#[doc(hidden)]
pub fn build_paired_key_result(status: PairedKeyStatus) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::PairedKeyResult as i32),
            paired_key_result: Some(PairedKeyResultFrame {
                status: Some(status as i32),
                os_type: None,
            }),
            ..Default::default()
        }),
    }
}

pub(crate) fn is_cancel_frame(frame: &SharingFrame) -> bool {
    frame
        .v1
        .as_ref()
        .is_some_and(|v1| v1.r#type == Some(sharing_v1_frame::FrameType::Cancel as i32))
}

pub(crate) fn is_ignorable_inbound_setup_frame(
    v1: &SharingV1Frame,
    allowed: &[sharing_v1_frame::FrameType],
) -> bool {
    let Some(frame_type) = v1
        .r#type
        .and_then(|t| sharing_v1_frame::FrameType::try_from(t).ok())
    else {
        return false;
    };
    if allowed.contains(&frame_type) {
        return true;
    }
    frame_type == sharing_v1_frame::FrameType::Response
        && v1.connection_response.as_ref().and_then(|r| r.status)
            == Some(SharingResponseStatus::Accept as i32)
}

pub(crate) fn is_ignorable_outbound_setup_frame(
    v1: &SharingV1Frame,
    allowed: &[sharing_v1_frame::FrameType],
) -> bool {
    v1.r#type
        .and_then(|t| sharing_v1_frame::FrameType::try_from(t).ok())
        .is_some_and(|t| allowed.contains(&t))
}
