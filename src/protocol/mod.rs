//! Adapter layer bridging [`crate::connection`] to the coordinator in
//! [`crate::app`], split into:
//!
//! * [`inbound`] — inbound file, text, URL, and Wi-Fi transfers with consent
//! * [`outbound`] — outbound file and plain text transfers
//! * [`pairing`] — inbound & outbound `PairingMetadata` QR pairing exchanges
//! * [`clipboard`] — inbound & outbound `REMOTE_COPY` clipboard sync
//! * [`notification`] — inbound `MirroredNotificationMetadata` delivery

mod clipboard;
mod inbound;
mod notification;
mod outbound;
mod pairing;

pub use clipboard::{
    build_remote_copy_introduction, send_clipboard_sync_any, send_clipboard_sync_stream,
};
pub use outbound::{send_files_any, send_files_stream, send_text_any, send_text_stream};
pub use pairing::{
    build_pairing_confirmation_introduction, build_pairing_setup_introduction,
    send_pairing_confirmation_any, send_pairing_confirmation_stream, send_pairing_setup_any,
    send_pairing_setup_stream,
};

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::connection::{InboundSession, SessionEvent};
use crate::crypto::{hex_encode, public_key_id};
use crate::error::{CancellationReason, NearbyError};
use crate::identity::IdentityManager;
use crate::model::{PairingUseCase, RemoteDeviceInfo};
use crate::pairing::{ActivePairingGuard, PairingMode};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, introduction_frame::SharingUseCase,
    text_metadata, IntroductionFrame, MirroredNotificationMetadata, PublicCertificate,
};
use crate::proto::secure_message::GenericPublicKey;
use crate::trust::TrustStore;

/// How long to wait for the user to accept or decline an incoming transfer.
pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum time to wait for an expected `BYTES` payload after accepting.
pub const PAYLOAD_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of unexpected payload IDs ignored while waiting for the
/// expected `BYTES` payload.
const MAX_UNEXPECTED_PAYLOAD_IDS: usize = 16;

/// Per-address TCP connect timeout used when falling back across a peer's
/// advertised IPv4 and IPv6 addresses (avoids Windows' 21-second SYN stall).
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);

/// Connects to the first reachable address in `addrs` using [`CONNECT_TIMEOUT`]
/// per candidate, returning both the connected stream and winning address.
pub async fn connect_any_with_addr(addrs: &[SocketAddr]) -> Result<(TcpStream, SocketAddr)> {
    if addrs.is_empty() {
        bail!("no candidate addresses available for peer");
    }
    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                // Disable Nagle's algorithm so small sequential handshake and
                // payload frames do not stall on delayed ACKs.
                let _ = stream.set_nodelay(true);
                return Ok((stream, *addr));
            }
            Ok(Err(e)) => {
                tracing::debug!("TCP connect to {addr} failed: {e}");
                last_err = Some(e.into());
            }
            Err(_) => {
                tracing::debug!(
                    "TCP connect to {addr} timed out after {}ms",
                    CONNECT_TIMEOUT.as_millis()
                );
                last_err = Some(anyhow::anyhow!("connection to {addr} timed out"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to peer")))
}

/// Consent decision returned by the tray UI or CLI prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentDecision {
    pub accept: bool,
    pub trust_device: bool,
}

/// Request sent to the tray UI (or CLI fallback) when an untrusted peer
/// initiates a file, text, URL, or Wi-Fi transfer.
#[derive(Debug)]
pub struct ConsentPromptRequest {
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
    pub allows_trust: bool,
    pub response_tx: oneshot::Sender<ConsentDecision>,
}

/// Per-session configuration passed to [`handle_session`].
#[derive(Clone)]
pub struct SessionConfig {
    pub pairing_mode: PairingMode,
    pub active_pairing: ActivePairingGuard,
    pub clipboard_sync_enabled: bool,
    pub notification_sync_enabled: bool,
    pub auto_accept_trusted: bool,
    pub save_dir: PathBuf,
    pub consent_tx: mpsc::UnboundedSender<ConsentPromptRequest>,
}

/// Decoded events from an inbound Quick Share session.
#[derive(Debug)]
pub enum IncomingEvent {
    ClipboardText {
        text: String,
        sender_name: String,
    },
    Url {
        url: String,
        sender_name: String,
    },
    WifiCredentials {
        ssid: String,
        password: String,
        sender_name: String,
    },
    Notification {
        metadata: MirroredNotificationMetadata,
        sender_name: String,
    },
    PairingQrReady {
        session_id: u64,
        device_name: String,
        fingerprint: String,
        pin_code: String,
        use_case: PairingUseCase,
        uri: String,
    },
    PairingConfirmed {
        device_name: String,
        fingerprint: String,
        use_case: PairingUseCase,
    },
    PairingFailed {
        device_name: String,
        reason: &'static str,
    },
    FileTransferComplete {
        sender_name: String,
        saved_files: Vec<PathBuf>,
    },
}

/// Handles one inbound Quick Share TCP connection and also returns the
/// cryptographically authenticated peer key fingerprint (if any), allowing the
/// daemon to remember the peer's reachable inbound address (e.g. IPv6 link-local).
pub async fn handle_connection_tracked(
    stream: TcpStream,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
    config: SessionConfig,
) -> Result<(Option<IncomingEvent>, Option<String>)> {
    let mut auth_fp = None;
    let event =
        handle_session_inner(stream, &identity, &trust_store, &config, &mut auth_fp).await?;
    Ok((event, auth_fp))
}

/// Generic session handler used by in-memory duplex integration tests.
pub async fn handle_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    config: &SessionConfig,
) -> Result<Option<IncomingEvent>> {
    let mut _auth_fp = None;
    handle_session_inner(stream, identity, trust_store, config, &mut _auth_fp).await
}

async fn handle_session_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    config: &SessionConfig,
    auth_fp_out: &mut Option<String>,
) -> Result<Option<IncomingEvent>> {
    if let Err(e) = trust_store.reload_from_disk() {
        tracing::warn!("failed to reload trust store before inbound session: {e}");
    }
    let mut session = InboundSession::new(stream);
    let outcome = session.accept(identity, trust_store).await?;

    if session.is_authenticated() {
        *auth_fp_out = peer_fingerprint_hex(session.peer_certificate());
    }

    let device_info = session.remote_device_info().cloned();
    let device_name = device_info
        .as_ref()
        .map(|d| d.display_name().to_string())
        .unwrap_or_else(|| "AndroidDevice".to_string());
    tracing::info!(
        "session established with {device_name} | authenticated={} | quickdrop_peer={} | receiver_auth_accepted={}",
        session.is_authenticated(),
        session.is_quickdrop_peer(),
        session.receiver_authentication_accepted(),
    );

    let intro_frame = match outcome.pending_setup_frame {
        Some(frame) => frame,
        None => session.next_introduction().await?,
    };
    let Some(intro) = intro_frame.v1.and_then(|v1| v1.introduction) else {
        reject_and_close(&mut session, SharingResponseStatus::Reject).await;
        return Ok(None);
    };

    // 1. Control transfers: QR pairing & mirrored notifications.
    if intro.mirrored_notification_metadata.is_some() || intro.pairing_metadata.is_some() {
        return handle_control_transfer(
            &mut session,
            identity,
            trust_store,
            config,
            device_info,
            &device_name,
            intro,
        )
        .await;
    }

    // 2. File transfers.
    if !intro.file_metadata.is_empty() && intro.text_metadata.is_empty() {
        return inbound::handle_incoming_files(
            &mut session,
            trust_store,
            config,
            device_info,
            &device_name,
            intro.file_metadata,
        )
        .await;
    }

    // 3. Text, URL, and automatic clipboard sync (`REMOTE_COPY`).
    if let Some(text_meta) = intro.text_metadata.first() {
        let is_url = text_meta.r#type == Some(text_metadata::Type::Url as i32);
        let is_remote_copy = intro.use_case == Some(SharingUseCase::RemoteCopy as i32);
        if is_remote_copy && !is_url {
            return clipboard::handle_incoming_clipboard_sync(
                &mut session,
                trust_store,
                config.clipboard_sync_enabled,
                &device_name,
                text_meta,
            )
            .await;
        }
        return inbound::handle_incoming_text_or_url(
            &mut session,
            trust_store,
            config,
            device_info,
            &device_name,
            text_meta,
            is_url,
        )
        .await;
    }

    // 4. Wi-Fi credential transfers.
    if let Some(wifi_meta) = intro.wifi_credentials_metadata.first() {
        return inbound::handle_incoming_wifi(
            &mut session,
            trust_store,
            config,
            device_info,
            &device_name,
            wifi_meta.ssid.as_deref().unwrap_or("Wi-Fi"),
            wifi_meta.payload_id,
        )
        .await;
    }

    tracing::info!("rejecting unsupported transfer from {device_name}");
    reject_and_close(
        &mut session,
        SharingResponseStatus::UnsupportedAttachmentType,
    )
    .await;
    Ok(None)
}

async fn handle_control_transfer<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    intro: IntroductionFrame,
) -> Result<Option<IncomingEvent>> {
    let mirrored = intro.mirrored_notification_metadata;
    let pairing_meta = intro.pairing_metadata;
    let is_pairing_setup = pairing_meta
        .as_ref()
        .and_then(|p| p.setup_request)
        .unwrap_or(false);
    let has_pairing_confirmation = pairing_meta
        .as_ref()
        .is_some_and(|p| p.setup_pin_hash.is_some());
    let pairing_use_case = pairing_meta
        .as_ref()
        .and_then(|p| p.use_case)
        .and_then(PairingUseCase::from_proto);

    let Some(device) = device_info else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    };

    if pairing_meta.is_some() && pairing_use_case.is_none() {
        tracing::warn!("rejecting control transfer from {device_name}: unknown pairing use case");
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if pairing_meta.is_some()
        && mirrored.is_none()
        && !is_pairing_setup
        && !has_pairing_confirmation
    {
        tracing::warn!("rejecting incomplete pairing metadata from {device_name}");
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if !session.is_authenticated() && !is_pairing_setup && !has_pairing_confirmation {
        tracing::warn!("rejecting untrusted notification/control transfer from {device_name}");
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::NotificationSyncNotTrusted.into());
    }

    // Pairing confirmation (second connection after scanning the QR code).
    if has_pairing_confirmation {
        return pairing::handle_pairing_confirmation(
            session,
            trust_store,
            config,
            device,
            device_name,
            pairing_meta.as_ref(),
            pairing_use_case,
        )
        .await;
    }

    // Pairing setup request (first connection before displaying the QR code).
    if !session.is_authenticated() || is_pairing_setup {
        return pairing::handle_pairing_setup(
            session,
            identity,
            trust_store,
            config,
            device_name,
            pairing_use_case,
        )
        .await;
    }

    notification::handle_mirrored_notification(
        session,
        config.notification_sync_enabled,
        device_name,
        mirrored,
        pairing_meta.is_some(),
        pairing_use_case,
    )
    .await
}

pub(crate) async fn wait_for_bytes_payload<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    expected_payload_id: i64,
) -> Result<Vec<u8>> {
    let wait = async {
        let mut unexpected_ids = 0usize;
        loop {
            match session.next_event().await? {
                SessionEvent::BytesPayload { id, data } if id == expected_payload_id => {
                    return Ok(data);
                }
                SessionEvent::BytesPayload { id, .. } => {
                    unexpected_ids += 1;
                    tracing::debug!(
                        "ignoring unexpected payload ID {id} (expected {expected_payload_id}, {unexpected_ids}/{MAX_UNEXPECTED_PAYLOAD_IDS})"
                    );
                    if unexpected_ids > MAX_UNEXPECTED_PAYLOAD_IDS {
                        return Err(NearbyError::protocol(
                            "peer sent too many unexpected payload IDs",
                        )
                        .into());
                    }
                }
                SessionEvent::Disconnected => {
                    return Err(NearbyError::protocol(
                        "peer disconnected before sending expected payload",
                    )
                    .into());
                }
                SessionEvent::TransferSetup(_) | SessionEvent::FileChunk(_) => {}
            }
        }
    };

    match tokio::time::timeout(PAYLOAD_WAIT_TIMEOUT, wait).await {
        Ok(result) => result,
        Err(_) => Err(NearbyError::Canceled(CancellationReason::TimedOut).into()),
    }
}

pub(crate) async fn reject_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    status: SharingResponseStatus,
) {
    let _ = session.send_connection_response(status).await;
    let _ = session.send_disconnection().await;
}

pub(crate) fn peer_fingerprint_hex(cert: Option<&PublicCertificate>) -> Option<String> {
    let secret_id = cert?.secret_id.as_deref()?;
    if secret_id.is_empty() {
        None
    } else {
        Some(hex_encode(secret_id))
    }
}

pub(crate) fn validate_peer_certificate_id(cert: &PublicCertificate) -> Option<String> {
    let secret_id = cert.secret_id.as_deref()?;
    if secret_id.is_empty() {
        return None;
    }
    let key_bytes = cert.public_key.as_deref()?;
    let generic = GenericPublicKey::decode(key_bytes).ok()?;
    let derived = public_key_id(&generic)?;
    if secret_id != derived.as_slice() {
        return None;
    }
    Some(hex_encode(&derived))
}

/// Maps `NearbyError::Canceled` cleanly for user-facing logs.
#[allow(dead_code)]
pub fn is_user_rejection(err: &anyhow::Error) -> bool {
    err.downcast_ref::<NearbyError>()
        .is_some_and(|e| matches!(e, NearbyError::Canceled(CancellationReason::UserRejected)))
}
