//! Adapter layer bridging [`crate::connection`] to the coordinator in
//! `main.rs`, handling:
//!
//! * Inbound & outbound `PairingMetadata` QR pairing exchanges
//! * Inbound `MirroredNotificationMetadata` delivery (trust enforced, matching Swift)
//! * Inbound & outbound `REMOTE_COPY` clipboard sync (trust + grant + toggle)
//! * Inbound & outbound file, plain text, URL, and Wi-Fi credential transfers
//!   with PIN-verified user consent and optional device trusting

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::connection::{
    InboundSession, OutboundSession, ReceiverAuthenticationPolicy, SessionEvent,
};
use crate::crypto::{hex_encode, public_key_id};
use crate::endpoint_info::EndpointInfo;
use crate::error::{CancellationReason, NearbyError};
use crate::identity::IdentityManager;
use crate::model::{
    FileMetadata, PairingUseCase, RemoteDeviceInfo, TransferMetadata, TransferType,
};
use crate::pairing::{self, ActivePairingGuard, PairingMode};
use crate::proto::nearby_connections::{
    offline_frame,
    payload_transfer_frame::{
        payload_chunk::Flags as ChunkFlags, payload_header::PayloadType, PacketType, PayloadChunk,
        PayloadHeader,
    },
    v1_frame, OfflineFrame, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    introduction_frame::SharingUseCase, text_metadata, v1_frame as sharing_v1_frame,
    FileMetadata as ProtoFileMetadata, Frame as SharingFrame, IntroductionFrame,
    MirroredNotificationMetadata, PairingMetadata, PublicCertificate, TextMetadata,
    V1Frame as SharingV1Frame, WifiCredentials,
};
use crate::proto::secure_message::GenericPublicKey;
use crate::secure_message::encode_message;
use crate::transfer::{self, IncomingFileWriter, FILE_CHUNK_SIZE};
use crate::trust::TrustStore;

/// How long to wait for the user to accept or decline an incoming transfer.
pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(60);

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
            Ok(Ok(stream)) => return Ok((stream, *addr)),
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
#[cfg(test)]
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
        "session established with {device_name} | pin={} | authenticated={} | quickdrop_peer={} | receiver_auth_accepted={}",
        session.pin_code().unwrap_or("?"),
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
        return handle_incoming_files(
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
            return handle_incoming_clipboard_sync(
                &mut session,
                trust_store,
                config.clipboard_sync_enabled,
                &device_name,
                text_meta,
            )
            .await;
        }
        return handle_incoming_text_or_url(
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
        return handle_incoming_wifi(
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

async fn handle_incoming_files<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    proto_files: Vec<ProtoFileMetadata>,
) -> Result<Option<IncomingEvent>> {
    let mut files = Vec::with_capacity(proto_files.len());
    let mut metadata_list = Vec::with_capacity(proto_files.len());
    for file in proto_files {
        let Some(payload_id) = file.payload_id else {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Err(NearbyError::RequiredFieldMissing("fileMetadata.payloadId").into());
        };
        let meta = FileMetadata {
            name: file.name.unwrap_or_else(|| "file".to_string()),
            size: file.size.unwrap_or(0),
            mime_type: file
                .mime_type
                .unwrap_or_else(|| "application/octet-stream".to_string()),
        };
        metadata_list.push(meta.clone());
        files.push((payload_id, meta));
    }

    let transfer_meta = TransferMetadata {
        files: metadata_list,
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: None,
        transfer_type: TransferType::File,
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let mut writer = match IncomingFileWriter::prepare(&config.save_dir, files) {
        Ok(writer) => writer,
        Err(e) => {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Err(e.into());
        }
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    writer.create_files()?;
    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let receive_result: Result<()> = async {
        loop {
            match session.next_event().await {
                Ok(SessionEvent::FileChunk(chunk)) => {
                    if writer.write_file_chunk(&chunk)? {
                        break;
                    }
                }
                Ok(SessionEvent::BytesPayload { id, data }) => {
                    if let Some(done) = writer.write_bytes_file(id, &data)? {
                        if done {
                            break;
                        }
                    }
                }
                Ok(SessionEvent::Disconnected) => {
                    if writer.finalize_on_disconnect() {
                        break;
                    }
                    return Err(
                        NearbyError::protocol("peer disconnected before files completed").into(),
                    );
                }
                Ok(SessionEvent::TransferSetup(_)) => {}
                Err(e) => {
                    if writer.finalize_on_disconnect() {
                        tracing::info!(
                            "recovered completed file(s) from {device_name} after disconnect: {e}"
                        );
                        break;
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = receive_result {
        writer.finalize_on_disconnect();
        let _ = session.send_disconnection().await;
        return Err(e);
    }

    let _ = session.send_disconnection().await;
    tracing::debug!(
        "finished receiving {}/{} bytes across {} file(s) from {device_name}",
        writer.bytes_transferred,
        writer.total_bytes,
        writer.saved_files.len()
    );
    Ok(Some(IncomingEvent::FileTransferComplete {
        sender_name: device_name.to_string(),
        saved_files: writer.saved_files,
    }))
}

async fn handle_incoming_text_or_url<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    text_meta: &TextMetadata,
    is_url: bool,
) -> Result<Option<IncomingEvent>> {
    let Some(expected_payload_id) = text_meta.payload_id else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::RequiredFieldMissing("textMetadata.payloadId").into());
    };

    let transfer_meta = TransferMetadata {
        files: Vec::new(),
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: text_meta.text_title.clone(),
        transfer_type: if is_url {
            TransferType::Url
        } else {
            TransferType::Text
        },
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let payload_bytes = wait_for_bytes_payload(session, expected_payload_id).await?;
    let _ = session.send_disconnection().await;
    let text = String::from_utf8(payload_bytes)
        .map_err(|_| NearbyError::protocol("incoming text payload is not valid UTF-8"))?;

    if is_url {
        Ok(Some(IncomingEvent::Url {
            url: text,
            sender_name: device_name.to_string(),
        }))
    } else {
        Ok(Some(IncomingEvent::ClipboardText {
            text,
            sender_name: device_name.to_string(),
        }))
    }
}

async fn handle_incoming_wifi<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    ssid: &str,
    payload_id: Option<i64>,
) -> Result<Option<IncomingEvent>> {
    let Some(expected_payload_id) = payload_id else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::RequiredFieldMissing("wifiMetadata.payloadId").into());
    };

    let transfer_meta = TransferMetadata {
        files: Vec::new(),
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: Some(ssid.to_string()),
        transfer_type: TransferType::WifiPassword,
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let payload_bytes = wait_for_bytes_payload(session, expected_payload_id).await?;
    let _ = session.send_disconnection().await;

    let password = WifiCredentials::decode(payload_bytes.as_slice())
        .ok()
        .and_then(|creds| creds.password)
        .or_else(|| String::from_utf8(payload_bytes).ok())
        .unwrap_or_default();

    Ok(Some(IncomingEvent::WifiCredentials {
        ssid: ssid.to_string(),
        password,
        sender_name: device_name.to_string(),
    }))
}

async fn obtain_consent<S: AsyncRead + AsyncWrite + Unpin>(
    session: &InboundSession<S>,
    config: &SessionConfig,
    device_name: &str,
    metadata: &TransferMetadata,
) -> ConsentDecision {
    if session.is_authenticated() && config.auto_accept_trusted {
        tracing::info!("auto-accepting transfer from trusted device {device_name}");
        return ConsentDecision {
            accept: true,
            trust_device: false,
        };
    }

    let (response_tx, response_rx) = oneshot::channel();
    let req = ConsentPromptRequest {
        device_name: device_name.to_string(),
        pin_code: metadata.pin_code.clone().unwrap_or_else(|| "?".to_string()),
        description: metadata.description(device_name),
        allows_trust: metadata.allows_to_be_added_as_trusted_device,
        response_tx,
    };
    if config.consent_tx.send(req).is_err() {
        tracing::warn!("consent handler unavailable; declining transfer from {device_name}");
        return ConsentDecision {
            accept: false,
            trust_device: false,
        };
    }

    match tokio::time::timeout(CONSENT_TIMEOUT, response_rx).await {
        Ok(Ok(decision)) => decision,
        _ => {
            tracing::info!("consent prompt timed out or canceled for {device_name}");
            ConsentDecision {
                accept: false,
                trust_device: false,
            }
        }
    }
}

/// Validates and stores the peer's certificate in [`TrustStore`] when the user
/// accepts and trusts a device during a PIN-verified transfer.
fn persist_transfer_trust<S: AsyncRead + AsyncWrite + Unpin>(
    session: &InboundSession<S>,
    trust_store: &TrustStore,
    device_info: Option<&RemoteDeviceInfo>,
    device_name: &str,
) {
    let Some(peer_cert) = session.peer_certificate() else {
        tracing::warn!("cannot trust {device_name}: peer did not present a QuickDrop certificate");
        return;
    };
    let Some(secret_id_hex) = validate_peer_certificate_id(peer_cert) else {
        tracing::warn!("cannot trust {device_name}: invalid certificate key ID");
        return;
    };
    if let Some(existing_bytes) = trust_store.find_trusted_key_hex(&secret_id_hex) {
        if let Ok(current_bytes) = encode_message(peer_cert) {
            if current_bytes != existing_bytes {
                tracing::warn!(
                    "refusing to overwrite trusted certificate for {device_name} ({secret_id_hex})"
                );
                return;
            }
        }
    }
    let mut trusted_device = device_info.cloned().unwrap_or_else(|| {
        RemoteDeviceInfo::new(
            Some(device_name.to_string()),
            None,
            None,
            true,
            None,
            false,
            false,
        )
    });
    trusted_device.is_quickdrop_peer = true;
    trusted_device.key_fingerprint = Some(secret_id_hex.clone());
    trust_store.add_trusted(peer_cert, &trusted_device, &[]);
    tracing::info!("added {device_name} ({secret_id_hex}) to trusted devices");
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
    let pairing_mode = config.pairing_mode;
    let notification_sync_enabled = config.notification_sync_enabled;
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
        let (Some(peer_cert), Some(pmeta), Some(use_case)) = (
            session.peer_certificate().cloned(),
            pairing_meta.as_ref(),
            pairing_use_case,
        ) else {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };
        let Some(pin_hash) = pmeta.setup_pin_hash.as_deref() else {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };
        let Some(secret_id_hex) = validate_peer_certificate_id(&peer_cert) else {
            tracing::warn!("rejecting pairing confirmation from {device_name}: invalid cert ID");
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };

        // If already trusted, require exact certificate bytes to match.
        let existing_trusted = trust_store.find_trusted_key_hex(&secret_id_hex);
        if let Some(trusted_bytes) = existing_trusted.as_ref() {
            let current_bytes = encode_message(&peer_cert)?;
            if &current_bytes != trusted_bytes {
                tracing::warn!(
                    "rejecting pairing confirmation from {device_name}: certificate changed"
                );
                config.active_pairing.complete_for_peer(&secret_id_hex);
                reject_and_close(session, SharingResponseStatus::Reject).await;
                return Ok(Some(IncomingEvent::PairingFailed {
                    device_name: device_name.to_string(),
                    reason: "Device certificate changed",
                }));
            }
        }

        if !trust_store.confirm_pending_pairing_trust(&secret_id_hex, use_case, pin_hash) {
            tracing::warn!(
                "rejecting pairing confirmation from {device_name}: token mismatch or expired"
            );
            config.active_pairing.complete_for_peer(&secret_id_hex);
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(Some(IncomingEvent::PairingFailed {
                device_name: device_name.to_string(),
                reason: "Pairing token mismatch or expired",
            }));
        }

        if existing_trusted.is_some() {
            trust_store.grant_use_case(use_case, &secret_id_hex);
        } else {
            let mut trusted_device = device;
            trusted_device.is_quickdrop_peer = true;
            trusted_device.key_fingerprint = Some(secret_id_hex.clone());
            trust_store.add_trusted(&peer_cert, &trusted_device, &[use_case]);
        }
        config.active_pairing.complete_for_peer(&secret_id_hex);

        session
            .send_connection_response(SharingResponseStatus::Accept)
            .await?;
        let _ = session.send_disconnection().await;
        return Ok(Some(IncomingEvent::PairingConfirmed {
            device_name: device_name.to_string(),
            fingerprint: secret_id_hex,
            use_case,
        }));
    }

    // Pairing setup request (first connection before displaying the QR code).
    if !session.is_authenticated() || is_pairing_setup {
        let Some(use_case) = pairing_use_case else {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };
        if !pairing_mode.allows(use_case) {
            tracing::warn!(
                "pairing setup request for {} from {device_name} rejected (allow_pairing_requests is off or restricted)",
                use_case.raw_value(),
            );
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        }
        let Some(peer_cert) = session.peer_certificate().cloned() else {
            tracing::warn!("pairing setup request from {device_name} missing peer certificate");
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };
        let Some(secret_id_hex) = validate_peer_certificate_id(&peer_cert) else {
            tracing::warn!("pairing setup request from {device_name} has invalid certificate ID");
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };
        let Some(session_id) = config.active_pairing.try_begin(&secret_id_hex, trust_store) else {
            tracing::warn!(
                "rejecting pairing setup request from {device_name}: another QR pairing session is already active"
            );
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        };

        let token = pairing::generate_token();
        let receiver_fp = identity.key_id_hex();
        let uri = pairing::qr_payload(&token, &receiver_fp, use_case);
        trust_store.register_pending_pairing_trust(&secret_id_hex, &token, use_case);
        let pin_code = session.pin_code().unwrap_or("?").to_string();

        session
            .send_connection_response(SharingResponseStatus::Accept)
            .await?;
        let _ = session.send_disconnection().await;
        return Ok(Some(IncomingEvent::PairingQrReady {
            session_id,
            device_name: device_name.to_string(),
            fingerprint: secret_id_hex,
            pin_code,
            use_case,
            uri,
        }));
    }

    // Authenticated mirrored notification delivery.
    // Matches `InboundNearbyConnection.swift:667`: Swift requires `isAuthenticated`
    // and does NOT require a separate `NotificationSync` use-case grant on inbound
    // mirrored notifications, so peers trusted via PIN-verified transfer or clipboard
    // pairing still deliver notifications cleanly.
    let Some(metadata) = mirrored else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    };
    if pairing_meta.is_some() && pairing_use_case != Some(PairingUseCase::NotificationSync) {
        tracing::warn!(
            "rejecting mirrored notification from {device_name}: unexpected pairing use case {pairing_use_case:?}"
        );
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }
    if !notification_sync_enabled {
        tracing::info!("ignoring incoming notification from {device_name} (disabled)");
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;
    let _ = session.send_disconnection().await;
    Ok(Some(IncomingEvent::Notification {
        metadata,
        sender_name: device_name.to_string(),
    }))
}

async fn handle_incoming_clipboard_sync<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    clipboard_sync_enabled: bool,
    device_name: &str,
    text_meta: &TextMetadata,
) -> Result<Option<IncomingEvent>> {
    if !clipboard_sync_enabled {
        tracing::info!("ignoring incoming clipboard sync from {device_name} (disabled)");
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }
    let peer_fp = peer_fingerprint_hex(session.peer_certificate());
    let allowed = session.is_authenticated()
        && session.receiver_authentication_accepted()
        && trust_store.has_use_case_grant(PairingUseCase::ClipboardSync, peer_fp.as_deref());
    if !allowed {
        tracing::warn!(
            "rejecting clipboard sync from {device_name}: sender is not trusted for clipboard_sync"
        );
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    let Some(expected_payload_id) = text_meta.payload_id else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::RequiredFieldMissing("textMetadata.payloadId").into());
    };

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let payload_bytes = wait_for_bytes_payload(session, expected_payload_id).await?;
    let _ = session.send_disconnection().await;
    let text = String::from_utf8(payload_bytes)
        .map_err(|_| NearbyError::protocol("incoming clipboard payload is not valid UTF-8"))?;

    Ok(Some(IncomingEvent::ClipboardText {
        text,
        sender_name: device_name.to_string(),
    }))
}

async fn wait_for_bytes_payload<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    expected_payload_id: i64,
) -> Result<Vec<u8>> {
    loop {
        match session.next_event().await? {
            SessionEvent::BytesPayload { id, data } if id == expected_payload_id => {
                return Ok(data);
            }
            SessionEvent::BytesPayload { id, .. } => {
                tracing::debug!(
                    "ignoring unexpected payload ID {id} (expected {expected_payload_id})"
                );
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
}

async fn reject_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    status: SharingResponseStatus,
) {
    let _ = session.send_connection_response(status).await;
    let _ = session.send_disconnection().await;
}

fn peer_fingerprint_hex(cert: Option<&PublicCertificate>) -> Option<String> {
    let secret_id = cert?.secret_id.as_deref()?;
    if secret_id.is_empty() {
        None
    } else {
        Some(hex_encode(secret_id))
    }
}

fn validate_peer_certificate_id(cert: &PublicCertificate) -> Option<String> {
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

/// Builds a `PairingMetadata` setup-request `Introduction` frame.
#[allow(dead_code)] // Used by outbound pairing API and tests.
pub fn build_pairing_setup_introduction(use_case: PairingUseCase) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                pairing_metadata: Some(PairingMetadata {
                    version: Some(1),
                    use_case: Some(use_case.proto_value()),
                    setup_request: Some(true),
                    setup_pin_hash: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// Builds a `PairingMetadata` confirmation `Introduction` frame with the
/// SHA-256 hash of the scanned QR pairing token.
#[allow(dead_code)] // Used by outbound pairing API and tests.
pub fn build_pairing_confirmation_introduction(
    use_case: PairingUseCase,
    pairing_token: &str,
) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                pairing_metadata: Some(PairingMetadata {
                    version: Some(1),
                    use_case: Some(use_case.proto_value()),
                    setup_request: Some(false),
                    setup_pin_hash: Some(pairing::pin_hash(pairing_token).to_vec()),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// Builds a `REMOTE_COPY` clipboard-sync `Introduction` frame matching
/// `OutboundNearbyConnection.swift:401-416`.
pub fn build_remote_copy_introduction(text: &str, payload_id: i64) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                use_case: Some(SharingUseCase::RemoteCopy as i32),
                text_metadata: vec![TextMetadata {
                    text_title: Some(text.to_string()),
                    r#type: Some(text_metadata::Type::Text as i32),
                    payload_id: Some(payload_id),
                    size: Some(text.len() as i64),
                    id: Some(rand::random()),
                    is_sensitive_text: Some(false),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// Connects to the first reachable address in `addrs` and sends one or more
/// files using Quick Share's 512 KiB `FILE` chunking, returning
/// `(pin, connected_addr)`.
pub async fn send_files_any(
    addrs: &[SocketAddr],
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    paths: &[PathBuf],
) -> Result<(String, SocketAddr)> {
    let (stream, connected_addr) = connect_any_with_addr(addrs).await?;
    let pin = send_files_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        paths,
    )
    .await?;
    Ok((pin, connected_addr))
}

/// Sends one or more files over `stream` and returns the session PIN code.
pub async fn send_files_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    paths: &[PathBuf],
) -> Result<String> {
    if paths.is_empty() {
        bail!("no files selected to send");
    }

    struct OutgoingEntry {
        path: PathBuf,
        name: String,
        size: i64,
        payload_id: i64,
    }

    let mut entries = Vec::with_capacity(paths.len());
    let mut file_metadata = Vec::with_capacity(paths.len());
    for path in paths {
        let meta = tokio::fs::metadata(path).await?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        let raw_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let name = transfer::sanitize_filename(raw_name);
        let size = meta.len() as i64;
        let payload_id: i64 = rand::random();
        let (mime_type, kind) = transfer::classify_file(path);
        file_metadata.push(ProtoFileMetadata {
            name: Some(name.clone()),
            r#type: Some(kind as i32),
            payload_id: Some(payload_id),
            size: Some(size),
            mime_type: Some(mime_type.to_string()),
            id: Some(rand::random()),
            ..Default::default()
        });
        entries.push(OutgoingEntry {
            path: path.clone(),
            name,
            size,
            payload_id,
        });
    }

    let mut outbound = OutboundSession::new(stream, ReceiverAuthenticationPolicy::None);
    outbound
        .connect(
            local_endpoint_id,
            local_endpoint_info,
            identity,
            trust_store,
            None,
        )
        .await?;
    let pin = outbound.pin_code().unwrap_or("?").to_string();
    tracing::info!("connected to receiver for file transfer (PIN: {pin})");

    let intro = SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                file_metadata,
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    outbound.send_transfer_setup_frame(&intro).await?;
    outbound.wait_for_transfer_response().await?;

    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    for entry in entries {
        let mut file = tokio::fs::File::open(&entry.path).await?;
        let mut offset: i64 = 0;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let frame = OfflineFrame {
                version: Some(offline_frame::Version::V1 as i32),
                v1: Some(V1Frame {
                    r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(PayloadHeader {
                            id: Some(entry.payload_id),
                            r#type: Some(PayloadType::File as i32),
                            total_size: Some(entry.size),
                            is_sensitive: Some(false),
                            file_name: Some(entry.name.clone()),
                            ..Default::default()
                        }),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(offset),
                            body: Some(buf[..n].to_vec()),
                            index: None,
                        }),
                        control_message: None,
                    }),
                    ..Default::default()
                }),
            };
            outbound.send_offline_frame(&frame).await?;
            offset += n as i64;
        }

        // Send EOF chunk matching OutboundNearbyConnection.swift:661-675.
        let eof = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(entry.payload_id),
                        r#type: Some(PayloadType::File as i32),
                        total_size: Some(entry.size),
                        is_sensitive: Some(false),
                        ..Default::default()
                    }),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(ChunkFlags::LastChunk as i32),
                        offset: Some(offset),
                        body: None,
                        index: None,
                    }),
                    control_message: None,
                }),
                ..Default::default()
            }),
        };
        outbound.send_offline_frame(&eof).await?;
    }

    // Matches OutboundNearbyConnection.swift:606 so the receiver can process EOF.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = outbound.send_disconnection().await;
    Ok(pin)
}

/// Connects to the first reachable address in `addrs` and sends plain text
/// (non-`REMOTE_COPY`), returning `(pin, connected_addr)`.
pub async fn send_text_any(
    addrs: &[SocketAddr],
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    text: &str,
) -> Result<(String, SocketAddr)> {
    let (stream, connected_addr) = connect_any_with_addr(addrs).await?;
    let pin = send_text_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        text,
    )
    .await?;
    Ok((pin, connected_addr))
}

/// Sends plain text (non-`REMOTE_COPY`) over `stream` and returns the session PIN.
pub async fn send_text_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    text: &str,
) -> Result<String> {
    let mut outbound = OutboundSession::new(stream, ReceiverAuthenticationPolicy::None);
    outbound
        .connect(
            local_endpoint_id,
            local_endpoint_info,
            identity,
            trust_store,
            None,
        )
        .await?;
    let pin = outbound.pin_code().unwrap_or("?").to_string();
    tracing::info!("connected to receiver for text transfer (PIN: {pin})");
    let payload_id: i64 = rand::random();
    let intro = SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                text_metadata: vec![TextMetadata {
                    text_title: Some(text.to_string()),
                    r#type: Some(text_metadata::Type::Text as i32),
                    payload_id: Some(payload_id),
                    size: Some(text.len() as i64),
                    id: Some(rand::random()),
                    is_sensitive_text: Some(false),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    outbound.send_transfer_setup_frame(&intro).await?;
    outbound.wait_for_transfer_response().await?;
    outbound
        .send_bytes_payload(payload_id, text.as_bytes())
        .await?;
    let _ = outbound.send_disconnection().await;
    Ok(pin)
}

/// Connects to the first reachable address in `addrs` and sends `text` as an
/// authenticated `REMOTE_COPY` clipboard transfer, returning the winning address.
pub async fn send_clipboard_sync_any(
    addrs: &[SocketAddr],
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    target_fingerprint: &str,
    text: &str,
) -> Result<SocketAddr> {
    let (stream, connected_addr) = connect_any_with_addr(addrs).await?;
    send_clipboard_sync_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        target_fingerprint,
        text,
    )
    .await?;
    Ok(connected_addr)
}

pub async fn send_clipboard_sync_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    target_fingerprint: &str,
    text: &str,
) -> Result<()> {
    let mut outbound = OutboundSession::new(
        stream,
        ReceiverAuthenticationPolicy::TrustedReceiver {
            fingerprint: target_fingerprint.to_string(),
        },
    );
    outbound
        .connect(
            local_endpoint_id,
            local_endpoint_info,
            identity,
            trust_store,
            None,
        )
        .await?;

    let payload_id: i64 = rand::random();
    let intro = build_remote_copy_introduction(text, payload_id);
    outbound.send_transfer_setup_frame(&intro).await?;
    outbound.wait_for_transfer_response().await?;
    outbound
        .send_bytes_payload(payload_id, text.as_bytes())
        .await?;
    let _ = outbound.send_disconnection().await;
    Ok(())
}

/// Connects to the first reachable address in `addrs` and initiates an outbound
/// `PairingMetadata` setup request.
pub async fn send_pairing_setup_any(
    addrs: &[SocketAddr],
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    use_case: PairingUseCase,
) -> Result<()> {
    let (stream, _) = connect_any_with_addr(addrs).await?;
    send_pairing_setup_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        use_case,
    )
    .await
}

/// Initiates an outbound `PairingMetadata` setup request over `stream`.
pub async fn send_pairing_setup_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    use_case: PairingUseCase,
) -> Result<()> {
    let mut outbound = OutboundSession::new(stream, ReceiverAuthenticationPolicy::None);
    outbound
        .connect(
            local_endpoint_id,
            local_endpoint_info,
            identity,
            trust_store,
            None,
        )
        .await?;
    let intro = build_pairing_setup_introduction(use_case);
    outbound.send_transfer_setup_frame(&intro).await?;
    outbound.wait_for_transfer_response().await?;
    let _ = outbound.send_disconnection().await;
    Ok(())
}

/// Connects to the first reachable address in `addrs` and sends an outbound
/// `PairingMetadata` confirmation after scanning/pasting a receiver's QR URI.
pub async fn send_pairing_confirmation_any(
    addrs: &[SocketAddr],
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    receiver_device: RemoteDeviceInfo,
    qr_uri: &str,
) -> Result<()> {
    let (stream, _) = connect_any_with_addr(addrs).await?;
    send_pairing_confirmation_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        receiver_device,
        qr_uri,
    )
    .await
}

/// Sends an outbound `PairingMetadata` confirmation over `stream` after
/// scanning a receiver's pairing QR URI.
pub async fn send_pairing_confirmation_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    receiver_device: RemoteDeviceInfo,
    qr_uri: &str,
) -> Result<()> {
    let Some(parsed) = pairing::parse_qr_payload(qr_uri) else {
        bail!("invalid pairing QR URI");
    };
    let mut outbound = OutboundSession::new(
        stream,
        ReceiverAuthenticationPolicy::BootstrapReceiverTrust {
            fingerprint: parsed.receiver.clone(),
        },
    );
    outbound.set_remote_device_info(receiver_device);
    let outcome = outbound
        .connect(
            local_endpoint_id,
            local_endpoint_info,
            identity,
            trust_store,
            None,
        )
        .await?;
    let intro = build_pairing_confirmation_introduction(parsed.use_case, &parsed.token);
    outbound.send_transfer_setup_frame(&intro).await?;
    outbound.wait_for_transfer_response().await?;

    if let Some(pending) = outcome.pending_receiver_trust {
        let cert = PublicCertificate::decode(pending.certificate_data.as_slice())?;
        trust_store.add_trusted(&cert, &pending.device, &[parsed.use_case]);
    } else {
        trust_store.grant_use_case(parsed.use_case, &parsed.receiver);
    }

    let _ = outbound.send_disconnection().await;
    Ok(())
}

/// Maps `NearbyError::Canceled` cleanly for user-facing logs.
#[allow(dead_code)]
pub fn is_user_rejection(err: &anyhow::Error) -> bool {
    err.downcast_ref::<NearbyError>()
        .is_some_and(|e| matches!(e, NearbyError::Canceled(CancellationReason::UserRejected)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeviceType;
    use crate::proto::nearby_sharing::WifiCredentialsMetadata;

    fn endpoint(name: &str, device_type: DeviceType) -> EndpointInfo {
        EndpointInfo::new(name, device_type)
    }

    fn device(name: &str, device_type: DeviceType) -> RemoteDeviceInfo {
        RemoteDeviceInfo::new(
            Some(name.into()),
            Some(device_type),
            None,
            true,
            None,
            true,
            true,
        )
    }

    fn test_config(
        pairing_mode: PairingMode,
        clipboard_sync_enabled: bool,
        save_dir: PathBuf,
    ) -> (SessionConfig, mpsc::UnboundedReceiver<ConsentPromptRequest>) {
        let (consent_tx, consent_rx) = mpsc::unbounded_channel();
        (
            SessionConfig {
                pairing_mode,
                active_pairing: ActivePairingGuard::default(),
                clipboard_sync_enabled,
                notification_sync_enabled: true,
                auto_accept_trusted: true,
                save_dir,
                consent_tx,
            },
            consent_rx,
        )
    }

    fn build_notification_intro(meta: MirroredNotificationMetadata) -> SharingFrame {
        SharingFrame {
            version: Some(sharing_frame::Version::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                introduction: Some(IntroductionFrame {
                    mirrored_notification_metadata: Some(meta),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn full_two_step_qr_pairing_persists_trust_and_grants_on_both_sides() {
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let phone_trust = TrustStore::in_memory();
        let pc_trust = TrustStore::in_memory();
        let phone_ep = endpoint("My Pixel", DeviceType::Phone);
        let (cfg, _rx) = test_config(PairingMode::Any, true, std::env::temp_dir());

        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let phone_ep_1 = phone_ep.clone();
        let phone_task_1 = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            let phone_trust = TrustStore::in_memory();
            async move {
                send_pairing_setup_stream(
                    c1,
                    b"PH01",
                    &phone_ep_1,
                    &phone_id,
                    &phone_trust,
                    PairingUseCase::ClipboardSync,
                )
                .await
                .unwrap();
            }
        });

        let event = handle_session(s1, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap();
        phone_task_1.await.unwrap();

        let (session_id, qr_fp, qr_uri) = match event {
            IncomingEvent::PairingQrReady {
                session_id,
                device_name,
                fingerprint,
                pin_code,
                use_case,
                uri,
            } => {
                assert_eq!(device_name, "My Pixel");
                assert_eq!(use_case, PairingUseCase::ClipboardSync);
                assert_eq!(pin_code.len(), 4);
                (session_id, fingerprint, uri)
            }
            other => panic!("expected PairingQrReady, got {other:?}"),
        };
        assert_eq!(cfg.active_pairing.active_id(), Some(session_id));

        // Second concurrent setup request is rejected while the first QR session is active.
        let (c_busy, s_busy) = tokio::io::duplex(64 * 1024);
        let intruder_id = IdentityManager::ephemeral();
        let intruder_task = tokio::spawn(async move {
            let err = send_pairing_setup_stream(
                c_busy,
                b"IN01",
                &endpoint("Intruder", DeviceType::Phone),
                &intruder_id,
                &TrustStore::in_memory(),
                PairingUseCase::NotificationSync,
            )
            .await
            .unwrap_err();
            assert!(is_user_rejection(&err));
        });
        assert!(handle_session(s_busy, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .is_none());
        intruder_task.await.unwrap();
        assert_eq!(cfg.active_pairing.active_id(), Some(session_id));

        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let pc_device = device("My Windows PC", DeviceType::Computer);
        let pc_fp = pc_id.key_id_hex();
        let phone_task_2 = tokio::spawn(async move {
            send_pairing_confirmation_stream(
                c2,
                b"PH01",
                &phone_ep,
                &phone_id,
                &phone_trust,
                pc_device,
                &qr_uri,
            )
            .await
            .unwrap();
            assert!(phone_trust.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&pc_fp)));
        });

        let event2 = handle_session(s2, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap();
        match event2 {
            IncomingEvent::PairingConfirmed {
                device_name,
                fingerprint,
                use_case,
            } => {
                assert_eq!(device_name, "My Pixel");
                assert_eq!(fingerprint, qr_fp);
                assert_eq!(use_case, PairingUseCase::ClipboardSync);
                assert!(
                    pc_trust.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&fingerprint))
                );
            }
            other => panic!("expected PairingConfirmed, got {other:?}"),
        }
        assert_eq!(cfg.active_pairing.active_id(), None);
        phone_task_2.await.unwrap();
    }

    #[tokio::test]
    async fn pairing_setup_rejected_when_pairing_mode_disabled() {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());

        let client_task = tokio::spawn(async move {
            let err = send_pairing_setup_stream(
                c,
                b"PH02",
                &endpoint("Pixel", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                PairingUseCase::NotificationSync,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("declined"));
        });

        let res = handle_session(s, &pc_id, &pc_trust, &cfg).await.unwrap();
        assert!(res.is_none());
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn pairing_confirmation_failure_emits_pairing_failed_and_clears_slot() {
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        let (cfg, _rx) = test_config(PairingMode::Any, true, std::env::temp_dir());

        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let phone_ep = endpoint("My Pixel", DeviceType::Phone);
        let phone_ep_1 = phone_ep.clone();
        let t1 = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                send_pairing_setup_stream(
                    c1,
                    b"PF01",
                    &phone_ep_1,
                    &phone_id,
                    &TrustStore::in_memory(),
                    PairingUseCase::NotificationSync,
                )
                .await
                .unwrap();
            }
        });
        let _setup = handle_session(s1, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap();
        t1.await.unwrap();
        assert!(cfg.active_pairing.active_id().is_some());

        let bogus_uri = pairing::qr_payload(
            "wrong-token-value-1234",
            &pc_id.key_id_hex(),
            PairingUseCase::NotificationSync,
        );
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let t2 = tokio::spawn(async move {
            let err = send_pairing_confirmation_stream(
                c2,
                b"PF01",
                &phone_ep,
                &phone_id,
                &TrustStore::in_memory(),
                device("WinPC", DeviceType::Computer),
                &bogus_uri,
            )
            .await
            .unwrap_err();
            assert!(is_user_rejection(&err));
        });
        match handle_session(s2, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::PairingFailed { device_name, .. } => {
                assert_eq!(device_name, "My Pixel");
            }
            other => panic!("expected PairingFailed, got {other:?}"),
        }
        assert_eq!(cfg.active_pairing.active_id(), None);
        t2.await.unwrap();
    }

    #[tokio::test]
    async fn mirrored_notification_enforces_trust_and_toggle_without_requiring_grant() {
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let phone_cert = phone_id.public_certificate().unwrap();
        let pc_trust = TrustStore::in_memory();
        let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());
        let mut cfg_disabled = cfg.clone();
        cfg_disabled.notification_sync_enabled = false;
        let meta = MirroredNotificationMetadata {
            version: Some(1),
            notification_key: Some("notif-1".into()),
            package_name: Some("com.example".into()),
            app_name: Some("Chat".into()),
            title: Some("Alice".into()),
            body: Some("Ping".into()),
            posted_at_epoch_ms: Some(100),
        };

        // 1. Untrusted sender -> rejected with NotificationSyncNotTrusted.
        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let meta_1 = meta.clone();
        let phone_task_1 = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                let mut outbound = OutboundSession::new(c1, ReceiverAuthenticationPolicy::None);
                outbound
                    .connect(
                        b"NTF1",
                        &endpoint("Pixel", DeviceType::Phone),
                        &phone_id,
                        &TrustStore::in_memory(),
                        None,
                    )
                    .await
                    .unwrap();
                outbound
                    .send_transfer_setup_frame(&build_notification_intro(meta_1))
                    .await
                    .unwrap();
                assert!(outbound.wait_for_transfer_response().await.is_err());
            }
        });
        let err = handle_session(s1, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap_err();
        assert!(err
            .downcast_ref::<NearbyError>()
            .is_some_and(|e| matches!(e, NearbyError::NotificationSyncNotTrusted)));
        phone_task_1.await.unwrap();

        // 2. Trusted sender with empty grants (e.g. PIN-verified transfer) -> accepted, matching Swift.
        pc_trust.add_trusted(&phone_cert, &device("Pixel", DeviceType::Phone), &[]);
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let meta_2 = meta.clone();
        let phone_task_2 = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                let mut outbound = OutboundSession::new(c2, ReceiverAuthenticationPolicy::None);
                outbound
                    .connect(
                        b"NTF2",
                        &endpoint("Pixel", DeviceType::Phone),
                        &phone_id,
                        &TrustStore::in_memory(),
                        None,
                    )
                    .await
                    .unwrap();
                outbound
                    .send_transfer_setup_frame(&build_notification_intro(meta_2))
                    .await
                    .unwrap();
                outbound.wait_for_transfer_response().await.unwrap();
            }
        });
        match handle_session(s2, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::Notification {
                metadata,
                sender_name,
                ..
            } => {
                assert_eq!(sender_name, "Pixel");
                assert_eq!(metadata.title.as_deref(), Some("Alice"));
                assert_eq!(metadata.body.as_deref(), Some("Ping"));
            }
            other => panic!("expected Notification, got {other:?}"),
        }
        phone_task_2.await.unwrap();

        // 3. Trusted sender with notification_sync_enabled=false -> rejected cleanly.
        let (c3, s3) = tokio::io::duplex(64 * 1024);
        let meta_3 = meta.clone();
        let phone_task_3 = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(c3, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"NTF3",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            outbound
                .send_transfer_setup_frame(&build_notification_intro(meta_3))
                .await
                .unwrap();
            assert!(outbound.wait_for_transfer_response().await.is_err());
        });
        assert!(handle_session(s3, &pc_id, &pc_trust, &cfg_disabled)
            .await
            .unwrap()
            .is_none());
        phone_task_3.await.unwrap();
    }

    #[tokio::test]
    async fn auto_accept_trusted_false_prompts_even_for_trusted_peer() {
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        pc_trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &device("Pixel", DeviceType::Phone),
            &[],
        );
        let (mut cfg, mut consent_rx) =
            test_config(PairingMode::Disabled, true, std::env::temp_dir());
        cfg.auto_accept_trusted = false;

        let (c, s) = tokio::io::duplex(64 * 1024);
        let sender = tokio::spawn(async move {
            send_text_stream(
                c,
                b"AT01",
                &endpoint("Pixel", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                "needs manual ok",
            )
            .await
            .unwrap()
        });
        let approver = tokio::spawn(async move {
            let req = consent_rx.recv().await.expect("expected consent prompt");
            assert_eq!(req.device_name, "Pixel");
            req.response_tx
                .send(ConsentDecision {
                    accept: true,
                    trust_device: false,
                })
                .unwrap();
        });

        match handle_session(s, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::ClipboardText { text, .. } => assert_eq!(text, "needs manual ok"),
            other => panic!("expected ClipboardText, got {other:?}"),
        }
        approver.await.unwrap();
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn two_way_clipboard_sync_respects_trust_grant_and_toggle() {
        let pc_id = IdentityManager::ephemeral();
        let phone_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        let phone_trust = TrustStore::in_memory();
        pc_trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &device("Pixel", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
        phone_trust.add_trusted(
            &pc_id.public_certificate().unwrap(),
            &device("WinPC", DeviceType::Computer),
            &[PairingUseCase::ClipboardSync],
        );
        let (cfg_on, _rx1) = test_config(PairingMode::Disabled, true, std::env::temp_dir());
        let (cfg_off, _rx2) = test_config(PairingMode::Disabled, false, std::env::temp_dir());

        // Enabled + mutually trusted -> accepted.
        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let phone_fp = phone_id.key_id_hex();
        let pc_ep = endpoint("WinPC", DeviceType::Computer);
        let sender_task = tokio::spawn({
            let pc_id = IdentityManager::from_signing_key(pc_id.signing_key().clone());
            let pc_trust = TrustStore::in_memory();
            pc_trust.add_trusted(
                &phone_id.public_certificate().unwrap(),
                &device("Pixel", DeviceType::Phone),
                &[PairingUseCase::ClipboardSync],
            );
            async move {
                send_clipboard_sync_stream(
                    c1,
                    b"PC01",
                    &pc_ep,
                    &pc_id,
                    &pc_trust,
                    &phone_fp,
                    "copied from windows",
                )
                .await
                .unwrap();
            }
        });
        match handle_session(s1, &phone_id, &phone_trust, &cfg_on)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::ClipboardText {
                text, sender_name, ..
            } => {
                assert_eq!(sender_name, "WinPC");
                assert_eq!(text, "copied from windows");
            }
            other => panic!("expected ClipboardText, got {other:?}"),
        }
        sender_task.await.unwrap();

        // Disabled toggle -> rejected even for trusted sender.
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let phone_fp_2 = phone_id.key_id_hex();
        let sender_task_2 = tokio::spawn({
            let pc_id = IdentityManager::from_signing_key(pc_id.signing_key().clone());
            let pc_trust = TrustStore::in_memory();
            pc_trust.add_trusted(
                &phone_id.public_certificate().unwrap(),
                &device("Pixel", DeviceType::Phone),
                &[PairingUseCase::ClipboardSync],
            );
            async move {
                let err = send_clipboard_sync_stream(
                    c2,
                    b"PC02",
                    &endpoint("WinPC", DeviceType::Computer),
                    &pc_id,
                    &pc_trust,
                    &phone_fp_2,
                    "should not apply",
                )
                .await
                .unwrap_err();
                assert!(is_user_rejection(&err));
            }
        });
        assert!(handle_session(s2, &phone_id, &phone_trust, &cfg_off)
            .await
            .unwrap()
            .is_none());
        sender_task_2.await.unwrap();

        // Untrusted sender -> rejected by receiver.
        let (c3, s3) = tokio::io::duplex(64 * 1024);
        let stranger_id = IdentityManager::ephemeral();
        let stranger_task = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(c3, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"BAD1",
                    &endpoint("Stranger", DeviceType::Phone),
                    &stranger_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            let intro = build_remote_copy_introduction("spoofed", 404);
            outbound.send_transfer_setup_frame(&intro).await.unwrap();
            assert!(outbound.wait_for_transfer_response().await.is_err());
        });
        let empty_trust = TrustStore::in_memory();
        assert!(handle_session(s3, &phone_id, &empty_trust, &cfg_on)
            .await
            .unwrap()
            .is_none());
        stranger_task.await.unwrap();
    }

    #[tokio::test]
    async fn pin_verified_file_transfer_persists_trust_and_auto_accepts_next_send() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-file-xfer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src_file = src_dir.join("big.bin");
        // > 512 KiB so outbound exercises multi-chunk streaming + EOF.
        let payload: Vec<u8> = (0..(FILE_CHUNK_SIZE + 1234))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&src_file, &payload).unwrap();

        let phone_id = IdentityManager::ephemeral();
        let phone_fp = phone_id.key_id_hex();
        let pc_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        let (cfg, mut consent_rx) = test_config(PairingMode::Disabled, true, dst_dir.clone());

        // First transfer: untrusted -> prompt shown with PIN and allows_trust=true.
        let (c1, s1) = tokio::io::duplex(256 * 1024);
        let src_1 = src_file.clone();
        let sender_1 = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                send_files_stream(
                    c1,
                    b"FL01",
                    &endpoint("Pixel 9", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    &[src_1],
                )
                .await
                .unwrap()
            }
        });

        let approver = tokio::spawn(async move {
            let req = consent_rx.recv().await.expect("consent prompt received");
            assert_eq!(req.device_name, "Pixel 9");
            assert!(req.allows_trust);
            assert_eq!(req.pin_code.len(), 4);
            req.response_tx
                .send(ConsentDecision {
                    accept: true,
                    trust_device: true,
                })
                .unwrap();
            req.pin_code
        });

        let ev1 = handle_session(s1, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap();
        let shown_pin = approver.await.unwrap();
        let sender_pin = sender_1.await.unwrap();
        assert_eq!(shown_pin, sender_pin);
        assert!(pc_trust.find_trusted_key_hex(&phone_fp).is_some());

        match ev1 {
            IncomingEvent::FileTransferComplete {
                sender_name,
                saved_files,
            } => {
                assert_eq!(sender_name, "Pixel 9");
                assert_eq!(saved_files.len(), 1);
                assert_eq!(std::fs::read(&saved_files[0]).unwrap(), payload);
            }
            other => panic!("expected FileTransferComplete, got {other:?}"),
        }

        // Second transfer from same trusted peer: auto-accepted without prompting.
        let (c2, s2) = tokio::io::duplex(256 * 1024);
        let (cfg2, mut consent_rx2) = test_config(PairingMode::Disabled, true, dst_dir);
        let sender_2 = tokio::spawn(async move {
            send_files_stream(
                c2,
                b"FL02",
                &endpoint("Pixel 9", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                &[src_file],
            )
            .await
            .unwrap();
        });
        let ev2 = handle_session(s2, &pc_id, &pc_trust, &cfg2)
            .await
            .unwrap()
            .unwrap();
        sender_2.await.unwrap();
        assert!(consent_rx2.try_recv().is_err());
        match ev2 {
            IncomingEvent::FileTransferComplete { saved_files, .. } => {
                assert_eq!(saved_files.len(), 1);
                assert_eq!(saved_files[0].file_name().unwrap(), "big (1).bin");
                assert_eq!(std::fs::read(&saved_files[0]).unwrap(), payload);
            }
            other => panic!("expected FileTransferComplete, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connect_any_falls_back_to_reachable_loopback_listener() {
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { live_listener.accept().await.unwrap() });
        let (_stream, connected) = connect_any_with_addr(&[dead_addr, live_addr])
            .await
            .unwrap();
        assert_eq!(connected, live_addr);
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn inbound_text_url_and_wifi_transfers_work_with_consent() {
        let pc_id = IdentityManager::ephemeral();
        let phone_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        pc_trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &device("Pixel", DeviceType::Phone),
            &[],
        );
        let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());

        // Plain text.
        let (ct, st) = tokio::io::duplex(64 * 1024);
        let task_t = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                send_text_stream(
                    ct,
                    b"TX01",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    "hello text",
                )
                .await
                .unwrap();
            }
        });
        match handle_session(st, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::ClipboardText { text, .. } => assert_eq!(text, "hello text"),
            other => panic!("expected ClipboardText, got {other:?}"),
        }
        task_t.await.unwrap();

        // URL transfer.
        let (cu, su) = tokio::io::duplex(64 * 1024);
        let task_u = tokio::spawn({
            let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
            async move {
                let mut outbound = OutboundSession::new(cu, ReceiverAuthenticationPolicy::None);
                outbound
                    .connect(
                        b"UR01",
                        &endpoint("Pixel", DeviceType::Phone),
                        &phone_id,
                        &TrustStore::in_memory(),
                        None,
                    )
                    .await
                    .unwrap();
                let intro = SharingFrame {
                    version: Some(sharing_frame::Version::V1 as i32),
                    v1: Some(SharingV1Frame {
                        r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                        introduction: Some(IntroductionFrame {
                            text_metadata: vec![TextMetadata {
                                text_title: Some("Example".into()),
                                r#type: Some(text_metadata::Type::Url as i32),
                                payload_id: Some(11),
                                size: Some(19),
                                id: Some(1),
                                is_sensitive_text: Some(false),
                            }],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };
                outbound.send_transfer_setup_frame(&intro).await.unwrap();
                outbound.wait_for_transfer_response().await.unwrap();
                outbound
                    .send_bytes_payload(11, b"https://example.com")
                    .await
                    .unwrap();
            }
        });
        match handle_session(su, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::Url { url, .. } => assert_eq!(url, "https://example.com"),
            other => panic!("expected Url, got {other:?}"),
        }
        task_u.await.unwrap();

        // Wi-Fi credentials protobuf.
        let (cw, sw) = tokio::io::duplex(64 * 1024);
        let task_w = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(cw, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"WF01",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            let creds = WifiCredentials {
                password: Some("s3cr3t!".into()),
                hidden_ssid: Some(false),
            };
            let creds_bytes = encode_message(&creds).unwrap();
            let intro = SharingFrame {
                version: Some(sharing_frame::Version::V1 as i32),
                v1: Some(SharingV1Frame {
                    r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                    introduction: Some(IntroductionFrame {
                        wifi_credentials_metadata: vec![WifiCredentialsMetadata {
                            ssid: Some("HomeWiFi".into()),
                            security_type: None,
                            payload_id: Some(22),
                            id: Some(2),
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            outbound.send_transfer_setup_frame(&intro).await.unwrap();
            outbound.wait_for_transfer_response().await.unwrap();
            outbound.send_bytes_payload(22, &creds_bytes).await.unwrap();
        });
        match handle_session(sw, &pc_id, &pc_trust, &cfg)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::WifiCredentials { ssid, password, .. } => {
                assert_eq!(ssid, "HomeWiFi");
                assert_eq!(password, "s3cr3t!");
            }
            other => panic!("expected WifiCredentials, got {other:?}"),
        }
        task_w.await.unwrap();
    }
}
