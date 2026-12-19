//! Adapter layer bridging [`crate::nearby_connection`] to the coordinator in
//! `main.rs`, handling:
//!
//! * Inbound & outbound `PairingMetadata` QR pairing exchanges
//! * Inbound `MirroredNotificationMetadata` delivery (trust + grant enforced)
//! * Inbound & outbound `REMOTE_COPY` clipboard sync (trust + grant enforced)
//!
//! File/text/URL transfer handling and consent dialogs arrive in Step 6.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Result};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::crypto::{hex_encode, public_key_id};
use crate::endpoint_info::EndpointInfo;
use crate::error::NearbyError;
use crate::identity::IdentityManager;
use crate::model::{PairingUseCase, RemoteDeviceInfo};
use crate::nearby_connection::{
    InboundSession, OutboundSession, ReceiverAuthenticationPolicy, SessionEvent,
};
use crate::pairing::{self, PairingMode};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    introduction_frame::SharingUseCase, text_metadata, v1_frame as sharing_v1_frame,
    Frame as SharingFrame, IntroductionFrame, MirroredNotificationMetadata, PairingMetadata,
    PublicCertificate, TextMetadata, V1Frame as SharingV1Frame,
};
use crate::proto::secure_message::GenericPublicKey;
use crate::secure_message::encode_message;
use crate::trust::TrustStore;

/// Decoded events from an inbound Quick Share session.
#[allow(dead_code)] // FileTransfer is populated in Step 6.
#[derive(Debug)]
pub enum IncomingEvent {
    ClipboardText {
        text: String,
        sender_name: String,
    },
    Notification {
        metadata: MirroredNotificationMetadata,
        sender_name: String,
    },
    PairingQrReady {
        device_name: String,
        use_case: PairingUseCase,
        uri: String,
    },
    PairingConfirmed {
        device_name: String,
        fingerprint: String,
        use_case: PairingUseCase,
    },
    FileTransfer {
        filename: String,
        size: u64,
    },
}

/// Handles one inbound Quick Share TCP connection.
pub async fn handle_connection(
    stream: TcpStream,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
    pairing_mode: PairingMode,
) -> Result<Option<IncomingEvent>> {
    handle_session(stream, &identity, &trust_store, pairing_mode).await
}

/// Generic session handler used by both `TcpStream` connections and in-memory
/// duplex integration tests.
pub async fn handle_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    pairing_mode: PairingMode,
) -> Result<Option<IncomingEvent>> {
    let mut session = InboundSession::new(stream);
    let outcome = session.accept(identity, trust_store).await?;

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
        let _ = session
            .send_connection_response(SharingResponseStatus::Reject)
            .await;
        let _ = session.send_disconnection().await;
        return Ok(None);
    };

    // 1. Control transfers: QR pairing & mirrored notifications.
    if intro.mirrored_notification_metadata.is_some() || intro.pairing_metadata.is_some() {
        return handle_control_transfer(
            &mut session,
            identity,
            trust_store,
            pairing_mode,
            device_info,
            &device_name,
            intro,
        )
        .await;
    }

    // 2. Clipboard sync (`REMOTE_COPY` text payload).
    if let Some(text_meta) = intro.text_metadata.first() {
        let is_url = text_meta.r#type == Some(text_metadata::Type::Url as i32);
        let is_remote_copy = intro.use_case == Some(SharingUseCase::RemoteCopy as i32);
        if is_remote_copy && !is_url {
            return handle_incoming_clipboard_sync(
                &mut session,
                trust_store,
                &device_name,
                text_meta,
            )
            .await;
        }
        tracing::info!(
            "ignoring non-clipboard text/URL transfer from {device_name} (deferred to Step 6)"
        );
        let _ = session
            .send_connection_response(SharingResponseStatus::Reject)
            .await;
        let _ = session.send_disconnection().await;
        return Ok(None);
    }

    // 3. Files / Wi-Fi / unsupported types (deferred to Step 6).
    tracing::info!(
        "ignoring transfer from {device_name}: files={} wifi={} (deferred to Step 6)",
        intro.file_metadata.len(),
        intro.wifi_credentials_metadata.len(),
    );
    let _ = session
        .send_connection_response(SharingResponseStatus::UnsupportedAttachmentType)
        .await;
    let _ = session.send_disconnection().await;
    Ok(None)
}

async fn handle_control_transfer<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    pairing_mode: PairingMode,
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
                reject_and_close(session, SharingResponseStatus::Reject).await;
                return Ok(None);
            }
        }

        if !trust_store.confirm_pending_pairing_trust(&secret_id_hex, use_case, pin_hash) {
            tracing::warn!(
                "rejecting pairing confirmation from {device_name}: token mismatch or expired"
            );
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Ok(None);
        }

        if existing_trusted.is_some() {
            trust_store.grant_use_case(use_case, &secret_id_hex);
        } else {
            let mut trusted_device = device;
            trusted_device.is_quickdrop_peer = true;
            trusted_device.key_fingerprint = Some(secret_id_hex.clone());
            trust_store.add_trusted(&peer_cert, &trusted_device, &[use_case]);
        }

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
                "pairing setup request for {} from {device_name} rejected (run with `--pair` or `--pair {}` to approve)",
                use_case.raw_value(),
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

        let token = pairing::generate_token();
        let receiver_fp = identity.key_id_hex();
        let uri = pairing::qr_payload(&token, &receiver_fp, use_case);
        trust_store.register_pending_pairing_trust(&secret_id_hex, &token, use_case);

        session
            .send_connection_response(SharingResponseStatus::Accept)
            .await?;
        let _ = session.send_disconnection().await;
        return Ok(Some(IncomingEvent::PairingQrReady {
            device_name: device_name.to_string(),
            use_case,
            uri,
        }));
    }

    // Authenticated mirrored notification delivery.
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

    let peer_fp = peer_fingerprint_hex(session.peer_certificate());
    if !trust_store.has_use_case_grant(PairingUseCase::NotificationSync, peer_fp.as_deref()) {
        tracing::warn!(
            "rejecting mirrored notification from {device_name}: device lacks notification_sync grant"
        );
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::NotificationSyncNotTrusted.into());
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
    device_name: &str,
    text_meta: &TextMetadata,
) -> Result<Option<IncomingEvent>> {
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

    let payload_bytes = loop {
        match session.next_event().await? {
            SessionEvent::BytesPayload { id, data } if id == expected_payload_id => break data,
            SessionEvent::BytesPayload { id, .. } => {
                tracing::debug!(
                    "ignoring unexpected payload ID {id} (expected {expected_payload_id})"
                );
            }
            SessionEvent::Disconnected => {
                return Err(NearbyError::protocol(
                    "peer disconnected before sending clipboard payload",
                )
                .into());
            }
            SessionEvent::TransferSetup(_) | SessionEvent::FileChunk(_) => {}
        }
    };

    let _ = session.send_disconnection().await;
    let text = String::from_utf8(payload_bytes)
        .map_err(|_| NearbyError::protocol("incoming clipboard payload is not valid UTF-8"))?;

    Ok(Some(IncomingEvent::ClipboardText {
        text,
        sender_name: device_name.to_string(),
    }))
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

/// Connects over TCP and sends `text` as an authenticated `REMOTE_COPY`
/// clipboard transfer to a trusted peer.
pub async fn send_clipboard_sync(
    addr: SocketAddr,
    local_endpoint_id: &[u8],
    local_endpoint_info: &EndpointInfo,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    target_fingerprint: &str,
    text: &str,
) -> Result<()> {
    let stream = TcpStream::connect(addr).await?;
    send_clipboard_sync_stream(
        stream,
        local_endpoint_id,
        local_endpoint_info,
        identity,
        trust_store,
        target_fingerprint,
        text,
    )
    .await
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

/// Initiates an outbound `PairingMetadata` setup request over `stream`.
#[allow(dead_code)] // Used by outbound pairing tests and upcoming UI.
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

/// Sends an outbound `PairingMetadata` confirmation over `stream` after
/// scanning a receiver's pairing QR URI.
#[allow(dead_code)] // Used by outbound pairing tests and upcoming UI.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeviceType;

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

        // Step 1: phone sends pairing setup request; PC approves and emits QR URI.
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

        let event = handle_session(s1, &pc_id, &pc_trust, PairingMode::Any)
            .await
            .unwrap()
            .unwrap();
        phone_task_1.await.unwrap();

        let qr_uri = match event {
            IncomingEvent::PairingQrReady {
                device_name,
                use_case,
                uri,
            } => {
                assert_eq!(device_name, "My Pixel");
                assert_eq!(use_case, PairingUseCase::ClipboardSync);
                uri
            }
            other => panic!("expected PairingQrReady, got {other:?}"),
        };

        // Step 2: phone scans QR URI and sends confirmation with SHA-256(token).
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

        let event2 = handle_session(s2, &pc_id, &pc_trust, PairingMode::Any)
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
                assert_eq!(use_case, PairingUseCase::ClipboardSync);
                assert!(
                    pc_trust.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&fingerprint))
                );
            }
            other => panic!("expected PairingConfirmed, got {other:?}"),
        }
        phone_task_2.await.unwrap();
    }

    #[tokio::test]
    async fn pairing_setup_rejected_when_pairing_mode_disabled() {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();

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

        let res = handle_session(s, &pc_id, &pc_trust, PairingMode::Disabled)
            .await
            .unwrap();
        assert!(res.is_none());
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn mirrored_notification_enforces_trust_and_grant() {
        let phone_id = IdentityManager::ephemeral();
        let pc_id = IdentityManager::ephemeral();
        let phone_cert = phone_id.public_certificate().unwrap();
        let pc_trust = TrustStore::in_memory();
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
        let err = handle_session(s1, &pc_id, &pc_trust, PairingMode::Disabled)
            .await
            .unwrap_err();
        assert!(err
            .downcast_ref::<NearbyError>()
            .is_some_and(|e| matches!(e, NearbyError::NotificationSyncNotTrusted)));
        phone_task_1.await.unwrap();

        // 2. Trusted WITHOUT NotificationSync grant -> still rejected.
        pc_trust.add_trusted(
            &phone_cert,
            &device("Pixel", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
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
                assert!(outbound.wait_for_transfer_response().await.is_err());
            }
        });
        let err = handle_session(s2, &pc_id, &pc_trust, PairingMode::Disabled)
            .await
            .unwrap_err();
        assert!(err
            .downcast_ref::<NearbyError>()
            .is_some_and(|e| matches!(e, NearbyError::NotificationSyncNotTrusted)));
        phone_task_2.await.unwrap();

        // 3. Trusted WITH NotificationSync grant -> accepted and decoded.
        pc_trust.grant_use_case(PairingUseCase::NotificationSync, &phone_id.key_id_hex());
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
            outbound.wait_for_transfer_response().await.unwrap();
        });
        match handle_session(s3, &pc_id, &pc_trust, PairingMode::Disabled)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::Notification {
                metadata,
                sender_name,
            } => {
                assert_eq!(sender_name, "Pixel");
                assert_eq!(metadata.title.as_deref(), Some("Alice"));
                assert_eq!(metadata.body.as_deref(), Some("Ping"));
            }
            other => panic!("expected Notification, got {other:?}"),
        }
        phone_task_3.await.unwrap();
    }

    #[tokio::test]
    async fn two_way_clipboard_sync_requires_mutual_trust_and_grant() {
        let pc_id = IdentityManager::ephemeral();
        let phone_id = IdentityManager::ephemeral();
        let pc_trust = TrustStore::in_memory();
        let phone_trust = TrustStore::in_memory();

        // Mutual trust with ClipboardSync grant.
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

        match handle_session(s1, &phone_id, &phone_trust, PairingMode::Disabled)
            .await
            .unwrap()
            .unwrap()
        {
            IncomingEvent::ClipboardText { text, sender_name } => {
                assert_eq!(sender_name, "WinPC");
                assert_eq!(text, "copied from windows");
            }
            other => panic!("expected ClipboardText, got {other:?}"),
        }
        sender_task.await.unwrap();

        // Untrusted sender attempting REMOTE_COPY must be rejected by the receiver.
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let stranger_id = IdentityManager::ephemeral();
        let stranger_task = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(c2, ReceiverAuthenticationPolicy::None);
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

        let phone_trust_empty = TrustStore::in_memory();
        let res = handle_session(s2, &phone_id, &phone_trust_empty, PairingMode::Disabled)
            .await
            .unwrap();
        assert!(res.is_none());
        stranger_task.await.unwrap();
    }
}
