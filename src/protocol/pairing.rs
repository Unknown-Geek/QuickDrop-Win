//! Inbound and outbound `PairingMetadata` QR pairing exchanges.

use std::net::SocketAddr;

use anyhow::{bail, Result};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::connection::{InboundSession, OutboundSession, ReceiverAuthenticationPolicy};
use crate::endpoint_info::EndpointInfo;
use crate::identity::IdentityManager;
use crate::model::{PairingUseCase, RemoteDeviceInfo};
use crate::pairing;
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    v1_frame as sharing_v1_frame, Frame as SharingFrame, IntroductionFrame, PairingMetadata,
    PublicCertificate, V1Frame as SharingV1Frame,
};
use crate::secure_message::encode_message;
use crate::trust::TrustStore;

use super::{
    connect_any_with_addr, reject_and_close, validate_peer_certificate_id, IncomingEvent,
    SessionConfig,
};

pub(super) async fn handle_pairing_confirmation<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device: RemoteDeviceInfo,
    device_name: &str,
    pairing_meta: Option<&PairingMetadata>,
    pairing_use_case: Option<PairingUseCase>,
) -> Result<Option<IncomingEvent>> {
    let (Some(peer_cert), Some(pmeta), Some(use_case)) = (
        session.peer_certificate().cloned(),
        pairing_meta,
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
    Ok(Some(IncomingEvent::PairingConfirmed {
        device_name: device_name.to_string(),
        fingerprint: secret_id_hex,
        use_case,
    }))
}

pub(super) async fn handle_pairing_setup<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    identity: &IdentityManager,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_name: &str,
    pairing_use_case: Option<PairingUseCase>,
) -> Result<Option<IncomingEvent>> {
    let Some(use_case) = pairing_use_case else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    };
    if !config.pairing_mode.allows(use_case) {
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
    Ok(Some(IncomingEvent::PairingQrReady {
        session_id,
        device_name: device_name.to_string(),
        fingerprint: secret_id_hex,
        pin_code,
        use_case,
        uri,
    }))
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
