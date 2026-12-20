//! Inbound and outbound `REMOTE_COPY` clipboard sync.

use std::net::SocketAddr;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::connection::{InboundSession, OutboundSession, ReceiverAuthenticationPolicy};
use crate::endpoint_info::EndpointInfo;
use crate::error::NearbyError;
use crate::identity::IdentityManager;
use crate::model::PairingUseCase;
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    introduction_frame::SharingUseCase, text_metadata, v1_frame as sharing_v1_frame,
    Frame as SharingFrame, IntroductionFrame, TextMetadata, V1Frame as SharingV1Frame,
};
use crate::trust::TrustStore;

use super::{
    connect_any_with_addr, peer_fingerprint_hex, reject_and_close, wait_for_bytes_payload,
    IncomingEvent,
};

pub(super) async fn handle_incoming_clipboard_sync<S: AsyncRead + AsyncWrite + Unpin>(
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
