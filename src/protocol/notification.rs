//! Inbound `MirroredNotificationMetadata` delivery.

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::connection::InboundSession;
use crate::model::PairingUseCase;
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, MirroredNotificationMetadata,
};

use super::{reject_and_close, IncomingEvent};

/// Handles authenticated mirrored notification delivery.
///
/// Matches `InboundNearbyConnection.swift:667`: Swift requires `isAuthenticated`
/// and does NOT require a separate `NotificationSync` use-case grant on inbound
/// mirrored notifications, so peers trusted via PIN-verified transfer or clipboard
/// pairing still deliver notifications cleanly.
pub(super) async fn handle_mirrored_notification<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    notification_sync_enabled: bool,
    device_name: &str,
    mirrored: Option<MirroredNotificationMetadata>,
    has_pairing_meta: bool,
    pairing_use_case: Option<PairingUseCase>,
) -> Result<Option<IncomingEvent>> {
    let Some(metadata) = mirrored else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    };
    if has_pairing_meta && pairing_use_case != Some(PairingUseCase::NotificationSync) {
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
