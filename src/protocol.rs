//! Adapter layer bridging [`crate::nearby_connection`] to the coordinator in
//! `main.rs`.
//!
//! Inbound connections now run the full Quick Share session handshake
//! (`ConnectionRequest`, UKEY2, `ConnectionResponse`, `PairedKeyEncryption`,
//! `PairedKeyResult`, and encrypted `PayloadTransfer` framing). Transfer
//! consent, file saving, notification mirroring, and trust-gated clipboard
//! sync will be wired in subsequent steps.

use std::sync::Arc;

use anyhow::Result;
use tokio::net::TcpStream;

use crate::identity::IdentityManager;
use crate::nearby_connection::InboundSession;
use crate::trust::TrustStore;

/// Decoded events from a peer. Variants are populated as Steps 5–6 wire file
/// transfer, notification mirroring, and clipboard sync on top of the
/// encrypted session layer.
#[allow(dead_code)]
#[derive(Debug)]
pub enum IncomingEvent {
    ClipboardText(String),
    Notification {
        app_name: String,
        title: String,
        body: String,
    },
    FileTransfer {
        filename: String,
        size: u64,
    },
}

/// Handles one inbound Quick Share TCP connection through the encrypted
/// handshake and logs the incoming `Introduction` metadata.
pub async fn handle_connection(
    stream: TcpStream,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
) -> Result<Option<IncomingEvent>> {
    let remote = stream.peer_addr().ok();
    let mut session = InboundSession::new(stream);
    let outcome = session.accept(&identity, &trust_store).await?;

    let device_name = session
        .remote_device_info()
        .map(|d| d.display_name().to_string())
        .unwrap_or_else(|| "Unknown".to_string());
    tracing::info!(
        "session established with {device_name} ({remote:?}) | pin={} | authenticated={} | quickdrop_peer={} | receiver_auth_accepted={}",
        session.pin_code().unwrap_or("?"),
        session.is_authenticated(),
        session.is_quickdrop_peer(),
        session.receiver_authentication_accepted(),
    );

    let intro_frame = match outcome.pending_setup_frame {
        Some(frame) => frame,
        None => session.next_introduction().await?,
    };

    if let Some(intro) = intro_frame.v1.and_then(|v1| v1.introduction) {
        tracing::info!(
            "received encrypted Introduction from {device_name}: files={} texts={} wifi={} notification={} pairing={} use_case={:?}",
            intro.file_metadata.len(),
            intro.text_metadata.len(),
            intro.wifi_credentials_metadata.len(),
            intro.mirrored_notification_metadata.is_some(),
            intro.pairing_metadata.is_some(),
            intro.use_case,
        );
    }

    // Steps 5–6 will wire consent, file saving, notification sync, and
    // trust-gated clipboard sync here before accepting transfers.
    let _ = session.send_disconnection().await;
    Ok(None)
}

/// Outbound clipboard push placeholder.
///
/// The old raw-UTF-8 TCP stub has been removed now that encrypted framing is
/// active. Trust-gated `REMOTE_COPY` outbound sync will be wired after
/// `EndpointInfo` + mDNS capability discovery (Step 4) and transfer dispatch.
pub async fn send_clipboard_text(addr: std::net::SocketAddr, text: &str) -> Result<()> {
    tracing::debug!(
        "skipping unconfigured outbound clipboard sync ({} bytes) to {addr}",
        text.len()
    );
    Ok(())
}
