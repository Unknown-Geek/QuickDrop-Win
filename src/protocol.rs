//! Adapter layer for QuickDrop / Quick Share wire traffic.
//!
//! This module is the seam where the real protocol from `leonboe1/QuickDrop`
//! plugs in:
//!
//! 1. UKEY2 handshake (`Ukey2` / `OfflineFrame` protobufs)
//! 2. Connection framing (length-prefixed Nearby Connections frames)
//! 3. QuickDrop v3.0 notification sync packets
//! 4. QuickDrop v4.0 automatic clipboard sync packets
//!
//! Until those are ported, frames are read, logged and dropped so the daemon
//! can be exercised end-to-end without acting on unverified data.

use anyhow::Result;
use tokio::net::TcpStream;

use crate::frame::{read_frame, write_frame};

/// Decoded events from a peer. The variants are constructed by the protocol
/// decoder ported in TODO(step 3); until then only the coordinator matches on
/// them, so allow the expected dead-code warning.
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

/// Handles one inbound connection.
///
/// TODO(step 2): port the UKEY2 handshake, `OfflineFrame` protobufs and the
/// trusted-device auto-accept logic from `leonboe1/QuickDrop/NearbyShare`.
/// TODO(step 3): decode QuickDrop v3.0 notification and v4.0 clipboard
/// payloads into [`IncomingEvent`] variants.
pub async fn handle_connection(mut stream: TcpStream) -> Result<Option<IncomingEvent>> {
    let remote = stream.peer_addr().ok();
    let raw = read_frame(&mut stream).await?;
    tracing::info!("received {} byte frame from {:?}", raw.len(), remote);
    tracing::debug!("raw frame: {:02x?}", raw);
    Ok(None)
}

/// Encodes and sends outbound clipboard text.
///
/// TODO(step 3): wrap `text` in QuickDrop's exact clipboard-sync packet
/// instead of sending the raw bytes.
pub async fn send_clipboard_text(addr: std::net::SocketAddr, text: &str) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    write_frame(&mut stream, text.as_bytes()).await?;
    Ok(())
}
