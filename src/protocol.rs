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

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Upper bound for a single frame, to avoid unbounded allocations from a
/// hostile or desynchronized peer.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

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

/// Reads a length-prefixed Nearby Connections frame
/// (4-byte big-endian length + payload).
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        bail!("frame too large: {len} bytes (limit {MAX_FRAME_LEN})");
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Writes a length-prefixed frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_LEN {
        bail!("refusing to send oversized frame: {} bytes", payload.len());
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn frame_round_trip() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let payload = b"hello quickdrop";

        write_frame(&mut client, payload).await.unwrap();
        client.shutdown().await.unwrap();

        let decoded = read_frame(&mut server).await.unwrap();
        assert_eq!(decoded, payload.as_slice());
    }

    #[tokio::test]
    async fn rejects_oversized_frame_header() {
        let (mut client, mut server) = tokio::io::duplex(16);
        let len = (MAX_FRAME_LEN as u32 + 1).to_be_bytes();
        client.write_all(&len).await.unwrap();

        let err = read_frame(&mut server).await.unwrap_err();
        assert!(err.to_string().contains("frame too large"));
    }
}
