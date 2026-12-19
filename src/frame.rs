//! Length-prefixed Quick Share connection framing.
//!
//! Matches `NearbyConnection.swift`: a 4-byte big-endian length followed by
//! the payload, with a hard limit of `5 * 1024 * 1024` bytes (a frame of
//! exactly that length is rejected).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{NearbyError, Result};

pub const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| NearbyError::InputOutput(format!("failed to read frame header: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len >= MAX_FRAME_LEN {
        return Err(NearbyError::protocol("Unexpected packet length"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| NearbyError::InputOutput(format!("failed to read frame body: {e}")))?;
    Ok(payload)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() >= MAX_FRAME_LEN {
        return Err(NearbyError::protocol("frame payload too large"));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len)
        .await
        .map_err(|e| NearbyError::InputOutput(format!("failed to write frame header: {e}")))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| NearbyError::InputOutput(format!("failed to write frame body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| NearbyError::InputOutput(format!("failed to flush frame: {e}")))?;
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
    async fn empty_frame_is_valid() {
        let (mut client, mut server) = tokio::io::duplex(64);
        write_frame(&mut client, &[]).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(read_frame(&mut server).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejects_frame_at_limit() {
        let (mut client, mut server) = tokio::io::duplex(16);
        let len = (MAX_FRAME_LEN as u32).to_be_bytes();
        client.write_all(&len).await.unwrap();
        let err = read_frame(&mut server).await.unwrap_err();
        assert!(matches!(err, NearbyError::Protocol(_)));
    }

    #[tokio::test]
    async fn rejects_oversized_write() {
        let (mut client, _server) = tokio::io::duplex(16);
        let payload = vec![0u8; MAX_FRAME_LEN];
        assert!(write_frame(&mut client, &payload).await.is_err());
    }
}
