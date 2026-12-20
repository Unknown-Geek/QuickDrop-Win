//! Outbound file and plain text transfers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::connection::{OutboundSession, ReceiverAuthenticationPolicy};
use crate::endpoint_info::EndpointInfo;
use crate::identity::IdentityManager;
use crate::proto::nearby_connections::{
    offline_frame,
    payload_transfer_frame::{
        payload_chunk::Flags as ChunkFlags, payload_header::PayloadType, PacketType, PayloadChunk,
        PayloadHeader,
    },
    v1_frame, OfflineFrame, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    frame as sharing_frame, text_metadata, v1_frame as sharing_v1_frame,
    FileMetadata as ProtoFileMetadata, Frame as SharingFrame, IntroductionFrame, TextMetadata,
    V1Frame as SharingV1Frame,
};
use crate::transfer::{self, FILE_CHUNK_SIZE};
use crate::trust::TrustStore;

use super::connect_any_with_addr;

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
        file: tokio::fs::File,
        name: String,
        size: i64,
        payload_id: i64,
    }

    let mut entries = Vec::with_capacity(paths.len());
    let mut file_metadata = Vec::with_capacity(paths.len());
    for path in paths {
        let file = tokio::fs::File::open(path).await?;
        let meta = file.metadata().await?;
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        let raw_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let name = transfer::sanitize_filename(raw_name);
        let size = i64::try_from(meta.len())
            .map_err(|_| anyhow::anyhow!("{} is too large to send", path.display()))?;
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
            file,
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
    tracing::info!("connected to receiver for file transfer");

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
        let OutgoingEntry {
            mut file,
            name,
            size,
            payload_id,
        } = entry;
        let mut offset: i64 = 0;
        loop {
            let remaining = size.saturating_sub(offset);
            if remaining == 0 {
                // Check for growth beyond the announced size before sending EOF.
                let mut probe = [0u8; 1];
                if file.read(&mut probe).await? > 0 {
                    bail!("file {name} grew while it was being sent");
                }
                break;
            }
            let read_len = (remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..read_len]).await?;
            if n == 0 {
                bail!(
                    "file {name} shrank while it was being sent (expected {size} bytes, read {offset})"
                );
            }
            let frame = OfflineFrame {
                version: Some(offline_frame::Version::V1 as i32),
                v1: Some(V1Frame {
                    r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(PayloadHeader {
                            id: Some(payload_id),
                            r#type: Some(PayloadType::File as i32),
                            total_size: Some(size),
                            is_sensitive: Some(false),
                            file_name: Some(name.clone()),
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
        if offset != size {
            bail!(
                "file {name} changed size while it was being sent (expected {size} bytes, sent {offset})"
            );
        }

        // Send EOF chunk matching OutboundNearbyConnection.swift:661-675.
        let eof = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(payload_id),
                        r#type: Some(PayloadType::File as i32),
                        total_size: Some(size),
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
    tracing::info!("connected to receiver for text transfer");
    let pin = outbound.pin_code().unwrap_or("?").to_string();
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
