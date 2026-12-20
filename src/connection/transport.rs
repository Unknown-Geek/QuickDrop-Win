//! Low-level Quick Share framing, `SecureMessage` encryption, keep-alive,
//! and disconnection transport layer.

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::error::{CancellationReason, NearbyError, Result};
use crate::frame::{read_frame, write_frame};
use crate::proto::nearby_connections::{
    offline_frame,
    payload_transfer_frame::{
        payload_chunk::Flags as ChunkFlags, payload_header::PayloadType, PacketType, PayloadChunk,
        PayloadHeader,
    },
    v1_frame, DisconnectionFrame, KeepAliveFrame, OfflineFrame, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    frame as sharing_frame, v1_frame as sharing_v1_frame, Frame as SharingFrame,
    V1Frame as SharingV1Frame,
};
use crate::secure_message::{encode_message, SecureChannel};
use crate::ukey2::{build_alert, SessionKeys};

use super::payload::PayloadAssembler;
use super::SessionEvent;

/// Interval between outbound `KEEP_ALIVE` pings while encrypted.
pub const ACK_INTERVAL: Duration = Duration::from_secs(5);
/// Inactivity timeout matching `NearbyConnection.ackTimeoutInterval`.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Shorter per-frame timeout applied while the UKEY2/paired-key handshake is
/// in progress so a stalled or slow-loris peer cannot hold a connection slot
/// for the full inactivity timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Low-level Quick Share connection framing + encryption layer.
pub struct NearbyTransport<S> {
    stream: S,
    secure: Option<SecureChannel>,
    auth_key: Option<[u8; 32]>,
    pin_code: Option<String>,
    payloads: PayloadAssembler,
    last_keep_alive_sent: Instant,
    closed: bool,
    read_timeout: Duration,
}

impl<S: AsyncRead + AsyncWrite + Unpin> NearbyTransport<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            secure: None,
            auth_key: None,
            pin_code: None,
            payloads: PayloadAssembler::new(),
            last_keep_alive_sent: Instant::now(),
            closed: false,
            read_timeout: ACK_TIMEOUT,
        }
    }

    pub fn set_read_timeout(&mut self, duration: Duration) {
        self.read_timeout = duration;
    }

    pub fn encryption_done(&self) -> bool {
        self.secure.is_some()
    }

    pub fn auth_key(&self) -> Option<&[u8; 32]> {
        self.auth_key.as_ref()
    }

    pub fn pin_code(&self) -> Option<&str> {
        self.pin_code.as_deref()
    }

    pub fn install_session_keys(&mut self, keys: SessionKeys) {
        self.auth_key = Some(keys.auth_key);
        self.pin_code = Some(keys.pin_code.clone());
        self.secure = Some(SecureChannel::new(&keys));
        self.last_keep_alive_sent = Instant::now();
    }

    pub async fn read_raw_frame(&mut self) -> Result<Vec<u8>> {
        if self.closed {
            return Err(NearbyError::Canceled(CancellationReason::UserCanceled));
        }
        let frame = timeout(self.read_timeout, read_frame(&mut self.stream))
            .await
            .map_err(|_| NearbyError::Canceled(CancellationReason::TimedOut))??;
        self.maybe_send_keep_alive().await;
        Ok(frame)
    }

    pub async fn send_raw_frame(&mut self, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        write_frame(&mut self.stream, payload).await
    }

    pub async fn send_offline_frame(&mut self, frame: &OfflineFrame) -> Result<()> {
        let bytes = encode_message(frame)?;
        if let Some(secure) = self.secure.as_mut() {
            let encrypted = secure.encrypt_frame_bytes(&bytes)?;
            self.send_raw_frame(&encrypted).await
        } else {
            self.send_raw_frame(&bytes).await
        }
    }

    pub async fn send_bytes_payload(&mut self, id: i64, data: &[u8]) -> Result<()> {
        let total_size = data.len() as i64;
        let data_frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(id),
                        r#type: Some(PayloadType::Bytes as i32),
                        total_size: Some(total_size),
                        is_sensitive: Some(false),
                        ..Default::default()
                    }),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(0),
                        offset: Some(0),
                        body: Some(data.to_vec()),
                        index: None,
                    }),
                    control_message: None,
                }),
                ..Default::default()
            }),
        };
        self.send_offline_frame(&data_frame).await?;

        let last_chunk_frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(id),
                        r#type: Some(PayloadType::Bytes as i32),
                        total_size: Some(total_size),
                        is_sensitive: Some(false),
                        ..Default::default()
                    }),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(ChunkFlags::LastChunk as i32),
                        offset: Some(total_size),
                        body: None,
                        index: None,
                    }),
                    control_message: None,
                }),
                ..Default::default()
            }),
        };
        self.send_offline_frame(&last_chunk_frame).await
    }

    pub async fn send_transfer_setup_frame(&mut self, frame: &SharingFrame) -> Result<()> {
        let bytes = encode_message(frame)?;
        let id: i64 = rand::random();
        self.send_bytes_payload(id, &bytes).await
    }

    pub async fn send_keep_alive(&mut self, ack: bool) -> Result<()> {
        let frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::KeepAlive as i32),
                keep_alive: Some(KeepAliveFrame {
                    ack: Some(ack),
                    seq_num: None,
                }),
                ..Default::default()
            }),
        };
        self.send_offline_frame(&frame).await?;
        self.last_keep_alive_sent = Instant::now();
        Ok(())
    }

    pub async fn send_ukey2_alert(
        &mut self,
        alert_type: crate::proto::ukey::ukey2_alert::AlertType,
    ) {
        let bytes = build_alert(alert_type);
        if let Err(e) = self.send_raw_frame(&bytes).await {
            tracing::debug!("failed to send UKEY2 alert {alert_type:?}: {e}");
        }
        self.closed = true;
    }

    pub async fn send_disconnection(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::Disconnection as i32),
                disconnection: Some(DisconnectionFrame::default()),
                ..Default::default()
            }),
        };
        let result = self.send_offline_frame(&frame).await;
        self.closed = true;
        result
    }

    pub async fn send_cancel(&mut self) -> Result<()> {
        if self.encryption_done() {
            let cancel = SharingFrame {
                version: Some(sharing_frame::Version::V1 as i32),
                v1: Some(SharingV1Frame {
                    r#type: Some(sharing_v1_frame::FrameType::Cancel as i32),
                    ..Default::default()
                }),
            };
            let _ = self.send_transfer_setup_frame(&cancel).await;
        }
        self.send_disconnection().await
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    async fn maybe_send_keep_alive(&mut self) {
        if self.encryption_done() && self.last_keep_alive_sent.elapsed() > ACK_INTERVAL {
            if let Err(e) = self.send_keep_alive(false).await {
                tracing::debug!("failed to send periodic keep-alive: {e}");
            }
        }
    }

    /// Reads and decrypts the next `OfflineFrame`, handling `KeepAlive`,
    /// `Disconnection`, `BandwidthUpgradeRetry`, `CONTROL`, `PAYLOAD_ACK`,
    /// and reassembling `BYTES` payloads.
    #[doc(hidden)]
    pub async fn next_decrypted_event(&mut self) -> Result<Option<SessionEvent>> {
        let raw = self.read_raw_frame().await?;
        let Some(secure) = self.secure.as_mut() else {
            return Err(NearbyError::protocol("secure channel not initialized"));
        };
        let maybe_offline = match secure.decrypt_frame(&raw) {
            Ok(frame) => frame,
            Err(NearbyError::Protocol(msg)) if msg.starts_with("invalid SecureMessage") => {
                // Matches InboundNearbyConnection.swift: a non-SecureMessage
                // frame after encryption usually indicates a packet filter.
                return Err(NearbyError::PacketFilter);
            }
            Err(e) => return Err(e),
        };
        let Some(offline) = maybe_offline else {
            // Duplicate or stale sequence number; silently ignored.
            return Ok(None);
        };
        self.dispatch_offline_frame(offline).await
    }

    async fn dispatch_offline_frame(
        &mut self,
        offline: OfflineFrame,
    ) -> Result<Option<SessionEvent>> {
        let Some(v1) = offline.v1 else {
            return Ok(None);
        };
        let Some(frame_type) = v1.r#type else {
            return Ok(None);
        };
        match v1_frame::FrameType::try_from(frame_type) {
            Ok(v1_frame::FrameType::PayloadTransfer) => {
                let transfer = v1
                    .payload_transfer
                    .ok_or(NearbyError::RequiredFieldMissing(
                        "offlineFrame.v1.payloadTransfer",
                    ))?;
                self.payloads.handle_transfer(transfer)
            }
            Ok(v1_frame::FrameType::KeepAlive) => {
                let should_ack = v1.keep_alive.and_then(|k| k.ack) != Some(true);
                if should_ack {
                    self.send_keep_alive(true).await?;
                }
                Ok(None)
            }
            Ok(v1_frame::FrameType::Disconnection) => {
                self.closed = true;
                Ok(Some(SessionEvent::Disconnected))
            }
            Ok(v1_frame::FrameType::BandwidthUpgradeRetry) => {
                // Wi-Fi LAN only; ignore requests to switch mediums.
                Ok(None)
            }
            _ => {
                tracing::debug!("unhandled encrypted offline frame type: {frame_type}");
                Ok(None)
            }
        }
    }
}
