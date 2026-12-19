#![allow(dead_code)] // Outbound/file-chunk/QR helpers are wired into discovery and UI in Steps 4+.

//! Nearby Connections session handshake and encrypted transport.
//!
//! Mirrors `NearbyConnection.swift`, `InboundNearbyConnection.swift`, and
//! `OutboundNearbyConnection.swift` from `leonboe1/QuickDrop`:
//!
//! * Plaintext phase: `ConnectionRequest`, UKEY2 (`CLIENT_INIT` ->
//!   `SERVER_INIT` -> `CLIENT_FINISH`), `ConnectionResponse` (with plaintext
//!   `KeepAlive` allowed during handshake).
//! * Encrypted phase (`SecureMessage` over `DeviceToDeviceMessage`):
//!   `PairedKeyEncryption`, `PairedKeyResult`, `KeepAlive`, `Disconnection`,
//!   `BandwidthUpgradeRetry` (ignored), and `PayloadTransfer` (`BYTES` setup
//!   and data payloads plus `FILE` chunk forwarding).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::crypto::{hex_encode, parse_public_key_bytes, public_key_id, verify_der};
use crate::endpoint_info::EndpointInfo;
use crate::error::{CancellationReason, NearbyError, Result};
use crate::frame::{read_frame, write_frame, MAX_FRAME_LEN};
use crate::identity::IdentityManager;
use crate::model::{DeviceType, RemoteDeviceInfo};
use crate::proto::nearby_connections::{
    connection_request_frame::Medium,
    connection_response_frame::ResponseStatus,
    offline_frame, os_info,
    payload_transfer_frame::{
        control_message::EventType as ControlEventType, payload_chunk::Flags as ChunkFlags,
        payload_header::PayloadType, PacketType, PayloadChunk, PayloadHeader,
    },
    v1_frame, ConnectionRequestFrame, ConnectionResponseFrame, DisconnectionFrame, KeepAliveFrame,
    OfflineFrame, OsInfo, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    paired_key_result_frame::Status as PairedKeyStatus, v1_frame as sharing_v1_frame,
    CertificateInfoFrame, Frame as SharingFrame, PairedKeyEncryptionFrame, PairedKeyResultFrame,
    PublicCertificate, V1Frame as SharingV1Frame,
};
use crate::proto::secure_message::GenericPublicKey;
use crate::secure_message::{encode_message, SecureChannel};
use crate::trust::TrustStore;
use crate::ukey2::{build_alert, ClientHandshake, ServerHandshake, SessionKeys};

/// Interval between outbound `KEEP_ALIVE` pings while encrypted.
pub const ACK_INTERVAL: Duration = Duration::from_secs(5);
/// Inactivity timeout matching `NearbyConnection.ackTimeoutInterval`.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum concurrent in-flight `BYTES` payload buffers per connection.
const MAX_PENDING_BYTES_PAYLOADS: usize = 16;

/// Policy governing how an outbound connection authenticates the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverAuthenticationPolicy {
    None,
    TrustedReceiver { fingerprint: String },
    BootstrapReceiverTrust { fingerprint: String },
}

impl ReceiverAuthenticationPolicy {
    fn expected_fingerprint(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::TrustedReceiver { fingerprint }
            | Self::BootstrapReceiverTrust { fingerprint } => {
                let normalized = fingerprint.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    None
                } else {
                    Some(normalized)
                }
            }
        }
    }

    fn allows_trust_bootstrap(&self) -> bool {
        matches!(self, Self::BootstrapReceiverTrust { .. })
    }

    fn requires_auth(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Metadata emitted when an outbound `BootstrapReceiverTrust` handshake
/// verifies a receiver that is not yet pinned in [`TrustStore`].
#[derive(Debug, Clone)]
pub struct PendingReceiverTrust {
    pub certificate_data: Vec<u8>,
    pub device: RemoteDeviceInfo,
    pub fingerprint: String,
}

/// Event yielded by an encrypted session after handshake completion.
#[derive(Debug)]
pub enum SessionEvent {
    /// A decoded `sharing.nearby.Frame` carried inside a `BYTES` payload.
    TransferSetup(Box<SharingFrame>),
    /// A raw `BYTES` payload (e.g., text/URL/Wi-Fi payload after `Introduction`).
    BytesPayload { id: i64, data: Vec<u8> },
    /// A `FILE` `PayloadTransferFrame` chunk (handled by the file receiver).
    FileChunk(PayloadTransferFrame),
    /// Peer sent `DISCONNECTION` or closed the stream cleanly.
    Disconnected,
}

/// Result returned when an inbound handshake reaches the introduction phase.
#[derive(Debug)]
pub struct InboundHandshakeOutcome {
    /// Present when a legacy peer sent `Introduction` before finishing the
    /// `PairedKeyEncryption` / `PairedKeyResult` exchange.
    pub pending_setup_frame: Option<SharingFrame>,
}

/// Result returned when an outbound handshake finishes paired-key exchange.
#[derive(Debug)]
pub struct OutboundHandshakeOutcome {
    /// Populated for `BootstrapReceiverTrust` when the receiver's certificate
    /// was valid but not yet stored in [`TrustStore`].
    pub pending_receiver_trust: Option<PendingReceiverTrust>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundState {
    Initial,
    ReceivedConnectionRequest,
    SentUkeyServerInit,
    ReceivedUkeyClientFinish,
    SentConnectionResponse,
    SentPairedKeyResult,
    ReceivedPairedKeyResult,
    Ready,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundState {
    Initial,
    SentUkeyClientInit,
    SentUkeyClientFinish,
    SentPairedKeyEncryption,
    SentPairedKeyResult,
    Ready,
    Disconnected,
}

/// Low-level Quick Share connection framing + encryption layer.
pub struct NearbyTransport<S> {
    stream: S,
    secure: Option<SecureChannel>,
    auth_key: Option<[u8; 32]>,
    pin_code: Option<String>,
    payload_buffers: HashMap<i64, Vec<u8>>,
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
            payload_buffers: HashMap::new(),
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
    async fn next_decrypted_event(&mut self) -> Result<Option<SessionEvent>> {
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
                self.handle_payload_transfer(transfer)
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

    fn handle_payload_transfer(
        &mut self,
        transfer: PayloadTransferFrame,
    ) -> Result<Option<SessionEvent>> {
        let header = transfer
            .payload_header
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("payloadHeader"))?;
        let (Some(raw_type), Some(payload_id)) = (header.r#type, header.id) else {
            return Err(NearbyError::RequiredFieldMissing("payloadHeader.type|id"));
        };

        if let Some(chunk) = transfer.payload_chunk.as_ref() {
            let (Some(offset), Some(flags)) = (chunk.offset, chunk.flags) else {
                return Err(NearbyError::RequiredFieldMissing(
                    "payloadChunk.offset|flags",
                ));
            };

            match PayloadType::try_from(raw_type) {
                Ok(PayloadType::Bytes) => {
                    let total_size = header.total_size.unwrap_or(0);
                    if total_size < 0 || total_size as usize > MAX_FRAME_LEN {
                        self.payload_buffers.remove(&payload_id);
                        return Err(NearbyError::protocol(format!(
                            "Payload too large ({total_size} bytes)"
                        )));
                    }
                    if !self.payload_buffers.contains_key(&payload_id)
                        && self.payload_buffers.len() >= MAX_PENDING_BYTES_PAYLOADS
                    {
                        return Err(NearbyError::protocol("too many concurrent byte payloads"));
                    }
                    let buffer = self
                        .payload_buffers
                        .entry(payload_id)
                        .or_insert_with(|| Vec::with_capacity(total_size as usize));
                    if offset < 0 || offset as usize != buffer.len() {
                        let expected = buffer.len();
                        self.payload_buffers.remove(&payload_id);
                        return Err(NearbyError::protocol(format!(
                            "Unexpected chunk offset {offset}, expected {expected}"
                        )));
                    }
                    if let Some(body) = chunk.body.as_deref() {
                        let new_len = buffer.len().checked_add(body.len());
                        if new_len.is_none_or(|len| len > MAX_FRAME_LEN) {
                            self.payload_buffers.remove(&payload_id);
                            return Err(NearbyError::protocol("Payload exceeds frame limit"));
                        }
                        buffer.extend_from_slice(body);
                    }
                    if (flags & ChunkFlags::LastChunk as i32) != 0 {
                        let data = self.payload_buffers.remove(&payload_id).unwrap_or_default();
                        return Ok(Some(SessionEvent::BytesPayload {
                            id: payload_id,
                            data,
                        }));
                    }
                    Ok(None)
                }
                Ok(PayloadType::File) => Ok(Some(SessionEvent::FileChunk(transfer))),
                _ => Ok(None),
            }
        } else if transfer.control_message.is_some()
            || transfer.packet_type == Some(PacketType::Control as i32)
        {
            let event = transfer
                .control_message
                .and_then(|c| c.event)
                .and_then(|e| ControlEventType::try_from(e).ok())
                .unwrap_or(ControlEventType::UnknownEventType);
            match event {
                ControlEventType::PayloadCanceled => {
                    Err(NearbyError::Canceled(CancellationReason::UserCanceled))
                }
                ControlEventType::PayloadError => {
                    Err(NearbyError::protocol("Peer reported payload error"))
                }
                ControlEventType::PayloadReceivedAck | ControlEventType::UnknownEventType => {
                    Ok(None)
                }
            }
        } else if transfer.packet_type == Some(PacketType::PayloadAck as i32) {
            Ok(None)
        } else {
            Err(NearbyError::RequiredFieldMissing(
                "payloadChunk.offset|flags",
            ))
        }
    }
}

/// Inbound (server-side) Nearby Connections session, mirroring
/// `InboundNearbyConnection.swift`.
pub struct InboundSession<S> {
    transport: NearbyTransport<S>,
    state: InboundState,
    remote_device_info: Option<RemoteDeviceInfo>,
    is_authenticated: bool,
    is_quickdrop_peer: bool,
    receiver_authentication_accepted: bool,
    peer_certificate: Option<PublicCertificate>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> InboundSession<S> {
    pub fn new(stream: S) -> Self {
        Self {
            transport: NearbyTransport::new(stream),
            state: InboundState::Initial,
            remote_device_info: None,
            is_authenticated: false,
            is_quickdrop_peer: false,
            receiver_authentication_accepted: false,
            peer_certificate: None,
        }
    }

    pub fn state(&self) -> InboundState {
        self.state
    }

    pub fn remote_device_info(&self) -> Option<&RemoteDeviceInfo> {
        self.remote_device_info.as_ref()
    }

    pub fn pin_code(&self) -> Option<&str> {
        self.transport.pin_code()
    }

    pub fn auth_key(&self) -> Option<&[u8; 32]> {
        self.transport.auth_key()
    }

    pub fn is_authenticated(&self) -> bool {
        self.is_authenticated
    }

    pub fn is_quickdrop_peer(&self) -> bool {
        self.is_quickdrop_peer
    }

    pub fn receiver_authentication_accepted(&self) -> bool {
        self.receiver_authentication_accepted
    }

    pub fn peer_certificate(&self) -> Option<&PublicCertificate> {
        self.peer_certificate.as_ref()
    }

    pub fn transport_mut(&mut self) -> &mut NearbyTransport<S> {
        &mut self.transport
    }

    /// Runs the full inbound handshake:
    /// `ConnectionRequest` -> UKEY2 -> `ConnectionResponse` ->
    /// `PairedKeyEncryption` -> `PairedKeyResult`.
    pub async fn accept(
        &mut self,
        identity: &IdentityManager,
        trust_store: &TrustStore,
    ) -> Result<InboundHandshakeOutcome> {
        // 1. Plaintext ConnectionRequest
        let req_raw = self.transport.read_raw_frame().await?;
        let req_frame = OfflineFrame::decode(req_raw.as_slice())
            .map_err(|e| NearbyError::protocol(format!("invalid ConnectionRequest: {e}")))?;
        self.process_connection_request(&req_frame)?;

        // 2. Plaintext UKEY2 CLIENT_INIT -> SERVER_INIT
        let client_init_raw = self.read_handshake_frame().await?;
        let (server_hs, server_init_raw) =
            match ServerHandshake::process_client_init(&client_init_raw) {
                Ok(pair) => pair,
                Err(alert) => {
                    tracing::debug!(
                        "rejecting UKEY2 CLIENT_INIT ({:?}): {}",
                        alert.alert_type,
                        alert.message
                    );
                    self.transport.send_ukey2_alert(alert.alert_type).await;
                    self.state = InboundState::Disconnected;
                    return Err(NearbyError::Ukey2);
                }
            };
        self.transport.send_raw_frame(&server_init_raw).await?;
        self.state = InboundState::SentUkeyServerInit;

        // 3. Plaintext UKEY2 CLIENT_FINISH
        let client_finish_raw = self.read_handshake_frame().await?;
        let keys = match server_hs.process_client_finish(&client_finish_raw) {
            Ok(keys) => keys,
            Err(alert) => {
                // Swift logs and throws NearbyError.ukey2 without sending an
                // alert on CLIENT_FINISH failure.
                tracing::debug!(
                    "rejecting UKEY2 CLIENT_FINISH ({:?}): {}",
                    alert.alert_type,
                    alert.message
                );
                self.state = InboundState::Disconnected;
                return Err(NearbyError::Ukey2);
            }
        };
        self.state = InboundState::ReceivedUkeyClientFinish;

        // 4. Plaintext ConnectionResponse exchange, then enable encryption and
        //    send our PairedKeyEncryption frame. Keep `self.transport` in
        //    plaintext mode until ConnectionResponse finishes so any
        //    interleaved KeepAlive frames stay plaintext.
        loop {
            let raw = self.read_handshake_frame().await?;
            let frame = OfflineFrame::decode(raw.as_slice())
                .map_err(|e| NearbyError::protocol(format!("invalid OfflineFrame: {e}")))?;
            let Some(v1) = frame.v1.as_ref() else {
                return Err(NearbyError::RequiredFieldMissing("offlineFrame.v1.type"));
            };
            let Some(frame_type) = v1.r#type else {
                return Err(NearbyError::RequiredFieldMissing("offlineFrame.v1.type"));
            };
            if frame_type == v1_frame::FrameType::ConnectionResponse as i32 {
                let response = build_connection_response();
                let response_bytes = encode_message(&response)?;
                self.transport.send_raw_frame(&response_bytes).await?;

                self.transport.install_session_keys(keys);
                let paired =
                    build_paired_key_encryption(identity, self.transport.auth_key(), None)?;
                self.transport.send_transfer_setup_frame(&paired).await?;
                self.state = InboundState::SentConnectionResponse;
                break;
            }
            tracing::debug!("ignoring unhandled plaintext offline frame type: {frame_type}");
        }

        // 5. Encrypted PairedKeyEncryption / PairedKeyResult exchange (with
        //    legacy compatibility if the peer sends Introduction early).
        loop {
            let event = self.next_event().await?;
            match event {
                SessionEvent::Disconnected => {
                    self.state = InboundState::Disconnected;
                    return Err(NearbyError::protocol("peer disconnected during handshake"));
                }
                SessionEvent::FileChunk(_) | SessionEvent::BytesPayload { .. } => {
                    return Err(NearbyError::protocol(
                        "unexpected payload before transfer setup finished",
                    ));
                }
                SessionEvent::TransferSetup(frame) => {
                    if is_cancel_frame(&frame) {
                        let _ = self.transport.send_disconnection().await;
                        self.state = InboundState::Disconnected;
                        return Err(NearbyError::Canceled(CancellationReason::UserCanceled));
                    }
                    let v1 = frame
                        .v1
                        .as_ref()
                        .ok_or(NearbyError::RequiredFieldMissing("sharingNearbyFrame.v1"))?;
                    match self.state {
                        InboundState::SentConnectionResponse => {
                            if v1.paired_key_encryption.is_some() {
                                self.process_paired_key_encryption(&frame, trust_store)
                                    .await?;
                            } else if v1.introduction.is_some() {
                                // Legacy peer skipped paired-key exchange.
                                tracing::debug!(
                                    "received introduction before paired-key exchange; continuing unauthenticated"
                                );
                                self.send_paired_key_result(PairedKeyStatus::Unable).await?;
                                self.state = InboundState::Ready;
                                return Ok(InboundHandshakeOutcome {
                                    pending_setup_frame: Some(*frame),
                                });
                            } else if is_ignorable_inbound_setup_frame(
                                v1,
                                &[
                                    sharing_v1_frame::FrameType::PairedKeyResult,
                                    sharing_v1_frame::FrameType::ProgressUpdate,
                                ],
                            ) {
                                continue;
                            } else {
                                return Err(NearbyError::RequiredFieldMissing(
                                    "shareNearbyFrame.v1.pairedKeyEncryption",
                                ));
                            }
                        }
                        InboundState::SentPairedKeyResult => {
                            if let Some(result) = v1.paired_key_result.as_ref() {
                                self.receiver_authentication_accepted =
                                    result.status == Some(PairedKeyStatus::Success as i32);
                                self.state = InboundState::ReceivedPairedKeyResult;
                                return Ok(InboundHandshakeOutcome {
                                    pending_setup_frame: None,
                                });
                            } else if v1.introduction.is_some() {
                                tracing::debug!(
                                    "received introduction without pairedKeyResult; continuing for legacy compatibility"
                                );
                                self.state = InboundState::Ready;
                                return Ok(InboundHandshakeOutcome {
                                    pending_setup_frame: Some(*frame),
                                });
                            } else if is_ignorable_inbound_setup_frame(
                                v1,
                                &[
                                    sharing_v1_frame::FrameType::PairedKeyEncryption,
                                    sharing_v1_frame::FrameType::ProgressUpdate,
                                ],
                            ) {
                                continue;
                            } else {
                                return Err(NearbyError::RequiredFieldMissing(
                                    "shareNearbyFrame.v1.pairedKeyResult",
                                ));
                            }
                        }
                        _ => unreachable!("handled inside handshake loop"),
                    }
                }
            }
        }
    }

    /// Reads the next encrypted session event. Complete `BYTES` payloads are
    /// decoded as `sharing.nearby.Frame` when valid and `transfer_setup` is
    /// still expected, otherwise returned as `BytesPayload`.
    pub async fn next_event(&mut self) -> Result<SessionEvent> {
        loop {
            if let Some(event) = self.transport.next_decrypted_event().await? {
                return Ok(match event {
                    SessionEvent::BytesPayload { id, data } => {
                        if matches!(
                            self.state,
                            InboundState::SentConnectionResponse
                                | InboundState::SentPairedKeyResult
                                | InboundState::ReceivedPairedKeyResult
                        ) {
                            let frame = SharingFrame::decode(data.as_slice()).map_err(|e| {
                                NearbyError::protocol(format!("invalid SharingFrame: {e}"))
                            })?;
                            SessionEvent::TransferSetup(Box::new(frame))
                        } else {
                            SessionEvent::BytesPayload { id, data }
                        }
                    }
                    SessionEvent::Disconnected => {
                        self.state = InboundState::Disconnected;
                        SessionEvent::Disconnected
                    }
                    other => other,
                });
            }
        }
    }

    /// Waits for the peer's `Introduction` frame (ignoring duplicate
    /// paired-key/progress/accept frames as Swift does).
    pub async fn next_introduction(&mut self) -> Result<SharingFrame> {
        loop {
            match self.next_event().await? {
                SessionEvent::TransferSetup(frame) => {
                    if let Some(intro) = self.extract_introduction(*frame).await? {
                        return Ok(intro);
                    }
                }
                SessionEvent::BytesPayload { data, .. } => {
                    let frame = SharingFrame::decode(data.as_slice())
                        .map_err(|e| NearbyError::protocol(format!("invalid SharingFrame: {e}")))?;
                    if let Some(intro) = self.extract_introduction(frame).await? {
                        return Ok(intro);
                    }
                }
                SessionEvent::Disconnected => {
                    return Err(NearbyError::protocol(
                        "peer disconnected before introduction",
                    ));
                }
                SessionEvent::FileChunk(_) => {
                    return Err(NearbyError::protocol(
                        "unexpected file chunk before introduction",
                    ));
                }
            }
        }
    }

    async fn extract_introduction(&mut self, frame: SharingFrame) -> Result<Option<SharingFrame>> {
        if is_cancel_frame(&frame) {
            let _ = self.transport.send_disconnection().await;
            self.state = InboundState::Disconnected;
            return Err(NearbyError::Canceled(CancellationReason::UserCanceled));
        }
        let v1 = frame
            .v1
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("sharingNearbyFrame.v1"))?;
        if v1.introduction.is_some() {
            self.state = InboundState::Ready;
            return Ok(Some(frame));
        }
        if is_ignorable_inbound_setup_frame(
            v1,
            &[
                sharing_v1_frame::FrameType::PairedKeyResult,
                sharing_v1_frame::FrameType::PairedKeyEncryption,
                sharing_v1_frame::FrameType::ProgressUpdate,
            ],
        ) {
            return Ok(None);
        }
        Err(NearbyError::RequiredFieldMissing(
            "shareNearbyFrame.v1.introduction",
        ))
    }

    pub async fn send_connection_response(&mut self, status: SharingResponseStatus) -> Result<()> {
        let frame = SharingFrame {
            version: Some(sharing_frame::Version::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(sharing_v1_frame::FrameType::Response as i32),
                connection_response: Some(crate::proto::nearby_sharing::ConnectionResponseFrame {
                    status: Some(status as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        self.transport.send_transfer_setup_frame(&frame).await
    }

    pub async fn send_disconnection(&mut self) -> Result<()> {
        self.state = InboundState::Disconnected;
        self.transport.send_disconnection().await
    }

    /// Reads the next plaintext frame while answering any interleaved
    /// plaintext `KEEP_ALIVE` pings during the handshake.
    async fn read_handshake_frame(&mut self) -> Result<Vec<u8>> {
        loop {
            let raw = self.transport.read_raw_frame().await?;
            if let Ok(frame) = OfflineFrame::decode(raw.as_slice()) {
                if let Some(v1) = frame.v1.as_ref() {
                    if v1.r#type == Some(v1_frame::FrameType::KeepAlive as i32) {
                        let should_ack = v1.keep_alive.as_ref().and_then(|k| k.ack) != Some(true);
                        if should_ack {
                            self.transport.send_keep_alive(true).await?;
                        }
                        continue;
                    }
                }
            }
            return Ok(raw);
        }
    }

    fn process_connection_request(&mut self, frame: &OfflineFrame) -> Result<()> {
        let v1 = frame.v1.as_ref().ok_or(NearbyError::RequiredFieldMissing(
            "connectionRequest.endpointInfo",
        ))?;
        if v1.r#type != Some(v1_frame::FrameType::ConnectionRequest as i32) {
            return Err(NearbyError::protocol(format!(
                "Unexpected frame type {:?}",
                v1.r#type
            )));
        }
        let req = v1
            .connection_request
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing(
                "connectionRequest.endpointInfo",
            ))?;
        let endpoint_bytes =
            req.endpoint_info
                .as_deref()
                .ok_or(NearbyError::RequiredFieldMissing(
                    "connectionRequest.endpointInfo",
                ))?;

        let parsed = EndpointInfo::parse(endpoint_bytes);
        let device_name = parsed
            .as_ref()
            .and_then(|e| e.name.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("AndroidDevice")
            .to_string();
        let device_type = parsed.map(|e| e.device_type).unwrap_or(DeviceType::Phone);

        self.remote_device_info = Some(RemoteDeviceInfo::new(
            Some(device_name),
            Some(device_type),
            None,
            false,
            None,
            false,
            false,
        ));
        self.state = InboundState::ReceivedConnectionRequest;
        Ok(())
    }

    async fn process_paired_key_encryption(
        &mut self,
        frame: &SharingFrame,
        trust_store: &TrustStore,
    ) -> Result<()> {
        let v1 = frame.v1.as_ref().ok_or(NearbyError::RequiredFieldMissing(
            "shareNearbyFrame.v1.pairedKeyEncryption",
        ))?;
        let pke = v1
            .paired_key_encryption
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing(
                "shareNearbyFrame.v1.pairedKeyEncryption",
            ))?;
        // QuickDrop carries peer identity certificates inside the deprecated
        // proto field `certificate_info`.
        #[allow(deprecated)]
        let certs = v1
            .certificate_info
            .as_ref()
            .map(|c| c.public_certificate.as_slice())
            .unwrap_or(&[]);
        self.is_quickdrop_peer = !certs.is_empty();

        let authenticated = (|| -> Option<PublicCertificate> {
            let secret_id_hash = pke.secret_id_hash.as_deref()?;
            if secret_id_hash.is_empty() {
                return None;
            }
            let signed_data = pke.signed_data.as_deref()?;
            let auth_key = self.transport.auth_key()?;
            let trusted_bytes = trust_store.find_trusted_key(secret_id_hash)?;
            let trusted_cert = PublicCertificate::decode(trusted_bytes.as_slice()).ok()?;
            let peer_key_bytes = trusted_cert.public_key.as_deref()?;
            let peer_key = parse_public_key_bytes(peer_key_bytes).ok()?;
            if verify_der(&peer_key, auth_key, signed_data) {
                Some(trusted_cert)
            } else {
                None
            }
        })();

        if let Some(trusted_cert) = authenticated {
            tracing::debug!("paired key authentication succeeded");
            self.peer_certificate = Some(trusted_cert);
            self.is_authenticated = true;
            self.send_paired_key_result(PairedKeyStatus::Success).await
        } else {
            if let Some(cert) = certs.first() {
                self.peer_certificate = Some(cert.clone());
            }
            self.send_paired_key_result(PairedKeyStatus::Unable).await
        }
    }

    async fn send_paired_key_result(&mut self, status: PairedKeyStatus) -> Result<()> {
        let frame = build_paired_key_result(status);
        self.transport.send_transfer_setup_frame(&frame).await?;
        self.state = InboundState::SentPairedKeyResult;
        Ok(())
    }
}

/// Outbound (client-side) Nearby Connections session, mirroring
/// `OutboundNearbyConnection.swift`.
pub struct OutboundSession<S> {
    transport: NearbyTransport<S>,
    state: OutboundState,
    receiver_auth_policy: ReceiverAuthenticationPolicy,
    remote_device_info: Option<RemoteDeviceInfo>,
    receiver_auth_verified: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> OutboundSession<S> {
    pub fn new(stream: S, receiver_auth_policy: ReceiverAuthenticationPolicy) -> Self {
        Self {
            transport: NearbyTransport::new(stream),
            state: OutboundState::Initial,
            receiver_auth_policy,
            remote_device_info: None,
            receiver_auth_verified: false,
        }
    }

    pub fn set_remote_device_info(&mut self, device: RemoteDeviceInfo) {
        self.remote_device_info = Some(device);
    }

    pub fn state(&self) -> OutboundState {
        self.state
    }

    pub fn pin_code(&self) -> Option<&str> {
        self.transport.pin_code()
    }

    pub fn auth_key(&self) -> Option<&[u8; 32]> {
        self.transport.auth_key()
    }

    pub fn receiver_authentication_verified(&self) -> bool {
        self.receiver_auth_verified
    }

    pub fn transport_mut(&mut self) -> &mut NearbyTransport<S> {
        &mut self.transport
    }

    /// Runs the full outbound handshake (`ConnectionRequest` + `CLIENT_INIT`,
    /// `SERVER_INIT`, `CLIENT_FINISH` + `ConnectionResponse`,
    /// `ConnectionResponse`, `PairedKeyEncryption`, and `PairedKeyResult`).
    pub async fn connect(
        &mut self,
        endpoint_id: &[u8],
        local_endpoint_info: &EndpointInfo,
        identity: &IdentityManager,
        trust_store: &TrustStore,
        qr_code_signing_key: Option<&p256::ecdsa::SigningKey>,
    ) -> Result<OutboundHandshakeOutcome> {
        // 1. Send ConnectionRequest and UKEY2 CLIENT_INIT back-to-back.
        let endpoint_name = local_endpoint_info.name.as_deref().unwrap_or("QuickDrop");
        let conn_req = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some(endpoint_id.to_vec()),
                    endpoint_name: Some(endpoint_name.as_bytes().to_vec()),
                    endpoint_info: Some(local_endpoint_info.serialize()),
                    mediums: vec![Medium::WifiLan as i32],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let req_bytes = encode_message(&conn_req)?;
        self.transport.send_raw_frame(&req_bytes).await?;

        let client_hs = ClientHandshake::new()?;
        self.transport
            .send_raw_frame(client_hs.client_init_raw())
            .await?;
        self.state = OutboundState::SentUkeyClientInit;

        // 2. Receive UKEY2 SERVER_INIT, send CLIENT_FINISH + ConnectionResponse.
        let server_init_raw = self.transport.read_raw_frame().await?;
        let (keys, client_finish_raw) = match client_hs.process_server_init(&server_init_raw) {
            Ok(pair) => pair,
            Err(alert) => {
                tracing::debug!(
                    "rejecting UKEY2 SERVER_INIT ({:?}): {}",
                    alert.alert_type,
                    alert.message
                );
                self.transport.send_ukey2_alert(alert.alert_type).await;
                self.state = OutboundState::Disconnected;
                return Err(NearbyError::Ukey2);
            }
        };
        self.transport.send_raw_frame(&client_finish_raw).await?;
        self.state = OutboundState::SentUkeyClientFinish;

        let conn_resp = build_connection_response();
        let conn_resp_bytes = encode_message(&conn_resp)?;
        self.transport.send_raw_frame(&conn_resp_bytes).await?;

        // 3. Receive server's plaintext ConnectionResponse (ignoring keep-alive).
        //    Install session keys only once plaintext framing is complete so
        //    any periodic keep-alive sent during read_raw_frame stays plaintext.
        loop {
            let raw = self.transport.read_raw_frame().await?;
            let frame = OfflineFrame::decode(raw.as_slice())
                .map_err(|e| NearbyError::protocol(format!("invalid ConnectionResponse: {e}")))?;
            if frame.version != Some(offline_frame::Version::V1 as i32) {
                return Err(NearbyError::protocol(format!(
                    "Unexpected offline frame version {:?}",
                    frame.version
                )));
            }
            let Some(v1) = frame.v1.as_ref() else {
                return Err(NearbyError::RequiredFieldMissing("offlineFrame.v1.type"));
            };
            let Some(frame_type) = v1.r#type else {
                return Err(NearbyError::RequiredFieldMissing("offlineFrame.v1.type"));
            };
            if frame_type == v1_frame::FrameType::KeepAlive as i32 {
                continue;
            }
            if frame_type != v1_frame::FrameType::ConnectionResponse as i32 {
                return Err(NearbyError::protocol(format!(
                    "Unexpected frame type {frame_type}"
                )));
            }
            let accepted = v1.connection_response.as_ref().and_then(|r| r.response)
                == Some(ResponseStatus::Accept as i32);
            if !accepted {
                return Err(NearbyError::protocol(
                    "Connection was rejected by recipient",
                ));
            }
            break;
        }

        // 4. Enable encryption and send PairedKeyEncryption frame.
        self.transport.install_session_keys(keys);
        let paired =
            build_paired_key_encryption(identity, self.transport.auth_key(), qr_code_signing_key)?;
        self.transport.send_transfer_setup_frame(&paired).await?;
        self.state = OutboundState::SentPairedKeyEncryption;

        // 5. Exchange PairedKeyEncryption and PairedKeyResult with receiver.
        let mut pending_receiver_trust = None;
        loop {
            let event = self.next_event().await?;
            match event {
                SessionEvent::Disconnected => {
                    self.state = OutboundState::Disconnected;
                    return Err(NearbyError::protocol("peer disconnected during handshake"));
                }
                SessionEvent::FileChunk(_) | SessionEvent::BytesPayload { .. } => {
                    return Err(NearbyError::protocol(
                        "unexpected payload before paired-key exchange finished",
                    ));
                }
                SessionEvent::TransferSetup(frame) => {
                    if is_cancel_frame(&frame) {
                        let _ = self.transport.send_disconnection().await;
                        self.state = OutboundState::Disconnected;
                        return Err(NearbyError::Canceled(CancellationReason::UserCanceled));
                    }
                    let v1 = frame
                        .v1
                        .as_ref()
                        .ok_or(NearbyError::RequiredFieldMissing("sharingNearbyFrame.v1"))?;
                    match self.state {
                        OutboundState::SentPairedKeyEncryption => {
                            if v1.paired_key_encryption.is_some() {
                                let status = if self.receiver_auth_policy.requires_auth() {
                                    match self.verify_receiver_auth(&frame, trust_store) {
                                        Ok(pending) => {
                                            pending_receiver_trust = pending;
                                            PairedKeyStatus::Success
                                        }
                                        Err(err) => {
                                            let _ = self.transport.send_disconnection().await;
                                            self.state = OutboundState::Disconnected;
                                            return Err(err);
                                        }
                                    }
                                } else {
                                    PairedKeyStatus::Unable
                                };
                                let result = build_paired_key_result(status);
                                self.transport.send_transfer_setup_frame(&result).await?;
                                self.state = OutboundState::SentPairedKeyResult;
                            } else if v1.paired_key_result.is_some() {
                                // Legacy compatibility: receiver sent result before encryption.
                                self.ensure_receiver_auth_complete()?;
                                self.state = OutboundState::Ready;
                                return Ok(OutboundHandshakeOutcome {
                                    pending_receiver_trust,
                                });
                            } else if is_ignorable_outbound_setup_frame(
                                v1,
                                &[
                                    sharing_v1_frame::FrameType::ProgressUpdate,
                                    sharing_v1_frame::FrameType::Response,
                                ],
                            ) {
                                continue;
                            } else {
                                return Err(NearbyError::RequiredFieldMissing(
                                    "sharingNearbyFrame.v1.pairedKeyEncryption",
                                ));
                            }
                        }
                        OutboundState::SentPairedKeyResult => {
                            if v1.paired_key_result.is_some() {
                                self.ensure_receiver_auth_complete()?;
                                self.state = OutboundState::Ready;
                                return Ok(OutboundHandshakeOutcome {
                                    pending_receiver_trust,
                                });
                            } else if is_ignorable_outbound_setup_frame(
                                v1,
                                &[
                                    sharing_v1_frame::FrameType::PairedKeyEncryption,
                                    sharing_v1_frame::FrameType::ProgressUpdate,
                                    sharing_v1_frame::FrameType::Response,
                                ],
                            ) {
                                continue;
                            } else {
                                return Err(NearbyError::RequiredFieldMissing(
                                    "sharingNearbyFrame.v1.pairedKeyResult",
                                ));
                            }
                        }
                        _ => unreachable!("handled inside handshake loop"),
                    }
                }
            }
        }
    }

    pub async fn send_transfer_setup_frame(&mut self, frame: &SharingFrame) -> Result<()> {
        self.transport.send_transfer_setup_frame(frame).await
    }

    pub async fn send_offline_frame(&mut self, frame: &OfflineFrame) -> Result<()> {
        self.transport.send_offline_frame(frame).await
    }

    pub async fn send_bytes_payload(&mut self, id: i64, data: &[u8]) -> Result<()> {
        self.transport.send_bytes_payload(id, data).await
    }

    pub async fn next_event(&mut self) -> Result<SessionEvent> {
        loop {
            if let Some(event) = self.transport.next_decrypted_event().await? {
                return Ok(match event {
                    SessionEvent::BytesPayload { id, data } => {
                        if matches!(
                            self.state,
                            OutboundState::SentPairedKeyEncryption
                                | OutboundState::SentPairedKeyResult
                        ) {
                            let frame = SharingFrame::decode(data.as_slice()).map_err(|e| {
                                NearbyError::protocol(format!("invalid SharingFrame: {e}"))
                            })?;
                            SessionEvent::TransferSetup(Box::new(frame))
                        } else {
                            SessionEvent::BytesPayload { id, data }
                        }
                    }
                    SessionEvent::Disconnected => {
                        self.state = OutboundState::Disconnected;
                        SessionEvent::Disconnected
                    }
                    other => other,
                });
            }
        }
    }

    pub async fn send_disconnection(&mut self) -> Result<()> {
        self.state = OutboundState::Disconnected;
        self.transport.send_disconnection().await
    }

    /// Waits for the receiver's `ConnectionResponse` transfer-setup frame
    /// after sending an `Introduction`.
    pub async fn wait_for_transfer_response(&mut self) -> Result<()> {
        loop {
            match self.next_event().await? {
                SessionEvent::TransferSetup(frame) => {
                    if self.handle_transfer_response(&frame).await? {
                        return Ok(());
                    }
                }
                SessionEvent::BytesPayload { data, .. } => {
                    let frame = SharingFrame::decode(data.as_slice())
                        .map_err(|e| NearbyError::protocol(format!("invalid SharingFrame: {e}")))?;
                    if self.handle_transfer_response(&frame).await? {
                        return Ok(());
                    }
                }
                SessionEvent::Disconnected => {
                    return Err(NearbyError::protocol(
                        "peer disconnected before transfer response",
                    ));
                }
                SessionEvent::FileChunk(_) => {
                    return Err(NearbyError::protocol(
                        "unexpected file chunk before transfer response",
                    ));
                }
            }
        }
    }

    async fn handle_transfer_response(&mut self, frame: &SharingFrame) -> Result<bool> {
        if is_cancel_frame(frame) {
            let _ = self.transport.send_disconnection().await;
            self.state = OutboundState::Disconnected;
            return Err(NearbyError::Canceled(CancellationReason::UserCanceled));
        }
        let v1 = frame
            .v1
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("sharingNearbyFrame.v1"))?;
        if v1.r#type == Some(sharing_v1_frame::FrameType::Response as i32) {
            let status = v1
                .connection_response
                .as_ref()
                .and_then(|r| r.status)
                .and_then(|s| SharingResponseStatus::try_from(s).ok())
                .unwrap_or(SharingResponseStatus::Unknown);
            return match status {
                SharingResponseStatus::Accept => Ok(true),
                SharingResponseStatus::Reject | SharingResponseStatus::Unknown => {
                    let _ = self.transport.send_disconnection().await;
                    self.state = OutboundState::Disconnected;
                    Err(NearbyError::Canceled(CancellationReason::UserRejected))
                }
                SharingResponseStatus::NotEnoughSpace => {
                    let _ = self.transport.send_disconnection().await;
                    self.state = OutboundState::Disconnected;
                    Err(NearbyError::Canceled(CancellationReason::NotEnoughSpace))
                }
                SharingResponseStatus::TimedOut => {
                    let _ = self.transport.send_disconnection().await;
                    self.state = OutboundState::Disconnected;
                    Err(NearbyError::Canceled(CancellationReason::TimedOut))
                }
                SharingResponseStatus::UnsupportedAttachmentType => {
                    let _ = self.transport.send_disconnection().await;
                    self.state = OutboundState::Disconnected;
                    Err(NearbyError::Canceled(CancellationReason::UnsupportedType))
                }
            };
        }
        if is_ignorable_outbound_setup_frame(
            v1,
            &[
                sharing_v1_frame::FrameType::PairedKeyEncryption,
                sharing_v1_frame::FrameType::PairedKeyResult,
                sharing_v1_frame::FrameType::ProgressUpdate,
            ],
        ) {
            return Ok(false);
        }
        Err(NearbyError::RequiredFieldMissing(
            "sharingNearbyFrame.v1.type==response",
        ))
    }

    fn ensure_receiver_auth_complete(&self) -> Result<()> {
        if self.receiver_auth_policy.requires_auth() && !self.receiver_auth_verified {
            return Err(NearbyError::protocol("Receiver authentication incomplete"));
        }
        Ok(())
    }

    fn verify_receiver_auth(
        &mut self,
        frame: &SharingFrame,
        trust_store: &TrustStore,
    ) -> Result<Option<PendingReceiverTrust>> {
        let expected_fp = self
            .receiver_auth_policy
            .expected_fingerprint()
            .ok_or_else(|| NearbyError::protocol("Missing expected receiver fingerprint"))?;
        let v1 = frame
            .v1
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("sharingNearbyFrame.v1"))?;
        #[allow(deprecated)]
        let cert = v1
            .certificate_info
            .as_ref()
            .and_then(|c| c.public_certificate.first())
            .ok_or_else(|| NearbyError::protocol("Missing receiver certificate"))?;
        let cert_data = encode_message(cert)?;
        let secret_id = cert
            .secret_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| NearbyError::protocol("Missing receiver key ID"))?;
        let peer_key_bytes = cert
            .public_key
            .as_deref()
            .ok_or_else(|| NearbyError::protocol("Invalid receiver public key"))?;
        let generic_key = GenericPublicKey::decode(peer_key_bytes)
            .map_err(|_| NearbyError::protocol("Invalid receiver public key"))?;
        let derived_id = public_key_id(&generic_key)
            .ok_or_else(|| NearbyError::protocol("Receiver key ID derivation failed"))?;
        if secret_id != derived_id.as_slice() {
            return Err(NearbyError::protocol("Receiver key ID mismatch"));
        }
        let actual_fp = hex_encode(&derived_id);
        if actual_fp != expected_fp {
            return Err(NearbyError::protocol("Receiver fingerprint mismatch"));
        }

        let pinned = trust_store.find_trusted_key(secret_id);
        if pinned.is_none() && !self.receiver_auth_policy.allows_trust_bootstrap() {
            return Err(NearbyError::protocol("Receiver certificate is not trusted"));
        }
        if let Some(pinned_data) = pinned.as_ref() {
            if pinned_data != &cert_data {
                return Err(NearbyError::protocol("Receiver certificate changed"));
            }
        }

        let pke = v1
            .paired_key_encryption
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing(
                "sharingNearbyFrame.v1.pairedKeyEncryption",
            ))?;
        if pke.secret_id_hash.as_deref() != Some(secret_id) {
            return Err(NearbyError::protocol("Receiver sent unexpected key ID"));
        }
        let auth_key = self
            .transport
            .auth_key()
            .ok_or_else(|| NearbyError::protocol("Missing auth key for receiver verification"))?;
        let signed_data = pke
            .signed_data
            .as_deref()
            .ok_or_else(|| NearbyError::protocol("Receiver signature verification failed"))?;
        let peer_key = crate::crypto::parse_public_key_generic(&generic_key)
            .map_err(|_| NearbyError::protocol("Invalid receiver public key"))?;
        if !verify_der(&peer_key, auth_key, signed_data) {
            return Err(NearbyError::protocol(
                "Receiver signature verification failed",
            ));
        }

        let pending = if pinned.is_none() && self.receiver_auth_policy.allows_trust_bootstrap() {
            let device = self.remote_device_info.clone().ok_or_else(|| {
                NearbyError::protocol("Missing remote device info for receiver trust")
            })?;
            Some(PendingReceiverTrust {
                certificate_data: cert_data,
                device,
                fingerprint: actual_fp,
            })
        } else {
            None
        };
        self.receiver_auth_verified = true;
        Ok(pending)
    }
}

#[allow(deprecated)] // Matches Swift: sets legacy ConnectionResponse.status = 0.
fn build_connection_response() -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(v1_frame::FrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(os_info::OsType::Windows as i32),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

#[allow(deprecated)] // Matches Swift: attaches QuickDrop cert in certificate_info.
fn build_paired_key_encryption(
    identity: &IdentityManager,
    auth_key: Option<&[u8; 32]>,
    qr_code_signing_key: Option<&p256::ecdsa::SigningKey>,
) -> Result<SharingFrame> {
    let auth_key = auth_key
        .ok_or_else(|| NearbyError::protocol("missing auth key for paired key encryption"))?;
    let cert = identity.public_certificate()?;
    let secret_id = cert.secret_id.clone().unwrap_or_default();
    let signed_data = identity.sign(auth_key);

    let qr_code_handshake_data = qr_code_signing_key.map(|qr_key| {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = qr_key.sign(auth_key);
        sig.to_bytes().to_vec()
    });

    Ok(SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                signed_data: Some(signed_data),
                secret_id_hash: Some(secret_id),
                optional_signed_data: None,
                qr_code_handshake_data,
            }),
            certificate_info: Some(CertificateInfoFrame {
                public_certificate: vec![cert],
            }),
            // Matches Swift: QuickDrop sets pairedKeyResult.status = SUCCESS
            // inside the PairedKeyEncryption frame alongside certificateInfo.
            paired_key_result: Some(PairedKeyResultFrame {
                status: Some(PairedKeyStatus::Success as i32),
                os_type: None,
            }),
            ..Default::default()
        }),
    })
}

fn build_paired_key_result(status: PairedKeyStatus) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::PairedKeyResult as i32),
            paired_key_result: Some(PairedKeyResultFrame {
                status: Some(status as i32),
                os_type: None,
            }),
            ..Default::default()
        }),
    }
}

fn is_cancel_frame(frame: &SharingFrame) -> bool {
    frame
        .v1
        .as_ref()
        .is_some_and(|v1| v1.r#type == Some(sharing_v1_frame::FrameType::Cancel as i32))
}

fn is_ignorable_inbound_setup_frame(
    v1: &SharingV1Frame,
    allowed: &[sharing_v1_frame::FrameType],
) -> bool {
    let Some(frame_type) = v1
        .r#type
        .and_then(|t| sharing_v1_frame::FrameType::try_from(t).ok())
    else {
        return false;
    };
    if allowed.contains(&frame_type) {
        return true;
    }
    frame_type == sharing_v1_frame::FrameType::Response
        && v1.connection_response.as_ref().and_then(|r| r.status)
            == Some(SharingResponseStatus::Accept as i32)
}

fn is_ignorable_outbound_setup_frame(
    v1: &SharingV1Frame,
    allowed: &[sharing_v1_frame::FrameType],
) -> bool {
    v1.r#type
        .and_then(|t| sharing_v1_frame::FrameType::try_from(t).ok())
        .is_some_and(|t| allowed.contains(&t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::nearby_sharing::{IntroductionFrame, TextMetadata};
    use tokio::net::{TcpListener, TcpStream};

    fn test_endpoint(name: &str, device_type: DeviceType) -> EndpointInfo {
        EndpointInfo::new(name, device_type)
    }

    async fn next_non_empty_event<S: AsyncRead + AsyncWrite + Unpin>(
        transport: &mut NearbyTransport<S>,
    ) -> SessionEvent {
        loop {
            if let Some(event) = transport.next_decrypted_event().await.unwrap() {
                return event;
            }
        }
    }

    fn make_text_intro(title: &str, payload_id: i64, size: i64) -> SharingFrame {
        SharingFrame {
            version: Some(sharing_frame::Version::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                introduction: Some(IntroductionFrame {
                    text_metadata: vec![TextMetadata {
                        text_title: Some(title.to_string()),
                        r#type: Some(
                            crate::proto::nearby_sharing::text_metadata::Type::Text as i32,
                        ),
                        payload_id: Some(payload_id),
                        size: Some(size),
                        id: Some(42),
                        is_sensitive_text: Some(false),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn untrusted_duplex_handshake_and_encrypted_payload_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_id = IdentityManager::ephemeral();
        let server_id = IdentityManager::ephemeral();
        let client_trust = TrustStore::in_memory();
        let server_trust = TrustStore::in_memory();

        let client_ep = test_endpoint("Sender PC", DeviceType::Computer);
        let client_task = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(client_io, ReceiverAuthenticationPolicy::None);
            let outcome = outbound
                .connect(b"ABCD", &client_ep, &client_id, &client_trust, None)
                .await
                .unwrap();
            assert!(outcome.pending_receiver_trust.is_none());

            let text = b"hello over encrypted quick share";
            let intro = make_text_intro("hello", 777, text.len() as i64);
            outbound.send_transfer_setup_frame(&intro).await.unwrap();
            outbound.send_bytes_payload(777, text).await.unwrap();
            outbound.send_disconnection().await.unwrap();
            (
                outbound.pin_code().unwrap().to_string(),
                *outbound.auth_key().unwrap(),
            )
        });

        let mut inbound = InboundSession::new(server_io);
        let outcome = inbound.accept(&server_id, &server_trust).await.unwrap();
        assert!(outcome.pending_setup_frame.is_none());
        assert!(!inbound.is_authenticated());
        assert!(inbound.is_quickdrop_peer());
        assert!(inbound.peer_certificate().is_some());
        assert_eq!(
            inbound.remote_device_info().unwrap().display_name(),
            "Sender PC"
        );

        let intro = inbound.next_introduction().await.unwrap();
        let meta = &intro.v1.unwrap().introduction.unwrap().text_metadata[0];
        assert_eq!(meta.payload_id, Some(777));

        match inbound.next_event().await.unwrap() {
            SessionEvent::BytesPayload { id, data } => {
                assert_eq!(id, 777);
                assert_eq!(data, b"hello over encrypted quick share");
            }
            other => panic!("expected BytesPayload, got {other:?}"),
        }
        assert!(matches!(
            inbound.next_event().await.unwrap(),
            SessionEvent::Disconnected
        ));

        let (client_pin, client_auth_key) = client_task.await.unwrap();
        assert_eq!(inbound.pin_code().unwrap(), client_pin);
        assert_eq!(inbound.auth_key().unwrap(), &client_auth_key);
    }

    #[tokio::test]
    async fn mutually_trusted_loopback_tcp_handshake_authenticates_both_sides() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_id = IdentityManager::ephemeral();
        let server_id = IdentityManager::ephemeral();
        let client_cert = client_id.public_certificate().unwrap();
        let server_cert = server_id.public_certificate().unwrap();
        let server_fp = server_id.key_id_hex();

        let client_trust = TrustStore::in_memory();
        client_trust.add_trusted(
            &server_cert,
            &RemoteDeviceInfo::new(
                Some("Server".into()),
                Some(DeviceType::Computer),
                None,
                true,
                Some(server_fp.clone()),
                false,
                false,
            ),
            &[],
        );

        let server_trust = TrustStore::in_memory();
        server_trust.add_trusted(
            &client_cert,
            &RemoteDeviceInfo::new(
                Some("Client".into()),
                Some(DeviceType::Phone),
                None,
                true,
                Some(client_id.key_id_hex()),
                false,
                false,
            ),
            &[],
        );

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut inbound = InboundSession::new(stream);
            let outcome = inbound.accept(&server_id, &server_trust).await.unwrap();
            assert!(outcome.pending_setup_frame.is_none());
            assert!(inbound.is_authenticated());
            assert!(inbound.receiver_authentication_accepted());

            let intro = inbound.next_introduction().await.unwrap();
            assert!(intro.v1.unwrap().introduction.is_some());
            inbound
                .send_connection_response(SharingResponseStatus::Accept)
                .await
                .unwrap();

            match inbound.next_event().await.unwrap() {
                SessionEvent::BytesPayload { id, data } => {
                    assert_eq!(id, 999);
                    assert_eq!(data, b"trusted tcp payload");
                }
                other => panic!("expected BytesPayload, got {other:?}"),
            }
            assert!(matches!(
                inbound.next_event().await.unwrap(),
                SessionEvent::Disconnected
            ));
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut outbound = OutboundSession::new(
            stream,
            ReceiverAuthenticationPolicy::TrustedReceiver {
                fingerprint: server_fp,
            },
        );
        let client_ep = test_endpoint("Trusted Phone", DeviceType::Phone);
        let outcome = outbound
            .connect(b"WXYZ", &client_ep, &client_id, &client_trust, None)
            .await
            .unwrap();
        assert!(outcome.pending_receiver_trust.is_none());
        assert!(outbound.receiver_authentication_verified());

        let intro = make_text_intro("msg", 999, 19);
        outbound.send_transfer_setup_frame(&intro).await.unwrap();
        match outbound.next_event().await.unwrap() {
            SessionEvent::BytesPayload { data, .. } => {
                let frame = SharingFrame::decode(data.as_slice()).unwrap();
                assert_eq!(
                    frame.v1.unwrap().connection_response.unwrap().status,
                    Some(SharingResponseStatus::Accept as i32)
                );
            }
            other => panic!("expected accept BytesPayload, got {other:?}"),
        }
        outbound
            .send_bytes_payload(999, b"trusted tcp payload")
            .await
            .unwrap();
        outbound.send_disconnection().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn bootstrap_receiver_trust_returns_pending_cert_and_wrong_fp_fails() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_id = IdentityManager::ephemeral();
        let server_id = IdentityManager::ephemeral();
        let server_fp = server_id.key_id_hex();
        let server_fp_for_task = server_fp.clone();

        let server_task = tokio::spawn(async move {
            let mut inbound = InboundSession::new(server_io);
            let _ = inbound
                .accept(&server_id, &TrustStore::in_memory())
                .await
                .unwrap();
            let _ = inbound.next_event().await;
        });

        let mut outbound = OutboundSession::new(
            client_io,
            ReceiverAuthenticationPolicy::BootstrapReceiverTrust {
                fingerprint: server_fp,
            },
        );
        outbound.set_remote_device_info(RemoteDeviceInfo::new(
            Some("WinPC".into()),
            Some(DeviceType::Computer),
            None,
            true,
            None,
            false,
            false,
        ));
        let outcome = outbound
            .connect(
                b"1234",
                &test_endpoint("Phone", DeviceType::Phone),
                &client_id,
                &TrustStore::in_memory(),
                None,
            )
            .await
            .unwrap();
        let pending = outcome.pending_receiver_trust.unwrap();
        assert_eq!(pending.fingerprint, server_fp_for_task);
        assert!(outbound.receiver_authentication_verified());
        outbound.send_disconnection().await.unwrap();
        server_task.await.unwrap();

        // Wrong expected fingerprint must fail.
        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let server_id2 = IdentityManager::ephemeral();
        let client_id2 = IdentityManager::ephemeral();
        let server_task2 = tokio::spawn(async move {
            let mut inbound = InboundSession::new(server_io2);
            let _ = inbound.accept(&server_id2, &TrustStore::in_memory()).await;
        });
        let mut outbound2 = OutboundSession::new(
            client_io2,
            ReceiverAuthenticationPolicy::TrustedReceiver {
                fingerprint: "000000000000".into(),
            },
        );
        let err = outbound2
            .connect(
                b"5678",
                &test_endpoint("Phone", DeviceType::Phone),
                &client_id2,
                &TrustStore::in_memory(),
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("fingerprint mismatch"));
        server_task2.await.unwrap();
    }

    #[tokio::test]
    async fn keep_alive_during_and_after_handshake_is_acknowledged() {
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_id = IdentityManager::ephemeral();
        let server_id = IdentityManager::ephemeral();
        let server_task = tokio::spawn(async move {
            let mut inbound = InboundSession::new(server_io);
            inbound
                .accept(&server_id, &TrustStore::in_memory())
                .await
                .unwrap();
            let event = inbound.next_event().await.unwrap();
            assert!(matches!(event, SessionEvent::Disconnected));
        });

        let mut transport = NearbyTransport::new(&mut client_io);
        // 1. Send ConnectionRequest.
        let req = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some(b"KPLV".to_vec()),
                    endpoint_name: Some(b"KeepAlive".to_vec()),
                    endpoint_info: Some(test_endpoint("KeepAlive", DeviceType::Phone).serialize()),
                    mediums: vec![Medium::WifiLan as i32],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        transport.send_offline_frame(&req).await.unwrap();

        // 2. Plaintext KeepAlive ping before CLIENT_INIT must draw an ACK.
        transport.send_keep_alive(false).await.unwrap();
        let ack_raw = transport.read_raw_frame().await.unwrap();
        let ack_frame = OfflineFrame::decode(ack_raw.as_slice()).unwrap();
        assert_eq!(ack_frame.v1.unwrap().keep_alive.unwrap().ack, Some(true));

        // 3. Finish UKEY2 + ConnectionResponse.
        let client_hs = ClientHandshake::new().unwrap();
        transport
            .send_raw_frame(client_hs.client_init_raw())
            .await
            .unwrap();
        let server_init_raw = transport.read_raw_frame().await.unwrap();
        let (keys, client_finish_raw) = client_hs.process_server_init(&server_init_raw).unwrap();
        transport.send_raw_frame(&client_finish_raw).await.unwrap();
        let conn_resp = encode_message(&build_connection_response()).unwrap();
        transport.send_raw_frame(&conn_resp).await.unwrap();

        // Read server plaintext ConnectionResponse.
        let srv_resp_raw = transport.read_raw_frame().await.unwrap();
        let srv_resp = OfflineFrame::decode(srv_resp_raw.as_slice()).unwrap();
        assert_eq!(
            srv_resp.v1.unwrap().connection_response.unwrap().response,
            Some(ResponseStatus::Accept as i32)
        );
        transport.install_session_keys(keys);

        // Drain server's encrypted PairedKeyEncryption.
        let _ = next_non_empty_event(&mut transport).await;
        // Send our PairedKeyEncryption, drain server PairedKeyResult, send ours.
        let pke = build_paired_key_encryption(&client_id, transport.auth_key(), None).unwrap();
        transport.send_transfer_setup_frame(&pke).await.unwrap();
        let _ = next_non_empty_event(&mut transport).await;
        let pkr = build_paired_key_result(PairedKeyStatus::Unable);
        transport.send_transfer_setup_frame(&pkr).await.unwrap();

        // 4. Encrypted KeepAlive ping must draw an encrypted ACK.
        transport.send_keep_alive(false).await.unwrap();
        assert!(transport.next_decrypted_event().await.unwrap().is_none());

        transport.send_disconnection().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn multi_chunk_bytes_payload_reassembly_and_bad_offset() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut sender = NearbyTransport::new(client_io);
        let mut receiver = NearbyTransport::new(server_io);

        let keys_a = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: [2; 32],
            decrypt_key: [3; 32],
            send_hmac_key: [4; 32],
            recv_hmac_key: [5; 32],
        };
        let keys_b = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: keys_a.decrypt_key,
            decrypt_key: keys_a.encrypt_key,
            send_hmac_key: keys_a.recv_hmac_key,
            recv_hmac_key: keys_a.send_hmac_key,
        };
        sender.install_session_keys(keys_a);
        receiver.install_session_keys(keys_b);

        let send_chunk = |offset: i64, flags: i32, body: Option<Vec<u8>>| OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(12),
                        r#type: Some(PayloadType::Bytes as i32),
                        total_size: Some(6),
                        is_sensitive: Some(false),
                        ..Default::default()
                    }),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(flags),
                        offset: Some(offset),
                        body,
                        index: None,
                    }),
                    control_message: None,
                }),
                ..Default::default()
            }),
        };

        sender
            .send_offline_frame(&send_chunk(0, 0, Some(b"hel".to_vec())))
            .await
            .unwrap();
        assert!(receiver.next_decrypted_event().await.unwrap().is_none());

        sender
            .send_offline_frame(&send_chunk(
                3,
                ChunkFlags::LastChunk as i32,
                Some(b"lo!".to_vec()),
            ))
            .await
            .unwrap();
        match receiver.next_decrypted_event().await.unwrap().unwrap() {
            SessionEvent::BytesPayload { id, data } => {
                assert_eq!(id, 12);
                assert_eq!(data, b"hello!");
            }
            other => panic!("expected BytesPayload, got {other:?}"),
        }

        // Bad initial offset must error.
        sender
            .send_offline_frame(&send_chunk(2, 0, Some(b"xx".to_vec())))
            .await
            .unwrap();
        assert!(receiver.next_decrypted_event().await.is_err());
    }

    #[tokio::test]
    async fn packet_filter_error_on_non_secure_message_after_encryption() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = IdentityManager::ephemeral();
        let mut client_tx = NearbyTransport::new(client_io);

        let server_task = tokio::spawn(async move {
            let mut inbound = InboundSession::new(server_io);
            let err = inbound
                .accept(&server_id, &TrustStore::in_memory())
                .await
                .unwrap_err();
            assert!(matches!(err, NearbyError::PacketFilter));
        });

        let req = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some(b"FLTR".to_vec()),
                    endpoint_name: Some(b"Filter".to_vec()),
                    endpoint_info: Some(test_endpoint("Filter", DeviceType::Phone).serialize()),
                    mediums: vec![Medium::WifiLan as i32],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        client_tx.send_offline_frame(&req).await.unwrap();
        let client_hs = ClientHandshake::new().unwrap();
        client_tx
            .send_raw_frame(client_hs.client_init_raw())
            .await
            .unwrap();
        let srv_init = client_tx.read_raw_frame().await.unwrap();
        let (keys, finish_raw) = client_hs.process_server_init(&srv_init).unwrap();
        client_tx.install_session_keys(keys);
        client_tx.send_raw_frame(&finish_raw).await.unwrap();
        let resp = encode_message(&build_connection_response()).unwrap();
        client_tx.send_raw_frame(&resp).await.unwrap();
        let _ = client_tx.read_raw_frame().await.unwrap();
        let _ = client_tx.read_raw_frame().await.unwrap();
        // Send corrupt bytes where a SecureMessage is expected.
        client_tx.send_raw_frame(&[0xff, 0xff, 0xff]).await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn legacy_peer_sending_introduction_before_paired_key_is_accepted() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_id = IdentityManager::ephemeral();
        let server_task = tokio::spawn(async move {
            let mut inbound = InboundSession::new(server_io);
            let outcome = inbound
                .accept(&server_id, &TrustStore::in_memory())
                .await
                .unwrap();
            assert!(!inbound.is_authenticated());
            let intro = outcome.pending_setup_frame.expect("legacy intro returned");
            assert_eq!(
                intro.v1.unwrap().introduction.unwrap().text_metadata[0].payload_id,
                Some(321)
            );
        });

        let mut transport = NearbyTransport::new(client_io);
        let req = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some(b"LGCY".to_vec()),
                    endpoint_name: Some(b"Legacy".to_vec()),
                    endpoint_info: Some(test_endpoint("Legacy", DeviceType::Phone).serialize()),
                    mediums: vec![Medium::WifiLan as i32],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        transport.send_offline_frame(&req).await.unwrap();
        let client_hs = ClientHandshake::new().unwrap();
        transport
            .send_raw_frame(client_hs.client_init_raw())
            .await
            .unwrap();
        let srv_init = transport.read_raw_frame().await.unwrap();
        let (keys, finish_raw) = client_hs.process_server_init(&srv_init).unwrap();
        transport.send_raw_frame(&finish_raw).await.unwrap();
        transport
            .send_raw_frame(&encode_message(&build_connection_response()).unwrap())
            .await
            .unwrap();
        let _ = transport.read_raw_frame().await.unwrap();
        transport.install_session_keys(keys);
        // Drain server PairedKeyEncryption.
        let _ = next_non_empty_event(&mut transport).await;
        // Skip PairedKeyEncryption and send Introduction directly.
        let intro = make_text_intro("legacy", 321, 5);
        transport.send_transfer_setup_frame(&intro).await.unwrap();
        // Read server PairedKeyResult(UNABLE).
        match next_non_empty_event(&mut transport).await {
            SessionEvent::BytesPayload { data, .. } => {
                let frame = SharingFrame::decode(data.as_slice()).unwrap();
                assert_eq!(
                    frame.v1.unwrap().paired_key_result.unwrap().status,
                    Some(PairedKeyStatus::Unable as i32)
                );
            }
            other => panic!("expected PairedKeyResult, got {other:?}"),
        }
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn bad_signature_for_trusted_sender_downgrades_to_unauthenticated() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_id = IdentityManager::ephemeral();
        let server_id = IdentityManager::ephemeral();
        let server_trust = TrustStore::in_memory();
        // Register client's key ID with a different public key (mismatch).
        let wrong_id = IdentityManager::ephemeral();
        let mut fake_cert = wrong_id.public_certificate().unwrap();
        fake_cert.secret_id = Some(client_id.key_id_bytes().to_vec());
        server_trust.add_trusted(
            &fake_cert,
            &RemoteDeviceInfo::new(
                Some("Spoofed".into()),
                Some(DeviceType::Phone),
                None,
                true,
                Some(client_id.key_id_hex()),
                false,
                false,
            ),
            &[],
        );

        let client_task = tokio::spawn(async move {
            let mut outbound = OutboundSession::new(client_io, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"SPUF",
                    &test_endpoint("Spoofed", DeviceType::Phone),
                    &client_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            outbound.send_disconnection().await.unwrap();
        });

        let mut inbound = InboundSession::new(server_io);
        inbound.accept(&server_id, &server_trust).await.unwrap();
        assert!(!inbound.is_authenticated());
        assert!(matches!(
            inbound.next_event().await.unwrap(),
            SessionEvent::Disconnected
        ));
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn cancel_frame_and_control_cancel_abort_session() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut sender = NearbyTransport::new(client_io);
        let mut receiver = NearbyTransport::new(server_io);
        let keys_a = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: [2; 32],
            decrypt_key: [3; 32],
            send_hmac_key: [4; 32],
            recv_hmac_key: [5; 32],
        };
        let keys_b = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: keys_a.decrypt_key,
            decrypt_key: keys_a.encrypt_key,
            send_hmac_key: keys_a.recv_hmac_key,
            recv_hmac_key: keys_a.send_hmac_key,
        };
        sender.install_session_keys(keys_a);
        receiver.install_session_keys(keys_b);

        let control_cancel = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Control as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(9),
                        r#type: Some(PayloadType::Bytes as i32),
                        ..Default::default()
                    }),
                    payload_chunk: None,
                    control_message: Some(
                        crate::proto::nearby_connections::payload_transfer_frame::ControlMessage {
                            event: Some(ControlEventType::PayloadCanceled as i32),
                            offset: Some(0),
                        },
                    ),
                }),
                ..Default::default()
            }),
        };
        sender.send_offline_frame(&control_cancel).await.unwrap();
        assert!(matches!(
            receiver.next_decrypted_event().await.unwrap_err(),
            NearbyError::Canceled(CancellationReason::UserCanceled)
        ));

        let payload_ack = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::PayloadAck as i32),
                    payload_header: Some(PayloadHeader {
                        id: Some(9),
                        r#type: Some(PayloadType::Bytes as i32),
                        ..Default::default()
                    }),
                    payload_chunk: None,
                    control_message: None,
                }),
                ..Default::default()
            }),
        };
        sender.send_offline_frame(&payload_ack).await.unwrap();
        assert!(receiver.next_decrypted_event().await.unwrap().is_none());
    }
}
