//! Inbound (server-side) Nearby Connections session, mirroring
//! `InboundNearbyConnection.swift`.

use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::crypto::{parse_public_key_bytes, verify_der};
use crate::endpoint_info::EndpointInfo;
use crate::error::{CancellationReason, NearbyError, Result};
use crate::identity::IdentityManager;
use crate::model::{DeviceType, RemoteDeviceInfo};
use crate::proto::nearby_connections::{v1_frame, OfflineFrame};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    paired_key_result_frame::Status as PairedKeyStatus, v1_frame as sharing_v1_frame,
    Frame as SharingFrame, PublicCertificate, V1Frame as SharingV1Frame,
};
use crate::secure_message::encode_message;
use crate::trust::TrustStore;
use crate::ukey2::ServerHandshake;

use super::transport::{NearbyTransport, ACK_TIMEOUT, HANDSHAKE_TIMEOUT};
use super::{
    build_connection_response, build_paired_key_encryption, build_paired_key_result,
    is_cancel_frame, is_ignorable_inbound_setup_frame, InboundHandshakeOutcome, InboundState,
    SessionEvent,
};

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

    /// Runs the full inbound handshake (`ConnectionRequest`, UKEY2,
    /// `ConnectionResponse`, `PairedKeyEncryption`, and `PairedKeyResult`).
    pub async fn accept(
        &mut self,
        identity: &IdentityManager,
        trust_store: &TrustStore,
    ) -> Result<InboundHandshakeOutcome> {
        self.transport.set_read_timeout(HANDSHAKE_TIMEOUT);
        let result = self.accept_inner(identity, trust_store).await;
        self.transport.set_read_timeout(ACK_TIMEOUT);
        result
    }

    async fn accept_inner(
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
    /// decoded as `sharing.nearby.Frame` while transfer setup is expected,
    /// otherwise returned as `BytesPayload`.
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
