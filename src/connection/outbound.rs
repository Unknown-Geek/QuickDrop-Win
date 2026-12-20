//! Outbound (client-side) Nearby Connections session, mirroring
//! `OutboundNearbyConnection.swift`.

use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::crypto::{hex_encode, public_key_id, verify_der};
use crate::endpoint_info::EndpointInfo;
use crate::error::{CancellationReason, NearbyError, Result};
use crate::identity::IdentityManager;
use crate::model::RemoteDeviceInfo;
use crate::proto::nearby_connections::{
    connection_request_frame::Medium, connection_response_frame::ResponseStatus, offline_frame,
    v1_frame, ConnectionRequestFrame, OfflineFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus,
    paired_key_result_frame::Status as PairedKeyStatus, v1_frame as sharing_v1_frame,
    Frame as SharingFrame,
};
use crate::proto::secure_message::GenericPublicKey;
use crate::secure_message::encode_message;
use crate::trust::TrustStore;
use crate::ukey2::ClientHandshake;

use super::transport::{NearbyTransport, ACK_TIMEOUT, HANDSHAKE_TIMEOUT};
use super::{
    build_connection_response, build_paired_key_encryption, build_paired_key_result,
    is_cancel_frame, is_ignorable_outbound_setup_frame, OutboundHandshakeOutcome, OutboundState,
    PendingReceiverTrust, ReceiverAuthenticationPolicy, SessionEvent,
};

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
        self.transport.set_read_timeout(HANDSHAKE_TIMEOUT);
        let result = self
            .connect_inner(
                endpoint_id,
                local_endpoint_info,
                identity,
                trust_store,
                qr_code_signing_key,
            )
            .await;
        self.transport.set_read_timeout(ACK_TIMEOUT);
        result
    }

    async fn connect_inner(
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
