#![allow(dead_code)] // Outbound/file-chunk/QR helpers are kept ready for future flows.

//! Nearby Connections session handshake and encrypted transport, split into:
//!
//! * [`transport`] — framing, `SecureMessage`, keep-alive, disconnection
//! * [`payload`] — `PayloadTransferFrame` dispatch and `BYTES` reassembly
//! * [`inbound`] — server-side handshake (`InboundNearbyConnection.swift`)
//! * [`outbound`] — client-side handshake (`OutboundNearbyConnection.swift`)

mod inbound;
mod outbound;
mod payload;
mod transport;

pub use inbound::InboundSession;
pub use outbound::OutboundSession;
#[cfg(test)]
use transport::NearbyTransport;

use crate::error::{NearbyError, Result};
use crate::identity::IdentityManager;
use crate::model::RemoteDeviceInfo;
use crate::proto::nearby_connections::{
    connection_response_frame::ResponseStatus, offline_frame, os_info, v1_frame,
    ConnectionResponseFrame, OfflineFrame, OsInfo, PayloadTransferFrame, V1Frame,
};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, frame as sharing_frame,
    paired_key_result_frame::Status as PairedKeyStatus, v1_frame as sharing_v1_frame,
    CertificateInfoFrame, Frame as SharingFrame, PairedKeyEncryptionFrame, PairedKeyResultFrame,
    V1Frame as SharingV1Frame,
};

/// Policy governing how an outbound connection authenticates the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverAuthenticationPolicy {
    None,
    TrustedReceiver { fingerprint: String },
    BootstrapReceiverTrust { fingerprint: String },
}

impl ReceiverAuthenticationPolicy {
    pub(crate) fn expected_fingerprint(&self) -> Option<String> {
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

    pub(crate) fn allows_trust_bootstrap(&self) -> bool {
        matches!(self, Self::BootstrapReceiverTrust { .. })
    }

    pub(crate) fn requires_auth(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Metadata emitted when an outbound `BootstrapReceiverTrust` handshake
/// verifies a receiver that is not yet pinned in `TrustStore`.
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
    /// was valid but not yet stored in `TrustStore`.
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

#[allow(deprecated)] // Matches Swift: sets legacy ConnectionResponse.status = 0.
pub(crate) fn build_connection_response() -> OfflineFrame {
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
pub(crate) fn build_paired_key_encryption(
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

pub(crate) fn build_paired_key_result(status: PairedKeyStatus) -> SharingFrame {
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

pub(crate) fn is_cancel_frame(frame: &SharingFrame) -> bool {
    frame
        .v1
        .as_ref()
        .is_some_and(|v1| v1.r#type == Some(sharing_v1_frame::FrameType::Cancel as i32))
}

pub(crate) fn is_ignorable_inbound_setup_frame(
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

pub(crate) fn is_ignorable_outbound_setup_frame(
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
    use crate::endpoint_info::EndpointInfo;
    use crate::error::CancellationReason;
    use crate::model::DeviceType;
    use crate::proto::nearby_connections::{
        connection_request_frame::Medium,
        payload_transfer_frame::{
            control_message::EventType as ControlEventType, payload_chunk::Flags as ChunkFlags,
            payload_header::PayloadType, PacketType, PayloadChunk, PayloadHeader,
        },
        ConnectionRequestFrame,
    };
    use crate::proto::nearby_sharing::{IntroductionFrame, TextMetadata};
    use crate::secure_message::encode_message;
    use crate::trust::TrustStore;
    use crate::ukey2::{ClientHandshake, SessionKeys};
    use prost::Message;
    use tokio::io::{AsyncRead, AsyncWrite};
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

        transport.send_keep_alive(false).await.unwrap();
        let ack_raw = transport.read_raw_frame().await.unwrap();
        let ack_frame = OfflineFrame::decode(ack_raw.as_slice()).unwrap();
        assert_eq!(ack_frame.v1.unwrap().keep_alive.unwrap().ack, Some(true));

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

        let srv_resp_raw = transport.read_raw_frame().await.unwrap();
        let srv_resp = OfflineFrame::decode(srv_resp_raw.as_slice()).unwrap();
        assert_eq!(
            srv_resp.v1.unwrap().connection_response.unwrap().response,
            Some(ResponseStatus::Accept as i32)
        );
        transport.install_session_keys(keys);

        let _ = next_non_empty_event(&mut transport).await;
        let pke = build_paired_key_encryption(&client_id, transport.auth_key(), None).unwrap();
        transport.send_transfer_setup_frame(&pke).await.unwrap();
        let _ = next_non_empty_event(&mut transport).await;
        let pkr = build_paired_key_result(PairedKeyStatus::Unable);
        transport.send_transfer_setup_frame(&pkr).await.unwrap();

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
        let _ = next_non_empty_event(&mut transport).await;
        let intro = make_text_intro("legacy", 321, 5);
        transport.send_transfer_setup_frame(&intro).await.unwrap();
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
