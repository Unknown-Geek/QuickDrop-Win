//! Inbound file, plain text, URL, and Wi-Fi credential transfers with
//! PIN-verified consent and optional device trusting.

use anyhow::Result;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;

use crate::connection::{InboundSession, SessionEvent};
use crate::error::NearbyError;
use crate::model::{FileMetadata, RemoteDeviceInfo, TransferMetadata, TransferType};
use crate::proto::nearby_sharing::{
    connection_response_frame::Status as SharingResponseStatus, FileMetadata as ProtoFileMetadata,
    TextMetadata, WifiCredentials,
};
use crate::secure_message::encode_message;
use crate::transfer::IncomingFileWriter;
use crate::trust::TrustStore;

use super::{
    reject_and_close, validate_peer_certificate_id, wait_for_bytes_payload, ConsentDecision,
    ConsentPromptRequest, IncomingEvent, SessionConfig, CONSENT_TIMEOUT,
};

pub(super) async fn handle_incoming_files<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    proto_files: Vec<ProtoFileMetadata>,
) -> Result<Option<IncomingEvent>> {
    let mut files = Vec::with_capacity(proto_files.len());
    let mut metadata_list = Vec::with_capacity(proto_files.len());
    for file in proto_files {
        let Some(payload_id) = file.payload_id else {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Err(NearbyError::RequiredFieldMissing("fileMetadata.payloadId").into());
        };
        let meta = FileMetadata {
            name: file.name.unwrap_or_else(|| "file".to_string()),
            size: file.size.unwrap_or(0),
            mime_type: file
                .mime_type
                .unwrap_or_else(|| "application/octet-stream".to_string()),
        };
        metadata_list.push(meta.clone());
        files.push((payload_id, meta));
    }

    let transfer_meta = TransferMetadata {
        files: metadata_list,
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: None,
        transfer_type: TransferType::File,
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let mut writer = match IncomingFileWriter::prepare(&config.save_dir, files) {
        Ok(writer) => writer,
        Err(e) => {
            reject_and_close(session, SharingResponseStatus::Reject).await;
            return Err(e.into());
        }
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    writer.create_files()?;
    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let receive_result: Result<()> = async {
        loop {
            match session.next_event().await {
                Ok(SessionEvent::FileChunk(chunk)) => {
                    if writer.write_file_chunk(&chunk)? {
                        break;
                    }
                }
                Ok(SessionEvent::BytesPayload { id, data }) => {
                    if let Some(done) = writer.write_bytes_file(id, &data)? {
                        if done {
                            break;
                        }
                    }
                }
                Ok(SessionEvent::Disconnected) => {
                    if writer.finalize_on_disconnect() {
                        break;
                    }
                    return Err(
                        NearbyError::protocol("peer disconnected before files completed").into(),
                    );
                }
                Ok(SessionEvent::TransferSetup(_)) => {}
                Err(e) => {
                    if writer.finalize_on_disconnect() {
                        tracing::info!(
                            "recovered completed file(s) from {device_name} after disconnect: {e}"
                        );
                        break;
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = receive_result {
        writer.finalize_on_disconnect();
        let _ = session.send_disconnection().await;
        return Err(e);
    }

    let _ = session.send_disconnection().await;
    tracing::debug!(
        "finished receiving {}/{} bytes across {} file(s) from {device_name}",
        writer.bytes_transferred,
        writer.total_bytes,
        writer.saved_files.len()
    );
    Ok(Some(IncomingEvent::FileTransferComplete {
        sender_name: device_name.to_string(),
        saved_files: writer.saved_files,
    }))
}

pub(super) async fn handle_incoming_text_or_url<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    text_meta: &TextMetadata,
    is_url: bool,
) -> Result<Option<IncomingEvent>> {
    let Some(expected_payload_id) = text_meta.payload_id else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::RequiredFieldMissing("textMetadata.payloadId").into());
    };

    let transfer_meta = TransferMetadata {
        files: Vec::new(),
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: text_meta.text_title.clone(),
        transfer_type: if is_url {
            TransferType::Url
        } else {
            TransferType::Text
        },
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let payload_bytes = wait_for_bytes_payload(session, expected_payload_id).await?;
    let _ = session.send_disconnection().await;
    let text = String::from_utf8(payload_bytes)
        .map_err(|_| NearbyError::protocol("incoming text payload is not valid UTF-8"))?;

    if is_url {
        Ok(Some(IncomingEvent::Url {
            url: text,
            sender_name: device_name.to_string(),
        }))
    } else {
        Ok(Some(IncomingEvent::ClipboardText {
            text,
            sender_name: device_name.to_string(),
        }))
    }
}

pub(super) async fn handle_incoming_wifi<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut InboundSession<S>,
    trust_store: &TrustStore,
    config: &SessionConfig,
    device_info: Option<RemoteDeviceInfo>,
    device_name: &str,
    ssid: &str,
    payload_id: Option<i64>,
) -> Result<Option<IncomingEvent>> {
    let Some(expected_payload_id) = payload_id else {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Err(NearbyError::RequiredFieldMissing("wifiMetadata.payloadId").into());
    };

    let transfer_meta = TransferMetadata {
        files: Vec::new(),
        id: format!("{:x}", rand::random::<u64>()),
        pin_code: session.pin_code().map(str::to_string),
        text_description: Some(ssid.to_string()),
        transfer_type: TransferType::WifiPassword,
        allows_to_be_added_as_trusted_device: session.peer_certificate().is_some(),
        is_clipboard_sync: false,
    };

    let decision = obtain_consent(session, config, device_name, &transfer_meta).await;
    if !decision.accept {
        reject_and_close(session, SharingResponseStatus::Reject).await;
        return Ok(None);
    }

    if decision.trust_device {
        persist_transfer_trust(session, trust_store, device_info.as_ref(), device_name);
    }

    session
        .send_connection_response(SharingResponseStatus::Accept)
        .await?;

    let payload_bytes = wait_for_bytes_payload(session, expected_payload_id).await?;
    let _ = session.send_disconnection().await;

    let password = WifiCredentials::decode(payload_bytes.as_slice())
        .ok()
        .and_then(|creds| creds.password)
        .or_else(|| String::from_utf8(payload_bytes).ok())
        .unwrap_or_default();

    Ok(Some(IncomingEvent::WifiCredentials {
        ssid: ssid.to_string(),
        password,
        sender_name: device_name.to_string(),
    }))
}

async fn obtain_consent<S: AsyncRead + AsyncWrite + Unpin>(
    session: &InboundSession<S>,
    config: &SessionConfig,
    device_name: &str,
    metadata: &TransferMetadata,
) -> ConsentDecision {
    if session.is_authenticated() && config.auto_accept_trusted {
        tracing::info!("auto-accepting transfer from trusted device {device_name}");
        return ConsentDecision {
            accept: true,
            trust_device: false,
        };
    }

    let (response_tx, response_rx) = oneshot::channel();
    let req = ConsentPromptRequest {
        device_name: device_name.to_string(),
        pin_code: metadata.pin_code.clone().unwrap_or_else(|| "?".to_string()),
        description: metadata.description(device_name),
        allows_trust: metadata.allows_to_be_added_as_trusted_device,
        response_tx,
    };
    if config.consent_tx.send(req).is_err() {
        tracing::warn!("consent handler unavailable; declining transfer from {device_name}");
        return ConsentDecision {
            accept: false,
            trust_device: false,
        };
    }

    match tokio::time::timeout(CONSENT_TIMEOUT, response_rx).await {
        Ok(Ok(decision)) => decision,
        _ => {
            tracing::info!("consent prompt timed out or canceled for {device_name}");
            ConsentDecision {
                accept: false,
                trust_device: false,
            }
        }
    }
}

/// Validates and stores the peer's certificate in [`TrustStore`] when the user
/// accepts and trusts a device during a PIN-verified transfer.
fn persist_transfer_trust<S: AsyncRead + AsyncWrite + Unpin>(
    session: &InboundSession<S>,
    trust_store: &TrustStore,
    device_info: Option<&RemoteDeviceInfo>,
    device_name: &str,
) {
    let Some(peer_cert) = session.peer_certificate() else {
        tracing::warn!("cannot trust {device_name}: peer did not present a QuickDrop certificate");
        return;
    };
    let Some(secret_id_hex) = validate_peer_certificate_id(peer_cert) else {
        tracing::warn!("cannot trust {device_name}: invalid certificate key ID");
        return;
    };
    if let Some(existing_bytes) = trust_store.find_trusted_key_hex(&secret_id_hex) {
        if let Ok(current_bytes) = encode_message(peer_cert) {
            if current_bytes != existing_bytes {
                tracing::warn!(
                    "refusing to overwrite trusted certificate for {device_name} ({secret_id_hex})"
                );
                return;
            }
        }
    }
    let mut trusted_device = device_info.cloned().unwrap_or_else(|| {
        RemoteDeviceInfo::new(
            Some(device_name.to_string()),
            None,
            None,
            true,
            None,
            false,
            false,
        )
    });
    trusted_device.is_quickdrop_peer = true;
    trusted_device.key_fingerprint = Some(secret_id_hex.clone());
    trust_store.add_trusted(peer_cert, &trusted_device, &[]);
    tracing::info!("added {device_name} ({secret_id_hex}) to trusted devices");
}
