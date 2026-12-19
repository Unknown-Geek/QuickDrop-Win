#![allow(dead_code)] // Wired into NearbyConnection in Step 3.

//! SecureMessage encryption/decryption for Quick Share's UKEY2 transport.
//!
//! Mirrors `encryptAndSendOfflineFrame` and
//! `decryptAndProcessReceivedSecureMessage` in `NearbyConnection.swift`.

use prost::Message;

use crate::crypto::{
    aes_256_cbc_decrypt, aes_256_cbc_encrypt, hmac_sha256, random_array, verify_hmac_sha256,
};
use crate::error::{NearbyError, Result};
use crate::proto::nearby_connections::OfflineFrame;
use crate::proto::secure_message::{EncScheme, Header, HeaderAndBody, SecureMessage, SigScheme};
use crate::proto::securegcm::{DeviceToDeviceMessage, GcmMetadata, Type as MetadataType};
use crate::ukey2::SessionKeys;

pub struct SecureChannel {
    encrypt_key: [u8; 32],
    decrypt_key: [u8; 32],
    send_hmac_key: [u8; 32],
    recv_hmac_key: [u8; 32],
    server_seq: i32,
    client_seq: i32,
}

impl SecureChannel {
    pub fn new(keys: &SessionKeys) -> Self {
        Self {
            encrypt_key: keys.encrypt_key,
            decrypt_key: keys.decrypt_key,
            send_hmac_key: keys.send_hmac_key,
            recv_hmac_key: keys.recv_hmac_key,
            server_seq: 0,
            client_seq: 0,
        }
    }

    pub fn client_seq(&self) -> i32 {
        self.client_seq
    }

    pub fn server_seq(&self) -> i32 {
        self.server_seq
    }

    /// Encrypts a serialized `OfflineFrame` into a SecureMessage frame.
    pub fn encrypt_frame_bytes(&mut self, frame_bytes: &[u8]) -> Result<Vec<u8>> {
        self.server_seq = self
            .server_seq
            .checked_add(1)
            .ok_or_else(|| NearbyError::protocol("sequence number overflow"))?;

        let d2d = DeviceToDeviceMessage {
            message: Some(frame_bytes.to_vec()),
            sequence_number: Some(self.server_seq),
        };
        let serialized_msg = encode_message(&d2d)?;
        let iv = random_array::<16>();
        let ciphertext = aes_256_cbc_encrypt(&self.encrypt_key, &iv, &serialized_msg)?;

        let gcm_metadata = GcmMetadata {
            r#type: MetadataType::DeviceToDeviceMessage as i32,
            version: Some(1),
        };
        let header = Header {
            signature_scheme: SigScheme::HmacSha256 as i32,
            encryption_scheme: EncScheme::Aes256Cbc as i32,
            verification_key_id: None,
            decryption_key_id: None,
            iv: Some(iv.to_vec()),
            public_metadata: Some(encode_message(&gcm_metadata)?),
            associated_data_length: None,
        };
        let header_and_body = HeaderAndBody {
            header,
            body: ciphertext,
        };
        let header_and_body_bytes = encode_message(&header_and_body)?;
        let signature = hmac_sha256(&self.send_hmac_key, &header_and_body_bytes);
        let smsg = SecureMessage {
            header_and_body: header_and_body_bytes,
            signature: signature.to_vec(),
        };
        encode_message(&smsg)
    }

    pub fn encrypt_offline_frame(&mut self, frame: &OfflineFrame) -> Result<Vec<u8>> {
        self.encrypt_frame_bytes(&encode_message(frame)?)
    }

    /// Decrypts a SecureMessage frame. Returns `Ok(None)` for duplicate/stale
    /// sequence numbers, which are silently ignored like the Swift client does.
    pub fn decrypt_frame_bytes(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        let smsg = SecureMessage::decode(frame)
            .map_err(|e| NearbyError::protocol(format!("invalid SecureMessage: {e}")))?;
        if !verify_hmac_sha256(&self.recv_hmac_key, &smsg.header_and_body, &smsg.signature) {
            return Err(NearbyError::protocol("Signature mismatch"));
        }
        let header_and_body = HeaderAndBody::decode(smsg.header_and_body.as_slice())
            .map_err(|e| NearbyError::protocol(format!("invalid HeaderAndBody: {e}")))?;
        let iv = header_and_body
            .header
            .iv
            .as_deref()
            .ok_or(NearbyError::RequiredFieldMissing("header.iv"))?;
        let decrypted = aes_256_cbc_decrypt(&self.decrypt_key, iv, &header_and_body.body)?;
        let d2d = DeviceToDeviceMessage::decode(decrypted.as_slice())
            .map_err(|e| NearbyError::protocol(format!("invalid DeviceToDeviceMessage: {e}")))?;
        let (Some(message), Some(sequence_number)) = (d2d.message, d2d.sequence_number) else {
            return Err(NearbyError::RequiredFieldMissing(
                "d2dMessage.message|sequenceNumber",
            ));
        };
        let expected = self
            .client_seq
            .checked_add(1)
            .ok_or_else(|| NearbyError::protocol("sequence number overflow"))?;
        if sequence_number == expected {
            self.client_seq = sequence_number;
        } else if sequence_number <= self.client_seq {
            return Ok(None);
        } else {
            return Err(NearbyError::protocol(format!(
                "Wrong sequence number. Expected {expected}, got {sequence_number}"
            )));
        }
        Ok(Some(message))
    }

    pub fn decrypt_frame(&mut self, frame: &[u8]) -> Result<Option<OfflineFrame>> {
        let Some(message) = self.decrypt_frame_bytes(frame)? else {
            return Ok(None);
        };
        let offline = OfflineFrame::decode(message.as_slice())
            .map_err(|e| NearbyError::protocol(format!("invalid OfflineFrame: {e}")))?;
        Ok(Some(offline))
    }
}

pub fn encode_message<T: Message>(message: &T) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(message.encoded_len());
    message
        .encode(&mut buf)
        .map_err(|e| NearbyError::protocol(format!("protobuf encode failed: {e}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::nearby_connections::{
        offline_frame, v1_frame, KeepAliveFrame, OfflineFrame, V1Frame,
    };

    fn test_keys() -> (SessionKeys, SessionKeys) {
        let client = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: [2; 32],
            decrypt_key: [3; 32],
            send_hmac_key: [4; 32],
            recv_hmac_key: [5; 32],
        };
        let server = SessionKeys {
            auth_key: [1; 32],
            pin_code: "1234".into(),
            encrypt_key: client.decrypt_key,
            decrypt_key: client.encrypt_key,
            send_hmac_key: client.recv_hmac_key,
            recv_hmac_key: client.send_hmac_key,
        };
        (client, server)
    }

    fn keepalive(ack: bool) -> OfflineFrame {
        OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::KeepAlive as i32),
                keep_alive: Some(KeepAliveFrame {
                    ack: Some(ack),
                    seq_num: None,
                }),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn encrypt_decrypt_round_trip_and_sequence_handling() {
        let (client_keys, server_keys) = test_keys();
        let mut client = SecureChannel::new(&client_keys);
        let mut server = SecureChannel::new(&server_keys);

        let frame = keepalive(false);
        let raw = client.encrypt_offline_frame(&frame).unwrap();
        assert_eq!(client.server_seq(), 1);
        let decoded = server.decrypt_frame(&raw).unwrap().unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(server.client_seq(), 1);

        // Replaying the same frame is silently ignored.
        assert!(server.decrypt_frame(&raw).unwrap().is_none());

        // Sequence gaps are protocol errors.
        let _ = client.encrypt_offline_frame(&keepalive(true)).unwrap();
        let raw3 = client.encrypt_offline_frame(&keepalive(false)).unwrap();
        let err = server.decrypt_frame(&raw3).unwrap_err();
        assert!(matches!(err, NearbyError::Protocol(_)));
    }

    #[test]
    fn tampered_signature_and_ciphertext_are_rejected() {
        let (client_keys, server_keys) = test_keys();
        let mut client = SecureChannel::new(&client_keys);
        let mut server = SecureChannel::new(&server_keys);
        let raw = client.encrypt_offline_frame(&keepalive(true)).unwrap();

        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(server.decrypt_frame(&tampered).is_err());

        // Fresh server: bad ciphertext with valid HMAC must still fail.
        let mut smsg = SecureMessage::decode(raw.as_slice()).unwrap();
        smsg.signature = vec![0u8; 32];
        let err = server
            .decrypt_frame(&encode_message(&smsg).unwrap())
            .unwrap_err();
        assert!(matches!(err, NearbyError::Protocol(_)));
    }

    #[test]
    fn malformed_secure_message_rejected() {
        let (_, server_keys) = test_keys();
        let mut server = SecureChannel::new(&server_keys);
        assert!(server.decrypt_frame(&[0xff, 0xff, 0xff]).is_err());
    }
}
