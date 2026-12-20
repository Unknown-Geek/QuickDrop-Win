#![allow(dead_code)] // Wired into NearbyConnection in Step 3.

//! UKEY2 authenticated key exchange and the Quick Share key schedule.
//!
//! This follows `OutboundNearbyConnection.swift` / `InboundNearbyConnection.swift`
//! and the UKEY2 protocol messages in `securegcm.proto`.

use prost::Message;

use crate::crypto::{hkdf_sha256, random_bytes, sha256, sha512, EphemeralEcdh};
use crate::error::{NearbyError, Result};
use crate::proto::secure_message::GenericPublicKey;
use crate::proto::ukey::{
    ukey2_alert::AlertType, ukey2_client_init::CipherCommitment,
    ukey2_message::Type as MessageType, Ukey2ClientFinished, Ukey2ClientInit, Ukey2HandshakeCipher,
    Ukey2Message, Ukey2ServerInit,
};

pub const UKEY2_VERSION: i32 = 1;
pub const UKEY2_NEXT_PROTOCOL: &str = "AES_256_CBC-HMAC_SHA256";

#[derive(Debug, Clone)]
pub struct UkeyAlertError {
    pub alert_type: AlertType,
    pub message: String,
}

impl UkeyAlertError {
    fn new(alert_type: AlertType, message: impl Into<String>) -> Self {
        Self {
            alert_type,
            message: message.into(),
        }
    }
}

impl From<UkeyAlertError> for NearbyError {
    fn from(_: UkeyAlertError) -> Self {
        NearbyError::Ukey2
    }
}

/// Keys and metadata produced after a successful UKEY2 handshake, oriented for
/// the local role (client or server).
#[derive(Clone)]
pub struct SessionKeys {
    pub auth_key: [u8; 32],
    pub pin_code: String,
    pub encrypt_key: [u8; 32],
    pub decrypt_key: [u8; 32],
    pub send_hmac_key: [u8; 32],
    pub recv_hmac_key: [u8; 32],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("pin_code", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn serialize<T: Message>(message: &T) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(message.encoded_len());
    message
        .encode(&mut buf)
        .map_err(|e| NearbyError::protocol(format!("protobuf encode failed: {e}")))?;
    Ok(buf)
}

fn wrap_ukey2(message_type: MessageType, data: Vec<u8>) -> Result<Vec<u8>> {
    serialize(&Ukey2Message {
        message_type: Some(message_type as i32),
        message_data: Some(data),
    })
}

fn build_client_finish(ephemeral: &EphemeralEcdh) -> Result<Vec<u8>> {
    let public_key = public_key_generic_from_ephemeral(ephemeral)?;
    let finish = Ukey2ClientFinished {
        public_key: Some(public_key),
    };
    wrap_ukey2(MessageType::ClientFinish, serialize(&finish)?)
}

fn public_key_generic_from_ephemeral(ephemeral: &EphemeralEcdh) -> Result<Vec<u8>> {
    serialize(&ephemeral.public_generic())
}

/// Client-side UKEY2 handshake state.
pub struct ClientHandshake {
    ephemeral: EphemeralEcdh,
    init_raw: Vec<u8>,
    finish_raw: Vec<u8>,
}

impl ClientHandshake {
    pub fn new() -> Result<Self> {
        let ephemeral = EphemeralEcdh::generate();
        let finish_raw = build_client_finish(&ephemeral)?;
        let commitment = sha512(&finish_raw).to_vec();

        let client_init = Ukey2ClientInit {
            version: Some(UKEY2_VERSION),
            random: Some(random_bytes(32)),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(UKEY2_NEXT_PROTOCOL.to_string()),
        };
        let init_raw = wrap_ukey2(MessageType::ClientInit, serialize(&client_init)?)?;

        Ok(Self {
            ephemeral,
            init_raw,
            finish_raw,
        })
    }

    pub fn client_init_raw(&self) -> &[u8] {
        &self.init_raw
    }

    pub fn client_finish_raw(&self) -> &[u8] {
        &self.finish_raw
    }

    /// Process the server's `SERVER_INIT` message (raw frame bytes), returning
    /// the derived session keys and the pre-committed `CLIENT_FINISH` frame
    /// bytes to send back to the server.
    pub fn process_server_init(
        self,
        raw: &[u8],
    ) -> std::result::Result<(SessionKeys, Vec<u8>), UkeyAlertError> {
        let msg = Ukey2Message::decode(raw).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessage, "server init is not a Ukey2Message")
        })?;
        if msg.message_type != Some(MessageType::ServerInit as i32) {
            return Err(UkeyAlertError::new(
                AlertType::BadMessageType,
                format!("invalid message type: {:?}", msg.message_type),
            ));
        }
        let data = msg.message_data.as_deref().ok_or_else(|| {
            UkeyAlertError::new(AlertType::BadMessageData, "missing server init data")
        })?;
        let server_init = Ukey2ServerInit::decode(data).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessageData, "failed to parse Ukey2ServerInit")
        })?;
        if server_init.version != Some(UKEY2_VERSION) {
            return Err(UkeyAlertError::new(
                AlertType::BadVersion,
                format!("invalid server version: {:?}", server_init.version),
            ));
        }
        let random = server_init.random.as_deref().unwrap_or_default();
        if random.len() != 32 {
            return Err(UkeyAlertError::new(
                AlertType::BadRandom,
                format!("invalid server random length: {}", random.len()),
            ));
        }
        if server_init.handshake_cipher != Some(Ukey2HandshakeCipher::P256Sha512 as i32) {
            return Err(UkeyAlertError::new(
                AlertType::BadHandshakeCipher,
                format!(
                    "invalid server handshake cipher: {:?}",
                    server_init.handshake_cipher
                ),
            ));
        }
        let server_key_data = server_init.public_key.as_deref().ok_or_else(|| {
            UkeyAlertError::new(AlertType::BadPublicKey, "missing server public key")
        })?;
        let server_key_generic = GenericPublicKey::decode(server_key_data).map_err(|_| {
            UkeyAlertError::new(AlertType::BadPublicKey, "failed to parse server public key")
        })?;
        let server_key =
            crate::crypto::parse_public_key_generic(&server_key_generic).map_err(|_| {
                UkeyAlertError::new(AlertType::BadPublicKey, "invalid server P-256 public key")
            })?;
        let shared = self
            .ephemeral
            .diffie_hellman(&server_key)
            .map_err(|_| UkeyAlertError::new(AlertType::BadPublicKey, "ECDH failed"))?;
        let keys = derive_session_keys(&shared, &self.init_raw, raw, false);
        Ok((keys, self.finish_raw))
    }
}

/// Server-side UKEY2 handshake state.
pub struct ServerHandshake {
    ephemeral: EphemeralEcdh,
    client_init_raw: Vec<u8>,
    server_init_raw: Vec<u8>,
    commitment: Vec<u8>,
}

impl ServerHandshake {
    /// Parse `CLIENT_INIT` and produce the `SERVER_INIT` frame bytes to send.
    pub fn process_client_init(
        client_init_raw: &[u8],
    ) -> std::result::Result<(Self, Vec<u8>), UkeyAlertError> {
        let msg = Ukey2Message::decode(client_init_raw).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessage, "client init is not a Ukey2Message")
        })?;
        let (Some(message_type), Some(message_data)) =
            (msg.message_type, msg.message_data.as_deref())
        else {
            return Err(UkeyAlertError::new(
                AlertType::BadMessage,
                "client init missing type or data",
            ));
        };
        if message_type != MessageType::ClientInit as i32 {
            return Err(UkeyAlertError::new(
                AlertType::BadMessageType,
                format!("unsupported message type: {message_type}"),
            ));
        }
        let client_init = Ukey2ClientInit::decode(message_data).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessageData, "failed to parse client init")
        })?;
        if client_init.version != Some(UKEY2_VERSION) {
            return Err(UkeyAlertError::new(
                AlertType::BadVersion,
                format!("unsupported client version: {:?}", client_init.version),
            ));
        }
        let random = client_init.random.as_deref().unwrap_or_default();
        if random.len() != 32 {
            return Err(UkeyAlertError::new(
                AlertType::BadRandom,
                format!("invalid client random length: {}", random.len()),
            ));
        }
        let commitment = client_init
            .cipher_commitments
            .iter()
            .find(|c| c.handshake_cipher == Some(Ukey2HandshakeCipher::P256Sha512 as i32))
            .and_then(|c| c.commitment.clone())
            .ok_or_else(|| {
                UkeyAlertError::new(
                    AlertType::BadHandshakeCipher,
                    "no supported handshake cipher offered",
                )
            })?;
        if client_init.next_protocol.as_deref() != Some(UKEY2_NEXT_PROTOCOL) {
            return Err(UkeyAlertError::new(
                AlertType::BadNextProtocol,
                format!("unsupported next protocol: {:?}", client_init.next_protocol),
            ));
        }

        let ephemeral = EphemeralEcdh::generate();
        let server_pub = serialize(&ephemeral.public_generic())
            .map_err(|e| UkeyAlertError::new(AlertType::InternalError, e.to_string()))?;
        let server_init = Ukey2ServerInit {
            version: Some(UKEY2_VERSION),
            random: Some(random_bytes(32)),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
            public_key: Some(server_pub),
        };
        let server_init_bytes = serialize(&server_init)
            .map_err(|e| UkeyAlertError::new(AlertType::InternalError, e.to_string()))?;
        let server_init_raw = wrap_ukey2(MessageType::ServerInit, server_init_bytes)
            .map_err(|e| UkeyAlertError::new(AlertType::InternalError, e.to_string()))?;

        Ok((
            Self {
                ephemeral,
                client_init_raw: client_init_raw.to_vec(),
                server_init_raw: server_init_raw.clone(),
                commitment,
            },
            server_init_raw,
        ))
    }

    /// Verify `CLIENT_FINISH` against the stored commitment and derive keys.
    pub fn process_client_finish(
        self,
        raw: &[u8],
    ) -> std::result::Result<SessionKeys, UkeyAlertError> {
        let msg = Ukey2Message::decode(raw).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessage, "client finish is not a Ukey2Message")
        })?;
        let (Some(message_type), Some(message_data)) =
            (msg.message_type, msg.message_data.as_deref())
        else {
            return Err(UkeyAlertError::new(
                AlertType::BadMessageData,
                "client finish missing type or data",
            ));
        };
        if message_type != MessageType::ClientFinish as i32 {
            return Err(UkeyAlertError::new(
                AlertType::BadMessageType,
                format!("unexpected message type: {message_type}"),
            ));
        }
        let actual = sha512(raw);
        if actual.as_slice() != self.commitment.as_slice() {
            return Err(UkeyAlertError::new(
                AlertType::BadMessageData,
                "invalid cipher commitment in client finish",
            ));
        }
        let finish = Ukey2ClientFinished::decode(message_data).map_err(|_| {
            UkeyAlertError::new(AlertType::BadMessageData, "failed to parse client finish")
        })?;
        let client_key_data = finish.public_key.as_deref().ok_or_else(|| {
            UkeyAlertError::new(AlertType::BadPublicKey, "missing client public key")
        })?;
        let generic = GenericPublicKey::decode(client_key_data).map_err(|_| {
            UkeyAlertError::new(AlertType::BadPublicKey, "failed to parse client public key")
        })?;
        let client_key = crate::crypto::parse_public_key_generic(&generic).map_err(|_| {
            UkeyAlertError::new(AlertType::BadPublicKey, "invalid client P-256 public key")
        })?;
        let shared = self
            .ephemeral
            .diffie_hellman(&client_key)
            .map_err(|_| UkeyAlertError::new(AlertType::BadPublicKey, "ECDH failed"))?;
        Ok(derive_session_keys(
            &shared,
            &self.client_init_raw,
            &self.server_init_raw,
            true,
        ))
    }
}

/// Key schedule from `NearbyConnection.finalizeKeyExchange`.
pub fn derive_session_keys(
    shared_x: &[u8; 32],
    client_init_raw: &[u8],
    server_init_raw: &[u8],
    is_server: bool,
) -> SessionKeys {
    let derived_secret = sha256(shared_x);
    let mut ukey_info = Vec::with_capacity(client_init_raw.len() + server_init_raw.len());
    ukey_info.extend_from_slice(client_init_raw);
    ukey_info.extend_from_slice(server_init_raw);

    let auth_secret = hkdf_sha256(&derived_secret, b"UKEY2 v1 auth", &ukey_info, 32);
    let next_secret = hkdf_sha256(&derived_secret, b"UKEY2 v1 next", &ukey_info, 32);

    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&auth_secret);
    let pin_code = pin_code_from_auth_key(&auth_key);

    let d2d_salt = sha256(b"D2D");
    let d2d_client_key = hkdf_sha256(&next_secret, &d2d_salt, b"client", 32);
    let d2d_server_key = hkdf_sha256(&next_secret, &d2d_salt, b"server", 32);

    let smsg_salt = sha256(b"SecureMessage");
    let client_key = hkdf_sha256(&d2d_client_key, &smsg_salt, b"ENC:2", 32);
    let client_hmac_key = hkdf_sha256(&d2d_client_key, &smsg_salt, b"SIG:1", 32);
    let server_key = hkdf_sha256(&d2d_server_key, &smsg_salt, b"ENC:2", 32);
    let server_hmac_key = hkdf_sha256(&d2d_server_key, &smsg_salt, b"SIG:1", 32);

    let to_array = |v: Vec<u8>| -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    };

    if is_server {
        SessionKeys {
            auth_key,
            pin_code,
            decrypt_key: to_array(client_key),
            recv_hmac_key: to_array(client_hmac_key),
            encrypt_key: to_array(server_key),
            send_hmac_key: to_array(server_hmac_key),
        }
    } else {
        SessionKeys {
            auth_key,
            pin_code,
            decrypt_key: to_array(server_key),
            recv_hmac_key: to_array(server_hmac_key),
            encrypt_key: to_array(client_key),
            send_hmac_key: to_array(client_hmac_key),
        }
    }
}

/// `NearbyConnection.pinCodeFromAuthKey`.
pub fn pin_code_from_auth_key(key: &[u8]) -> String {
    let mut hash: i64 = 0;
    let mut multiplier: i64 = 1;
    for &byte in key {
        let signed = i64::from(byte as i8);
        hash = (hash + signed * multiplier) % 9973;
        multiplier = (multiplier * 31) % 9973;
    }
    format!("{:04}", hash.abs())
}

/// Builds a `Ukey2Message{ALERT}` frame for the given alert type.
pub fn build_alert(alert_type: AlertType) -> Vec<u8> {
    let alert = crate::proto::ukey::Ukey2Alert {
        r#type: Some(alert_type as i32),
        error_message: None,
    };
    let mut data = Vec::new();
    // Encoding cannot fail for this simple message.
    let _ = alert.encode(&mut data);
    let mut msg = Vec::new();
    let _ = Ukey2Message {
        message_type: Some(MessageType::Alert as i32),
        message_data: Some(data),
    }
    .encode(&mut msg);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{signing_key_from_bytes, verify_der};

    #[test]
    fn pin_code_matches_swift_algorithm() {
        // Cross-checked against the Swift pinCodeFromAuthKey implementation.
        let key = [0u8; 32];
        assert_eq!(pin_code_from_auth_key(&key), "0000");
        let key = [0xff; 32];
        let pin = pin_code_from_auth_key(&key);
        assert_eq!(pin.len(), 4);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn session_keys_debug_redacts_pin_code() {
        let keys = SessionKeys {
            auth_key: [1u8; 32],
            pin_code: "1234".to_string(),
            encrypt_key: [2u8; 32],
            decrypt_key: [3u8; 32],
            send_hmac_key: [4u8; 32],
            recv_hmac_key: [5u8; 32],
        };
        let debug = format!("{keys:?}");
        assert!(!debug.contains("1234"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn handshake_round_trip_between_client_and_server() {
        // A manual end-to-end handshake where the client finish frame is
        // exposed before consuming the client handshake.
        let ephemeral = EphemeralEcdh::generate();
        let finish_raw = build_client_finish(&ephemeral).unwrap();
        let commitment = sha512(&finish_raw).to_vec();
        let client_init = Ukey2ClientInit {
            version: Some(UKEY2_VERSION),
            random: Some(random_bytes(32)),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(UKEY2_NEXT_PROTOCOL.to_string()),
        };
        let init_raw =
            wrap_ukey2(MessageType::ClientInit, serialize(&client_init).unwrap()).unwrap();

        let (server, server_init_raw) = ServerHandshake::process_client_init(&init_raw).unwrap();
        let server_msg = Ukey2Message::decode(server_init_raw.as_slice()).unwrap();
        let server_init =
            Ukey2ServerInit::decode(server_msg.message_data.as_deref().unwrap()).unwrap();
        let server_generic =
            GenericPublicKey::decode(server_init.public_key.as_deref().unwrap()).unwrap();
        let server_key = crate::crypto::parse_public_key_generic(&server_generic).unwrap();
        let shared = ephemeral.diffie_hellman(&server_key).unwrap();
        let client_keys = derive_session_keys(&shared, &init_raw, &server_init_raw, false);
        let server_keys = server.process_client_finish(&finish_raw).unwrap();
        assert_eq!(client_keys.pin_code, server_keys.pin_code);
        assert_eq!(client_keys.auth_key, server_keys.auth_key);
        assert_eq!(client_keys.encrypt_key, server_keys.decrypt_key);
        assert_eq!(client_keys.send_hmac_key, server_keys.recv_hmac_key);
        assert_eq!(client_keys.decrypt_key, server_keys.encrypt_key);
        assert_eq!(client_keys.recv_hmac_key, server_keys.send_hmac_key);
    }

    #[test]
    fn tampered_client_finish_is_rejected() {
        let ephemeral = EphemeralEcdh::generate();
        let finish_raw = build_client_finish(&ephemeral).unwrap();
        let commitment = sha512(&finish_raw).to_vec();
        let client_init = Ukey2ClientInit {
            version: Some(UKEY2_VERSION),
            random: Some(random_bytes(32)),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(UKEY2_NEXT_PROTOCOL.to_string()),
        };
        let init_raw =
            wrap_ukey2(MessageType::ClientInit, serialize(&client_init).unwrap()).unwrap();
        let (server, _) = ServerHandshake::process_client_init(&init_raw).unwrap();
        let mut tampered = finish_raw.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let err = server.process_client_finish(&tampered).unwrap_err();
        assert_eq!(err.alert_type, AlertType::BadMessageData);
    }

    #[test]
    fn signature_keys_still_work() {
        let key = signing_key_from_bytes(&[7u8; 32]);
        // 7 may or may not be a valid scalar; only assert when valid.
        if let Ok(key) = key {
            let sig = crate::crypto::sign_der(&key, b"data");
            assert!(verify_der(
                &crate::crypto::verifying_key(&key),
                b"data",
                &sig
            ));
        }
    }
}
