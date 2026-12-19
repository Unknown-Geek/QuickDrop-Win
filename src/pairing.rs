#![allow(dead_code)] // Wired into QR pairing flow in Step 3+.

//! QR pairing token helpers, mirroring `PairingToken.swift`.

use crate::crypto::{random_bytes, url_safe_base64_encode};
use crate::model::PairingUseCase;

pub fn generate_token() -> String {
    url_safe_base64_encode(&random_bytes(16))
}

pub fn qr_payload(token: &str, receiver_fingerprint: &str, use_case: PairingUseCase) -> String {
    format!(
        "quickdrop://pair?token={token}&usecase={}&receiver={}",
        use_case.raw_value(),
        receiver_fingerprint
    )
}

/// A parsed `quickdrop://pair` QR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPairingQr {
    pub token: String,
    pub use_case: PairingUseCase,
    pub receiver: String,
}

pub fn parse_qr_payload(payload: &str) -> Option<ParsedPairingQr> {
    let rest = payload.strip_prefix("quickdrop://pair?")?;
    let mut token = None;
    let mut use_case = None;
    let mut receiver = None;
    for pair in rest.split('&') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "token" => token = Some(value.to_string()),
            "usecase" => use_case = PairingUseCase::from_raw(value),
            "receiver" => receiver = Some(value.to_ascii_lowercase()),
            _ => {}
        }
    }
    Some(ParsedPairingQr {
        token: token?,
        use_case: use_case?,
        receiver: receiver?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_16_random_bytes_base64url() {
        let token = generate_token();
        assert_eq!(token.len(), 22);
        assert!(!token.contains('='));
        let decoded = crate::crypto::url_safe_base64_decode(&token).unwrap();
        assert_eq!(decoded.len(), 16);
        assert_ne!(token, generate_token());
    }

    #[test]
    fn qr_payload_round_trip() {
        for use_case in [
            PairingUseCase::NotificationSync,
            PairingUseCase::ClipboardSync,
        ] {
            let token = generate_token();
            let payload = qr_payload(&token, "aabbccddeeff", use_case);
            assert_eq!(
                payload,
                format!(
                    "quickdrop://pair?token={token}&usecase={}&receiver=aabbccddeeff",
                    use_case.raw_value()
                )
            );
            let parsed = parse_qr_payload(&payload).unwrap();
            assert_eq!(parsed.token, token);
            assert_eq!(parsed.use_case, use_case);
            assert_eq!(parsed.receiver, "aabbccddeeff");
        }
        assert!(parse_qr_payload("https://example.com").is_none());
        assert!(parse_qr_payload("quickdrop://pair?token=x").is_none());
    }
}
