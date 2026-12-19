//! QR pairing token helpers and terminal QR rendering, mirroring
//! `PairingToken.swift` and `PairingQrSheetManager.swift`.

use qrcode::{Color, QrCode};

use crate::crypto::{random_bytes, sha256, url_safe_base64_encode};
use crate::model::PairingUseCase;

/// Controls which incoming QR pairing setup requests are auto-approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMode {
    /// Reject unsolicited pairing setup requests (tell the user to pass `--pair`).
    Disabled,
    /// Approve setup requests for either notification sync or clipboard sync.
    Any,
    /// Approve setup requests only for the specified use case.
    Only(PairingUseCase),
}

impl PairingMode {
    pub fn allows(self, use_case: PairingUseCase) -> bool {
        match self {
            Self::Disabled => false,
            Self::Any => true,
            Self::Only(allowed) => allowed == use_case,
        }
    }
}

pub fn generate_token() -> String {
    url_safe_base64_encode(&random_bytes(16))
}

pub fn pin_hash(token: &str) -> [u8; 32] {
    sha256(token.trim().as_bytes())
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

#[allow(dead_code)] // Used by outbound pairing helpers and tests.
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

/// Renders a QR code using Unicode half-block characters with a 2-module quiet
/// zone (inverted white-on-black contrast so dark terminals remain scannable).
pub fn render_terminal_qr(payload: &str) -> Option<String> {
    let code = QrCode::new(payload.as_bytes()).ok()?;
    let width = code.width();
    let quiet = 2usize;
    let total = width + quiet * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + width || y >= quiet + width {
            false
        } else {
            code[(x - quiet, y - quiet)] == Color::Dark
        }
    };

    let mut out = String::new();
    let mut y = 0;
    while y < total {
        for x in 0..total {
            // Render light modules as bright blocks and dark modules as spaces
            // so a black QR sits cleanly inside a white quiet zone on dark terminals.
            let top_light = !is_dark(x, y);
            let bottom_light = if y + 1 < total {
                !is_dark(x, y + 1)
            } else {
                true
            };
            let ch = match (top_light, bottom_light) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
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

    #[test]
    fn pairing_mode_filters_use_cases() {
        assert!(!PairingMode::Disabled.allows(PairingUseCase::NotificationSync));
        assert!(!PairingMode::Disabled.allows(PairingUseCase::ClipboardSync));
        assert!(PairingMode::Any.allows(PairingUseCase::NotificationSync));
        assert!(PairingMode::Any.allows(PairingUseCase::ClipboardSync));
        assert!(
            PairingMode::Only(PairingUseCase::ClipboardSync).allows(PairingUseCase::ClipboardSync)
        );
        assert!(!PairingMode::Only(PairingUseCase::ClipboardSync)
            .allows(PairingUseCase::NotificationSync));
    }

    #[test]
    fn terminal_qr_renders_rectangular_block_grid() {
        let payload = qr_payload(
            &generate_token(),
            "aabbccddeeff",
            PairingUseCase::ClipboardSync,
        );
        let rendered = render_terminal_qr(&payload).unwrap();
        let lines: Vec<&str> = rendered.lines().collect();
        assert!(lines.len() >= 10);
        let expected_width = lines[0].chars().count();
        assert!(lines.iter().all(|l| l.chars().count() == expected_width));
        assert!(lines[0].chars().all(|c| c == '█'));
    }
}
