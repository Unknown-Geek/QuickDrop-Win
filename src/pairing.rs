//! QR pairing token helpers, active pairing session guard, bitmap rendering
//! for the native Windows QR popup, and terminal fallback rendering.
//!
//! Mirrors `PairingToken.swift` and `PairingQrSheetManager.swift` (with a
//! stricter 2-minute active popup timeout to prevent popup spam on shared Wi-Fi).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qrcode::{Color, QrCode};

use crate::crypto::{random_bytes, sha256, url_safe_base64_encode};
use crate::model::PairingUseCase;
use crate::trust::TrustStore;

/// Maximum lifetime of an active QR pairing popup session.
pub const ACTIVE_PAIRING_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// Controls which incoming QR pairing setup requests are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMode {
    /// Reject incoming pairing setup requests.
    Disabled,
    /// Accept setup requests for either notification sync or clipboard sync.
    Any,
    /// Accept setup requests only for the specified use case.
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

/// Metadata for the single currently active QR pairing popup session.
#[derive(Debug, Clone)]
pub struct ActivePairingSession {
    pub id: u64,
    pub peer_fingerprint: String,
    pub created_at: Instant,
}

/// Ensures at most one QR pairing popup session is active at a time with a
/// 2-minute timeout, clearing pending trust entries on cancel or expiry.
#[derive(Clone)]
pub struct ActivePairingGuard {
    inner: Arc<Mutex<Option<ActivePairingSession>>>,
    next_id: Arc<AtomicU64>,
    timeout: Duration,
}

impl Default for ActivePairingGuard {
    fn default() -> Self {
        Self::new(ACTIVE_PAIRING_TIMEOUT)
    }
}

impl ActivePairingGuard {
    pub fn new(timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
            timeout,
        }
    }

    /// Reserves the single active pairing slot, expiring any timed-out session
    /// first. Returns `None` if another pairing session is still active.
    pub fn try_begin(&self, peer_fingerprint: &str, trust_store: &TrustStore) -> Option<u64> {
        let normalized = peer_fingerprint.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        let mut guard = self.inner.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            if existing.created_at.elapsed() >= self.timeout {
                let stale_fp = existing.peer_fingerprint.clone();
                *guard = None;
                drop(guard);
                trust_store.clear_pending_pairing_trust(&stale_fp);
                guard = self.inner.lock().unwrap();
            } else {
                return None;
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        *guard = Some(ActivePairingSession {
            id,
            peer_fingerprint: normalized,
            created_at: Instant::now(),
        });
        Some(id)
    }

    /// Releases the active slot when the specified session completes pairing.
    pub fn complete_for_peer(&self, peer_fingerprint: &str) -> Option<u64> {
        let normalized = peer_fingerprint.trim().to_ascii_lowercase();
        let mut guard = self.inner.lock().unwrap();
        if guard
            .as_ref()
            .is_some_and(|s| s.peer_fingerprint == normalized)
        {
            guard.take().map(|s| s.id)
        } else {
            None
        }
    }

    /// Cancels `session_id` if it is still active and discards its pending trust entry.
    pub fn cancel(&self, session_id: u64, trust_store: &TrustStore) -> bool {
        let expired_fp = {
            let mut guard = self.inner.lock().unwrap();
            if guard.as_ref().is_some_and(|s| s.id == session_id) {
                guard.take().map(|s| s.peer_fingerprint)
            } else {
                None
            }
        };
        if let Some(fp) = expired_fp {
            trust_store.clear_pending_pairing_trust(&fp);
            true
        } else {
            false
        }
    }

    /// Clears the active slot if it has timed out and discards its pending trust entry.
    #[allow(dead_code)] // Used by timeout helper and tests.
    pub fn clear_if_expired(&self, trust_store: &TrustStore) -> Option<u64> {
        let expired = {
            let mut guard = self.inner.lock().unwrap();
            if guard
                .as_ref()
                .is_some_and(|s| s.created_at.elapsed() >= self.timeout)
            {
                guard.take()
            } else {
                None
            }
        };
        if let Some(session) = expired {
            trust_store.clear_pending_pairing_trust(&session.peer_fingerprint);
            Some(session.id)
        } else {
            None
        }
    }

    #[cfg(test)]
    pub fn active_id(&self) -> Option<u64> {
        self.inner.lock().unwrap().as_ref().map(|s| s.id)
    }
}

/// Crisp nearest-neighbor 32-bit BGRA QR bitmap with a 4-module white quiet zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrBitmap {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// Renders `payload` as a high-contrast black-on-white BGRA bitmap scaled by an
/// exact integer factor so every QR module stays razor-sharp (`>= min_size_px`).
pub fn render_qr_bitmap(payload: &str, min_size_px: u32) -> Option<QrBitmap> {
    let code = QrCode::new(payload.as_bytes()).ok()?;
    let modules = code.width() as u32;
    let quiet = 4u32;
    let total_modules = modules + quiet * 2;
    let scale = min_size_px.max(1).div_ceil(total_modules).max(1);
    let size = total_modules * scale;

    let mut bgra = vec![255u8; (size * size * 4) as usize];
    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == Color::Dark {
                let start_x = (mx + quiet) * scale;
                let start_y = (my + quiet) * scale;
                for dy in 0..scale {
                    let row = (start_y + dy) * size * 4;
                    for dx in 0..scale {
                        let idx = (row + (start_x + dx) * 4) as usize;
                        bgra[idx] = 0;
                        bgra[idx + 1] = 0;
                        bgra[idx + 2] = 0;
                        bgra[idx + 3] = 255;
                    }
                }
            }
        }
    }

    Some(QrBitmap {
        width: size,
        height: size,
        bgra,
    })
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

    #[test]
    fn qr_bitmap_is_square_high_contrast_with_white_quiet_zone() {
        let payload = qr_payload(
            &generate_token(),
            "aabbccddeeff",
            PairingUseCase::NotificationSync,
        );
        let bmp = render_qr_bitmap(&payload, 280).unwrap();
        assert_eq!(bmp.width, bmp.height);
        assert!(bmp.width >= 280);
        assert_eq!(bmp.bgra.len(), (bmp.width * bmp.height * 4) as usize);
        // Corner pixel is inside the white quiet zone.
        assert_eq!(&bmp.bgra[0..4], &[255, 255, 255, 255]);
        // Must contain pure black modules.
        assert!(bmp.bgra.chunks_exact(4).any(|px| px == [0, 0, 0, 255]));
    }

    #[test]
    fn active_pairing_guard_enforces_single_session_cancel_and_timeout() {
        let trust = TrustStore::in_memory();
        let guard = ActivePairingGuard::new(Duration::from_millis(25));

        let id1 = guard.try_begin("AA11BB22CC33", &trust).unwrap();
        trust.register_pending_pairing_trust("aa11bb22cc33", "tok1", PairingUseCase::ClipboardSync);
        // Second peer is rejected while session 1 is active.
        assert!(guard.try_begin("dd44ee55ff66", &trust).is_none());
        assert_eq!(guard.active_id(), Some(id1));

        // Canceling clears slot and discards pending trust.
        assert!(guard.cancel(id1, &trust));
        assert_eq!(guard.active_id(), None);
        assert!(!trust.confirm_pending_pairing_trust(
            "aa11bb22cc33",
            PairingUseCase::ClipboardSync,
            &pin_hash("tok1"),
        ));

        // Expired session is evicted automatically and its pending trust cleared.
        let id2 = guard.try_begin("112233445566", &trust).unwrap();
        trust.register_pending_pairing_trust(
            "112233445566",
            "tok2",
            PairingUseCase::NotificationSync,
        );
        std::thread::sleep(Duration::from_millis(40));
        let id3 = guard.try_begin("998877665544", &trust).unwrap();
        assert_ne!(id2, id3);
        assert!(!trust.confirm_pending_pairing_trust(
            "112233445566",
            PairingUseCase::NotificationSync,
            &pin_hash("tok2"),
        ));
        assert_eq!(guard.complete_for_peer("998877665544"), Some(id3));
        assert_eq!(guard.active_id(), None);
    }
}
