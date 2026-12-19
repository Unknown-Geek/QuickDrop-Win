//! Windows toast notifications for mirrored phone notifications and incoming
//! clipboard sync events.
//!
//! Formatting and identifier/deduplication rules mirror
//! `MirroredNotificationSupport.swift` and
//! `ClipboardSyncNotificationPresenter.swift` from `leonboe1/QuickDrop`.

use std::collections::{HashMap, VecDeque};

use anyhow::{anyhow, Result};
use tauri_winrt_notification::{Duration, Toast};

use crate::crypto::{hex_encode, sha256};
use crate::proto::nearby_sharing::MirroredNotificationMetadata;
use crate::shortcut::APP_USER_MODEL_ID;

const FALLBACK_SENDER_DISPLAY: &str = "Android";
const FALLBACK_SENDER_ID: &str = "android";
const FALLBACK_NOTIFICATION_TITLE: &str = "Notification";
const MAX_DEDUP_ENTRIES: usize = 128;

/// Formatted notification ready to display as a Windows toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedNotification {
    pub identifier: String,
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub content_digest: [u8; 32],
}

/// Formats a `MirroredNotificationMetadata` payload using the exact rules from
/// `MirroredNotificationSupport.swift`.
pub fn format_mirrored_notification(
    metadata: &MirroredNotificationMetadata,
    sender_device_name: Option<&str>,
) -> FormattedNotification {
    let trimmed_sender = sender_device_name.map(str::trim).filter(|s| !s.is_empty());
    let display_sender = trimmed_sender.unwrap_or(FALLBACK_SENDER_DISPLAY);
    let identifier_sender = trimmed_sender.unwrap_or(FALLBACK_SENDER_ID);

    let clean_app = metadata.app_name.as_deref().unwrap_or("").trim();
    let clean_title = metadata.title.as_deref().unwrap_or("").trim();
    let clean_body = metadata.body.as_deref().unwrap_or("").trim();
    let clean_key = metadata.notification_key.as_deref().unwrap_or("").trim();

    let title = if !clean_title.is_empty() {
        clean_title.to_string()
    } else if !clean_app.is_empty() {
        clean_app.to_string()
    } else {
        FALLBACK_NOTIFICATION_TITLE.to_string()
    };

    let subtitle = if clean_app.is_empty() {
        display_sender.to_string()
    } else {
        format!("{clean_app} · {display_sender}")
    };

    let identifier = make_mirrored_identifier(identifier_sender, clean_key);
    let posted_at = metadata.posted_at_epoch_ms.unwrap_or(0);
    let content_digest = sha256(
        format!(
            "{title}|{subtitle}|{clean_body}|{}|{posted_at}",
            metadata.package_name.as_deref().unwrap_or("")
        )
        .as_bytes(),
    );

    FormattedNotification {
        identifier,
        title,
        subtitle,
        body: clean_body.to_string(),
        content_digest,
    }
}

/// Matches `MirroredNotificationPresenter.makeIdentifier`:
/// `"quickdrop-mirror-" + hex(SHA-256("{sender}|{notification_key}")[..12])`.
pub fn make_mirrored_identifier(sender: &str, notification_key: &str) -> String {
    let raw = format!("{sender}|{notification_key}");
    let digest = sha256(raw.as_bytes());
    format!("quickdrop-mirror-{}", hex_encode(&digest[..12]))
}

/// Collapses runs of whitespace into single spaces and trims, matching
/// `ClipboardSyncNotificationPresenter.preview(for:)`.
pub fn format_clipboard_preview(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Bounded in-memory deduplicator for mirrored notifications.
///
/// Re-deliveries carrying the same `(identifier, content_digest)` are
/// suppressed; updates with the same `identifier` and newer content are shown.
#[derive(Debug, Default)]
pub struct NotificationDeduplicator {
    order: VecDeque<String>,
    seen: HashMap<String, [u8; 32]>,
}

impl NotificationDeduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `notification` should be displayed, or `false` if it
    /// duplicates the most recent entry for its identifier.
    pub fn should_present(&mut self, notification: &FormattedNotification) -> bool {
        if let Some(prev_digest) = self.seen.get(&notification.identifier) {
            if prev_digest == &notification.content_digest {
                return false;
            }
            self.order.retain(|id| id != &notification.identifier);
        }
        while self.order.len() >= MAX_DEDUP_ENTRIES {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        self.order.push_back(notification.identifier.clone());
        self.seen
            .insert(notification.identifier.clone(), notification.content_digest);
        true
    }
}

/// Shows an incoming phone notification as a native Windows toast.
pub fn show_phone_notification(formatted: &FormattedNotification) -> Result<()> {
    Toast::new(APP_USER_MODEL_ID)
        .title(&formatted.title)
        .text1(&formatted.subtitle)
        .text2(&formatted.body)
        .duration(Duration::Short)
        .show()
        .map_err(|e| anyhow!("toast failed: {e:?}"))
}

/// Convenience wrapper that logs instead of failing the connection when the
/// toast subsystem is unavailable (for example on a locked workstation).
pub fn try_show_phone_notification(formatted: &FormattedNotification) {
    if let Err(e) = show_phone_notification(formatted) {
        tracing::warn!(
            "could not display notification ({}): {e:#}",
            formatted.identifier
        );
    }
}

/// Shows a toast confirming that remote clipboard text was copied locally.
pub fn try_show_clipboard_notification(clipboard_text: &str, sender_device_name: Option<&str>) {
    let sender = sender_device_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("QuickDrop");
    let preview = format_clipboard_preview(clipboard_text);
    if let Err(e) = Toast::new(APP_USER_MODEL_ID)
        .title("Copied to clipboard")
        .text1(sender)
        .text2(&preview)
        .duration(Duration::Short)
        .show()
    {
        tracing::warn!("could not display clipboard notification from {sender}: {e:?}");
    }
}

/// Shows a toast alerting the user that an incoming transfer needs approval in
/// the QuickDrop system tray menu.
pub fn try_show_incoming_transfer_prompt(device_name: &str, pin_code: &str, description: &str) {
    if let Err(e) = Toast::new(APP_USER_MODEL_ID)
        .title(&format!("QuickDrop | PIN: {pin_code}"))
        .text1(description)
        .text2(&format!(
            "From {device_name} — use the QuickDrop tray icon to Accept, Trust, or Decline"
        ))
        .duration(Duration::Long)
        .show()
    {
        tracing::warn!("could not display transfer prompt toast from {device_name}: {e:?}");
    }
}

/// Shows a completion toast for received files, URLs, or Wi-Fi credentials.
pub fn try_show_status_notification(title: &str, line1: &str, line2: &str) {
    if let Err(e) = Toast::new(APP_USER_MODEL_ID)
        .title(title)
        .text1(line1)
        .text2(line2)
        .duration(Duration::Short)
        .show()
    {
        tracing::warn!("could not display status toast ({title}): {e:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrored_notification_formatting_matches_swift_rules() {
        let meta = MirroredNotificationMetadata {
            version: Some(1),
            notification_key: Some(" key-1 ".into()),
            package_name: Some("com.whatsapp".into()),
            app_name: Some(" WhatsApp ".into()),
            title: Some(" Alice ".into()),
            body: Some(" Hey there ".into()),
            posted_at_epoch_ms: Some(1234),
        };
        let formatted = format_mirrored_notification(&meta, Some(" Pixel 9 "));
        assert_eq!(formatted.title, "Alice");
        assert_eq!(formatted.subtitle, "WhatsApp · Pixel 9");
        assert_eq!(formatted.body, "Hey there");
        assert!(formatted.identifier.starts_with("quickdrop-mirror-"));
        assert_eq!(formatted.identifier.len(), "quickdrop-mirror-".len() + 24);
        assert_eq!(
            formatted.identifier,
            make_mirrored_identifier("Pixel 9", "key-1")
        );

        // Fallbacks when title, app name, and sender are empty.
        let bare = MirroredNotificationMetadata::default();
        let fallback = format_mirrored_notification(&bare, None);
        assert_eq!(fallback.title, "Notification");
        assert_eq!(fallback.subtitle, "Android");
        assert_eq!(fallback.body, "");
        assert_eq!(fallback.identifier, make_mirrored_identifier("android", ""));
    }

    #[test]
    fn deduplicator_suppresses_identical_and_allows_updates() {
        let mut dedup = NotificationDeduplicator::new();
        let mut meta = MirroredNotificationMetadata {
            notification_key: Some("k1".into()),
            app_name: Some("Messages".into()),
            title: Some("Bob".into()),
            body: Some("first".into()),
            posted_at_epoch_ms: Some(1),
            ..Default::default()
        };
        let first = format_mirrored_notification(&meta, Some("Pixel"));
        assert!(dedup.should_present(&first));
        assert!(!dedup.should_present(&first));

        meta.body = Some("updated".into());
        meta.posted_at_epoch_ms = Some(2);
        let updated = format_mirrored_notification(&meta, Some("Pixel"));
        assert_eq!(first.identifier, updated.identifier);
        assert!(dedup.should_present(&updated));
        assert!(!dedup.should_present(&updated));
    }

    #[test]
    fn clipboard_preview_collapses_whitespace() {
        assert_eq!(
            format_clipboard_preview("  hello\r\n   world\t!  "),
            "hello world !"
        );
    }
}
