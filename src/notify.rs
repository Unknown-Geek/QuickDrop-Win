//! Windows toast notifications for mirrored phone notifications.
//!
//! Toasts are shown through the WinRT notification API. While the protocol is
//! still being ported, callers should log first and only enable this module
//! once payloads decode cleanly.

use anyhow::{anyhow, Result};
use tauri_winrt_notification::{Duration, Toast};

/// Shows an incoming phone notification as a native Windows toast.
///
/// `app_name` is the originating app on the phone (for example "WhatsApp"),
/// `title` is the notification title and `body` is the message text.
pub fn show_phone_notification(app_name: &str, title: &str, body: &str) -> Result<()> {
    Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("{app_name}: {title}"))
        .text1(body)
        .duration(Duration::Short)
        .show()
        .map_err(|e| anyhow!("toast failed: {e:?}"))
}

/// Convenience wrapper that logs instead of failing the connection when the
/// toast subsystem is unavailable (for example on a locked workstation).
pub fn try_show_phone_notification(app_name: &str, title: &str, body: &str) {
    if let Err(e) = show_phone_notification(app_name, title, body) {
        tracing::warn!("could not display notification from {app_name}: {e:#}");
    }
}
