//! Persistent user settings stored as `settings.json` in `app_data_dir()`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{NearbyError, Result};
use crate::storage;
use crate::transfer;

fn default_true() -> bool {
    true
}

fn default_download_dir() -> PathBuf {
    transfer::downloads_dir()
}

/// Application settings persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "default_true")]
    pub clipboard_sync_enabled: bool,
    /// Allow outbound clipboard sync to `DeviceType::Computer` peers (e.g.
    /// Windows ↔ macOS). Enabled by default; macOS QuickDrop skips computers.
    #[serde(default = "default_true")]
    pub clipboard_sync_computers: bool,
    #[serde(default = "default_true")]
    pub notification_sync_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_accept_trusted: bool,
    /// Accept inbound QR pairing setup requests (`PairingMetadata`).
    /// Enabled by default; trust is still granted only after scanning the QR
    /// code shown on this screen.
    #[serde(default = "default_true")]
    pub allow_pairing_requests: bool,
    #[serde(default = "default_download_dir")]
    pub download_dir: PathBuf,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            clipboard_sync_enabled: true,
            clipboard_sync_computers: true,
            notification_sync_enabled: true,
            auto_accept_trusted: true,
            allow_pairing_requests: true,
            download_dir: default_download_dir(),
        }
    }
}

impl Settings {
    pub fn default_path() -> PathBuf {
        storage::app_data_dir().join("settings.json")
    }

    /// Loads settings from `path`, returning defaults when the file does not
    /// exist yet. Malformed JSON returns an error instead of overwriting the
    /// file.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read(path).map_err(|e| {
            NearbyError::InputOutput(format!("failed to read settings {}: {e}", path.display()))
        })?;
        serde_json::from_slice(&raw).map_err(|e| {
            NearbyError::protocol(format!("failed to parse settings {}: {e}", path.display()))
        })
    }

    /// Saves settings atomically as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| NearbyError::protocol(format!("failed to serialize settings: {e}")))?;
        storage::write_atomic(path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_returns_defaults() {
        let path = std::env::temp_dir().join(format!(
            "quickdrop-settings-missing-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let loaded = Settings::load(&path).unwrap();
        assert_eq!(loaded, Settings::default());
        assert!(loaded.clipboard_sync_enabled);
        assert!(loaded.clipboard_sync_computers);
        assert!(loaded.notification_sync_enabled);
        assert!(loaded.auto_accept_trusted);
        assert!(loaded.allow_pairing_requests);
    }

    #[test]
    fn save_load_round_trip_and_partial_json_defaults() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-settings-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("settings.json");

        let custom = Settings {
            clipboard_sync_enabled: false,
            clipboard_sync_computers: false,
            notification_sync_enabled: true,
            auto_accept_trusted: false,
            allow_pairing_requests: false,
            download_dir: PathBuf::from(r"C:\Temp\QuickDrop"),
        };
        custom.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), custom);

        // Partial JSON fills missing keys with defaults.
        std::fs::write(&path, br#"{"clipboard_sync_computers": false}"#).unwrap();
        let partial = Settings::load(&path).unwrap();
        assert!(!partial.clipboard_sync_computers);
        assert!(partial.clipboard_sync_enabled);
        assert!(partial.notification_sync_enabled);
        assert!(partial.auto_accept_trusted);
        assert!(partial.allow_pairing_requests);

        // Corrupt JSON returns Err and preserves existing file contents.
        std::fs::write(&path, b"{not json").unwrap();
        assert!(Settings::load(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_removed_relay_and_tablet_keys_are_ignored() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-settings-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");

        std::fs::write(
            &path,
            br#"{
                "clipboard_sync_enabled": false,
                "relay_to_computers": true,
                "advertise_as_tablet": true,
                "allow_pairing_requests": false
            }"#,
        )
        .unwrap();
        let loaded = Settings::load(&path).unwrap();
        assert!(!loaded.clipboard_sync_enabled);
        assert!(loaded.clipboard_sync_computers);
        assert!(loaded.notification_sync_enabled);
        assert!(loaded.auto_accept_trusted);
        assert!(!loaded.allow_pairing_requests);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
