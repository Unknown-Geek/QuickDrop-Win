#![allow(dead_code)] // Wired into NearbyConnection in Step 3+.

//! Shared data model mirrored from QuickDrop's `DataModel.swift`.

use serde::{Deserialize, Serialize};

/// Device classes used in Quick Share endpoint information.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DeviceType {
    #[default]
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Computer = 3,
}

impl DeviceType {
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Computer,
            _ => Self::Unknown,
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Computer => "💻",
            Self::Tablet => "▭",
            Self::Phone => "📱",
            Self::Unknown => "📟",
        }
    }
}

/// A device discovered through mDNS or reported by a peer connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDeviceInfo {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub device_type: DeviceType,
    pub qr_code_data: Option<Vec<u8>>,
    pub is_quickdrop_peer: bool,
    pub id: Option<String>,
    pub key_fingerprint: Option<String>,
    pub supports_notification_sync: bool,
    pub supports_clipboard_receive: bool,
}

impl RemoteDeviceInfo {
    pub fn new(
        name: Option<String>,
        device_type: Option<DeviceType>,
        id: Option<String>,
        is_quickdrop_peer: bool,
        key_fingerprint: Option<String>,
        supports_notification_sync: bool,
        supports_clipboard_receive: bool,
    ) -> Self {
        Self {
            name,
            device_type: device_type.unwrap_or(DeviceType::Phone),
            qr_code_data: None,
            is_quickdrop_peer,
            id,
            key_fingerprint: normalize_fingerprint(key_fingerprint),
            supports_notification_sync,
            supports_clipboard_receive,
        }
    }

    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("AndroidDevice")
    }
}

pub fn normalize_fingerprint(value: Option<impl AsRef<str>>) -> Option<String> {
    let value = value?;
    let normalized = value.as_ref().trim().to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// A file announced in a Quick Share introduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadata {
    pub name: String,
    pub size: i64,
    pub mime_type: String,
}

/// The user-visible summary of an incoming transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferType {
    File,
    Text,
    Url,
    WifiPassword,
    NotificationSync,
    ClipboardSync,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferMetadata {
    pub files: Vec<FileMetadata>,
    pub id: String,
    pub pin_code: Option<String>,
    pub text_description: Option<String>,
    pub transfer_type: TransferType,
    pub allows_to_be_added_as_trusted_device: bool,
    pub is_clipboard_sync: bool,
}

impl TransferMetadata {
    pub fn description(&self, device_name: &str) -> String {
        let summary = if let Some(text) = &self.text_description {
            text.clone()
        } else if self.files.len() == 1 {
            file_type_summary(&self.files[0])
        } else {
            format!("{} files", self.files.len())
        };

        match self.transfer_type {
            TransferType::File => format!("{device_name} is sending {summary}"),
            TransferType::Text => format!("{device_name} is sending text"),
            TransferType::Url => format!("{device_name} is sending a link"),
            TransferType::WifiPassword => {
                format!("{device_name} is sending a Wi-Fi password")
            }
            TransferType::NotificationSync => {
                if summary.is_empty() {
                    format!("{device_name} wants to mirror notifications to this PC")
                } else {
                    summary
                }
            }
            TransferType::ClipboardSync => {
                if summary.is_empty() {
                    format!("{device_name} wants to sync the clipboard with this PC")
                } else {
                    summary
                }
            }
        }
    }

    pub fn pin_code_message(&self) -> String {
        format!("Pin code: {}", self.pin_code.as_deref().unwrap_or("?"))
    }
}

fn file_type_summary(file: &FileMetadata) -> String {
    let mime = file.mime_type.to_ascii_lowercase();
    if mime == "application/pdf" || file.name.to_ascii_lowercase().ends_with(".pdf") {
        return "a PDF".to_string();
    }
    if mime.starts_with("image/") {
        return "an image".to_string();
    }
    if mime.starts_with("video/") {
        return "a video".to_string();
    }
    if mime.starts_with("audio/") {
        return "audio".to_string();
    }
    if mime.starts_with("text/") {
        return "text".to_string();
    }
    if mime.contains("zip")
        || mime.contains("archive")
        || file.name.to_ascii_lowercase().ends_with(".zip")
    {
        return "an archive".to_string();
    }
    "a file".to_string()
}

/// Pairing feature grants used by the QR pairing flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingUseCase {
    NotificationSync,
    ClipboardSync,
}

impl PairingUseCase {
    pub const fn proto_value(self) -> i32 {
        match self {
            Self::NotificationSync => 1,
            Self::ClipboardSync => 2,
        }
    }

    pub fn from_proto(value: i32) -> Option<Self> {
        match value {
            1 => Some(Self::NotificationSync),
            2 => Some(Self::ClipboardSync),
            _ => None,
        }
    }

    pub const fn raw_value(self) -> &'static str {
        match self {
            Self::NotificationSync => "notification_sync",
            Self::ClipboardSync => "clipboard_sync",
        }
    }

    pub fn from_raw(value: &str) -> Option<Self> {
        match value {
            "notification_sync" => Some(Self::NotificationSync),
            "clipboard_sync" => Some(Self::ClipboardSync),
            _ => None,
        }
    }
}
