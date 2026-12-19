#![allow(dead_code)] // Wired into mDNS discovery in Step 3+.

//! Quick Share endpoint information encoding/decoding.
//!
//! Mirrors `EndpointInfo` in QuickDrop's `DataModel.swift`.

use crate::crypto::{random_bytes, url_safe_base64_decode, url_safe_base64_encode};
use crate::model::DeviceType;

pub const MAX_NAME_CHARS: usize = 32;
const RANDOM_BYTES_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInfo {
    pub name: Option<String>,
    pub device_type: DeviceType,
    pub qr_code_data: Option<Vec<u8>>,
}

impl EndpointInfo {
    pub fn new(name: impl Into<String>, device_type: DeviceType) -> Self {
        let name = sanitize_name(&name.into());
        Self {
            name: Some(name),
            device_type,
            qr_code_data: None,
        }
    }

    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() <= 17 {
            return None;
        }

        let has_name = (data[0] & 0x10) == 0;
        let device_name_length: usize;
        let device_name: Option<String>;

        if has_name {
            device_name_length = usize::from(data[17]);
            if data.len() < device_name_length + 18 {
                return None;
            }
            let name = std::str::from_utf8(&data[18..18 + device_name_length]).ok()?;
            device_name = Some(name.to_string());
        } else {
            device_name_length = 0;
            device_name = None;
        }

        let raw_device_type = usize::from(data[0] & 7) >> 1;
        let device_type = match raw_device_type {
            1 => DeviceType::Phone,
            2 => DeviceType::Tablet,
            3 => DeviceType::Computer,
            _ => DeviceType::Unknown,
        };

        let mut offset = 1 + RANDOM_BYTES_LEN;
        if has_name {
            offset += 1 + device_name_length;
        }

        let mut qr_code_data: Option<Vec<u8>> = None;
        while data.len().saturating_sub(offset) > 2 {
            let record_type = data[offset];
            let length = usize::from(data[offset + 1]);
            offset += 2;
            if data.len().saturating_sub(offset) >= length {
                if record_type == 1 {
                    qr_code_data = Some(data[offset..offset + length].to_vec());
                }
                offset += length;
            } else {
                // Stop on a truncated TLV rather than scanning its body as
                // subsequent records.
                break;
            }
        }

        Some(Self {
            name: device_name,
            device_type,
            qr_code_data,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let name_bytes = sanitize_name_bytes(self.name.as_deref().unwrap_or(""));
        let mut out = Vec::with_capacity(1 + RANDOM_BYTES_LEN + 1 + name_bytes.len());
        out.push((self.device_type as u8) << 1);
        out.extend_from_slice(&random_bytes(RANDOM_BYTES_LEN));
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(&name_bytes);
        out
    }

    /// Encodes the endpoint info with a trailing QR-code TLV record.
    pub fn serialize_with_qr(&self, qr_code_data: &[u8]) -> Vec<u8> {
        let mut out = self.serialize();
        if qr_code_data.len() <= usize::from(u8::MAX) {
            out.push(1);
            out.push(qr_code_data.len() as u8);
            out.extend_from_slice(qr_code_data);
        }
        out
    }

    /// Serializes and encodes this `EndpointInfo` for the mDNS `n` TXT record
    /// (URL-safe base64 without padding, matching `NearbyConnectionManager.swift`).
    pub fn to_txt_value(&self) -> String {
        url_safe_base64_encode(&self.serialize())
    }

    /// Decodes an `EndpointInfo` from the mDNS `n` TXT record value.
    pub fn from_txt_value(value: &str) -> Option<Self> {
        let raw = url_safe_base64_decode(value)?;
        Self::parse(&raw)
    }
}

pub fn sanitize_name(name: &str) -> String {
    String::from_utf8_lossy(&sanitize_name_bytes(name)).into_owned()
}

fn sanitize_name_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_NAME_CHARS.min(name.len()));
    for scalar in name.chars() {
        let mut buf = [0u8; 4];
        let bytes = scalar.encode_utf8(&mut buf).as_bytes();
        if out.len() + bytes.len() > MAX_NAME_CHARS {
            break;
        }
        out.extend_from_slice(bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_short_or_truncated_data() {
        assert!(EndpointInfo::parse(&[]).is_none());
        assert!(EndpointInfo::parse(&[0u8; 17]).is_none());
        let mut data = vec![0u8; 18];
        data[17] = 5;
        assert!(EndpointInfo::parse(&data).is_none());
    }

    #[test]
    fn serialize_parse_round_trip_with_name_and_type() {
        for device_type in [
            DeviceType::Phone,
            DeviceType::Tablet,
            DeviceType::Computer,
            DeviceType::Unknown,
        ] {
            let info = EndpointInfo::new("Test Phone", device_type);
            let data = info.serialize();
            assert_eq!(data[0], (device_type as u8) << 1);
            assert_eq!(usize::from(data[17]), "Test Phone".len());
            let parsed = EndpointInfo::parse(&data).unwrap();
            assert_eq!(parsed.name.as_deref(), Some("Test Phone"));
            assert_eq!(parsed.device_type, device_type);
            assert!(parsed.qr_code_data.is_none());
        }
    }

    #[test]
    fn name_is_truncated_at_unicode_scalar_boundary_to_32_bytes() {
        // 10 x 3-byte chars = 30 bytes, next 4-byte char would exceed 32.
        let name = "€€€€€€€€€€😀😀";
        let info = EndpointInfo::new(name, DeviceType::Computer);
        let data = info.serialize();
        let name_len = usize::from(data[17]);
        assert_eq!(name_len, 30);
        assert_eq!(
            std::str::from_utf8(&data[18..18 + name_len]).unwrap(),
            "€€€€€€€€€€"
        );
    }

    #[test]
    fn tlv_qr_code_data_round_trip() {
        let info = EndpointInfo::new("QR", DeviceType::Phone);
        let data = info.serialize_with_qr(&[1, 2, 3, 4]);
        let parsed = EndpointInfo::parse(&data).unwrap();
        assert_eq!(parsed.qr_code_data.as_deref(), Some(&[1, 2, 3, 4][..]));
    }

    #[test]
    fn no_name_flag_is_respected() {
        let mut data = vec![0u8; 18];
        data[0] = 0x10 | (DeviceType::Tablet as u8) << 1;
        let parsed = EndpointInfo::parse(&data).unwrap();
        assert!(parsed.name.is_none());
        assert_eq!(parsed.device_type, DeviceType::Tablet);
    }

    #[test]
    fn malformed_tlv_does_not_panic() {
        let info = EndpointInfo::new("X", DeviceType::Phone);
        let mut data = info.serialize();
        // Length 200 exceeds remaining bytes; trailing bytes look like a valid
        // QR TLV and must not be misinterpreted as a new record.
        data.extend_from_slice(&[99, 200, 1, 2, 0xaa, 0xbb]);
        let parsed = EndpointInfo::parse(&data).unwrap();
        assert!(parsed.qr_code_data.is_none());
    }

    #[test]
    fn txt_value_url_safe_base64_round_trip() {
        let info = EndpointInfo::new("Shravan's PC", DeviceType::Computer);
        let encoded = info.to_txt_value();
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));

        let decoded = EndpointInfo::from_txt_value(&encoded).unwrap();
        assert_eq!(decoded.name.as_deref(), Some("Shravan's PC"));
        assert_eq!(decoded.device_type, DeviceType::Computer);
        assert!(decoded.qr_code_data.is_none());

        assert!(EndpointInfo::from_txt_value("AA").is_none());
    }
}
