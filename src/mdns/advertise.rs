//! mDNS service advertisement, instance-name/TXT encoding, and peer parsing.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::Result;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use rand::Rng;

use crate::crypto::{url_safe_base64_decode, url_safe_base64_encode};
use crate::endpoint_info::EndpointInfo;
use crate::model::{normalize_fingerprint, DeviceType, RemoteDeviceInfo};
use crate::storage;

use super::{SERVICE_TYPE, UNNAMED_PEER_FALLBACK};

/// Quick Share PCP byte in the mDNS instance name.
const PCP_BYTE: u8 = 0x23;
/// Quick Share service ID hash in the mDNS instance name.
const SERVICE_ID_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];
/// 62-character alphabet used for random 4-byte endpoint IDs.
const ENDPOINT_ID_ALPHABET: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// mDNS TXT record keys matching `NearbyConnectionManager.swift`.
pub const TXT_ENDPOINT_INFO: &str = "n";
pub const TXT_QUICKDROP_CAPS: &str = "qd_caps";
pub const TXT_QUICKDROP_KEY_FINGERPRINT: &str = "qd_kid";

/// QuickDrop capability tokens carried in `qd_caps`.
pub const CAP_NOTIFICATION_SYNC: &str = "nsync1";
pub const CAP_CLIPBOARD_RECEIVE: &str = "cliprecv1";

/// Configuration for advertising this PC over mDNS.
#[derive(Debug, Clone)]
pub struct MdnsConfig {
    pub endpoint_id: [u8; 4],
    pub hostname: String,
    pub endpoint_info: EndpointInfo,
    pub key_fingerprint: String,
    pub capabilities: Vec<&'static str>,
    pub port: u16,
}

/// Returns the default QuickDrop capability tokens advertised on desktop.
pub fn default_capabilities() -> Vec<&'static str> {
    vec![CAP_NOTIFICATION_SYNC, CAP_CLIPBOARD_RECEIVE]
}

/// Reads the local machine hostname (`COMPUTERNAME` on Windows, falling back
/// to `HOSTNAME` and finally `"Windows-PC"`).
pub fn local_hostname() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "Windows-PC".to_string()
}

/// Converts a hostname into a valid single DNS label (RFC 1123 subset).
pub fn sanitize_dns_label(hostname: &str) -> String {
    let mut out = String::with_capacity(hostname.len().min(63));
    for ch in hostname.trim().chars() {
        if out.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
        } else if ch == ' ' || ch == '_' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "windows-pc".to_string()
    } else {
        trimmed
    }
}

/// Generates a random 4-character ASCII alphanumeric endpoint ID.
pub fn generate_endpoint_id() -> [u8; 4] {
    let mut rng = rand::thread_rng();
    let mut id = [0u8; 4];
    for slot in &mut id {
        let idx = rng.gen_range(0..ENDPOINT_ID_ALPHABET.len());
        *slot = ENDPOINT_ID_ALPHABET[idx];
    }
    id
}

/// Loads the persisted 4-byte endpoint ID from `path`, or generates and saves
/// a new one when the file does not exist or is invalid.
pub fn load_or_create_endpoint_id(path: &Path) -> Result<[u8; 4]> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim().as_bytes();
        if trimmed.len() == 4 && trimmed.iter().all(|b| b.is_ascii_alphanumeric()) {
            let mut id = [0u8; 4];
            id.copy_from_slice(trimmed);
            return Ok(id);
        }
    }
    let id = generate_endpoint_id();
    storage::write_atomic(path, &id)
        .map_err(|e| anyhow::anyhow!("failed to persist endpoint ID: {e}"))?;
    Ok(id)
}

/// Loads the last bound TCP port from `path`, ignoring missing or invalid files.
pub fn load_preferred_port(path: &Path) -> Option<u16> {
    let raw = std::fs::read_to_string(path).ok()?;
    let port: u16 = raw.trim().parse().ok()?;
    (port != 0).then_some(port)
}

/// Saves the bound TCP port to `path` so restarts reuse the same port when
/// available and avoid stale peer mDNS caches.
pub fn save_preferred_port(path: &Path, port: u16) {
    if port == 0 {
        return;
    }
    if let Err(e) = storage::write_atomic(path, port.to_string().as_bytes()) {
        tracing::debug!("failed to persist listen port {}: {e}", path.display());
    }
}

/// Encodes the 10-byte Quick Share mDNS instance name:
/// `[0x23, endpoint_id[0..4], 0xFC, 0x9F, 0x5E, 0x00, 0x00]` in URL-safe
/// base64 without padding.
pub fn encode_instance_name(endpoint_id: &[u8; 4]) -> String {
    let bytes = [
        PCP_BYTE,
        endpoint_id[0],
        endpoint_id[1],
        endpoint_id[2],
        endpoint_id[3],
        SERVICE_ID_HASH[0],
        SERVICE_ID_HASH[1],
        SERVICE_ID_HASH[2],
        0,
        0,
    ];
    url_safe_base64_encode(&bytes)
}

/// Decodes a Quick Share mDNS instance name and returns its 4-character ASCII
/// endpoint ID if valid.
pub fn decode_instance_name(service_name: &str) -> Option<String> {
    let raw = url_safe_base64_decode(service_name)?;
    if raw.len() != 10 {
        return None;
    }
    if raw[0] != PCP_BYTE || raw[5..8] != SERVICE_ID_HASH {
        return None;
    }
    let endpoint_id = std::str::from_utf8(&raw[1..5]).ok()?;
    if !endpoint_id.is_ascii() {
        return None;
    }
    Some(endpoint_id.to_string())
}

/// Extracts the service instance label from a full mDNS service name such as
/// `<instance>._FC9F5ED42C8A._tcp.local.`.
pub fn service_instance_label(fullname: &str) -> &str {
    let suffix = format!(".{SERVICE_TYPE}");
    if let Some(stripped) = fullname.strip_suffix(&suffix) {
        return stripped;
    }
    let no_local_suffix = format!(".{}", SERVICE_TYPE.trim_end_matches("local."));
    if let Some(stripped) = fullname.strip_suffix(&no_local_suffix) {
        return stripped;
    }
    fullname.split('.').next().unwrap_or(fullname)
}

/// Builds the TXT record map matching `NearbyConnectionManager.initMDNS`.
pub fn build_txt_properties(config: &MdnsConfig) -> HashMap<String, String> {
    let mut properties = HashMap::new();
    properties.insert(
        TXT_ENDPOINT_INFO.to_string(),
        config.endpoint_info.to_txt_value(),
    );
    if let Some(fp) = normalize_fingerprint(Some(config.key_fingerprint.as_str())) {
        properties.insert(TXT_QUICKDROP_KEY_FINGERPRINT.to_string(), fp);
    }
    if !config.capabilities.is_empty() {
        properties.insert(
            TXT_QUICKDROP_CAPS.to_string(),
            config.capabilities.join(","),
        );
    }
    properties
}

/// Normalizes a reverse-DNS hostname into a readable display name matching
/// `NearbyHostLookup.prettifyDisplayName` from `leonboe1/QuickDrop`.
pub fn prettify_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    let without_domain = without_zone.split('.').next().unwrap_or(without_zone);
    let spaced = without_domain.replace(['-', '_'], " ");
    let words: Vec<String> = spaced
        .split_whitespace()
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()
                }
            }
        })
        .collect();
    if words.is_empty() {
        None
    } else {
        Some(words.join(" "))
    }
}

/// Resolves a peer's IPv4 reverse-DNS hostname (using `NI_NAMEREQD`) and
/// prettifies it for display, mirroring `NearbyDeviceNameResolver.swift`.
#[cfg(windows)]
pub fn reverse_lookup_ipv4_name(ip: Ipv4Addr) -> Option<String> {
    use windows_sys::Win32::Networking::WinSock::{
        getnameinfo, AF_INET, NI_MAXHOST, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
    };

    let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sa.sin_family = AF_INET;
    sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());

    let mut host_buf = [0u8; NI_MAXHOST as usize];
    let rc = unsafe {
        getnameinfo(
            (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            host_buf.as_mut_ptr(),
            host_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if rc != 0 {
        return None;
    }
    let nul = host_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(host_buf.len());
    let raw = std::str::from_utf8(&host_buf[..nul]).ok()?;
    prettify_hostname(raw)
}

#[cfg(not(windows))]
pub fn reverse_lookup_ipv4_name(_ip: Ipv4Addr) -> Option<String> {
    None
}

/// Parses TXT records from a discovered service into [`RemoteDeviceInfo`].
/// Returns `None` if the required `n` record is absent or not valid base64.
pub fn parse_peer_info(
    endpoint_id: &str,
    endpoint_info_txt: Option<&str>,
    key_fingerprint_txt: Option<&str>,
    capabilities_txt: Option<&str>,
) -> Option<RemoteDeviceInfo> {
    let raw_n = endpoint_info_txt?;
    let raw_bytes = url_safe_base64_decode(raw_n)?;
    let parsed_endpoint = EndpointInfo::parse(&raw_bytes);

    let key_fingerprint = normalize_fingerprint(key_fingerprint_txt);
    let is_quickdrop_peer = key_fingerprint.is_some();

    let mut supports_notification_sync = false;
    let mut supports_clipboard_receive = false;
    if let Some(caps) = capabilities_txt {
        for token in caps.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match token {
                CAP_NOTIFICATION_SYNC => supports_notification_sync = true,
                CAP_CLIPBOARD_RECEIVE => supports_clipboard_receive = true,
                _ => {}
            }
        }
    }

    let (name, device_type, qr_code_data) = match parsed_endpoint {
        Some(ep) => {
            let clean_name = ep
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(UNNAMED_PEER_FALLBACK)
                .to_string();
            (clean_name, ep.device_type, ep.qr_code_data)
        }
        None => (UNNAMED_PEER_FALLBACK.to_string(), DeviceType::Unknown, None),
    };

    Some(RemoteDeviceInfo {
        name: Some(name),
        device_type,
        qr_code_data,
        is_quickdrop_peer,
        id: Some(endpoint_id.to_string()),
        key_fingerprint,
        supports_notification_sync,
        supports_clipboard_receive,
    })
}

pub(super) fn register_service(mdns: &ServiceDaemon, config: &MdnsConfig) -> Result<String> {
    let instance_name = encode_instance_name(&config.endpoint_id);
    let own_endpoint_id = std::str::from_utf8(&config.endpoint_id)
        .unwrap_or_default()
        .to_string();
    let properties = build_txt_properties(config);
    let host_name = format!("{}.local.", sanitize_dns_label(&config.hostname));

    let service_info = ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &host_name,
        "",
        config.port,
        Some(properties),
    )?
    .enable_addr_auto();

    let own_fullname = service_info.get_fullname().to_string();
    mdns.register(service_info)?;

    tracing::info!(
        "mDNS advertising instance={} (id={own_endpoint_id}, host={host_name}, name={:?}) on {SERVICE_TYPE}",
        instance_name,
        config.endpoint_info.name.as_deref().unwrap_or("")
    );

    Ok(own_fullname)
}
