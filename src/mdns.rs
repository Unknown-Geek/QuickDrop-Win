//! Quick Share LAN discovery over mDNS.
//!
//! Mirrors `NearbyConnectionManager.swift` from `leonboe1/QuickDrop`:
//!
//! * Service type: `_FC9F5ED42C8A._tcp.local.`
//! * Instance name: URL-safe base64 (no padding) of 10 bytes:
//!   `[0x23, endpoint_id[0..4], 0xFC, 0x9F, 0x5E, 0x00, 0x00]`
//! * TXT records:
//!   - `n`: URL-safe base64 (no padding) of serialized [`EndpointInfo`]
//!   - `qd_kid`: lowercase hex 6-byte public key fingerprint
//!   - `qd_caps`: comma-separated capabilities (`nsync1`, `cliprecv1`)

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::Rng;
use tokio::sync::mpsc::Sender;

use crate::crypto::{url_safe_base64_decode, url_safe_base64_encode};
use crate::endpoint_info::EndpointInfo;
use crate::model::{normalize_fingerprint, DeviceType, RemoteDeviceInfo};
use crate::storage;

/// Google Quick Share mDNS service type.
pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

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

/// Fallback display name when a peer omits its name or sends invalid data.
pub const UNNAMED_PEER_FALLBACK: &str = "AndroidDevice";

/// Parsed peer entry produced by mDNS browsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDevice {
    pub endpoint_id: String,
    pub fullname: String,
    pub addr: SocketAddr,
    pub addrs: Vec<SocketAddr>,
    pub info: RemoteDeviceInfo,
}

impl PeerDevice {
    /// Returns all candidate socket addresses in preference order.
    pub fn all_addrs(&self) -> Vec<SocketAddr> {
        if self.addrs.is_empty() {
            vec![self.addr]
        } else {
            self.addrs.clone()
        }
    }
}

/// Discovery events forwarded from the mDNS background thread to `app.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    Discovered(PeerDevice),
    Removed {
        fullname: String,
    },
    /// Emitted when the active network changes or the system wakes from sleep
    /// so stale peers from the prior network are cleared before re-browsing.
    Cleared,
}

/// Active peer registry keyed by endpoint ID, matching Swift's
/// `foundServices` semantics (including ignoring delayed removals for a
/// superseded service fullname).
#[derive(Debug, Default)]
pub struct PeerRegistry {
    peers: HashMap<String, PeerDevice>,
    /// Endpoint IDs whose advertised `n` record lacked a device name and fell
    /// back to [`UNNAMED_PEER_FALLBACK`] (kept even after reverse-DNS rename).
    unnamed_endpoints: HashSet<String>,
    /// Last authenticated inbound IP (preserving IPv6 `scope_id`) per key fingerprint.
    observed_addrs: HashMap<String, Vec<SocketAddr>>,
    /// Last outbound address that connected successfully per key fingerprint.
    preferred_addrs: HashMap<String, SocketAddr>,
}

fn with_port(addr: SocketAddr, port: u16) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), port),
        SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), port, 0, v6.scope_id())),
    }
}

#[allow(dead_code)] // Lookup helpers are used by outbound sync in Step 5.
impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a peer keyed by its 4-character endpoint ID,
    /// preserving any authenticated inbound fallback addresses and last
    /// working outbound address for the same key fingerprint.
    pub fn upsert(&mut self, mut peer: PeerDevice) -> Option<PeerDevice> {
        let port = peer.addr.port();
        if peer.addrs.is_empty() {
            peer.addrs.push(peer.addr);
        }
        if let Some(fp) = normalize_fingerprint(peer.info.key_fingerprint.as_deref()) {
            if let Some(observed) = self.observed_addrs.get(&fp) {
                for obs in observed {
                    let candidate = with_port(*obs, port);
                    if !peer.addrs.contains(&candidate) {
                        peer.addrs.push(candidate);
                    }
                }
            }
            if let Some(preferred) = self.preferred_addrs.get(&fp) {
                let candidate = with_port(*preferred, port);
                if let Some(pos) = peer.addrs.iter().position(|a| *a == candidate) {
                    peer.addrs.remove(pos);
                    peer.addrs.insert(0, candidate);
                    peer.addr = candidate;
                }
            }
        }
        if peer.info.name.as_deref() == Some(UNNAMED_PEER_FALLBACK) {
            self.unnamed_endpoints.insert(peer.endpoint_id.clone());
        } else {
            self.unnamed_endpoints.remove(&peer.endpoint_id);
        }
        self.peers.insert(peer.endpoint_id.clone(), peer)
    }

    /// Updates an unnamed peer's display name after a reverse-DNS hostname
    /// lookup, ignoring stale results if the peer was replaced, removed, or
    /// already acquired an explicit name.
    pub fn update_unnamed_peer_name(
        &mut self,
        endpoint_id: &str,
        fullname: &str,
        resolved_name: String,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(endpoint_id) else {
            return false;
        };
        if peer.fullname != fullname
            || peer.info.name.as_deref() != Some(UNNAMED_PEER_FALLBACK)
            || resolved_name.trim().is_empty()
        {
            return false;
        }
        peer.info.name = Some(resolved_name);
        true
    }

    /// Returns peers suitable for the tray **Send File...** menu, hiding an
    /// unnamed non-QuickDrop peer (such as Google Play Services' parallel
    /// `quickdrop=false` advertisement) whenever a `quickdrop=true` peer
    /// already advertises the exact same IP address.
    pub fn visible_menu_peers(&self) -> Vec<&PeerDevice> {
        let quickdrop_ips: HashSet<IpAddr> = self
            .peers
            .values()
            .filter(|peer| peer.info.is_quickdrop_peer)
            .flat_map(|peer| peer.all_addrs().into_iter().map(|addr| addr.ip()))
            .collect();

        self.peers
            .values()
            .filter(|peer| {
                if peer.info.is_quickdrop_peer
                    || !self.unnamed_endpoints.contains(&peer.endpoint_id)
                {
                    return true;
                }
                !peer
                    .all_addrs()
                    .into_iter()
                    .any(|addr| quickdrop_ips.contains(&addr.ip()))
            })
            .collect()
    }

    /// Records an inbound address from a cryptographically authenticated peer
    /// (preserving Windows IPv6 link-local `scope_id`) so outbound sync can
    /// fall back to it even when mDNS omits the AAAA record.
    pub fn record_observed_addr(&mut self, fingerprint: &str, remote: SocketAddr) {
        let Some(fp) = normalize_fingerprint(Some(fingerprint)) else {
            return;
        };
        let stored = with_port(remote, 0);
        let entry = self.observed_addrs.entry(fp.clone()).or_default();
        if !entry.contains(&stored) {
            entry.push(stored);
        }
        for peer in self.peers.values_mut() {
            if peer.info.key_fingerprint.as_deref() == Some(fp.as_str()) {
                let candidate = with_port(remote, peer.addr.port());
                if !peer.addrs.contains(&candidate) {
                    peer.addrs.push(candidate);
                }
            }
        }
    }

    /// Promotes a confirmed working outbound address to the front of matching
    /// peer entries so subsequent transfers avoid waiting on dead addresses.
    pub fn promote_working_addr(&mut self, fingerprint: &str, working: SocketAddr) {
        let Some(fp) = normalize_fingerprint(Some(fingerprint)) else {
            return;
        };
        self.preferred_addrs.insert(fp.clone(), working);
        for peer in self.peers.values_mut() {
            if peer.info.key_fingerprint.as_deref() == Some(fp.as_str()) {
                let candidate = with_port(working, peer.addr.port());
                if let Some(pos) = peer.addrs.iter().position(|a| *a == candidate) {
                    peer.addrs.remove(pos);
                }
                peer.addrs.insert(0, candidate);
                peer.addr = candidate;
            }
        }
    }

    /// Removes the peer matching `fullname`, ignoring stale removals whose
    /// fullname no longer matches the active record.
    pub fn remove_by_fullname(&mut self, fullname: &str) -> Option<PeerDevice> {
        let key = self
            .peers
            .iter()
            .find(|(_, peer)| peer.fullname == fullname)
            .map(|(endpoint_id, _)| endpoint_id.clone())?;
        self.unnamed_endpoints.remove(&key);
        self.peers.remove(&key)
    }

    pub fn get(&self, endpoint_id: &str) -> Option<&PeerDevice> {
        self.peers.get(endpoint_id)
    }

    pub fn values(&self) -> impl Iterator<Item = &PeerDevice> {
        self.peers.values()
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.peers.values().map(|peer| peer.addr).collect()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn find_by_key_fingerprint(&self, fingerprint: &str) -> Option<&PeerDevice> {
        let normalized = normalize_fingerprint(Some(fingerprint))?;
        self.peers
            .values()
            .find(|peer| peer.info.key_fingerprint.as_deref() == Some(normalized.as_str()))
    }

    /// Clears all discovered peers and cached network addresses (called when
    /// the local network changes or the system resumes from sleep).
    pub fn clear_peers(&mut self) {
        self.peers.clear();
        self.unnamed_endpoints.clear();
        self.observed_addrs.clear();
        self.preferred_addrs.clear();
    }
}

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
    if raw.len() < 10 {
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

fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn ipv4_same_subnet(a: Ipv4Addr, b: Ipv4Addr, netmask: Ipv4Addr) -> bool {
    let m = u32::from(netmask);
    (u32::from(a) & m) == (u32::from(b) & m)
}

/// Returns non-loopback candidate socket addresses in preference order (IPv4
/// non-link-local, IPv4 link-local, IPv6 non-link-local, then IPv6 link-local
/// expanded with local interface scope IDs so Windows can connect to `fe80::`
/// peers directly).
pub fn ordered_candidate_addrs(addrs: &HashSet<IpAddr>, port: u16) -> Vec<SocketAddr> {
    let peer_v4s: Vec<Ipv4Addr> = addrs
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if !v4.is_loopback() => Some(*v4),
            _ => None,
        })
        .collect();

    let mut matching_ifaces: Vec<u32> = Vec::new();
    let mut other_ifaces: Vec<u32> = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let Some(index) = iface.index else {
                continue;
            };
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                let same_subnet = peer_v4s
                    .iter()
                    .any(|p| ipv4_same_subnet(*p, v4.ip, v4.netmask));
                if same_subnet {
                    if !matching_ifaces.contains(&index) {
                        matching_ifaces.push(index);
                    }
                    continue;
                }
            }
            if !other_ifaces.contains(&index) && !matching_ifaces.contains(&index) {
                other_ifaces.push(index);
            }
        }
    }
    matching_ifaces.sort_unstable();
    other_ifaces.sort_unstable();
    other_ifaces.retain(|idx| !matching_ifaces.contains(idx));
    let mut scope_ids = matching_ifaces;
    scope_ids.extend(other_ifaces);

    candidate_addrs_with_scopes(addrs, port, &scope_ids)
}

fn candidate_addrs_with_scopes(
    addrs: &HashSet<IpAddr>,
    port: u16,
    scope_ids: &[u32],
) -> Vec<SocketAddr> {
    let mut candidates: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|ip| !ip.is_loopback())
        .collect();
    candidates.sort_by_key(|ip| {
        let is_ipv6 = !ip.is_ipv4();
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => is_ipv6_link_local(*v6),
        };
        (is_ipv6, is_link_local, ip.to_string())
    });

    let mut out = Vec::new();
    for ip in candidates {
        match ip {
            IpAddr::V4(v4) => out.push(SocketAddr::new(IpAddr::V4(v4), port)),
            IpAddr::V6(v6) if is_ipv6_link_local(v6) && !scope_ids.is_empty() => {
                for scope_id in scope_ids {
                    let sa = SocketAddr::V6(SocketAddrV6::new(v6, port, 0, *scope_id));
                    if !out.contains(&sa) {
                        out.push(sa);
                    }
                }
            }
            IpAddr::V6(v6) => out.push(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0))),
        }
    }
    out
}

/// Picks the preferred non-loopback address (IPv4 first, then non-link-local
/// IPv6, then any remaining non-loopback IPv6), matching
/// `NearbyBonjourServiceResolver.swift`.
#[cfg(test)]
pub fn select_preferred_address(addrs: &HashSet<IpAddr>) -> Option<IpAddr> {
    candidate_addrs_with_scopes(addrs, 0, &[])
        .into_iter()
        .next()
        .map(|sa| sa.ip())
}

/// Debounce delay after a Win32 network interface notification before
/// re-evaluating whether local IPv4 addresses changed.
pub const NETWORK_DEBOUNCE: Duration = Duration::from_secs(1);

/// Maximum total wait from the first event in a network-change burst so
/// staggered OS notifications cannot push the reload out indefinitely.
pub const NETWORK_DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(2);

/// Minimum interval between consecutive mDNS re-registrations to prevent
/// rapid reload loops on flapping networks.
pub const RELOAD_MIN_INTERVAL: Duration = Duration::from_secs(3);

/// Reason why an mDNS re-registration was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadReason {
    NetworkChange,
    SystemResume,
}

impl ReloadReason {
    fn label(self) -> &'static str {
        match self {
            Self::NetworkChange => "network change",
            Self::SystemResume => "system resume from sleep",
        }
    }
}

/// Returns the sorted set of active non-loopback, non-unspecified local IPv4
/// addresses on this machine.
pub fn active_local_ipv4s() -> BTreeSet<Ipv4Addr> {
    let mut addrs = BTreeSet::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if !v4.ip.is_unspecified() && !v4.ip.is_loopback() {
                    addrs.insert(v4.ip);
                }
            }
        }
    }
    addrs
}

/// Returns `true` when the active local IPv4 address set changed.
pub fn ipv4_sets_differ(previous: &BTreeSet<Ipv4Addr>, current: &BTreeSet<Ipv4Addr>) -> bool {
    previous != current
}

/// Outcome returned by [`ReloadGuard::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadDecision {
    /// Proceed with unregistering and re-registering mDNS now.
    ReloadNow,
    /// Skip because the local IPv4 set did not change.
    SkipUnchanged,
    /// Defer until `retry_after` to enforce the minimum reload interval.
    RateLimited { retry_after: Duration },
}

/// Pure decision helper that suppresses redundant network-change reloads and
/// rate-limits consecutive reloads.
#[derive(Debug)]
pub struct ReloadGuard {
    last_ipv4s: BTreeSet<Ipv4Addr>,
    last_reload: Option<Instant>,
    min_interval: Duration,
}

impl ReloadGuard {
    pub fn new(initial_ipv4s: BTreeSet<Ipv4Addr>, min_interval: Duration) -> Self {
        Self {
            last_ipv4s: initial_ipv4s,
            last_reload: None,
            min_interval,
        }
    }

    pub fn evaluate(
        &mut self,
        reason: ReloadReason,
        current_ipv4s: BTreeSet<Ipv4Addr>,
        now: Instant,
    ) -> ReloadDecision {
        if reason == ReloadReason::NetworkChange
            && !ipv4_sets_differ(&self.last_ipv4s, &current_ipv4s)
        {
            return ReloadDecision::SkipUnchanged;
        }
        if let Some(last) = self.last_reload {
            let elapsed = now.saturating_duration_since(last);
            if elapsed < self.min_interval {
                return ReloadDecision::RateLimited {
                    retry_after: self.min_interval - elapsed,
                };
            }
        }
        self.last_ipv4s = current_ipv4s;
        self.last_reload = Some(now);
        ReloadDecision::ReloadNow
    }
}

struct MdnsRuntime {
    daemon: Option<ServiceDaemon>,
    own_fullname: Option<String>,
    config: Option<MdnsConfig>,
    stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingReload {
    reason: ReloadReason,
    burst_started: Instant,
    due_at: Instant,
    rate_limited: bool,
}

impl PendingReload {
    /// Schedules or coalesces an incoming monitor event.
    ///
    /// Returns the updated pending entry and `true` when this event started a
    /// new burst. Consecutive `NetworkChange` events slide `due_at` forward by
    /// `debounce` but never past `burst_started + max_wait`. Rate-limited
    /// entries keep their retry deadline while still allowing reason promotion
    /// to [`ReloadReason::SystemResume`].
    fn schedule(
        current: Option<Self>,
        reason: ReloadReason,
        now: Instant,
        debounce: Duration,
        max_wait: Duration,
    ) -> (Self, bool) {
        let Some(prev) = current else {
            let due_at = match reason {
                ReloadReason::SystemResume => now,
                ReloadReason::NetworkChange => now + debounce.min(max_wait),
            };
            return (
                Self {
                    reason,
                    burst_started: now,
                    due_at,
                    rate_limited: false,
                },
                true,
            );
        };

        let merged_reason =
            if prev.reason == ReloadReason::SystemResume || reason == ReloadReason::SystemResume {
                ReloadReason::SystemResume
            } else {
                reason
            };

        if prev.rate_limited {
            return (
                Self {
                    reason: merged_reason,
                    ..prev
                },
                false,
            );
        }

        let due_at = match merged_reason {
            ReloadReason::SystemResume => now,
            ReloadReason::NetworkChange => (now + debounce).min(prev.burst_started + max_wait),
        };
        (
            Self {
                reason: merged_reason,
                burst_started: prev.burst_started,
                due_at,
                rate_limited: false,
            },
            false,
        )
    }

    fn deferred(reason: ReloadReason, now: Instant, retry_after: Duration) -> Self {
        Self {
            reason,
            burst_started: now,
            due_at: now + retry_after,
            rate_limited: true,
        }
    }
}

enum MonitorSignal {
    Event(ReloadReason),
    Shutdown,
}

fn shutdown_daemon(daemon: ServiceDaemon, own_fullname: Option<&str>) {
    if let Some(fullname) = own_fullname {
        match daemon.unregister(fullname) {
            Ok(receiver) => {
                let _ = receiver.recv_timeout(Duration::from_millis(500));
            }
            Err(e) => {
                tracing::debug!("failed to unregister mDNS service {fullname}: {e}");
            }
        }
    }
    match daemon.shutdown() {
        Ok(receiver) => {
            let _ = receiver.recv_timeout(Duration::from_millis(500));
        }
        Err(e) => {
            tracing::debug!("failed to shut down mDNS daemon cleanly: {e}");
        }
    }
}

fn register_service_and_browse(
    mdns: &ServiceDaemon,
    config: &MdnsConfig,
    peer_tx: Sender<PeerEvent>,
) -> Result<String> {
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

    spawn_browser_thread(mdns, own_endpoint_id, Some(own_fullname.clone()), peer_tx)?;
    Ok(own_fullname)
}

fn reload_mdns(
    runtime: &Arc<Mutex<MdnsRuntime>>,
    reason: ReloadReason,
    peer_tx: &Sender<PeerEvent>,
) {
    let (config, old_daemon, old_fullname) = {
        let Ok(mut rt) = runtime.lock() else {
            return;
        };
        if rt.stopped {
            return;
        }
        let Some(config) = rt.config.clone() else {
            return;
        };
        (config, rt.daemon.take(), rt.own_fullname.take())
    };

    tracing::info!(
        "reloading mDNS advertisement and browse ({})",
        reason.label()
    );
    if let Some(daemon) = old_daemon {
        shutdown_daemon(daemon, old_fullname.as_deref());
    }
    if peer_tx.blocking_send(PeerEvent::Cleared).is_err() {
        tracing::warn!("peer channel closed during mDNS reload");
        return;
    }

    let new_daemon = match ServiceDaemon::new() {
        Ok(daemon) => daemon,
        Err(e) => {
            tracing::warn!(
                "failed to restart mDNS daemon after {}: {e}",
                reason.label()
            );
            return;
        }
    };
    let new_fullname = match register_service_and_browse(&new_daemon, &config, peer_tx.clone()) {
        Ok(fullname) => fullname,
        Err(e) => {
            tracing::warn!(
                "failed to re-register mDNS service after {}: {e}",
                reason.label()
            );
            shutdown_daemon(new_daemon, None);
            return;
        }
    };

    let mut late_shutdown = None;
    if let Ok(mut rt) = runtime.lock() {
        if rt.stopped {
            late_shutdown = Some((new_daemon, new_fullname));
        } else {
            rt.daemon = Some(new_daemon);
            rt.own_fullname = Some(new_fullname);
        }
    } else {
        late_shutdown = Some((new_daemon, new_fullname));
    }
    if let Some((daemon, fullname)) = late_shutdown {
        shutdown_daemon(daemon, Some(&fullname));
    }
}

/// Active mDNS advertisement and/or browse session.
///
/// Explicitly unregisters any advertised service and waits briefly for the
/// daemon shutdown acknowledgement so peers drop stale ephemeral TCP ports
/// promptly and `mdns-sd` does not log closed-channel shutdown errors.
///
/// When created by [`start_mdns`] on Windows, also runs an event-driven
/// network-change and sleep/wake monitor that re-registers the local service
/// automatically. Browse-only handles from [`browse_peers`] never start the
/// monitor.
pub struct MdnsHandle {
    runtime: Arc<Mutex<MdnsRuntime>>,
    monitor_tx: Option<std::sync::mpsc::Sender<MonitorSignal>>,
    #[cfg(windows)]
    monitor_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    #[cfg(windows)]
    monitor_hwnd: Option<Arc<std::sync::atomic::AtomicIsize>>,
    monitor_threads: Vec<std::thread::JoinHandle<()>>,
}

impl MdnsHandle {
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        let (daemon, own_fullname) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return;
            };
            if rt.stopped {
                return;
            }
            rt.stopped = true;
            (rt.daemon.take(), rt.own_fullname.take())
        };

        if let Some(tx) = self.monitor_tx.take() {
            let _ = tx.send(MonitorSignal::Shutdown);
        }
        #[cfg(windows)]
        {
            use std::sync::atomic::Ordering;
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};
            const WM_APP_SHUTDOWN: u32 = WM_APP + 30;
            if let Some(stop) = self.monitor_stop.take() {
                stop.store(true, Ordering::SeqCst);
            }
            if let Some(hwnd_slot) = self.monitor_hwnd.take() {
                let raw = hwnd_slot.swap(0, Ordering::SeqCst);
                if raw != 0 {
                    unsafe {
                        PostMessageW(raw as _, WM_APP_SHUTDOWN, 0, 0);
                    }
                }
            }
        }
        for handle in self.monitor_threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(daemon) = daemon {
            shutdown_daemon(daemon, own_fullname.as_deref());
        }
    }
}

impl Drop for MdnsHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn spawn_browser_thread(
    mdns: &ServiceDaemon,
    own_endpoint_id: String,
    own_fullname: Option<String>,
    peer_tx: Sender<PeerEvent>,
) -> Result<()> {
    let receiver = mdns.browse(SERVICE_TYPE)?;
    std::thread::spawn(move || {
        while let Ok(event) = receiver.recv() {
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    let fullname = info.get_fullname().to_string();
                    if own_fullname.as_deref() == Some(fullname.as_str()) {
                        continue;
                    }
                    let label = service_instance_label(&fullname);
                    let Some(endpoint_id) = decode_instance_name(label) else {
                        tracing::debug!("ignoring non-QuickShare service instance: {fullname}");
                        continue;
                    };
                    if endpoint_id == own_endpoint_id {
                        continue;
                    }
                    let addrs = ordered_candidate_addrs(info.get_addresses(), info.get_port());
                    let Some(primary_addr) = addrs.first().copied() else {
                        tracing::debug!("peer {fullname} has no non-loopback address, skipping");
                        continue;
                    };

                    let n_txt = info.get_property_val_str(TXT_ENDPOINT_INFO);
                    let kid_txt = info.get_property_val_str(TXT_QUICKDROP_KEY_FINGERPRINT);
                    let caps_txt = info.get_property_val_str(TXT_QUICKDROP_CAPS);
                    let Some(peer_info) = parse_peer_info(&endpoint_id, n_txt, kid_txt, caps_txt)
                    else {
                        tracing::debug!(
                            "peer {fullname} missing or invalid `{TXT_ENDPOINT_INFO}` TXT record, skipping"
                        );
                        continue;
                    };

                    let peer = PeerDevice {
                        endpoint_id,
                        fullname,
                        addr: primary_addr,
                        addrs,
                        info: peer_info,
                    };
                    if peer_tx.blocking_send(PeerEvent::Discovered(peer)).is_err() {
                        tracing::warn!("peer channel closed, mDNS browse stopping");
                        return;
                    }
                }
                ServiceEvent::ServiceRemoved(_, fullname) => {
                    if own_fullname.as_deref() == Some(fullname.as_str()) {
                        tracing::warn!("mDNS reported removal of our own service {fullname}");
                        continue;
                    }
                    if peer_tx
                        .blocking_send(PeerEvent::Removed { fullname })
                        .is_err()
                    {
                        tracing::warn!("peer channel closed, mDNS browse stopping");
                        return;
                    }
                }
                _ => {}
            }
        }
    });
    Ok(())
}

/// Starts browse-only Quick Share discovery without advertising a local service
/// or spawning the background network/power monitor. Used by short-lived CLI
/// commands (`--send`, `--send-text`, `--pair-with`).
pub fn browse_peers(own_endpoint_id: [u8; 4], peer_tx: Sender<PeerEvent>) -> Result<MdnsHandle> {
    let mdns = ServiceDaemon::new()?;
    let own_id = std::str::from_utf8(&own_endpoint_id)
        .unwrap_or_default()
        .to_string();
    spawn_browser_thread(&mdns, own_id, None, peer_tx)?;
    Ok(MdnsHandle {
        runtime: Arc::new(Mutex::new(MdnsRuntime {
            daemon: Some(mdns),
            own_fullname: None,
            config: None,
            stopped: false,
        })),
        monitor_tx: None,
        #[cfg(windows)]
        monitor_stop: None,
        #[cfg(windows)]
        monitor_hwnd: None,
        monitor_threads: Vec::new(),
    })
}

#[cfg(windows)]
fn spawn_reload_worker(
    runtime: Arc<Mutex<MdnsRuntime>>,
    peer_tx: Sender<PeerEvent>,
    rx: std::sync::mpsc::Receiver<MonitorSignal>,
    initial_ipv4s: BTreeSet<Ipv4Addr>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut guard = ReloadGuard::new(initial_ipv4s, RELOAD_MIN_INTERVAL);
        let mut pending: Option<PendingReload> = None;

        loop {
            let signal = match pending {
                None => match rx.recv() {
                    Ok(sig) => Some(sig),
                    Err(_) => break,
                },
                Some(item) => {
                    let wait = item.due_at.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(wait) {
                        Ok(sig) => Some(sig),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            };

            match signal {
                Some(MonitorSignal::Shutdown) => break,
                Some(MonitorSignal::Event(reason)) => {
                    let now = Instant::now();
                    let (next, is_new_burst) = PendingReload::schedule(
                        pending,
                        reason,
                        now,
                        NETWORK_DEBOUNCE,
                        NETWORK_DEBOUNCE_MAX_WAIT,
                    );
                    if is_new_burst {
                        match next.reason {
                            ReloadReason::NetworkChange => {
                                tracing::debug!(
                                    "network change burst started (checking in {}ms, max wait {}ms)",
                                    next.due_at.saturating_duration_since(now).as_millis(),
                                    NETWORK_DEBOUNCE_MAX_WAIT.as_millis()
                                );
                            }
                            ReloadReason::SystemResume => {
                                tracing::debug!("system resume event received (reloading now)");
                            }
                        }
                    }
                    pending = Some(next);
                }
                None => {
                    let Some(item) = pending.take() else {
                        continue;
                    };
                    let current_ipv4s = active_local_ipv4s();
                    let now = Instant::now();
                    let burst_ms = now
                        .saturating_duration_since(item.burst_started)
                        .as_millis();
                    match guard.evaluate(item.reason, current_ipv4s, now) {
                        ReloadDecision::ReloadNow => {
                            tracing::debug!(
                                "triggering mDNS reload ({}) {}ms after burst start",
                                item.reason.label(),
                                burst_ms
                            );
                            reload_mdns(&runtime, item.reason, &peer_tx);
                        }
                        ReloadDecision::SkipUnchanged => {
                            tracing::debug!(
                                "skipping mDNS reload (active local IPv4 set unchanged, {}ms after burst start)",
                                burst_ms
                            );
                        }
                        ReloadDecision::RateLimited { retry_after } => {
                            tracing::debug!(
                                "deferring mDNS reload by {}ms (rate limit)",
                                retry_after.as_millis()
                            );
                            pending = Some(PendingReload::deferred(item.reason, now, retry_after));
                        }
                    }
                }
            }
        }
    })
}

#[cfg(windows)]
fn run_win32_network_power_monitor(
    signal_tx: std::sync::mpsc::Sender<MonitorSignal>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    hwnd_slot: Arc<std::sync::atomic::AtomicIsize>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || unsafe {
        use std::os::windows::ffi::OsStrExt;
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            GetWindowLongPtrW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
            TranslateMessage, CREATESTRUCTW, GWLP_USERDATA, HWND_MESSAGE, MSG,
            PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WM_APP, WM_CREATE, WM_DESTROY,
            WM_NCDESTROY, WM_POWERBROADCAST, WNDCLASSW,
        };

        const WM_APP_SHUTDOWN: u32 = WM_APP + 30;

        unsafe extern "system" fn ip_interface_change_cb(
            callercontext: *const core::ffi::c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _notificationtype: MIB_NOTIFICATION_TYPE,
        ) {
            if callercontext.is_null() {
                return;
            }
            let tx = &*(callercontext as *const std::sync::mpsc::Sender<MonitorSignal>);
            let _ = tx.send(MonitorSignal::Event(ReloadReason::NetworkChange));
        }

        unsafe extern "system" fn wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            match msg {
                WM_CREATE => {
                    let cs = &*(lparam as *const CREATESTRUCTW);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
                    0
                }
                WM_POWERBROADCAST => {
                    let event = wparam as u32;
                    if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA)
                            as *const std::sync::mpsc::Sender<MonitorSignal>;
                        if !ptr.is_null() {
                            let _ = (*ptr).send(MonitorSignal::Event(ReloadReason::SystemResume));
                        }
                    }
                    1
                }
                WM_APP_SHUTDOWN => {
                    DestroyWindow(hwnd);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                WM_NCDESTROY => {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA)
                        as *mut std::sync::mpsc::Sender<MonitorSignal>;
                    if !ptr.is_null() {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(Box::from_raw(ptr));
                    }
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            return;
        }

        let wnd_tx = Box::into_raw(Box::new(signal_tx.clone()));
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name: Vec<u16> = std::ffi::OsStr::new("QuickDropNetPowerMonitor")
            .encode_wide()
            .chain([0])
            .collect();
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            wnd_tx as _,
        );
        if hwnd.is_null() {
            tracing::warn!("failed to create network/power monitor message window");
            drop(Box::from_raw(wnd_tx));
            return;
        }
        hwnd_slot.store(hwnd as isize, Ordering::SeqCst);

        let cb_ctx = Box::into_raw(Box::new(signal_tx));
        let mut notify_handle: HANDLE = std::ptr::null_mut();
        let status = NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(ip_interface_change_cb),
            cb_ctx as *const _,
            false,
            &mut notify_handle,
        );
        let registered = status == 0 && !notify_handle.is_null();
        if !registered {
            tracing::warn!("NotifyIpInterfaceChange failed (status={status}); power wake monitor remains active");
            drop(Box::from_raw(cb_ctx));
        }

        if stop_flag.load(Ordering::SeqCst) {
            DestroyWindow(hwnd);
        } else {
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        hwnd_slot.store(0, Ordering::SeqCst);

        if registered {
            // Wait for any in-flight callbacks before freeing `cb_ctx`.
            let _ = CancelMibChangeNotify2(notify_handle);
            drop(Box::from_raw(cb_ctx));
        }
    })
}

/// Starts advertising and browsing for Quick Share peers.
///
/// The returned [`MdnsHandle`] must be kept alive for as long as discovery
/// should run. On Windows, a lightweight event-driven network-change and
/// sleep/wake monitor automatically re-registers the local service when the
/// active IPv4 address set changes or the system resumes from sleep.
pub fn start_mdns(config: &MdnsConfig, peer_tx: Sender<PeerEvent>) -> Result<MdnsHandle> {
    let mdns = ServiceDaemon::new()?;
    let own_fullname = register_service_and_browse(&mdns, config, peer_tx.clone())?;
    let runtime = Arc::new(Mutex::new(MdnsRuntime {
        daemon: Some(mdns),
        own_fullname: Some(own_fullname),
        config: Some(config.clone()),
        stopped: false,
    }));

    #[cfg(windows)]
    let (monitor_tx, monitor_stop, monitor_hwnd, monitor_threads) = {
        let initial_ipv4s = active_local_ipv4s();
        let (tx, rx) = std::sync::mpsc::channel();
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hwnd_slot = Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let reload_thread = spawn_reload_worker(runtime.clone(), peer_tx, rx, initial_ipv4s);
        let monitor_thread =
            run_win32_network_power_monitor(tx.clone(), stop_flag.clone(), hwnd_slot.clone());
        (
            Some(tx),
            Some(stop_flag),
            Some(hwnd_slot),
            vec![monitor_thread, reload_thread],
        )
    };
    #[cfg(not(windows))]
    let (monitor_tx, monitor_threads) = {
        let _ = peer_tx;
        (None, Vec::new())
    };

    Ok(MdnsHandle {
        runtime,
        monitor_tx,
        #[cfg(windows)]
        monitor_stop,
        #[cfg(windows)]
        monitor_hwnd,
        monitor_threads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn instance_name_matches_quickdrop_10_byte_format() {
        let id = *b"Ab3Z";
        let encoded = encode_instance_name(&id);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));

        let raw = url_safe_base64_decode(&encoded).unwrap();
        assert_eq!(raw.len(), 10);
        assert_eq!(raw[0], 0x23);
        assert_eq!(&raw[1..5], b"Ab3Z");
        assert_eq!(&raw[5..8], &[0xFC, 0x9F, 0x5E]);
        assert_eq!(&raw[8..10], &[0, 0]);

        assert_eq!(decode_instance_name(&encoded).as_deref(), Some("Ab3Z"));
        assert_eq!(
            service_instance_label(&format!("{encoded}._FC9F5ED42C8A._tcp.local.")),
            encoded
        );

        // Wrong PCP, wrong service hash, and truncated payloads are rejected.
        let bad_pcp =
            url_safe_base64_encode(&[0x24, b'A', b'B', b'C', b'D', 0xFC, 0x9F, 0x5E, 0, 0]);
        assert!(decode_instance_name(&bad_pcp).is_none());
        let bad_hash =
            url_safe_base64_encode(&[0x23, b'A', b'B', b'C', b'D', 0x00, 0x00, 0x00, 0, 0]);
        assert!(decode_instance_name(&bad_hash).is_none());
        assert!(decode_instance_name(&url_safe_base64_encode(&[0x23, 1, 2])).is_none());
    }

    #[test]
    fn parse_peer_info_decodes_endpoint_and_quickdrop_capabilities() {
        let ep = EndpointInfo::new("My Mac", DeviceType::Computer);
        let n_txt = ep.to_txt_value();

        let info = parse_peer_info(
            "XY12",
            Some(&n_txt),
            Some("  AABBCCDDEEFF  "),
            Some("nsync1, cliprecv1, future_cap"),
        )
        .unwrap();
        assert_eq!(info.id.as_deref(), Some("XY12"));
        assert_eq!(info.name.as_deref(), Some("My Mac"));
        assert_eq!(info.device_type, DeviceType::Computer);
        assert!(info.is_quickdrop_peer);
        assert_eq!(info.key_fingerprint.as_deref(), Some("aabbccddeeff"));
        assert!(info.supports_notification_sync);
        assert!(info.supports_clipboard_receive);

        // Standard Quick Share peer without QuickDrop TXT keys.
        let android = parse_peer_info("AN99", Some(&n_txt), None, None).unwrap();
        assert!(!android.is_quickdrop_peer);
        assert!(android.key_fingerprint.is_none());
        assert!(!android.supports_notification_sync);
        assert!(!android.supports_clipboard_receive);

        // Missing `n` TXT record yields None.
        assert!(parse_peer_info("NOPE", None, None, None).is_none());

        // Valid base64 but truncated EndpointInfo falls back to unnamed/unknown.
        let bad_ep = url_safe_base64_encode(&[1, 2, 3]);
        let fallback = parse_peer_info("FALL", Some(&bad_ep), None, None).unwrap();
        assert_eq!(fallback.name.as_deref(), Some(UNNAMED_PEER_FALLBACK));
        assert_eq!(fallback.device_type, DeviceType::Unknown);
    }

    #[test]
    fn peer_registry_upsert_remove_and_stale_removal() {
        let mut registry = PeerRegistry::new();
        let make_peer = |id: &str, fullname: &str, port: u16, fp: Option<&str>| PeerDevice {
            endpoint_id: id.to_string(),
            fullname: fullname.to_string(),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), port),
            addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                port,
            )],
            info: RemoteDeviceInfo::new(
                Some("Pixel".into()),
                Some(DeviceType::Phone),
                Some(id.to_string()),
                fp.is_some(),
                fp.map(str::to_string),
                false,
                true,
            ),
        };

        let first = make_peer(
            "AB12",
            "old._FC9F5ED42C8A._tcp.local.",
            5000,
            Some("aabbcc"),
        );
        assert!(registry.upsert(first).is_none());
        assert_eq!(registry.len(), 1);
        assert_eq!(
            registry
                .find_by_key_fingerprint("AABBCC")
                .unwrap()
                .endpoint_id,
            "AB12"
        );

        // Replacing the service for the same endpoint ID updates address and fullname.
        let second = make_peer(
            "AB12",
            "new._FC9F5ED42C8A._tcp.local.",
            5001,
            Some("aabbcc"),
        );
        assert!(registry.upsert(second).is_some());
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.get("AB12").unwrap().addr.port(), 5001);

        // Delayed removal for the old fullname must be ignored.
        assert!(registry
            .remove_by_fullname("old._FC9F5ED42C8A._tcp.local.")
            .is_none());
        assert_eq!(registry.len(), 1);

        // Removal for the active fullname prunes the peer.
        let removed = registry
            .remove_by_fullname("new._FC9F5ED42C8A._tcp.local.")
            .unwrap();
        assert_eq!(removed.endpoint_id, "AB12");
        assert!(registry.is_empty());
    }

    #[test]
    fn sanitize_dns_label_and_preferred_address() {
        assert_eq!(sanitize_dns_label("My_Gaming PC!"), "My-Gaming-PC");
        assert_eq!(sanitize_dns_label("   ---  "), "windows-pc");

        let mut addrs = HashSet::new();
        addrs.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(select_preferred_address(&addrs).is_none());

        let v6_ll: IpAddr = "fe80::1".parse().unwrap();
        let v6_global: IpAddr = "fd00::1".parse().unwrap();
        let v4: IpAddr = "192.168.1.42".parse().unwrap();
        addrs.insert(v6_ll);
        assert_eq!(select_preferred_address(&addrs), Some(v6_ll));
        addrs.insert(v6_global);
        assert_eq!(select_preferred_address(&addrs), Some(v6_global));
        addrs.insert(v4);
        assert_eq!(select_preferred_address(&addrs), Some(v4));

        // Link-local IPv6 expands with scope IDs after IPv4 and global IPv6.
        let ordered = candidate_addrs_with_scopes(&addrs, 45399, &[20, 7]);
        assert_eq!(ordered[0], SocketAddr::new(v4, 45399));
        assert_eq!(ordered[1], SocketAddr::new(v6_global, 45399));
        assert_eq!(
            ordered[2],
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 45399, 0, 20))
        );
        assert_eq!(
            ordered[3],
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 45399, 0, 7))
        );
    }

    #[test]
    fn peer_registry_preserves_observed_and_promotes_working_addr() {
        let mut registry = PeerRegistry::new();
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)), 45399);
        let v6_in = SocketAddr::V6(SocketAddrV6::new(
            "fe80::8028:bdff:fede:57c9".parse().unwrap(),
            38318,
            0,
            20,
        ));
        let v6_target = SocketAddr::V6(SocketAddrV6::new(
            "fe80::8028:bdff:fede:57c9".parse().unwrap(),
            45399,
            0,
            20,
        ));
        let make_peer = || PeerDevice {
            endpoint_id: "J5nP".into(),
            fullname: "p._FC9F5ED42C8A._tcp.local.".into(),
            addr: v4,
            addrs: vec![v4],
            info: RemoteDeviceInfo::new(
                Some("Shravan".into()),
                Some(DeviceType::Phone),
                Some("J5nP".into()),
                true,
                Some("5aef59a48dff".into()),
                true,
                true,
            ),
        };
        registry.upsert(make_peer());
        registry.record_observed_addr("5aef59a48dff", v6_in);
        assert_eq!(
            registry.get("J5nP").unwrap().all_addrs(),
            vec![v4, v6_target]
        );

        registry.promote_working_addr("5aef59a48dff", v6_target);
        assert_eq!(registry.get("J5nP").unwrap().addr, v6_target);
        assert_eq!(
            registry.get("J5nP").unwrap().all_addrs(),
            vec![v6_target, v4]
        );

        // Subsequent mDNS re-announce preserves both the observed fallback and preferred order.
        registry.upsert(make_peer());
        assert_eq!(registry.get("J5nP").unwrap().addr, v6_target);
        assert_eq!(
            registry.get("J5nP").unwrap().all_addrs(),
            vec![v6_target, v4]
        );
    }

    #[test]
    fn endpoint_id_persists_and_txt_properties_include_quickdrop_keys() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-endpoint-id-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("endpoint_id.txt");

        let first = load_or_create_endpoint_id(&path).unwrap();
        let second = load_or_create_endpoint_id(&path).unwrap();
        assert_eq!(first, second);
        assert!(first.iter().all(|b| b.is_ascii_alphanumeric()));

        let config = MdnsConfig {
            endpoint_id: first,
            hostname: "DESKTOP-TEST".into(),
            endpoint_info: EndpointInfo::new("DESKTOP-TEST", DeviceType::Computer),
            key_fingerprint: "0123456789AB".into(),
            capabilities: default_capabilities(),
            port: 50362,
        };
        let props = build_txt_properties(&config);
        assert_eq!(
            props.get(TXT_QUICKDROP_KEY_FINGERPRINT).map(String::as_str),
            Some("0123456789ab")
        );
        assert_eq!(
            props.get(TXT_QUICKDROP_CAPS).map(String::as_str),
            Some("nsync1,cliprecv1")
        );
        let decoded = EndpointInfo::from_txt_value(props.get(TXT_ENDPOINT_INFO).unwrap()).unwrap();
        assert_eq!(decoded.name.as_deref(), Some("DESKTOP-TEST"));
        assert_eq!(decoded.device_type, DeviceType::Computer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_sets_differ_detects_added_removed_and_unchanged() {
        let a: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(192, 168, 1, 10)].into_iter().collect();
        let same: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(192, 168, 1, 10)].into_iter().collect();
        let added: BTreeSet<Ipv4Addr> =
            [Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(100, 64, 0, 1)]
                .into_iter()
                .collect();
        let replaced: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(10, 0, 0, 5)].into_iter().collect();

        assert!(!ipv4_sets_differ(&a, &same));
        assert!(ipv4_sets_differ(&a, &added));
        assert!(ipv4_sets_differ(&a, &replaced));
    }

    #[test]
    fn reload_guard_skips_unchanged_ipv4_and_rate_limits() {
        let ip1: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(192, 168, 1, 10)].into_iter().collect();
        let ip2: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(10, 0, 0, 5)].into_iter().collect();
        let ip3: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(192, 168, 43, 2)].into_iter().collect();
        let t0 = Instant::now();

        let mut guard = ReloadGuard::new(ip1.clone(), Duration::from_secs(3));

        // Same IPv4 set -> skipped without setting last_reload.
        assert_eq!(
            guard.evaluate(ReloadReason::NetworkChange, ip1.clone(), t0),
            ReloadDecision::SkipUnchanged
        );

        // Changed IPv4 set -> reloads immediately.
        assert_eq!(
            guard.evaluate(ReloadReason::NetworkChange, ip2.clone(), t0),
            ReloadDecision::ReloadNow
        );

        // Change 1s later -> rate-limited with 2s remaining.
        assert_eq!(
            guard.evaluate(
                ReloadReason::NetworkChange,
                ip3.clone(),
                t0 + Duration::from_secs(1)
            ),
            ReloadDecision::RateLimited {
                retry_after: Duration::from_secs(2)
            }
        );

        // Same change once interval elapses -> reloads now.
        assert_eq!(
            guard.evaluate(
                ReloadReason::NetworkChange,
                ip3.clone(),
                t0 + Duration::from_secs(3)
            ),
            ReloadDecision::ReloadNow
        );
    }

    #[test]
    fn reload_guard_allows_system_resume_even_with_same_ipv4() {
        let ip1: BTreeSet<Ipv4Addr> = [Ipv4Addr::new(192, 168, 1, 10)].into_iter().collect();
        let t0 = Instant::now();
        let mut guard = ReloadGuard::new(ip1.clone(), Duration::from_secs(3));

        assert_eq!(
            guard.evaluate(ReloadReason::SystemResume, ip1.clone(), t0),
            ReloadDecision::ReloadNow
        );
        // Immediate second resume still respects rate limiting.
        assert!(matches!(
            guard.evaluate(
                ReloadReason::SystemResume,
                ip1.clone(),
                t0 + Duration::from_millis(500)
            ),
            ReloadDecision::RateLimited { .. }
        ));
        assert_eq!(
            guard.evaluate(ReloadReason::SystemResume, ip1, t0 + Duration::from_secs(3)),
            ReloadDecision::ReloadNow
        );
    }

    #[test]
    fn peer_registry_clear_peers_wipes_stale_entries_and_addr_caches() {
        let mut registry = PeerRegistry::new();
        let old_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)), 45399);
        let new_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12)), 45399);
        let make_peer = |addr: SocketAddr| PeerDevice {
            endpoint_id: "J5nP".into(),
            fullname: "p._FC9F5ED42C8A._tcp.local.".into(),
            addr,
            addrs: vec![addr],
            info: RemoteDeviceInfo::new(
                Some("Shravan".into()),
                Some(DeviceType::Phone),
                Some("J5nP".into()),
                true,
                Some("5aef59a48dff".into()),
                true,
                true,
            ),
        };
        registry.upsert(make_peer(old_v4));
        registry.record_observed_addr(
            "5aef59a48dff",
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 50000, 0, 20)),
        );
        registry.promote_working_addr("5aef59a48dff", old_v4);

        registry.clear_peers();
        assert!(registry.is_empty());

        // After clearing, a fresh peer on the new network does not inherit stale addresses.
        registry.upsert(make_peer(new_v4));
        assert_eq!(registry.get("J5nP").unwrap().all_addrs(), vec![new_v4]);
    }

    #[test]
    fn prettify_hostname_matches_swift_rules() {
        assert_eq!(
            prettify_hostname("pixel-8_pro.local.").as_deref(),
            Some("Pixel 8 Pro")
        );
        assert_eq!(
            prettify_hostname("  galaxy_s24%20.lan ").as_deref(),
            Some("Galaxy S24")
        );
        assert_eq!(prettify_hostname("   "), None);
        assert_eq!(prettify_hostname("---.local"), None);
    }

    #[test]
    fn visible_menu_peers_hides_unnamed_non_quickdrop_sharing_ip_and_supports_rename() {
        let mut registry = PeerRegistry::new();
        let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12));
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17));
        let make =
            |id: &str, fullname: &str, ip: IpAddr, port: u16, name: &str, qd: bool| PeerDevice {
                endpoint_id: id.into(),
                fullname: fullname.into(),
                addr: SocketAddr::new(ip, port),
                addrs: vec![SocketAddr::new(ip, port)],
                info: RemoteDeviceInfo::new(
                    Some(name.into()),
                    Some(if qd {
                        DeviceType::Phone
                    } else {
                        DeviceType::Unknown
                    }),
                    Some(id.into()),
                    qd,
                    qd.then(|| "5aef59a48dff".into()),
                    qd,
                    qd,
                ),
            };

        // Unnamed Google Play Services peer on the same IP as Shravan (QuickDrop).
        registry.upsert(make(
            "B6SH",
            "b6._FC9F5ED42C8A._tcp.local.",
            phone_ip,
            53601,
            UNNAMED_PEER_FALLBACK,
            false,
        ));
        registry.upsert(make(
            "D3CK",
            "d3._FC9F5ED42C8A._tcp.local.",
            other_ip,
            53601,
            UNNAMED_PEER_FALLBACK,
            false,
        ));
        // Before QuickDrop peer is seen, both unnamed peers are visible.
        assert_eq!(registry.visible_menu_peers().len(), 2);

        // Once reverse DNS names D3CK, stale fullname updates are ignored.
        assert!(!registry.update_unnamed_peer_name(
            "D3CK",
            "wrong._FC9F5ED42C8A._tcp.local.",
            "Ignored".into()
        ));
        assert!(registry.update_unnamed_peer_name(
            "D3CK",
            "d3._FC9F5ED42C8A._tcp.local.",
            "Pixel 7".into()
        ));
        assert_eq!(registry.get("D3CK").unwrap().info.display_name(), "Pixel 7");

        // Even if B6SH got renamed before J5nP arrived, J5nP hides B6SH once present.
        assert!(registry.update_unnamed_peer_name(
            "B6SH",
            "b6._FC9F5ED42C8A._tcp.local.",
            "Shravan Phone".into()
        ));
        registry.upsert(make(
            "J5nP",
            "j5._FC9F5ED42C8A._tcp.local.",
            phone_ip,
            45399,
            "Shravan",
            true,
        ));
        let mut ids: Vec<&str> = registry
            .visible_menu_peers()
            .into_iter()
            .map(|p| p.endpoint_id.as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["D3CK", "J5nP"]);

        // If J5nP goes offline, B6SH becomes visible again.
        registry.remove_by_fullname("j5._FC9F5ED42C8A._tcp.local.");
        assert_eq!(registry.visible_menu_peers().len(), 2);
    }

    #[test]
    fn prettify_hostname_matches_swift_rules() {
        assert_eq!(
            prettify_hostname("pixel-8_pro.local.").as_deref(),
            Some("Pixel 8 Pro")
        );
        assert_eq!(
            prettify_hostname("  galaxy_s24%20.lan ").as_deref(),
            Some("Galaxy S24")
        );
        assert_eq!(prettify_hostname("   "), None);
        assert_eq!(prettify_hostname("---.local"), None);
    }

    #[test]
    fn visible_menu_peers_hides_unnamed_non_quickdrop_sharing_ip_and_supports_rename() {
        let mut registry = PeerRegistry::new();
        let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12));
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17));
        let make = |id: &str, fullname: &str, ip: IpAddr, port: u16, name: &str, qd: bool| {
            PeerDevice {
                endpoint_id: id.into(),
                fullname: fullname.into(),
                addr: SocketAddr::new(ip, port),
                addrs: vec![SocketAddr::new(ip, port)],
                info: RemoteDeviceInfo::new(
                    Some(name.into()),
                    Some(if qd {
                        DeviceType::Phone
                    } else {
                        DeviceType::Unknown
                    }),
                    Some(id.into()),
                    qd,
                    qd.then(|| "5aef59a48dff".into()),
                    qd,
                    qd,
                ),
            }
        };

        // Unnamed Google Play Services peer on the same IP as Shravan (QuickDrop).
        registry.upsert(make(
            "B6SH",
            "b6._FC9F5ED42C8A._tcp.local.",
            phone_ip,
            53601,
            UNNAMED_PEER_FALLBACK,
            false,
        ));
        registry.upsert(make(
            "D3CK",
            "d3._FC9F5ED42C8A._tcp.local.",
            other_ip,
            53601,
            UNNAMED_PEER_FALLBACK,
            false,
        ));
        // Before QuickDrop peer is seen, both unnamed peers are visible.
        assert_eq!(registry.visible_menu_peers().len(), 2);

        // Once reverse DNS names D3CK, stale fullname updates are ignored.
        assert!(!registry.update_unnamed_peer_name(
            "D3CK",
            "wrong._FC9F5ED42C8A._tcp.local.",
            "Ignored".into()
        ));
        assert!(registry.update_unnamed_peer_name(
            "D3CK",
            "d3._FC9F5ED42C8A._tcp.local.",
            "Pixel 7".into()
        ));
        assert_eq!(registry.get("D3CK").unwrap().info.display_name(), "Pixel 7");

        // Even if B6SH got renamed before J5nP arrived, J5nP hides B6SH once present.
        assert!(registry.update_unnamed_peer_name(
            "B6SH",
            "b6._FC9F5ED42C8A._tcp.local.",
            "Shravan Phone".into()
        ));
        registry.upsert(make(
            "J5nP",
            "j5._FC9F5ED42C8A._tcp.local.",
            phone_ip,
            45399,
            "Shravan",
            true,
        ));
        let mut ids: Vec<&str> = registry
            .visible_menu_peers()
            .into_iter()
            .map(|p| p.endpoint_id.as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["D3CK", "J5nP"]);

        // If J5nP goes offline, B6SH becomes visible again.
        registry.remove_by_fullname("j5._FC9F5ED42C8A._tcp.local.");
        assert_eq!(registry.visible_menu_peers().len(), 2);
    }

    #[test]
    fn pending_reload_debounces_and_caps_burst_max_wait() {
        let t0 = Instant::now();
        let debounce = Duration::from_secs(1);
        let max_wait = Duration::from_secs(2);

        // Single event schedules `debounce` from t0 and marks a new burst.
        let (p1, is_new) =
            PendingReload::schedule(None, ReloadReason::NetworkChange, t0, debounce, max_wait);
        assert!(is_new);
        assert_eq!(p1.reason, ReloadReason::NetworkChange);
        assert_eq!(p1.due_at, t0 + Duration::from_secs(1));

        // Event at +700ms slides `due_at` to +1700ms without resetting burst_started.
        let (p2, is_new) = PendingReload::schedule(
            Some(p1),
            ReloadReason::NetworkChange,
            t0 + Duration::from_millis(700),
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert_eq!(p2.burst_started, t0);
        assert_eq!(p2.due_at, t0 + Duration::from_millis(1700));

        // Event at +1500ms is capped at burst_started + max_wait (+2000ms).
        let (p3, is_new) = PendingReload::schedule(
            Some(p2),
            ReloadReason::NetworkChange,
            t0 + Duration::from_millis(1500),
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert_eq!(p3.due_at, t0 + Duration::from_secs(2));

        // SystemResume promotes the pending burst to immediate.
        let t_resume = t0 + Duration::from_millis(1600);
        let (p4, is_new) = PendingReload::schedule(
            Some(p3),
            ReloadReason::SystemResume,
            t_resume,
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert_eq!(p4.reason, ReloadReason::SystemResume);
        assert_eq!(p4.due_at, t_resume);

        // Subsequent NetworkChange keeps the promoted SystemResume reason and immediate deadline.
        let (p5, is_new) = PendingReload::schedule(
            Some(p4),
            ReloadReason::NetworkChange,
            t_resume + Duration::from_millis(50),
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert_eq!(p5.reason, ReloadReason::SystemResume);
        assert_eq!(p5.due_at, t_resume + Duration::from_millis(50));

        // Rate-limited entries hold their retry deadline while still allowing reason promotion.
        let deferred =
            PendingReload::deferred(ReloadReason::NetworkChange, t0, Duration::from_millis(2500));
        let (held, is_new) = PendingReload::schedule(
            Some(deferred),
            ReloadReason::SystemResume,
            t0 + Duration::from_millis(500),
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert_eq!(held.reason, ReloadReason::SystemResume);
        assert_eq!(held.due_at, t0 + Duration::from_millis(2500));
        assert!(held.rate_limited);
    }
}
