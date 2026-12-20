//! Active peer registry, candidate address ordering, and discovery events.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::model::{normalize_fingerprint, RemoteDeviceInfo};

use super::UNNAMED_PEER_FALLBACK;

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
///
/// Every event carries the browser generation that produced it so events from
/// a daemon torn down during a reload cannot repopulate the peer registry
/// after [`PeerEvent::Cleared`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    Discovered {
        generation: u64,
        peer: PeerDevice,
    },
    Removed {
        generation: u64,
        fullname: String,
    },
    /// Emitted when the active network changes or the system wakes from sleep
    /// so stale peers from the prior network are cleared before re-browsing.
    Cleared {
        generation: u64,
    },
}

impl PeerEvent {
    /// Returns the browser generation associated with this event.
    pub fn generation(&self) -> u64 {
        match self {
            Self::Discovered { generation, .. }
            | Self::Removed { generation, .. }
            | Self::Cleared { generation } => *generation,
        }
    }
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

pub(super) fn candidate_addrs_with_scopes(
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
