//! Peer-event tracking, reverse-DNS lookup caching, and tray/Explorer menu sync.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, RwLock};

use crate::tray::TrayController;
use crate::{mdns, shortcut};

fn peer_menu_entries(registry: &mdns::PeerRegistry) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = registry
        .visible_menu_peers()
        .into_iter()
        .map(|peer| {
            let label = format!(
                "{} {} ({})",
                peer.info.device_type.icon(),
                peer.info.display_name(),
                peer.endpoint_id
            );
            (peer.endpoint_id.clone(), label)
        })
        .collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1));
    entries
}

fn explorer_peer_entries(registry: &mdns::PeerRegistry) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = registry
        .visible_menu_peers()
        .into_iter()
        .map(|peer| {
            let label = format!("{} ({})", peer.info.display_name(), peer.endpoint_id);
            (peer.endpoint_id.clone(), label)
        })
        .collect();
    entries.sort_by(|a, b| {
        a.1.to_ascii_lowercase()
            .cmp(&b.1.to_ascii_lowercase())
            .then_with(|| a.0.cmp(&b.0))
    });
    entries
}

pub(super) fn sync_explorer_menu_if_changed(
    last_explorer_peers: &Arc<Mutex<Vec<(String, String)>>>,
    next_peers: Vec<(String, String)>,
) {
    let changed = last_explorer_peers
        .lock()
        .map(|mut guard| {
            if *guard == next_peers {
                false
            } else {
                *guard = next_peers.clone();
                true
            }
        })
        .unwrap_or(false);
    if !changed {
        return;
    }
    if let Err(e) = shortcut::sync_explorer_send_peers(&next_peers) {
        tracing::debug!("failed to sync Explorer Send with QuickDrop submenu: {e:#}");
    }
}

pub(super) fn spawn_peer_event_task(
    mut peer_rx: mpsc::Receiver<mdns::PeerEvent>,
    peers: Arc<RwLock<mdns::PeerRegistry>>,
    tray: Option<TrayController>,
    explorer_peers_state: Arc<Mutex<Vec<(String, String)>>>,
) {
    tokio::spawn(async move {
        let mut attempted_lookups: HashSet<(String, String, Ipv4Addr)> = HashSet::new();
        let cached_hostnames: Arc<Mutex<HashMap<Ipv4Addr, String>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut active_generation = mdns::INITIAL_GENERATION;

        while let Some(event) = peer_rx.recv().await {
            match event {
                mdns::PeerEvent::Discovered { generation, peer } => {
                    if generation != active_generation {
                        tracing::debug!(
                            "ignoring mDNS discovery from stale generation {generation} (active {active_generation})"
                        );
                        continue;
                    }
                    let lookup_target = if !peer.info.is_quickdrop_peer
                        && peer.info.name.as_deref() == Some(mdns::UNNAMED_PEER_FALLBACK)
                    {
                        peer.all_addrs().into_iter().find_map(|addr| match addr {
                            SocketAddr::V4(v4) if !v4.ip().is_loopback() => {
                                Some((peer.endpoint_id.clone(), peer.fullname.clone(), *v4.ip()))
                            }
                            _ => None,
                        })
                    } else {
                        None
                    };
                    tracing::info!(
                        "discovered peer: {} (id={}) type={:?} addr={} addrs={:?} quickdrop={} kid={:?} nsync={} cliprecv={}",
                        peer.info.display_name(),
                        peer.endpoint_id,
                        peer.info.device_type,
                        peer.addr,
                        peer.addrs,
                        peer.info.is_quickdrop_peer,
                        peer.info.key_fingerprint,
                        peer.info.supports_notification_sync,
                        peer.info.supports_clipboard_receive,
                    );
                    let mut guard = peers.write().await;
                    guard.upsert(peer);
                    if let Some((ref id, ref fullname, ipv4)) = lookup_target {
                        let cached = cached_hostnames
                            .lock()
                            .ok()
                            .and_then(|map| map.get(&ipv4).cloned());
                        if let Some(name) = cached {
                            guard.update_unnamed_peer_name(id, fullname, name);
                        }
                    }
                    let snapshot = peer_menu_entries(&guard);
                    let explorer_snapshot = explorer_peer_entries(&guard);
                    drop(guard);
                    if let Some(tray) = tray.as_ref() {
                        tray.update(|state| state.peers = snapshot);
                    }
                    sync_explorer_menu_if_changed(&explorer_peers_state, explorer_snapshot);

                    if let Some((id, fullname, ipv4)) = lookup_target {
                        let already_cached = cached_hostnames
                            .lock()
                            .map(|map| map.contains_key(&ipv4))
                            .unwrap_or(false);
                        if !already_cached
                            && attempted_lookups.insert((id.clone(), fullname.clone(), ipv4))
                        {
                            let peers_lookup = peers.clone();
                            let tray_lookup = tray.clone();
                            let explorer_lookup = explorer_peers_state.clone();
                            let cache_lookup = cached_hostnames.clone();
                            tokio::spawn(async move {
                                let resolved = tokio::task::spawn_blocking(move || {
                                    mdns::reverse_lookup_ipv4_name(ipv4)
                                })
                                .await
                                .ok()
                                .flatten();
                                let Some(name) = resolved else {
                                    return;
                                };
                                if let Ok(mut map) = cache_lookup.lock() {
                                    map.insert(ipv4, name.clone());
                                }
                                let mut guard = peers_lookup.write().await;
                                if guard.update_unnamed_peer_name(&id, &fullname, name.clone()) {
                                    tracing::debug!(
                                        "resolved unnamed peer {id} ({ipv4}) -> {name:?}"
                                    );
                                    let snapshot = peer_menu_entries(&guard);
                                    let explorer_snapshot = explorer_peer_entries(&guard);
                                    drop(guard);
                                    if let Some(tray) = tray_lookup.as_ref() {
                                        tray.update(|state| state.peers = snapshot);
                                    }
                                    sync_explorer_menu_if_changed(
                                        &explorer_lookup,
                                        explorer_snapshot,
                                    );
                                }
                            });
                        }
                    }
                }
                mdns::PeerEvent::Removed {
                    generation,
                    fullname,
                } => {
                    if generation != active_generation {
                        tracing::debug!(
                            "ignoring mDNS removal from stale generation {generation} (active {active_generation})"
                        );
                        continue;
                    }
                    let mut guard = peers.write().await;
                    if let Some(removed) = guard.remove_by_fullname(&fullname) {
                        tracing::info!(
                            "pruned offline peer: {} (id={}, addr={})",
                            removed.info.display_name(),
                            removed.endpoint_id,
                            removed.addr
                        );
                        let snapshot = peer_menu_entries(&guard);
                        let explorer_snapshot = explorer_peer_entries(&guard);
                        drop(guard);
                        if let Some(tray) = tray.as_ref() {
                            tray.update(|state| state.peers = snapshot);
                        }
                        sync_explorer_menu_if_changed(&explorer_peers_state, explorer_snapshot);
                    } else {
                        tracing::debug!("ignoring mDNS removal for untracked service {fullname}");
                    }
                }
                mdns::PeerEvent::Cleared { generation } => {
                    if generation < active_generation {
                        tracing::debug!(
                            "ignoring stale mDNS clear for generation {generation} (active {active_generation})"
                        );
                        continue;
                    }
                    active_generation = generation;
                    attempted_lookups.clear();
                    if let Ok(mut map) = cached_hostnames.lock() {
                        map.clear();
                    }
                    let mut guard = peers.write().await;
                    if !guard.is_empty() {
                        tracing::info!(
                            "clearing {} stale peer(s) after network/power change",
                            guard.len()
                        );
                        guard.clear_peers();
                        drop(guard);
                        if let Some(tray) = tray.as_ref() {
                            tray.update(|state| state.peers.clear());
                        }
                        sync_explorer_menu_if_changed(&explorer_peers_state, Vec::new());
                    }
                }
            }
        }
    });
}

