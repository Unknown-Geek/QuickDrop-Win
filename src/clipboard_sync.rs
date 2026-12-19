//! Outbound clipboard sync coordinator.
//!
//! Based on `ClipboardSyncCoordinator.swift` from `leonboe1/QuickDrop`, with
//! `DeviceType::Computer` enabled by default (controlled by a tray toggle) so
//! clipboard sync works across Windows, macOS, and Android.
//!
//! * Eligible targets must be discovered with a non-empty endpoint ID,
//!   present in [`TrustStore`] with the `clipboard_sync` grant, and advertise
//!   `cliprecv1`.
//! * Targets are deduplicated by normalized key fingerprint and sorted by
//!   display name.
//! * At most one outbound transfer runs per fingerprint; rapid local copies
//!   coalesce so only the latest text is sent after the in-flight transfer
//!   completes (if the device is still eligible).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::RwLock;

use crate::identity::IdentityManager;
use crate::mdns::PeerRegistry;
use crate::model::{DeviceType, PairingUseCase};
use crate::protocol;
use crate::trust::TrustStore;

/// Transfer timeout matching `ClipboardSyncCoordinator.transferTimeout`.
pub const CLIPBOARD_TRANSFER_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardSyncTarget {
    pub endpoint_id: String,
    pub display_name: String,
    pub addr: SocketAddr,
    pub fingerprint: String,
}

/// Selects eligible trusted outbound clipboard sync targets.
///
/// Unlike macOS `ClipboardSyncCoordinator.swift:231`, `DeviceType::Computer`
/// is permitted here so Windows ↔ Mac clipboard sync works out of the box when
/// clipboard sync is enabled (echo prevention stops ping-pong loops).
pub fn select_clipboard_targets(
    peers: &PeerRegistry,
    trust_store: &TrustStore,
) -> Vec<ClipboardSyncTarget> {
    let mut seen_fingerprints = HashSet::new();
    let mut targets = Vec::new();

    for peer in peers.values() {
        if peer.endpoint_id.is_empty() {
            continue;
        }
        let Some(fingerprint) = peer.info.key_fingerprint.as_deref() else {
            continue;
        };
        if trust_store.find_trusted_key_hex(fingerprint).is_none() {
            continue;
        }
        if !trust_store.has_use_case_grant(PairingUseCase::ClipboardSync, Some(fingerprint)) {
            continue;
        }
        if !peer.info.supports_clipboard_receive {
            continue;
        }
        if !seen_fingerprints.insert(fingerprint.to_string()) {
            continue;
        }
        targets.push(ClipboardSyncTarget {
            endpoint_id: peer.endpoint_id.clone(),
            display_name: peer.info.display_name().to_string(),
            addr: peer.addr,
            fingerprint: fingerprint.to_string(),
        });
    }

    targets.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    targets
}

#[derive(Default)]
struct SyncQueueState {
    active: HashSet<String>,
    queued: HashMap<String, String>,
}

/// Coordinates non-overlapping outbound clipboard transfers per peer
/// fingerprint with latest-value coalescing.
#[derive(Clone)]
pub struct ClipboardSyncCoordinator {
    enabled: Arc<AtomicBool>,
    state: Arc<Mutex<SyncQueueState>>,
    peers: Arc<RwLock<PeerRegistry>>,
    trust_store: Arc<TrustStore>,
    identity: Arc<IdentityManager>,
    local_endpoint_id: [u8; 4],
    local_hostname: String,
}

impl ClipboardSyncCoordinator {
    pub fn new(
        enabled: Arc<AtomicBool>,
        peers: Arc<RwLock<PeerRegistry>>,
        trust_store: Arc<TrustStore>,
        identity: Arc<IdentityManager>,
        local_endpoint_id: [u8; 4],
        local_hostname: String,
    ) -> Self {
        Self {
            enabled,
            state: Arc::new(Mutex::new(SyncQueueState::default())),
            peers,
            trust_store,
            identity,
            local_endpoint_id,
            local_hostname,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Dispatches a local clipboard change to all currently eligible trusted
    /// clipboard-sync targets, queuing the latest value for any busy target.
    pub async fn on_local_clipboard_change(&self, text: String) {
        if !self.is_enabled() || text.is_empty() {
            return;
        }
        let targets = {
            let peers = self.peers.read().await;
            select_clipboard_targets(&peers, &self.trust_store)
        };
        if targets.is_empty() {
            tracing::debug!("clipboard changed but no trusted clipboard-sync targets are nearby");
            return;
        }

        tracing::info!(
            "sending clipboard text ({} bytes) to {} trusted device(s)",
            text.len(),
            targets.len()
        );
        for target in targets {
            self.start_or_queue(target, text.clone());
        }
    }

    fn start_or_queue(&self, target: ClipboardSyncTarget, text: String) {
        {
            let mut state = match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    tracing::error!("clipboard sync coordinator mutex poisoned");
                    return;
                }
            };
            if state.active.contains(&target.fingerprint) {
                state.queued.insert(target.fingerprint.clone(), text);
                tracing::debug!(
                    "queued latest clipboard text for {} (transfer already active)",
                    target.display_name
                );
                return;
            }
            state.active.insert(target.fingerprint.clone());
        }

        let coordinator = self.clone();
        tokio::spawn(async move {
            let endpoint_info = crate::endpoint_info::EndpointInfo::new(
                &coordinator.local_hostname,
                DeviceType::Computer,
            );
            let result = tokio::time::timeout(
                CLIPBOARD_TRANSFER_TIMEOUT,
                protocol::send_clipboard_sync(
                    target.addr,
                    &coordinator.local_endpoint_id,
                    &endpoint_info,
                    &coordinator.identity,
                    &coordinator.trust_store,
                    &target.fingerprint,
                    &text,
                ),
            )
            .await;

            match result {
                Ok(Ok(())) => {
                    tracing::info!("clipboard sync to {} finished", target.display_name);
                }
                Ok(Err(e)) => {
                    tracing::warn!("clipboard sync to {} failed: {e:#}", target.display_name);
                }
                Err(_) => {
                    tracing::warn!("clipboard sync to {} timed out", target.display_name);
                }
            }

            coordinator.finish_and_drain(&target.fingerprint).await;
        });
    }

    async fn finish_and_drain(&self, fingerprint: &str) {
        let queued_text = {
            let mut state = match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            state.active.remove(fingerprint);
            state.queued.remove(fingerprint)
        };
        let Some(text) = queued_text else {
            return;
        };

        let refreshed_target = {
            let peers = self.peers.read().await;
            select_clipboard_targets(&peers, &self.trust_store)
                .into_iter()
                .find(|t| t.fingerprint == fingerprint)
        };
        if let Some(target) = refreshed_target {
            tracing::debug!("sending queued clipboard text to {}", target.display_name);
            self.start_or_queue(target, text);
        } else {
            tracing::debug!("dropping queued clipboard text for {fingerprint}: no longer eligible");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityManager;
    use crate::mdns::PeerDevice;
    use crate::model::RemoteDeviceInfo;
    use std::net::{IpAddr, Ipv4Addr};

    fn peer_with(
        id: &str,
        name: &str,
        device_type: DeviceType,
        fp: Option<&str>,
        cliprecv: bool,
        port: u16,
    ) -> PeerDevice {
        PeerDevice {
            endpoint_id: id.to_string(),
            fullname: format!("{id}._FC9F5ED42C8A._tcp.local."),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), port),
            info: RemoteDeviceInfo::new(
                Some(name.to_string()),
                Some(device_type),
                Some(id.to_string()),
                fp.is_some(),
                fp.map(str::to_string),
                false,
                cliprecv,
            ),
        }
    }

    #[test]
    fn select_targets_matches_swift_rules() {
        let trust = TrustStore::in_memory();
        let phone_id = IdentityManager::ephemeral();
        let phone_fp = phone_id.key_id_hex();
        let nsync_only_id = IdentityManager::ephemeral();
        let nsync_only_fp = nsync_only_id.key_id_hex();
        let mac_id = IdentityManager::ephemeral();
        let mac_fp = mac_id.key_id_hex();
        let untrusted_id = IdentityManager::ephemeral();
        let untrusted_fp = untrusted_id.key_id_hex();

        let dummy_device = |name: &str, ty: DeviceType| {
            RemoteDeviceInfo::new(Some(name.into()), Some(ty), None, true, None, false, true)
        };
        trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &dummy_device("Pixel", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
        trust.add_trusted(
            &nsync_only_id.public_certificate().unwrap(),
            &dummy_device("NoClip", DeviceType::Phone),
            &[PairingUseCase::NotificationSync],
        );
        trust.add_trusted(
            &mac_id.public_certificate().unwrap(),
            &dummy_device("MacBook", DeviceType::Computer),
            &[PairingUseCase::ClipboardSync],
        );

        let mut peers = PeerRegistry::new();
        // Eligible phone (duplicated under two endpoint IDs -> deduplicated by fp).
        peers.upsert(peer_with(
            "PH01",
            "Z-Pixel",
            DeviceType::Phone,
            Some(&phone_fp),
            true,
            1,
        ));
        peers.upsert(peer_with(
            "PH02",
            "A-Pixel",
            DeviceType::Phone,
            Some(&phone_fp),
            true,
            2,
        ));
        // Trusted only for notification sync -> excluded.
        peers.upsert(peer_with(
            "NS01",
            "NoClip",
            DeviceType::Phone,
            Some(&nsync_only_fp),
            true,
            4,
        ));
        // Desktop computer -> excluded per ClipboardSyncCoordinator.swift:231.
        peers.upsert(peer_with(
            "MC01",
            "MacBook",
            DeviceType::Computer,
            Some(&mac_fp),
            true,
            5,
        ));
        // Untrusted peer -> excluded.
        peers.upsert(peer_with(
            "UN01",
            "Stranger",
            DeviceType::Phone,
            Some(&untrusted_fp),
            true,
            6,
        ));
        // Trusted phone without cliprecv1 -> excluded.
        let no_cap_id = IdentityManager::ephemeral();
        let no_cap_fp = no_cap_id.key_id_hex();
        trust.add_trusted(
            &no_cap_id.public_certificate().unwrap(),
            &dummy_device("NoCapPhone", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
        peers.upsert(peer_with(
            "NC01",
            "NoCapPhone",
            DeviceType::Phone,
            Some(&no_cap_fp),
            false,
            7,
        ));

        let targets = select_clipboard_targets(&peers, &trust);
        assert_eq!(targets.len(), 2);
        let fps: Vec<&str> = targets.iter().map(|t| t.fingerprint.as_str()).collect();
        assert!(fps.contains(&phone_fp.as_str()));
        assert!(fps.contains(&mac_fp.as_str()));
        assert_eq!(targets[0].display_name, "A-Pixel");
        assert_eq!(targets[1].display_name, "MacBook");
    }

    #[test]
    fn queue_coalesces_latest_text_while_active() {
        let mut state = SyncQueueState::default();
        state.active.insert("fp1".into());
        state.queued.insert("fp1".into(), "first".into());
        state.queued.insert("fp1".into(), "latest".into());
        assert_eq!(state.queued.get("fp1").map(String::as_str), Some("latest"));
    }
}
