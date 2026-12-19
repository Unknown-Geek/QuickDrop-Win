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
/// When `include_computers` is `true` (default in `settings.json`),
/// `DeviceType::Computer` peers are included for Windows ↔ macOS clipboard
/// sync; when `false`, `DeviceType::Computer` is excluded to match macOS
/// `ClipboardSyncCoordinator.swift:231`.
pub fn select_clipboard_targets(
    peers: &PeerRegistry,
    trust_store: &TrustStore,
    include_computers: bool,
) -> Vec<ClipboardSyncTarget> {
    let mut candidates: Vec<ClipboardSyncTarget> = Vec::new();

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
        if !include_computers && peer.info.device_type == DeviceType::Computer {
            continue;
        }
        candidates.push(ClipboardSyncTarget {
            endpoint_id: peer.endpoint_id.clone(),
            display_name: peer.info.display_name().to_string(),
            addr: peer.addr,
            fingerprint: fingerprint.to_string(),
        });
    }

    // Sort before deduplicating so repeated fingerprints deterministically pick
    // the first entry by display name (and endpoint ID as tie-breaker).
    candidates.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
    });

    let mut seen_fingerprints = HashSet::new();
    candidates.retain(|target| seen_fingerprints.insert(target.fingerprint.clone()));
    candidates
}

/// Selects trusted `DeviceType::Computer` peers eligible to receive relayed
/// clipboard updates from a phone or tablet (excluding `exclude_fingerprint`).
pub fn select_computer_clipboard_relay_targets(
    peers: &PeerRegistry,
    trust_store: &TrustStore,
    exclude_fingerprint: Option<&str>,
) -> Vec<ClipboardSyncTarget> {
    let mut candidates: Vec<ClipboardSyncTarget> = Vec::new();
    let excluded = exclude_fingerprint.map(|s| s.trim().to_ascii_lowercase());
    for peer in peers.values() {
        if peer.endpoint_id.is_empty() || peer.info.device_type != DeviceType::Computer {
            continue;
        }
        let Some(fingerprint) = peer.info.key_fingerprint.as_deref() else {
            continue;
        };
        if excluded.as_deref() == Some(fingerprint) {
            continue;
        }
        if trust_store.find_trusted_key_hex(fingerprint).is_none()
            || !trust_store.has_use_case_grant(PairingUseCase::ClipboardSync, Some(fingerprint))
            || !peer.info.supports_clipboard_receive
        {
            continue;
        }
        candidates.push(ClipboardSyncTarget {
            endpoint_id: peer.endpoint_id.clone(),
            display_name: peer.info.display_name().to_string(),
            addr: peer.addr,
            fingerprint: fingerprint.to_string(),
        });
    }
    candidates.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
    });
    let mut seen = HashSet::new();
    candidates.retain(|target| seen.insert(target.fingerprint.clone()));
    candidates
}

/// Selects trusted `DeviceType::Computer` peers eligible to receive relayed
/// mirrored notifications from a phone or tablet (excluding `exclude_fingerprint`).
pub fn select_computer_notification_relay_targets(
    peers: &PeerRegistry,
    trust_store: &TrustStore,
    exclude_fingerprint: Option<&str>,
) -> Vec<ClipboardSyncTarget> {
    let mut candidates: Vec<ClipboardSyncTarget> = Vec::new();
    let excluded = exclude_fingerprint.map(|s| s.trim().to_ascii_lowercase());
    for peer in peers.values() {
        if peer.endpoint_id.is_empty() || peer.info.device_type != DeviceType::Computer {
            continue;
        }
        let Some(fingerprint) = peer.info.key_fingerprint.as_deref() else {
            continue;
        };
        if excluded.as_deref() == Some(fingerprint) {
            continue;
        }
        if trust_store.find_trusted_key_hex(fingerprint).is_none()
            || !peer.info.supports_notification_sync
        {
            continue;
        }
        candidates.push(ClipboardSyncTarget {
            endpoint_id: peer.endpoint_id.clone(),
            display_name: peer.info.display_name().to_string(),
            addr: peer.addr,
            fingerprint: fingerprint.to_string(),
        });
    }
    candidates.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
    });
    let mut seen = HashSet::new();
    candidates.retain(|target| seen.insert(target.fingerprint.clone()));
    candidates
}

#[derive(Default)]
struct SyncQueueState {
    active: HashSet<String>,
    queued: HashMap<String, String>,
}

/// Configuration passed to [`ClipboardSyncCoordinator::new`].
pub struct ClipboardSyncConfig {
    pub enabled: Arc<AtomicBool>,
    pub include_computers: Arc<AtomicBool>,
    pub relay_to_computers: Arc<AtomicBool>,
    pub peers: Arc<RwLock<PeerRegistry>>,
    pub trust_store: Arc<TrustStore>,
    pub identity: Arc<IdentityManager>,
    pub local_endpoint_id: [u8; 4],
    pub local_hostname: String,
    pub local_device_type: DeviceType,
}

/// Coordinates non-overlapping outbound clipboard transfers per peer
/// fingerprint with latest-value coalescing.
#[derive(Clone)]
pub struct ClipboardSyncCoordinator {
    enabled: Arc<AtomicBool>,
    include_computers: Arc<AtomicBool>,
    relay_to_computers: Arc<AtomicBool>,
    state: Arc<Mutex<SyncQueueState>>,
    peers: Arc<RwLock<PeerRegistry>>,
    trust_store: Arc<TrustStore>,
    identity: Arc<IdentityManager>,
    local_endpoint_id: [u8; 4],
    local_hostname: String,
    local_device_type: DeviceType,
}

impl ClipboardSyncCoordinator {
    pub fn new(config: ClipboardSyncConfig) -> Self {
        Self {
            enabled: config.enabled,
            include_computers: config.include_computers,
            relay_to_computers: config.relay_to_computers,
            state: Arc::new(Mutex::new(SyncQueueState::default())),
            peers: config.peers,
            trust_store: config.trust_store,
            identity: config.identity,
            local_endpoint_id: config.local_endpoint_id,
            local_hostname: config.local_hostname,
            local_device_type: config.local_device_type,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Relays an incoming phone/tablet `REMOTE_COPY` clipboard update to
    /// trusted `DeviceType::Computer` peers when `relay_to_computers` is enabled.
    pub async fn relay_remote_clipboard_to_computers(
        &self,
        text: String,
        sender_device_type: DeviceType,
        sender_fingerprint: Option<&str>,
    ) {
        if !self.is_enabled()
            || !self.relay_to_computers.load(Ordering::Relaxed)
            || sender_device_type == DeviceType::Computer
            || text.is_empty()
        {
            return;
        }
        let targets = {
            let peers = self.peers.read().await;
            select_computer_clipboard_relay_targets(&peers, &self.trust_store, sender_fingerprint)
        };
        if targets.is_empty() {
            return;
        }
        tracing::info!(
            "relaying clipboard text ({} bytes) to {} trusted computer(s)",
            text.len(),
            targets.len()
        );
        for target in targets {
            self.start_or_queue(target, text.clone());
        }
    }

    /// Relays an incoming phone/tablet mirrored notification to trusted
    /// `DeviceType::Computer` peers advertising `nsync1` when `relay_to_computers`
    /// is enabled.
    pub async fn relay_remote_notification_to_computers(
        &self,
        metadata: crate::proto::nearby_sharing::MirroredNotificationMetadata,
        sender_device_type: DeviceType,
        sender_fingerprint: Option<&str>,
    ) {
        if !self.relay_to_computers.load(Ordering::Relaxed)
            || sender_device_type == DeviceType::Computer
        {
            return;
        }
        let targets = {
            let peers = self.peers.read().await;
            select_computer_notification_relay_targets(
                &peers,
                &self.trust_store,
                sender_fingerprint,
            )
        };
        if targets.is_empty() {
            return;
        }
        tracing::info!(
            "relaying mirrored notification to {} trusted computer(s)",
            targets.len()
        );
        for target in targets {
            let coordinator = self.clone();
            let meta = metadata.clone();
            tokio::spawn(async move {
                let endpoint_info = crate::endpoint_info::EndpointInfo::new(
                    &coordinator.local_hostname,
                    coordinator.local_device_type,
                );
                let result = tokio::time::timeout(
                    CLIPBOARD_TRANSFER_TIMEOUT,
                    protocol::send_notification_relay(
                        target.addr,
                        &coordinator.local_endpoint_id,
                        &endpoint_info,
                        &coordinator.identity,
                        &coordinator.trust_store,
                        &target.fingerprint,
                        &meta,
                    ),
                )
                .await;
                match result {
                    Ok(Ok(())) => {
                        tracing::info!("relayed notification to {}", target.display_name);
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            "notification relay to {} failed: {e:#}",
                            target.display_name
                        );
                    }
                    Err(_) => {
                        tracing::warn!("notification relay to {} timed out", target.display_name);
                    }
                }
            });
        }
    }

    /// Dispatches a local clipboard change to all currently eligible trusted
    /// clipboard-sync targets, queuing the latest value for any busy target.
    pub async fn on_local_clipboard_change(&self, text: String) {
        if !self.is_enabled() || text.is_empty() {
            return;
        }
        let include_computers = self.include_computers.load(Ordering::Relaxed);
        let targets = {
            let peers = self.peers.read().await;
            select_clipboard_targets(&peers, &self.trust_store, include_computers)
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
                coordinator.local_device_type,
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

        let include_computers = self.include_computers.load(Ordering::Relaxed);
        let refreshed_target = {
            let peers = self.peers.read().await;
            select_clipboard_targets(&peers, &self.trust_store, include_computers)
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
        // Desktop computer -> controlled by `include_computers` (macOS QuickDrop skips computers).
        let mut mac_peer = peer_with(
            "MC01",
            "MacBook",
            DeviceType::Computer,
            Some(&mac_fp),
            true,
            5,
        );
        mac_peer.info.supports_notification_sync = true;
        peers.upsert(mac_peer);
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

        let with_computers = select_clipboard_targets(&peers, &trust, true);
        assert_eq!(with_computers.len(), 2);
        let fps: Vec<&str> = with_computers
            .iter()
            .map(|t| t.fingerprint.as_str())
            .collect();
        assert!(fps.contains(&phone_fp.as_str()));
        assert!(fps.contains(&mac_fp.as_str()));
        assert_eq!(with_computers[0].display_name, "A-Pixel");
        assert_eq!(with_computers[1].display_name, "MacBook");

        let without_computers = select_clipboard_targets(&peers, &trust, false);
        assert_eq!(without_computers.len(), 1);
        assert_eq!(without_computers[0].fingerprint, phone_fp);

        // Relay target helpers select only trusted computers (excluding sender).
        let clip_relay = select_computer_clipboard_relay_targets(&peers, &trust, Some(&phone_fp));
        assert_eq!(clip_relay.len(), 1);
        assert_eq!(clip_relay[0].fingerprint, mac_fp);
        assert!(select_computer_clipboard_relay_targets(&peers, &trust, Some(&mac_fp)).is_empty());

        let notif_relay =
            select_computer_notification_relay_targets(&peers, &trust, Some(&phone_fp));
        assert_eq!(notif_relay.len(), 1);
        assert_eq!(notif_relay[0].fingerprint, mac_fp);
        assert!(
            select_computer_notification_relay_targets(&peers, &trust, Some(&mac_fp)).is_empty()
        );
        // Computer without nsync1 is excluded from notification relay.
        peers.upsert(peer_with(
            "MC01",
            "MacBook",
            DeviceType::Computer,
            Some(&mac_fp),
            true,
            5,
        ));
        assert!(
            select_computer_notification_relay_targets(&peers, &trust, Some(&phone_fp)).is_empty()
        );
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
