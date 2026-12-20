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
    pub addrs: Vec<SocketAddr>,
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
            addrs: peer.all_addrs(),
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

#[derive(Default)]
struct SyncQueueState {
    active: HashSet<String>,
    /// Latest text queued while a transfer for the fingerprint is active.
    queued: HashMap<String, (u64, String)>,
    /// Highest local clipboard sequence number observed per fingerprint.
    latest_seq: HashMap<String, u64>,
    next_seq: u64,
}

impl SyncQueueState {
    /// Allocates a monotonically increasing clipboard-change sequence number.
    fn allocate_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    /// Records a new clipboard change for `fingerprint`. Returns `true` when
    /// the caller should start a transfer immediately; otherwise the text is
    /// queued (or dropped if older than the already-queued text).
    fn record_change(&mut self, fingerprint: &str, seq: u64, text: String) -> Option<String> {
        let previous = self.latest_seq.get(fingerprint).copied().unwrap_or(0);
        if seq < previous {
            return None;
        }
        self.latest_seq.insert(fingerprint.to_string(), seq);
        if self.active.contains(fingerprint) {
            let should_replace = self
                .queued
                .get(fingerprint)
                .is_none_or(|(queued_seq, _)| seq > *queued_seq);
            if should_replace {
                self.queued.insert(fingerprint.to_string(), (seq, text));
            }
            None
        } else {
            self.active.insert(fingerprint.to_string());
            Some(text)
        }
    }

    /// Removes the active marker and returns the queued text only if it is
    /// still the newest change for `fingerprint`.
    fn finish_and_take_latest(&mut self, fingerprint: &str) -> Option<(u64, String)> {
        self.active.remove(fingerprint);
        let queued = self.queued.remove(fingerprint)?;
        let latest = self.latest_seq.get(fingerprint).copied().unwrap_or(0);
        (queued.0 == latest).then_some(queued)
    }

    /// Re-checks that a drained queued change is still the newest one and
    /// atomically reserves the fingerprint before starting its transfer.
    fn claim_queued_transfer(&mut self, fingerprint: &str, seq: u64) -> bool {
        if self.latest_seq.get(fingerprint).copied().unwrap_or(0) > seq {
            return false;
        }
        if self.active.contains(fingerprint) {
            return false;
        }
        self.active.insert(fingerprint.to_string());
        true
    }
}

/// Configuration passed to [`ClipboardSyncCoordinator::new`].
pub struct ClipboardSyncConfig {
    pub enabled: Arc<AtomicBool>,
    pub include_computers: Arc<AtomicBool>,
    pub peers: Arc<RwLock<PeerRegistry>>,
    pub trust_store: Arc<TrustStore>,
    pub identity: Arc<IdentityManager>,
    pub local_endpoint_id: [u8; 4],
    pub local_hostname: String,
}

/// Coordinates non-overlapping outbound clipboard transfers per peer
/// fingerprint with latest-value coalescing.
#[derive(Clone)]
pub struct ClipboardSyncCoordinator {
    enabled: Arc<AtomicBool>,
    include_computers: Arc<AtomicBool>,
    state: Arc<Mutex<SyncQueueState>>,
    peers: Arc<RwLock<PeerRegistry>>,
    trust_store: Arc<TrustStore>,
    identity: Arc<IdentityManager>,
    local_endpoint_id: [u8; 4],
    local_hostname: String,
}

impl ClipboardSyncCoordinator {
    pub fn new(config: ClipboardSyncConfig) -> Self {
        Self {
            enabled: config.enabled,
            include_computers: config.include_computers,
            state: Arc::new(Mutex::new(SyncQueueState::default())),
            peers: config.peers,
            trust_store: config.trust_store,
            identity: config.identity,
            local_endpoint_id: config.local_endpoint_id,
            local_hostname: config.local_hostname,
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
        if let Err(e) = self.trust_store.reload_from_disk() {
            tracing::warn!("failed to reload trust store before clipboard sync: {e}");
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

        let seq = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.allocate_seq()
        };
        tracing::info!(
            "sending clipboard text ({} bytes) to {} trusted device(s)",
            text.len(),
            targets.len()
        );
        for target in targets {
            self.start_or_queue(target, text.clone(), seq);
        }
    }

    fn start_or_queue(&self, target: ClipboardSyncTarget, text: String, seq: u64) {
        let should_start = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let fingerprint = target.fingerprint.clone();
            match state.record_change(&fingerprint, seq, text.clone()) {
                Some(start_text) => Some(start_text),
                None => {
                    tracing::debug!(
                        "queued latest clipboard text for {} (transfer already active)",
                        target.display_name
                    );
                    None
                }
            }
        };
        if let Some(start_text) = should_start {
            self.spawn_transfer(target, start_text, seq);
        }
    }

    fn spawn_transfer(&self, target: ClipboardSyncTarget, text: String, seq: u64) {
        let coordinator = self.clone();
        tokio::spawn(async move {
            let endpoint_info = crate::endpoint_info::EndpointInfo::new(
                &coordinator.local_hostname,
                DeviceType::Computer,
            );
            let result = tokio::time::timeout(
                CLIPBOARD_TRANSFER_TIMEOUT,
                protocol::send_clipboard_sync_any(
                    &target.addrs,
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
                Ok(Ok(working_addr)) => {
                    coordinator
                        .peers
                        .write()
                        .await
                        .promote_working_addr(&target.fingerprint, working_addr);
                    tracing::info!(
                        "clipboard sync to {} finished ({working_addr})",
                        target.display_name
                    );
                }
                Ok(Err(e)) => {
                    tracing::warn!("clipboard sync to {} failed: {e:#}", target.display_name);
                }
                Err(_) => {
                    tracing::warn!("clipboard sync to {} timed out", target.display_name);
                }
            }

            coordinator.finish_and_drain(&target.fingerprint, seq).await;
        });
    }

    async fn finish_and_drain(&self, fingerprint: &str, seq: u64) {
        let queued = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.finish_and_take_latest(fingerprint)
        };
        let Some((queued_seq, text)) = queued else {
            return;
        };
        if queued_seq < seq {
            return;
        }

        let include_computers = self.include_computers.load(Ordering::Relaxed);
        let refreshed_target = {
            let peers = self.peers.read().await;
            select_clipboard_targets(&peers, &self.trust_store, include_computers)
                .into_iter()
                .find(|t| t.fingerprint == fingerprint)
        };
        let Some(target) = refreshed_target else {
            tracing::debug!("dropping queued clipboard text for {fingerprint}: no longer eligible");
            return;
        };
        let claimed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.claim_queued_transfer(fingerprint, queued_seq)
        };
        if claimed {
            tracing::debug!("sending queued clipboard text to {}", target.display_name);
            self.spawn_transfer(target, text, queued_seq);
        } else {
            tracing::debug!("dropping stale queued clipboard text for {fingerprint}");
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
            addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                port,
            )],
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
    }

    #[test]
    fn queue_coalesces_latest_text_while_active() {
        let mut state = SyncQueueState::default();
        let seq1 = state.allocate_seq();
        assert_eq!(
            state.record_change("fp1", seq1, "first".into()),
            Some("first".to_string())
        );
        let seq2 = state.allocate_seq();
        assert_eq!(state.record_change("fp1", seq2, "second".into()), None);
        let seq3 = state.allocate_seq();
        assert_eq!(state.record_change("fp1", seq3, "latest".into()), None);
        let (queued_seq, text) = state.finish_and_take_latest("fp1").unwrap();
        assert_eq!(queued_seq, seq3);
        assert_eq!(text, "latest");
    }

    #[test]
    fn stale_drained_text_cannot_overwrite_newer_local_change() {
        let mut state = SyncQueueState::default();
        let seq1 = state.allocate_seq();
        assert!(state.record_change("fp1", seq1, "one".into()).is_some());
        let seq2 = state.allocate_seq();
        assert!(state.record_change("fp1", seq2, "two".into()).is_none());
        let (queued_seq, _text) = state.finish_and_take_latest("fp1").unwrap();
        assert_eq!(queued_seq, seq2);

        // A newer local copy starts a new transfer before the old task can
        // dispatch its drained queued text.
        let seq3 = state.allocate_seq();
        assert_eq!(
            state.record_change("fp1", seq3, "three".into()),
            Some("three".to_string())
        );
        assert!(!state.claim_queued_transfer("fp1", queued_seq));
        assert!(state.active.contains("fp1"));
    }
}
