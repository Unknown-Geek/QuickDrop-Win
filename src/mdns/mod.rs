//! Quick Share LAN discovery over mDNS.
//!
//! Mirrors `NearbyConnectionManager.swift` from `leonboe1/QuickDrop`:
//!
//! * Service type: `_FC9F5ED42C8A._tcp.local.`
//! * Instance name: URL-safe base64 (no padding) of 10 bytes:
//!   `[0x23, endpoint_id[0..4], 0xFC, 0x9F, 0x5E, 0x00, 0x00]`
//! * TXT records:
//!   - `n`: URL-safe base64 (no padding) of serialized [`crate::endpoint_info::EndpointInfo`]
//!   - `qd_kid`: lowercase hex 6-byte public key fingerprint
//!   - `qd_caps`: comma-separated capabilities (`nsync1`, `cliprecv1`)

mod advertise;
mod monitor;
mod registry;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use tokio::sync::mpsc::Sender;

pub use advertise::{
    build_txt_properties, decode_instance_name, default_capabilities, encode_instance_name,
    load_or_create_endpoint_id, load_preferred_port, local_hostname, parse_peer_info,
    prettify_hostname, reverse_lookup_ipv4_name, sanitize_dns_label, save_preferred_port,
    service_instance_label, MdnsConfig, CAP_CLIPBOARD_RECEIVE, CAP_NOTIFICATION_SYNC,
    TXT_ENDPOINT_INFO, TXT_QUICKDROP_CAPS, TXT_QUICKDROP_KEY_FINGERPRINT,
};
pub use monitor::{
    active_local_interfaces, interface_snapshots_differ, reload_retry_delay, InterfaceLinkStatus,
    LocalInterfaceAddress, LocalInterfaceAddressKind, LocalInterfaceSnapshot, ReloadDecision,
    ReloadGuard, ReloadReason, MONITOR_POLL_INTERVAL, NETWORK_DEBOUNCE, NETWORK_DEBOUNCE_MAX_WAIT,
    RELOAD_MIN_INTERVAL, RELOAD_RETRY_BASE, RELOAD_RETRY_MAX,
};
pub use registry::{ordered_candidate_addrs, PeerDevice, PeerEvent, PeerRegistry};

use advertise::register_service;
#[cfg(windows)]
use monitor::MonitorInit;
use monitor::MonitorSignal;
#[cfg(windows)]
use monitor::{run_win32_network_power_monitor, spawn_reload_worker};

/// Google Quick Share mDNS service type.
pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

/// Fallback display name when a peer omits its name or sends invalid data.
pub const UNNAMED_PEER_FALLBACK: &str = "AndroidDevice";

/// Initial peer-event generation emitted by [`start_mdns`] or [`browse_peers`].
/// Each successful reload increments it.
pub const INITIAL_GENERATION: u64 = 1;

struct MdnsRuntime {
    daemon: Option<ServiceDaemon>,
    own_fullname: Option<String>,
    config: Option<MdnsConfig>,
    generation: u64,
    stopped: bool,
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

/// Builds a new daemon, registers the service, and starts browsing before
/// swapping it into the runtime. If any step fails the existing daemon stays
/// active and the error is returned so the reload worker can retry with
/// backoff. Only emits `PeerEvent::Cleared` after the swap succeeds.
fn reload_mdns(
    runtime: &Arc<Mutex<MdnsRuntime>>,
    reason: ReloadReason,
    peer_tx: &Sender<PeerEvent>,
) -> Result<()> {
    let config = {
        let Ok(rt) = runtime.lock() else {
            anyhow::bail!("mDNS runtime lock poisoned");
        };
        if rt.stopped {
            anyhow::bail!("mDNS runtime stopped");
        }
        rt.config
            .clone()
            .ok_or_else(|| anyhow::anyhow!("mDNS runtime has no service config"))?
    };

    tracing::info!(
        "reloading mDNS advertisement and browse ({})",
        reason.label()
    );

    let new_daemon =
        ServiceDaemon::new().map_err(|e| anyhow::anyhow!("failed to create mDNS daemon: {e}"))?;
    let new_fullname = match register_service(&new_daemon, &config) {
        Ok(fullname) => fullname,
        Err(e) => {
            shutdown_daemon(new_daemon, None);
            return Err(e);
        }
    };
    let receiver = match new_daemon.browse(SERVICE_TYPE) {
        Ok(receiver) => receiver,
        Err(e) => {
            shutdown_daemon(new_daemon, Some(&new_fullname));
            return Err(anyhow::anyhow!("failed to start mDNS browse: {e}"));
        }
    };

    let old = {
        let Ok(mut rt) = runtime.lock() else {
            shutdown_daemon(new_daemon, Some(&new_fullname));
            anyhow::bail!("mDNS runtime lock poisoned");
        };
        if rt.stopped {
            drop(rt);
            shutdown_daemon(new_daemon, Some(&new_fullname));
            anyhow::bail!("mDNS runtime stopped during reload");
        }
        let generation = rt.generation.saturating_add(1);
        rt.generation = generation;
        let old_daemon = rt.daemon.replace(new_daemon);
        let old_fullname = rt.own_fullname.replace(new_fullname.clone());
        (generation, old_daemon, old_fullname)
    };
    let (generation, old_daemon, old_fullname) = old;

    if peer_tx
        .blocking_send(PeerEvent::Cleared { generation })
        .is_err()
    {
        tracing::warn!("peer channel closed during mDNS reload");
    }

    let own_endpoint_id = std::str::from_utf8(&config.endpoint_id)
        .unwrap_or_default()
        .to_string();
    spawn_browser_thread(
        receiver,
        own_endpoint_id,
        Some(new_fullname),
        peer_tx.clone(),
        generation,
    );

    if let Some(daemon) = old_daemon {
        shutdown_daemon(daemon, old_fullname.as_deref());
    }
    Ok(())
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
    receiver: mdns_sd::Receiver<ServiceEvent>,
    own_endpoint_id: String,
    own_fullname: Option<String>,
    peer_tx: Sender<PeerEvent>,
    generation: u64,
) {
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
                    if peer_tx
                        .blocking_send(PeerEvent::Discovered { generation, peer })
                        .is_err()
                    {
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
                        .blocking_send(PeerEvent::Removed {
                            generation,
                            fullname,
                        })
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
}

/// Starts browse-only Quick Share discovery without advertising a local service
/// or spawning the background network/power monitor. Used by short-lived CLI
/// commands (`--send`, `--send-text`, `--pair-with`).
pub fn browse_peers(own_endpoint_id: [u8; 4], peer_tx: Sender<PeerEvent>) -> Result<MdnsHandle> {
    let mdns = ServiceDaemon::new()?;
    let receiver = mdns.browse(SERVICE_TYPE)?;
    let own_id = std::str::from_utf8(&own_endpoint_id)
        .unwrap_or_default()
        .to_string();
    spawn_browser_thread(receiver, own_id, None, peer_tx, INITIAL_GENERATION);
    Ok(MdnsHandle {
        runtime: Arc::new(Mutex::new(MdnsRuntime {
            daemon: Some(mdns),
            own_fullname: None,
            config: None,
            generation: INITIAL_GENERATION,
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

/// Starts advertising and browsing for Quick Share peers.
///
/// The returned [`MdnsHandle`] must be kept alive for as long as discovery
/// should run. On Windows, a lightweight event-driven network-change and
/// sleep/wake monitor automatically re-registers the local service when the
/// active local interface snapshot changes or the system resumes from sleep.
/// If Win32 interface notifications cannot be registered, the reload worker
/// polls the local interface snapshot periodically.
pub fn start_mdns(config: &MdnsConfig, peer_tx: Sender<PeerEvent>) -> Result<MdnsHandle> {
    let mdns = ServiceDaemon::new()?;
    let own_fullname = match register_service(&mdns, config) {
        Ok(fullname) => fullname,
        Err(e) => {
            shutdown_daemon(mdns, None);
            return Err(e);
        }
    };
    let receiver = match mdns.browse(SERVICE_TYPE) {
        Ok(receiver) => receiver,
        Err(e) => {
            shutdown_daemon(mdns, Some(&own_fullname));
            return Err(e.into());
        }
    };
    let own_endpoint_id = std::str::from_utf8(&config.endpoint_id)
        .unwrap_or_default()
        .to_string();
    spawn_browser_thread(
        receiver,
        own_endpoint_id,
        Some(own_fullname.clone()),
        peer_tx.clone(),
        INITIAL_GENERATION,
    );
    let runtime = Arc::new(Mutex::new(MdnsRuntime {
        daemon: Some(mdns),
        own_fullname: Some(own_fullname),
        config: Some(config.clone()),
        generation: INITIAL_GENERATION,
        stopped: false,
    }));

    #[cfg(windows)]
    let (monitor_tx, monitor_stop, monitor_hwnd, monitor_threads) = {
        let initial_interfaces = active_local_interfaces();
        let (tx, rx) = std::sync::mpsc::channel();
        let (init_tx, init_rx) = std::sync::mpsc::channel();
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hwnd_slot = Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let monitor_thread = run_win32_network_power_monitor(
            tx.clone(),
            stop_flag.clone(),
            hwnd_slot.clone(),
            init_tx,
        );
        let event_driven = match init_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(MonitorInit::Ready { event_driven }) => event_driven,
            Ok(MonitorInit::Failed) => false,
            Err(e) => {
                tracing::warn!(
                    "network/power monitor init handshake failed ({e}); falling back to interface polling"
                );
                false
            }
        };
        if !event_driven {
            tracing::warn!(
                "Win32 interface notifications unavailable; polling local interface snapshot every {}s",
                MONITOR_POLL_INTERVAL.as_secs()
            );
        }
        let reload_thread = spawn_reload_worker(
            runtime.clone(),
            peer_tx,
            rx,
            initial_interfaces,
            !event_driven,
        );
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
    use super::monitor::PendingReload;
    use super::registry::{candidate_addrs_with_scopes, select_preferred_address};
    use super::*;
    use crate::crypto::{url_safe_base64_decode, url_safe_base64_encode};
    use crate::endpoint_info::EndpointInfo;
    use crate::model::{DeviceType, RemoteDeviceInfo};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
    use std::time::Instant;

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
        // Extra trailing bytes must also be rejected (exact 10-byte payload).
        let too_long =
            url_safe_base64_encode(&[0x23, b'A', b'B', b'C', b'D', 0xFC, 0x9F, 0x5E, 0, 0, 0]);
        assert!(decode_instance_name(&too_long).is_none());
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

    fn snapshot_v4(ip: Ipv4Addr) -> LocalInterfaceSnapshot {
        [LocalInterfaceAddress {
            interface_name: "Ethernet".into(),
            interface_index: Some(12),
            link_status: Some(InterfaceLinkStatus::Up),
            address: LocalInterfaceAddressKind::V4 {
                ip,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                prefix_len: 24,
            },
        }]
        .into_iter()
        .collect()
    }

    #[test]
    fn interface_snapshots_differ_detects_address_netmask_prefix_interface_and_link_changes() {
        let a = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
        let same = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
        let mut added = a.clone();
        added.extend(snapshot_v4(Ipv4Addr::new(100, 64, 0, 1)));
        let replaced = snapshot_v4(Ipv4Addr::new(10, 0, 0, 5));

        assert!(!interface_snapshots_differ(&a, &same));
        assert!(interface_snapshots_differ(&a, &added));
        assert!(interface_snapshots_differ(&a, &replaced));

        // Netmask/prefix change on the same address must trigger a reload.
        let changed_mask: LocalInterfaceSnapshot = [LocalInterfaceAddress {
            interface_name: "Ethernet".into(),
            interface_index: Some(12),
            link_status: Some(InterfaceLinkStatus::Up),
            address: LocalInterfaceAddressKind::V4 {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                netmask: Ipv4Addr::new(255, 255, 0, 0),
                prefix_len: 16,
            },
        }]
        .into_iter()
        .collect();
        assert!(interface_snapshots_differ(&a, &changed_mask));

        // Interface name/index or link status change must trigger a reload.
        let renamed: LocalInterfaceSnapshot = [LocalInterfaceAddress {
            interface_name: "Wi-Fi 2".into(),
            interface_index: Some(13),
            link_status: Some(InterfaceLinkStatus::Up),
            address: LocalInterfaceAddressKind::V4 {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                prefix_len: 24,
            },
        }]
        .into_iter()
        .collect();
        assert!(interface_snapshots_differ(&a, &renamed));
        let link_down: LocalInterfaceSnapshot = [LocalInterfaceAddress {
            interface_name: "Ethernet".into(),
            interface_index: Some(12),
            link_status: Some(InterfaceLinkStatus::Down),
            address: LocalInterfaceAddressKind::V4 {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                prefix_len: 24,
            },
        }]
        .into_iter()
        .collect();
        assert!(interface_snapshots_differ(&a, &link_down));

        // IPv6-only changes are part of the snapshot too.
        let mut with_v6 = a.clone();
        with_v6.insert(LocalInterfaceAddress {
            interface_name: "Ethernet".into(),
            interface_index: Some(12),
            link_status: Some(InterfaceLinkStatus::Up),
            address: LocalInterfaceAddressKind::V6 {
                ip: "fe80::1".parse().unwrap(),
                prefix_len: 64,
            },
        });
        assert!(interface_snapshots_differ(&a, &with_v6));
        assert!(!interface_snapshots_differ(&with_v6, &with_v6.clone()));
    }

    #[test]
    fn reload_guard_skips_unchanged_interfaces_and_rate_limits() {
        let ip1 = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
        let ip2 = snapshot_v4(Ipv4Addr::new(10, 0, 0, 5));
        let ip3 = snapshot_v4(Ipv4Addr::new(192, 168, 43, 2));
        let t0 = Instant::now();

        let mut guard = ReloadGuard::new(ip1.clone(), Duration::from_secs(3));

        // Same interface snapshot -> skipped without setting last_reload.
        assert_eq!(
            guard.evaluate(ReloadReason::NetworkChange, ip1.clone(), t0),
            ReloadDecision::SkipUnchanged
        );

        // Changed snapshot -> reloads immediately.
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

        // Retry evaluation bypasses unchanged and rate-limit checks.
        assert_eq!(
            guard.evaluate_retry(ip3.clone(), t0 + Duration::from_secs(3)),
            ReloadDecision::ReloadNow
        );
        assert_eq!(
            guard.evaluate_retry(ip3.clone(), t0 + Duration::from_millis(3050)),
            ReloadDecision::ReloadNow
        );
    }

    #[test]
    fn reload_guard_allows_system_resume_even_with_same_interfaces() {
        let ip1 = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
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
    fn reload_retry_delay_uses_capped_exponential_backoff() {
        assert_eq!(reload_retry_delay(1), Duration::from_secs(2));
        assert_eq!(reload_retry_delay(2), Duration::from_secs(4));
        assert_eq!(reload_retry_delay(3), Duration::from_secs(8));
        assert_eq!(reload_retry_delay(4), Duration::from_secs(16));
        assert_eq!(reload_retry_delay(5), Duration::from_secs(32));
        assert_eq!(reload_retry_delay(6), Duration::from_secs(60));
        assert_eq!(reload_retry_delay(100), Duration::from_secs(60));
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

        // Failed reload retries hold their backoff deadline across new events.
        let retry = PendingReload::retry(ReloadReason::NetworkChange, t0, Duration::from_secs(4));
        assert!(retry.retry_failed);
        assert_eq!(retry.due_at, t0 + Duration::from_secs(4));
        let (retry_merged, is_new) = PendingReload::schedule(
            Some(retry),
            ReloadReason::NetworkChange,
            t0 + Duration::from_secs(1),
            debounce,
            max_wait,
        );
        assert!(!is_new);
        assert!(retry_merged.retry_failed);
        assert_eq!(retry_merged.due_at, t0 + Duration::from_secs(4));
    }
}
