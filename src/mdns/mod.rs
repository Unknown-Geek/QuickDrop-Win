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
mod tests;
