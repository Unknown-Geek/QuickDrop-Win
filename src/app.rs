//! Daemon lifecycle, logging initialization, mDNS/clipboard/consent/tray
//! coordination, and inbound TCP accept loop.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock, Semaphore};
use tracing_subscriber::EnvFilter;

use crate::cli::{spawn_cli_consent_prompt, CliOptions};
use crate::model::{DeviceType, PairingUseCase};
use crate::pairing::PairingMode;
use crate::protocol::{ConsentPromptRequest, IncomingEvent, SessionConfig};
use crate::tray::{TrayCommand, TrayConsentInfo, TrayController, TrayState};
use crate::{
    clipboard, clipboard_sync, endpoint_info, identity, mdns, notify, pairing, protocol, qr_window,
    settings, shortcut, storage, transfer, tray, trust, ui_win,
};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum number of concurrently handled inbound connections.
const MAX_INBOUND_CONNECTIONS: usize = 16;

/// Brief delay after a listener accept error to avoid a tight error loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Clone)]
struct LogMakeWriter {
    file: Option<Arc<Mutex<File>>>,
}

struct LogWriter {
    file: Option<Arc<Mutex<File>>>,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(debug_assertions)]
        {
            let _ = io::stdout().write_all(buf);
        }
        if let Some(file) = self.file.as_ref() {
            if let Ok(mut guard) = file.lock() {
                let _ = guard.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(debug_assertions)]
        {
            let _ = io::stdout().flush();
        }
        if let Some(file) = self.file.as_ref() {
            if let Ok(mut guard) = file.lock() {
                let _ = guard.flush();
            }
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogMakeWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter {
            file: self.file.clone(),
        }
    }
}

fn open_log_file() -> Option<Arc<Mutex<File>>> {
    let data_dir = storage::app_data_dir();
    if storage::ensure_dir(&data_dir).is_err() {
        return None;
    }
    let log_path = data_dir.join("quickdrop-win.log");
    if let Ok(meta) = std::fs::metadata(&log_path) {
        if meta.len() > MAX_LOG_BYTES {
            let prev = data_dir.join("quickdrop-win.log.prev");
            let _ = std::fs::rename(&log_path, &prev);
        }
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()
        .map(|file| Arc::new(Mutex::new(file)))
}

/// Configures rolling file logging under `%APPDATA%\QuickDrop\quickdrop-win.log`
/// (and stdout in debug builds).
pub fn init_tracing() {
    let file = open_log_file();
    let writer = LogMakeWriter { file };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("quickdrop_win=debug,info")),
        )
        .with_ansi(cfg!(debug_assertions))
        .with_writer(writer)
        .init();
}

/// Shared state loaded at startup and passed into the daemon loop.
pub struct DaemonContext {
    pub settings: settings::Settings,
    pub settings_path: PathBuf,
    pub identity: Arc<identity::IdentityManager>,
    pub trust_store: Arc<trust::TrustStore>,
    pub endpoint_id: [u8; 4],
    pub hostname: String,
}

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

fn sync_explorer_menu_if_changed(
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

async fn accept_any(
    listener_v4: &TcpListener,
    listener_v6: Option<&TcpListener>,
) -> io::Result<(TcpStream, SocketAddr)> {
    match listener_v6 {
        Some(listener_v6) => tokio::select! {
            res = listener_v4.accept() => res,
            res = listener_v6.accept() => res,
        },
        None => listener_v4.accept().await,
    }
}

/// Registers the Start Menu shortcut and Explorer "Send with QuickDrop"
/// integration (unless disabled during Setup), then runs the daemon either
/// headless or alongside the Windows system tray event loop.
pub fn run_daemon_entrypoint(opts: CliOptions, ctx: DaemonContext) -> Result<()> {
    if let Err(e) = shortcut::ensure_start_menu_shortcut() {
        tracing::warn!("could not register Start Menu shortcut: {e:#}");
    }
    if let Err(e) = shortcut::ensure_explorer_send() {
        tracing::warn!("could not register Explorer Send with QuickDrop menu: {e:#}");
    }

    let clipboard_sync_enabled_initial = ctx.settings.clipboard_sync_enabled;
    let allow_pairing_initial = !matches!(
        opts.pairing_mode
            .unwrap_or(if ctx.settings.allow_pairing_requests {
                PairingMode::Any
            } else {
                PairingMode::Disabled
            }),
        PairingMode::Disabled
    );

    if opts.no_tray || !cfg!(windows) {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_daemon(opts, ctx, None, None));
    }

    let (tray_cmd_tx, tray_cmd_rx) = mpsc::unbounded_channel();
    let initial_state = TrayState {
        port: 0,
        peers: Vec::new(),
        trusted_devices: tray::build_trusted_device_entries(
            &ctx.trust_store.trusted_certificates(),
        ),
        clipboard_sync_enabled: clipboard_sync_enabled_initial,
        allow_pairing_requests: allow_pairing_initial,
        pending_consent: None,
    };

    let mut worker: Option<std::thread::JoinHandle<Result<()>>> = None;
    let tray_result = tray::run_tray_loop(initial_state, tray_cmd_tx, |controller| {
        worker = Some(std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_daemon(opts, ctx, Some(controller), Some(tray_cmd_rx)))
        }));
    });

    if let Some(handle) = worker {
        if let Ok(Err(e)) = handle.join() {
            tracing::error!("daemon exited with error: {e:#}");
            return Err(e);
        }
    }
    tray_result
}

/// Runs the async QuickDrop daemon until Ctrl+C or tray Quit.
pub async fn run_daemon(
    opts: CliOptions,
    ctx: DaemonContext,
    tray: Option<TrayController>,
    mut tray_cmd_rx: Option<mpsc::UnboundedReceiver<TrayCommand>>,
) -> Result<()> {
    let DaemonContext {
        settings,
        settings_path,
        identity,
        trust_store,
        endpoint_id,
        hostname,
    } = ctx;
    let local_endpoint_info = endpoint_info::EndpointInfo::new(&hostname, DeviceType::Computer);
    let save_dir = settings.download_dir.clone();
    tracing::info!(
        "loaded device identity {} (hostname={hostname:?}, trusted_devices={}, downloads={})",
        identity.key_id_hex(),
        trust_store.trusted_certificates().len(),
        save_dir.display()
    );
    tracing::info!(
        "settings: clipboard_sync={} computers={} notification_sync={} auto_accept_trusted={} allow_pairing_requests={}",
        settings.clipboard_sync_enabled,
        settings.clipboard_sync_computers,
        settings.notification_sync_enabled,
        settings.auto_accept_trusted,
        settings.allow_pairing_requests,
    );
    let initial_pairing_mode = opts
        .pairing_mode
        .unwrap_or(if settings.allow_pairing_requests {
            PairingMode::Any
        } else {
            PairingMode::Disabled
        });
    match initial_pairing_mode {
        PairingMode::Disabled => {
            tracing::info!(
                "inbound pairing requests disabled (enable via tray menu or allow_pairing_requests)"
            );
        }
        PairingMode::Any => {
            tracing::info!("inbound pairing requests enabled (any use case)");
        }
        PairingMode::Only(use_case) => {
            tracing::info!(
                "inbound pairing requests enabled ({})",
                use_case.raw_value()
            );
        }
    }
    let pairing_mode_state = Arc::new(Mutex::new(initial_pairing_mode));
    let allow_pairing_state = Arc::new(AtomicBool::new(!matches!(
        initial_pairing_mode,
        PairingMode::Disabled
    )));
    let active_pairing = pairing::ActivePairingGuard::default();
    let active_qr_window: Arc<Mutex<Option<(u64, qr_window::QrWindowHandle)>>> =
        Arc::new(Mutex::new(None));

    let port_path = storage::app_data_dir().join("listen_port.txt");
    let listener = match mdns::load_preferred_port(&port_path) {
        Some(preferred) => {
            match TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, preferred))).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::debug!(
                        "preferred TCP port {preferred} unavailable ({e}); binding ephemeral port"
                    );
                    TcpListener::bind("0.0.0.0:0").await?
                }
            }
        }
        None => TcpListener::bind("0.0.0.0:0").await?,
    };
    let port = listener.local_addr()?.port();
    mdns::save_preferred_port(&port_path, port);
    // mDNS `enable_addr_auto()` advertises both IPv4 and IPv6 addresses, so
    // listen on IPv6 as well on the same port when supported (on Windows,
    // IPV6_V6ONLY defaults to true so the two listeners do not conflict).
    let listener_v6 = match TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await
    {
        Ok(v6) => {
            tracing::info!("QuickDrop Windows daemon listening on IPv4 and IPv6 TCP port {port}");
            Some(v6)
        }
        Err(e) => {
            tracing::info!("QuickDrop Windows daemon listening on IPv4 TCP port {port}");
            tracing::debug!("IPv6 listener unavailable on port {port}: {e}");
            None
        }
    };

    let peers: Arc<RwLock<mdns::PeerRegistry>> = Arc::new(RwLock::new(mdns::PeerRegistry::new()));
    let clipboard_sync_enabled = Arc::new(AtomicBool::new(settings.clipboard_sync_enabled));
    let clipboard_sync_computers = Arc::new(AtomicBool::new(settings.clipboard_sync_computers));
    let notification_sync_enabled = settings.notification_sync_enabled;
    let auto_accept_trusted = settings.auto_accept_trusted;
    let clipboard_manager = clipboard::ClipboardManager::new();
    let notification_dedup = Arc::new(Mutex::new(notify::NotificationDeduplicator::new()));
    let clipboard_sync =
        clipboard_sync::ClipboardSyncCoordinator::new(clipboard_sync::ClipboardSyncConfig {
            enabled: clipboard_sync_enabled.clone(),
            include_computers: clipboard_sync_computers,
            peers: peers.clone(),
            trust_store: trust_store.clone(),
            identity: identity.clone(),
            local_endpoint_id: endpoint_id,
            local_hostname: hostname.clone(),
        });

    if let Some(tray) = tray.as_ref() {
        let allow_pairing_initial = allow_pairing_state.load(Ordering::Relaxed);
        let trusted_initial =
            tray::build_trusted_device_entries(&trust_store.trusted_certificates());
        tray.update(|state| {
            state.port = port;
            state.trusted_devices = trusted_initial;
            state.clipboard_sync_enabled = settings.clipboard_sync_enabled;
            state.allow_pairing_requests = allow_pairing_initial;
        });

        let trust_watch = trust_store.clone();
        let mut trust_rx = trust_store.subscribe();
        let tray_trust = tray.clone();
        tokio::spawn(async move {
            while let Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) =
                trust_rx.recv().await
            {
                let entries =
                    tray::build_trusted_device_entries(&trust_watch.trusted_certificates());
                tray_trust.update(|state| state.trusted_devices = entries);
            }
        });
    }

    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let (clipboard_tx, mut clipboard_rx) = mpsc::channel::<String>(32);
    let (consent_tx, mut consent_rx) = mpsc::unbounded_channel::<ConsentPromptRequest>();

    let mdns_config = mdns::MdnsConfig {
        endpoint_id,
        hostname: hostname.clone(),
        endpoint_info: local_endpoint_info.clone(),
        key_fingerprint: identity.key_id_hex(),
        capabilities: mdns::default_capabilities(),
        port,
    };
    let mdns = mdns::start_mdns(&mdns_config, peer_tx)?;

    clipboard_manager.spawn_watcher(clipboard_tx);

    // Track discovered peers and prune offline entries on ServiceRemoved.
    let peers_writer = peers.clone();
    let tray_peers = tray.clone();
    let explorer_peers_state: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let explorer_peers_writer = explorer_peers_state.clone();
    tokio::spawn(async move {
        let mut attempted_lookups: std::collections::HashSet<(String, String, Ipv4Addr)> =
            std::collections::HashSet::new();
        let cached_hostnames: Arc<Mutex<std::collections::HashMap<Ipv4Addr, String>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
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
                    let mut guard = peers_writer.write().await;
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
                    if let Some(tray) = tray_peers.as_ref() {
                        tray.update(|state| state.peers = snapshot);
                    }
                    sync_explorer_menu_if_changed(&explorer_peers_writer, explorer_snapshot);

                    if let Some((id, fullname, ipv4)) = lookup_target {
                        let already_cached = cached_hostnames
                            .lock()
                            .map(|map| map.contains_key(&ipv4))
                            .unwrap_or(false);
                        if !already_cached
                            && attempted_lookups.insert((id.clone(), fullname.clone(), ipv4))
                        {
                            let peers_lookup = peers_writer.clone();
                            let tray_lookup = tray_peers.clone();
                            let explorer_lookup = explorer_peers_writer.clone();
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
                    let mut guard = peers_writer.write().await;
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
                        if let Some(tray) = tray_peers.as_ref() {
                            tray.update(|state| state.peers = snapshot);
                        }
                        sync_explorer_menu_if_changed(&explorer_peers_writer, explorer_snapshot);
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
                    let mut guard = peers_writer.write().await;
                    if !guard.is_empty() {
                        tracing::info!(
                            "clearing {} stale peer(s) after network/power change",
                            guard.len()
                        );
                        guard.clear_peers();
                        drop(guard);
                        if let Some(tray) = tray_peers.as_ref() {
                            tray.update(|state| state.peers.clear());
                        }
                        sync_explorer_menu_if_changed(&explorer_peers_writer, Vec::new());
                    }
                }
            }
        }
    });

    // Forward local clipboard changes to eligible trusted clipboard-sync peers.
    tokio::spawn(async move {
        while let Some(text) = clipboard_rx.recv().await {
            clipboard_sync.on_local_clipboard_change(text).await;
        }
    });

    // Handle consent requests (native foreground Win32 dialog in tray mode; stdin in CLI mode).
    let tray_consent = tray.clone();
    tokio::spawn(async move {
        while let Some(req) = consent_rx.recv().await {
            if let Some(tray) = tray_consent.as_ref() {
                tracing::info!(
                    "showing approval dialog for {}: {}",
                    req.device_name,
                    req.description
                );
                let info = TrayConsentInfo {
                    device_name: req.device_name.clone(),
                    pin_code: req.pin_code.clone(),
                    description: req.description.clone(),
                };
                tray.update(|state| state.pending_consent = Some(info));
                let tray_after = tray.clone();
                let dialog_req = ui_win::ConsentDialogRequest {
                    device_name: req.device_name,
                    pin_code: req.pin_code,
                    description: req.description,
                    allows_trust: req.allows_trust,
                };
                let response_tx = req.response_tx;
                std::thread::spawn(move || {
                    let decision = ui_win::show_consent_dialog(dialog_req);
                    tray_after.update(|state| state.pending_consent = None);
                    let _ = response_tx.send(decision);
                });
            } else {
                spawn_cli_consent_prompt(req);
            }
        }
    });

    // Handle menu actions emitted by the Windows tray thread.
    let (quit_tx, mut quit_rx) = mpsc::channel::<()>(1);
    if let Some(mut rx) = tray_cmd_rx.take() {
        let tray_handle = tray.clone();
        let peers_cmd = peers.clone();
        let clip_enabled = clipboard_sync_enabled.clone();
        let allow_pairing_cmd = allow_pairing_state.clone();
        let pairing_mode_cmd = pairing_mode_state.clone();
        let active_pairing_cmd = active_pairing.clone();
        let active_qr_cmd = active_qr_window.clone();
        let identity_cmd = identity.clone();
        let trust_cmd = trust_store.clone();
        let ep_info_cmd = local_endpoint_info.clone();
        let save_dir_cmd = save_dir.clone();
        let mut settings_cmd = settings.clone();
        let settings_path_cmd = settings_path.clone();
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    TrayCommand::ToggleAllowPairingRequests => {
                        let next = !allow_pairing_cmd.load(Ordering::Relaxed);
                        allow_pairing_cmd.store(next, Ordering::Relaxed);
                        if let Ok(mut mode) = pairing_mode_cmd.lock() {
                            *mode = if next {
                                PairingMode::Any
                            } else {
                                PairingMode::Disabled
                            };
                        }
                        settings_cmd.allow_pairing_requests = next;
                        if let Err(e) = settings_cmd.save(&settings_path_cmd) {
                            tracing::warn!(
                                "failed to save settings to {}: {e}",
                                settings_path_cmd.display()
                            );
                        }
                        if !next {
                            if let Some((session_id, handle)) =
                                active_qr_cmd.lock().ok().and_then(|mut g| g.take())
                            {
                                active_pairing_cmd.cancel(session_id, &trust_cmd);
                                handle.close();
                            }
                        }
                        tracing::info!(
                            "inbound pairing requests {}",
                            if next { "enabled" } else { "disabled" }
                        );
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.allow_pairing_requests = next);
                        }
                    }
                    TrayCommand::ToggleClipboardSync => {
                        let next = !clip_enabled.load(Ordering::Relaxed);
                        clip_enabled.store(next, Ordering::Relaxed);
                        settings_cmd.clipboard_sync_enabled = next;
                        if let Err(e) = settings_cmd.save(&settings_path_cmd) {
                            tracing::warn!(
                                "failed to save settings to {}: {e}",
                                settings_path_cmd.display()
                            );
                        }
                        tracing::info!(
                            "clipboard sync {}",
                            if next { "enabled" } else { "paused" }
                        );
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.clipboard_sync_enabled = next);
                        }
                    }
                    TrayCommand::ForgetDevice { fingerprint } => {
                        trust_cmd.remove_trusted(&fingerprint);
                        tracing::info!("removed trusted device {fingerprint}");
                        let entries =
                            tray::build_trusted_device_entries(&trust_cmd.trusted_certificates());
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.trusted_devices = entries);
                        }
                    }
                    TrayCommand::SendFile {
                        endpoint_id: target_id,
                        path,
                    } => {
                        let peer_opt = peers_cmd.read().await.get(&target_id).cloned();
                        let Some(peer) = peer_opt else {
                            notify::try_show_status_notification(
                                "QuickDrop send failed",
                                "Device is no longer nearby",
                                "",
                            );
                            continue;
                        };
                        let id_send = identity_cmd.clone();
                        let trust_send = trust_cmd.clone();
                        let ep_send = ep_info_cmd.clone();
                        let peers_send = peers_cmd.clone();
                        tokio::spawn(async move {
                            let name = peer.info.display_name().to_string();
                            match protocol::send_files_any(
                                &peer.all_addrs(),
                                &endpoint_id,
                                &ep_send,
                                &id_send,
                                &trust_send,
                                std::slice::from_ref(&path),
                            )
                            .await
                            {
                                Ok((_, working_addr)) => {
                                    if let Some(fp) = peer.info.key_fingerprint.as_deref() {
                                        peers_send
                                            .write()
                                            .await
                                            .promote_working_addr(fp, working_addr);
                                    }
                                    tracing::info!(
                                        "sent {} to {name} ({working_addr})",
                                        path.display()
                                    );
                                    notify::try_show_status_notification(
                                        "File sent",
                                        &format!("Sent to {name}"),
                                        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!("failed to send file to {name}: {e:#}");
                                    notify::try_show_status_notification(
                                        "QuickDrop send failed",
                                        &format!("Could not send to {name}"),
                                        &e.to_string(),
                                    );
                                }
                            }
                        });
                    }
                    TrayCommand::OpenDownloads => {
                        let _ = std::fs::create_dir_all(&save_dir_cmd);
                        if let Err(e) = transfer::open_with_shell(&save_dir_cmd.to_string_lossy()) {
                            tracing::warn!("failed to open downloads folder: {e}");
                        }
                    }
                    TrayCommand::Quit => {
                        let _ = quit_tx.send(()).await;
                        break;
                    }
                }
            }
        });
    }

    tracing::info!("ready — press Ctrl+C or use tray Quit to stop");
    let inbound_connections = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    loop {
        tokio::select! {
            accepted = accept_any(&listener, listener_v6.as_ref()) => {
                let (stream, remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!("inbound accept failed: {e}");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                let Ok(permit) = inbound_connections.clone().try_acquire_owned() else {
                    tracing::warn!(
                        "rejecting inbound connection from {remote}: {MAX_INBOUND_CONNECTIONS} active connection limit reached"
                    );
                    drop(stream);
                    continue;
                };
                // Disable Nagle's algorithm so small sequential handshake and
                // payload frames do not stall on delayed ACKs.
                let _ = stream.set_nodelay(true);
                tracing::info!("inbound connection from {remote}");
                let clipboard_manager = clipboard_manager.clone();
                let identity = identity.clone();
                let trust_store = trust_store.clone();
                let notification_dedup = notification_dedup.clone();
                let save_dir = save_dir.clone();
                let current_pairing_mode = pairing_mode_state
                    .lock()
                    .map(|g| *g)
                    .unwrap_or(PairingMode::Disabled);
                let active_pairing_conn = active_pairing.clone();
                let active_qr_conn = active_qr_window.clone();
                let trust_for_qr = trust_store.clone();
                let use_gui_qr = tray.is_some() && cfg!(windows);
                let session_cfg = SessionConfig {
                    pairing_mode: current_pairing_mode,
                    active_pairing: active_pairing_conn.clone(),
                    clipboard_sync_enabled: clipboard_sync_enabled.load(Ordering::Relaxed),
                    notification_sync_enabled,
                    auto_accept_trusted,
                    save_dir: save_dir.clone(),
                    consent_tx: consent_tx.clone(),
                };
                let peers_for_conn = peers.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let (outcome, auth_fp) = match protocol::handle_connection_tracked(stream, identity, trust_store, session_cfg).await {
                        Ok(res) => res,
                        Err(e) => {
                            tracing::error!("connection error: {e:#}");
                            return;
                        }
                    };
                    if let Some(fp) = auth_fp {
                        peers_for_conn
                            .write()
                            .await
                            .record_observed_addr(&fp, remote);
                    }
                    match outcome {
                        Some(IncomingEvent::ClipboardText { text, sender_name }) => {
                            tracing::info!(
                                "incoming clipboard/text from {sender_name} ({} bytes)",
                                text.len()
                            );
                            if let Err(e) = clipboard_manager.apply_remote_text(&text) {
                                tracing::warn!("failed to apply remote clipboard text: {e:#}");
                            } else {
                                notify::try_show_clipboard_notification(&text, Some(&sender_name));
                            }
                        }
                        Some(IncomingEvent::Url { url, sender_name }) => {
                            tracing::info!(
                                "incoming URL from {sender_name} ({} bytes)",
                                url.len()
                            );
                            if transfer::is_safe_url(&url) {
                                if transfer::open_with_shell(&url).is_err() {
                                    tracing::warn!("failed to open received URL from {sender_name}");
                                }
                                notify::try_show_status_notification(
                                    "Link received",
                                    &format!("From {sender_name}"),
                                    &url,
                                );
                            } else {
                                tracing::warn!(
                                    "blocked unsafe URL scheme from {sender_name} ({} bytes)",
                                    url.len()
                                );
                            }
                        }
                        Some(IncomingEvent::WifiCredentials { ssid, password, sender_name }) => {
                            tracing::info!("incoming Wi-Fi credentials from {sender_name}");
                            if !password.is_empty() {
                                if let Err(e) = clipboard_manager.apply_remote_text(&password) {
                                    tracing::warn!("failed to copy Wi-Fi password: {e:#}");
                                }
                            }
                            notify::try_show_status_notification(
                                "Wi-Fi password copied",
                                &format!("{ssid} · {sender_name}"),
                                "Password copied to clipboard",
                            );
                        }
                        Some(IncomingEvent::Notification { metadata, sender_name }) => {
                            let formatted =
                                notify::format_mirrored_notification(&metadata, Some(&sender_name));
                            let should_show = notification_dedup
                                .lock()
                                .map(|mut dedup| dedup.should_present(&formatted))
                                .unwrap_or(true);
                            if should_show {
                                tracing::info!(
                                    "incoming notification ({}): {} — {}",
                                    formatted.identifier,
                                    formatted.subtitle,
                                    formatted.title
                                );
                                notify::try_show_phone_notification(&formatted);
                            } else {
                                tracing::debug!(
                                    "suppressed duplicate notification ({})",
                                    formatted.identifier
                                );
                            }
                        }
                        Some(IncomingEvent::PairingQrReady {
                            session_id,
                            device_name,
                            fingerprint,
                            pin_code,
                            use_case,
                            uri,
                        }) => {
                            tracing::info!(
                                "opening QR pairing prompt for {device_name} ({fingerprint}, {})",
                                use_case.raw_value()
                            );
                            if use_gui_qr {
                                if let Some(matrix) = pairing::build_qr_matrix(&uri) {
                                    let active_pairing_cancel = active_pairing_conn.clone();
                                    let active_qr_cancel = active_qr_conn.clone();
                                    let trust_cancel = trust_for_qr.clone();
                                    let handle = qr_window::show_qr_window(
                                        qr_window::QrPopupRequest {
                                            device_name,
                                            use_case,
                                            pin_code,
                                            matrix,
                                        },
                                        move || {
                                            if active_pairing_cancel
                                                .cancel(session_id, &trust_cancel)
                                            {
                                                tracing::info!(
                                                    "QR pairing session {session_id} canceled or timed out"
                                                );
                                            }
                                            if let Ok(mut slot) = active_qr_cancel.lock() {
                                                if slot
                                                    .as_ref()
                                                    .is_some_and(|(id, _)| *id == session_id)
                                                {
                                                    *slot = None;
                                                }
                                            }
                                        },
                                    );
                                    if let Ok(mut slot) = active_qr_conn.lock() {
                                        *slot = Some((session_id, handle));
                                    }
                                } else {
                                    active_pairing_conn.cancel(session_id, &trust_for_qr);
                                    tracing::warn!("failed to render pairing QR matrix");
                                }
                            } else {
                                println!(
                                    "\n=== QuickDrop Pairing Request ===\nDevice:   {device_name}\nUse case: {}\nPIN:      {pin_code}\nScan this QR code on your device (expires in 2 minutes):\n",
                                    use_case.raw_value()
                                );
                                if let Some(qr) = pairing::render_terminal_qr(&uri) {
                                    print!("{qr}");
                                }
                                println!("\nURI: {uri}\n=================================\n");
                            }
                        }
                        Some(IncomingEvent::PairingConfirmed { device_name, fingerprint, use_case }) => {
                            peers_for_conn
                                .write()
                                .await
                                .record_observed_addr(&fingerprint, remote);
                            if let Some((_, handle)) =
                                active_qr_conn.lock().ok().and_then(|mut slot| slot.take())
                            {
                                handle.close();
                            }
                            let label = match use_case {
                                PairingUseCase::NotificationSync => "Notification Sync",
                                PairingUseCase::ClipboardSync => "Clipboard Sync",
                            };
                            tracing::info!(
                                "paired with {device_name} (fingerprint={fingerprint}) for {}",
                                use_case.raw_value()
                            );
                            notify::try_show_status_notification(
                                "Paired",
                                &device_name,
                                &format!("{label} is now enabled"),
                            );
                            if !use_gui_qr {
                                println!(
                                    "\n[Paired] {device_name} ({fingerprint}) granted {}\n",
                                    use_case.raw_value()
                                );
                            }
                        }
                        Some(IncomingEvent::PairingFailed {
                            device_name,
                            reason,
                        }) => {
                            if let Some((_, handle)) =
                                active_qr_conn.lock().ok().and_then(|mut slot| slot.take())
                            {
                                handle.close();
                            }
                            tracing::warn!("pairing failed with {device_name}: {reason}");
                            notify::try_show_status_notification(
                                "Pairing failed",
                                &device_name,
                                reason,
                            );
                        }
                        Some(IncomingEvent::FileTransferComplete { sender_name, saved_files }) => {
                            let summary = if saved_files.len() == 1 {
                                saved_files[0]
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("file")
                                    .to_string()
                            } else {
                                format!("{} files saved", saved_files.len())
                            };
                            tracing::info!(
                                "received {} file(s) from {sender_name} into {}",
                                saved_files.len(),
                                save_dir.display()
                            );
                            notify::try_show_status_notification(
                                "File transfer complete",
                                &format!("From {sender_name}"),
                                &summary,
                            );
                        }
                        None => {
                            tracing::debug!("connection finished without a decoded event");
                        }
                    }
                });
            }
            _ = quit_rx.recv() => {
                tracing::info!("quit requested from system tray");
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down");
                break;
            }
        }
    }

    sync_explorer_menu_if_changed(&explorer_peers_state, Vec::new());
    mdns.shutdown();
    if let Some(tray) = tray {
        tray.shutdown();
    }
    Ok(())
}
