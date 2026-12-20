//! Daemon lifecycle, logging initialization, mDNS/clipboard/consent/tray
//! coordination, and inbound TCP accept loop.

mod inbound;
mod logging;
mod peers;
mod tray_actions;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock, Semaphore};

use crate::cli::{spawn_cli_consent_prompt, CliOptions};
use crate::model::DeviceType;
use crate::pairing::PairingMode;
use crate::protocol::{ConsentPromptRequest, SessionConfig};
use crate::tray::{TrayCommand, TrayConsentInfo, TrayController, TrayState};
use crate::{
    clipboard, clipboard_sync, endpoint_info, identity, mdns, notify, pairing, protocol, send_ipc,
    settings, shortcut, storage, tray, trust, ui,
};

use inbound::{handle_inbound_event, InboundEventContext};
pub use logging::init_tracing;
use peers::spawn_peer_event_task;
use tray_actions::{
    spawn_send_files_to_target, spawn_tray_command_task, SendTargetContext, TrayCommandContext,
};

/// Maximum number of concurrently handled inbound connections.
const MAX_INBOUND_CONNECTIONS: usize = 16;

/// Brief delay after a listener accept error to avoid a tight error loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Shared state loaded at startup and passed into the daemon loop.
pub struct DaemonContext {
    pub settings: settings::Settings,
    pub settings_path: PathBuf,
    pub identity: Arc<identity::IdentityManager>,
    pub trust_store: Arc<trust::TrustStore>,
    pub endpoint_id: [u8; 4],
    pub hostname: String,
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
    let active_qr_window: Arc<Mutex<Option<(u64, ui::QrWindowHandle)>>> =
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

    let (peer_tx, peer_rx) = mpsc::channel(32);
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
    let explorer_peers_state: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    spawn_peer_event_task(
        peer_rx,
        peers.clone(),
        tray.clone(),
        explorer_peers_state.clone(),
    );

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
                let dialog_req = ui::ConsentDialogRequest {
                    device_name: req.device_name,
                    pin_code: req.pin_code,
                    description: req.description,
                    allows_trust: req.allows_trust,
                };
                let response_tx = req.response_tx;
                std::thread::spawn(move || {
                    let decision = ui::show_consent_dialog(dialog_req);
                    tray_after.update(|state| state.pending_consent = None);
                    let _ = response_tx.send(decision);
                });
            } else {
                spawn_cli_consent_prompt(req);
            }
        }
    });

    // Accept Explorer multi-select `--send "<file>" --to "<id>"` handoffs
    // over a per-user named pipe and batch them into one transfer per target.
    {
        let peers_ipc = peers.clone();
        let identity_ipc = identity.clone();
        let trust_ipc = trust_store.clone();
        let ep_ipc = local_endpoint_info.clone();
        send_ipc::spawn_send_ipc_server(send_ipc::default_pipe_name(), move |target_id, files| {
            spawn_send_files_to_target(
                target_id,
                files,
                SendTargetContext {
                    peers: peers_ipc.clone(),
                    identity: identity_ipc.clone(),
                    trust_store: trust_ipc.clone(),
                    endpoint_id,
                    local_endpoint_info: ep_ipc.clone(),
                },
            );
        });
    }

    // Handle menu actions emitted by the Windows tray thread.
    let (quit_tx, mut quit_rx) = mpsc::channel::<()>(1);
    if let Some(rx) = tray_cmd_rx.take() {
        spawn_tray_command_task(
            rx,
            TrayCommandContext {
                tray: tray.clone(),
                peers: peers.clone(),
                clipboard_sync_enabled: clipboard_sync_enabled.clone(),
                allow_pairing_state: allow_pairing_state.clone(),
                pairing_mode_state: pairing_mode_state.clone(),
                active_pairing: active_pairing.clone(),
                active_qr_window: active_qr_window.clone(),
                identity: identity.clone(),
                trust_store: trust_store.clone(),
                endpoint_id,
                local_endpoint_info: local_endpoint_info.clone(),
                save_dir: save_dir.clone(),
                settings: settings.clone(),
                settings_path: settings_path.clone(),
                quit_tx,
            },
        );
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
                    handle_inbound_event(
                        outcome,
                        InboundEventContext {
                            remote,
                            clipboard_manager,
                            notification_dedup,
                            save_dir,
                            peers: peers_for_conn,
                            active_pairing: active_pairing_conn,
                            active_qr_window: active_qr_conn,
                            trust_store: trust_for_qr,
                            use_gui_qr,
                        },
                    )
                    .await;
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

    mdns.shutdown();
    if let Err(e) = shortcut::remove_explorer_send_menu() {
        tracing::debug!("failed to remove Explorer Send with QuickDrop menu: {e:#}");
    }
    if let Some(tray) = tray {
        tray.shutdown();
    }
    Ok(())
}
