#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! QuickDrop for Windows — async daemon and native system tray UI.
//!
//! Ties together mDNS discovery, the TCP listener, encrypted Quick Share
//! session handshakes, PIN-verified transfer consent, file/text/URL/Wi-Fi
//! transfers, QR pairing, notification mirroring, two-way clipboard sync
//! (Windows / Android, plus optional Mac relay), and the Windows system tray icon.

mod clipboard;
mod clipboard_sync;
mod connection;
mod crypto;
mod endpoint_info;
mod error;
mod frame;
mod identity;
mod mdns;
mod model;
mod notify;
mod pairing;
mod proto;
mod protocol;
mod secure_message;
mod settings;
mod shortcut;
mod storage;
mod transfer;
mod tray;
mod trust;
mod ui_win;
mod ukey2;

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing_subscriber::EnvFilter;

use crate::model::PairingUseCase;
use crate::pairing::PairingMode;
use crate::protocol::{ConsentDecision, ConsentPromptRequest, IncomingEvent, SessionConfig};
use crate::tray::{TrayCommand, TrayConsentInfo, TrayController, TrayState};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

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

fn init_tracing() {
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

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    pairing_mode: Option<PairingMode>,
    pair_with: Option<String>,
    pair_use_case: PairingUseCase,
    send_file: Option<PathBuf>,
    send_text: Option<String>,
    target: Option<String>,
    no_tray: bool,
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<Option<CliOptions>> {
    let mut iter = args.into_iter().peekable();
    let mut opts = CliOptions {
        pairing_mode: None,
        pair_with: None,
        pair_use_case: PairingUseCase::ClipboardSync,
        send_file: None,
        send_text: None,
        target: None,
        no_tray: false,
    };

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: quickdrop-win [OPTIONS]\n\n\
                     Options:\n\
                       --pair [notification_sync|clipboard_sync]     Force QR pairing acceptance (optional filter)\n\
                       --no-pair                                     Reject incoming QR pairing setup requests\n\
                       --pair-with <name_or_id>                      Initiate QR pairing with a peer (e.g. Mac)\n\
                       --use-case <clipboard_sync|notification_sync> Use case for --pair-with (default: clipboard_sync)\n\
                       --send <path>                                 Send a file to a discovered peer and exit\n\
                       --send-text <text>                            Send plain text to a discovered peer and exit\n\
                       --to <name_or_id>                             Target peer name or endpoint ID for --send/--send-text\n\
                       --no-tray, --console                          Run headless in terminal (stdin prompts & terminal QR)\n\
                       -h, --help                                    Show this help text."
                );
                return Ok(None);
            }
            "--pair" => {
                let next_use_case = iter.peek().and_then(|s| PairingUseCase::from_raw(s));
                if let Some(use_case) = next_use_case {
                    let _ = iter.next();
                    opts.pairing_mode = Some(PairingMode::Only(use_case));
                } else {
                    opts.pairing_mode = Some(PairingMode::Any);
                }
            }
            "--no-pair" => {
                opts.pairing_mode = Some(PairingMode::Disabled);
            }
            other if other.starts_with("--pair=") => {
                let raw = &other["--pair=".len()..];
                let Some(use_case) = PairingUseCase::from_raw(raw) else {
                    bail!(
                        "invalid --pair value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                opts.pairing_mode = Some(PairingMode::Only(use_case));
            }
            "--pair-with" => {
                let Some(target) = iter.next() else {
                    bail!("--pair-with requires a peer name or endpoint ID");
                };
                opts.pair_with = Some(target);
            }
            "--use-case" => {
                let Some(raw) = iter.next() else {
                    bail!("--use-case requires `clipboard_sync` or `notification_sync`");
                };
                let Some(use_case) = PairingUseCase::from_raw(&raw) else {
                    bail!(
                        "invalid --use-case value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                opts.pair_use_case = use_case;
            }
            "--send" => {
                let Some(path) = iter.next() else {
                    bail!("--send requires a file path");
                };
                opts.send_file = Some(PathBuf::from(path));
            }
            "--send-text" => {
                let Some(text) = iter.next() else {
                    bail!("--send-text requires a text string");
                };
                opts.send_text = Some(text);
            }
            "--to" => {
                let Some(target) = iter.next() else {
                    bail!("--to requires a peer name or endpoint ID");
                };
                opts.target = Some(target);
            }
            "--no-tray" | "--console" => {
                opts.no_tray = true;
            }
            other => bail!("unknown argument {other:?} (run with --help for usage)"),
        }
    }

    let one_shot_count = usize::from(opts.send_file.is_some())
        + usize::from(opts.send_text.is_some())
        + usize::from(opts.pair_with.is_some());
    if one_shot_count > 1 {
        bail!("--send, --send-text, and --pair-with cannot be used together");
    }

    Ok(Some(opts))
}

fn peer_menu_entries(registry: &mdns::PeerRegistry) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = registry
        .values()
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

fn spawn_cli_consent_prompt(req: ConsentPromptRequest) {
    std::thread::spawn(move || {
        println!(
            "\n=== Incoming QuickDrop Transfer ===\nFrom: {}\nPIN:  {}\nInfo: {}",
            req.device_name, req.pin_code, req.description
        );
        if req.allows_trust {
            print!("Choose [a]ccept / [t]rust & accept / [d]ecline: ");
        } else {
            print!("Choose [a]ccept / [d]ecline: ");
        }
        let _ = io::stdout().flush();

        let mut line = String::new();
        let decision = if io::stdin().lock().read_line(&mut line).is_ok() {
            match line.trim().to_ascii_lowercase().as_str() {
                "a" | "y" | "yes" => ConsentDecision {
                    accept: true,
                    trust_device: false,
                },
                "t" if req.allows_trust => ConsentDecision {
                    accept: true,
                    trust_device: true,
                },
                _ => ConsentDecision {
                    accept: false,
                    trust_device: false,
                },
            }
        } else {
            ConsentDecision {
                accept: false,
                trust_device: false,
            }
        };
        let _ = req.response_tx.send(decision);
    });
}

enum SendRequest {
    File(PathBuf),
    Text(String),
}

async fn discover_and_select_peer(
    target_filter: Option<&str>,
    action_label: &str,
    endpoint_id: [u8; 4],
) -> Result<mdns::PeerDevice> {
    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let mdns = mdns::browse_peers(endpoint_id, peer_tx)?;

    println!("Scanning for Quick Share peers to {action_label}...");
    let mut registry = mdns::PeerRegistry::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), peer_rx.recv()).await {
            Ok(Some(mdns::PeerEvent::Discovered(peer))) => {
                let matches = target_filter.is_some_and(|filter| {
                    peer.endpoint_id.eq_ignore_ascii_case(filter)
                        || peer.info.display_name().eq_ignore_ascii_case(filter)
                        || peer
                            .info
                            .display_name()
                            .to_ascii_lowercase()
                            .contains(&filter.to_ascii_lowercase())
                });
                registry.upsert(peer);
                if matches {
                    break;
                }
            }
            Ok(Some(mdns::PeerEvent::Removed { fullname })) => {
                registry.remove_by_fullname(&fullname);
            }
            Ok(None) => break,
            Err(_) => {
                if target_filter.is_none() && registry.len() == 1 {
                    break;
                }
            }
        }
    }
    mdns.shutdown();

    let mut peers: Vec<mdns::PeerDevice> = registry.values().cloned().collect();
    peers.sort_by(|a, b| a.info.display_name().cmp(b.info.display_name()));
    if peers.is_empty() {
        bail!("no Quick Share peers discovered on the LAN");
    }

    if let Some(filter) = target_filter {
        peers
            .into_iter()
            .find(|p| {
                p.endpoint_id.eq_ignore_ascii_case(filter)
                    || p.info.display_name().eq_ignore_ascii_case(filter)
                    || p.info
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&filter.to_ascii_lowercase())
            })
            .ok_or_else(|| anyhow::anyhow!("no discovered peer matched {filter:?}"))
    } else if peers.len() == 1 {
        Ok(peers.remove(0))
    } else {
        println!("Discovered peers:");
        for (idx, peer) in peers.iter().enumerate() {
            println!(
                "  [{}] {} (id={}, addr={})",
                idx + 1,
                peer.info.display_name(),
                peer.endpoint_id,
                peer.addr
            );
        }
        print!("Select peer number: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        let choice: usize = line.trim().parse()?;
        if choice == 0 || choice > peers.len() {
            bail!("invalid peer selection");
        }
        Ok(peers.remove(choice - 1))
    }
}

async fn run_pair_with_cli(
    target_filter: String,
    use_case: PairingUseCase,
    endpoint_id: [u8; 4],
    hostname: String,
    local_device_type: model::DeviceType,
    identity: Arc<identity::IdentityManager>,
    trust_store: Arc<trust::TrustStore>,
) -> Result<()> {
    let selected = discover_and_select_peer(
        Some(&target_filter),
        &format!("pair ({})", use_case.raw_value()),
        endpoint_id,
    )
    .await?;
    let local_endpoint_info = endpoint_info::EndpointInfo::new(&hostname, local_device_type);

    println!(
        "Requesting {} QR pairing from {} ({})...",
        use_case.raw_value(),
        selected.info.display_name(),
        selected.addr
    );
    protocol::send_pairing_setup(
        selected.addr,
        &endpoint_id,
        &local_endpoint_info,
        &identity,
        &trust_store,
        use_case,
    )
    .await?;

    print!("Paste the quickdrop://pair?... URI from the peer's QR code: ");
    let _ = io::stdout().flush();
    let mut uri = String::new();
    io::stdin().lock().read_line(&mut uri)?;
    let uri = uri.trim();
    if uri.is_empty() {
        bail!("pairing canceled (empty URI)");
    }

    protocol::send_pairing_confirmation(
        selected.addr,
        &endpoint_id,
        &local_endpoint_info,
        &identity,
        &trust_store,
        selected.info.clone(),
        uri,
    )
    .await?;
    println!(
        "Paired with {} for {}!",
        selected.info.display_name(),
        use_case.raw_value()
    );
    Ok(())
}

async fn run_send_cli(
    request: SendRequest,
    target_filter: Option<String>,
    endpoint_id: [u8; 4],
    hostname: String,
    local_device_type: model::DeviceType,
    identity: Arc<identity::IdentityManager>,
    trust_store: Arc<trust::TrustStore>,
) -> Result<()> {
    let summary = match &request {
        SendRequest::File(file_path) => {
            if !file_path.is_file() {
                bail!("file does not exist: {}", file_path.display());
            }
            file_path.display().to_string()
        }
        SendRequest::Text(text) => format!("text ({} bytes)", text.len()),
    };

    let local_endpoint_info = endpoint_info::EndpointInfo::new(&hostname, local_device_type);
    let selected = discover_and_select_peer(
        target_filter.as_deref(),
        &format!("send {summary}"),
        endpoint_id,
    )
    .await?;

    println!(
        "Sending {summary} to {} ({})...",
        selected.info.display_name(),
        selected.addr
    );
    let pin = match request {
        SendRequest::File(file_path) => {
            protocol::send_files(
                selected.addr,
                &endpoint_id,
                &local_endpoint_info,
                &identity,
                &trust_store,
                &[file_path],
            )
            .await?
        }
        SendRequest::Text(text) => {
            protocol::send_text(
                selected.addr,
                &endpoint_id,
                &local_endpoint_info,
                &identity,
                &trust_store,
                &text,
            )
            .await?
        }
    };
    println!("Transfer complete! (Session PIN was {pin})");
    Ok(())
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

struct DaemonContext {
    settings: settings::Settings,
    settings_path: PathBuf,
    identity: Arc<identity::IdentityManager>,
    trust_store: Arc<trust::TrustStore>,
    endpoint_id: [u8; 4],
    hostname: String,
}

async fn run_daemon(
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
    let local_device_type = settings.local_device_type();
    let local_endpoint_info = endpoint_info::EndpointInfo::new(&hostname, local_device_type);
    let save_dir = settings.download_dir.clone();
    tracing::info!(
        "loaded device identity {} (hostname={hostname:?}, type={local_device_type:?}, trusted_devices={}, downloads={})",
        identity.key_id_hex(),
        trust_store.trusted_certificates().len(),
        save_dir.display()
    );
    tracing::info!(
        "settings: clipboard_sync={} computers={} notification_sync={} auto_accept_trusted={} allow_pairing_requests={} relay_to_computers={} advertise_as_tablet={}",
        settings.clipboard_sync_enabled,
        settings.clipboard_sync_computers,
        settings.notification_sync_enabled,
        settings.auto_accept_trusted,
        settings.allow_pairing_requests,
        settings.relay_to_computers,
        settings.advertise_as_tablet,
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
    let active_qr_window: Arc<Mutex<Option<(u64, ui_win::QrWindowHandle)>>> =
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
    let relay_to_computers = Arc::new(AtomicBool::new(settings.relay_to_computers));
    let advertise_as_tablet = Arc::new(AtomicBool::new(settings.advertise_as_tablet));
    let notification_sync_enabled = settings.notification_sync_enabled;
    let auto_accept_trusted = settings.auto_accept_trusted;
    let clipboard_manager = clipboard::ClipboardManager::new();
    let notification_dedup = Arc::new(Mutex::new(notify::NotificationDeduplicator::new()));
    let clipboard_sync =
        clipboard_sync::ClipboardSyncCoordinator::new(clipboard_sync::ClipboardSyncConfig {
            enabled: clipboard_sync_enabled.clone(),
            include_computers: clipboard_sync_computers,
            relay_to_computers: relay_to_computers.clone(),
            peers: peers.clone(),
            trust_store: trust_store.clone(),
            identity: identity.clone(),
            local_endpoint_id: endpoint_id,
            local_hostname: hostname.clone(),
            local_device_type,
        });
    let clipboard_sync_relay = clipboard_sync.clone();

    if let Some(tray) = tray.as_ref() {
        let allow_pairing_initial = allow_pairing_state.load(Ordering::Relaxed);
        tray.update(|state| {
            state.port = port;
            state.clipboard_sync_enabled = settings.clipboard_sync_enabled;
            state.allow_pairing_requests = allow_pairing_initial;
            state.relay_to_computers = settings.relay_to_computers;
            state.advertise_as_tablet = settings.advertise_as_tablet;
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
    tokio::spawn(async move {
        while let Some(event) = peer_rx.recv().await {
            match event {
                mdns::PeerEvent::Discovered(peer) => {
                    tracing::info!(
                        "discovered peer: {} (id={}) type={:?} addr={} quickdrop={} kid={:?} nsync={} cliprecv={}",
                        peer.info.display_name(),
                        peer.endpoint_id,
                        peer.info.device_type,
                        peer.addr,
                        peer.info.is_quickdrop_peer,
                        peer.info.key_fingerprint,
                        peer.info.supports_notification_sync,
                        peer.info.supports_clipboard_receive,
                    );
                    let mut guard = peers_writer.write().await;
                    guard.upsert(peer);
                    let snapshot = peer_menu_entries(&guard);
                    drop(guard);
                    if let Some(tray) = tray_peers.as_ref() {
                        tray.update(|state| state.peers = snapshot);
                    }
                }
                mdns::PeerEvent::Removed { fullname } => {
                    let mut guard = peers_writer.write().await;
                    if let Some(removed) = guard.remove_by_fullname(&fullname) {
                        tracing::info!(
                            "pruned offline peer: {} (id={}, addr={})",
                            removed.info.display_name(),
                            removed.endpoint_id,
                            removed.addr
                        );
                        let snapshot = peer_menu_entries(&guard);
                        drop(guard);
                        if let Some(tray) = tray_peers.as_ref() {
                            tray.update(|state| state.peers = snapshot);
                        }
                    } else {
                        tracing::debug!("ignoring mDNS removal for untracked service {fullname}");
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
                    "showing approval dialog for {} (PIN {}): {}",
                    req.device_name,
                    req.pin_code,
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
        let relay_enabled = relay_to_computers.clone();
        let tablet_enabled = advertise_as_tablet.clone();
        let identity_cmd = identity.clone();
        let trust_cmd = trust_store.clone();
        let ep_info_cmd = local_endpoint_info.clone();
        let save_dir_cmd = save_dir.clone();
        let hostname_cmd = hostname.clone();
        let mut settings_cmd = settings.clone();
        let settings_path_cmd = settings_path.clone();
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    TrayCommand::PairNewDevice => {
                        allow_pairing_cmd.store(true, Ordering::Relaxed);
                        if let Ok(mut mode) = pairing_mode_cmd.lock() {
                            *mode = PairingMode::Any;
                        }
                        if !settings_cmd.allow_pairing_requests {
                            settings_cmd.allow_pairing_requests = true;
                            if let Err(e) = settings_cmd.save(&settings_path_cmd) {
                                tracing::warn!(
                                    "failed to save settings to {}: {e}",
                                    settings_path_cmd.display()
                                );
                            }
                        }
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.allow_pairing_requests = true);
                        }
                        ui_win::show_pair_instructions_dialog(&hostname_cmd);
                    }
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
                    TrayCommand::ToggleRelayToComputers => {
                        let next = !relay_enabled.load(Ordering::Relaxed);
                        relay_enabled.store(next, Ordering::Relaxed);
                        settings_cmd.relay_to_computers = next;
                        if let Err(e) = settings_cmd.save(&settings_path_cmd) {
                            tracing::warn!(
                                "failed to save settings to {}: {e}",
                                settings_path_cmd.display()
                            );
                        }
                        tracing::info!(
                            "relay phone sync to Mac {}",
                            if next { "enabled" } else { "disabled" }
                        );
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.relay_to_computers = next);
                        }
                    }
                    TrayCommand::ToggleAdvertiseAsTablet => {
                        let next = !tablet_enabled.load(Ordering::Relaxed);
                        tablet_enabled.store(next, Ordering::Relaxed);
                        settings_cmd.advertise_as_tablet = next;
                        if let Err(e) = settings_cmd.save(&settings_path_cmd) {
                            tracing::warn!(
                                "failed to save settings to {}: {e}",
                                settings_path_cmd.display()
                            );
                        }
                        tracing::info!(
                            "advertise as tablet {} (restart QuickDrop to apply)",
                            if next { "enabled" } else { "disabled" }
                        );
                        notify::try_show_status_notification(
                            "QuickDrop setting saved",
                            if next {
                                "Tablet mode enabled"
                            } else {
                                "Computer mode enabled"
                            },
                            "Restart QuickDrop to apply the new device type",
                        );
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.advertise_as_tablet = next);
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
                        tokio::spawn(async move {
                            let name = peer.info.display_name().to_string();
                            match protocol::send_files(
                                peer.addr,
                                &endpoint_id,
                                &ep_send,
                                &id_send,
                                &trust_send,
                                std::slice::from_ref(&path),
                            )
                            .await
                            {
                                Ok(pin) => {
                                    tracing::info!("sent {} to {name} (PIN {pin})", path.display());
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
    loop {
        tokio::select! {
            accepted = accept_any(&listener, listener_v6.as_ref()) => {
                let (stream, remote) = accepted?;
                tracing::info!("inbound connection from {remote}");
                let clipboard_manager = clipboard_manager.clone();
                let clipboard_sync_relay = clipboard_sync_relay.clone();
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
                tokio::spawn(async move {
                    match protocol::handle_connection(stream, identity, trust_store, session_cfg).await {
                        Ok(Some(IncomingEvent::ClipboardText {
                            text,
                            sender_name,
                            sender_fingerprint,
                            sender_device_type,
                            is_clipboard_sync,
                        })) => {
                            tracing::info!(
                                "incoming clipboard/text from {sender_name} ({} bytes)",
                                text.len()
                            );
                            if let Err(e) = clipboard_manager.apply_remote_text(&text) {
                                tracing::warn!("failed to apply remote clipboard text: {e:#}");
                            } else {
                                notify::try_show_clipboard_notification(&text, Some(&sender_name));
                            }
                            if is_clipboard_sync {
                                clipboard_sync_relay
                                    .relay_remote_clipboard_to_computers(
                                        text,
                                        sender_device_type,
                                        sender_fingerprint.as_deref(),
                                    )
                                    .await;
                            }
                        }
                        Ok(Some(IncomingEvent::Url { url, sender_name })) => {
                            tracing::info!("incoming URL from {sender_name}: {url}");
                            if transfer::is_safe_url(&url) {
                                if let Err(e) = transfer::open_with_shell(&url) {
                                    tracing::warn!("failed to open URL {url}: {e}");
                                }
                                notify::try_show_status_notification(
                                    "Link received",
                                    &format!("From {sender_name}"),
                                    &url,
                                );
                            } else {
                                tracing::warn!("blocked unsafe URL scheme from {sender_name}: {url}");
                            }
                        }
                        Ok(Some(IncomingEvent::WifiCredentials { ssid, password, sender_name })) => {
                            tracing::info!("incoming Wi-Fi credentials from {sender_name} for SSID {ssid:?}");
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
                        Ok(Some(IncomingEvent::Notification {
                            metadata,
                            sender_name,
                            sender_fingerprint,
                            sender_device_type,
                        })) => {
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
                                clipboard_sync_relay
                                    .relay_remote_notification_to_computers(
                                        metadata,
                                        sender_device_type,
                                        sender_fingerprint.as_deref(),
                                    )
                                    .await;
                            } else {
                                tracing::debug!(
                                    "suppressed duplicate notification ({})",
                                    formatted.identifier
                                );
                            }
                        }
                        Ok(Some(IncomingEvent::PairingQrReady {
                            session_id,
                            device_name,
                            fingerprint,
                            pin_code,
                            use_case,
                            uri,
                        })) => {
                            tracing::info!(
                                "opening QR pairing prompt for {device_name} ({fingerprint}, {}, PIN {pin_code})",
                                use_case.raw_value()
                            );
                            if use_gui_qr {
                                if let Some(bitmap) = pairing::render_qr_bitmap(&uri, 280) {
                                    let active_pairing_cancel = active_pairing_conn.clone();
                                    let active_qr_cancel = active_qr_conn.clone();
                                    let trust_cancel = trust_for_qr.clone();
                                    let handle = ui_win::show_qr_window(
                                        ui_win::QrPopupRequest {
                                            device_name,
                                            use_case,
                                            pin_code,
                                            bitmap,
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
                                                if slot.as_ref().is_some_and(|(id, _)| *id == session_id) {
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
                                    tracing::warn!("failed to render pairing QR bitmap");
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
                        Ok(Some(IncomingEvent::PairingConfirmed { device_name, fingerprint, use_case })) => {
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
                        Ok(Some(IncomingEvent::FileTransferComplete { sender_name, saved_files })) => {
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
                        Ok(None) => {
                            tracing::debug!("connection finished without a decoded event");
                        }
                        Err(e) => tracing::error!("connection error: {e:#}"),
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

    mdns.shutdown();
    if let Some(tray) = tray {
        tray.shutdown();
    }
    Ok(())
}

fn main() -> Result<()> {
    init_tracing();

    let Some(opts) = parse_cli_args(std::env::args().skip(1))? else {
        return Ok(());
    };

    shortcut::set_process_app_id();

    let data_dir = storage::app_data_dir();
    let settings_path = settings::Settings::default_path();
    let settings = match settings::Settings::load(&settings_path) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(
                "failed to load settings at {}: {e}; using defaults without overwriting",
                settings_path.display()
            );
            settings::Settings::default()
        }
    };
    let local_device_type = settings.local_device_type();
    let identity = Arc::new(identity::IdentityManager::load_or_create(
        &data_dir.join("identity.bin"),
    )?);
    let trust_store = Arc::new(trust::TrustStore::load(
        &data_dir.join("trusted_devices.bin"),
    )?);
    let endpoint_id = mdns::load_or_create_endpoint_id(&data_dir.join("endpoint_id.txt"))?;
    let hostname = mdns::local_hostname();

    if let Some(target) = opts.pair_with {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_pair_with_cli(
            target,
            opts.pair_use_case,
            endpoint_id,
            hostname,
            local_device_type,
            identity,
            trust_store,
        ));
    }
    if let Some(send_path) = opts.send_file {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_send_cli(
            SendRequest::File(send_path),
            opts.target,
            endpoint_id,
            hostname,
            local_device_type,
            identity,
            trust_store,
        ));
    }
    if let Some(send_text) = opts.send_text {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_send_cli(
            SendRequest::Text(send_text),
            opts.target,
            endpoint_id,
            hostname,
            local_device_type,
            identity,
            trust_store,
        ));
    }

    if let Err(e) = shortcut::ensure_start_menu_shortcut() {
        tracing::warn!("could not register Start Menu shortcut: {e:#}");
    }

    let clipboard_sync_enabled_initial = settings.clipboard_sync_enabled;
    let allow_pairing_initial = !matches!(
        opts.pairing_mode
            .unwrap_or(if settings.allow_pairing_requests {
                PairingMode::Any
            } else {
                PairingMode::Disabled
            }),
        PairingMode::Disabled
    );
    let relay_initial = settings.relay_to_computers;
    let tablet_initial = settings.advertise_as_tablet;
    let ctx = DaemonContext {
        settings,
        settings_path,
        identity,
        trust_store,
        endpoint_id,
        hostname,
    };

    if opts.no_tray || !cfg!(windows) {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_daemon(opts, ctx, None, None));
    }

    let (tray_cmd_tx, tray_cmd_rx) = mpsc::unbounded_channel();
    let initial_state = TrayState {
        port: 0,
        peers: Vec::new(),
        clipboard_sync_enabled: clipboard_sync_enabled_initial,
        allow_pairing_requests: allow_pairing_initial,
        relay_to_computers: relay_initial,
        advertise_as_tablet: tablet_initial,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_parse_modes_and_send() {
        let default = parse_cli_args(Vec::<String>::new()).unwrap().unwrap();
        assert_eq!(default.pairing_mode, None);
        assert!(!default.no_tray);
        assert!(default.send_file.is_none());

        let no_pair = parse_cli_args(["--no-pair".to_string()]).unwrap().unwrap();
        assert_eq!(no_pair.pairing_mode, Some(PairingMode::Disabled));

        let console = parse_cli_args(["--console".to_string()]).unwrap().unwrap();
        assert!(console.no_tray);

        let pair = parse_cli_args(["--pair".to_string()]).unwrap().unwrap();
        assert_eq!(pair.pairing_mode, Some(PairingMode::Any));

        let pair_clip = parse_cli_args(["--pair".to_string(), "clipboard_sync".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(
            pair_clip.pairing_mode,
            Some(PairingMode::Only(PairingUseCase::ClipboardSync))
        );

        let pair_eq = parse_cli_args(["--pair=notification_sync".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(
            pair_eq.pairing_mode,
            Some(PairingMode::Only(PairingUseCase::NotificationSync))
        );

        let send = parse_cli_args([
            "--send".to_string(),
            "photo.png".to_string(),
            "--to".to_string(),
            "Pixel".to_string(),
            "--no-tray".to_string(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(send.send_file, Some(PathBuf::from("photo.png")));
        assert_eq!(send.target.as_deref(), Some("Pixel"));
        assert!(send.no_tray);

        let send_text = parse_cli_args([
            "--send-text".to_string(),
            "hello world".to_string(),
            "--to".to_string(),
            "Mac".to_string(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(send_text.send_text.as_deref(), Some("hello world"));
        assert!(send_text.send_file.is_none());
        assert_eq!(send_text.target.as_deref(), Some("Mac"));

        let pair_with = parse_cli_args([
            "--pair-with".to_string(),
            "MACBOOK".to_string(),
            "--use-case".to_string(),
            "notification_sync".to_string(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(pair_with.pair_with.as_deref(), Some("MACBOOK"));
        assert_eq!(pair_with.pair_use_case, PairingUseCase::NotificationSync);

        assert!(parse_cli_args(["--help".to_string()]).unwrap().is_none());
        assert!(parse_cli_args(["--pair=bogus".to_string()]).is_err());
        assert!(parse_cli_args(["--pair-with".to_string()]).is_err());
        assert!(parse_cli_args([
            "--pair-with".to_string(),
            "Mac".to_string(),
            "--send-text".to_string(),
            "hi".to_string(),
        ])
        .is_err());
        assert!(parse_cli_args(["--use-case".to_string(), "invalid".to_string(),]).is_err());
        assert!(parse_cli_args(["--send".to_string()]).is_err());
        assert!(parse_cli_args(["--send-text".to_string()]).is_err());
        assert!(parse_cli_args([
            "--send".to_string(),
            "photo.png".to_string(),
            "--send-text".to_string(),
            "hi".to_string(),
        ])
        .is_err());
        assert!(parse_cli_args(["--unknown".to_string()]).is_err());
    }
}
