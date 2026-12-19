//! QuickDrop for Windows — async daemon and native system tray UI.
//!
//! Ties together mDNS discovery, the TCP listener, encrypted Quick Share
//! session handshakes, PIN-verified transfer consent, file/text/URL/Wi-Fi
//! transfers, QR pairing, notification mirroring, two-way clipboard sync
//! (Windows / macOS / Android), and the Windows system tray icon.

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
mod storage;
mod transfer;
mod tray;
mod trust;
mod ukey2;

use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::net::{Ipv6Addr, SocketAddr};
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

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    pairing_mode: PairingMode,
    send_file: Option<PathBuf>,
    send_text: Option<String>,
    target: Option<String>,
    no_tray: bool,
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<Option<CliOptions>> {
    let mut iter = args.into_iter().peekable();
    let mut opts = CliOptions {
        pairing_mode: PairingMode::Disabled,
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
                       --pair [notification_sync|clipboard_sync]  Approve incoming QR pairing setup requests\n\
                       --send <path>                              Send a file to a discovered peer and exit\n\
                       --send-text <text>                         Send plain text to a discovered peer and exit\n\
                       --to <name_or_id>                          Target peer name or endpoint ID for --send/--send-text\n\
                       --no-tray                                  Run headless in terminal (stdin consent prompts)\n\
                       -h, --help                                 Show this help text."
                );
                return Ok(None);
            }
            "--pair" => {
                let next_use_case = iter.peek().and_then(|s| PairingUseCase::from_raw(s));
                if let Some(use_case) = next_use_case {
                    let _ = iter.next();
                    opts.pairing_mode = PairingMode::Only(use_case);
                } else {
                    opts.pairing_mode = PairingMode::Any;
                }
            }
            other if other.starts_with("--pair=") => {
                let raw = &other["--pair=".len()..];
                let Some(use_case) = PairingUseCase::from_raw(raw) else {
                    bail!(
                        "invalid --pair value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                opts.pairing_mode = PairingMode::Only(use_case);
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
            "--no-tray" => {
                opts.no_tray = true;
            }
            other => bail!("unknown argument {other:?} (run with --help for usage)"),
        }
    }

    if opts.send_file.is_some() && opts.send_text.is_some() {
        bail!("--send and --send-text cannot be used together");
    }

    Ok(Some(opts))
}

#[derive(Default)]
struct ConsentQueue {
    next_id: u64,
    active: Option<(u64, ConsentPromptRequest)>,
    waiting: VecDeque<(u64, ConsentPromptRequest)>,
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

async fn run_send_cli(
    request: SendRequest,
    target_filter: Option<String>,
    endpoint_id: [u8; 4],
    hostname: String,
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

    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let local_endpoint_info =
        endpoint_info::EndpointInfo::new(&hostname, model::DeviceType::Computer);
    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let mdns_config = mdns::MdnsConfig {
        endpoint_id,
        hostname,
        endpoint_info: local_endpoint_info.clone(),
        key_fingerprint: identity.key_id_hex(),
        capabilities: mdns::default_capabilities(),
        port,
    };
    let mdns = mdns::start_mdns(&mdns_config, peer_tx)?;

    println!("Scanning for Quick Share peers to send {summary}...");
    let mut registry = mdns::PeerRegistry::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), peer_rx.recv()).await {
            Ok(Some(mdns::PeerEvent::Discovered(peer))) => {
                let matches = target_filter.as_deref().is_some_and(|filter| {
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

    let mut peers: Vec<mdns::PeerDevice> = registry.values().cloned().collect();
    peers.sort_by(|a, b| a.info.display_name().cmp(b.info.display_name()));
    if peers.is_empty() {
        bail!("no Quick Share peers discovered on the LAN");
    }

    let selected = if let Some(filter) = target_filter.as_deref() {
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
            .ok_or_else(|| anyhow::anyhow!("no discovered peer matched {filter:?}"))?
    } else if peers.len() == 1 {
        peers.remove(0)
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
        peers.remove(choice - 1)
    };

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
    mdns.shutdown();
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
    let local_endpoint_info =
        endpoint_info::EndpointInfo::new(&hostname, model::DeviceType::Computer);
    let save_dir = settings.download_dir.clone();
    tracing::info!(
        "loaded device identity {} (hostname={hostname:?}, trusted_devices={}, downloads={})",
        identity.key_id_hex(),
        trust_store.trusted_certificates().len(),
        save_dir.display()
    );
    tracing::info!(
        "settings: clipboard_sync={} computers={} notification_sync={} auto_accept_trusted={}",
        settings.clipboard_sync_enabled,
        settings.clipboard_sync_computers,
        settings.notification_sync_enabled,
        settings.auto_accept_trusted,
    );
    match opts.pairing_mode {
        PairingMode::Disabled => {
            tracing::info!("pairing mode disabled (run with `--pair` to approve QR pairing)");
        }
        PairingMode::Any => {
            tracing::info!("pairing mode active (any use case)");
        }
        PairingMode::Only(use_case) => {
            tracing::info!("pairing mode active ({})", use_case.raw_value());
        }
    }

    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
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
    let clipboard_sync = clipboard_sync::ClipboardSyncCoordinator::new(
        clipboard_sync_enabled.clone(),
        clipboard_sync_computers,
        peers.clone(),
        trust_store.clone(),
        identity.clone(),
        endpoint_id,
        hostname.clone(),
    );

    if let Some(tray) = tray.as_ref() {
        tray.update(|state| {
            state.port = port;
            state.clipboard_sync_enabled = settings.clipboard_sync_enabled;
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

    // Handle consent queue (tray menu + toast in tray mode; stdin in CLI mode).
    let consent_queue = Arc::new(Mutex::new(ConsentQueue::default()));
    let consent_queue_rx = consent_queue.clone();
    let tray_consent = tray.clone();
    tokio::spawn(async move {
        while let Some(req) = consent_rx.recv().await {
            if let Some(tray) = tray_consent.as_ref() {
                notify::try_show_incoming_transfer_prompt(
                    &req.device_name,
                    &req.pin_code,
                    &req.description,
                );
                tracing::info!(
                    "awaiting tray approval from {} (PIN {}): {}",
                    req.device_name,
                    req.pin_code,
                    req.description
                );
                let mut q = consent_queue_rx.lock().unwrap();
                let id = q.next_id;
                q.next_id += 1;
                if q.active.is_none() {
                    let info = TrayConsentInfo {
                        id,
                        device_name: req.device_name.clone(),
                        pin_code: req.pin_code.clone(),
                        description: req.description.clone(),
                        allows_trust: req.allows_trust,
                    };
                    q.active = Some((id, req));
                    drop(q);
                    tray.update(|state| state.pending_consent = Some(info));
                } else {
                    q.waiting.push_back((id, req));
                }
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
        let consent_queue_cmd = consent_queue.clone();
        let identity_cmd = identity.clone();
        let trust_cmd = trust_store.clone();
        let ep_info_cmd = local_endpoint_info.clone();
        let save_dir_cmd = save_dir.clone();
        let mut settings_cmd = settings.clone();
        let settings_path_cmd = settings_path.clone();
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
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
                    TrayCommand::ConsentDecision {
                        id,
                        accept,
                        trust_device,
                    } => {
                        let (decision_tx, next_info) = {
                            let mut q = consent_queue_cmd.lock().unwrap();
                            let tx = if q.active.as_ref().is_some_and(|(aid, _)| *aid == id) {
                                q.active.take().map(|(_, req)| req.response_tx)
                            } else {
                                None
                            };
                            let next = if q.active.is_none() {
                                if let Some((nid, nreq)) = q.waiting.pop_front() {
                                    let info = TrayConsentInfo {
                                        id: nid,
                                        device_name: nreq.device_name.clone(),
                                        pin_code: nreq.pin_code.clone(),
                                        description: nreq.description.clone(),
                                        allows_trust: nreq.allows_trust,
                                    };
                                    q.active = Some((nid, nreq));
                                    Some(info)
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            (tx, next)
                        };
                        if let Some(tx) = decision_tx {
                            let _ = tx.send(ConsentDecision {
                                accept,
                                trust_device,
                            });
                        }
                        if let Some(tray) = tray_handle.as_ref() {
                            tray.update(|state| state.pending_consent = next_info);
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
                let identity = identity.clone();
                let trust_store = trust_store.clone();
                let notification_dedup = notification_dedup.clone();
                let save_dir = save_dir.clone();
                let session_cfg = SessionConfig {
                    pairing_mode: opts.pairing_mode,
                    clipboard_sync_enabled: clipboard_sync_enabled.load(Ordering::Relaxed),
                    notification_sync_enabled,
                    auto_accept_trusted,
                    save_dir: save_dir.clone(),
                    consent_tx: consent_tx.clone(),
                };
                tokio::spawn(async move {
                    match protocol::handle_connection(stream, identity, trust_store, session_cfg).await {
                        Ok(Some(IncomingEvent::ClipboardText { text, sender_name })) => {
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
                        Ok(Some(IncomingEvent::Notification { metadata, sender_name })) => {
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
                        Ok(Some(IncomingEvent::PairingQrReady { device_name, use_case, uri })) => {
                            println!(
                                "\n=== QuickDrop Pairing Request ===\nDevice:   {device_name}\nUse case: {}\nScan this QR code on your device (valid for 5 minutes):\n",
                                use_case.raw_value()
                            );
                            if let Some(qr) = pairing::render_terminal_qr(&uri) {
                                print!("{qr}");
                            }
                            println!("\nURI: {uri}\n=================================\n");
                        }
                        Ok(Some(IncomingEvent::PairingConfirmed { device_name, fingerprint, use_case })) => {
                            tracing::info!(
                                "paired with {device_name} (fingerprint={fingerprint}) for {}",
                                use_case.raw_value()
                            );
                            println!(
                                "\n[Paired] {device_name} ({fingerprint}) granted {}\n",
                                use_case.raw_value()
                            );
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
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("quickdrop_win=debug,info")),
        )
        .init();

    let Some(opts) = parse_cli_args(std::env::args().skip(1))? else {
        return Ok(());
    };

    let data_dir = storage::app_data_dir();
    let identity = Arc::new(identity::IdentityManager::load_or_create(
        &data_dir.join("identity.bin"),
    )?);
    let trust_store = Arc::new(trust::TrustStore::load(
        &data_dir.join("trusted_devices.bin"),
    )?);
    let endpoint_id = mdns::load_or_create_endpoint_id(&data_dir.join("endpoint_id.txt"))?;
    let hostname = mdns::local_hostname();

    if let Some(send_path) = opts.send_file {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_send_cli(
            SendRequest::File(send_path),
            opts.target,
            endpoint_id,
            hostname,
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
            identity,
            trust_store,
        ));
    }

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

    let clipboard_sync_enabled_initial = settings.clipboard_sync_enabled;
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
        assert_eq!(default.pairing_mode, PairingMode::Disabled);
        assert!(!default.no_tray);
        assert!(default.send_file.is_none());

        let pair = parse_cli_args(["--pair".to_string()]).unwrap().unwrap();
        assert_eq!(pair.pairing_mode, PairingMode::Any);

        let pair_clip = parse_cli_args(["--pair".to_string(), "clipboard_sync".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(
            pair_clip.pairing_mode,
            PairingMode::Only(PairingUseCase::ClipboardSync)
        );

        let pair_eq = parse_cli_args(["--pair=notification_sync".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(
            pair_eq.pairing_mode,
            PairingMode::Only(PairingUseCase::NotificationSync)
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

        assert!(parse_cli_args(["--help".to_string()]).unwrap().is_none());
        assert!(parse_cli_args(["--pair=bogus".to_string()]).is_err());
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
