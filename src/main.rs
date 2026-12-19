//! QuickDrop for Windows — async coordinator.
//!
//! Ties together mDNS discovery, the TCP listener, encrypted Quick Share
//! session handshakes, QR pairing, mirrored notification delivery, and
//! trust-gated two-way clipboard sync.

mod clipboard;
mod clipboard_sync;
mod crypto;
mod endpoint_info;
mod error;
mod frame;
mod identity;
mod mdns;
mod model;
mod nearby_connection;
mod notify;
mod pairing;
mod proto;
mod protocol;
mod secure_message;
mod storage;
mod trust;
mod ukey2;

use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tracing_subscriber::EnvFilter;

use crate::model::PairingUseCase;
use crate::pairing::PairingMode;

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<Option<PairingMode>> {
    let mut iter = args.into_iter().peekable();
    let mut pairing_mode = PairingMode::Disabled;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: quickdrop-win [--pair [notification_sync|clipboard_sync]]\n\n\
                     Options:\n\
                       --pair [use_case]  Approve incoming QR pairing setup requests and\n\
                                          print a scannable terminal QR code.\n\
                       -h, --help         Show this help text."
                );
                return Ok(None);
            }
            "--pair" => {
                let next_use_case = iter.peek().and_then(|s| PairingUseCase::from_raw(s));
                if let Some(use_case) = next_use_case {
                    let _ = iter.next();
                    pairing_mode = PairingMode::Only(use_case);
                } else {
                    pairing_mode = PairingMode::Any;
                }
            }
            other if other.starts_with("--pair=") => {
                let raw = &other["--pair=".len()..];
                let Some(use_case) = PairingUseCase::from_raw(raw) else {
                    bail!(
                        "invalid --pair value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                pairing_mode = PairingMode::Only(use_case);
            }
            other => bail!("unknown argument {other:?} (run with --help for usage)"),
        }
    }

    Ok(Some(pairing_mode))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("quickdrop_win=debug,info")),
        )
        .init();

    let Some(pairing_mode) = parse_cli_args(std::env::args().skip(1))? else {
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
    let local_endpoint_info =
        endpoint_info::EndpointInfo::new(&hostname, model::DeviceType::Computer);
    tracing::info!(
        "loaded device identity {} (hostname={hostname:?}, trusted_devices={})",
        identity.key_id_hex(),
        trust_store.trusted_certificates().len()
    );
    match pairing_mode {
        PairingMode::Disabled => {
            tracing::info!("pairing mode disabled (run with `--pair` to approve new devices)");
        }
        PairingMode::Any => {
            tracing::info!(
                "pairing mode active (any use case) — initiate pairing from Android/Mac to display a QR code"
            );
        }
        PairingMode::Only(use_case) => {
            tracing::info!(
                "pairing mode active ({}) — initiate pairing from Android/Mac to display a QR code",
                use_case.raw_value()
            );
        }
    }

    // Bind the TCP listener on an ephemeral port; the actual port is
    // advertised over mDNS once known.
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    tracing::info!("QuickDrop Windows daemon listening on TCP port {port}");

    let peers: Arc<RwLock<mdns::PeerRegistry>> = Arc::new(RwLock::new(mdns::PeerRegistry::new()));
    let clipboard_manager = clipboard::ClipboardManager::new();
    let notification_dedup = Arc::new(Mutex::new(notify::NotificationDeduplicator::new()));
    let clipboard_sync = clipboard_sync::ClipboardSyncCoordinator::new(
        peers.clone(),
        trust_store.clone(),
        identity.clone(),
        endpoint_id,
        hostname.clone(),
    );

    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let (clipboard_tx, mut clipboard_rx) = mpsc::channel::<String>(32);

    // Advertise ourselves and browse for other Quick Share devices.
    let mdns_config = mdns::MdnsConfig {
        endpoint_id,
        hostname,
        endpoint_info: local_endpoint_info,
        key_fingerprint: identity.key_id_hex(),
        capabilities: mdns::default_capabilities(),
        port,
    };
    let _mdns = mdns::start_mdns(&mdns_config, peer_tx)?;

    // Watch the local clipboard for changes.
    clipboard_manager.spawn_watcher(clipboard_tx);

    // Track discovered peers and prune offline entries on ServiceRemoved.
    let peers_writer = peers.clone();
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
                    peers_writer.write().await.upsert(peer);
                }
                mdns::PeerEvent::Removed { fullname } => {
                    if let Some(removed) = peers_writer.write().await.remove_by_fullname(&fullname)
                    {
                        tracing::info!(
                            "pruned offline peer: {} (id={}, addr={})",
                            removed.info.display_name(),
                            removed.endpoint_id,
                            removed.addr
                        );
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

    // Accept inbound connections until Ctrl+C.
    tracing::info!("ready — press Ctrl+C to stop");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, remote) = accepted?;
                tracing::info!("inbound connection from {remote}");
                let clipboard_manager = clipboard_manager.clone();
                let identity = identity.clone();
                let trust_store = trust_store.clone();
                let notification_dedup = notification_dedup.clone();
                tokio::spawn(async move {
                    match protocol::handle_connection(stream, identity, trust_store, pairing_mode).await {
                        Ok(Some(protocol::IncomingEvent::ClipboardText { text, sender_name })) => {
                            tracing::info!(
                                "incoming clipboard text from {sender_name} ({} bytes)",
                                text.len()
                            );
                            if let Err(e) = clipboard_manager.apply_remote_text(&text) {
                                tracing::warn!("failed to apply remote clipboard text: {e:#}");
                            } else {
                                notify::try_show_clipboard_notification(&text, Some(&sender_name));
                            }
                        }
                        Ok(Some(protocol::IncomingEvent::Notification { metadata, sender_name })) => {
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
                        Ok(Some(protocol::IncomingEvent::PairingQrReady { device_name, use_case, uri })) => {
                            println!(
                                "\n=== QuickDrop Pairing Request ===\nDevice:   {device_name}\nUse case: {}\nScan this QR code on your device (valid for 5 minutes):\n",
                                use_case.raw_value()
                            );
                            if let Some(qr) = pairing::render_terminal_qr(&uri) {
                                print!("{qr}");
                            }
                            println!("\nURI: {uri}\n=================================\n");
                        }
                        Ok(Some(protocol::IncomingEvent::PairingConfirmed { device_name, fingerprint, use_case })) => {
                            tracing::info!(
                                "paired with {device_name} (fingerprint={fingerprint}) for {}",
                                use_case.raw_value()
                            );
                            println!(
                                "\n[Paired] {device_name} ({fingerprint}) granted {}\n",
                                use_case.raw_value()
                            );
                        }
                        Ok(Some(protocol::IncomingEvent::FileTransfer { filename, size })) => {
                            tracing::info!("incoming file: {filename} ({size} bytes)");
                        }
                        Ok(None) => {
                            tracing::debug!("connection finished without a decoded event");
                        }
                        Err(e) => tracing::error!("connection error: {e:#}"),
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down");
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_parse_pairing_modes() {
        assert_eq!(
            parse_cli_args(Vec::<String>::new()).unwrap(),
            Some(PairingMode::Disabled)
        );
        assert_eq!(
            parse_cli_args(["--pair".to_string()]).unwrap(),
            Some(PairingMode::Any)
        );
        assert_eq!(
            parse_cli_args(["--pair".to_string(), "clipboard_sync".to_string()]).unwrap(),
            Some(PairingMode::Only(PairingUseCase::ClipboardSync))
        );
        assert_eq!(
            parse_cli_args(["--pair=notification_sync".to_string()]).unwrap(),
            Some(PairingMode::Only(PairingUseCase::NotificationSync))
        );
        assert_eq!(parse_cli_args(["--help".to_string()]).unwrap(), None);
        assert!(parse_cli_args(["--pair=bogus".to_string()]).is_err());
        assert!(parse_cli_args(["--unknown".to_string()]).is_err());
    }
}
