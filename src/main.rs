//! QuickDrop for Windows — async coordinator.
//!
//! Ties together mDNS discovery, the TCP listener, encrypted Quick Share
//! session handshakes, clipboard watching, and toast notifications.

mod clipboard;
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

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("quickdrop_win=debug,info")),
        )
        .init();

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
        "loaded device identity {} (hostname={hostname:?})",
        identity.key_id_hex()
    );

    // Bind the TCP listener on an ephemeral port; the actual port is
    // advertised over mDNS once known.
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    tracing::info!("QuickDrop Windows daemon listening on TCP port {port}");

    let peers: Arc<RwLock<mdns::PeerRegistry>> = Arc::new(RwLock::new(mdns::PeerRegistry::new()));
    let clipboard_manager = clipboard::ClipboardManager::new();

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

    // Broadcast local clipboard changes to every discovered peer.
    let peers_reader = peers.clone();
    tokio::spawn(async move {
        while let Some(text) = clipboard_rx.recv().await {
            let targets: Vec<SocketAddr> = peers_reader.read().await.addresses();
            if targets.is_empty() {
                tracing::debug!("clipboard changed but no peers are known yet");
                continue;
            }
            for addr in targets {
                if let Err(e) = protocol::send_clipboard_text(addr, &text).await {
                    tracing::warn!("failed to push clipboard to {addr}: {e:#}");
                }
            }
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
                tokio::spawn(async move {
                    match protocol::handle_connection(stream, identity, trust_store).await {
                        Ok(Some(protocol::IncomingEvent::ClipboardText(text))) => {
                            // Safety precaution: log first, act once decoding is verified.
                            tracing::info!("incoming clipboard text: {text:?}");
                            if let Err(e) = clipboard_manager.apply_remote_text(&text) {
                                tracing::warn!("failed to apply remote clipboard text: {e:#}");
                            }
                        }
                        Ok(Some(protocol::IncomingEvent::Notification { app_name, title, body })) => {
                            tracing::info!(
                                "incoming notification from {app_name}: {title} — {body}"
                            );
                            notify::try_show_phone_notification(&app_name, &title, &body);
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
