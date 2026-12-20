//! Async handler for commands emitted by the Windows system tray thread.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, RwLock};

use crate::endpoint_info::EndpointInfo;
use crate::pairing::PairingMode;
use crate::tray::{TrayCommand, TrayController};
use crate::{identity, mdns, notify, pairing, protocol, settings, transfer, tray, trust, ui};

pub(super) struct SendTargetContext {
    pub peers: Arc<RwLock<mdns::PeerRegistry>>,
    pub identity: Arc<identity::IdentityManager>,
    pub trust_store: Arc<trust::TrustStore>,
    pub endpoint_id: [u8; 4],
    pub local_endpoint_info: EndpointInfo,
}

pub(super) fn spawn_send_files_to_target(
    target_id: String,
    paths: Vec<PathBuf>,
    ctx: SendTargetContext,
) {
    tokio::spawn(async move {
        let peer_opt = ctx.peers.read().await.get(&target_id).cloned();
        let Some(peer) = peer_opt else {
            notify::try_show_status_notification(
                "QuickDrop send failed",
                "Device is no longer nearby",
                "",
            );
            return;
        };
        let name = peer.info.display_name().to_string();
        match protocol::send_files_any(
            &peer.all_addrs(),
            &ctx.endpoint_id,
            &ctx.local_endpoint_info,
            &ctx.identity,
            &ctx.trust_store,
            &paths,
        )
        .await
        {
            Ok((_, working_addr)) => {
                if let Some(fp) = peer.info.key_fingerprint.as_deref() {
                    ctx.peers
                        .write()
                        .await
                        .promote_working_addr(fp, working_addr);
                }
                let summary = if paths.len() == 1 {
                    paths[0]
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file")
                        .to_string()
                } else {
                    format!("{} files", paths.len())
                };
                tracing::info!("sent {} file(s) to {name} ({working_addr})", paths.len());
                notify::try_show_status_notification(
                    "File sent",
                    &format!("Sent to {name}"),
                    &summary,
                );
            }
            Err(e) => {
                tracing::warn!("failed to send file(s) to {name}: {e:#}");
                notify::try_show_status_notification(
                    "QuickDrop send failed",
                    &format!("Could not send to {name}"),
                    &e.to_string(),
                );
            }
        }
    });
}

pub(super) struct TrayCommandContext {
    pub tray: Option<TrayController>,
    pub peers: Arc<RwLock<mdns::PeerRegistry>>,
    pub clipboard_sync_enabled: Arc<AtomicBool>,
    pub allow_pairing_state: Arc<AtomicBool>,
    pub pairing_mode_state: Arc<Mutex<PairingMode>>,
    pub active_pairing: pairing::ActivePairingGuard,
    pub active_qr_window: Arc<Mutex<Option<(u64, ui::QrWindowHandle)>>>,
    pub identity: Arc<identity::IdentityManager>,
    pub trust_store: Arc<trust::TrustStore>,
    pub endpoint_id: [u8; 4],
    pub local_endpoint_info: EndpointInfo,
    pub save_dir: PathBuf,
    pub settings: settings::Settings,
    pub settings_path: PathBuf,
    pub quit_tx: mpsc::Sender<()>,
}

pub(super) fn spawn_tray_command_task(
    mut rx: mpsc::UnboundedReceiver<TrayCommand>,
    ctx: TrayCommandContext,
) {
    let TrayCommandContext {
        tray: tray_handle,
        peers: peers_cmd,
        clipboard_sync_enabled: clip_enabled,
        allow_pairing_state: allow_pairing_cmd,
        pairing_mode_state: pairing_mode_cmd,
        active_pairing: active_pairing_cmd,
        active_qr_window: active_qr_cmd,
        identity: identity_cmd,
        trust_store: trust_cmd,
        endpoint_id,
        local_endpoint_info: ep_info_cmd,
        save_dir: save_dir_cmd,
        settings: mut settings_cmd,
        settings_path: settings_path_cmd,
        quit_tx,
    } = ctx;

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
                    tracing::info!("clipboard sync {}", if next { "enabled" } else { "paused" });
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
                    spawn_send_files_to_target(
                        target_id,
                        vec![path],
                        SendTargetContext {
                            peers: peers_cmd.clone(),
                            identity: identity_cmd.clone(),
                            trust_store: trust_cmd.clone(),
                            endpoint_id,
                            local_endpoint_info: ep_info_cmd.clone(),
                        },
                    );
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
