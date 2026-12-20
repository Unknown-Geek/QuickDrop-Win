//! Dispatch of decoded inbound protocol events (clipboard, URLs, Wi-Fi,
//! mirrored notifications, QR pairing lifecycle, and completed file transfers).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::RwLock;

use crate::model::PairingUseCase;
use crate::protocol::IncomingEvent;
use crate::{clipboard, mdns, notify, pairing, transfer, trust, ui};

pub(super) struct InboundEventContext {
    pub remote: SocketAddr,
    pub clipboard_manager: clipboard::ClipboardManager,
    pub notification_dedup: Arc<Mutex<notify::NotificationDeduplicator>>,
    pub save_dir: PathBuf,
    pub peers: Arc<RwLock<mdns::PeerRegistry>>,
    pub active_pairing: pairing::ActivePairingGuard,
    pub active_qr_window: Arc<Mutex<Option<(u64, ui::QrWindowHandle)>>>,
    pub trust_store: Arc<trust::TrustStore>,
    pub use_gui_qr: bool,
}

pub(super) async fn handle_inbound_event(outcome: Option<IncomingEvent>, ctx: InboundEventContext) {
    let InboundEventContext {
        remote,
        clipboard_manager,
        notification_dedup,
        save_dir,
        peers,
        active_pairing,
        active_qr_window,
        trust_store,
        use_gui_qr,
    } = ctx;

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
            tracing::info!("incoming URL from {sender_name} ({} bytes)", url.len());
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
        Some(IncomingEvent::WifiCredentials {
            ssid,
            password,
            sender_name,
        }) => {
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
        Some(IncomingEvent::Notification {
            metadata,
            sender_name,
        }) => {
            let formatted = notify::format_mirrored_notification(&metadata, Some(&sender_name));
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
                    let active_pairing_cancel = active_pairing.clone();
                    let active_qr_cancel = active_qr_window.clone();
                    let trust_cancel = trust_store.clone();
                    let handle = ui::show_qr_window(
                        ui::QrPopupRequest {
                            device_name,
                            use_case,
                            pin_code,
                            matrix,
                        },
                        move || {
                            if active_pairing_cancel.cancel(session_id, &trust_cancel) {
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
                    if let Ok(mut slot) = active_qr_window.lock() {
                        *slot = Some((session_id, handle));
                    }
                } else {
                    active_pairing.cancel(session_id, &trust_store);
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
        Some(IncomingEvent::PairingConfirmed {
            device_name,
            fingerprint,
            use_case,
        }) => {
            peers
                .write()
                .await
                .record_observed_addr(&fingerprint, remote);
            if let Some((_, handle)) = active_qr_window
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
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
            if let Some((_, handle)) = active_qr_window
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
            {
                handle.close();
            }
            tracing::warn!("pairing failed with {device_name}: {reason}");
            notify::try_show_status_notification("Pairing failed", &device_name, reason);
        }
        Some(IncomingEvent::FileTransferComplete {
            sender_name,
            saved_files,
        }) => {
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
}
