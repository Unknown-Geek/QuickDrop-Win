//! Lightweight Windows system tray UI built on `tray-icon` (with its
//! re-exported `muda` menu API) and a native Win32 message loop.
//!
//! Menu actions are forwarded over an unbounded channel to the tokio daemon so
//! the Win32 UI thread never blocks on network or disk I/O.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::UnboundedSender;

use crate::model::PairingUseCase;
use crate::trust::TrustedCertificate;

/// Trusted device entry rendered inside the `Trusted Devices` tray submenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayTrustedDevice {
    pub fingerprint: String,
    pub display_name: String,
    pub menu_label: String,
    pub grants_label: String,
}

/// Formats active [`PairingUseCase`] grants into a human-readable read-only label.
pub fn format_grants_label(grants: &HashSet<PairingUseCase>) -> String {
    let mut labels = Vec::new();
    if grants.contains(&PairingUseCase::ClipboardSync) {
        labels.push("Clipboard Sync");
    }
    if grants.contains(&PairingUseCase::NotificationSync) {
        labels.push("Notification Sync");
    }
    if labels.is_empty() {
        "Grants: None".to_string()
    } else {
        format!("Grants: {}", labels.join(", "))
    }
}

/// Builds sorted tray submenu entries from trusted certificates, appending a
/// short fingerprint only when two or more devices share a name.
pub fn build_trusted_device_entries(
    certs: &[(String, TrustedCertificate)],
) -> Vec<TrayTrustedDevice> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, cert) in certs {
        let key = cert.device.display_name().trim().to_ascii_lowercase();
        *counts.entry(key).or_default() += 1;
    }

    let mut entries: Vec<TrayTrustedDevice> = certs
        .iter()
        .map(|(fp, cert)| {
            let name = cert.device.display_name().trim().to_string();
            let key = name.to_ascii_lowercase();
            let short_fp = &fp[..fp.len().min(6)];
            let menu_label = if counts.get(&key).copied().unwrap_or(0) > 1 {
                format!("{name} ({short_fp})")
            } else {
                name.clone()
            };
            TrayTrustedDevice {
                fingerprint: fp.clone(),
                display_name: name,
                menu_label,
                grants_label: format_grants_label(&cert.granted_use_cases),
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        a.menu_label
            .to_ascii_lowercase()
            .cmp(&b.menu_label.to_ascii_lowercase())
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    entries
}

/// Snapshot of daemon state rendered in the tray menu.
#[derive(Debug, Clone)]
pub struct TrayState {
    pub port: u16,
    pub peers: Vec<(String, String)>,
    pub trusted_devices: Vec<TrayTrustedDevice>,
    pub clipboard_sync_enabled: bool,
    pub allow_pairing_requests: bool,
    pub pending_consent: Option<TrayConsentInfo>,
}

/// Incoming transfer summary displayed in the tray menu/tooltip while waiting
/// for user approval.
#[derive(Debug, Clone)]
pub struct TrayConsentInfo {
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
}

/// User actions emitted by the tray menu back to the async coordinator.
#[derive(Debug)]
pub enum TrayCommand {
    ToggleAllowPairingRequests,
    ToggleClipboardSync,
    ForgetDevice { fingerprint: String },
    SendFile { endpoint_id: String, path: PathBuf },
    OpenDownloads,
    Quit,
}

/// Thread-safe handle used by async tasks to push updates into the tray menu
/// or request shutdown.
#[derive(Clone)]
pub struct TrayController {
    state: Arc<Mutex<TrayState>>,
    #[cfg(windows)]
    thread_id: u32,
}

impl TrayController {
    pub fn update(&self, update_fn: impl FnOnce(&mut TrayState)) {
        if let Ok(mut guard) = self.state.lock() {
            update_fn(&mut guard);
        }
        self.notify_refresh();
    }

    #[cfg(windows)]
    pub fn notify_refresh(&self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_APP};
        const WM_TRAY_REFRESH: u32 = WM_APP + 1;
        unsafe {
            PostThreadMessageW(self.thread_id, WM_TRAY_REFRESH, 0, 0);
        }
    }

    #[cfg(not(windows))]
    pub fn notify_refresh(&self) {}

    #[cfg(windows)]
    pub fn shutdown(&self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_QUIT};
        unsafe {
            PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
        }
    }

    #[cfg(not(windows))]
    pub fn shutdown(&self) {}
}

/// Builds a 32x32 RGBA rounded droplet icon for the system tray without
/// requiring external `.ico` files.
#[cfg(windows)]
fn build_tray_icon() -> Option<tray_icon::Icon> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let fx = (x as f32 + 0.5) / size as f32;
            let fy = (y as f32 + 0.5) / size as f32;
            let dx = fx - 0.5;
            let dy = fy - 0.5;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist <= 0.46 {
                // Simple blue-teal circle with a crisp white inner drop motif.
                let is_drop_head = ((fx - 0.5) * (fx - 0.5) + (fy - 0.57) * (fy - 0.57)) < 0.042;
                let is_drop_tip =
                    (0.25..=0.58).contains(&fy) && (fx - 0.5).abs() <= (fy - 0.24) * 0.58;
                let (r, g, b) = if is_drop_head || is_drop_tip {
                    (255, 255, 255)
                } else {
                    (26, 115, 232)
                };
                let idx = (y * size + x) * 4;
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            }
        }
    }
    tray_icon::Icon::from_rgba(rgba, size as u32, size as u32).ok()
}

/// Creates a [`TrayController`] bound to the current OS thread and runs the
/// Win32 message loop until `Quit` or `shutdown()` is invoked.
#[cfg(windows)]
pub fn run_tray_loop(
    initial_state: TrayState,
    cmd_tx: UnboundedSender<TrayCommand>,
    on_ready: impl FnOnce(TrayController),
) -> anyhow::Result<()> {
    use std::collections::HashMap;
    use tray_icon::menu::{
        CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
    };
    use tray_icon::TrayIconBuilder;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, TranslateMessage, MSG, WM_APP, WM_QUIT,
    };

    const WM_TRAY_REFRESH: u32 = WM_APP + 1;

    const ID_ALLOW_PAIRING_TOGGLE: &str = "allow_pairing_toggle";
    const ID_CLIPBOARD_TOGGLE: &str = "clipboard_toggle";
    const ID_OPEN_DOWNLOADS: &str = "open_downloads";
    const ID_CHECK_UPDATES: &str = "check_updates";
    const ID_QUIT: &str = "quit";
    const ID_SEND_PREFIX: &str = "send:";
    const ID_FORGET_PREFIX: &str = "forget:";

    let state = Arc::new(Mutex::new(initial_state));
    let thread_id = unsafe { GetCurrentThreadId() };
    let controller = TrayController {
        state: state.clone(),
        thread_id,
    };

    struct BuiltTrayMenu {
        menu: Menu,
        send_targets: HashMap<String, String>,
        forget_targets: HashMap<String, (String, String)>,
    }

    let build_menu = |snapshot: &TrayState| -> BuiltTrayMenu {
        let menu = Menu::new();
        let mut peer_ids = HashMap::new();
        let mut forget_ids = HashMap::new();

        let status = MenuItem::new(
            format!("QuickDrop — Listening (port {})", snapshot.port),
            false,
            None,
        );
        let peer_count = MenuItem::new(
            format!("Discovered peers: {}", snapshot.peers.len()),
            false,
            None,
        );
        let _ = menu.append(&status);
        let _ = menu.append(&peer_count);
        let _ = menu.append(&PredefinedMenuItem::separator());

        if let Some(consent) = snapshot.pending_consent.as_ref() {
            let header = MenuItem::new(
                format!(
                    "Approval open: {} (PIN {})",
                    consent.device_name, consent.pin_code
                ),
                false,
                None,
            );
            let desc = MenuItem::new(&consent.description, false, None);
            let _ = menu.append(&header);
            let _ = menu.append(&desc);
            let _ = menu.append(&PredefinedMenuItem::separator());
        }

        let clipboard_item = CheckMenuItem::with_id(
            ID_CLIPBOARD_TOGGLE,
            "Clipboard Sync",
            true,
            snapshot.clipboard_sync_enabled,
            None,
        );
        let _ = menu.append(&clipboard_item);

        let allow_pairing_item = CheckMenuItem::with_id(
            ID_ALLOW_PAIRING_TOGGLE,
            "Allow Pairing Requests",
            true,
            snapshot.allow_pairing_requests,
            None,
        );
        let _ = menu.append(&allow_pairing_item);

        let trusted_submenu = Submenu::new("Trusted Devices", true);
        if snapshot.trusted_devices.is_empty() {
            let empty = MenuItem::new("(No trusted devices)", false, None);
            let _ = trusted_submenu.append(&empty);
        } else {
            for dev in &snapshot.trusted_devices {
                let dev_submenu = Submenu::new(&dev.menu_label, true);
                let grants_item = MenuItem::new(&dev.grants_label, false, None);
                let _ = dev_submenu.append(&grants_item);
                let _ = dev_submenu.append(&PredefinedMenuItem::separator());
                let menu_id = format!("{ID_FORGET_PREFIX}{}", dev.fingerprint);
                forget_ids.insert(
                    menu_id.clone(),
                    (dev.fingerprint.clone(), dev.display_name.clone()),
                );
                let forget_item =
                    MenuItem::with_id(MenuId::new(menu_id), "Forget Device", true, None);
                let _ = dev_submenu.append(&forget_item);
                let _ = trusted_submenu.append(&dev_submenu);
            }
        }
        let _ = menu.append(&trusted_submenu);

        let send_submenu = Submenu::new("Send File...", !snapshot.peers.is_empty());
        if snapshot.peers.is_empty() {
            let empty = MenuItem::new("No peers discovered yet", false, None);
            let _ = send_submenu.append(&empty);
        } else {
            for (endpoint_id, label) in &snapshot.peers {
                let menu_id = format!("{ID_SEND_PREFIX}{endpoint_id}");
                peer_ids.insert(menu_id.clone(), endpoint_id.clone());
                let item = MenuItem::with_id(MenuId::new(menu_id), label, true, None);
                let _ = send_submenu.append(&item);
            }
        }
        let _ = menu.append(&send_submenu);

        let open_dl = MenuItem::with_id(ID_OPEN_DOWNLOADS, "Open Downloads Folder", true, None);
        let _ = menu.append(&open_dl);
        let check_updates = MenuItem::with_id(ID_CHECK_UPDATES, "Check for Updates...", true, None);
        let _ = menu.append(&check_updates);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let quit = MenuItem::with_id(ID_QUIT, "Quit", true, None);
        let _ = menu.append(&quit);

        BuiltTrayMenu {
            menu,
            send_targets: peer_ids,
            forget_targets: forget_ids,
        }
    };

    let initial_snapshot = state.lock().map(|g| g.clone()).unwrap();
    let BuiltTrayMenu {
        menu: initial_menu,
        mut send_targets,
        mut forget_targets,
    } = build_menu(&initial_snapshot);
    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(initial_menu))
        .with_tooltip(format!(
            "QuickDrop — {} peer(s)",
            initial_snapshot.peers.len()
        ));
    if let Some(icon) = build_tray_icon() {
        builder = builder.with_icon(icon);
    }
    let tray_icon = builder
        .build()
        .map_err(|e| anyhow::anyhow!("failed to create system tray icon: {e}"))?;

    let menu_events = MenuEvent::receiver();
    let update_check_in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
    on_ready(controller);

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        while let Ok(event) = menu_events.try_recv() {
            let id = event.id.as_ref();
            if id == ID_ALLOW_PAIRING_TOGGLE {
                let _ = cmd_tx.send(TrayCommand::ToggleAllowPairingRequests);
            } else if id == ID_CLIPBOARD_TOGGLE {
                let _ = cmd_tx.send(TrayCommand::ToggleClipboardSync);
            } else if id == ID_OPEN_DOWNLOADS {
                let _ = cmd_tx.send(TrayCommand::OpenDownloads);
            } else if id == ID_CHECK_UPDATES {
                use std::sync::atomic::Ordering;
                if update_check_in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    let flag = update_check_in_flight.clone();
                    std::thread::spawn(move || {
                        let result = crate::updater::check_for_updates();
                        if let Err(ref e) = result {
                            tracing::warn!("update check failed: {e}");
                        }
                        crate::updater::show_update_dialog(&result);
                        flag.store(false, Ordering::SeqCst);
                    });
                }
            } else if id == ID_QUIT {
                let _ = cmd_tx.send(TrayCommand::Quit);
                return Ok(());
            } else if let Some((fingerprint, device_name)) = forget_targets.get(id).cloned() {
                let tx = cmd_tx.clone();
                std::thread::spawn(move || {
                    let short_fp = &fingerprint[..fingerprint.len().min(6)];
                    if crate::ui_win::confirm_forget_device_dialog(&device_name, short_fp) {
                        let _ = tx.send(TrayCommand::ForgetDevice { fingerprint });
                    }
                });
            } else if let Some(endpoint_id) = send_targets.get(id).cloned() {
                let tx = cmd_tx.clone();
                std::thread::spawn(move || {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        let _ = tx.send(TrayCommand::SendFile { endpoint_id, path });
                    }
                });
            }
        }

        let ret = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 || msg.message == WM_QUIT {
            break;
        }
        if msg.message == WM_TRAY_REFRESH {
            if let Ok(snapshot) = state.lock().map(|g| g.clone()) {
                let BuiltTrayMenu {
                    menu: next_menu,
                    send_targets: next_targets,
                    forget_targets: next_forget_targets,
                } = build_menu(&snapshot);
                send_targets = next_targets;
                forget_targets = next_forget_targets;
                tray_icon.set_menu(Some(Box::new(next_menu)));
                let tooltip = if let Some(consent) = snapshot.pending_consent.as_ref() {
                    format!(
                        "QuickDrop — Incoming from {} (PIN {})",
                        consent.device_name, consent.pin_code
                    )
                } else {
                    format!(
                        "QuickDrop — port {}, {} peer(s)",
                        snapshot.port,
                        snapshot.peers.len()
                    )
                };
                let _ = tray_icon.set_tooltip(Some(tooltip));
            }
            continue;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn run_tray_loop(
    _initial_state: TrayState,
    _cmd_tx: UnboundedSender<TrayCommand>,
    on_ready: impl FnOnce(TrayController),
) -> anyhow::Result<()> {
    on_ready(TrayController {
        state: Arc::new(Mutex::new(_initial_state)),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{build_trusted_device_entries, format_grants_label};
    use crate::model::{DeviceType, PairingUseCase, RemoteDeviceInfo};
    use crate::trust::TrustedCertificate;

    fn cert_with(name: &str, grants: &[PairingUseCase]) -> TrustedCertificate {
        TrustedCertificate {
            device: RemoteDeviceInfo::new(
                Some(name.into()),
                Some(DeviceType::Phone),
                None,
                true,
                None,
                grants.contains(&PairingUseCase::NotificationSync),
                grants.contains(&PairingUseCase::ClipboardSync),
            ),
            creation_date_ms: 0,
            certificate_data: Vec::new(),
            granted_use_cases: grants.iter().copied().collect(),
        }
    }

    #[test]
    fn format_grants_label_handles_all_combinations() {
        let mut grants = HashSet::new();
        assert_eq!(format_grants_label(&grants), "Grants: None");
        grants.insert(PairingUseCase::ClipboardSync);
        assert_eq!(format_grants_label(&grants), "Grants: Clipboard Sync");
        grants.insert(PairingUseCase::NotificationSync);
        assert_eq!(
            format_grants_label(&grants),
            "Grants: Clipboard Sync, Notification Sync"
        );
        grants.remove(&PairingUseCase::ClipboardSync);
        assert_eq!(format_grants_label(&grants), "Grants: Notification Sync");
    }

    #[test]
    fn build_trusted_device_entries_disambiguates_duplicate_names() {
        assert!(build_trusted_device_entries(&[]).is_empty());

        let certs = vec![
            (
                "aa1122334455".into(),
                cert_with("Pixel 8", &[PairingUseCase::ClipboardSync]),
            ),
            ("bb6677889900".into(), cert_with("pixel 8", &[])),
            (
                "ccddeeff0011".into(),
                cert_with("Shravan", &[PairingUseCase::NotificationSync]),
            ),
        ];
        let entries = build_trusted_device_entries(&certs);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].menu_label, "Pixel 8 (aa1122)");
        assert_eq!(entries[0].grants_label, "Grants: Clipboard Sync");
        assert_eq!(entries[1].menu_label, "pixel 8 (bb6677)");
        assert_eq!(entries[1].grants_label, "Grants: None");
        assert_eq!(entries[2].menu_label, "Shravan");
        assert_eq!(entries[2].grants_label, "Grants: Notification Sync");
    }
}
