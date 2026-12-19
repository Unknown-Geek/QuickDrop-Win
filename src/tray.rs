//! Lightweight Windows system tray UI built on `tray-icon` (with its
//! re-exported `muda` menu API) and a native Win32 message loop.
//!
//! Menu actions are forwarded over an unbounded channel to the tokio daemon so
//! the Win32 UI thread never blocks on network or disk I/O.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::UnboundedSender;

/// Snapshot of daemon state rendered in the tray menu.
#[derive(Debug, Clone)]
pub struct TrayState {
    pub port: u16,
    pub peers: Vec<(String, String)>,
    pub clipboard_sync_enabled: bool,
    pub relay_to_computers: bool,
    pub advertise_as_tablet: bool,
    pub pending_consent: Option<TrayConsentInfo>,
}

/// Incoming transfer summary displayed in the tray menu while waiting for
/// user approval.
#[derive(Debug, Clone)]
pub struct TrayConsentInfo {
    pub id: u64,
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
    pub allows_trust: bool,
}

/// User actions emitted by the tray menu back to the async coordinator.
#[derive(Debug)]
pub enum TrayCommand {
    ToggleClipboardSync,
    ToggleRelayToComputers,
    ToggleAdvertiseAsTablet,
    ConsentDecision {
        id: u64,
        accept: bool,
        trust_device: bool,
    },
    SendFile {
        endpoint_id: String,
        path: PathBuf,
    },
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

    const ID_CLIPBOARD_TOGGLE: &str = "clipboard_toggle";
    const ID_RELAY_TOGGLE: &str = "relay_toggle";
    const ID_TABLET_MODE_TOGGLE: &str = "tablet_mode_toggle";
    const ID_ACCEPT_ONCE: &str = "consent_accept_once";
    const ID_ACCEPT_TRUST: &str = "consent_accept_trust";
    const ID_DECLINE: &str = "consent_decline";
    const ID_OPEN_DOWNLOADS: &str = "open_downloads";
    const ID_QUIT: &str = "quit";
    const ID_SEND_PREFIX: &str = "send:";

    let state = Arc::new(Mutex::new(initial_state));
    let thread_id = unsafe { GetCurrentThreadId() };
    let controller = TrayController {
        state: state.clone(),
        thread_id,
    };

    let build_menu = |snapshot: &TrayState| -> (Menu, HashMap<String, String>) {
        let menu = Menu::new();
        let mut peer_ids = HashMap::new();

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
                    "Incoming from {} (PIN: {})",
                    consent.device_name, consent.pin_code
                ),
                false,
                None,
            );
            let desc = MenuItem::new(&consent.description, false, None);
            let accept_once = MenuItem::with_id(ID_ACCEPT_ONCE, "Accept Once", true, None);
            let accept_trust = MenuItem::with_id(
                ID_ACCEPT_TRUST,
                "Accept & Trust Device",
                consent.allows_trust,
                None,
            );
            let decline = MenuItem::with_id(ID_DECLINE, "Decline", true, None);
            let _ = menu.append(&header);
            let _ = menu.append(&desc);
            let _ = menu.append(&accept_once);
            let _ = menu.append(&accept_trust);
            let _ = menu.append(&decline);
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

        let advanced_menu = Submenu::new("Advanced (Mac)", true);
        let relay_item = CheckMenuItem::with_id(
            ID_RELAY_TOGGLE,
            "Relay Phone Sync to Mac",
            true,
            snapshot.relay_to_computers,
            None,
        );
        let tablet_item = CheckMenuItem::with_id(
            ID_TABLET_MODE_TOGGLE,
            "Advertise as Tablet (restart required)",
            true,
            snapshot.advertise_as_tablet,
            None,
        );
        let _ = advanced_menu.append(&relay_item);
        let _ = advanced_menu.append(&tablet_item);
        let _ = menu.append(&advanced_menu);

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
        let _ = menu.append(&PredefinedMenuItem::separator());
        let quit = MenuItem::with_id(ID_QUIT, "Quit", true, None);
        let _ = menu.append(&quit);

        (menu, peer_ids)
    };

    let initial_snapshot = state.lock().map(|g| g.clone()).unwrap();
    let (initial_menu, mut send_targets) = build_menu(&initial_snapshot);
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
    on_ready(controller);

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        while let Ok(event) = menu_events.try_recv() {
            let id = event.id.as_ref();
            if id == ID_CLIPBOARD_TOGGLE {
                let _ = cmd_tx.send(TrayCommand::ToggleClipboardSync);
            } else if id == ID_RELAY_TOGGLE {
                let _ = cmd_tx.send(TrayCommand::ToggleRelayToComputers);
            } else if id == ID_TABLET_MODE_TOGGLE {
                let _ = cmd_tx.send(TrayCommand::ToggleAdvertiseAsTablet);
            } else if id == ID_OPEN_DOWNLOADS {
                let _ = cmd_tx.send(TrayCommand::OpenDownloads);
            } else if id == ID_QUIT {
                let _ = cmd_tx.send(TrayCommand::Quit);
                return Ok(());
            } else if id == ID_ACCEPT_ONCE || id == ID_ACCEPT_TRUST || id == ID_DECLINE {
                let pending_id = state
                    .lock()
                    .ok()
                    .and_then(|s| s.pending_consent.as_ref().map(|c| c.id));
                if let Some(consent_id) = pending_id {
                    let (accept, trust_device) = match id {
                        ID_ACCEPT_ONCE => (true, false),
                        ID_ACCEPT_TRUST => (true, true),
                        _ => (false, false),
                    };
                    let _ = cmd_tx.send(TrayCommand::ConsentDecision {
                        id: consent_id,
                        accept,
                        trust_device,
                    });
                }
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
                let (next_menu, next_targets) = build_menu(&snapshot);
                send_targets = next_targets;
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
