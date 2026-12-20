//! Two-way Windows clipboard synchronization with echo prevention.
//!
//! The manager keeps the last text seen on the clipboard. When remote text is
//! applied, the value is recorded *before* writing to the clipboard so the
//! local watcher cannot observe it as a "new" local change and bounce it back
//! to the peer (the classic clipboard ping-pong loop).

use anyhow::{anyhow, Result};
use arboard::Clipboard;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Poll interval for non-Windows fallback watchers.
#[cfg(not(windows))]
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Number of quick retries when Windows fires `WM_CLIPBOARDUPDATE` while
/// another app briefly holds the clipboard lock.
#[cfg(windows)]
const READ_ATTEMPTS: u32 = 4;

/// How often a clipboard write is retried when another app holds the
/// clipboard lock (Windows returns a sharing violation in that case).
const WRITE_ATTEMPTS: u32 = 5;

#[derive(Clone)]
pub struct ClipboardManager {
    last_text: Arc<Mutex<String>>,
}

impl ClipboardManager {
    pub fn new() -> Self {
        Self {
            last_text: Arc::new(Mutex::new(String::new())),
        }
    }

    /// Applies text received from a peer without echoing it back out.
    ///
    /// The echo-suppression state is updated before the clipboard write. If
    /// the write fails, the previous state is restored so a later local copy
    /// is still detected.
    pub fn apply_remote_text(&self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }

        let previous = {
            let mut last = self
                .last_text
                .lock()
                .map_err(|_| anyhow!("clipboard state mutex poisoned"))?;
            if *last == text {
                return Ok(());
            }
            std::mem::replace(&mut *last, text.to_string())
        };

        if let Err(e) = set_clipboard_text(text) {
            // Restore the marker so the local copy is re-broadcast later.
            if let Ok(mut last) = self.last_text.lock() {
                *last = previous;
            }
            return Err(e);
        }

        tracing::debug!("applied remote clipboard text ({} bytes)", text.len());
        Ok(())
    }

    /// Watches the Windows clipboard using an event-driven `WM_CLIPBOARDUPDATE`
    /// message-only window (`AddClipboardFormatListener`) and forwards local
    /// changes to `tx`. Falls back to polling on non-Windows targets.
    ///
    /// Runs on a dedicated OS thread because `arboard`'s clipboard handle is
    /// not `Send` and the Win32 listener requires a thread message loop.
    pub fn spawn_watcher(&self, tx: Sender<String>) {
        let last_text = self.last_text.clone();
        #[cfg(windows)]
        std::thread::spawn(move || run_win32_clipboard_listener(last_text, tx));

        #[cfg(not(windows))]
        std::thread::spawn(move || {
            let mut clipboard = match Clipboard::new() {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("failed to open clipboard: {e}");
                    return;
                }
            };

            let mut baseline_pending = true;
            loop {
                match clipboard.get_text() {
                    Ok(current) => {
                        let changed = {
                            let mut last = match last_text.lock() {
                                Ok(last) => last,
                                Err(_) => {
                                    tracing::error!("clipboard state mutex poisoned");
                                    return;
                                }
                            };
                            record_observed_text(&mut last, &current, &mut baseline_pending)
                        };

                        if changed {
                            tracing::debug!("local clipboard changed ({} bytes)", current.len());
                            if tx.blocking_send(current).is_err() {
                                tracing::warn!("clipboard channel closed, watcher stopping");
                                return;
                            }
                        }
                    }
                    Err(arboard::Error::ContentNotAvailable) => {
                        baseline_pending = false;
                    }
                    Err(e) => {
                        tracing::trace!("clipboard read skipped: {e}");
                    }
                }

                std::thread::sleep(POLL_INTERVAL);
            }
        });
    }
}

#[cfg(windows)]
fn run_win32_clipboard_listener(last_text: Arc<Mutex<String>>, tx: Sender<String>) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::DataExchange::{
        AddClipboardFormatListener, RemoveClipboardFormatListener,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
        TranslateMessage, CREATESTRUCTW, GWLP_USERDATA, HWND_MESSAGE, MSG, WM_APP,
        WM_CLIPBOARDUPDATE, WM_CREATE, WM_DESTROY, WM_NCDESTROY, WNDCLASSW,
    };

    const WM_APP_SEED_BASELINE: u32 = WM_APP + 20;

    struct WatcherState {
        clipboard: Clipboard,
        last_text: Arc<Mutex<String>>,
        baseline_pending: bool,
        tx: Sender<String>,
        listener_registered: bool,
    }

    fn read_and_forward(state: &mut WatcherState) -> bool {
        if state.tx.is_closed() {
            return false;
        }
        for attempt in 0..READ_ATTEMPTS {
            match state.clipboard.get_text() {
                Ok(current) => {
                    let changed = {
                        let mut last = match state.last_text.lock() {
                            Ok(last) => last,
                            Err(_) => {
                                tracing::error!("clipboard state mutex poisoned");
                                return false;
                            }
                        };
                        record_observed_text(&mut last, &current, &mut state.baseline_pending)
                    };
                    if changed {
                        tracing::debug!("local clipboard changed ({} bytes)", current.len());
                        if state.tx.blocking_send(current).is_err() {
                            tracing::warn!("clipboard channel closed, watcher stopping");
                            return false;
                        }
                    }
                    return true;
                }
                Err(arboard::Error::ContentNotAvailable) => {
                    // Clipboard is empty or holds non-text content; baseline is
                    // established so the next copied text broadcasts.
                    state.baseline_pending = false;
                    return true;
                }
                Err(e) => {
                    if attempt + 1 < READ_ATTEMPTS {
                        std::thread::sleep(Duration::from_millis(20));
                    } else {
                        tracing::trace!("clipboard read skipped after {READ_ATTEMPTS} tries: {e}");
                    }
                }
            }
        }
        true
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CREATE => {
                let cs = &*(lparam as *const CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
                0
            }
            WM_APP_SEED_BASELINE | WM_CLIPBOARDUPDATE => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WatcherState;
                if !ptr.is_null() && !read_and_forward(&mut *ptr) {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WatcherState;
                if !ptr.is_null() && (*ptr).listener_registered {
                    RemoveClipboardFormatListener(hwnd);
                    (*ptr).listener_registered = false;
                }
                PostQuitMessage(0);
                0
            }
            WM_NCDESTROY => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WatcherState;
                if !ptr.is_null() {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Box::from_raw(ptr));
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let clipboard = match Clipboard::new() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("failed to open clipboard: {e}");
            return;
        }
    };

    let state_ptr = Box::into_raw(Box::new(WatcherState {
        clipboard,
        last_text,
        baseline_pending: true,
        tx,
        listener_registered: false,
    }));

    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name: Vec<u16> = std::ffi::OsStr::new("QuickDropClipboardWatcher")
            .encode_wide()
            .chain([0])
            .collect();
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            state_ptr as _,
        );
        if hwnd.is_null() {
            tracing::error!("failed to create clipboard listener message window");
            drop(Box::from_raw(state_ptr));
            return;
        }

        if AddClipboardFormatListener(hwnd) == 0 {
            tracing::error!("AddClipboardFormatListener failed");
            DestroyWindow(hwnd);
            return;
        }
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WatcherState;
        if !ptr.is_null() {
            (*ptr).listener_registered = true;
        }
        // Seed the initial clipboard baseline after registering the listener so
        // pre-existing text is not broadcast and no update is missed in between.
        PostMessageW(hwnd, WM_APP_SEED_BASELINE, 0, 0);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

impl Default for ClipboardManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Updates `last_text` with the latest observed clipboard value and returns
/// `true` if it should be broadcast to peers. The first observation only seeds
/// the baseline so pre-existing clipboard contents at startup are not sent.
fn record_observed_text(
    last_text: &mut String,
    current: &str,
    baseline_pending: &mut bool,
) -> bool {
    let was_baseline = std::mem::replace(baseline_pending, false);
    if current.is_empty() {
        return false;
    }
    if was_baseline && last_text.is_empty() {
        *last_text = current.to_string();
        return false;
    }
    if current == last_text.as_str() {
        false
    } else {
        *last_text = current.to_string();
        true
    }
}

/// Writes text to the Windows clipboard, retrying briefly while another
/// process holds the clipboard open.
fn set_clipboard_text(text: &str) -> Result<()> {
    let mut last_err = None;
    for attempt in 0..WRITE_ATTEMPTS {
        match Clipboard::new().and_then(|mut cb| cb.set_text(text.to_string())) {
            Ok(()) => return Ok(()),
            Err(e) => {
                tracing::trace!("clipboard write attempt {} failed: {e}", attempt + 1);
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(40));
            }
        }
    }
    Err(anyhow!(
        "clipboard write failed after {WRITE_ATTEMPTS} attempts: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_remote_text_is_ignored_without_touching_clipboard() {
        let manager = ClipboardManager::new();
        manager.apply_remote_text("").unwrap();
        assert!(manager.last_text.lock().unwrap().is_empty());
    }

    #[test]
    fn repeated_remote_text_short_circuits_before_clipboard_write() {
        let manager = ClipboardManager::new();
        // Simulate a previously applied value; a second apply must return
        // early without opening the clipboard (which would fail in CI).
        *manager.last_text.lock().unwrap() = "hello".to_string();
        manager.apply_remote_text("hello").unwrap();
    }

    #[test]
    fn initial_clipboard_text_seeds_baseline_without_broadcast() {
        let mut last = String::new();
        let mut baseline_pending = true;

        assert!(!record_observed_text(
            &mut last,
            "existing text",
            &mut baseline_pending
        ));
        assert_eq!(last, "existing text");
        assert!(!baseline_pending);

        // Same text remains suppressed.
        assert!(!record_observed_text(
            &mut last,
            "existing text",
            &mut baseline_pending
        ));
        // Subsequent change broadcasts.
        assert!(record_observed_text(
            &mut last,
            "new copy",
            &mut baseline_pending
        ));
        assert_eq!(last, "new copy");
    }

    #[test]
    fn empty_baseline_allows_first_non_empty_copy() {
        let mut last = String::new();
        let mut baseline_pending = true;

        assert!(!record_observed_text(&mut last, "", &mut baseline_pending));
        assert!(!baseline_pending);
        assert!(record_observed_text(
            &mut last,
            "first copy",
            &mut baseline_pending
        ));
        assert_eq!(last, "first copy");
    }
}
