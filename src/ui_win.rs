//! Native Win32 GUI dialog for PIN-verified transfer consent.
//!
//! Built directly on `windows-sys` + GDI so release builds need no console
//! window and no heavy webview runtime. The QR pairing popup lives in
//! [`crate::qr_window`].

use crate::protocol::ConsentDecision;

/// Data displayed inside the native transfer consent dialog.
#[derive(Debug, Clone)]
pub struct ConsentDialogRequest {
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
    pub allows_trust: bool,
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

#[cfg(windows)]
pub(crate) fn scale_dpi(px_96: i32, dpi: i32) -> i32 {
    (px_96 * dpi.max(96) + 48) / 96
}

#[cfg(windows)]
pub(crate) unsafe fn system_dpi() -> i32 {
    use windows_sys::Win32::Graphics::Gdi::{GetDC, GetDeviceCaps, ReleaseDC, LOGPIXELSY};

    let screen_dc = GetDC(std::ptr::null_mut());
    if !screen_dc.is_null() {
        let d = GetDeviceCaps(screen_dc, LOGPIXELSY as i32);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        d.max(96)
    } else {
        96
    }
}

/// Loads the embedded QuickDrop icon (resource ID `1` from `winresource`) at
/// the requested system icon size using `LR_SHARED` so callers do not destroy it.
#[cfg(windows)]
pub(crate) unsafe fn load_app_icon(
    hinstance: windows_sys::Win32::Foundation::HINSTANCE,
    small: bool,
) -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, LoadImageW, IMAGE_ICON, LR_SHARED, SM_CXICON, SM_CXSMICON, SM_CYICON,
        SM_CYSMICON,
    };

    const APP_ICON_ID: usize = 1;
    let (cx, cy) = if small {
        (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON))
    } else {
        (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON))
    };
    LoadImageW(
        hinstance,
        APP_ICON_ID as *const u16,
        IMAGE_ICON,
        cx,
        cy,
        LR_SHARED,
    ) as _
}

/// Sets both the large and small window icons on `hwnd` to the embedded
/// QuickDrop icon so title bars and Alt+Tab render sharply at the active DPI.
#[cfg(windows)]
pub(crate) unsafe fn apply_app_icons(
    hwnd: windows_sys::Win32::Foundation::HWND,
    hinstance: windows_sys::Win32::Foundation::HINSTANCE,
) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageW, ICON_BIG, ICON_SMALL, WM_SETICON,
    };

    let big = load_app_icon(hinstance, false);
    if !big.is_null() {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, big as isize);
    }
    let small = load_app_icon(hinstance, true);
    if !small.is_null() {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, small as isize);
    }
}

/// Shows a native foreground Win32 approval dialog for an untrusted inbound
/// file, text, URL, or Wi-Fi transfer with the 4-digit PIN and buttons for
/// **Accept & Trust**, **Accept Once**, and **Decline**.
#[cfg(windows)]
pub fn show_consent_dialog(req: ConsentDialogRequest) -> ConsentDecision {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, DeleteObject, DrawTextW, EndPaint, GetStockObject, SelectObject,
        SetBkMode, SetTextColor, DT_CENTER, DT_SINGLELINE, DT_WORDBREAK, HFONT, PAINTSTRUCT,
        TRANSPARENT, WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW,
        PostQuitMessage, RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer,
        SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage, BS_PUSHBUTTON,
        CREATESTRUCTW, GWLP_USERDATA, HWND_NOTOPMOST, HWND_TOPMOST, IDC_ARROW, MSG, SM_CXSCREEN,
        SM_CYSCREEN, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOWNORMAL, WM_CLOSE, WM_COMMAND,
        WM_CREATE, WM_DESTROY, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION,
        WS_CHILD, WS_DISABLED, WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const ID_ACCEPT_TRUST: isize = 101;
    const ID_ACCEPT_ONCE: isize = 102;
    const ID_DECLINE: isize = 103;
    const TIMER_CONSENT_TIMEOUT: usize = 2;
    const TIMEOUT_MS: u32 = 60_000;

    struct ConsentState {
        req: ConsentDialogRequest,
        decision: ConsentDecision,
        dpi: i32,
        title_font: HFONT,
        body_font: HFONT,
        pin_font: HFONT,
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
            WM_PAINT => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ConsentState;
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !ptr.is_null() {
                    let state = &*ptr;
                    let dpi = state.dpi;
                    let mut rc: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut rc);
                    SetBkMode(hdc, TRANSPARENT as i32);

                    let pad_x = scale_dpi(24, dpi);
                    let old_font = SelectObject(hdc, state.title_font as _);
                    SetTextColor(hdc, 0x001F_1A16);
                    let mut title_rc = RECT {
                        left: pad_x,
                        top: scale_dpi(20, dpi),
                        right: rc.right - pad_x,
                        bottom: scale_dpi(50, dpi),
                    };
                    let title = wide(&format!("Incoming from {}", state.req.device_name));
                    DrawTextW(
                        hdc,
                        title.as_ptr(),
                        (title.len() - 1) as i32,
                        &mut title_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    SelectObject(hdc, state.body_font as _);
                    SetTextColor(hdc, 0x0052_4942);
                    let desc_pad = scale_dpi(28, dpi);
                    let mut desc_rc = RECT {
                        left: desc_pad,
                        top: scale_dpi(56, dpi),
                        right: rc.right - desc_pad,
                        bottom: scale_dpi(96, dpi),
                    };
                    let desc = wide(&state.req.description);
                    DrawTextW(
                        hdc,
                        desc.as_ptr(),
                        (desc.len() - 1) as i32,
                        &mut desc_rc,
                        DT_CENTER | DT_WORDBREAK,
                    );

                    SelectObject(hdc, state.pin_font as _);
                    SetTextColor(hdc, 0x00E8_731A);
                    let mut pin_rc = RECT {
                        left: pad_x,
                        top: scale_dpi(102, dpi),
                        right: rc.right - pad_x,
                        bottom: scale_dpi(138, dpi),
                    };
                    let pin = wide(&format!("PIN: {}", state.req.pin_code));
                    DrawTextW(
                        hdc,
                        pin.as_ptr(),
                        (pin.len() - 1) as i32,
                        &mut pin_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    SelectObject(hdc, old_font);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_COMMAND => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ConsentState;
                let id = (wparam & 0xFFFF) as isize;
                if !ptr.is_null() {
                    match id {
                        ID_ACCEPT_TRUST if (*ptr).req.allows_trust => {
                            (*ptr).decision = ConsentDecision {
                                accept: true,
                                trust_device: true,
                            };
                            DestroyWindow(hwnd);
                        }
                        ID_ACCEPT_ONCE => {
                            (*ptr).decision = ConsentDecision {
                                accept: true,
                                trust_device: false,
                            };
                            DestroyWindow(hwnd);
                        }
                        ID_DECLINE => {
                            (*ptr).decision = ConsentDecision {
                                accept: false,
                                trust_device: false,
                            };
                            DestroyWindow(hwnd);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_TIMER => {
                if wparam == TIMER_CONSENT_TIMEOUT {
                    KillTimer(hwnd, TIMER_CONSENT_TIMEOUT);
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_CONSENT_TIMEOUT);
                PostQuitMessage(0);
                0
            }
            WM_NCDESTROY => 0,
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe {
        let dpi = system_dpi();
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("QuickDropConsentWindow");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: load_app_icon(hinstance, false),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: GetStockObject(WHITE_BRUSH) as _,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let font_face = wide("Segoe UI");
        let title_font = CreateFontW(
            -scale_dpi(19, dpi),
            0,
            0,
            0,
            600,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            font_face.as_ptr(),
        );
        let body_font = CreateFontW(
            -scale_dpi(13, dpi),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            font_face.as_ptr(),
        );
        let pin_font = CreateFontW(
            -scale_dpi(24, dpi),
            0,
            0,
            0,
            700,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            font_face.as_ptr(),
        );

        let mut state = ConsentState {
            req,
            decision: ConsentDecision {
                accept: false,
                trust_device: false,
            },
            dpi,
            title_font,
            body_font,
            pin_font,
        };

        let client_w = scale_dpi(430, dpi);
        let client_h = scale_dpi(208, dpi);
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let mut win_rc = RECT {
            left: 0,
            top: 0,
            right: client_w,
            bottom: client_h,
        };
        AdjustWindowRectEx(&mut win_rc, style, 0, 0);
        let win_w = win_rc.right - win_rc.left;
        let win_h = win_rc.bottom - win_rc.top;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);
        let win_title = wide("QuickDrop — Incoming Transfer");

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            win_title.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            (&mut state as *mut ConsentState) as _,
        );
        if hwnd.is_null() {
            if !title_font.is_null() {
                DeleteObject(title_font as _);
            }
            if !body_font.is_null() {
                DeleteObject(body_font as _);
            }
            if !pin_font.is_null() {
                DeleteObject(pin_font as _);
            }
            return ConsentDecision {
                accept: false,
                trust_device: false,
            };
        }
        apply_app_icons(hwnd, hinstance);

        let btn_class = wide("BUTTON");
        let btn_y = scale_dpi(156, dpi);
        let btn_h = scale_dpi(34, dpi);
        let buttons = [
            (
                scale_dpi(22, dpi),
                scale_dpi(134, dpi),
                ID_ACCEPT_TRUST,
                "Accept && Trust",
                state.req.allows_trust,
            ),
            (
                scale_dpi(166, dpi),
                scale_dpi(120, dpi),
                ID_ACCEPT_ONCE,
                "Accept Once",
                true,
            ),
            (
                scale_dpi(296, dpi),
                scale_dpi(112, dpi),
                ID_DECLINE,
                "Decline",
                true,
            ),
        ];
        for (x, w, id, label, enabled) in buttons {
            let text = wide(label);
            let style = if enabled {
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32
            } else {
                WS_CHILD | WS_VISIBLE | WS_DISABLED | BS_PUSHBUTTON as u32
            };
            let btn = CreateWindowExW(
                0,
                btn_class.as_ptr(),
                text.as_ptr(),
                style,
                x,
                btn_y,
                w,
                btn_h,
                hwnd,
                id as _,
                hinstance,
                std::ptr::null(),
            );
            if !btn.is_null() && !body_font.is_null() {
                SendMessageW(btn, WM_SETFONT, body_font as usize, 1);
            }
        }

        SetTimer(hwnd, TIMER_CONSENT_TIMEOUT, TIMEOUT_MS, None);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        SetWindowPos(
            hwnd,
            HWND_NOTOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        let _ = SetForegroundWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if !title_font.is_null() {
            DeleteObject(title_font as _);
        }
        if !body_font.is_null() {
            DeleteObject(body_font as _);
        }
        if !pin_font.is_null() {
            DeleteObject(pin_font as _);
        }
        state.decision
    }
}

#[cfg(not(windows))]
pub fn show_consent_dialog(_req: ConsentDialogRequest) -> ConsentDecision {
    ConsentDecision {
        accept: false,
        trust_device: false,
    }
}

/// Guard holding the per-user Windows named mutex that prevents multiple
/// QuickDrop daemon instances from running simultaneously.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: isize,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if self.handle != 0 {
            unsafe {
                CloseHandle(self.handle as _);
            }
        }
    }
}

/// Acquires the daemon single-instance mutex (`Local\QuickDrop.Windows.SingleInstance`).
///
/// Returns `None` if another daemon instance already holds the mutex.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        acquire_single_instance_named("Local\\QuickDrop.Windows.SingleInstance")
    }
    #[cfg(not(windows))]
    {
        Some(SingleInstanceGuard {})
    }
}

#[cfg(windows)]
pub(crate) fn acquire_single_instance_named(name: &str) -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide_name = wide(name);
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide_name.as_ptr()) };
    if handle.is_null() {
        // Fail open if mutex creation unexpectedly fails so startup isn't blocked.
        return Some(SingleInstanceGuard { handle: 0 });
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(SingleInstanceGuard {
        handle: handle as isize,
    })
}

/// Displays a concise native notice when a user launches a second tray instance.
pub fn show_already_running_dialog() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
        let text = wide("QuickDrop for Windows is already running in the system tray.");
        let title = wide("QuickDrop for Windows");
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{acquire_single_instance_named, scale_dpi};

    #[test]
    fn scale_dpi_handles_standard_windows_scales() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(100, 120), 125);
        assert_eq!(scale_dpi(100, 144), 150);
        assert_eq!(scale_dpi(100, 192), 200);
        // Sub-96 values clamp cleanly to 96 DPI.
        assert_eq!(scale_dpi(100, 72), 100);
    }

    #[test]
    fn single_instance_mutex_blocks_second_holder_until_dropped() {
        let name = format!(
            "Local\\QuickDrop.Windows.Test.{}.{}",
            std::process::id(),
            rand::random::<u64>()
        );
        let first = acquire_single_instance_named(&name).expect("first acquire succeeds");
        assert!(acquire_single_instance_named(&name).is_none());
        drop(first);
        assert!(acquire_single_instance_named(&name).is_some());
    }
}
