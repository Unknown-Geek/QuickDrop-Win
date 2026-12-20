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

/// Scales a logical pixel measurement designed for 96 DPI using rounded
/// integer arithmetic: `(px_96 * dpi + 48) / 96` (clamping `dpi` to >= 96).
pub fn scale_dpi(px_96: i32, dpi: i32) -> i32 {
    (px_96 * dpi.max(96) + 48) / 96
}

#[cfg(windows)]
pub(crate) fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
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

/// Returns the active per-monitor DPI for `hwnd` via `GetDpiForWindow`,
/// falling back to [`system_dpi`] if `GetDpiForWindow` returns `0`.
#[cfg(windows)]
pub(crate) unsafe fn window_dpi(hwnd: windows_sys::Win32::Foundation::HWND) -> i32 {
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;

    let dpi = GetDpiForWindow(hwnd) as i32;
    if dpi > 0 {
        dpi.max(96)
    } else {
        system_dpi()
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

/// Registers a white-background Win32 popup window class using the embedded
/// QuickDrop icon and standard arrow cursor, returning the null-terminated
/// UTF-16 class name for `CreateWindowExW`.
#[cfg(windows)]
pub(crate) unsafe fn register_window_class(
    hinstance: windows_sys::Win32::Foundation::HINSTANCE,
    class_name: &str,
    wnd_proc: windows_sys::Win32::UI::WindowsAndMessaging::WNDPROC,
) -> Vec<u16> {
    use windows_sys::Win32::Graphics::Gdi::{GetStockObject, WHITE_BRUSH};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        LoadCursorW, RegisterClassW, IDC_ARROW, WNDCLASSW,
    };

    let name = wide(class_name);
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: wnd_proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: load_app_icon(hinstance, false),
        hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
        hbrBackground: GetStockObject(WHITE_BRUSH) as _,
        lpszMenuName: std::ptr::null(),
        lpszClassName: name.as_ptr(),
    };
    RegisterClassW(&wc);
    name
}

/// Creates a DPI-scaled `Segoe UI` font handle.
#[cfg(windows)]
pub(crate) unsafe fn create_ui_font(
    px_96: i32,
    dpi: i32,
    weight: i32,
) -> windows_sys::Win32::Graphics::Gdi::HFONT {
    use windows_sys::Win32::Graphics::Gdi::CreateFontW;

    let font_face = wide("Segoe UI");
    CreateFontW(
        -scale_dpi(px_96, dpi),
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        font_face.as_ptr(),
    )
}

/// Safely deletes a GDI font handle when non-null.
#[cfg(windows)]
pub(crate) unsafe fn delete_font(font: windows_sys::Win32::Graphics::Gdi::HFONT) {
    use windows_sys::Win32::Graphics::Gdi::DeleteObject;

    if !font.is_null() {
        DeleteObject(font as _);
    }
}

/// Computes the outer window `(width, height)` for a desired client size at
/// `dpi` using `AdjustWindowRectExForDpi`.
#[cfg(windows)]
pub(crate) unsafe fn window_frame_size(
    client_w: i32,
    client_h: i32,
    style: u32,
    dpi: i32,
) -> (i32, i32) {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
    use windows_sys::Win32::UI::WindowsAndMessaging::AdjustWindowRectEx;

    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    if AdjustWindowRectExForDpi(&mut rc, style, 0, 0, dpi.max(96) as u32) == 0 {
        AdjustWindowRectEx(&mut rc, style, 0, 0);
    }
    (rc.right - rc.left, rc.bottom - rc.top)
}

/// Computes centered `(x, y, width, height)` coordinates on the primary screen
/// for a popup window with the given client dimensions at `dpi`.
#[cfg(windows)]
pub(crate) unsafe fn centered_window_rect(
    client_w: i32,
    client_h: i32,
    style: u32,
    dpi: i32,
) -> (i32, i32, i32, i32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    let (win_w, win_h) = window_frame_size(client_w, client_h, style, dpi);
    let screen_w = GetSystemMetrics(SM_CXSCREEN);
    let screen_h = GetSystemMetrics(SM_CYSCREEN);
    let pos_x = ((screen_w - win_w) / 2).max(0);
    let pos_y = ((screen_h - win_h) / 2).max(0);
    (pos_x, pos_y, win_w, win_h)
}

/// Displays a popup window and briefly promotes it to topmost so it reliably
/// surfaces above existing windows without staying permanently pinned.
#[cfg(windows)]
pub(crate) unsafe fn bring_window_to_front(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetForegroundWindow, SetWindowPos, ShowWindow, HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOMOVE,
        SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOWNORMAL,
    };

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
}

/// Shows a native foreground Win32 approval dialog for an untrusted inbound
/// file, text, URL, or Wi-Fi transfer with the 4-digit PIN and buttons for
/// **Accept & Trust**, **Accept Once**, and **Decline**.
#[cfg(windows)]
pub fn show_consent_dialog(req: ConsentDialogRequest) -> ConsentDecision {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, DrawTextW, EndPaint, InvalidateRect, SelectObject, SetBkMode, SetTextColor,
        DT_CENTER, DT_SINGLELINE, DT_WORDBREAK, HFONT, PAINTSTRUCT, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetDlgItem, GetMessageW, GetWindowLongPtrW, KillTimer, PostQuitMessage, SendMessageW,
        SetTimer, SetWindowLongPtrW, SetWindowPos, TranslateMessage, BS_PUSHBUTTON, CREATESTRUCTW,
        GWLP_USERDATA, MSG, SWP_NOACTIVATE, SWP_NOZORDER, WM_CLOSE, WM_COMMAND, WM_CREATE,
        WM_DESTROY, WM_DPICHANGED, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER, WS_CAPTION,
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

    unsafe fn layout_consent_buttons(hwnd: HWND, dpi: i32, body_font: HFONT) {
        let btn_y = scale_dpi(156, dpi);
        let btn_h = scale_dpi(34, dpi);
        let buttons = [
            (scale_dpi(22, dpi), scale_dpi(134, dpi), ID_ACCEPT_TRUST),
            (scale_dpi(166, dpi), scale_dpi(120, dpi), ID_ACCEPT_ONCE),
            (scale_dpi(296, dpi), scale_dpi(112, dpi), ID_DECLINE),
        ];
        for (x, w, id) in buttons {
            let btn = GetDlgItem(hwnd, id as i32);
            if !btn.is_null() {
                SetWindowPos(btn, std::ptr::null_mut(), x, btn_y, w, btn_h, SWP_NOZORDER);
                if !body_font.is_null() {
                    SendMessageW(btn, WM_SETFONT, body_font as usize, 1);
                }
            }
        }
    }

    unsafe fn apply_consent_dpi(hwnd: HWND, state: &mut ConsentState, new_dpi: i32) {
        let new_dpi = new_dpi.max(96);
        state.dpi = new_dpi;
        delete_font(state.title_font);
        delete_font(state.body_font);
        delete_font(state.pin_font);
        state.title_font = create_ui_font(19, new_dpi, 600);
        state.body_font = create_ui_font(13, new_dpi, 400);
        state.pin_font = create_ui_font(24, new_dpi, 700);
        layout_consent_buttons(hwnd, new_dpi, state.body_font);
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
            WM_DPICHANGED => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ConsentState;
                if !ptr.is_null() {
                    let new_dpi = (wparam & 0xFFFF) as i32;
                    apply_consent_dpi(hwnd, &mut *ptr, new_dpi);
                    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
                    let (win_w, win_h) = window_frame_size(
                        scale_dpi(430, new_dpi),
                        scale_dpi(208, new_dpi),
                        style,
                        new_dpi,
                    );
                    let suggested = &*(lparam as *const RECT);
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        suggested.left,
                        suggested.top,
                        win_w,
                        win_h,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                    InvalidateRect(hwnd, std::ptr::null(), 1);
                }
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
        let initial_dpi = system_dpi();
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = register_window_class(hinstance, "QuickDropConsentWindow", Some(wnd_proc));

        let mut state = ConsentState {
            req,
            decision: ConsentDecision {
                accept: false,
                trust_device: false,
            },
            dpi: initial_dpi,
            title_font: create_ui_font(19, initial_dpi, 600),
            body_font: create_ui_font(13, initial_dpi, 400),
            pin_font: create_ui_font(24, initial_dpi, 700),
        };

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let (pos_x, pos_y, win_w, win_h) = centered_window_rect(
            scale_dpi(430, initial_dpi),
            scale_dpi(208, initial_dpi),
            style,
            initial_dpi,
        );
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
            delete_font(state.title_font);
            delete_font(state.body_font);
            delete_font(state.pin_font);
            return ConsentDecision {
                accept: false,
                trust_device: false,
            };
        }
        apply_app_icons(hwnd, hinstance);

        let actual_dpi = window_dpi(hwnd);
        if actual_dpi != initial_dpi {
            apply_consent_dpi(hwnd, &mut state, actual_dpi);
            let (nx, ny, nw, nh) = centered_window_rect(
                scale_dpi(430, actual_dpi),
                scale_dpi(208, actual_dpi),
                style,
                actual_dpi,
            );
            SetWindowPos(hwnd, std::ptr::null_mut(), nx, ny, nw, nh, SWP_NOZORDER);
        }

        let btn_class = wide("BUTTON");
        let btn_y = scale_dpi(156, state.dpi);
        let btn_h = scale_dpi(34, state.dpi);
        let buttons = [
            (
                scale_dpi(22, state.dpi),
                scale_dpi(134, state.dpi),
                ID_ACCEPT_TRUST,
                "Accept && Trust",
                state.req.allows_trust,
            ),
            (
                scale_dpi(166, state.dpi),
                scale_dpi(120, state.dpi),
                ID_ACCEPT_ONCE,
                "Accept Once",
                true,
            ),
            (
                scale_dpi(296, state.dpi),
                scale_dpi(112, state.dpi),
                ID_DECLINE,
                "Decline",
                true,
            ),
        ];
        for (x, w, id, label, enabled) in buttons {
            let text = wide(label);
            let btn_style = if enabled {
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32
            } else {
                WS_CHILD | WS_VISIBLE | WS_DISABLED | BS_PUSHBUTTON as u32
            };
            let btn = CreateWindowExW(
                0,
                btn_class.as_ptr(),
                text.as_ptr(),
                btn_style,
                x,
                btn_y,
                w,
                btn_h,
                hwnd,
                id as _,
                hinstance,
                std::ptr::null(),
            );
            if !btn.is_null() && !state.body_font.is_null() {
                SendMessageW(btn, WM_SETFONT, state.body_font as usize, 1);
            }
        }

        SetTimer(hwnd, TIMER_CONSENT_TIMEOUT, TIMEOUT_MS, None);
        bring_window_to_front(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        delete_font(state.title_font);
        delete_font(state.body_font);
        delete_font(state.pin_font);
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

/// Shows a simple native information dialog with an OK button.
pub fn show_message_dialog(title: &str, text: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MessageBoxW, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
        };
        let text_wide = wide(text);
        let title_wide = wide(title);
        MessageBoxW(
            std::ptr::null_mut(),
            text_wide.as_ptr(),
            title_wide.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = (title, text);
    }
}

/// Shows a compact native picker listing `labels` and returns the chosen
/// index, or `None` when the user cancels. Used by Explorer-initiated sends
/// when several QuickDrop peers are online.
#[cfg(windows)]
pub fn show_peer_picker_dialog(title: &str, labels: &[String]) -> Option<usize> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::HFONT;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetDlgItem, GetMessageW,
        GetWindowLongPtrW, PostQuitMessage, SendMessageW, SetWindowLongPtrW, TranslateMessage,
        BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CREATESTRUCTW, GWLP_USERDATA, LBS_NOTIFY, LB_ADDSTRING,
        LB_GETCURSEL, LB_SETCURSEL, MSG, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_SETFONT,
        WS_BORDER, WS_CAPTION, WS_CHILD, WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE, WS_VSCROLL,
    };

    const ID_PEER_LIST: isize = 201;
    const ID_OK: isize = 1;
    const ID_CANCEL: isize = 2;

    struct PickerState {
        font: HFONT,
        count: usize,
        result: Option<usize>,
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
            WM_COMMAND => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut PickerState;
                let id = (wparam & 0xFFFF) as isize;
                let notification = ((wparam >> 16) & 0xFFFF) as u32;
                if !ptr.is_null() {
                    let take_selection = |ptr: *mut PickerState| {
                        let list = GetDlgItem(hwnd, ID_PEER_LIST as i32);
                        if list.is_null() {
                            return;
                        }
                        let sel = SendMessageW(list, LB_GETCURSEL, 0, 0);
                        if sel >= 0 && (sel as usize) < (*ptr).count {
                            (*ptr).result = Some(sel as usize);
                        }
                    };
                    match id {
                        ID_OK => {
                            take_selection(ptr);
                            DestroyWindow(hwnd);
                        }
                        ID_CANCEL => {
                            (*ptr).result = None;
                            DestroyWindow(hwnd);
                        }
                        ID_PEER_LIST if notification == 2 => {
                            // LBN_DBLCLK: accept the current selection.
                            take_selection(ptr);
                            DestroyWindow(hwnd);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe {
        let initial_dpi = system_dpi();
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name =
            register_window_class(hinstance, "QuickDropPeerPickerWindow", Some(wnd_proc));

        let mut state = PickerState {
            font: create_ui_font(14, initial_dpi, 400),
            count: labels.len(),
            result: None,
        };

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let (pos_x, pos_y, win_w, win_h) = centered_window_rect(
            scale_dpi(360, initial_dpi),
            scale_dpi(232, initial_dpi),
            style,
            initial_dpi,
        );
        let win_title = wide(title);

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
            (&mut state as *mut PickerState) as _,
        );
        if hwnd.is_null() {
            delete_font(state.font);
            return None;
        }
        apply_app_icons(hwnd, hinstance);

        let list_style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY as u32;
        let list = CreateWindowExW(
            0,
            wide("LISTBOX").as_ptr(),
            std::ptr::null(),
            list_style,
            scale_dpi(16, initial_dpi),
            scale_dpi(14, initial_dpi),
            scale_dpi(328, initial_dpi),
            scale_dpi(150, initial_dpi),
            hwnd,
            ID_PEER_LIST as _,
            hinstance,
            std::ptr::null(),
        );
        if !list.is_null() {
            if !state.font.is_null() {
                SendMessageW(list, WM_SETFONT, state.font as usize, 1);
            }
            for label in labels {
                let text = wide(label);
                SendMessageW(list, LB_ADDSTRING, 0, text.as_ptr() as isize);
            }
            SendMessageW(list, LB_SETCURSEL, 0, 0);
        }

        let btn_class = wide("BUTTON");
        let btn_y = scale_dpi(176, initial_dpi);
        let btn_h = scale_dpi(32, initial_dpi);
        for (x, id, label, is_default) in [
            (scale_dpi(168, initial_dpi), ID_OK, "Send", true),
            (scale_dpi(256, initial_dpi), ID_CANCEL, "Cancel", false),
        ] {
            let text = wide(label);
            let btn_style = WS_CHILD
                | WS_VISIBLE
                | if is_default {
                    BS_DEFPUSHBUTTON as u32
                } else {
                    BS_PUSHBUTTON as u32
                };
            let btn = CreateWindowExW(
                0,
                btn_class.as_ptr(),
                text.as_ptr(),
                btn_style,
                x,
                btn_y,
                scale_dpi(88, initial_dpi),
                btn_h,
                hwnd,
                id as _,
                hinstance,
                std::ptr::null(),
            );
            if !btn.is_null() && !state.font.is_null() {
                SendMessageW(btn, WM_SETFONT, state.font as usize, 1);
            }
        }

        bring_window_to_front(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let result = state.result.filter(|index| *index < labels.len());
        delete_font(state.font);
        result
    }
}

#[cfg(not(windows))]
pub fn show_peer_picker_dialog(_title: &str, _labels: &[String]) -> Option<usize> {
    None
}

/// Shows a native Yes/No confirmation prompt before removing a trusted device.
pub fn confirm_forget_device_dialog(device_name: &str, short_fp: &str) -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST,
            MB_YESNO,
        };
        let text = wide(&format!(
            "Forget \"{device_name}\" ({short_fp})?\n\nYou will need to verify a PIN or scan a QR code again before it can sync clipboard, notifications, or auto-accept transfers."
        ));
        let title = wide("QuickDrop — Forget Trusted Device");
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
        ) == IDYES
    }
    #[cfg(not(windows))]
    {
        let _ = (device_name, short_fp);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::scale_dpi;

    #[test]
    fn scale_dpi_handles_standard_windows_scales_and_rounding() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(100, 120), 125);
        assert_eq!(scale_dpi(100, 144), 150);
        assert_eq!(scale_dpi(100, 192), 200);
        // Rounded integer arithmetic `(px * dpi + 48) / 96`.
        assert_eq!(scale_dpi(13, 120), 16);
        assert_eq!(scale_dpi(19, 120), 24);
        assert_eq!(scale_dpi(280, 120), 350);
        assert_eq!(scale_dpi(280, 144), 420);
        assert_eq!(scale_dpi(280, 192), 560);
        // Sub-96 values clamp cleanly to 96 DPI.
        assert_eq!(scale_dpi(100, 72), 100);
    }

    #[cfg(windows)]
    #[test]
    fn single_instance_mutex_blocks_second_holder_until_dropped() {
        use super::acquire_single_instance_named;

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
