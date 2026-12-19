//! Native Win32 GUI dialogs for PIN-verified transfer consent and new-device
//! onboarding instructions.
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

/// Shows the "Pair New Device..." instruction dialog using a native Win32
/// message box.
#[cfg(windows)]
pub fn show_pair_instructions_dialog(hostname: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
    };
    let title = wide("QuickDrop — Pair New Device");
    let body = wide(&format!(
        "Inbound pairing requests are enabled.\n\n\
         1. Open QuickDrop on your Android phone (or Mac) on the same Wi-Fi network.\n\
         2. Tap \"{hostname}\" and start Notification Sync or Clipboard Sync pairing.\n\
         3. A scannable QR code window will pop up here automatically — scan it with your phone.\n\n\
         Tip: You can also send a file or text from your phone to approve and trust it with a 4-digit PIN."
    ));
    std::thread::spawn(move || unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
        );
    });
}

#[cfg(not(windows))]
pub fn show_pair_instructions_dialog(_hostname: &str) {}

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
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, PostQuitMessage,
        RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
        SetWindowPos, ShowWindow, TranslateMessage, BS_PUSHBUTTON, CREATESTRUCTW, GWLP_USERDATA,
        HWND_NOTOPMOST, HWND_TOPMOST, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE,
        SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOWNORMAL, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY,
        WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_DISABLED,
        WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const ID_ACCEPT_TRUST: isize = 101;
    const ID_ACCEPT_ONCE: isize = 102;
    const ID_DECLINE: isize = 103;
    const TIMER_CONSENT_TIMEOUT: usize = 2;
    const TIMEOUT_MS: u32 = 60_000;

    struct ConsentState {
        req: ConsentDialogRequest,
        decision: ConsentDecision,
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
                    let mut rc: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut rc);
                    SetBkMode(hdc, TRANSPARENT as i32);

                    let old_font = SelectObject(hdc, state.title_font as _);
                    SetTextColor(hdc, 0x001F_1A16);
                    let mut title_rc = RECT {
                        left: 24,
                        top: 20,
                        right: rc.right - 24,
                        bottom: 50,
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
                    let mut desc_rc = RECT {
                        left: 28,
                        top: 56,
                        right: rc.right - 28,
                        bottom: 96,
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
                        left: 24,
                        top: 102,
                        right: rc.right - 24,
                        bottom: 138,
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
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("QuickDropConsentWindow");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: GetStockObject(WHITE_BRUSH) as _,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let font_face = wide("Segoe UI");
        let title_font = CreateFontW(
            -19,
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
            -13,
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
            -24,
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
            title_font,
            body_font,
            pin_font,
        };

        let client_w = 430;
        let client_h = 208;
        let win_w = client_w + 16;
        let win_h = client_h + 39;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);
        let win_title = wide("QuickDrop — Incoming Transfer");

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            win_title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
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

        let btn_class = wide("BUTTON");
        let btn_y = 156;
        let btn_h = 34;
        let buttons = [
            (
                22,
                134,
                ID_ACCEPT_TRUST,
                "Accept && Trust",
                state.req.allows_trust,
            ),
            (166, 120, ID_ACCEPT_ONCE, "Accept Once", true),
            (296, 112, ID_DECLINE, "Decline", true),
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
