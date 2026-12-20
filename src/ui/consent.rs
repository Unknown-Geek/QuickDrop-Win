//! Native Win32 GUI dialog for PIN-verified transfer consent.

#[cfg(windows)]
use super::dpi::{
    apply_app_icons, bring_window_to_front, centered_window_rect, create_ui_font, delete_font,
    register_window_class, scale_dpi, system_dpi, wide, window_dpi, window_frame_size,
};
use crate::protocol::ConsentDecision;

/// Data displayed inside the native transfer consent dialog.
#[derive(Debug, Clone)]
pub struct ConsentDialogRequest {
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
    pub allows_trust: bool,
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
