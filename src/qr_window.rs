//! Tiny DPI-aware native Win32 GDI QR pairing popup window.
//!
//! Draws the `qrcode` module matrix directly with `FillRect` (pure black
//! squares on a white background with a 4-module quiet zone) so phone cameras
//! focus immediately without relying on Tauri, Slint, or a webview.

use crate::model::PairingUseCase;
use crate::pairing::QrMatrix;
use crate::ui_win::scale_dpi;
#[cfg(windows)]
use crate::ui_win::{
    apply_app_icons, bring_window_to_front, centered_window_rect, create_ui_font, delete_font,
    register_window_class, system_dpi, wide, window_dpi, window_frame_size,
};

/// Quiet-zone thickness in QR modules on each side of the matrix.
pub const QR_QUIET_MODULES: i32 = 4;

/// Computed integer-snapped QR popup geometry for a given DPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrLayout {
    pub module_px: i32,
    pub qr_size_px: i32,
    pub qr_x: i32,
    pub qr_y: i32,
    pub client_w: i32,
    pub client_h: i32,
    pub btn_x: i32,
    pub btn_y: i32,
    pub btn_w: i32,
    pub btn_h: i32,
}

/// Computes DPI-scaled QR popup layout with integer module sizing so every QR
/// square aligns cleanly to device pixels (nearest-neighbor, no blur).
pub fn compute_qr_layout(matrix_width: usize, dpi: i32) -> QrLayout {
    let total_modules = (matrix_width as i32 + QR_QUIET_MODULES * 2).max(1);
    let min_qr_px = scale_dpi(280, dpi);
    let module_px = ((min_qr_px + total_modules - 1) / total_modules).max(1);
    let qr_size_px = total_modules * module_px;

    let client_w = (qr_size_px + scale_dpi(72, dpi)).max(scale_dpi(380, dpi));
    let client_h = qr_size_px + scale_dpi(216, dpi);
    let qr_x = (client_w - qr_size_px) / 2;
    let qr_y = scale_dpi(104, dpi);
    let btn_w = scale_dpi(120, dpi);
    let btn_h = scale_dpi(32, dpi);
    let btn_x = (client_w - btn_w) / 2;
    let btn_y = client_h - scale_dpi(48, dpi);

    QrLayout {
        module_px,
        qr_size_px,
        qr_x,
        qr_y,
        client_w,
        client_h,
        btn_x,
        btn_y,
        btn_w,
        btn_h,
    }
}

/// Data displayed inside the native QR pairing popup window.
#[derive(Debug, Clone)]
pub struct QrPopupRequest {
    pub device_name: String,
    pub use_case: PairingUseCase,
    pub pin_code: String,
    pub matrix: QrMatrix,
}

/// Handle used to destroy an open QR popup programmatically when pairing
/// confirmation succeeds, fails, or is disabled from the tray menu.
#[derive(Clone, Default)]
pub struct QrWindowHandle {
    #[cfg(windows)]
    hwnd: std::sync::Arc<std::sync::atomic::AtomicIsize>,
}

impl QrWindowHandle {
    #[cfg(windows)]
    pub fn close(&self) {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};
        const WM_APP_CONFIRM_CLOSE: u32 = WM_APP + 10;

        let raw = self.hwnd.swap(0, Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as _, WM_APP_CONFIRM_CLOSE, 0, 0);
            }
        }
    }

    #[cfg(not(windows))]
    pub fn close(&self) {}
}

#[cfg(windows)]
fn use_case_label(use_case: PairingUseCase) -> &'static str {
    match use_case {
        PairingUseCase::NotificationSync => "Notification Sync",
        PairingUseCase::ClipboardSync => "Clipboard Sync",
    }
}

/// Opens the DPI-aware QR pairing popup on a dedicated Win32 UI thread and
/// returns a [`QrWindowHandle`] to dismiss it when pairing finishes or fails.
#[cfg(windows)]
pub fn show_qr_window(
    req: QrPopupRequest,
    on_cancel: impl FnOnce() + Send + 'static,
) -> QrWindowHandle {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, DrawTextW, EndPaint, FillRect, GetStockObject, InvalidateRect, SelectObject,
        SetBkMode, SetTextColor, BLACK_BRUSH, DT_CENTER, DT_SINGLELINE, DT_WORDBREAK, HBRUSH,
        HFONT, PAINTSTRUCT, TRANSPARENT, WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetDlgItem, GetMessageW, GetWindowLongPtrW, KillTimer, PostQuitMessage, SendMessageW,
        SetTimer, SetWindowLongPtrW, SetWindowPos, TranslateMessage, BS_PUSHBUTTON, CREATESTRUCTW,
        GWLP_USERDATA, IDCANCEL, MSG, SWP_NOACTIVATE, SWP_NOZORDER, WM_APP, WM_CLOSE, WM_COMMAND,
        WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER,
        WS_CAPTION, WS_CHILD, WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const WM_APP_CONFIRM_CLOSE: u32 = WM_APP + 10;
    const TIMER_PAIRING_TIMEOUT: usize = 1;
    const TIMEOUT_MS: u32 = 120_000;
    const ID_CANCEL_BTN: isize = IDCANCEL as isize;

    struct QrWindowState {
        req: QrPopupRequest,
        on_cancel: Option<Box<dyn FnOnce() + Send>>,
        confirmed_close: bool,
        dpi: i32,
        layout: QrLayout,
        title_font: HFONT,
        body_font: HFONT,
        pin_font: HFONT,
    }

    unsafe fn apply_qr_dpi(hwnd: HWND, state: &mut QrWindowState, new_dpi: i32) {
        let new_dpi = new_dpi.max(96);
        state.dpi = new_dpi;
        state.layout = compute_qr_layout(state.req.matrix.width, new_dpi);
        delete_font(state.title_font);
        delete_font(state.body_font);
        delete_font(state.pin_font);
        state.title_font = create_ui_font(19, new_dpi, 600);
        state.body_font = create_ui_font(13, new_dpi, 400);
        state.pin_font = create_ui_font(18, new_dpi, 700);
        let cancel_btn = GetDlgItem(hwnd, ID_CANCEL_BTN as i32);
        if !cancel_btn.is_null() {
            SetWindowPos(
                cancel_btn,
                std::ptr::null_mut(),
                state.layout.btn_x,
                state.layout.btn_y,
                state.layout.btn_w,
                state.layout.btn_h,
                SWP_NOZORDER,
            );
            if !state.body_font.is_null() {
                SendMessageW(cancel_btn, WM_SETFONT, state.body_font as usize, 1);
            }
        }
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
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrWindowState;
                if !ptr.is_null() {
                    let state = &mut *ptr;
                    let new_dpi = (wparam & 0xFFFF) as i32;
                    apply_qr_dpi(hwnd, state, new_dpi);
                    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
                    let (win_w, win_h) = window_frame_size(
                        state.layout.client_w,
                        state.layout.client_h,
                        style,
                        state.dpi,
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
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrWindowState;
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !ptr.is_null() {
                    let state = &*ptr;
                    let mut rc: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut rc);
                    let dpi = state.dpi;
                    let layout = state.layout;

                    let white_brush = GetStockObject(WHITE_BRUSH) as HBRUSH;
                    let black_brush = GetStockObject(BLACK_BRUSH) as HBRUSH;
                    FillRect(hdc, &rc, white_brush);
                    SetBkMode(hdc, TRANSPARENT as i32);

                    let pad_x = scale_dpi(20, dpi);
                    let old_font = SelectObject(hdc, state.title_font as _);
                    SetTextColor(hdc, 0x001F_1A16);
                    let mut title_rc = RECT {
                        left: pad_x,
                        top: scale_dpi(16, dpi),
                        right: rc.right - pad_x,
                        bottom: scale_dpi(46, dpi),
                    };
                    let title = wide(&format!("Pair with {}", state.req.device_name));
                    DrawTextW(
                        hdc,
                        title.as_ptr(),
                        (title.len() - 1) as i32,
                        &mut title_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    SelectObject(hdc, state.body_font as _);
                    SetTextColor(hdc, 0x0066_5B52);
                    let mut sub_rc = RECT {
                        left: pad_x,
                        top: scale_dpi(46, dpi),
                        right: rc.right - pad_x,
                        bottom: scale_dpi(68, dpi),
                    };
                    let sub = wide(&format!(
                        "Requested permission: {}",
                        use_case_label(state.req.use_case)
                    ));
                    DrawTextW(
                        hdc,
                        sub.as_ptr(),
                        (sub.len() - 1) as i32,
                        &mut sub_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    SelectObject(hdc, state.pin_font as _);
                    SetTextColor(hdc, 0x00E8_731A); // BGR for #1A73E8
                    let mut pin_rc = RECT {
                        left: pad_x,
                        top: scale_dpi(70, dpi),
                        right: rc.right - pad_x,
                        bottom: scale_dpi(98, dpi),
                    };
                    let pin = wide(&format!("PIN: {}", state.req.pin_code));
                    DrawTextW(
                        hdc,
                        pin.as_ptr(),
                        (pin.len() - 1) as i32,
                        &mut pin_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    // Pure white quiet zone + crisp integer-scaled black squares via FillRect.
                    let qr_box = RECT {
                        left: layout.qr_x,
                        top: layout.qr_y,
                        right: layout.qr_x + layout.qr_size_px,
                        bottom: layout.qr_y + layout.qr_size_px,
                    };
                    FillRect(hdc, &qr_box, white_brush);

                    let w = state.req.matrix.width as i32;
                    let m = layout.module_px;
                    for my in 0..w {
                        for mx in 0..w {
                            if state.req.matrix.is_dark(mx as usize, my as usize) {
                                let left = layout.qr_x + (mx + QR_QUIET_MODULES) * m;
                                let top = layout.qr_y + (my + QR_QUIET_MODULES) * m;
                                let cell = RECT {
                                    left,
                                    top,
                                    right: left + m,
                                    bottom: top + m,
                                };
                                FillRect(hdc, &cell, black_brush);
                            }
                        }
                    }

                    SelectObject(hdc, state.body_font as _);
                    SetTextColor(hdc, 0x0066_5B52);
                    let mut hint_rc = RECT {
                        left: scale_dpi(24, dpi),
                        top: layout.qr_y + layout.qr_size_px + scale_dpi(12, dpi),
                        right: rc.right - scale_dpi(24, dpi),
                        bottom: layout.qr_y + layout.qr_size_px + scale_dpi(54, dpi),
                    };
                    let hint = wide("Scan this QR code in QuickDrop on your phone to finish pairing (expires in 2 minutes).");
                    DrawTextW(
                        hdc,
                        hint.as_ptr(),
                        (hint.len() - 1) as i32,
                        &mut hint_rc,
                        DT_CENTER | DT_WORDBREAK,
                    );

                    SelectObject(hdc, old_font);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as isize;
                if id == ID_CANCEL_BTN {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_TIMER => {
                if wparam == TIMER_PAIRING_TIMEOUT {
                    KillTimer(hwnd, TIMER_PAIRING_TIMEOUT);
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_APP_CONFIRM_CLOSE => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrWindowState;
                if !ptr.is_null() {
                    (*ptr).confirmed_close = true;
                }
                DestroyWindow(hwnd);
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_PAIRING_TIMEOUT);
                PostQuitMessage(0);
                0
            }
            WM_NCDESTROY => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrWindowState;
                if !ptr.is_null() {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let mut state = Box::from_raw(ptr);
                    if !state.confirmed_close {
                        if let Some(cancel) = state.on_cancel.take() {
                            cancel();
                        }
                    }
                    delete_font(state.title_font);
                    delete_font(state.body_font);
                    delete_font(state.pin_font);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let hwnd_slot = Arc::new(AtomicIsize::new(0));
    let hwnd_for_thread = hwnd_slot.clone();

    std::thread::spawn(move || unsafe {
        let initial_dpi = system_dpi();
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name =
            register_window_class(hinstance, "QuickDropPairingQrWindow", Some(wnd_proc));

        let initial_layout = compute_qr_layout(req.matrix.width, initial_dpi);
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let (pos_x, pos_y, win_w, win_h) = centered_window_rect(
            initial_layout.client_w,
            initial_layout.client_h,
            style,
            initial_dpi,
        );

        let state = Box::new(QrWindowState {
            req,
            on_cancel: Some(Box::new(on_cancel)),
            confirmed_close: false,
            dpi: initial_dpi,
            layout: initial_layout,
            title_font: create_ui_font(19, initial_dpi, 600),
            body_font: create_ui_font(13, initial_dpi, 400),
            pin_font: create_ui_font(18, initial_dpi, 700),
        });
        let state_ptr = Box::into_raw(state);

        let win_title = wide("QuickDrop — Pair Device");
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
            state_ptr as _,
        );
        if hwnd.is_null() {
            let mut recovered = Box::from_raw(state_ptr);
            if let Some(cancel) = recovered.on_cancel.take() {
                cancel();
            }
            delete_font(recovered.title_font);
            delete_font(recovered.body_font);
            delete_font(recovered.pin_font);
            return;
        }
        apply_app_icons(hwnd, hinstance);

        let actual_dpi = window_dpi(hwnd);
        if actual_dpi != initial_dpi {
            let state_ref = &mut *state_ptr;
            apply_qr_dpi(hwnd, state_ref, actual_dpi);
            let (nx, ny, nw, nh) = centered_window_rect(
                state_ref.layout.client_w,
                state_ref.layout.client_h,
                style,
                actual_dpi,
            );
            SetWindowPos(hwnd, std::ptr::null_mut(), nx, ny, nw, nh, SWP_NOZORDER);
        }

        let state_ref = &*state_ptr;
        let btn_class = wide("BUTTON");
        let btn_text = wide("Cancel");
        let cancel_btn = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            btn_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
            state_ref.layout.btn_x,
            state_ref.layout.btn_y,
            state_ref.layout.btn_w,
            state_ref.layout.btn_h,
            hwnd,
            ID_CANCEL_BTN as _,
            hinstance,
            std::ptr::null(),
        );
        if !cancel_btn.is_null() && !state_ref.body_font.is_null() {
            SendMessageW(cancel_btn, WM_SETFONT, state_ref.body_font as usize, 1);
        }

        SetTimer(hwnd, TIMER_PAIRING_TIMEOUT, TIMEOUT_MS, None);
        hwnd_for_thread.store(hwnd as isize, Ordering::SeqCst);

        bring_window_to_front(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        hwnd_for_thread.store(0, Ordering::SeqCst);
    });

    QrWindowHandle { hwnd: hwnd_slot }
}

#[cfg(not(windows))]
pub fn show_qr_window(
    _req: QrPopupRequest,
    _on_cancel: impl FnOnce() + Send + 'static,
) -> QrWindowHandle {
    QrWindowHandle::default()
}

#[cfg(test)]
mod tests {
    use super::{compute_qr_layout, scale_dpi, QR_QUIET_MODULES};

    #[test]
    fn qr_layout_uses_integer_module_scaling_across_dpis() {
        for (dpi, expected_min_qr) in [(96, 280), (120, 350), (144, 420), (192, 560)] {
            let layout = compute_qr_layout(33, dpi);
            let total_modules = 33 + QR_QUIET_MODULES * 2;
            assert_eq!(layout.qr_size_px, total_modules * layout.module_px);
            assert!(layout.qr_size_px >= expected_min_qr);
            assert_eq!(layout.qr_size_px % total_modules, 0);
            assert!(layout.client_w >= layout.qr_size_px);
            assert!(layout.client_w >= scale_dpi(380, dpi));
            assert!(layout.btn_y >= layout.qr_y + layout.qr_size_px);
            assert!(layout.btn_y + layout.btn_h <= layout.client_h);
        }
    }
}
