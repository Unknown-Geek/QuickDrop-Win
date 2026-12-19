//! Tiny DPI-aware native Win32 GDI QR pairing popup window.
//!
//! Draws the `qrcode` module matrix directly with `FillRect` (pure black
//! squares on a white background with a 4-module quiet zone) so phone cameras
//! focus immediately without relying on Tauri, Slint, or a webview.

use crate::model::PairingUseCase;
use crate::pairing::QrMatrix;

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
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

#[cfg(windows)]
fn use_case_label(use_case: PairingUseCase) -> &'static str {
    match use_case {
        PairingUseCase::NotificationSync => "Notification Sync",
        PairingUseCase::ClipboardSync => "Clipboard Sync",
    }
}

#[cfg(windows)]
fn scale_dpi(px_96: i32, dpi: i32) -> i32 {
    (px_96 * dpi.max(96) + 48) / 96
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
        BeginPaint, CreateFontW, DeleteObject, DrawTextW, EndPaint, FillRect, GetDC, GetDeviceCaps,
        GetStockObject, ReleaseDC, SelectObject, SetBkMode, SetTextColor, BLACK_BRUSH, DT_CENTER,
        DT_SINGLELINE, DT_WORDBREAK, HBRUSH, HFONT, LOGPIXELSY, PAINTSTRUCT, TRANSPARENT,
        WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW,
        PostQuitMessage, RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer,
        SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage, BS_PUSHBUTTON,
        CREATESTRUCTW, GWLP_USERDATA, HWND_NOTOPMOST, HWND_TOPMOST, IDCANCEL, IDC_ARROW, MSG,
        SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOWNORMAL, WM_APP,
        WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER,
        WNDCLASSW, WS_CAPTION, WS_CHILD, WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const WM_APP_CONFIRM_CLOSE: u32 = WM_APP + 10;
    const TIMER_PAIRING_TIMEOUT: usize = 1;
    const TIMEOUT_MS: u32 = 120_000;
    const ID_CANCEL_BTN: isize = IDCANCEL as isize;
    const QUIET_MODULES: i32 = 4;

    struct QrWindowState {
        req: QrPopupRequest,
        on_cancel: Option<Box<dyn FnOnce() + Send>>,
        confirmed_close: bool,
        dpi: i32,
        module_px: i32,
        qr_x: i32,
        qr_y: i32,
        qr_size_px: i32,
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
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrWindowState;
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !ptr.is_null() {
                    let state = &*ptr;
                    let mut rc: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut rc);
                    let dpi = state.dpi;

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
                        left: state.qr_x,
                        top: state.qr_y,
                        right: state.qr_x + state.qr_size_px,
                        bottom: state.qr_y + state.qr_size_px,
                    };
                    FillRect(hdc, &qr_box, white_brush);

                    let w = state.req.matrix.width as i32;
                    let m = state.module_px;
                    for my in 0..w {
                        for mx in 0..w {
                            if state.req.matrix.is_dark(mx as usize, my as usize) {
                                let left = state.qr_x + (mx + QUIET_MODULES) * m;
                                let top = state.qr_y + (my + QUIET_MODULES) * m;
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
                        top: state.qr_y + state.qr_size_px + scale_dpi(12, dpi),
                        right: rc.right - scale_dpi(24, dpi),
                        bottom: state.qr_y + state.qr_size_px + scale_dpi(54, dpi),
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
                    if !state.title_font.is_null() {
                        DeleteObject(state.title_font as _);
                    }
                    if !state.body_font.is_null() {
                        DeleteObject(state.body_font as _);
                    }
                    if !state.pin_font.is_null() {
                        DeleteObject(state.pin_font as _);
                    }
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let hwnd_slot = Arc::new(AtomicIsize::new(0));
    let hwnd_for_thread = hwnd_slot.clone();

    std::thread::spawn(move || unsafe {
        let screen_dc = GetDC(std::ptr::null_mut());
        let dpi = if !screen_dc.is_null() {
            let d = GetDeviceCaps(screen_dc, LOGPIXELSY as i32);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            d.max(96)
        } else {
            96
        };

        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("QuickDropPairingQrWindow");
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

        let total_modules = (req.matrix.width as i32 + QUIET_MODULES * 2).max(1);
        let min_qr_px = scale_dpi(280, dpi);
        let module_px = ((min_qr_px + total_modules - 1) / total_modules).max(1);
        let qr_size_px = total_modules * module_px;

        let client_w = (qr_size_px + scale_dpi(72, dpi)).max(scale_dpi(380, dpi));
        let client_h = qr_size_px + scale_dpi(216, dpi);
        let qr_x = (client_w - qr_size_px) / 2;
        let qr_y = scale_dpi(104, dpi);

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
            -scale_dpi(18, dpi),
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

        let state = Box::new(QrWindowState {
            req,
            on_cancel: Some(Box::new(on_cancel)),
            confirmed_close: false,
            dpi,
            module_px,
            qr_x,
            qr_y,
            qr_size_px,
            title_font,
            body_font,
            pin_font,
        });
        let state_ptr = Box::into_raw(state);

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);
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
            if !recovered.title_font.is_null() {
                DeleteObject(recovered.title_font as _);
            }
            if !recovered.body_font.is_null() {
                DeleteObject(recovered.body_font as _);
            }
            if !recovered.pin_font.is_null() {
                DeleteObject(recovered.pin_font as _);
            }
            return;
        }

        let btn_class = wide("BUTTON");
        let btn_text = wide("Cancel");
        let btn_w = scale_dpi(120, dpi);
        let btn_h = scale_dpi(32, dpi);
        let btn_x = (client_w - btn_w) / 2;
        let btn_y = client_h - scale_dpi(48, dpi);
        let cancel_btn = CreateWindowExW(
            0,
            btn_class.as_ptr(),
            btn_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
            btn_x,
            btn_y,
            btn_w,
            btn_h,
            hwnd,
            ID_CANCEL_BTN as _,
            hinstance,
            std::ptr::null(),
        );
        if !cancel_btn.is_null() && !body_font.is_null() {
            SendMessageW(cancel_btn, WM_SETFONT, body_font as usize, 1);
        }

        SetTimer(hwnd, TIMER_PAIRING_TIMEOUT, TIMEOUT_MS, None);
        hwnd_for_thread.store(hwnd as isize, Ordering::SeqCst);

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
