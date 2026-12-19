//! Native Win32 GUI dialogs for QR pairing, PIN-verified transfer consent, and
//! new-device onboarding instructions.
//!
//! Built directly on `windows-sys` + GDI so release builds need no console
//! window and no heavy webview runtime.

use crate::model::PairingUseCase;
use crate::pairing::QrBitmap;
use crate::protocol::ConsentDecision;

/// Data displayed inside the native QR pairing popup window.
#[derive(Debug, Clone)]
pub struct QrPopupRequest {
    pub device_name: String,
    pub use_case: PairingUseCase,
    pub pin_code: String,
    pub bitmap: QrBitmap,
}

/// Data displayed inside the native transfer consent dialog.
#[derive(Debug, Clone)]
pub struct ConsentDialogRequest {
    pub device_name: String,
    pub pin_code: String,
    pub description: String,
    pub allows_trust: bool,
}

/// Handle used to close an open QR popup programmatically (for example when
/// pairing confirmation succeeds).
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

/// Opens the native QR pairing popup on a dedicated UI thread and returns a
/// [`QrWindowHandle`] to dismiss it when pairing confirms.
#[cfg(windows)]
pub fn show_qr_window(
    req: QrPopupRequest,
    on_cancel: impl FnOnce() + Send + 'static,
) -> QrWindowHandle {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, DeleteObject, DrawTextW, EndPaint, GetStockObject, SelectObject,
        SetBkMode, SetDIBitsToDevice, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, DT_CENTER, DT_SINGLELINE, DT_WORDBREAK, HFONT, PAINTSTRUCT, TRANSPARENT,
        WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, PostQuitMessage,
        RegisterClassW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
        TranslateMessage, BS_PUSHBUTTON, CREATESTRUCTW, CW_USEDEFAULT, GWLP_USERDATA,
        HWND_NOTOPMOST, HWND_TOPMOST, IDCANCEL, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN,
        SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOWNORMAL, WM_APP, WM_CLOSE, WM_COMMAND,
        WM_CREATE, WM_DESTROY, WM_NCDESTROY, WM_PAINT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD,
        WS_OVERLAPPED, WS_SYSMENU, WS_VISIBLE,
    };

    const WM_APP_CONFIRM_CLOSE: u32 = WM_APP + 10;
    const TIMER_PAIRING_TIMEOUT: usize = 1;
    const TIMEOUT_MS: u32 = 120_000;
    const ID_CANCEL_BTN: isize = IDCANCEL as isize;

    struct QrWindowState {
        req: QrPopupRequest,
        on_cancel: Option<Box<dyn FnOnce() + Send>>,
        confirmed_close: bool,
        title_font: HFONT,
        body_font: HFONT,
        pin_font: HFONT,
        qr_x: i32,
        qr_y: i32,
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
                    SetBkMode(hdc, TRANSPARENT as i32);

                    // Title.
                    let old_font = SelectObject(hdc, state.title_font as _);
                    SetTextColor(hdc, 0x001F_1A16);
                    let mut title_rc = RECT {
                        left: 20,
                        top: 16,
                        right: rc.right - 20,
                        bottom: 46,
                    };
                    let title = wide(&format!("Pair with {}", state.req.device_name));
                    DrawTextW(
                        hdc,
                        title.as_ptr(),
                        (title.len() - 1) as i32,
                        &mut title_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    // Subtitle (use case).
                    SelectObject(hdc, state.body_font as _);
                    SetTextColor(hdc, 0x0066_5B52);
                    let mut sub_rc = RECT {
                        left: 20,
                        top: 46,
                        right: rc.right - 20,
                        bottom: 70,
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

                    // 4-digit PIN.
                    SelectObject(hdc, state.pin_font as _);
                    SetTextColor(hdc, 0x00E8_731A); // BGR for #1A73E8
                    let mut pin_rc = RECT {
                        left: 20,
                        top: 70,
                        right: rc.right - 20,
                        bottom: 98,
                    };
                    let pin = wide(&format!("PIN: {}", state.req.pin_code));
                    DrawTextW(
                        hdc,
                        pin.as_ptr(),
                        (pin.len() - 1) as i32,
                        &mut pin_rc,
                        DT_CENTER | DT_SINGLELINE,
                    );

                    // Crisp 1:1 nearest-neighbor QR bitmap (top-down DIB).
                    let bmi = BITMAPINFO {
                        bmiHeader: BITMAPINFOHEADER {
                            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                            biWidth: state.req.bitmap.width as i32,
                            biHeight: -(state.req.bitmap.height as i32),
                            biPlanes: 1,
                            biBitCount: 32,
                            biCompression: BI_RGB,
                            biSizeImage: state.req.bitmap.bgra.len() as u32,
                            biXPelsPerMeter: 0,
                            biYPelsPerMeter: 0,
                            biClrUsed: 0,
                            biClrImportant: 0,
                        },
                        bmiColors: [std::mem::zeroed(); 1],
                    };
                    SetDIBitsToDevice(
                        hdc,
                        state.qr_x,
                        state.qr_y,
                        state.req.bitmap.width,
                        state.req.bitmap.height,
                        0,
                        0,
                        0,
                        state.req.bitmap.height,
                        state.req.bitmap.bgra.as_ptr() as _,
                        &bmi,
                        DIB_RGB_COLORS,
                    );

                    // Footer hint.
                    SelectObject(hdc, state.body_font as _);
                    SetTextColor(hdc, 0x0066_5B52);
                    let mut hint_rc = RECT {
                        left: 24,
                        top: state.qr_y + state.req.bitmap.height as i32 + 12,
                        right: rc.right - 24,
                        bottom: state.qr_y + state.req.bitmap.height as i32 + 52,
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

        let qr_px = req.bitmap.width as i32;
        let client_w = (qr_px + 72).max(380);
        let client_h = qr_px + 216;
        let qr_x = (client_w - qr_px) / 2;
        let qr_y = 104;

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
            -18,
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
            title_font,
            body_font,
            pin_font,
            qr_x,
            qr_y,
        });
        let state_ptr = Box::into_raw(state);

        let win_title = wide("QuickDrop — Pair Device");
        let win_w = client_w + 16;
        let win_h = client_h + 39;
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);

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
        let btn_w = 120;
        let btn_h = 32;
        let btn_x = (client_w - btn_w) / 2;
        let btn_y = client_h - 48;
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
            use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_SETFONT};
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
        let _ = CW_USEDEFAULT;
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
