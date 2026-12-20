//! Native Win32 message dialogs and Explorer peer-picker listbox.

#[cfg(windows)]
use super::dpi::{
    apply_app_icons, bring_window_to_front, centered_window_rect, create_ui_font, delete_font,
    register_window_class, scale_dpi, system_dpi, wide,
};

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
