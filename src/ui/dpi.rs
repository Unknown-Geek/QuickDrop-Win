//! Shared DPI scaling math and Win32 GDI/window helpers.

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

#[cfg(test)]
mod tests {
    use super::scale_dpi;

    #[test]
    fn scale_dpi_handles_standard_windows_scales_and_rounding() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(100, 120), 125);
        assert_eq!(scale_dpi(100, 144), 150);
        assert_eq!(scale_dpi(100, 192), 200);
        // Rounded integer arithmetic (px * dpi + 48) / 96.
        assert_eq!(scale_dpi(13, 120), 16);
        assert_eq!(scale_dpi(19, 120), 24);
        assert_eq!(scale_dpi(280, 120), 350);
        assert_eq!(scale_dpi(280, 144), 420);
        assert_eq!(scale_dpi(280, 192), 560);
        // Sub-96 values clamp cleanly to 96 DPI.
        assert_eq!(scale_dpi(100, 72), 100);
    }
}
