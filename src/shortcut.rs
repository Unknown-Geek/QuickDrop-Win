//! Per-user Windows Start Menu shortcut, explicit AppUserModelID setup (so
//! toast notifications appear under **QuickDrop** instead of "Windows
//! PowerShell"), and Explorer "Send with QuickDrop" integration.

use std::path::{Path, PathBuf};

/// Explicit Application User Model ID shared by the process, Start Menu `.lnk`,
/// and WinRT toast notifications.
pub const APP_USER_MODEL_ID: &str = "QuickDrop.Windows";

/// Per-user Explorer file context menu registry key (`HKCU`).
pub const EXPLORER_SHELL_KEY: &str = r"Software\Classes\*\shell\QuickDropSend";

/// Per-user Explorer file context menu command subkey (`HKCU`).
pub const EXPLORER_SHELL_COMMAND_KEY: &str = r"Software\Classes\*\shell\QuickDropSend\command";

/// Display label used for the Explorer context menu item and SendTo shortcut.
pub const EXPLORER_SEND_LABEL: &str = "Send with QuickDrop";

/// Per-user installer preference key set when the user unchecks Explorer
/// integration during Setup so startup does not override their choice.
pub const APP_PREFS_KEY: &str = r"Software\QuickDrop";

/// Value name under [`APP_PREFS_KEY`] set to `"1"` when opted out in Setup.
pub const DISABLE_EXPLORER_SEND_VALUE: &str = "DisableExplorerSend";

/// Formats the Explorer shell command string invoking `--send` for a file.
pub fn explorer_send_command(exe_path: &Path) -> String {
    format!("\"{}\" --send \"%1\"", exe_path.display())
}

/// Returns `%APPDATA%\Microsoft\Windows\SendTo\QuickDrop.lnk` when available.
pub fn sendto_shortcut_path() -> Option<PathBuf> {
    dirs::data_dir().map(|d| {
        d.join("Microsoft")
            .join("Windows")
            .join("SendTo")
            .join("QuickDrop.lnk")
    })
}

/// Sets the current process's explicit AppUserModelID before creating UI or
/// sending toast notifications.
#[cfg(windows)]
pub fn set_process_app_id() {
    use windows::core::HSTRING;
    use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;

    let app_id = HSTRING::from(APP_USER_MODEL_ID);
    unsafe {
        if let Err(e) = SetCurrentProcessExplicitAppUserModelID(&app_id) {
            tracing::debug!("SetCurrentProcessExplicitAppUserModelID failed: {e}");
        }
    }
}

#[cfg(not(windows))]
pub fn set_process_app_id() {}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

/// Creates or updates a Windows `.lnk` shortcut with `QuickDrop.Windows`
/// AppUserModelID pointing to `exe_path`.
#[cfg(windows)]
fn save_shortcut(
    shortcut_path: &Path,
    exe_path: &Path,
    arguments: Option<&str>,
    description: &str,
) -> anyhow::Result<()> {
    use anyhow::Context;
    use windows::core::{Interface, GUID, HSTRING, PCWSTR};
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    // Standard Windows `PKEY_AppUserModel_ID` ({9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, 5).
    const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
        pid: 5,
    };

    if let Some(parent) = shortcut_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let exe_dir = exe_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let exe_w = HSTRING::from(exe_path.as_os_str());
    let dir_w = HSTRING::from(exe_dir.as_os_str());
    let args_w = arguments.map(HSTRING::from);
    let desc_w = HSTRING::from(description);
    let link_w = HSTRING::from(shortcut_path.as_os_str());

    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = init.is_ok();
        let result = (|| -> anyhow::Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance(ShellLink) failed")?;
            link.SetPath(&exe_w)
                .context("IShellLinkW::SetPath failed")?;
            link.SetWorkingDirectory(&dir_w)
                .context("IShellLinkW::SetWorkingDirectory failed")?;
            if let Some(args) = args_w.as_ref() {
                link.SetArguments(args)
                    .context("IShellLinkW::SetArguments failed")?;
            }
            link.SetDescription(&desc_w)
                .context("IShellLinkW::SetDescription failed")?;
            link.SetIconLocation(&exe_w, 0)
                .context("IShellLinkW::SetIconLocation failed")?;

            let store: IPropertyStore = link.cast().context("cast to IPropertyStore failed")?;
            let prop_val = PROPVARIANT::from(APP_USER_MODEL_ID);
            store
                .SetValue(&PKEY_APP_USER_MODEL_ID, &prop_val)
                .context("IPropertyStore::SetValue(AppUserModelID) failed")?;
            store.Commit().context("IPropertyStore::Commit failed")?;

            let persist: IPersistFile = link.cast().context("cast to IPersistFile failed")?;
            persist
                .Save(PCWSTR::from_raw(link_w.as_ptr()), true)
                .context("IPersistFile::Save failed")?;
            Ok(())
        })();
        if should_uninit {
            CoUninitialize();
        }
        result?;
    }
    Ok(())
}

/// Creates or updates `%APPDATA%\Microsoft\Windows\Start Menu\Programs\QuickDrop.lnk`
/// with `System.AppUserModel.ID = QuickDrop.Windows` pointing to the running
/// executable.
#[cfg(windows)]
pub fn ensure_start_menu_shortcut() -> anyhow::Result<()> {
    use anyhow::{anyhow, Context};

    let exe_path = std::env::current_exe().context("failed to resolve current executable path")?;
    let data_dir = dirs::data_dir().ok_or_else(|| anyhow!("failed to resolve %APPDATA%"))?;
    let shortcut_path = data_dir
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("QuickDrop.lnk");
    save_shortcut(&shortcut_path, &exe_path, None, "QuickDrop for Windows")?;
    tracing::debug!(
        "registered Start Menu shortcut {} with AUMID {APP_USER_MODEL_ID}",
        shortcut_path.display()
    );
    Ok(())
}

#[cfg(not(windows))]
pub fn ensure_start_menu_shortcut() -> anyhow::Result<()> {
    Ok(())
}

/// Returns `true` when Setup recorded an explicit opt-out for Explorer
/// "Send with QuickDrop" integration.
#[cfg(windows)]
fn is_explorer_send_disabled_by_installer() -> bool {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ,
    };

    let key_w = wide(APP_PREFS_KEY);
    let val_w = wide(DISABLE_EXPLORER_SEND_VALUE);
    let mut hkey: HKEY = std::ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return false;
    }
    let mut value_type: u32 = 0;
    let mut buf = [0u16; 8];
    let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let qstatus = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if qstatus != ERROR_SUCCESS || value_type != REG_SZ {
        return false;
    }
    let units = (byte_len as usize) / std::mem::size_of::<u16>();
    let end = buf[..units.min(buf.len())]
        .iter()
        .position(|&u| u == 0)
        .unwrap_or(units.min(buf.len()));
    String::from_utf16_lossy(&buf[..end]).trim() == "1"
}

/// Ensures the per-user Explorer "Send with QuickDrop" context menu entry and
/// `SendTo\QuickDrop.lnk` shortcut point to the running executable, unless the
/// user unchecked Explorer integration during Setup.
#[cfg(windows)]
pub fn ensure_explorer_send() -> anyhow::Result<()> {
    if is_explorer_send_disabled_by_installer() {
        tracing::debug!("Explorer \"Send with QuickDrop\" disabled by installer preference");
        return Ok(());
    }
    register_explorer_send()
}

#[cfg(not(windows))]
pub fn ensure_explorer_send() -> anyhow::Result<()> {
    Ok(())
}

/// Registers the per-user Explorer "Send with QuickDrop" context menu entry and
/// `SendTo\QuickDrop.lnk` shortcut matching `installer/quickdrop.iss`.
#[cfg(windows)]
fn register_explorer_send() -> anyhow::Result<()> {
    use anyhow::{anyhow, Context};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let exe_path = std::env::current_exe().context("failed to resolve current executable path")?;
    let exe_str = exe_path.to_string_lossy();
    let command = explorer_send_command(&exe_path);

    let set_reg_sz = |subkey: &str, name: Option<&str>, value: &str| -> anyhow::Result<()> {
        let subkey_w = wide(subkey);
        let name_w = name.map(wide);
        let value_w = wide(value);
        let mut hkey: HKEY = std::ptr::null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(anyhow!(
                "failed to create HKCU\\{subkey} (Win32 error {status})"
            ));
        }
        let name_ptr = name_w.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
        let byte_len = (value_w.len() * std::mem::size_of::<u16>()) as u32;
        let write_status =
            unsafe { RegSetValueExW(hkey, name_ptr, 0, REG_SZ, value_w.as_ptr().cast(), byte_len) };
        unsafe {
            RegCloseKey(hkey);
        }
        if write_status != ERROR_SUCCESS {
            return Err(anyhow!(
                "failed to write HKCU\\{subkey} value {:?} (Win32 error {write_status})",
                name.unwrap_or("(Default)")
            ));
        }
        Ok(())
    };

    set_reg_sz(EXPLORER_SHELL_KEY, None, EXPLORER_SEND_LABEL)?;
    set_reg_sz(EXPLORER_SHELL_KEY, Some("Icon"), &exe_str)?;
    set_reg_sz(EXPLORER_SHELL_COMMAND_KEY, None, &command)?;

    let sendto_path = sendto_shortcut_path()
        .ok_or_else(|| anyhow!("failed to resolve %APPDATA% for SendTo shortcut"))?;
    save_shortcut(&sendto_path, &exe_path, Some("--send"), EXPLORER_SEND_LABEL)?;
    tracing::debug!("registered Explorer \"Send with QuickDrop\" context menu and SendTo shortcut");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_send_command_quotes_executable_and_placeholder() {
        let exe = Path::new(r"C:\Program Files\QuickDrop\quickdrop-win.exe");
        assert_eq!(
            explorer_send_command(exe),
            r#""C:\Program Files\QuickDrop\quickdrop-win.exe" --send "%1""#
        );
        assert_eq!(
            EXPLORER_SHELL_COMMAND_KEY,
            format!(r"{EXPLORER_SHELL_KEY}\command")
        );
    }

    #[test]
    fn sendto_shortcut_path_ends_with_expected_filename() {
        if let Some(path) = sendto_shortcut_path() {
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some("QuickDrop.lnk")
            );
            assert_eq!(
                path.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str()),
                Some("SendTo")
            );
        }
    }
}
