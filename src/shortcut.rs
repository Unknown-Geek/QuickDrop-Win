//! Per-user Windows Start Menu shortcut and explicit AppUserModelID setup so
//! toast notifications appear under **QuickDrop** instead of "Windows PowerShell".

/// Explicit Application User Model ID shared by the process, Start Menu `.lnk`,
/// and WinRT toast notifications.
pub const APP_USER_MODEL_ID: &str = "QuickDrop.Windows";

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

/// Creates or updates `%APPDATA%\Microsoft\Windows\Start Menu\Programs\QuickDrop.lnk`
/// with `System.AppUserModel.ID = QuickDrop.Windows` pointing to the running
/// executable.
#[cfg(windows)]
pub fn ensure_start_menu_shortcut() -> anyhow::Result<()> {
    use std::path::PathBuf;

    use anyhow::{anyhow, Context};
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

    let exe_path = std::env::current_exe().context("failed to resolve current executable path")?;
    let exe_dir = exe_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let data_dir = dirs::data_dir().ok_or_else(|| anyhow!("failed to resolve %APPDATA%"))?;
    let programs_dir = data_dir
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs");
    std::fs::create_dir_all(&programs_dir)
        .with_context(|| format!("failed to create {}", programs_dir.display()))?;
    let shortcut_path = programs_dir.join("QuickDrop.lnk");

    let exe_w = HSTRING::from(exe_path.as_os_str());
    let dir_w = HSTRING::from(exe_dir.as_os_str());
    let desc_w = HSTRING::from("QuickDrop for Windows");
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
