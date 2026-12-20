//! Per-user Windows named mutex preventing duplicate QuickDrop tray instances.

#[cfg(windows)]
use crate::ui::wide;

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

#[cfg(all(test, windows))]
mod tests {
    use super::acquire_single_instance_named;

    #[test]
    fn single_instance_mutex_blocks_second_holder_until_dropped() {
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
