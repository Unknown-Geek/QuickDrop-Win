#![allow(dead_code)] // Wired into NearbyConnection/startup in Step 3+.

//! Persistent storage helpers: app data directory, atomic file writes, and
//! DPAPI protection for secrets at rest.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{NearbyError, Result};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const DPAPI_PREFIX: &[u8] = b"QDP1";

pub fn app_data_dir() -> PathBuf {
    if let Ok(overridden) = std::env::var("QUICKDROP_DATA_DIR") {
        if !overridden.trim().is_empty() {
            return PathBuf::from(overridden);
        }
    }
    dirs::data_dir()
        .map(|d| d.join("QuickDrop"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .map_err(|e| NearbyError::InputOutput(format!("failed to create {}: {e}", path.display())))
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        ensure_dir(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quickdrop");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.{}.{counter}.tmp", std::process::id());
    let tmp = match parent {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| {
                NearbyError::InputOutput(format!("failed to create {}: {e}", tmp.display()))
            })?;
        file.write_all(data).map_err(|e| {
            NearbyError::InputOutput(format!("failed to write {}: {e}", tmp.display()))
        })?;
        file.sync_all().map_err(|e| {
            NearbyError::InputOutput(format!("failed to sync {}: {e}", tmp.display()))
        })?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| {
            NearbyError::InputOutput(format!(
                "failed to replace {} with {}: {e}",
                path.display(),
                tmp.display()
            ))
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Protects `plaintext` with DPAPI (current-user scope) and prefixes a magic
/// header so we can distinguish protected files from legacy plaintext.
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = dpapi_protect(plaintext)?;
    let mut out = Vec::with_capacity(DPAPI_PREFIX.len() + cipher.len());
    out.extend_from_slice(DPAPI_PREFIX);
    out.extend_from_slice(&cipher);
    Ok(out)
}

/// Reverses [`protect`]. Data without the magic prefix is returned unchanged,
/// which supports plaintext files written by older builds or tests.
pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    let Some(cipher) = data.strip_prefix(DPAPI_PREFIX) else {
        return Ok(data.to_vec());
    };
    dpapi_unprotect(cipher)
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(NearbyError::crypto("DPAPI CryptProtectData failed"));
    }
    let result = if output.pbData.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() }
    };
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(result)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(NearbyError::crypto("DPAPI CryptUnprotectData failed"));
    }
    let result = if output.pbData.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() }
    };
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(result)
}

#[cfg(not(windows))]
fn dpapi_protect(_data: &[u8]) -> Result<Vec<u8>> {
    Err(NearbyError::crypto(
        "DPAPI protection is only available on Windows; refusing to write plaintext secrets",
    ))
}

#[cfg(not(windows))]
fn dpapi_unprotect(_data: &[u8]) -> Result<Vec<u8>> {
    Err(NearbyError::crypto(
        "DPAPI protection is only available on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn protect_unprotect_round_trip() {
        let data = b"secret signing key bytes";
        let protected = protect(data).unwrap();
        assert_eq!(&protected[..4], DPAPI_PREFIX);
        assert_ne!(&protected[4..], data);
        assert_eq!(unprotect(&protected).unwrap(), data);
    }

    #[test]
    fn plaintext_is_passed_through() {
        assert_eq!(unprotect(b"plain json").unwrap(), b"plain json");
    }
}
