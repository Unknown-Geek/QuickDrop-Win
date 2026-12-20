//! Manual GitHub Release update checker powered by Win32 WinHTTP.
//!
//! Uses `windows-sys`'s `Win32_Networking_WinHttp` binding so the binary does
//! not pull in `reqwest`, `hyper`, or an extra TLS stack. Checks are strictly
//! user-initiated from the tray menu; no binaries are ever downloaded or
//! executed automatically.

use std::cmp::Ordering;

use serde::Deserialize;

use crate::error::{NearbyError, Result};

/// GitHub API endpoint queried when the user clicks **Check for Updates...**.
pub const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/Unknown-Geek/QuickDrop-Win/releases/latest";

#[cfg(windows)]
const API_HOST: &str = "api.github.com";
#[cfg(windows)]
const API_PATH: &str = "/repos/Unknown-Geek/QuickDrop-Win/releases/latest";

/// Request/connect/resolve/receive timeout for update checks (10 seconds).
pub const UPDATE_TIMEOUT_MS: u32 = 10_000;

/// Upper bound on the GitHub API JSON body accepted into memory (256 KiB).
#[cfg(windows)]
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Allowed URL prefix when opening a release page in the user's browser.
const ALLOWED_RELEASE_URL_PREFIX: &str = "https://github.com/Unknown-Geek/QuickDrop-Win/";

/// Outcome of a manual update check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate {
        current: String,
        latest: String,
    },
    UpdateAvailable {
        current: String,
        latest: String,
        url: String,
    },
}

/// Parsed SemVer 2.0.0 version supporting optional `v`/`V` prefix, dot-separated
/// pre-release identifiers, and ignored `+build` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Vec<PreReleaseId>,
}

/// Single dot-separated identifier in a SemVer pre-release tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseId {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreReleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // Per SemVer 2.0.0 §11.4.1, numeric identifiers always have lower
            // precedence than non-numeric identifiers.
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        let core = self
            .major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch));
        if core != Ordering::Equal {
            return core;
        }
        match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
            (true, true) => Ordering::Equal,
            // Stable release has higher precedence than a pre-release.
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre_release.iter().zip(other.pre_release.iter()) {
                    let ord = a.cmp(b);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                self.pre_release.len().cmp(&other.pre_release.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_numeric_segment(seg: &str) -> Option<u64> {
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<u64>().ok()
}

/// Strictly parses a SemVer 2.0.0 string (with optional leading `v`/`V`).
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    // Strip optional build metadata (ignored for precedence).
    let (before_build, build) = match without_v.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (without_v, None),
    };
    if let Some(build_meta) = build {
        if build_meta.is_empty()
            || build_meta.split('.').any(|part| {
                part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
    }

    let (core, pre_str) = match before_build.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (before_build, None),
    };

    let mut parts = core.split('.');
    let major = parse_numeric_segment(parts.next()?)?;
    let minor = parse_numeric_segment(parts.next()?)?;
    let patch = parse_numeric_segment(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }

    let mut pre_release = Vec::new();
    if let Some(pre) = pre_str {
        if pre.is_empty() {
            return None;
        }
        for id in pre.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if id.bytes().all(|b| b.is_ascii_digit()) {
                pre_release.push(PreReleaseId::Numeric(id.parse::<u64>().ok()?));
            } else {
                pre_release.push(PreReleaseId::AlphaNumeric(id.to_string()));
            }
        }
    }

    Some(SemVer {
        major,
        minor,
        patch,
        pre_release,
    })
}

/// Validates that a release URL points safely to this repository on GitHub
/// over HTTPS with no control characters.
pub fn is_safe_release_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with(ALLOWED_RELEASE_URL_PREFIX) && !trimmed.chars().any(char::is_control)
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
}

/// Parses a GitHub Releases API JSON payload and compares `tag_name` strictly
/// against `current_version`.
pub fn evaluate_release_json(json: &str, current_version: &str) -> Result<UpdateCheckResult> {
    let release: GitHubRelease = serde_json::from_str(json)
        .map_err(|e| NearbyError::protocol(format!("invalid release response JSON: {e}")))?;

    let tag = release.tag_name.trim();
    let url = release.html_url.trim();
    if tag.is_empty() {
        return Err(NearbyError::protocol("release response missing tag_name"));
    }
    if !is_safe_release_url(url) {
        return Err(NearbyError::protocol(
            "release response returned an unexpected URL",
        ));
    }

    let current = parse_semver(current_version)
        .ok_or_else(|| NearbyError::protocol(format!("invalid app version: {current_version}")))?;
    let latest = parse_semver(tag)
        .ok_or_else(|| NearbyError::protocol(format!("invalid release tag version: {tag}")))?;

    if latest > current {
        Ok(UpdateCheckResult::UpdateAvailable {
            current: current_version.trim().to_string(),
            latest: tag.to_string(),
            url: url.to_string(),
        })
    } else {
        Ok(UpdateCheckResult::UpToDate {
            current: current_version.trim().to_string(),
            latest: tag.to_string(),
        })
    }
}

/// Fetches the latest GitHub Release using Win32 WinHTTP and compares it
/// against `env!("CARGO_PKG_VERSION")`.
#[cfg(windows)]
pub fn check_for_updates() -> Result<UpdateCheckResult> {
    let body = fetch_latest_release_json()?;
    evaluate_release_json(&body, env!("CARGO_PKG_VERSION"))
}

#[cfg(not(windows))]
pub fn check_for_updates() -> Result<UpdateCheckResult> {
    Err(NearbyError::InputOutput(
        "update checks require Windows WinHTTP".to_string(),
    ))
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

#[cfg(windows)]
struct WinHttpHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn fetch_latest_release_json() -> Result<String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetTimeouts, INTERNET_DEFAULT_HTTPS_PORT,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_FLAG_SECURE,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    let io_err = |step: &str| {
        let code = unsafe { GetLastError() };
        NearbyError::InputOutput(format!("{step} failed (WinHTTP error {code})"))
    };

    let user_agent = wide(&format!("QuickDrop-Win/{}", env!("CARGO_PKG_VERSION")));
    let session = unsafe {
        WinHttpOpen(
            user_agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(io_err("WinHttpOpen"));
    }
    let session = WinHttpHandle(session);

    let timeout = UPDATE_TIMEOUT_MS as i32;
    if unsafe { WinHttpSetTimeouts(session.0, timeout, timeout, timeout, timeout) } == 0 {
        return Err(io_err("WinHttpSetTimeouts"));
    }

    let host = wide(API_HOST);
    let connect =
        unsafe { WinHttpConnect(session.0, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0) };
    if connect.is_null() {
        return Err(io_err("WinHttpConnect"));
    }
    let connect = WinHttpHandle(connect);

    let verb = wide("GET");
    let path = wide(API_PATH);
    let request = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request.is_null() {
        return Err(io_err("WinHttpOpenRequest"));
    }
    let request = WinHttpHandle(request);

    let headers = wide("Accept: application/vnd.github+json\r\n");
    if unsafe {
        WinHttpAddRequestHeaders(
            request.0,
            headers.as_ptr(),
            (headers.len() - 1) as u32,
            WINHTTP_ADDREQ_FLAG_ADD,
        )
    } == 0
    {
        return Err(io_err("WinHttpAddRequestHeaders"));
    }

    if unsafe { WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) } == 0
    {
        return Err(io_err("WinHttpSendRequest"));
    }

    if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) } == 0 {
        return Err(io_err("WinHttpReceiveResponse"));
    }

    let mut status_code: u32 = 0;
    let mut status_size = std::mem::size_of::<u32>() as u32;
    if unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_size,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io_err("WinHttpQueryHeaders"));
    }
    if status_code != 200 {
        return Err(NearbyError::InputOutput(format!(
            "GitHub API returned HTTP {status_code} for {LATEST_RELEASE_API_URL}"
        )));
    }

    let mut body = Vec::new();
    loop {
        let mut available: u32 = 0;
        if unsafe { WinHttpQueryDataAvailable(request.0, &mut available) } == 0 {
            return Err(io_err("WinHttpQueryDataAvailable"));
        }
        if available == 0 {
            break;
        }
        let chunk_len = available as usize;
        if body.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(NearbyError::protocol(
                "GitHub release response exceeded size limit",
            ));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        let mut read: u32 = 0;
        if unsafe {
            WinHttpReadData(
                request.0,
                body[start..].as_mut_ptr().cast(),
                available,
                &mut read,
            )
        } == 0
        {
            return Err(io_err("WinHttpReadData"));
        }
        body.truncate(start + read as usize);
    }

    String::from_utf8(body)
        .map_err(|e| NearbyError::protocol(format!("release response was not valid UTF-8: {e}")))
}

/// Presents a native Win32 dialog summarizing an update check outcome and opens
/// the GitHub release page only if the user confirms with **Yes**.
pub fn show_update_dialog(result: &Result<UpdateCheckResult>) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MessageBoxW, IDYES, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND,
            MB_TOPMOST, MB_YESNO,
        };

        let title = wide("QuickDrop — Check for Updates");
        match result {
            Ok(UpdateCheckResult::UpdateAvailable {
                current,
                latest,
                url,
            }) => {
                let text = wide(&format!(
                    "QuickDrop for Windows {latest} is available (you have v{current}).\n\nOpen the release page in your default browser?"
                ));
                let choice = MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
                );
                if choice == IDYES {
                    if let Err(e) = crate::transfer::open_with_shell(url) {
                        tracing::warn!("failed to open release page: {e}");
                    }
                }
            }
            Ok(UpdateCheckResult::UpToDate { current, .. }) => {
                let text = wide(&format!(
                    "You are up to date (QuickDrop for Windows v{current})."
                ));
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
                );
            }
            Err(e) => {
                let text = wide(&format!("Could not check for updates:\n\n{e}"));
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_compares_versions_and_prereleases_strictly() {
        assert!(parse_semver("v0.2.0").unwrap() > parse_semver("0.1.2").unwrap());
        assert!(parse_semver("V1.10.0").unwrap() > parse_semver("1.2.9").unwrap());
        assert_eq!(
            parse_semver("v1.3.0+build.42").unwrap(),
            parse_semver("1.3.0").unwrap()
        );

        // Pre-release tags always sort below the matching stable release.
        assert!(parse_semver("1.3.0-rc.1").unwrap() < parse_semver("1.3.0").unwrap());
        assert!(parse_semver("1.3.0-alpha.1").unwrap() < parse_semver("1.3.0-alpha.2").unwrap());
        assert!(parse_semver("1.3.0-alpha.2").unwrap() < parse_semver("1.3.0-alpha.10").unwrap());
        assert!(parse_semver("1.3.0-alpha").unwrap() < parse_semver("1.3.0-alpha.1").unwrap());
        assert!(parse_semver("1.3.0-1").unwrap() < parse_semver("1.3.0-alpha").unwrap());

        // Malformed tags are rejected cleanly.
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1.2.3-",
            "1.2.3-alpha..1",
            "1.2.3+",
            "release-2026",
        ] {
            assert!(parse_semver(bad).is_none(), "expected None for {bad:?}");
        }
    }

    #[test]
    fn evaluate_release_json_handles_update_up_to_date_and_errors() {
        let newer = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v0.2.0",
            "body": "ignored"
        }"#;
        assert_eq!(
            evaluate_release_json(newer, "0.1.2").unwrap(),
            UpdateCheckResult::UpdateAvailable {
                current: "0.1.2".into(),
                latest: "v0.2.0".into(),
                url: "https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v0.2.0".into(),
            }
        );

        // Same version or pre-release of the same version is treated as up to date.
        let same = r#"{
            "tag_name": "v1.3.0",
            "html_url": "https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v1.3.0"
        }"#;
        assert_eq!(
            evaluate_release_json(same, "1.3.0").unwrap(),
            UpdateCheckResult::UpToDate {
                current: "1.3.0".into(),
                latest: "v1.3.0".into(),
            }
        );
        let pre = r#"{
            "tag_name": "v1.3.0-rc.1",
            "html_url": "https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v1.3.0-rc.1"
        }"#;
        assert_eq!(
            evaluate_release_json(pre, "1.3.0").unwrap(),
            UpdateCheckResult::UpToDate {
                current: "1.3.0".into(),
                latest: "v1.3.0-rc.1".into(),
            }
        );

        // Malformed JSON, malformed tag, and untrusted URLs are rejected.
        assert!(evaluate_release_json("{not json", "1.3.0").is_err());
        assert!(evaluate_release_json(
            r#"{"tag_name":"latest","html_url":"https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/latest"}"#,
            "1.3.0"
        )
        .is_err());
        assert!(evaluate_release_json(
            r#"{"tag_name":"v9.9.9","html_url":"https://evil.example/drop.exe"}"#,
            "1.3.0"
        )
        .is_err());
        assert!(evaluate_release_json(
            r#"{"tag_name":"v9.9.9","html_url":"http://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v9.9.9"}"#,
            "1.3.0"
        )
        .is_err());
    }
}
