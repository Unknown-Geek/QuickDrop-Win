//! Network-change and sleep/wake monitor driving mDNS reloads.

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::Sender;

use super::{reload_mdns, MdnsRuntime, PeerEvent};

/// Debounce delay after a Win32 network interface notification before
/// re-evaluating whether local interfaces changed.
pub const NETWORK_DEBOUNCE: Duration = Duration::from_secs(1);

/// Maximum total wait from the first event in a network-change burst so
/// staggered OS notifications cannot push the reload out indefinitely.
pub const NETWORK_DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(2);

/// Minimum interval between consecutive mDNS re-registrations to prevent
/// rapid reload loops on flapping networks.
pub const RELOAD_MIN_INTERVAL: Duration = Duration::from_secs(3);

/// Initial delay before retrying a failed mDNS reload.
pub const RELOAD_RETRY_BASE: Duration = Duration::from_secs(2);

/// Maximum delay between mDNS reload retries (exponential backoff cap).
pub const RELOAD_RETRY_MAX: Duration = Duration::from_secs(60);

/// Interval between local interface snapshot polls when the event-driven
/// Win32 monitor is unavailable.
pub const MONITOR_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Computes the capped exponential backoff delay for a failed reload attempt.
pub fn reload_retry_delay(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(16);
    let factor = 1u32 << exponent;
    RELOAD_RETRY_BASE
        .saturating_mul(factor)
        .min(RELOAD_RETRY_MAX)
}

/// Reason why an mDNS re-registration was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadReason {
    NetworkChange,
    SystemResume,
}

impl ReloadReason {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::NetworkChange => "network change",
            Self::SystemResume => "system resume from sleep",
        }
    }
}

/// Oper status of a local interface, if the platform exposes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterfaceLinkStatus {
    Up,
    Down,
    Other(u8),
}

/// Address family details recorded in a local interface snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalInterfaceAddressKind {
    V4 {
        ip: Ipv4Addr,
        netmask: Ipv4Addr,
        prefix_len: u8,
    },
    V6 {
        ip: Ipv6Addr,
        prefix_len: u8,
    },
}

/// One non-loopback address entry in a [`LocalInterfaceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocalInterfaceAddress {
    pub interface_name: String,
    pub interface_index: Option<u32>,
    pub link_status: Option<InterfaceLinkStatus>,
    pub address: LocalInterfaceAddressKind,
}

/// Sorted snapshot of all active non-loopback local interface addresses.
pub type LocalInterfaceSnapshot = BTreeSet<LocalInterfaceAddress>;

#[cfg(windows)]
fn interface_link_statuses() -> HashMap<u32, InterfaceLinkStatus> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent, IfOperStatusUp,
    };

    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
        return HashMap::new();
    }
    let mut statuses = HashMap::new();
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
        for i in 0..count {
            let row = &*rows.add(i);
            let op = row.OperStatus;
            let status = if op == IfOperStatusUp {
                InterfaceLinkStatus::Up
            } else if op == IfOperStatusDown
                || op == IfOperStatusNotPresent
                || op == IfOperStatusLowerLayerDown
            {
                InterfaceLinkStatus::Down
            } else {
                InterfaceLinkStatus::Other(op as u8)
            };
            statuses.insert(row.InterfaceIndex, status);
        }
        FreeMibTable(table as *const _);
    }
    statuses
}

#[cfg(not(windows))]
fn interface_link_statuses() -> HashMap<u32, InterfaceLinkStatus> {
    HashMap::new()
}

/// Returns a sorted snapshot of all active non-loopback local interfaces,
/// including interface name/index, IPv4 address + netmask, IPv6 address +
/// prefix length, and (on Windows) link oper status.
pub fn active_local_interfaces() -> LocalInterfaceSnapshot {
    let link_statuses = interface_link_statuses();
    let mut snapshot = LocalInterfaceSnapshot::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let index = iface.index;
            let link_status = index.and_then(|idx| link_statuses.get(&idx).copied());
            let address = match iface.addr {
                if_addrs::IfAddr::V4(v4) => {
                    if v4.ip.is_unspecified() || v4.ip.is_loopback() {
                        continue;
                    }
                    LocalInterfaceAddressKind::V4 {
                        ip: v4.ip,
                        netmask: v4.netmask,
                        prefix_len: v4.prefixlen,
                    }
                }
                if_addrs::IfAddr::V6(v6) => {
                    if v6.ip.is_unspecified() || v6.ip.is_loopback() {
                        continue;
                    }
                    LocalInterfaceAddressKind::V6 {
                        ip: v6.ip,
                        prefix_len: v6.prefixlen,
                    }
                }
            };
            snapshot.insert(LocalInterfaceAddress {
                interface_name: iface.name,
                interface_index: index,
                link_status,
                address,
            });
        }
    }
    snapshot
}

/// Returns `true` when the local interface snapshot changed.
pub fn interface_snapshots_differ(
    previous: &LocalInterfaceSnapshot,
    current: &LocalInterfaceSnapshot,
) -> bool {
    previous != current
}

/// Outcome returned by [`ReloadGuard::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadDecision {
    /// Proceed with building a new daemon and swapping mDNS now.
    ReloadNow,
    /// Skip because the local interface snapshot did not change.
    SkipUnchanged,
    /// Defer until `retry_after` to enforce the minimum reload interval.
    RateLimited { retry_after: Duration },
}

/// Pure decision helper that suppresses redundant network-change reloads and
/// rate-limits consecutive reloads.
#[derive(Debug)]
pub struct ReloadGuard {
    last_interfaces: LocalInterfaceSnapshot,
    last_reload: Option<Instant>,
    min_interval: Duration,
}

impl ReloadGuard {
    pub fn new(initial_interfaces: LocalInterfaceSnapshot, min_interval: Duration) -> Self {
        Self {
            last_interfaces: initial_interfaces,
            last_reload: None,
            min_interval,
        }
    }

    pub fn evaluate(
        &mut self,
        reason: ReloadReason,
        current_interfaces: LocalInterfaceSnapshot,
        now: Instant,
    ) -> ReloadDecision {
        if reason == ReloadReason::NetworkChange
            && !interface_snapshots_differ(&self.last_interfaces, &current_interfaces)
        {
            return ReloadDecision::SkipUnchanged;
        }
        if let Some(last) = self.last_reload {
            let elapsed = now.saturating_duration_since(last);
            if elapsed < self.min_interval {
                return ReloadDecision::RateLimited {
                    retry_after: self.min_interval - elapsed,
                };
            }
        }
        self.last_interfaces = current_interfaces;
        self.last_reload = Some(now);
        ReloadDecision::ReloadNow
    }

    /// Forces a reload for a scheduled failure retry, bypassing the
    /// unchanged-snapshot and minimum-interval checks. Retry pacing is handled
    /// separately by the reload worker's capped exponential backoff.
    pub fn evaluate_retry(
        &mut self,
        current_interfaces: LocalInterfaceSnapshot,
        now: Instant,
    ) -> ReloadDecision {
        self.last_interfaces = current_interfaces;
        self.last_reload = Some(now);
        ReloadDecision::ReloadNow
    }
}

/// Browser generation assigned to the initial daemon started by

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingReload {
    pub(super) reason: ReloadReason,
    pub(super) burst_started: Instant,
    pub(super) due_at: Instant,
    pub(super) rate_limited: bool,
    pub(super) retry_failed: bool,
}

impl PendingReload {
    /// Schedules or coalesces an incoming monitor event.
    ///
    /// Returns the updated pending entry and `true` when this event started a
    /// new burst. Consecutive `NetworkChange` events slide `due_at` forward by
    /// `debounce` but never past `burst_started + max_wait`. Rate-limited
    /// entries keep their retry deadline while still allowing reason promotion
    /// to [`ReloadReason::SystemResume`].
    pub(super) fn schedule(
        current: Option<Self>,
        reason: ReloadReason,
        now: Instant,
        debounce: Duration,
        max_wait: Duration,
    ) -> (Self, bool) {
        let Some(prev) = current else {
            let due_at = match reason {
                ReloadReason::SystemResume => now,
                ReloadReason::NetworkChange => now + debounce.min(max_wait),
            };
            return (
                Self {
                    reason,
                    burst_started: now,
                    due_at,
                    rate_limited: false,
                    retry_failed: false,
                },
                true,
            );
        };

        let merged_reason =
            if prev.reason == ReloadReason::SystemResume || reason == ReloadReason::SystemResume {
                ReloadReason::SystemResume
            } else {
                reason
            };

        if prev.rate_limited || prev.retry_failed {
            return (
                Self {
                    reason: merged_reason,
                    ..prev
                },
                false,
            );
        }

        let due_at = match merged_reason {
            ReloadReason::SystemResume => now,
            ReloadReason::NetworkChange => (now + debounce).min(prev.burst_started + max_wait),
        };
        (
            Self {
                reason: merged_reason,
                burst_started: prev.burst_started,
                due_at,
                rate_limited: false,
                retry_failed: false,
            },
            false,
        )
    }

    pub(super) fn deferred(reason: ReloadReason, now: Instant, retry_after: Duration) -> Self {
        Self {
            reason,
            burst_started: now,
            due_at: now + retry_after,
            rate_limited: true,
            retry_failed: false,
        }
    }

    pub(super) fn retry(reason: ReloadReason, now: Instant, delay: Duration) -> Self {
        Self {
            reason,
            burst_started: now,
            due_at: now + delay,
            rate_limited: false,
            retry_failed: true,
        }
    }
}

pub(super) enum MonitorSignal {
    Event(ReloadReason),
    Shutdown,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MonitorInit {
    Ready { event_driven: bool },
    Failed,
}

pub(super) fn spawn_reload_worker(
    runtime: Arc<Mutex<MdnsRuntime>>,
    peer_tx: Sender<PeerEvent>,
    rx: std::sync::mpsc::Receiver<MonitorSignal>,
    initial_interfaces: LocalInterfaceSnapshot,
    polling_fallback: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut poll_snapshot = polling_fallback.then(|| initial_interfaces.clone());
        let mut guard = ReloadGuard::new(initial_interfaces, RELOAD_MIN_INTERVAL);
        let mut pending: Option<PendingReload> = None;
        let mut failed_retries: u32 = 0;

        loop {
            let (signal, timed_out) = match pending {
                Some(item) => {
                    let wait = item.due_at.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(wait) {
                        Ok(sig) => (Some(sig), false),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (None, true),
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                None if poll_snapshot.is_some() => match rx.recv_timeout(MONITOR_POLL_INTERVAL) {
                    Ok(sig) => (Some(sig), false),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let current = active_local_interfaces();
                        let changed = poll_snapshot
                            .as_ref()
                            .is_some_and(|prev| interface_snapshots_differ(prev, &current));
                        if changed {
                            poll_snapshot = Some(current);
                            (
                                Some(MonitorSignal::Event(ReloadReason::NetworkChange)),
                                false,
                            )
                        } else {
                            (None, false)
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                },
                None => match rx.recv() {
                    Ok(sig) => (Some(sig), false),
                    Err(_) => break,
                },
            };

            match signal {
                Some(MonitorSignal::Shutdown) => break,
                Some(MonitorSignal::Event(reason)) => {
                    let now = Instant::now();
                    let (next, is_new_burst) = PendingReload::schedule(
                        pending,
                        reason,
                        now,
                        NETWORK_DEBOUNCE,
                        NETWORK_DEBOUNCE_MAX_WAIT,
                    );
                    if is_new_burst {
                        match next.reason {
                            ReloadReason::NetworkChange => {
                                tracing::debug!(
                                    "network change burst started (checking in {}ms, max wait {}ms)",
                                    next.due_at.saturating_duration_since(now).as_millis(),
                                    NETWORK_DEBOUNCE_MAX_WAIT.as_millis()
                                );
                            }
                            ReloadReason::SystemResume => {
                                tracing::debug!("system resume event received (reloading now)");
                            }
                        }
                    }
                    pending = Some(next);
                }
                None if timed_out => {
                    let Some(item) = pending.take() else {
                        continue;
                    };
                    let current_interfaces = active_local_interfaces();
                    let now = Instant::now();
                    let burst_ms = now
                        .saturating_duration_since(item.burst_started)
                        .as_millis();
                    let decision = if item.retry_failed {
                        guard.evaluate_retry(current_interfaces, now)
                    } else {
                        guard.evaluate(item.reason, current_interfaces, now)
                    };
                    match decision {
                        ReloadDecision::ReloadNow => {
                            tracing::debug!(
                                "triggering mDNS reload ({}) {}ms after burst start{}",
                                item.reason.label(),
                                burst_ms,
                                if item.retry_failed { " (retry)" } else { "" }
                            );
                            match reload_mdns(&runtime, item.reason, &peer_tx) {
                                Ok(()) => {
                                    failed_retries = 0;
                                }
                                Err(e) => {
                                    failed_retries = failed_retries.saturating_add(1);
                                    let delay = reload_retry_delay(failed_retries);
                                    tracing::warn!(
                                        "mDNS reload after {} failed (attempt {failed_retries}): {e:#}; retrying in {}ms",
                                        item.reason.label(),
                                        delay.as_millis()
                                    );
                                    pending = Some(PendingReload::retry(item.reason, now, delay));
                                }
                            }
                        }
                        ReloadDecision::SkipUnchanged => {
                            tracing::debug!(
                                "skipping mDNS reload (local interface snapshot unchanged, {}ms after burst start)",
                                burst_ms
                            );
                        }
                        ReloadDecision::RateLimited { retry_after } => {
                            tracing::debug!(
                                "deferring mDNS reload by {}ms (rate limit)",
                                retry_after.as_millis()
                            );
                            pending = Some(PendingReload::deferred(item.reason, now, retry_after));
                        }
                    }
                }
                None => {}
            }
        }
    })
}

#[cfg(windows)]
pub(super) fn run_win32_network_power_monitor(
    signal_tx: std::sync::mpsc::Sender<MonitorSignal>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    hwnd_slot: Arc<std::sync::atomic::AtomicIsize>,
    init_tx: std::sync::mpsc::Sender<MonitorInit>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || unsafe {
        use std::os::windows::ffi::OsStrExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            GetWindowLongPtrW, IsWindow, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
            TranslateMessage, UnregisterClassW, CREATESTRUCTW, GWLP_USERDATA, MSG,
            PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WM_APP, WM_CREATE, WM_DESTROY,
            WM_NCDESTROY, WM_POWERBROADCAST, WNDCLASSW,
        };

        static CLASS_SEQ: AtomicU64 = AtomicU64::new(0);

        const WM_APP_SHUTDOWN: u32 = WM_APP + 30;

        unsafe extern "system" fn ip_interface_change_cb(
            callercontext: *const core::ffi::c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _notificationtype: MIB_NOTIFICATION_TYPE,
        ) {
            if callercontext.is_null() {
                return;
            }
            let tx = &*(callercontext as *const std::sync::mpsc::Sender<MonitorSignal>);
            let _ = tx.send(MonitorSignal::Event(ReloadReason::NetworkChange));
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
                WM_POWERBROADCAST => {
                    let event = wparam as u32;
                    if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA)
                            as *const std::sync::mpsc::Sender<MonitorSignal>;
                        if !ptr.is_null() {
                            let _ = (*ptr).send(MonitorSignal::Event(ReloadReason::SystemResume));
                        }
                    }
                    1
                }
                WM_APP_SHUTDOWN => {
                    DestroyWindow(hwnd);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                WM_NCDESTROY => {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA)
                        as *mut std::sync::mpsc::Sender<MonitorSignal>;
                    if !ptr.is_null() {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(Box::from_raw(ptr));
                    }
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            let _ = init_tx.send(MonitorInit::Failed);
            return;
        }

        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_seq = CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
        let class_label = format!(
            "QuickDropNetPowerMonitor_{}_{class_seq}",
            std::process::id()
        );
        let class_name: Vec<u16> = std::ffi::OsStr::new(&class_label)
            .encode_wide()
            .chain([0])
            .collect();
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            tracing::warn!("failed to register network/power monitor window class");
            let _ = init_tx.send(MonitorInit::Failed);
            return;
        }

        let wnd_tx = Box::into_raw(Box::new(signal_tx.clone()));
        // A hidden top-level window (rather than a message-only HWND_MESSAGE
        // window) is required so WM_POWERBROADCAST broadcasts reach it.
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            wnd_tx as _,
        );
        if hwnd.is_null() {
            tracing::warn!("failed to create network/power monitor window");
            drop(Box::from_raw(wnd_tx));
            UnregisterClassW(class_name.as_ptr(), hinstance);
            let _ = init_tx.send(MonitorInit::Failed);
            return;
        }
        hwnd_slot.store(hwnd as isize, Ordering::SeqCst);

        let cb_ctx = Box::into_raw(Box::new(signal_tx));
        let mut notify_handle: HANDLE = std::ptr::null_mut();
        let status = NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(ip_interface_change_cb),
            cb_ctx as *const _,
            false,
            &mut notify_handle,
        );
        let registered = status == 0 && !notify_handle.is_null();
        if !registered {
            tracing::warn!("NotifyIpInterfaceChange failed (status={status}); power wake monitor remains active");
            drop(Box::from_raw(cb_ctx));
        }
        let _ = init_tx.send(MonitorInit::Ready {
            event_driven: registered,
        });

        if stop_flag.load(Ordering::SeqCst) {
            DestroyWindow(hwnd);
        } else {
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        hwnd_slot.store(0, Ordering::SeqCst);
        // WM_DESTROY (triggered by WM_APP_SHUTDOWN) already destroyed the
        // window; only destroy it here if it is still alive.
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }

        if registered {
            // Wait for any in-flight callbacks before freeing `cb_ctx`.
            let _ = CancelMibChangeNotify2(notify_handle);
            drop(Box::from_raw(cb_ctx));
        }
        UnregisterClassW(class_name.as_ptr(), hinstance);
    })
}
