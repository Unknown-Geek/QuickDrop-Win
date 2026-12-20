use super::monitor::PendingReload;
use super::registry::{candidate_addrs_with_scopes, select_preferred_address};
use super::*;
use crate::crypto::{url_safe_base64_decode, url_safe_base64_encode};
use crate::endpoint_info::EndpointInfo;
use crate::model::{DeviceType, RemoteDeviceInfo};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::time::Instant;

#[test]
fn instance_name_matches_quickdrop_10_byte_format() {
    let id = *b"Ab3Z";
    let encoded = encode_instance_name(&id);
    assert!(!encoded.contains('='));
    assert!(!encoded.contains('+'));
    assert!(!encoded.contains('/'));

    let raw = url_safe_base64_decode(&encoded).unwrap();
    assert_eq!(raw.len(), 10);
    assert_eq!(raw[0], 0x23);
    assert_eq!(&raw[1..5], b"Ab3Z");
    assert_eq!(&raw[5..8], &[0xFC, 0x9F, 0x5E]);
    assert_eq!(&raw[8..10], &[0, 0]);

    assert_eq!(decode_instance_name(&encoded).as_deref(), Some("Ab3Z"));
    assert_eq!(
        service_instance_label(&format!("{encoded}._FC9F5ED42C8A._tcp.local.")),
        encoded
    );

    // Wrong PCP, wrong service hash, and truncated payloads are rejected.
    let bad_pcp = url_safe_base64_encode(&[0x24, b'A', b'B', b'C', b'D', 0xFC, 0x9F, 0x5E, 0, 0]);
    assert!(decode_instance_name(&bad_pcp).is_none());
    let bad_hash = url_safe_base64_encode(&[0x23, b'A', b'B', b'C', b'D', 0x00, 0x00, 0x00, 0, 0]);
    assert!(decode_instance_name(&bad_hash).is_none());
    assert!(decode_instance_name(&url_safe_base64_encode(&[0x23, 1, 2])).is_none());
    // Extra trailing bytes must also be rejected (exact 10-byte payload).
    let too_long =
        url_safe_base64_encode(&[0x23, b'A', b'B', b'C', b'D', 0xFC, 0x9F, 0x5E, 0, 0, 0]);
    assert!(decode_instance_name(&too_long).is_none());
}

#[test]
fn parse_peer_info_decodes_endpoint_and_quickdrop_capabilities() {
    let ep = EndpointInfo::new("My Mac", DeviceType::Computer);
    let n_txt = ep.to_txt_value();

    let info = parse_peer_info(
        "XY12",
        Some(&n_txt),
        Some("  AABBCCDDEEFF  "),
        Some("nsync1, cliprecv1, future_cap"),
    )
    .unwrap();
    assert_eq!(info.id.as_deref(), Some("XY12"));
    assert_eq!(info.name.as_deref(), Some("My Mac"));
    assert_eq!(info.device_type, DeviceType::Computer);
    assert!(info.is_quickdrop_peer);
    assert_eq!(info.key_fingerprint.as_deref(), Some("aabbccddeeff"));
    assert!(info.supports_notification_sync);
    assert!(info.supports_clipboard_receive);

    // Standard Quick Share peer without QuickDrop TXT keys.
    let android = parse_peer_info("AN99", Some(&n_txt), None, None).unwrap();
    assert!(!android.is_quickdrop_peer);
    assert!(android.key_fingerprint.is_none());
    assert!(!android.supports_notification_sync);
    assert!(!android.supports_clipboard_receive);

    // Missing `n` TXT record yields None.
    assert!(parse_peer_info("NOPE", None, None, None).is_none());

    // Valid base64 but truncated EndpointInfo falls back to unnamed/unknown.
    let bad_ep = url_safe_base64_encode(&[1, 2, 3]);
    let fallback = parse_peer_info("FALL", Some(&bad_ep), None, None).unwrap();
    assert_eq!(fallback.name.as_deref(), Some(UNNAMED_PEER_FALLBACK));
    assert_eq!(fallback.device_type, DeviceType::Unknown);
}

#[test]
fn peer_registry_upsert_remove_and_stale_removal() {
    let mut registry = PeerRegistry::new();
    let make_peer = |id: &str, fullname: &str, port: u16, fp: Option<&str>| PeerDevice {
        endpoint_id: id.to_string(),
        fullname: fullname.to_string(),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), port),
        addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            port,
        )],
        info: RemoteDeviceInfo::new(
            Some("Pixel".into()),
            Some(DeviceType::Phone),
            Some(id.to_string()),
            fp.is_some(),
            fp.map(str::to_string),
            false,
            true,
        ),
    };

    let first = make_peer(
        "AB12",
        "old._FC9F5ED42C8A._tcp.local.",
        5000,
        Some("aabbcc"),
    );
    assert!(registry.upsert(first).is_none());
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry
            .find_by_key_fingerprint("AABBCC")
            .unwrap()
            .endpoint_id,
        "AB12"
    );

    // Replacing the service for the same endpoint ID updates address and fullname.
    let second = make_peer(
        "AB12",
        "new._FC9F5ED42C8A._tcp.local.",
        5001,
        Some("aabbcc"),
    );
    assert!(registry.upsert(second).is_some());
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.get("AB12").unwrap().addr.port(), 5001);

    // Delayed removal for the old fullname must be ignored.
    assert!(registry
        .remove_by_fullname("old._FC9F5ED42C8A._tcp.local.")
        .is_none());
    assert_eq!(registry.len(), 1);

    // Removal for the active fullname prunes the peer.
    let removed = registry
        .remove_by_fullname("new._FC9F5ED42C8A._tcp.local.")
        .unwrap();
    assert_eq!(removed.endpoint_id, "AB12");
    assert!(registry.is_empty());
}

#[test]
fn sanitize_dns_label_and_preferred_address() {
    assert_eq!(sanitize_dns_label("My_Gaming PC!"), "My-Gaming-PC");
    assert_eq!(sanitize_dns_label("   ---  "), "windows-pc");

    let mut addrs = HashSet::new();
    addrs.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(select_preferred_address(&addrs).is_none());

    let v6_ll: IpAddr = "fe80::1".parse().unwrap();
    let v6_global: IpAddr = "fd00::1".parse().unwrap();
    let v4: IpAddr = "192.168.1.42".parse().unwrap();
    addrs.insert(v6_ll);
    assert_eq!(select_preferred_address(&addrs), Some(v6_ll));
    addrs.insert(v6_global);
    assert_eq!(select_preferred_address(&addrs), Some(v6_global));
    addrs.insert(v4);
    assert_eq!(select_preferred_address(&addrs), Some(v4));

    // Link-local IPv6 expands with scope IDs after IPv4 and global IPv6.
    let ordered = candidate_addrs_with_scopes(&addrs, 45399, &[20, 7]);
    assert_eq!(ordered[0], SocketAddr::new(v4, 45399));
    assert_eq!(ordered[1], SocketAddr::new(v6_global, 45399));
    assert_eq!(
        ordered[2],
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 45399, 0, 20))
    );
    assert_eq!(
        ordered[3],
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 45399, 0, 7))
    );
}

#[test]
fn peer_registry_preserves_observed_and_promotes_working_addr() {
    let mut registry = PeerRegistry::new();
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)), 45399);
    let v6_in = SocketAddr::V6(SocketAddrV6::new(
        "fe80::8028:bdff:fede:57c9".parse().unwrap(),
        38318,
        0,
        20,
    ));
    let v6_target = SocketAddr::V6(SocketAddrV6::new(
        "fe80::8028:bdff:fede:57c9".parse().unwrap(),
        45399,
        0,
        20,
    ));
    let make_peer = || PeerDevice {
        endpoint_id: "J5nP".into(),
        fullname: "p._FC9F5ED42C8A._tcp.local.".into(),
        addr: v4,
        addrs: vec![v4],
        info: RemoteDeviceInfo::new(
            Some("Shravan".into()),
            Some(DeviceType::Phone),
            Some("J5nP".into()),
            true,
            Some("5aef59a48dff".into()),
            true,
            true,
        ),
    };
    registry.upsert(make_peer());
    registry.record_observed_addr("5aef59a48dff", v6_in);
    assert_eq!(
        registry.get("J5nP").unwrap().all_addrs(),
        vec![v4, v6_target]
    );

    registry.promote_working_addr("5aef59a48dff", v6_target);
    assert_eq!(registry.get("J5nP").unwrap().addr, v6_target);
    assert_eq!(
        registry.get("J5nP").unwrap().all_addrs(),
        vec![v6_target, v4]
    );

    // Subsequent mDNS re-announce preserves both the observed fallback and preferred order.
    registry.upsert(make_peer());
    assert_eq!(registry.get("J5nP").unwrap().addr, v6_target);
    assert_eq!(
        registry.get("J5nP").unwrap().all_addrs(),
        vec![v6_target, v4]
    );
}

#[test]
fn endpoint_id_persists_and_txt_properties_include_quickdrop_keys() {
    let dir =
        std::env::temp_dir().join(format!("quickdrop-endpoint-id-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("endpoint_id.txt");

    let first = load_or_create_endpoint_id(&path).unwrap();
    let second = load_or_create_endpoint_id(&path).unwrap();
    assert_eq!(first, second);
    assert!(first.iter().all(|b| b.is_ascii_alphanumeric()));

    let config = MdnsConfig {
        endpoint_id: first,
        hostname: "DESKTOP-TEST".into(),
        endpoint_info: EndpointInfo::new("DESKTOP-TEST", DeviceType::Computer),
        key_fingerprint: "0123456789AB".into(),
        capabilities: default_capabilities(),
        port: 50362,
    };
    let props = build_txt_properties(&config);
    assert_eq!(
        props.get(TXT_QUICKDROP_KEY_FINGERPRINT).map(String::as_str),
        Some("0123456789ab")
    );
    assert_eq!(
        props.get(TXT_QUICKDROP_CAPS).map(String::as_str),
        Some("nsync1,cliprecv1")
    );
    let decoded = EndpointInfo::from_txt_value(props.get(TXT_ENDPOINT_INFO).unwrap()).unwrap();
    assert_eq!(decoded.name.as_deref(), Some("DESKTOP-TEST"));
    assert_eq!(decoded.device_type, DeviceType::Computer);
    let _ = std::fs::remove_dir_all(&dir);
}

fn snapshot_v4(ip: Ipv4Addr) -> LocalInterfaceSnapshot {
    [LocalInterfaceAddress {
        interface_name: "Ethernet".into(),
        interface_index: Some(12),
        link_status: Some(InterfaceLinkStatus::Up),
        address: LocalInterfaceAddressKind::V4 {
            ip,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
        },
    }]
    .into_iter()
    .collect()
}

#[test]
fn interface_snapshots_differ_detects_address_netmask_prefix_interface_and_link_changes() {
    let a = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
    let same = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
    let mut added = a.clone();
    added.extend(snapshot_v4(Ipv4Addr::new(100, 64, 0, 1)));
    let replaced = snapshot_v4(Ipv4Addr::new(10, 0, 0, 5));

    assert!(!interface_snapshots_differ(&a, &same));
    assert!(interface_snapshots_differ(&a, &added));
    assert!(interface_snapshots_differ(&a, &replaced));

    // Netmask/prefix change on the same address must trigger a reload.
    let changed_mask: LocalInterfaceSnapshot = [LocalInterfaceAddress {
        interface_name: "Ethernet".into(),
        interface_index: Some(12),
        link_status: Some(InterfaceLinkStatus::Up),
        address: LocalInterfaceAddressKind::V4 {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 0, 0),
            prefix_len: 16,
        },
    }]
    .into_iter()
    .collect();
    assert!(interface_snapshots_differ(&a, &changed_mask));

    // Interface name/index or link status change must trigger a reload.
    let renamed: LocalInterfaceSnapshot = [LocalInterfaceAddress {
        interface_name: "Wi-Fi 2".into(),
        interface_index: Some(13),
        link_status: Some(InterfaceLinkStatus::Up),
        address: LocalInterfaceAddressKind::V4 {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
        },
    }]
    .into_iter()
    .collect();
    assert!(interface_snapshots_differ(&a, &renamed));
    let link_down: LocalInterfaceSnapshot = [LocalInterfaceAddress {
        interface_name: "Ethernet".into(),
        interface_index: Some(12),
        link_status: Some(InterfaceLinkStatus::Down),
        address: LocalInterfaceAddressKind::V4 {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
        },
    }]
    .into_iter()
    .collect();
    assert!(interface_snapshots_differ(&a, &link_down));

    // IPv6-only changes are part of the snapshot too.
    let mut with_v6 = a.clone();
    with_v6.insert(LocalInterfaceAddress {
        interface_name: "Ethernet".into(),
        interface_index: Some(12),
        link_status: Some(InterfaceLinkStatus::Up),
        address: LocalInterfaceAddressKind::V6 {
            ip: "fe80::1".parse().unwrap(),
            prefix_len: 64,
        },
    });
    assert!(interface_snapshots_differ(&a, &with_v6));
    assert!(!interface_snapshots_differ(&with_v6, &with_v6.clone()));
}

#[test]
fn reload_guard_skips_unchanged_interfaces_and_rate_limits() {
    let ip1 = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
    let ip2 = snapshot_v4(Ipv4Addr::new(10, 0, 0, 5));
    let ip3 = snapshot_v4(Ipv4Addr::new(192, 168, 43, 2));
    let t0 = Instant::now();

    let mut guard = ReloadGuard::new(ip1.clone(), Duration::from_secs(3));

    // Same interface snapshot -> skipped without setting last_reload.
    assert_eq!(
        guard.evaluate(ReloadReason::NetworkChange, ip1.clone(), t0),
        ReloadDecision::SkipUnchanged
    );

    // Changed snapshot -> reloads immediately.
    assert_eq!(
        guard.evaluate(ReloadReason::NetworkChange, ip2.clone(), t0),
        ReloadDecision::ReloadNow
    );

    // Change 1s later -> rate-limited with 2s remaining.
    assert_eq!(
        guard.evaluate(
            ReloadReason::NetworkChange,
            ip3.clone(),
            t0 + Duration::from_secs(1)
        ),
        ReloadDecision::RateLimited {
            retry_after: Duration::from_secs(2)
        }
    );

    // Same change once interval elapses -> reloads now.
    assert_eq!(
        guard.evaluate(
            ReloadReason::NetworkChange,
            ip3.clone(),
            t0 + Duration::from_secs(3)
        ),
        ReloadDecision::ReloadNow
    );

    // Retry evaluation bypasses unchanged and rate-limit checks.
    assert_eq!(
        guard.evaluate_retry(ip3.clone(), t0 + Duration::from_secs(3)),
        ReloadDecision::ReloadNow
    );
    assert_eq!(
        guard.evaluate_retry(ip3.clone(), t0 + Duration::from_millis(3050)),
        ReloadDecision::ReloadNow
    );
}

#[test]
fn reload_guard_allows_system_resume_even_with_same_interfaces() {
    let ip1 = snapshot_v4(Ipv4Addr::new(192, 168, 1, 10));
    let t0 = Instant::now();
    let mut guard = ReloadGuard::new(ip1.clone(), Duration::from_secs(3));

    assert_eq!(
        guard.evaluate(ReloadReason::SystemResume, ip1.clone(), t0),
        ReloadDecision::ReloadNow
    );
    // Immediate second resume still respects rate limiting.
    assert!(matches!(
        guard.evaluate(
            ReloadReason::SystemResume,
            ip1.clone(),
            t0 + Duration::from_millis(500)
        ),
        ReloadDecision::RateLimited { .. }
    ));
    assert_eq!(
        guard.evaluate(ReloadReason::SystemResume, ip1, t0 + Duration::from_secs(3)),
        ReloadDecision::ReloadNow
    );
}

#[test]
fn reload_retry_delay_uses_capped_exponential_backoff() {
    assert_eq!(reload_retry_delay(1), Duration::from_secs(2));
    assert_eq!(reload_retry_delay(2), Duration::from_secs(4));
    assert_eq!(reload_retry_delay(3), Duration::from_secs(8));
    assert_eq!(reload_retry_delay(4), Duration::from_secs(16));
    assert_eq!(reload_retry_delay(5), Duration::from_secs(32));
    assert_eq!(reload_retry_delay(6), Duration::from_secs(60));
    assert_eq!(reload_retry_delay(100), Duration::from_secs(60));
}

#[test]
fn peer_registry_clear_peers_wipes_stale_entries_and_addr_caches() {
    let mut registry = PeerRegistry::new();
    let old_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)), 45399);
    let new_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12)), 45399);
    let make_peer = |addr: SocketAddr| PeerDevice {
        endpoint_id: "J5nP".into(),
        fullname: "p._FC9F5ED42C8A._tcp.local.".into(),
        addr,
        addrs: vec![addr],
        info: RemoteDeviceInfo::new(
            Some("Shravan".into()),
            Some(DeviceType::Phone),
            Some("J5nP".into()),
            true,
            Some("5aef59a48dff".into()),
            true,
            true,
        ),
    };
    registry.upsert(make_peer(old_v4));
    registry.record_observed_addr(
        "5aef59a48dff",
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 50000, 0, 20)),
    );
    registry.promote_working_addr("5aef59a48dff", old_v4);

    registry.clear_peers();
    assert!(registry.is_empty());

    // After clearing, a fresh peer on the new network does not inherit stale addresses.
    registry.upsert(make_peer(new_v4));
    assert_eq!(registry.get("J5nP").unwrap().all_addrs(), vec![new_v4]);
}

#[test]
fn prettify_hostname_matches_swift_rules() {
    assert_eq!(
        prettify_hostname("pixel-8_pro.local.").as_deref(),
        Some("Pixel 8 Pro")
    );
    assert_eq!(
        prettify_hostname("  galaxy_s24%20.lan ").as_deref(),
        Some("Galaxy S24")
    );
    assert_eq!(prettify_hostname("   "), None);
    assert_eq!(prettify_hostname("---.local"), None);
}

#[test]
fn visible_menu_peers_hides_unnamed_non_quickdrop_sharing_ip_and_supports_rename() {
    let mut registry = PeerRegistry::new();
    let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12));
    let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17));
    let make = |id: &str, fullname: &str, ip: IpAddr, port: u16, name: &str, qd: bool| PeerDevice {
        endpoint_id: id.into(),
        fullname: fullname.into(),
        addr: SocketAddr::new(ip, port),
        addrs: vec![SocketAddr::new(ip, port)],
        info: RemoteDeviceInfo::new(
            Some(name.into()),
            Some(if qd {
                DeviceType::Phone
            } else {
                DeviceType::Unknown
            }),
            Some(id.into()),
            qd,
            qd.then(|| "5aef59a48dff".into()),
            qd,
            qd,
        ),
    };

    // Unnamed Google Play Services peer on the same IP as Shravan (QuickDrop).
    registry.upsert(make(
        "B6SH",
        "b6._FC9F5ED42C8A._tcp.local.",
        phone_ip,
        53601,
        UNNAMED_PEER_FALLBACK,
        false,
    ));
    registry.upsert(make(
        "D3CK",
        "d3._FC9F5ED42C8A._tcp.local.",
        other_ip,
        53601,
        UNNAMED_PEER_FALLBACK,
        false,
    ));
    // Before QuickDrop peer is seen, both unnamed peers are visible.
    assert_eq!(registry.visible_menu_peers().len(), 2);

    // Once reverse DNS names D3CK, stale fullname updates are ignored.
    assert!(!registry.update_unnamed_peer_name(
        "D3CK",
        "wrong._FC9F5ED42C8A._tcp.local.",
        "Ignored".into()
    ));
    assert!(registry.update_unnamed_peer_name(
        "D3CK",
        "d3._FC9F5ED42C8A._tcp.local.",
        "Pixel 7".into()
    ));
    assert_eq!(registry.get("D3CK").unwrap().info.display_name(), "Pixel 7");

    // Even if B6SH got renamed before J5nP arrived, J5nP hides B6SH once present.
    assert!(registry.update_unnamed_peer_name(
        "B6SH",
        "b6._FC9F5ED42C8A._tcp.local.",
        "Shravan Phone".into()
    ));
    registry.upsert(make(
        "J5nP",
        "j5._FC9F5ED42C8A._tcp.local.",
        phone_ip,
        45399,
        "Shravan",
        true,
    ));
    let mut ids: Vec<&str> = registry
        .visible_menu_peers()
        .into_iter()
        .map(|p| p.endpoint_id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["D3CK", "J5nP"]);

    // If J5nP goes offline, B6SH becomes visible again.
    registry.remove_by_fullname("j5._FC9F5ED42C8A._tcp.local.");
    assert_eq!(registry.visible_menu_peers().len(), 2);
}

#[test]
fn pending_reload_debounces_and_caps_burst_max_wait() {
    let t0 = Instant::now();
    let debounce = Duration::from_secs(1);
    let max_wait = Duration::from_secs(2);

    // Single event schedules `debounce` from t0 and marks a new burst.
    let (p1, is_new) =
        PendingReload::schedule(None, ReloadReason::NetworkChange, t0, debounce, max_wait);
    assert!(is_new);
    assert_eq!(p1.reason, ReloadReason::NetworkChange);
    assert_eq!(p1.due_at, t0 + Duration::from_secs(1));

    // Event at +700ms slides `due_at` to +1700ms without resetting burst_started.
    let (p2, is_new) = PendingReload::schedule(
        Some(p1),
        ReloadReason::NetworkChange,
        t0 + Duration::from_millis(700),
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert_eq!(p2.burst_started, t0);
    assert_eq!(p2.due_at, t0 + Duration::from_millis(1700));

    // Event at +1500ms is capped at burst_started + max_wait (+2000ms).
    let (p3, is_new) = PendingReload::schedule(
        Some(p2),
        ReloadReason::NetworkChange,
        t0 + Duration::from_millis(1500),
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert_eq!(p3.due_at, t0 + Duration::from_secs(2));

    // SystemResume promotes the pending burst to immediate.
    let t_resume = t0 + Duration::from_millis(1600);
    let (p4, is_new) = PendingReload::schedule(
        Some(p3),
        ReloadReason::SystemResume,
        t_resume,
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert_eq!(p4.reason, ReloadReason::SystemResume);
    assert_eq!(p4.due_at, t_resume);

    // Subsequent NetworkChange keeps the promoted SystemResume reason and immediate deadline.
    let (p5, is_new) = PendingReload::schedule(
        Some(p4),
        ReloadReason::NetworkChange,
        t_resume + Duration::from_millis(50),
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert_eq!(p5.reason, ReloadReason::SystemResume);
    assert_eq!(p5.due_at, t_resume + Duration::from_millis(50));

    // Rate-limited entries hold their retry deadline while still allowing reason promotion.
    let deferred =
        PendingReload::deferred(ReloadReason::NetworkChange, t0, Duration::from_millis(2500));
    let (held, is_new) = PendingReload::schedule(
        Some(deferred),
        ReloadReason::SystemResume,
        t0 + Duration::from_millis(500),
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert_eq!(held.reason, ReloadReason::SystemResume);
    assert_eq!(held.due_at, t0 + Duration::from_millis(2500));
    assert!(held.rate_limited);

    // Failed reload retries hold their backoff deadline across new events.
    let retry = PendingReload::retry(ReloadReason::NetworkChange, t0, Duration::from_secs(4));
    assert!(retry.retry_failed);
    assert_eq!(retry.due_at, t0 + Duration::from_secs(4));
    let (retry_merged, is_new) = PendingReload::schedule(
        Some(retry),
        ReloadReason::NetworkChange,
        t0 + Duration::from_secs(1),
        debounce,
        max_wait,
    );
    assert!(!is_new);
    assert!(retry_merged.retry_failed);
    assert_eq!(retry_merged.due_at, t0 + Duration::from_secs(4));
}
