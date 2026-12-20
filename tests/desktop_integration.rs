//! Cross-module integration tests covering desktop flows added across
//! `cli`, `mdns`, `shortcut`, `tray`, `trust`, `ui`, and `updater`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use quickdrop_win::mdns::{PeerDevice, PeerRegistry, UNNAMED_PEER_FALLBACK};
use quickdrop_win::model::{DeviceType, PairingUseCase, RemoteDeviceInfo};
use quickdrop_win::proto::nearby_sharing::PublicCertificate;
use quickdrop_win::shortcut;
use quickdrop_win::tray;
use quickdrop_win::trust::TrustStore;
use quickdrop_win::ui;
use quickdrop_win::updater::{self, UpdateCheckResult};

fn make_cert(id: u8) -> PublicCertificate {
    PublicCertificate {
        secret_id: Some(vec![id; 6]),
        public_key: Some(vec![1, 2, 3]),
        ..Default::default()
    }
}

fn make_device(name: &str, device_type: DeviceType) -> RemoteDeviceInfo {
    RemoteDeviceInfo::new(
        Some(name.into()),
        Some(device_type),
        None,
        true,
        None,
        true,
        true,
    )
}

#[test]
fn trust_revocation_updates_tray_entries_and_persists_across_reload() {
    let dir = std::env::temp_dir().join(format!(
        "quickdrop-desktop-trust-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("trusted_devices.bin");

    let store = TrustStore::load(&path).unwrap();
    let mut sub = store.subscribe();
    store.add_trusted(
        &make_cert(0x11),
        &make_device("Pixel 8", DeviceType::Phone),
        &[
            PairingUseCase::ClipboardSync,
            PairingUseCase::NotificationSync,
        ],
    );
    store.add_trusted(
        &make_cert(0x22),
        &make_device("pixel 8", DeviceType::Phone),
        &[PairingUseCase::ClipboardSync],
    );
    assert!(sub.try_recv().is_ok());
    assert!(sub.try_recv().is_ok());

    let before = tray::build_trusted_device_entries(&store.trusted_certificates());
    assert_eq!(before.len(), 2);
    assert_eq!(before[0].menu_label, "Pixel 8 (111111)");
    assert_eq!(
        before[0].grants_label,
        "Grants: Clipboard Sync, Notification Sync"
    );
    assert_eq!(before[1].menu_label, "pixel 8 (222222)");
    assert_eq!(before[1].grants_label, "Grants: Clipboard Sync");

    store.remove_trusted(&"11".repeat(6));
    assert!(sub.try_recv().is_ok());

    let after = tray::build_trusted_device_entries(&store.trusted_certificates());
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].menu_label, "pixel 8");

    let reloaded = TrustStore::load(&path).unwrap();
    let reloaded_entries = tray::build_trusted_device_entries(&reloaded.trusted_certificates());
    assert_eq!(reloaded_entries, after);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn visible_menu_peers_and_shortcut_commands_align() {
    let mut registry = PeerRegistry::new();
    let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12));
    registry.upsert(PeerDevice {
        endpoint_id: "B6SH".into(),
        fullname: "b6._FC9F5ED42C8A._tcp.local.".into(),
        addr: SocketAddr::new(phone_ip, 53601),
        addrs: vec![SocketAddr::new(phone_ip, 53601)],
        info: RemoteDeviceInfo::new(
            Some(UNNAMED_PEER_FALLBACK.into()),
            Some(DeviceType::Unknown),
            Some("B6SH".into()),
            false,
            None,
            false,
            false,
        ),
    });
    registry.upsert(PeerDevice {
        endpoint_id: "J5nP".into(),
        fullname: "j5._FC9F5ED42C8A._tcp.local.".into(),
        addr: SocketAddr::new(phone_ip, 45399),
        addrs: vec![SocketAddr::new(phone_ip, 45399)],
        info: RemoteDeviceInfo::new(
            Some("Shravan".into()),
            Some(DeviceType::Phone),
            Some("J5nP".into()),
            true,
            Some("5aef59a48dff".into()),
            true,
            true,
        ),
    });

    let visible = registry.visible_menu_peers();
    assert_eq!(visible.len(), 1);
    let exe = Path::new(r"C:\Apps\QuickDrop\quickdrop-win.exe");
    assert_eq!(
        shortcut::explorer_send_peer_command(exe, &visible[0].endpoint_id),
        r#""C:\Apps\QuickDrop\quickdrop-win.exe" --send "%1" --to "J5nP""#
    );
}

#[test]
fn updater_and_dpi_layout_contracts_hold() {
    let current = env!("CARGO_PKG_VERSION");
    let same_release = format!(
        r#"{{"tag_name":"v{current}","html_url":"https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v{current}"}}"#
    );
    assert_eq!(
        updater::evaluate_release_json(&same_release, current).unwrap(),
        UpdateCheckResult::UpToDate {
            current: current.into(),
            latest: format!("v{current}"),
        }
    );

    let future_release = r#"{"tag_name":"v99.0.0","html_url":"https://github.com/Unknown-Geek/QuickDrop-Win/releases/tag/v99.0.0"}"#;
    assert!(matches!(
        updater::evaluate_release_json(future_release, current).unwrap(),
        UpdateCheckResult::UpdateAvailable { latest, .. } if latest == "v99.0.0"
    ));

    for dpi in [96, 120, 144, 192] {
        let layout = ui::compute_qr_layout(33, dpi);
        let total = 33 + ui::QR_QUIET_MODULES * 2;
        assert_eq!(layout.qr_size_px, total * layout.module_px);
        assert!(layout.qr_size_px >= ui::scale_dpi(280, dpi));
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_ipc_batches_concurrent_explorer_selections_for_same_target() {
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::sync::mpsc;

    let pipe_name = format!(
        r"\\.\pipe\QuickDrop.Windows.SendPipe.Test.{}.{}",
        std::process::id(),
        rand::random::<u64>()
    );
    let (batch_tx, mut batch_rx) = mpsc::unbounded_channel::<(String, Vec<PathBuf>)>();
    quickdrop_win::send_ipc::spawn_send_ipc_server(pipe_name.clone(), move |target, files| {
        let _ = batch_tx.send((target, files));
    });

    // Give the server task a moment to create the initial pipe instance.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut handles = Vec::new();
    for i in 0..5 {
        let pipe = pipe_name.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let path = PathBuf::from(format!(r"C:\Temp\photo_{i}.jpg"));
            quickdrop_win::send_ipc::try_send_to_pipe(&pipe, "J5nP", &[path]).unwrap()
        }));
    }
    for handle in handles {
        assert!(handle.await.unwrap());
    }

    let (target, mut files) = tokio::time::timeout(Duration::from_secs(2), batch_rx.recv())
        .await
        .expect("timed out waiting for batched IPC send")
        .expect("batch channel closed");
    files.sort();
    assert_eq!(target, "J5nP");
    assert_eq!(files.len(), 5);
    for (i, file) in files.iter().enumerate() {
        assert_eq!(*file, PathBuf::from(format!(r"C:\Temp\photo_{i}.jpg")));
    }

    // No second batch should be emitted for those same 5 files.
    assert!(
        tokio::time::timeout(Duration::from_millis(450), batch_rx.recv())
            .await
            .is_err()
    );
}
