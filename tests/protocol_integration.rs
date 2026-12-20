//! Cross-module integration tests covering QR pairing, mirrored notifications,
//! two-way clipboard sync, PIN-verified file transfers, and text/URL/Wi-Fi
//! transfers through [`quickdrop_win::protocol`].

use std::path::PathBuf;

use quickdrop_win::connection::{OutboundSession, ReceiverAuthenticationPolicy};
use quickdrop_win::endpoint_info::EndpointInfo;
use quickdrop_win::error::NearbyError;
use quickdrop_win::identity::IdentityManager;
use quickdrop_win::model::{DeviceType, PairingUseCase, RemoteDeviceInfo};
use quickdrop_win::pairing::{self, ActivePairingGuard, PairingMode};
use quickdrop_win::proto::nearby_sharing::{
    frame as sharing_frame, text_metadata, v1_frame as sharing_v1_frame, Frame as SharingFrame,
    IntroductionFrame, MirroredNotificationMetadata, TextMetadata, V1Frame as SharingV1Frame,
    WifiCredentials, WifiCredentialsMetadata,
};
use quickdrop_win::protocol::{
    build_remote_copy_introduction, connect_any_with_addr, handle_session, is_user_rejection,
    send_clipboard_sync_stream, send_files_stream, send_pairing_confirmation_stream,
    send_pairing_setup_stream, send_text_stream, ConsentDecision, ConsentPromptRequest,
    IncomingEvent, SessionConfig,
};
use quickdrop_win::secure_message::encode_message;
use quickdrop_win::transfer::FILE_CHUNK_SIZE;
use quickdrop_win::trust::TrustStore;
use tokio::sync::mpsc;

fn endpoint(name: &str, device_type: DeviceType) -> EndpointInfo {
    EndpointInfo::new(name, device_type)
}

fn device(name: &str, device_type: DeviceType) -> RemoteDeviceInfo {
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

fn test_config(
    pairing_mode: PairingMode,
    clipboard_sync_enabled: bool,
    save_dir: PathBuf,
) -> (SessionConfig, mpsc::UnboundedReceiver<ConsentPromptRequest>) {
    let (consent_tx, consent_rx) = mpsc::unbounded_channel();
    (
        SessionConfig {
            pairing_mode,
            active_pairing: ActivePairingGuard::default(),
            clipboard_sync_enabled,
            notification_sync_enabled: true,
            auto_accept_trusted: true,
            save_dir,
            consent_tx,
        },
        consent_rx,
    )
}

fn build_notification_intro(meta: MirroredNotificationMetadata) -> SharingFrame {
    SharingFrame {
        version: Some(sharing_frame::Version::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
            introduction: Some(IntroductionFrame {
                mirrored_notification_metadata: Some(meta),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

#[tokio::test]
async fn full_two_step_qr_pairing_persists_trust_and_grants_on_both_sides() {
    let phone_id = IdentityManager::ephemeral();
    let pc_id = IdentityManager::ephemeral();
    let phone_trust = TrustStore::in_memory();
    let pc_trust = TrustStore::in_memory();
    let phone_ep = endpoint("My Pixel", DeviceType::Phone);
    let (cfg, _rx) = test_config(PairingMode::Any, true, std::env::temp_dir());

    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let phone_ep_1 = phone_ep.clone();
    let phone_task_1 = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        let phone_trust = TrustStore::in_memory();
        async move {
            send_pairing_setup_stream(
                c1,
                b"PH01",
                &phone_ep_1,
                &phone_id,
                &phone_trust,
                PairingUseCase::ClipboardSync,
            )
            .await
            .unwrap();
        }
    });

    let event = handle_session(s1, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap();
    phone_task_1.await.unwrap();

    let (session_id, qr_fp, qr_uri) = match event {
        IncomingEvent::PairingQrReady {
            session_id,
            device_name,
            fingerprint,
            pin_code,
            use_case,
            uri,
        } => {
            assert_eq!(device_name, "My Pixel");
            assert_eq!(use_case, PairingUseCase::ClipboardSync);
            assert_eq!(pin_code.len(), 4);
            (session_id, fingerprint, uri)
        }
        other => panic!("expected PairingQrReady, got {other:?}"),
    };
    assert_eq!(cfg.active_pairing.active_id(), Some(session_id));

    // Second concurrent setup request is rejected while the first QR session is active.
    let (c_busy, s_busy) = tokio::io::duplex(64 * 1024);
    let intruder_id = IdentityManager::ephemeral();
    let intruder_task = tokio::spawn(async move {
        let err = send_pairing_setup_stream(
            c_busy,
            b"IN01",
            &endpoint("Intruder", DeviceType::Phone),
            &intruder_id,
            &TrustStore::in_memory(),
            PairingUseCase::NotificationSync,
        )
        .await
        .unwrap_err();
        assert!(is_user_rejection(&err));
    });
    assert!(handle_session(s_busy, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .is_none());
    intruder_task.await.unwrap();
    assert_eq!(cfg.active_pairing.active_id(), Some(session_id));

    let (c2, s2) = tokio::io::duplex(64 * 1024);
    let pc_device = device("My Windows PC", DeviceType::Computer);
    let pc_fp = pc_id.key_id_hex();
    let phone_task_2 = tokio::spawn(async move {
        send_pairing_confirmation_stream(
            c2,
            b"PH01",
            &phone_ep,
            &phone_id,
            &phone_trust,
            pc_device,
            &qr_uri,
        )
        .await
        .unwrap();
        assert!(phone_trust.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&pc_fp)));
    });

    let event2 = handle_session(s2, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap();
    match event2 {
        IncomingEvent::PairingConfirmed {
            device_name,
            fingerprint,
            use_case,
        } => {
            assert_eq!(device_name, "My Pixel");
            assert_eq!(fingerprint, qr_fp);
            assert_eq!(use_case, PairingUseCase::ClipboardSync);
            assert!(pc_trust.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&fingerprint)));
        }
        other => panic!("expected PairingConfirmed, got {other:?}"),
    }
    assert_eq!(cfg.active_pairing.active_id(), None);
    phone_task_2.await.unwrap();
}

#[tokio::test]
async fn pairing_setup_rejected_when_pairing_mode_disabled() {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let phone_id = IdentityManager::ephemeral();
    let pc_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());

    let client_task = tokio::spawn(async move {
        let err = send_pairing_setup_stream(
            c,
            b"PH02",
            &endpoint("Pixel", DeviceType::Phone),
            &phone_id,
            &TrustStore::in_memory(),
            PairingUseCase::NotificationSync,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("declined"));
    });

    let res = handle_session(s, &pc_id, &pc_trust, &cfg).await.unwrap();
    assert!(res.is_none());
    client_task.await.unwrap();
}

#[tokio::test]
async fn pairing_confirmation_failure_emits_pairing_failed_and_clears_slot() {
    let phone_id = IdentityManager::ephemeral();
    let pc_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    let (cfg, _rx) = test_config(PairingMode::Any, true, std::env::temp_dir());

    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let phone_ep = endpoint("My Pixel", DeviceType::Phone);
    let phone_ep_1 = phone_ep.clone();
    let t1 = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            send_pairing_setup_stream(
                c1,
                b"PF01",
                &phone_ep_1,
                &phone_id,
                &TrustStore::in_memory(),
                PairingUseCase::NotificationSync,
            )
            .await
            .unwrap();
        }
    });
    let _setup = handle_session(s1, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap();
    t1.await.unwrap();
    assert!(cfg.active_pairing.active_id().is_some());

    let bogus_uri = pairing::qr_payload(
        "wrong-token-value-1234",
        &pc_id.key_id_hex(),
        PairingUseCase::NotificationSync,
    );
    let (c2, s2) = tokio::io::duplex(64 * 1024);
    let t2 = tokio::spawn(async move {
        let err = send_pairing_confirmation_stream(
            c2,
            b"PF01",
            &phone_ep,
            &phone_id,
            &TrustStore::in_memory(),
            device("WinPC", DeviceType::Computer),
            &bogus_uri,
        )
        .await
        .unwrap_err();
        assert!(is_user_rejection(&err));
    });
    match handle_session(s2, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::PairingFailed { device_name, .. } => {
            assert_eq!(device_name, "My Pixel");
        }
        other => panic!("expected PairingFailed, got {other:?}"),
    }
    assert_eq!(cfg.active_pairing.active_id(), None);
    t2.await.unwrap();
}

#[tokio::test]
async fn mirrored_notification_enforces_trust_and_toggle_without_requiring_grant() {
    let phone_id = IdentityManager::ephemeral();
    let pc_id = IdentityManager::ephemeral();
    let phone_cert = phone_id.public_certificate().unwrap();
    let pc_trust = TrustStore::in_memory();
    let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());
    let mut cfg_disabled = cfg.clone();
    cfg_disabled.notification_sync_enabled = false;
    let meta = MirroredNotificationMetadata {
        version: Some(1),
        notification_key: Some("notif-1".into()),
        package_name: Some("com.example".into()),
        app_name: Some("Chat".into()),
        title: Some("Alice".into()),
        body: Some("Ping".into()),
        posted_at_epoch_ms: Some(100),
    };

    // 1. Untrusted sender -> rejected with NotificationSyncNotTrusted.
    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let meta_1 = meta.clone();
    let phone_task_1 = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            let mut outbound = OutboundSession::new(c1, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"NTF1",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            outbound
                .send_transfer_setup_frame(&build_notification_intro(meta_1))
                .await
                .unwrap();
            assert!(outbound.wait_for_transfer_response().await.is_err());
        }
    });
    let err = handle_session(s1, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap_err();
    assert!(err
        .downcast_ref::<NearbyError>()
        .is_some_and(|e| matches!(e, NearbyError::NotificationSyncNotTrusted)));
    phone_task_1.await.unwrap();

    // 2. Trusted sender with empty grants (e.g. PIN-verified transfer) -> accepted, matching Swift.
    pc_trust.add_trusted(&phone_cert, &device("Pixel", DeviceType::Phone), &[]);
    let (c2, s2) = tokio::io::duplex(64 * 1024);
    let meta_2 = meta.clone();
    let phone_task_2 = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            let mut outbound = OutboundSession::new(c2, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"NTF2",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            outbound
                .send_transfer_setup_frame(&build_notification_intro(meta_2))
                .await
                .unwrap();
            outbound.wait_for_transfer_response().await.unwrap();
        }
    });
    match handle_session(s2, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::Notification {
            metadata,
            sender_name,
            ..
        } => {
            assert_eq!(sender_name, "Pixel");
            assert_eq!(metadata.title.as_deref(), Some("Alice"));
            assert_eq!(metadata.body.as_deref(), Some("Ping"));
        }
        other => panic!("expected Notification, got {other:?}"),
    }
    phone_task_2.await.unwrap();

    // 3. Trusted sender with notification_sync_enabled=false -> rejected cleanly.
    let (c3, s3) = tokio::io::duplex(64 * 1024);
    let meta_3 = meta.clone();
    let phone_task_3 = tokio::spawn(async move {
        let mut outbound = OutboundSession::new(c3, ReceiverAuthenticationPolicy::None);
        outbound
            .connect(
                b"NTF3",
                &endpoint("Pixel", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                None,
            )
            .await
            .unwrap();
        outbound
            .send_transfer_setup_frame(&build_notification_intro(meta_3))
            .await
            .unwrap();
        assert!(outbound.wait_for_transfer_response().await.is_err());
    });
    assert!(handle_session(s3, &pc_id, &pc_trust, &cfg_disabled)
        .await
        .unwrap()
        .is_none());
    phone_task_3.await.unwrap();
}

#[tokio::test]
async fn auto_accept_trusted_false_prompts_even_for_trusted_peer() {
    let phone_id = IdentityManager::ephemeral();
    let pc_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    pc_trust.add_trusted(
        &phone_id.public_certificate().unwrap(),
        &device("Pixel", DeviceType::Phone),
        &[],
    );
    let (mut cfg, mut consent_rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());
    cfg.auto_accept_trusted = false;

    let (c, s) = tokio::io::duplex(64 * 1024);
    let sender = tokio::spawn(async move {
        send_text_stream(
            c,
            b"AT01",
            &endpoint("Pixel", DeviceType::Phone),
            &phone_id,
            &TrustStore::in_memory(),
            "needs manual ok",
        )
        .await
        .unwrap()
    });
    let approver = tokio::spawn(async move {
        let req = consent_rx.recv().await.expect("expected consent prompt");
        assert_eq!(req.device_name, "Pixel");
        req.response_tx
            .send(ConsentDecision {
                accept: true,
                trust_device: false,
            })
            .unwrap();
    });

    match handle_session(s, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::ClipboardText { text, .. } => assert_eq!(text, "needs manual ok"),
        other => panic!("expected ClipboardText, got {other:?}"),
    }
    approver.await.unwrap();
    sender.await.unwrap();
}

#[tokio::test]
async fn two_way_clipboard_sync_respects_trust_grant_and_toggle() {
    let pc_id = IdentityManager::ephemeral();
    let phone_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    let phone_trust = TrustStore::in_memory();
    pc_trust.add_trusted(
        &phone_id.public_certificate().unwrap(),
        &device("Pixel", DeviceType::Phone),
        &[PairingUseCase::ClipboardSync],
    );
    phone_trust.add_trusted(
        &pc_id.public_certificate().unwrap(),
        &device("WinPC", DeviceType::Computer),
        &[PairingUseCase::ClipboardSync],
    );
    let (cfg_on, _rx1) = test_config(PairingMode::Disabled, true, std::env::temp_dir());
    let (cfg_off, _rx2) = test_config(PairingMode::Disabled, false, std::env::temp_dir());

    // Enabled + mutually trusted -> accepted.
    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let phone_fp = phone_id.key_id_hex();
    let pc_ep = endpoint("WinPC", DeviceType::Computer);
    let sender_task = tokio::spawn({
        let pc_id = IdentityManager::from_signing_key(pc_id.signing_key().clone());
        let pc_trust = TrustStore::in_memory();
        pc_trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &device("Pixel", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
        async move {
            send_clipboard_sync_stream(
                c1,
                b"PC01",
                &pc_ep,
                &pc_id,
                &pc_trust,
                &phone_fp,
                "copied from windows",
            )
            .await
            .unwrap();
        }
    });
    match handle_session(s1, &phone_id, &phone_trust, &cfg_on)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::ClipboardText {
            text, sender_name, ..
        } => {
            assert_eq!(sender_name, "WinPC");
            assert_eq!(text, "copied from windows");
        }
        other => panic!("expected ClipboardText, got {other:?}"),
    }
    sender_task.await.unwrap();

    // Disabled toggle -> rejected even for trusted sender.
    let (c2, s2) = tokio::io::duplex(64 * 1024);
    let phone_fp_2 = phone_id.key_id_hex();
    let sender_task_2 = tokio::spawn({
        let pc_id = IdentityManager::from_signing_key(pc_id.signing_key().clone());
        let pc_trust = TrustStore::in_memory();
        pc_trust.add_trusted(
            &phone_id.public_certificate().unwrap(),
            &device("Pixel", DeviceType::Phone),
            &[PairingUseCase::ClipboardSync],
        );
        async move {
            let err = send_clipboard_sync_stream(
                c2,
                b"PC02",
                &endpoint("WinPC", DeviceType::Computer),
                &pc_id,
                &pc_trust,
                &phone_fp_2,
                "should not apply",
            )
            .await
            .unwrap_err();
            assert!(is_user_rejection(&err));
        }
    });
    assert!(handle_session(s2, &phone_id, &phone_trust, &cfg_off)
        .await
        .unwrap()
        .is_none());
    sender_task_2.await.unwrap();

    // Untrusted sender -> rejected by receiver.
    let (c3, s3) = tokio::io::duplex(64 * 1024);
    let stranger_id = IdentityManager::ephemeral();
    let stranger_task = tokio::spawn(async move {
        let mut outbound = OutboundSession::new(c3, ReceiverAuthenticationPolicy::None);
        outbound
            .connect(
                b"BAD1",
                &endpoint("Stranger", DeviceType::Phone),
                &stranger_id,
                &TrustStore::in_memory(),
                None,
            )
            .await
            .unwrap();
        let intro = build_remote_copy_introduction("spoofed", 404);
        outbound.send_transfer_setup_frame(&intro).await.unwrap();
        assert!(outbound.wait_for_transfer_response().await.is_err());
    });
    let empty_trust = TrustStore::in_memory();
    assert!(handle_session(s3, &phone_id, &empty_trust, &cfg_on)
        .await
        .unwrap()
        .is_none());
    stranger_task.await.unwrap();
}

#[tokio::test]
async fn pin_verified_file_transfer_persists_trust_and_auto_accepts_next_send() {
    let dir = std::env::temp_dir().join(format!("quickdrop-file-xfer-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src_file = src_dir.join("big.bin");
    // > 512 KiB so outbound exercises multi-chunk streaming + EOF.
    let payload: Vec<u8> = (0..(FILE_CHUNK_SIZE + 1234))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&src_file, &payload).unwrap();

    let phone_id = IdentityManager::ephemeral();
    let phone_fp = phone_id.key_id_hex();
    let pc_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    let (cfg, mut consent_rx) = test_config(PairingMode::Disabled, true, dst_dir.clone());

    // First transfer: untrusted -> prompt shown with PIN and allows_trust=true.
    let (c1, s1) = tokio::io::duplex(256 * 1024);
    let src_1 = src_file.clone();
    let sender_1 = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            send_files_stream(
                c1,
                b"FL01",
                &endpoint("Pixel 9", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                &[src_1],
            )
            .await
            .unwrap()
        }
    });

    let approver = tokio::spawn(async move {
        let req = consent_rx.recv().await.expect("consent prompt received");
        assert_eq!(req.device_name, "Pixel 9");
        assert!(req.allows_trust);
        assert_eq!(req.pin_code.len(), 4);
        req.response_tx
            .send(ConsentDecision {
                accept: true,
                trust_device: true,
            })
            .unwrap();
        req.pin_code
    });

    let ev1 = handle_session(s1, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap();
    let shown_pin = approver.await.unwrap();
    let sender_pin = sender_1.await.unwrap();
    assert_eq!(shown_pin, sender_pin);
    assert!(pc_trust.find_trusted_key_hex(&phone_fp).is_some());

    match ev1 {
        IncomingEvent::FileTransferComplete {
            sender_name,
            saved_files,
        } => {
            assert_eq!(sender_name, "Pixel 9");
            assert_eq!(saved_files.len(), 1);
            assert_eq!(std::fs::read(&saved_files[0]).unwrap(), payload);
        }
        other => panic!("expected FileTransferComplete, got {other:?}"),
    }

    // Second transfer from same trusted peer: auto-accepted without prompting.
    let (c2, s2) = tokio::io::duplex(256 * 1024);
    let (cfg2, mut consent_rx2) = test_config(PairingMode::Disabled, true, dst_dir);
    let sender_2 = tokio::spawn(async move {
        send_files_stream(
            c2,
            b"FL02",
            &endpoint("Pixel 9", DeviceType::Phone),
            &phone_id,
            &TrustStore::in_memory(),
            &[src_file],
        )
        .await
        .unwrap();
    });
    let ev2 = handle_session(s2, &pc_id, &pc_trust, &cfg2)
        .await
        .unwrap()
        .unwrap();
    sender_2.await.unwrap();
    assert!(consent_rx2.try_recv().is_err());
    match ev2 {
        IncomingEvent::FileTransferComplete { saved_files, .. } => {
            assert_eq!(saved_files.len(), 1);
            assert_eq!(saved_files[0].file_name().unwrap(), "big (1).bin");
            assert_eq!(std::fs::read(&saved_files[0]).unwrap(), payload);
        }
        other => panic!("expected FileTransferComplete, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn connect_any_falls_back_to_reachable_loopback_listener() {
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_listener.local_addr().unwrap();

    let accept_task = tokio::spawn(async move { live_listener.accept().await.unwrap() });
    let (stream, connected) = connect_any_with_addr(&[dead_addr, live_addr])
        .await
        .unwrap();
    assert_eq!(connected, live_addr);
    assert!(stream.nodelay().unwrap());
    let _ = accept_task.await.unwrap();
}

#[tokio::test]
async fn inbound_text_url_and_wifi_transfers_work_with_consent() {
    let pc_id = IdentityManager::ephemeral();
    let phone_id = IdentityManager::ephemeral();
    let pc_trust = TrustStore::in_memory();
    pc_trust.add_trusted(
        &phone_id.public_certificate().unwrap(),
        &device("Pixel", DeviceType::Phone),
        &[],
    );
    let (cfg, _rx) = test_config(PairingMode::Disabled, true, std::env::temp_dir());

    // Plain text.
    let (ct, st) = tokio::io::duplex(64 * 1024);
    let task_t = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            send_text_stream(
                ct,
                b"TX01",
                &endpoint("Pixel", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                "hello text",
            )
            .await
            .unwrap();
        }
    });
    match handle_session(st, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::ClipboardText { text, .. } => assert_eq!(text, "hello text"),
        other => panic!("expected ClipboardText, got {other:?}"),
    }
    task_t.await.unwrap();

    // URL transfer.
    let (cu, su) = tokio::io::duplex(64 * 1024);
    let task_u = tokio::spawn({
        let phone_id = IdentityManager::from_signing_key(phone_id.signing_key().clone());
        async move {
            let mut outbound = OutboundSession::new(cu, ReceiverAuthenticationPolicy::None);
            outbound
                .connect(
                    b"UR01",
                    &endpoint("Pixel", DeviceType::Phone),
                    &phone_id,
                    &TrustStore::in_memory(),
                    None,
                )
                .await
                .unwrap();
            let intro = SharingFrame {
                version: Some(sharing_frame::Version::V1 as i32),
                v1: Some(SharingV1Frame {
                    r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                    introduction: Some(IntroductionFrame {
                        text_metadata: vec![TextMetadata {
                            text_title: Some("Example".into()),
                            r#type: Some(text_metadata::Type::Url as i32),
                            payload_id: Some(11),
                            size: Some(19),
                            id: Some(1),
                            is_sensitive_text: Some(false),
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            outbound.send_transfer_setup_frame(&intro).await.unwrap();
            outbound.wait_for_transfer_response().await.unwrap();
            outbound
                .send_bytes_payload(11, b"https://example.com")
                .await
                .unwrap();
        }
    });
    match handle_session(su, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::Url { url, .. } => assert_eq!(url, "https://example.com"),
        other => panic!("expected Url, got {other:?}"),
    }
    task_u.await.unwrap();

    // Wi-Fi credentials protobuf.
    let (cw, sw) = tokio::io::duplex(64 * 1024);
    let task_w = tokio::spawn(async move {
        let mut outbound = OutboundSession::new(cw, ReceiverAuthenticationPolicy::None);
        outbound
            .connect(
                b"WF01",
                &endpoint("Pixel", DeviceType::Phone),
                &phone_id,
                &TrustStore::in_memory(),
                None,
            )
            .await
            .unwrap();
        let creds = WifiCredentials {
            password: Some("s3cr3t!".into()),
            hidden_ssid: Some(false),
        };
        let creds_bytes = encode_message(&creds).unwrap();
        let intro = SharingFrame {
            version: Some(sharing_frame::Version::V1 as i32),
            v1: Some(SharingV1Frame {
                r#type: Some(sharing_v1_frame::FrameType::Introduction as i32),
                introduction: Some(IntroductionFrame {
                    wifi_credentials_metadata: vec![WifiCredentialsMetadata {
                        ssid: Some("HomeWiFi".into()),
                        security_type: None,
                        payload_id: Some(22),
                        id: Some(2),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        outbound.send_transfer_setup_frame(&intro).await.unwrap();
        outbound.wait_for_transfer_response().await.unwrap();
        outbound.send_bytes_payload(22, &creds_bytes).await.unwrap();
    });
    match handle_session(sw, &pc_id, &pc_trust, &cfg)
        .await
        .unwrap()
        .unwrap()
    {
        IncomingEvent::WifiCredentials { ssid, password, .. } => {
            assert_eq!(ssid, "HomeWiFi");
            assert_eq!(password, "s3cr3t!");
        }
        other => panic!("expected WifiCredentials, got {other:?}"),
    }
    task_w.await.unwrap();
}
