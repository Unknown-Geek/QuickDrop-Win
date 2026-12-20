use super::*;

#[test]
fn cli_args_parse_modes_and_send() {
    let default = parse_cli_args(Vec::<String>::new()).unwrap().unwrap();
    assert_eq!(default.pairing_mode, None);
    assert!(!default.no_tray);
    assert!(default.send_files.is_empty());

    let no_pair = parse_cli_args(["--no-pair".to_string()]).unwrap().unwrap();
    assert_eq!(no_pair.pairing_mode, Some(PairingMode::Disabled));

    let console = parse_cli_args(["--console".to_string()]).unwrap().unwrap();
    assert!(console.no_tray);

    let pair = parse_cli_args(["--pair".to_string()]).unwrap().unwrap();
    assert_eq!(pair.pairing_mode, Some(PairingMode::Any));

    let pair_clip = parse_cli_args(["--pair".to_string(), "clipboard_sync".to_string()])
        .unwrap()
        .unwrap();
    assert_eq!(
        pair_clip.pairing_mode,
        Some(PairingMode::Only(PairingUseCase::ClipboardSync))
    );

    let pair_eq = parse_cli_args(["--pair=notification_sync".to_string()])
        .unwrap()
        .unwrap();
    assert_eq!(
        pair_eq.pairing_mode,
        Some(PairingMode::Only(PairingUseCase::NotificationSync))
    );

    let send = parse_cli_args([
        "--send".to_string(),
        "photo.png".to_string(),
        "--to".to_string(),
        "Pixel".to_string(),
        "--no-tray".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(send.send_files, vec![PathBuf::from("photo.png")]);
    assert_eq!(send.target.as_deref(), Some("Pixel"));
    assert!(send.no_tray);

    // Multiple paths after a single `--send` (as Explorer passes them).
    let multi = parse_cli_args([
        "--send".to_string(),
        "photo.png".to_string(),
        "report.pdf".to_string(),
        "notes.txt".to_string(),
        "--to".to_string(),
        "Pixel".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(
        multi.send_files,
        vec![
            PathBuf::from("photo.png"),
            PathBuf::from("report.pdf"),
            PathBuf::from("notes.txt"),
        ]
    );
    assert_eq!(multi.target.as_deref(), Some("Pixel"));

    // Explorer-style invocation without `--to`.
    let explorer = parse_cli_args([
        "--send".to_string(),
        r"C:\Users\me\Downloads\photo.png".to_string(),
        r"C:\Users\me\Downloads\report.pdf".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(explorer.send_files.len(), 2);
    assert_eq!(explorer.target, None);

    // Repeated `--send` flags accumulate.
    let repeated = parse_cli_args([
        "--send".to_string(),
        "a.txt".to_string(),
        "--send".to_string(),
        "b.txt".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(
        repeated.send_files,
        vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")]
    );

    // `--send=<path>` form, optionally followed by more paths.
    let equals = parse_cli_args(["--send=photo.png".to_string(), "report.pdf".to_string()])
        .unwrap()
        .unwrap();
    assert_eq!(
        equals.send_files,
        vec![PathBuf::from("photo.png"), PathBuf::from("report.pdf")]
    );

    let send_text = parse_cli_args([
        "--send-text".to_string(),
        "hello world".to_string(),
        "--to".to_string(),
        "Mac".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(send_text.send_text.as_deref(), Some("hello world"));
    assert!(send_text.send_files.is_empty());
    assert_eq!(send_text.target.as_deref(), Some("Mac"));

    let pair_with = parse_cli_args([
        "--pair-with".to_string(),
        "MACBOOK".to_string(),
        "--use-case".to_string(),
        "notification_sync".to_string(),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(pair_with.pair_with.as_deref(), Some("MACBOOK"));
    assert_eq!(pair_with.pair_use_case, PairingUseCase::NotificationSync);

    assert!(parse_cli_args(["--help".to_string()]).unwrap().is_none());
    assert!(parse_cli_args(["--pair=bogus".to_string()]).is_err());
    assert!(parse_cli_args(["--pair-with".to_string()]).is_err());
    assert!(parse_cli_args([
        "--pair-with".to_string(),
        "Mac".to_string(),
        "--send-text".to_string(),
        "hi".to_string(),
    ])
    .is_err());
    assert!(parse_cli_args(["--use-case".to_string(), "invalid".to_string(),]).is_err());
    assert!(parse_cli_args(["--send".to_string()]).is_err());
    assert!(parse_cli_args([
        "--send".to_string(),
        "--to".to_string(),
        "Pixel".to_string(),
    ])
    .is_err());
    assert!(parse_cli_args(["--send=".to_string()]).is_err());
    assert!(parse_cli_args(["--send-text".to_string()]).is_err());
    assert!(parse_cli_args([
        "--send".to_string(),
        "photo.png".to_string(),
        "--send-text".to_string(),
        "hi".to_string(),
    ])
    .is_err());
    assert!(parse_cli_args(["--unknown".to_string()]).is_err());
}

fn test_peer(name: &str, fingerprint: Option<&str>) -> PeerDevice {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    PeerDevice {
        endpoint_id: name.to_string(),
        fullname: format!("{name}._FC9F5ED42C8A._tcp.local."),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        addrs: Vec::new(),
        info: crate::model::RemoteDeviceInfo::new(
            Some(name.to_string()),
            None,
            None,
            fingerprint.is_some(),
            fingerprint.map(str::to_string),
            false,
            false,
        ),
    }
}

#[test]
fn explorer_peer_selection_fallback_logic() {
    let trusted = test_peer("Pixel", Some("AABBCC"));
    let stranger = test_peer("Mac", None);
    let is_trusted = |peer: &PeerDevice| peer.info.key_fingerprint.as_deref() == Some("aabbcc");

    // A single trusted peer can be chosen immediately (early exit).
    assert_eq!(
        early_trusted_peer(std::slice::from_ref(&trusted), is_trusted),
        Some(trusted.clone())
    );
    // A single untrusted peer must wait for the window (more may appear).
    assert_eq!(
        early_trusted_peer(std::slice::from_ref(&stranger), is_trusted),
        None
    );
    // Multiple peers never exit early, even if one is trusted.
    assert_eq!(
        early_trusted_peer(&[trusted.clone(), stranger.clone()], is_trusted),
        None
    );

    // After the window: nobody -> no-peers dialog path.
    assert_eq!(
        select_explorer_peer(Vec::new()),
        ExplorerPeerSelection::NoPeers
    );
    // Exactly one peer (trusted or not) is used directly.
    assert_eq!(
        select_explorer_peer(vec![stranger.clone()]),
        ExplorerPeerSelection::Peer(stranger.clone())
    );
    // Several peers fall back to the picker with all of them.
    assert_eq!(
        select_explorer_peer(vec![trusted.clone(), stranger.clone()]),
        ExplorerPeerSelection::Picker(vec![trusted, stranger])
    );
}
