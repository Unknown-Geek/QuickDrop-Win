//! Command-line parsing, interactive console prompts, and one-shot outbound
//! subcommand dispatch (`--send`, `--send-text`, `--pair-with`).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::sync::mpsc;

use crate::app::{self, DaemonContext};
use crate::endpoint_info::EndpointInfo;
use crate::identity::IdentityManager;
use crate::mdns::{self, PeerDevice, PeerEvent, PeerRegistry};
use crate::model::{DeviceType, PairingUseCase};
use crate::pairing::PairingMode;
use crate::protocol::{self, ConsentDecision, ConsentPromptRequest};
use crate::settings::Settings;
use crate::trust::TrustStore;
use crate::{notify, shortcut, single_instance, storage, ui};

/// Parsed command-line options for `quickdrop-win`.
#[derive(Debug, PartialEq, Eq)]
pub struct CliOptions {
    pub pairing_mode: Option<PairingMode>,
    pub pair_with: Option<String>,
    pub pair_use_case: PairingUseCase,
    pub send_files: Vec<PathBuf>,
    pub send_text: Option<String>,
    pub target: Option<String>,
    pub no_tray: bool,
}

/// Parses command-line arguments (excluding `argv[0]`).
///
/// Returns `Ok(None)` after printing `--help` output.
pub fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<Option<CliOptions>> {
    let mut iter = args.into_iter().peekable();
    let mut opts = CliOptions {
        pairing_mode: None,
        pair_with: None,
        pair_use_case: PairingUseCase::ClipboardSync,
        send_files: Vec::new(),
        send_text: None,
        target: None,
        no_tray: false,
    };

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: quickdrop-win [OPTIONS]\n\n\
                     Options:\n\
                       --pair [notification_sync|clipboard_sync]     Force QR pairing acceptance (optional filter)\n\
                       --no-pair                                     Reject incoming QR pairing setup requests\n\
                       --pair-with <name_or_id>                      Initiate QR pairing with a peer (e.g. Mac)\n\
                       --use-case <clipboard_sync|notification_sync> Use case for --pair-with (default: clipboard_sync)\n\
                       --send <path>...                            Send one or more files to a peer and exit (without --to, pick a discovered peer)\n\
                       --send-text <text>                            Send plain text to a discovered peer and exit\n\
                       --to <name_or_id>                             Target peer name or endpoint ID for --send/--send-text\n\
                       --no-tray, --console                          Run headless in terminal (stdin prompts & terminal QR)\n\
                       -h, --help                                    Show this help text."
                );
                return Ok(None);
            }
            "--pair" => {
                let next_use_case = iter.peek().and_then(|s| PairingUseCase::from_raw(s));
                if let Some(use_case) = next_use_case {
                    let _ = iter.next();
                    opts.pairing_mode = Some(PairingMode::Only(use_case));
                } else {
                    opts.pairing_mode = Some(PairingMode::Any);
                }
            }
            "--no-pair" => {
                opts.pairing_mode = Some(PairingMode::Disabled);
            }
            other if other.starts_with("--pair=") => {
                let raw = &other["--pair=".len()..];
                let Some(use_case) = PairingUseCase::from_raw(raw) else {
                    bail!(
                        "invalid --pair value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                opts.pairing_mode = Some(PairingMode::Only(use_case));
            }
            "--pair-with" => {
                let Some(target) = iter.next() else {
                    bail!("--pair-with requires a peer name or endpoint ID");
                };
                opts.pair_with = Some(target);
            }
            "--use-case" => {
                let Some(raw) = iter.next() else {
                    bail!("--use-case requires `clipboard_sync` or `notification_sync`");
                };
                let Some(use_case) = PairingUseCase::from_raw(&raw) else {
                    bail!(
                        "invalid --use-case value {raw:?} (expected `notification_sync` or `clipboard_sync`)"
                    );
                };
                opts.pair_use_case = use_case;
            }
            "--send" => {
                // One or more paths follow (Explorer passes every selected
                // file); stop at the next `--flag` token.
                match iter.peek() {
                    Some(next) if !next.starts_with("--") => {}
                    _ => bail!("--send requires at least one file path"),
                }
                while let Some(next) = iter.peek() {
                    if next.starts_with("--") {
                        break;
                    }
                    opts.send_files.push(PathBuf::from(iter.next().unwrap()));
                }
            }
            other if other.starts_with("--send=") => {
                let first = &other["--send=".len()..];
                if first.is_empty() {
                    bail!("--send requires at least one file path");
                }
                opts.send_files.push(PathBuf::from(first));
                while let Some(next) = iter.peek() {
                    if next.starts_with("--") {
                        break;
                    }
                    opts.send_files.push(PathBuf::from(iter.next().unwrap()));
                }
            }
            "--send-text" => {
                let Some(text) = iter.next() else {
                    bail!("--send-text requires a text string");
                };
                opts.send_text = Some(text);
            }
            "--to" => {
                let Some(target) = iter.next() else {
                    bail!("--to requires a peer name or endpoint ID");
                };
                opts.target = Some(target);
            }
            "--no-tray" | "--console" => {
                opts.no_tray = true;
            }
            other => bail!("unknown argument {other:?} (run with --help for usage)"),
        }
    }

    let one_shot_count = usize::from(!opts.send_files.is_empty())
        + usize::from(opts.send_text.is_some())
        + usize::from(opts.pair_with.is_some());
    if one_shot_count > 1 {
        bail!("--send, --send-text, and --pair-with cannot be used together");
    }

    Ok(Some(opts))
}

/// Binary entrypoint: initializes logging, parses CLI flags, loads local
/// state, and dispatches either a one-shot CLI subcommand or the daemon.
pub fn run() -> Result<()> {
    app::init_tracing();

    let Some(opts) = parse_cli_args(std::env::args().skip(1))? else {
        return Ok(());
    };

    shortcut::set_process_app_id();

    let data_dir = storage::app_data_dir();
    let settings_path = Settings::default_path();
    let settings = match Settings::load(&settings_path) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(
                "failed to load settings at {}: {e}; using defaults without overwriting",
                settings_path.display()
            );
            Settings::default()
        }
    };
    let identity = Arc::new(IdentityManager::load_or_create(
        &data_dir.join("identity.bin"),
    )?);
    let trust_store = Arc::new(TrustStore::load(&data_dir.join("trusted_devices.bin"))?);
    let endpoint_id = mdns::load_or_create_endpoint_id(&data_dir.join("endpoint_id.txt"))?;
    let hostname = mdns::local_hostname();

    if let Some(target) = opts.pair_with {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_pair_with_cli(
            target,
            opts.pair_use_case,
            endpoint_id,
            hostname,
            identity,
            trust_store,
        ));
    }
    if !opts.send_files.is_empty() {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_send_cli(
            SendRequest::File(opts.send_files),
            opts.target,
            endpoint_id,
            hostname,
            identity,
            trust_store,
        ));
    }
    if let Some(send_text) = opts.send_text {
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(run_send_cli(
            SendRequest::Text(send_text),
            opts.target,
            endpoint_id,
            hostname,
            identity,
            trust_store,
        ));
    }

    let Some(_single_instance) = single_instance::acquire_single_instance() else {
        tracing::info!("QuickDrop for Windows is already running; exiting duplicate instance");
        if opts.no_tray || !cfg!(windows) {
            eprintln!("QuickDrop for Windows is already running.");
        } else {
            single_instance::show_already_running_dialog();
        }
        return Ok(());
    };

    let ctx = DaemonContext {
        settings,
        settings_path,
        identity,
        trust_store,
        endpoint_id,
        hostname,
    };
    app::run_daemon_entrypoint(opts, ctx)
}

/// Prompts on stdin for an inbound transfer when running in headless console mode.
pub(crate) fn spawn_cli_consent_prompt(req: ConsentPromptRequest) {
    std::thread::spawn(move || {
        println!(
            "\n=== Incoming QuickDrop Transfer ===\nFrom: {}\nPIN:  {}\nInfo: {}",
            req.device_name, req.pin_code, req.description
        );
        if req.allows_trust {
            print!("Choose [a]ccept / [t]rust & accept / [d]ecline: ");
        } else {
            print!("Choose [a]ccept / [d]ecline: ");
        }
        let _ = io::stdout().flush();

        let mut line = String::new();
        let decision = if io::stdin().lock().read_line(&mut line).is_ok() {
            match line.trim().to_ascii_lowercase().as_str() {
                "a" | "y" | "yes" => ConsentDecision {
                    accept: true,
                    trust_device: false,
                },
                "t" if req.allows_trust => ConsentDecision {
                    accept: true,
                    trust_device: true,
                },
                _ => ConsentDecision {
                    accept: false,
                    trust_device: false,
                },
            }
        } else {
            ConsentDecision {
                accept: false,
                trust_device: false,
            }
        };
        let _ = req.response_tx.send(decision);
    });
}

enum SendRequest {
    File(Vec<PathBuf>),
    Text(String),
}

/// Browse window for an Explorer-initiated `--send` without `--to`.
const EXPLORER_SEND_DISCOVERY_WINDOW: Duration = Duration::from_secs(3);

/// Outcome of peer selection for an Explorer `--send` after discovery.
#[derive(Debug, PartialEq, Eq)]
enum ExplorerPeerSelection {
    Peer(PeerDevice),
    Picker(Vec<PeerDevice>),
    NoPeers,
}

/// Returns the single peer immediately when it is the only one discovered so
/// far and is trusted, allowing discovery to exit early.
fn early_trusted_peer<F: Fn(&PeerDevice) -> bool>(
    peers: &[PeerDevice],
    is_trusted: F,
) -> Option<PeerDevice> {
    match peers {
        [only] if is_trusted(only) => Some(only.clone()),
        _ => None,
    }
}

/// Picks the outcome once the discovery window expires: no peers, the single
/// discovered peer, or a picker over all discovered peers.
fn select_explorer_peer(peers: Vec<PeerDevice>) -> ExplorerPeerSelection {
    match peers.len() {
        0 => ExplorerPeerSelection::NoPeers,
        1 => ExplorerPeerSelection::Peer(peers.into_iter().next().unwrap()),
        _ => ExplorerPeerSelection::Picker(peers),
    }
}

/// Discovers peers for an Explorer `--send` (no `--to`): exits early on a
/// single trusted peer, shows the native picker when several peers are
/// online, and shows a "no devices" dialog when none are found. Returns
/// `Ok(None)` when the picker is canceled or no peers exist.
async fn discover_peer_for_explorer_send(
    endpoint_id: [u8; 4],
    trust_store: &TrustStore,
) -> Result<Option<PeerDevice>> {
    let is_trusted = |peer: &PeerDevice| {
        peer.info
            .key_fingerprint
            .as_deref()
            .is_some_and(|fp| trust_store.trusted_certificate(fp).is_some())
    };
    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let mdns = mdns::browse_peers(endpoint_id, peer_tx)?;

    let mut registry = PeerRegistry::new();
    let deadline = tokio::time::Instant::now() + EXPLORER_SEND_DISCOVERY_WINDOW;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), peer_rx.recv()).await {
            Ok(Some(PeerEvent::Discovered { peer, .. })) => {
                registry.upsert(peer);
                let peers: Vec<PeerDevice> =
                    registry.visible_menu_peers().into_iter().cloned().collect();
                if let Some(peer) = early_trusted_peer(&peers, is_trusted) {
                    mdns.shutdown();
                    return Ok(Some(peer));
                }
            }
            Ok(Some(PeerEvent::Removed { fullname, .. })) => {
                registry.remove_by_fullname(&fullname);
            }
            Ok(Some(PeerEvent::Cleared { .. })) => {
                registry.clear_peers();
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    mdns.shutdown();

    let mut peers: Vec<PeerDevice> = registry.visible_menu_peers().into_iter().cloned().collect();
    peers.sort_by(|a, b| a.info.display_name().cmp(b.info.display_name()));
    match select_explorer_peer(peers) {
        ExplorerPeerSelection::NoPeers => {
            ui::show_message_dialog(
                "QuickDrop",
                "No QuickDrop devices found on your network.\n\nMake sure the other device is awake, has QuickDrop or Quick Share open, and is on the same Wi-Fi network, then try again.",
            );
            Ok(None)
        }
        ExplorerPeerSelection::Peer(peer) => Ok(Some(peer)),
        ExplorerPeerSelection::Picker(peers) => {
            let labels: Vec<String> = peers
                .iter()
                .map(|peer| {
                    let trusted_suffix = if is_trusted(peer) { " (trusted)" } else { "" };
                    format!(
                        "{}{trusted_suffix} · {}",
                        peer.info.display_name(),
                        peer.endpoint_id
                    )
                })
                .collect();
            match ui::show_peer_picker_dialog("QuickDrop — Choose a device", &labels) {
                Some(index) if index < peers.len() => Ok(Some(peers[index].clone())),
                _ => Ok(None),
            }
        }
    }
}

async fn discover_and_select_peer(
    target_filter: Option<&str>,
    action_label: &str,
    endpoint_id: [u8; 4],
) -> Result<PeerDevice> {
    let (peer_tx, mut peer_rx) = mpsc::channel(32);
    let mdns = mdns::browse_peers(endpoint_id, peer_tx)?;

    println!("Scanning for Quick Share peers to {action_label}...");
    let mut registry = PeerRegistry::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), peer_rx.recv()).await {
            Ok(Some(PeerEvent::Discovered { peer, .. })) => {
                let matches = target_filter.is_some_and(|filter| {
                    peer.endpoint_id.eq_ignore_ascii_case(filter)
                        || peer.info.display_name().eq_ignore_ascii_case(filter)
                        || peer
                            .info
                            .display_name()
                            .to_ascii_lowercase()
                            .contains(&filter.to_ascii_lowercase())
                });
                registry.upsert(peer);
                if matches {
                    break;
                }
            }
            Ok(Some(PeerEvent::Removed { fullname, .. })) => {
                registry.remove_by_fullname(&fullname);
            }
            Ok(Some(PeerEvent::Cleared { .. })) => {
                registry.clear_peers();
            }
            Ok(None) => break,
            Err(_) => {
                if target_filter.is_none() && registry.visible_menu_peers().len() == 1 {
                    break;
                }
            }
        }
    }
    mdns.shutdown();

    let mut peers: Vec<PeerDevice> = if target_filter.is_some() {
        registry.values().cloned().collect()
    } else {
        registry.visible_menu_peers().into_iter().cloned().collect()
    };
    peers.sort_by(|a, b| a.info.display_name().cmp(b.info.display_name()));
    if peers.is_empty() {
        bail!("no Quick Share peers discovered on the LAN");
    }

    if let Some(filter) = target_filter {
        peers
            .into_iter()
            .find(|p| {
                p.endpoint_id.eq_ignore_ascii_case(filter)
                    || p.info.display_name().eq_ignore_ascii_case(filter)
                    || p.info
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&filter.to_ascii_lowercase())
            })
            .ok_or_else(|| anyhow::anyhow!("no discovered peer matched {filter:?}"))
    } else if peers.len() == 1 {
        Ok(peers.remove(0))
    } else {
        println!("Discovered peers:");
        for (idx, peer) in peers.iter().enumerate() {
            println!(
                "  [{}] {} (id={}, addr={})",
                idx + 1,
                peer.info.display_name(),
                peer.endpoint_id,
                peer.addr
            );
        }
        print!("Select peer number: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        let choice: usize = line.trim().parse()?;
        if choice == 0 || choice > peers.len() {
            bail!("invalid peer selection");
        }
        Ok(peers.remove(choice - 1))
    }
}

async fn run_pair_with_cli(
    target_filter: String,
    use_case: PairingUseCase,
    endpoint_id: [u8; 4],
    hostname: String,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
) -> Result<()> {
    let selected = discover_and_select_peer(
        Some(&target_filter),
        &format!("pair ({})", use_case.raw_value()),
        endpoint_id,
    )
    .await?;
    let local_endpoint_info = EndpointInfo::new(&hostname, DeviceType::Computer);

    println!(
        "Requesting {} QR pairing from {} ({})...",
        use_case.raw_value(),
        selected.info.display_name(),
        selected.addr
    );
    protocol::send_pairing_setup_any(
        &selected.all_addrs(),
        &endpoint_id,
        &local_endpoint_info,
        &identity,
        &trust_store,
        use_case,
    )
    .await?;

    print!("Paste the quickdrop://pair?... URI from the peer's QR code: ");
    let _ = io::stdout().flush();
    let mut uri = String::new();
    io::stdin().lock().read_line(&mut uri)?;
    let uri = uri.trim();
    if uri.is_empty() {
        bail!("pairing canceled (empty URI)");
    }

    protocol::send_pairing_confirmation_any(
        &selected.all_addrs(),
        &endpoint_id,
        &local_endpoint_info,
        &identity,
        &trust_store,
        selected.info.clone(),
        uri,
    )
    .await?;
    println!(
        "Paired with {} for {}!",
        selected.info.display_name(),
        use_case.raw_value()
    );
    Ok(())
}

struct SendOutcome {
    peer_name: String,
    pin: String,
}

async fn run_send_cli(
    request: SendRequest,
    target_filter: Option<String>,
    endpoint_id: [u8; 4],
    hostname: String,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
) -> Result<()> {
    // Explorer-initiated sends have no console, so confirm the outcome with
    // a toast instead of stdout text.
    let from_explorer = matches!(request, SendRequest::File(_))
        && (target_filter.is_none() || !std::io::IsTerminal::is_terminal(&std::io::stdout()));
    let file_count = match &request {
        SendRequest::File(paths) => paths.len(),
        SendRequest::Text(_) => 0,
    };

    let result = run_send_cli_inner(
        request,
        target_filter,
        endpoint_id,
        hostname,
        identity,
        trust_store,
    )
    .await;

    if from_explorer {
        match &result {
            Ok(outcome) => {
                let noun = if file_count == 1 { "file" } else { "files" };
                notify::try_show_status_notification(
                    "QuickDrop",
                    &format!("Sent {file_count} {noun} to {}", outcome.peer_name),
                    &format!("PIN {}", outcome.pin),
                );
            }
            Err(e) => {
                let message: String = format!("{e:#}").chars().take(180).collect();
                notify::try_show_status_notification(
                    "QuickDrop — Send failed",
                    &message,
                    "Check that the other device is awake and on the same network, then try again.",
                );
            }
        }
    }
    result.map(|_| ())
}

async fn run_send_cli_inner(
    request: SendRequest,
    target_filter: Option<String>,
    endpoint_id: [u8; 4],
    hostname: String,
    identity: Arc<IdentityManager>,
    trust_store: Arc<TrustStore>,
) -> Result<SendOutcome> {
    let summary = match &request {
        SendRequest::File(paths) => {
            for path in paths {
                if !path.is_file() {
                    bail!("file does not exist: {}", path.display());
                }
            }
            if paths.len() == 1 {
                paths[0].display().to_string()
            } else {
                format!("{} files", paths.len())
            }
        }
        SendRequest::Text(text) => format!("text ({} bytes)", text.len()),
    };

    let local_endpoint_info = EndpointInfo::new(&hostname, DeviceType::Computer);
    let selected = if let Some(filter) = target_filter.as_deref() {
        discover_and_select_peer(Some(filter), &format!("send {summary}"), endpoint_id).await?
    } else if matches!(request, SendRequest::File(_)) {
        discover_peer_for_explorer_send(endpoint_id, &trust_store)
            .await?
            .ok_or_else(|| anyhow::anyhow!("send canceled (no peer selected)"))?
    } else {
        discover_and_select_peer(None, &format!("send {summary}"), endpoint_id).await?
    };
    let peer_name = selected.info.display_name().to_string();

    println!(
        "Sending {summary} to {} ({})...",
        selected.info.display_name(),
        selected.addr
    );
    let pin = match request {
        SendRequest::File(paths) => {
            let (pin, _) = protocol::send_files_any(
                &selected.all_addrs(),
                &endpoint_id,
                &local_endpoint_info,
                &identity,
                &trust_store,
                &paths,
            )
            .await?;
            pin
        }
        SendRequest::Text(text) => {
            let (pin, _) = protocol::send_text_any(
                &selected.all_addrs(),
                &endpoint_id,
                &local_endpoint_info,
                &identity,
                &trust_store,
                &text,
            )
            .await?;
            pin
        }
    };
    println!("Transfer complete! (Session PIN was {pin})");
    Ok(SendOutcome { peer_name, pin })
}

#[cfg(test)]
mod tests {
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
}
