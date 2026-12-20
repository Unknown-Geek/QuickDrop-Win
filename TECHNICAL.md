# Technical Reference

Implementation details, CLI flags, configuration, verification, and build instructions for **QuickDrop for Windows**. For user installation and pairing steps, see [README.md](README.md).

---

## Feature & protocol status

| Feature | State | Notes |
| --- | --- | --- |
| mDNS discovery (`_FC9F5ED42C8A._tcp.local.`) | Working | Dual-stack IPv4/IPv6 listener, persistent `endpoint_id` & preferred port, graceful unregister; transactional reloads on network/power changes with generation-tagged events and polling fallback |
| UKEY2 + `SecureMessage` encryption | Working | Verified live against Android QuickDrop & macOS QuickDrop; handshake frames use a shorter read timeout than steady-state keep-alives |
| PIN-verified trust & auto-accept | Working | Persisted with DPAPI protection in `%APPDATA%\QuickDrop\trusted_devices.bin`; cross-process locked read-modify-write, preserves grants and creation dates, corrupt files error instead of resetting, reloaded before inbound sessions |
| File transfers (inbound & outbound) | Working | Streams to uniquely reserved `.part` temp files with filename sanitization/truncation, collision numbering, atomic rename, cleanup on failure, exact-size checks, and disk-space validation |
| Text, URL & Wi-Fi credential transfers | Working | Safe `http`/`https` check before opening URLs; bounded wait for `BYTES` payloads; Wi-Fi passwords copied without logging plaintext |
| QR pairing (`clipboard_sync` / `notification_sync`) | Working | Enabled by default with a DPI-aware Win32 GDI QR popup (one active session, 2-min timeout); closes on success, failure, cancel, or timeout |
| Notification mirroring (Android → Windows) | Working | Native Windows toast via `QuickDrop.Windows` AppUserModelID + deduplication |
| Two-way clipboard sync (Android ↔ Windows) | Working | Loop-protected echo prevention + per-target sequenced latest-value coalescing |
| Windows system tray UI | Working | Single-instance guard (`Local\QuickDrop.Windows.SingleInstance`), native DPI-aware PIN consent & QR dialogs, deduplicated peer send submenu, **Trusted Devices** submenu with **Forget Device**, settings toggles, and manual **Check for Updates...** |
| Explorer "Send with QuickDrop" | Working | Per-user `HKCU\Software\Classes\*\shell\QuickDropSend` and `SendTo\QuickDrop.lnk` (multi-file peer picker, auto-registered on startup unless opted out in Setup via `DisableExplorerSend`) |
| Manual update checker (`src/updater.rs`) | Working | Win32 WinHTTP (`Win32_Networking_WinHttp`, 10 s timeout, no extra TLS crates) querying GitHub Releases `latest` with strict SemVer 2.0.0 comparison; opens the GitHub release page only on **Yes** |

---

## Verify downloads (SHA-256)

Each GitHub Release attaches `.sha256` checksum files alongside both executables:

```powershell
# Installer
Get-FileHash .\QuickDrop-Setup.exe -Algorithm SHA256
Get-Content .\QuickDrop-Setup.exe.sha256

# Portable binary
Get-FileHash .\quickdrop-win-portable.exe -Algorithm SHA256
Get-Content .\quickdrop-win-portable.exe.sha256
```

---

## CLI options (developer / headless use)

Release builds hide the console window (`windows_subsystem = "windows"`), so run interactive CLI flows via `cargo run -- ...` or a debug build:

```powershell
# Headless terminal daemon with stdin [a]/[t]/[d] consent prompts and terminal QR fallback
cargo run -- --no-tray
cargo run -- --console

# Disable inbound QR pairing requests for a single session
cargo run -- --no-pair

# Force QR pairing acceptance with an optional use-case filter
cargo run -- --pair clipboard_sync
cargo run -- --pair notification_sync

# Pair outbound with a peer that displays a QR code
cargo run -- --pair-with "PEER_NAME" --use-case clipboard_sync

# Send a file or plain text directly and exit
cargo run -- --send "C:\path\to\file.jpg" --to "Pixel"
cargo run -- --send-text "hello from windows" --to "Pixel"
```

Short-lived outbound CLI commands (`--send`, `--send-text`, `--pair-with`) use browse-only mDNS and never advertise a local service.

---

## Data, settings, and logs

All user state lives under `%APPDATA%\QuickDrop\`:

| File | Purpose |
| --- | --- |
| `identity.bin` | DPAPI-protected P-256 device identity key |
| `trusted_devices.bin` | DPAPI-protected trusted peer certificates & feature grants (updated under an advisory `trusted_devices.bin.lock` file) |
| `endpoint_id.txt` | Persistent 4-character Quick Share endpoint ID |
| `listen_port.txt` | Last bound TCP port (reused on restart to avoid stale mDNS caches) |
| `settings.json` | Persistent toggles & download folder |
| `quickdrop-win.log` | Runtime log (rotated to `.prev` past 2 MiB; set `RUST_LOG=quickdrop_win=trace,info` for verbose output) |

Default `settings.json`:

```json
{
  "clipboard_sync_enabled": true,
  "clipboard_sync_computers": true,
  "notification_sync_enabled": true,
  "auto_accept_trusted": true,
  "allow_pairing_requests": true,
  "download_dir": "C:\\Users\\<You>\\Downloads\\QuickDrop"
}
```

Unknown keys in `settings.json` are silently ignored for forward/backward compatibility.

Persistent logs redact session PINs and received URL/SSID values. The terminal consent prompt and `--no-tray` headless QR pairing flow still print the PIN (and QR URI) to stdout only, so a user at the console can complete pairing.

### Reliability & privacy hardening

- **Atomic persistence:** storage writes go to a unique temp file, `sync_all` errors are checked, and partial temp files are removed on failure. Trust updates take an in-process mutex plus a cross-process file lock, re-read the latest on-disk map before mutating, and never overwrite a corrupt store with an empty one.
- **mDNS reloads:** the Win32 network/power monitor uses a hidden top-level window with a unique registered class so `WM_POWERBROADCAST` is delivered; startup waits for an init handshake and falls back to 5-second interface polling if event-driven notifications are unavailable. Reloads build and register the replacement daemon before swapping, retry failures with capped exponential backoff (2 s → 60 s), and tag discovery events with a browser generation so stale events cannot repopulate the peer list.
- **Inbound connection limits:** listener accept errors are logged with a short backoff instead of stopping the daemon, at most 16 inbound connections are handled concurrently, and handshake reads time out after 10 seconds.
- **Transfer safety:** incoming files reserve destinations across concurrent transfers, reject duplicate payload IDs, verify exact `BYTES` payload sizes, and remove `.part` files on drop. Outbound sends open each file once, announce its handle size, and verify the bytes actually sent.
- **Clipboard ordering:** per-target sequence numbers ensure a drained queued clipboard change cannot overwrite a newer local change that started while the previous transfer was finishing.

---

## Build from source

Requires stable Rust (MSVC toolchain) on Windows (MSRV `1.94`). `protoc` is vendored via `protoc-bin-vendored`.

```powershell
git clone https://github.com/Unknown-Geek/QuickDrop-Win.git
cd QuickDrop-Win
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
```

The optimized binary (`lto = true`, `strip = true`, embedded icon and version info) is written to `target\release\quickdrop-win.exe`.

To build the per-user Inno Setup installer locally (requires Inno Setup 6):

```powershell
iscc /DMyAppVersion=1.3.0 installer\quickdrop.iss
```

Tagging `v*` triggers `.github/workflows/release.yml`, which builds and attaches `QuickDrop-Setup.exe`, `quickdrop-win-portable.exe`, and their `.sha256` files automatically (marking `v0.*` and `-*` tags as pre-releases).

