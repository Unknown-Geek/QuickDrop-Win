# QuickDrop for Windows

<p align="center">
  <img src="assets/quickdrop.png" width="96" height="96" alt="QuickDrop for Windows icon" />
</p>

> **Unofficial Community Port:** QuickDrop for Windows is an unofficial community Windows port of [Leon Böttger's QuickDrop](https://github.com/leonboe1/QuickDrop) and [Grishka's NearDrop](https://github.com/grishka/NearDrop), licensed under **GPL-3.0-only**. It is **not affiliated with, endorsed by, or sponsored by** Leon Böttger, Grishka, or Google.

A lightweight, native Rust Windows daemon and system tray app that speaks Google's Quick Share protocol on the LAN — bringing **file/text/URL/Wi-Fi transfers, mirrored Android notifications, and two-way clipboard sync** to Windows.

---

## Status (`v0.1.x` pre-release)

| Feature | State | Notes |
| --- | --- | --- |
| mDNS discovery (`_FC9F5ED42C8A._tcp.local.`) | Working | Dual-stack IPv4/IPv6 listener, persistent `endpoint_id` & preferred port, graceful unregister |
| UKEY2 + `SecureMessage` encryption | Working | Verified live against Android QuickDrop & macOS QuickDrop |
| PIN-verified trust & auto-accept | Working | Persisted with DPAPI protection in `%APPDATA%\QuickDrop\trusted_devices.bin` |
| File transfers (inbound & outbound) | Working | Streams to `.part` temp files with filename sanitization, collision numbering, and atomic rename |
| Text, URL & Wi-Fi credential transfers | Working | Safe `http`/`https` check before opening URLs; Wi-Fi passwords copied without logging plaintext |
| QR pairing (`clipboard_sync` / `notification_sync`) | Working | Enabled by default with a native Win32 QR popup (one active session, 2-min timeout); terminal fallback with `--no-tray` / `--console` |
| Notification mirroring (Android → Windows) | Working | Native Windows toast via `QuickDrop.Windows` AppUserModelID + deduplication |
| Two-way clipboard sync (Android ↔ Windows) | Working | Loop-protected echo prevention + latest-value coalescing |
| Optional Mac relay (`relay_to_computers`) | Opt-in / Off by default | Experimental: forwards phone notifications & `REMOTE_COPY` clipboard to trusted `Computer` peers |
| Optional tablet mode (`advertise_as_tablet`) | Opt-in / Off by default | Experimental: lets unmodified macOS QuickDrop push clipboard updates to Windows |
| Windows system tray UI | Working | Background menu with **Pair New Device...**, native PIN consent & QR dialogs, peer send submenu, and settings toggles |

---

## Install

1. Download **`QuickDrop-Setup.exe`** (recommended per-user installer) or **`quickdrop-win-portable.exe`** (portable standalone binary) along with its `.sha256` file from the [Releases](https://github.com/Unknown-Geek/QuickDrop-Win/releases) page.
2. *(Recommended)* Verify the SHA-256 checksum in PowerShell:
   ```powershell
   Get-FileHash .\QuickDrop-Setup.exe -Algorithm SHA256
   Get-Content .\QuickDrop-Setup.exe.sha256
   ```
3. Run **`QuickDrop-Setup.exe`** (installs per-user to `%LOCALAPPDATA%\Programs\QuickDrop` with no admin prompt, creates the Start Menu shortcut with `AppUserModelID = QuickDrop.Windows`, and optionally adds Desktop / Start-with-Windows shortcuts). If using the portable **`quickdrop-win-portable.exe`**, move it to a permanent folder before launching it so the Start Menu shortcut it registers points to the final location.
4. Launch **QuickDrop** — it runs quietly in the Windows system tray with no console window and ensures a per-user Start Menu shortcut (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\QuickDrop.lnk`) exists so toast notifications display as **QuickDrop**.

### Windows Defender SmartScreen warning

Because `quickdrop-win.exe` is an **unsigned indie binary** (no paid code-signing certificate yet), Windows Defender SmartScreen will likely show *"Windows protected your PC"* on first launch. Click **More info → Run anyway** after verifying the SHA-256 checksum (or build it yourself from source).

### Windows Firewall prompt

On first run, Windows Defender Firewall will prompt for network access. Allow **`quickdrop-win.exe` on Private networks only** (do **not** enable Public networks). Quick Share uses UDP 5353 for mDNS discovery and a local TCP port (reused across restarts when available) for encrypted transfers.

---

## Tray menu overview

*(Live Windows taskbar capture will be added here in an upcoming update; right-clicking the QuickDrop droplet icon opens the menu below.)*

- **Status** — listening port & discovered peer count
- **Pair New Device...** — ensures pairing requests are enabled and shows instructions for triggering QR pairing from your phone (or trusting via a first file/text transfer)
- **Clipboard Sync** — pauses/resumes clipboard sync and persists to `settings.json`
- **Allow Pairing Requests** — on by default (`allow_pairing_requests: true`); toggle off on untrusted public networks
- **Advanced (Mac)**
  - **Relay Phone Sync to Mac** (`relay_to_computers`, **off by default**)
  - **Advertise as Tablet (restart required)** (`advertise_as_tablet`, **off by default**)
- **Send File...** — native Windows file picker for any discovered peer
- **Open Downloads Folder** — opens `%USERPROFILE%\Downloads\QuickDrop`
- **Quit**

*(Incoming untrusted file/text transfers pop up a native approval dialog showing the 4-digit PIN with **Accept & Trust**, **Accept Once**, and **Decline**. Incoming QR pairing requests pop up a crisp black-and-white QR window with the device name, requested permission, 4-digit PIN, and **Cancel** — capped at one active session with a 2-minute timeout.)*

> **Note for Mac users:** Android's QuickDrop app pairs with one computer at a time for notification and clipboard sync, and the official macOS QuickDrop app skips `DeviceType::Computer` targets when pushing clipboard updates. Both `relay_to_computers` and `advertise_as_tablet` stay **off by default** so shared Wi-Fi setups remain predictable; enable them only if you want Windows to bridge between your phone and Mac.

---

## CLI options (developer / headless use)

Release builds hide the console window, so run from a debug build (`cargo run -- ...`) or redirect output when using interactive terminal flows:

```powershell
# Headless terminal daemon with stdin [a]/[t]/[d] consent prompts and terminal QR fallback
cargo run -- --no-tray

# Disable inbound QR pairing requests for a single session
cargo run -- --no-pair

# Pair outbound with a peer that displays a QR code (e.g. macOS QuickDrop)
cargo run -- --pair-with "MACBOOK" --use-case clipboard_sync

# Send a file or plain text directly and exit
cargo run -- --send "C:\path\to\file.jpg" --to "Pixel"
cargo run -- --send-text "hello from windows" --to "Pixel"
```

---

## Data, settings, and logs

All user state lives under `%APPDATA%\QuickDrop\`:

| File | Purpose |
| --- | --- |
| `identity.bin` | DPAPI-protected P-256 device identity key |
| `trusted_devices.bin` | DPAPI-protected trusted peer certificates & grants |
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
  "relay_to_computers": false,
  "advertise_as_tablet": false,
  "download_dir": "C:\\Users\\<You>\\Downloads\\QuickDrop"
}
```

---

## Build from source

Requires stable Rust (MSVC toolchain) on Windows (MSRV `1.94`). `protoc` is vendored via `protoc-bin-vendored`.

```powershell
git clone https://github.com/Unknown-Geek/QuickDrop-Win.git
cd QuickDrop-Win
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

The optimized binary (`lto = true`, `strip = true`) is written to `target\release\quickdrop-win.exe`.

---

## License and credits

- **License:** [GPL-3.0-only](LICENSE)
- **Credits:**
  - [QuickDrop](https://github.com/leonboe1/QuickDrop) by Leon Böttger (protocol, pairing, notification mirroring, clipboard sync)
  - [NearDrop](https://github.com/grishka/NearDrop) by Grishka (original Nearby Share / Quick Share protocol work)
