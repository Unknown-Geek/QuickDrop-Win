# QuickDrop for Windows

<p align="center">
  <img src="assets/quickdrop.png" width="88" height="88" alt="QuickDrop for Windows icon" />
</p>

An unofficial community Windows client inspired by [QuickDrop](https://github.com/leonboe1/QuickDrop) and [NearDrop](https://github.com/grishka/NearDrop) — **not affiliated with Leon Böttger, Grishka, or Google** — bringing **Quick Share–compatible file sharing**, **mirrored Android notifications**, and **two-way clipboard sync** to Windows 10/11 in a tiny native **Rust** binary (no Electron). Please file Windows issues [here](https://github.com/Unknown-Geek/QuickDrop-Win/issues), not on Leon's repo.

<!-- Demo GIF placeholder: drop a 15-20s recording of a mirrored notification + two-way clipboard sync at assets/demo.gif and uncomment below.
<p align="center">
  <img src="assets/demo.gif" width="760" alt="QuickDrop for Windows demo: mirrored Android notification and two-way clipboard sync" />
</p>
-->

## QuickDrop for Windows vs. Google Quick Share for Windows

| Feature | QuickDrop for Windows | Google Quick Share for Windows |
| --- | :---: | :---: |
| File, text & link transfers over Wi-Fi | ✅ | ✅ |
| Two-way clipboard sync *(with QuickDrop app)* | ✅ | ❌ |
| Mirrored Android notifications *(with QuickDrop app)* | ✅ | ❌ |
| Works with macOS / iOS / Android QuickDrop | ✅ *(files, clipboard & notifications)* | ⚠️ *(files/links only; no sync pairing)* |
| Explorer cascading right-click send (single & multi-file) | ✅ *(up to 100 files)* | ✅ |
| Native Rust (~5 MB binary, no Electron) | ✅ | ❌ |
| Portable `.exe` (no installer or admin required) | ✅ | ❌ |
| Open source | ✅ (`GPL-3.0`) | ❌ |
| Bluetooth LE / Wi-Fi Direct discovery (no shared router) | ❌ *(LAN mDNS only)* | ✅ |

## Downloads

- **QuickDrop for Windows:** [Download from GitHub Releases](https://github.com/Unknown-Geek/QuickDrop-Win/releases) (`QuickDrop-Setup.exe` installer or `quickdrop-win-portable.exe`)
- **QuickDrop for Android:** [Download on Google Play](https://play.google.com/store/apps/details?id=com.leonboettger.quickdrop) *(required for notification mirroring and clipboard sync; Google's built-in Quick Share only covers basic transfers)*

## Quick Start

1. Install and launch QuickDrop on Windows. Allow **`quickdrop-win.exe` on Private networks only** when Windows Firewall prompts *(do not enable Public networks)*.
   - *Seeing **"Windows protected your PC"**?* Releases are currently unsigned, so Windows Defender SmartScreen flags them as unrecognized — click **More info**, then **Run anyway** *(you can verify the `.sha256` checksum first; see [TECHNICAL.md](TECHNICAL.md#verify-downloads-sha-256))*.
   - QuickDrop runs as a **single instance** in the system tray — launching it a second time shows a notice instead of opening duplicate icons.
2. Keep your phone and PC on the same Wi-Fi network, open **QuickDrop for Android**, tap your PC, and start **Notification Sync** or **Clipboard Sync** pairing.
3. Scan the QR code that pops up on Windows *(or send a file/text first and click **Accept & Trust** after checking the 4-digit PIN)*.

## Everyday Use

- **Send from File Explorer:** While QuickDrop is running, select one or more files (up to 100), right-click (**Show more options → Send with QuickDrop** on Windows 11), and hover to pick your target device directly. All selected files batch into a single transfer; quitting QuickDrop removes the menu entry automatically.
- **Trusted Devices:** Right-click the tray icon → **Trusted Devices** to view each paired device's active grants or click **Forget Device** to remove it with a confirmation prompt.
- **Check for Updates:** Right-click the tray icon → **Check for Updates...** to check GitHub Releases manually. QuickDrop never checks automatically and never downloads or runs installers on its own.
- **Hotspots & discovery tip:** Windows defaults new hotspots to **Public**, which blocks mDNS discovery — switch the Wi-Fi profile to **Private**. Because standard LAN mDNS doesn't always cross a phone's own hotspot AP, use a shared router or turn on **Windows Mobile Hotspot** instead.

Technical details, CLI flags, `settings.json`, SHA-256 verification, and build instructions are in **[TECHNICAL.md](TECHNICAL.md)**. See **[CODE_SIGNING.md](CODE_SIGNING.md)** for our code signing policy (SignPath Foundation application pending) and privacy policy.

## License & Disclaimer

Licensed under [GPL-3.0-only](LICENSE). This is an unofficial community Windows port of Leon Böttger's [QuickDrop](https://github.com/leonboe1/QuickDrop) and Grishka's [NearDrop](https://github.com/grishka/NearDrop), with no affiliation to them or Google.

Nearby Share and Quick Share are trademarks of Google LLC and Samsung Electronics.
