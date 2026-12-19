# QuickDrop for Windows

<p align="center">
  <img src="assets/quickdrop.png" width="96" height="96" alt="QuickDrop for Windows icon" />
</p>

> **Unofficial Community Port:** QuickDrop for Windows is an unofficial community Windows port of [Leon Böttger's QuickDrop](https://github.com/leonboe1/QuickDrop) and [Grishka's NearDrop](https://github.com/grishka/NearDrop), licensed under **GPL-3.0-only**. It is **not affiliated with, endorsed by, or sponsored by** Leon Böttger, Grishka, or Google.

Send **files, text, links, and Wi-Fi passwords** between Android and Windows over local Wi-Fi — plus **mirrored Android notifications** and **two-way clipboard sync**. Runs quietly in the Windows system tray with no console window and no cloud relay.

---

## Requirements

- **Windows 10 / 11** (64-bit) on the same Wi-Fi network as your phone.
- **On your Android phone:** Install **[QuickDrop for Android](https://play.google.com/store/apps/details?id=com.leonboettger.quickdrop)** from Google Play.
  - *Note:* Google's built-in Quick Share works for basic file/link transfers, but **notification mirroring and two-way clipboard sync require the QuickDrop Android app**.

---

## Install on Windows

1. Go to the [Releases](https://github.com/Unknown-Geek/QuickDrop-Win/releases) page and download:
   - **`QuickDrop-Setup.exe`** *(recommended per-user installer — no admin required)*, **or**
   - **`quickdrop-win-portable.exe`** *(standalone portable binary — move it to a permanent folder before launching)*
2. Run the app. It starts in the Windows system tray (look near the clock for the blue droplet icon) and registers a per-user Start Menu shortcut so notifications show as **QuickDrop**.

### First-launch Windows prompts

- **Windows Defender SmartScreen:** Because this is an unsigned indie binary, Windows may show *"Windows protected your PC"*. Click **More info → Run anyway** (optional SHA-256 verification steps are in [TECHNICAL.md](TECHNICAL.md)).
- **Windows Defender Firewall:** Allow **`quickdrop-win.exe` on Private networks only** (do **not** enable Public networks).

---

## Pair your phone

1. Make sure your Android phone and Windows PC are on the **same Wi-Fi network**, with **QuickDrop for Windows** running in the tray.
2. Open **QuickDrop for Android**, tap your PC's name, and start **Notification Sync** or **Clipboard Sync** pairing.
3. A scannable **QR code window** pops up automatically on Windows (one active session at a time, 2-minute timeout). Scan it with your phone to complete pairing.
4. *(For simple file/text transfers)* You can also send a file or text from your phone first and click **Accept & Trust** after checking the 4-digit PIN.

### Tray menu

Right-click the QuickDrop droplet icon in the system tray to access:
- **Status** — listening port & discovered peer count
- **Clipboard Sync** — pause or resume two-way clipboard sync
- **Allow Pairing Requests** — on by default; turn off on shared/public Wi-Fi to block incoming QR popups
- **Send File...** — send a file to any nearby peer using the Windows file picker
- **Open Downloads Folder** — opens `%USERPROFILE%\Downloads\QuickDrop`
- **Quit**

---

## Technical documentation

Protocol status, CLI flags, `settings.json` options, log/data paths, SHA-256 verification, and build-from-source instructions live in **[TECHNICAL.md](TECHNICAL.md)**.

## License and credits

- **License:** [GPL-3.0-only](LICENSE)
- **Credits:**
  - [QuickDrop](https://github.com/leonboe1/QuickDrop) by Leon Böttger (protocol, pairing, notification mirroring, clipboard sync)
  - [NearDrop](https://github.com/grishka/NearDrop) by Grishka (original Nearby Share / Quick Share protocol work)
