# QuickDrop for Windows

<p align="center">
  <img src="assets/quickdrop.png" width="88" height="88" alt="QuickDrop for Windows icon" />
</p>

An unofficial community Windows client inspired by [QuickDrop](https://github.com/leonboe1/QuickDrop) and [NearDrop](https://github.com/grishka/NearDrop) — **not affiliated with Leon Böttger, Grishka, or Google** — for sending files, text, links, and Wi-Fi passwords over local Wi-Fi with mirrored Android notifications and two-way clipboard sync. Please file Windows issues [here](https://github.com/Unknown-Geek/QuickDrop-Win/issues), not on Leon's repo.

## Downloads

- **QuickDrop for Windows:** [Download from GitHub Releases](https://github.com/Unknown-Geek/QuickDrop-Win/releases) (`QuickDrop-Setup.exe` installer or `quickdrop-win-portable.exe`)
- **QuickDrop for Android:** [Download on Google Play](https://play.google.com/store/apps/details?id=com.leonboettger.quickdrop) *(required for notification mirroring and clipboard sync; Google's built-in Quick Share only covers basic transfers)*

## Quick Start

1. Install and launch QuickDrop on Windows. Allow **`quickdrop-win.exe` on Private networks only** when Windows Firewall prompts.
   - *Seeing **"Windows protected your PC"**?* This build is unsigned, so SmartScreen flags it as unrecognized — click **More info**, then **Run anyway** *(you can verify the `.sha256` checksum first; see [TECHNICAL.md](TECHNICAL.md#verify-downloads-sha-256))*.
2. Keep your phone and PC on the same Wi-Fi network, open **QuickDrop for Android**, tap your PC, and start **Notification Sync** or **Clipboard Sync** pairing.
3. Scan the QR code that pops up on Windows *(or send a file/text first and click **Accept & Trust** after checking the 4-digit PIN)*.

Technical details, CLI flags, `settings.json`, SHA-256 verification, and build instructions are in **[TECHNICAL.md](TECHNICAL.md)**. See **[CODE_SIGNING.md](CODE_SIGNING.md)** for our code signing policy (SignPath Foundation application pending) and privacy policy.

## License & Disclaimer

Licensed under [GPL-3.0-only](LICENSE). This is an unofficial community Windows port of Leon Böttger's [QuickDrop](https://github.com/leonboe1/QuickDrop) and Grishka's [NearDrop](https://github.com/grishka/NearDrop), with no affiliation to them or Google.

Nearby Share and Quick Share are trademarks of Google LLC and Samsung Electronics.
