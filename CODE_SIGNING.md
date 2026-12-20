# Code Signing Policy & Privacy Policy

## Status

**Pending SignPath Foundation approval.** Current releases (including `v1.3.0`) are **unsigned**.

Once approved into the SignPath Foundation open-source program, this policy will activate with the required attribution:

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## What is signed

Once code signing is active, only official release artifacts built cleanly from this repository on GitHub Actions (`.github/workflows/release.yml`) from tagged releases (`v*`) will be submitted for signing:

- `quickdrop-win.exe` (installed by `QuickDrop-Setup.exe`)
- `quickdrop-win-portable.exe` (portable release binary)
- `QuickDrop-Setup.exe` (Inno Setup 6 per-user installer)

Binaries built locally on developer machines are **never** signed.

## Team roles

All members in these roles are required to use multi-factor authentication (MFA) on both GitHub and SignPath:

- **Committers and reviewers:** [@Unknown-Geek](https://github.com/Unknown-Geek)
- **Approvers:** [@Unknown-Geek](https://github.com/Unknown-Geek)

All signing requests are reviewed and explicitly approved by an approver before a certificate signature is issued.

## Privacy Policy

QuickDrop for Windows is a **local-network-only** application with **no cloud services, no telemetry, no analytics, and no automatic update checks**:

- **Local network discovery:** Advertises and browses the Nearby Share / Quick Share mDNS service (`_FC9F5ED42C8A._tcp.local.`) on your local network using your PC's hostname and a persistent 4-character endpoint ID.
- **Direct peer-to-peer transfers:** Files, text, links, Wi-Fi credentials, mirrored notifications, and clipboard updates are sent directly between your PC and peers on your local network over TCP, encrypted with UKEY2 + `SecureMessage`. No data passes through external servers.
- **No plaintext Wi-Fi passwords in logs:** Incoming Wi-Fi credentials are never written to log files.
- **Local storage only:** Device keys, trusted device certificates, settings, and logs live solely under `%APPDATA%\QuickDrop\` (with `identity.bin` and `trusted_devices.bin` protected by Windows DPAPI). Received files are saved under `%USERPROFILE%\Downloads\QuickDrop\` (or your configured `download_dir`).
- **No automatic remote calls:** QuickDrop makes no background or automatic outbound HTTP/HTTPS requests. The only outbound HTTPS call is the user-initiated **Check for Updates...** tray action, which sends a `GET` request via Win32 WinHTTP to `https://api.github.com/repos/Unknown-Geek/QuickDrop-Win/releases/latest` (with a `QuickDrop-Win/<version>` User-Agent) and never downloads or executes files automatically. External URLs open in your default browser only if you confirm an update prompt or accept a URL transfer from a peer.

## Verifying downloads

- **Before SignPath signing is enabled:** Compare the downloaded file against its attached `.sha256` checksum on the release page (see [TECHNICAL.md](TECHNICAL.md#verify-downloads-sha-256)).
- **Once SignPath signing is enabled:** Right-click the `.exe` → **Properties** → **Digital Signatures** and verify the signer is **SignPath Foundation**, or run `Get-AuthenticodeSignature .\QuickDrop-Setup.exe` in PowerShell.
