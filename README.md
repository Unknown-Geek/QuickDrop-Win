# QuickDrop for Windows

A Windows daemon that speaks Google's Quick Share protocol on the LAN, mirrors
phone notifications as native Windows toasts, and keeps the clipboard in sync
with macOS and Android devices running [QuickDrop](https://github.com/leonboe1/QuickDrop).

This repository is the **OS-layer scaffold**: mDNS discovery, TCP framing,
clipboard watching with echo prevention, and toast notifications all work. The
UKEY2 handshake and QuickDrop's custom packet types (notification sync from
v3.0, automatic clipboard sync from v4.0) are stubbed in `src/protocol.rs` and
are meant to be ported from a local clone of `leonboe1/QuickDrop`.

## Status

| Piece | State |
| --- | --- |
| mDNS advertise + browse (`_FC9F5ED42C8A._tcp.local.`) | working, placeholder `EndpointInfo` |
| TCP listener with length-prefixed frames | working, capped at 16 MiB per frame |
| Clipboard watcher + echo prevention | working |
| Windows toast notifications | working |
| UKEY2 handshake / `OfflineFrame` protobufs | TODO |
| QuickDrop notification sync (v3.0) | TODO |
| QuickDrop clipboard sync (v4.0) | TODO |
| File transfer | TODO |

## Build and run

Requires a recent stable Rust toolchain (MSVC target) on Windows. Tested with
Rust 1.94.1 and 1.100.1.

```powershell
cargo run
```

Verbose protocol logging:

```powershell
$env:RUST_LOG = "quickdrop_win=trace,info"
cargo run
```

Run the tests:

```powershell
cargo test
```

## Wiring up the real protocol

Clone the macOS implementation next to this repository so an AI coding agent
(OpenCode, Antigravity, etc.) can read both codebases at once:

```powershell
git clone https://github.com/leonboe1/QuickDrop.git ..\QuickDrop
```

Then work through the TODOs in `src/protocol.rs`:

1. **Discovery** — implement the exact base64 `EndpointInfo` encoding for the
   mDNS `n` TXT record (`src/mdns.rs`, `ENDPOINT_INFO_B64` in `src/main.rs`).
2. **Handshake** — port the UKEY2 handshake, `OfflineFrame` protobufs, and
   trusted-device auto-accept logic using `prost`.
3. **Payloads** — map QuickDrop v3.0 notification and v4.0 clipboard packets to
   `IncomingEvent::Notification` and `IncomingEvent::ClipboardText`.

## Firewall

Allow `quickdrop-win.exe` through Windows Defender Firewall on **Private
networks only**. mDNS uses UDP 5353; the daemon binds an ephemeral TCP port and
advertises it over mDNS, so the whole executable needs the exception rather than
a fixed port.

## Safety precautions while porting

- **Log first, act later.** The daemon already logs decoded clipboard text and
  notifications before acting. Keep it that way until packets are verified.
- **No auto-start yet.** Run from a terminal until the protocol work is stable;
  a tray icon and startup task can come later.
- **Private networks only.** Never expose the firewall rule to public networks.

## Alternative approach

If porting UKEY2 and file transfer from scratch is not desirable, consider
forking [`DRlFTER/tidedrop`](https://github.com/DRlFTER/tidedrop) (GPL-3.0,
Rust, Windows 11 Quick Share client) and adding QuickDrop's clipboard and
notification handlers on top of it.

## License

GPL-3.0-only. QuickDrop and Quick Share protocol implementations are GPL-3.0;
this scaffold is released under the same terms to keep the combined work
compatible.
