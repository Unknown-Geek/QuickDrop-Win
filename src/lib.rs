//! QuickDrop for Windows library crate.
//!
//! Exposes the daemon, CLI, protocol, transport, discovery, pairing, transfer,
//! and platform-integration modules for both the `quickdrop-win` binary and
//! top-level integration tests under `tests/`.

pub mod app;
pub mod cli;
pub mod clipboard;
pub mod clipboard_sync;
pub mod connection;
pub mod crypto;
pub mod endpoint_info;
pub mod error;
pub mod frame;
pub mod identity;
pub mod mdns;
pub mod model;
pub mod notify;
pub mod pairing;
pub mod proto;
pub mod protocol;
pub mod secure_message;
pub mod send_ipc;
pub mod settings;
pub mod shortcut;
pub mod single_instance;
pub mod storage;
pub mod transfer;
pub mod tray;
pub mod trust;
pub mod ui;
pub mod ukey2;
pub mod updater;
