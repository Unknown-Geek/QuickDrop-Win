#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! QuickDrop for Windows — async daemon and native system tray UI.

fn main() -> anyhow::Result<()> {
    quickdrop_win::cli::run()
}
