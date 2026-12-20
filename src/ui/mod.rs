//! Native DPI-aware Win32 dialogs and GDI helpers.

mod consent;
pub mod dpi;
mod peer_picker;
mod qr;

pub use consent::{show_consent_dialog, ConsentDialogRequest};
pub use dpi::scale_dpi;
#[cfg(windows)]
pub(crate) use dpi::wide;
pub use peer_picker::{confirm_forget_device_dialog, show_message_dialog, show_peer_picker_dialog};
pub use qr::{
    compute_qr_layout, show_qr_window, QrLayout, QrPopupRequest, QrWindowHandle, QR_QUIET_MODULES,
};
