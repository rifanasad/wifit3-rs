//! Typed gap seam for the Termux USB descriptor bridge on hosts without usbfs.
//!
//! The real bridge in `fd_bridge.rs` spawns `termux-usb` and forwards the granted
//! usbfs descriptor over `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`: both are
//! Linux/Android-only (macOS is Unix but has no usbfs and no `MSG_CMSG_CLOEXEC`;
//! Windows has neither Unix sockets nor usbfs). Plan §13.2 adds windows-x64 and
//! macOS universal2 to the release matrix, so the public entry points the binary
//! references stay available here and report a typed "unsupported" result instead
//! of silently succeeding (Phase 10 typed-gap seam pattern, batch 10.3). Linux
//! and Android keep the real implementation.

use std::path::{Path, PathBuf};

use crate::PlatformError;

/// Hidden CLI flag used for the same-binary callback mode.
pub const CALLBACK_FLAG: &str = "--termux-usb-callback";
/// Environment variable populated by `termux-usb -E` with the granted descriptor.
pub const CALLBACK_ENV: &str = "TERMUX_USB_FD";

/// Why the descriptor bridge is absent from this build.
const GAP_REASON: &str = "the Termux USB descriptor bridge needs Linux/Android usbfs and SCM_RIGHTS; unavailable on this host";

fn unsupported<T>() -> Result<T, PlatformError> {
    Err(PlatformError::Bridge(GAP_REASON.to_string()))
}

/// Path of the per-request handshake socket layout; never bound on this host.
pub fn handshake_socket_path() -> PathBuf {
    let base = std::env::var_os("PREFIX")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|value| !value.is_empty()))
        .unwrap_or_else(|| std::env::temp_dir().into_os_string());
    let mut path = PathBuf::from(base);
    path.push("tmp");
    path.push(format!("wifit3-usb-{}.sock", std::process::id()));
    path
}

/// Callback mode on a host without the bridge: typed unsupported error.
pub fn send_fd(_sock_path: &Path) -> Result<(), PlatformError> {
    unsupported()
}

/// Headless bridge self-test: unsupported where the bridge is not compiled.
pub fn bridge_self_test() -> Result<(), String> {
    Err(GAP_REASON.to_string())
}

/// Listener placeholder keeping the `unix` surface for non-Linux Unix hosts.
#[cfg(unix)]
pub struct HandshakeListener {
    path: PathBuf,
}

#[cfg(unix)]
impl HandshakeListener {
    /// Binding is unsupported on this host, so the value cannot be constructed.
    pub fn bind(_path: &Path) -> Result<Self, PlatformError> {
        unsupported()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepting a callback descriptor is unsupported on this host.
    pub fn accept_fd(
        &self,
        _is_child_exited: &mut dyn FnMut() -> bool,
        _timeout: std::time::Duration,
    ) -> Result<Option<wifit3_usb::GrantedFd>, PlatformError> {
        unsupported()
    }
}

/// Receiving an `SCM_RIGHTS` descriptor is unsupported on this host.
#[cfg(unix)]
pub fn receive_fd_from_stream(
    _stream: &std::os::unix::net::UnixStream,
) -> Result<Option<wifit3_usb::GrantedFd>, PlatformError> {
    unsupported()
}

/// Sending an `SCM_RIGHTS` descriptor is unsupported on this host.
#[cfg(unix)]
pub fn send_fd_raw(_sock_path: &Path, _fd: std::os::fd::RawFd) -> Result<(), PlatformError> {
    unsupported()
}

/// Requesting a granted descriptor is unsupported on this host.
#[cfg(unix)]
pub fn acquire_fd(
    _device: &str,
    _timeout: std::time::Duration,
) -> Result<Option<wifit3_usb::GrantedFd>, PlatformError> {
    unsupported()
}
