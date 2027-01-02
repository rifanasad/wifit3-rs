//! Host detection and the Termux:API `termux-usb` bridge.
//!
//! Mirrors `wifit3.host.is_termux` plus the baseline `wifit3.device.termux_usb`
//! listing, permission handshake, watcher/backoff manager and multi-context
//! enumeration. Termux:API is an OS-provided helper that cannot be embedded in the
//! binary, so it is invoked as an external process with a bounded timeout.

mod generated_windows;
pub mod setup;

pub mod clipboard;
pub mod device;

// The Termux descriptor bridge is Linux/Android-only: usbfs, `SCM_RIGHTS` and
// `MSG_CMSG_CLOEXEC` do not exist on macOS or Windows (plan §13.2 matrix). Other
// hosts compile the typed gap seam instead (Phase 10 typed-gap pattern).
#[cfg(any(target_os = "linux", target_os = "android"))]
mod fd_bridge;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[path = "fd_bridge_gap.rs"]
mod fd_bridge;
#[cfg(unix)]
mod termux_usb;

pub use generated_windows::*;
pub use setup::base::setup_for_platform;

pub use fd_bridge::{
    CALLBACK_ENV, CALLBACK_FLAG, bridge_self_test, handshake_socket_path, send_fd,
};
#[cfg(unix)]
pub use fd_bridge::{HandshakeListener, acquire_fd, receive_fd_from_stream, send_fd_raw};
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
pub use termux_usb::TermuxOps;
#[cfg(unix)]
pub use termux_usb::{
    ACQUIRE_BACKOFF, ACQUIRE_BACKOFF_MAX, ACQUIRE_TIMEOUT, BridgeOps, LIST_FAILURE_INTERVAL,
    LIST_INTERVAL, TermuxManager, WatcherHandle, spawn_watcher,
};

#[cfg(all(test, unix))]
pub(crate) mod tests_support {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    pub fn temp_dir(label: &str) -> PathBuf {
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!("wifit3-platform-{}-{label}-{sequence}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create test temp dir");
        path
    }
}

use std::ffi::OsString;
use std::fmt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub const TERMUX_USB_BINARY: &str = "termux-usb";
pub const LIST_USB_TIMEOUT: Duration = Duration::from_secs(5);
pub const TERMUX_PREFIX_SUFFIX: &str = "/com.termux/files/usr";

/// Failure modes of the platform helpers.
#[derive(Debug)]
pub enum PlatformError {
    Spawn(std::io::Error),
    Timeout(Duration),
    Exit { code: Option<i32>, stderr: String },
    Parse(String),
    Bridge(String),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::Spawn(err) => write!(f, "could not run {TERMUX_USB_BINARY}: {err}"),
            PlatformError::Timeout(limit) => {
                write!(f, "{TERMUX_USB_BINARY} timed out after {}s", limit.as_secs())
            }
            PlatformError::Exit { code, stderr } => {
                let code = code.map_or_else(|| "signal".to_string(), |c| c.to_string());
                write!(f, "{TERMUX_USB_BINARY} exited with status {code}: {stderr}")
            }
            PlatformError::Parse(msg) => write!(f, "invalid {TERMUX_USB_BINARY} output: {msg}"),
            PlatformError::Bridge(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for PlatformError {}

/// Captured result of a bounded external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

fn run_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandOutput, PlatformError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(PlatformError::Spawn)?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PlatformError::Timeout(timeout));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PlatformError::Spawn(err));
            }
        }
    }
    let output = child.wait_with_output().map_err(PlatformError::Spawn)?;
    Ok(CommandOutput {
        status_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// True inside Termux on Android, mirroring `wifit3.host.is_termux`.
pub fn is_termux() -> bool {
    is_termux_env(|key| std::env::var_os(key))
}

/// Testable core of [`is_termux`] with an injected environment lookup.
pub fn is_termux_env<F>(get: F) -> bool
where
    F: Fn(&str) -> Option<OsString>,
{
    if cfg!(target_os = "android") {
        return true;
    }
    if get("TERMUX_VERSION").is_some_and(|value| !value.is_empty()) {
        return true;
    }
    match get("PREFIX") {
        Some(value) => value.to_string_lossy().ends_with(TERMUX_PREFIX_SUFFIX),
        None => false,
    }
}

fn parse_err<T>(msg: &str) -> Result<T, PlatformError> {
    Err(PlatformError::Parse(msg.to_string()))
}

struct JsonStringArray<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonStringArray<'a> {
    fn new(text: &'a str) -> Self {
        Self { bytes: text.as_bytes(), pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.bytes.get(self.pos).copied() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse(mut self) -> Result<Vec<String>, PlatformError> {
        self.skip_ws();
        if self.bytes.get(self.pos).copied() != Some(b'[') {
            return parse_err("expected JSON array");
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(b']') {
            self.pos += 1;
            return self.finish(items);
        }
        loop {
            self.skip_ws();
            items.push(self.parse_string()?);
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return self.finish(items);
                }
                _ => return parse_err("malformed JSON array"),
            }
        }
    }

    fn finish(mut self, items: Vec<String>) -> Result<Vec<String>, PlatformError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return parse_err("trailing data after JSON array");
        }
        Ok(items)
    }

    fn parse_string(&mut self) -> Result<String, PlatformError> {
        if self.bytes.get(self.pos).copied() != Some(b'"') {
            return parse_err("expected JSON string");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.bytes.get(self.pos).copied() else {
                    return parse_err("unterminated escape");
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return parse_err("unsupported escape"),
                }
                continue;
            }
            let rest = std::str::from_utf8(&self.bytes[self.pos..]);
            let Ok(rest) = rest else {
                return parse_err("invalid UTF-8 in string");
            };
            let Some(ch) = rest.chars().next() else {
                return parse_err("unterminated string");
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        parse_err("unterminated JSON string")
    }
}

/// Parse the JSON array of usbfs paths printed by `termux-usb -l`.
pub fn parse_termux_usb_list(stdout: &str) -> Result<Vec<String>, PlatformError> {
    JsonStringArray::new(stdout).parse()
}

/// List the usbfs paths Android currently exposes through `termux-usb -l`.
///
/// Runs the Termux:API helper with a five-second timeout; returns an error when the
/// helper is missing, exits non-zero, times out or prints malformed output.
pub fn termux_usb_list() -> Result<Vec<String>, PlatformError> {
    let output = run_with_timeout(TERMUX_USB_BINARY, &["-l"], LIST_USB_TIMEOUT)?;
    if output.status_code != Some(0) {
        return Err(PlatformError::Exit {
            code: output.status_code,
            stderr: output.stderr.trim().to_string(),
        });
    }
    parse_termux_usb_list(&output.stdout)
}

/// The bundled WinUSB helper (`wdi-simple.exe`) for the current Windows architecture.
///
/// Returns `None` on non-Windows targets, where the binaries are not embedded.
pub fn windows_helper() -> Option<&'static wifit3_types::EmbeddedAsset> {
    if !cfg!(target_os = "windows") {
        return None;
    }
    let wanted = if cfg!(target_arch = "aarch64") {
        "helper:win-arm64/wdi-simple.exe"
    } else {
        "helper:win-x64/wdi-simple.exe"
    };
    WINDOWS_HELPERS.iter().find(|asset| asset.id == wanted)
}

/// Structural verification of the platform helpers.
pub fn self_check() -> Result<(), String> {
    if cfg!(target_os = "windows") {
        if WINDOWS_HELPERS.len() != 2 {
            return Err("Windows helper binaries are missing".to_string());
        }
        for asset in WINDOWS_HELPERS {
            if asset.bytes.len() != asset.size || asset.sha256.len() != 64 {
                return Err(format!("Windows helper {} metadata mismatch", asset.id));
            }
        }
    } else if !WINDOWS_HELPERS.is_empty() {
        return Err("Windows helpers must not be embedded on non-Windows targets".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |key| {
            let found = pairs.iter().find(|(k, _)| *k == key);
            found.map(|(_, v)| OsString::from(*v))
        }
    }

    #[test]
    fn termux_detection_matches_host_py() {
        let android = cfg!(target_os = "android");
        let empty: [(&str, &str); 0] = [];
        assert_eq!(is_termux_env(env(&empty)), android);
        let version = [("TERMUX_VERSION", "0.118.3")];
        assert!(is_termux_env(env(&version)));
        let empty_version = [("TERMUX_VERSION", "")];
        assert_eq!(is_termux_env(env(&empty_version)), android);
        let prefix = [("PREFIX", "/data/data/com.termux/files/usr")];
        assert!(is_termux_env(env(&prefix)));
        let other_prefix = [("PREFIX", "/usr")];
        assert_eq!(is_termux_env(env(&other_prefix)), android);
    }

    #[test]
    fn termux_usb_list_output_parses() {
        let sample = "[\"/dev/bus/usb/001/002\", \"/dev/bus/usb/001/003\"]\n";
        let paths = parse_termux_usb_list(sample).expect("valid list");
        assert_eq!(paths, vec!["/dev/bus/usb/001/002", "/dev/bus/usb/001/003"]);
        assert!(parse_termux_usb_list("[]").expect("empty").is_empty());
        let escaped = parse_termux_usb_list("[ \"\\/dev\\/bus\\/usb\\/001\\/004\" ]");
        assert_eq!(escaped.expect("escaped"), vec!["/dev/bus/usb/001/004"]);
        assert!(parse_termux_usb_list("").is_err());
        assert!(parse_termux_usb_list("{}").is_err());
        assert!(parse_termux_usb_list("[1]").is_err());
        assert!(parse_termux_usb_list("[] trailing").is_err());
        assert!(parse_termux_usb_list("[\"unterminated").is_err());
    }

    #[test]
    fn platform_self_check_and_windows_helpers() {
        assert!(self_check().is_ok());
        if !cfg!(target_os = "windows") {
            assert!(WINDOWS_HELPERS.is_empty());
            assert!(windows_helper().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_runner_captures_output_and_times_out() {
        let out = run_with_timeout("sh", &["-c", "printf hi"], Duration::from_secs(2));
        let out = out.expect("sh output");
        assert_eq!(out.status_code, Some(0));
        assert_eq!(out.stdout, "hi");
        let timeout = run_with_timeout("sleep", &["5"], Duration::from_millis(50));
        assert!(matches!(timeout, Err(PlatformError::Timeout(_))));
        let missing = run_with_timeout("wifit3-no-such-binary", &[], Duration::from_secs(1));
        assert!(matches!(missing, Err(PlatformError::Spawn(_))));
    }
}
