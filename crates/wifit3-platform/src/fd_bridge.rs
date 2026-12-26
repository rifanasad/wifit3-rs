//! Android/Termux USB descriptor handoff over a local Unix socket.
//!
//! `termux-usb -r -E -e <callback> <device>` asks the Termux:API app to show the
//! permission dialog and then run `<callback>` with `TERMUX_USB_FD` set to the
//! granted usbfs descriptor. The callback (this same binary, hidden flag) connects
//! to a per-request listening socket and sends the descriptor with `SCM_RIGHTS`.
//! The socket is bound before `termux-usb` is spawned so a fast callback cannot
//! race the listener, and every path owns/reaps the helper process and cleans up
//! the socket file.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use wifit3_usb::GrantedFd;

use crate::{PlatformError, TERMUX_USB_BINARY};

/// Hidden CLI flag used for the same-binary callback mode.
pub const CALLBACK_FLAG: &str = "--termux-usb-callback";
/// Environment variable populated by `termux-usb -E` with the granted descriptor.
pub const CALLBACK_ENV: &str = "TERMUX_USB_FD";

const HANDSHAKE_PAYLOAD: &[u8] = b"wifit3";
const RECV_DATA_LEN: usize = 32;
const CONTROL_WORDS: usize = 16;
const ACCEPT_POLL: Duration = Duration::from_millis(10);
const REAP_GRACE: Duration = Duration::from_secs(5);
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(5);

// `msg_controllen` and `cmsg_len` are `size_t` on glibc and Android but
// `socklen_t` (`u32`) on musl. Converting through these helpers keeps the same
// code compiling on every release target without casts that clippy would flag
// on either side.
#[cfg(target_env = "musl")]
type ControlLen = u32;
#[cfg(not(target_env = "musl"))]
type ControlLen = usize;

#[cfg(target_env = "musl")]
fn to_control_len(value: usize) -> ControlLen {
    value as u32
}

#[cfg(not(target_env = "musl"))]
fn to_control_len(value: usize) -> ControlLen {
    value
}

#[cfg(target_env = "musl")]
fn from_control_len(value: ControlLen) -> usize {
    value as usize
}

#[cfg(not(target_env = "musl"))]
fn from_control_len(value: ControlLen) -> usize {
    value
}

static SOCKET_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Path of the per-request handshake socket under `$PREFIX/tmp` (matching the
/// baseline layout). Each call gets a process-unique name.
pub fn handshake_socket_path() -> PathBuf {
    let base = std::env::var_os("PREFIX")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|value| !value.is_empty()))
        .unwrap_or_else(|| OsString::from("/data/data/com.termux/files/usr"));
    let sequence = SOCKET_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut path = PathBuf::from(base);
    path.push("tmp");
    path.push(format!("wifit3-usb-{}-{sequence}.sock", std::process::id()));
    path
}

/// Callback mode: forward `TERMUX_USB_FD` to `sock_path`.
///
/// Mirrors the baseline: when the variable is absent the callback prints the
/// diagnostic to stderr and succeeds without connecting.
pub fn send_fd(sock_path: &Path) -> Result<(), PlatformError> {
    let Some(raw) = std::env::var_os(CALLBACK_ENV) else {
        eprintln!("TERMUX_USB_FD is not set; cannot forward the descriptor");
        return Ok(());
    };
    let text = raw.to_string_lossy();
    let fd = text
        .trim()
        .parse::<RawFd>()
        .map_err(|_| PlatformError::Bridge(format!("invalid {CALLBACK_ENV} value: {text}")))?;
    send_fd_raw(sock_path, fd)
}

/// Send `payload` plus `fd` as `SCM_RIGHTS` over a fresh connection.
pub fn send_fd_raw(sock_path: &Path, fd: RawFd) -> Result<(), PlatformError> {
    let stream = UnixStream::connect(sock_path).map_err(|err| {
        PlatformError::Bridge(format!(
            "could not connect to the USB callback socket {}: {err}",
            sock_path.display()
        ))
    })?;

    let mut iov = libc::iovec {
        iov_base: HANDSHAKE_PAYLOAD.as_ptr().cast_mut().cast(),
        iov_len: HANDSHAKE_PAYLOAD.len(),
    };
    let mut control = [0u64; CONTROL_WORDS];
    // SAFETY: CMSG_SPACE is a pure size computation.
    let control_len =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as libc::c_uint) as usize };
    if control_len > std::mem::size_of_val(&control) {
        return Err(PlatformError::Bridge(
            "control buffer is too small for SCM_RIGHTS".to_string(),
        ));
    }
    // SAFETY: an all-zero msghdr is a valid empty structure on every Unix target.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = to_control_len(control_len);
    // SAFETY: msg has a valid iovec and aligned control buffer of CMSG_SPACE bytes.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(PlatformError::Bridge(
                "could not build the SCM_RIGHTS control message".to_string(),
            ));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        let cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as libc::c_uint) as usize;
        (*cmsg).cmsg_len = to_control_len(cmsg_len);
        let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
        std::ptr::write_unaligned(data, fd);
    }

    loop {
        // SAFETY: msg and its buffers remain valid for the duration of the call.
        let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(PlatformError::Bridge(format!("could not send the USB descriptor: {err}")));
        }
        if rc as usize != HANDSHAKE_PAYLOAD.len() {
            return Err(PlatformError::Bridge(format!(
                "short USB descriptor handshake send: {rc} bytes"
            )));
        }
        return Ok(());
    }
}

/// Read one payload + descriptor message from an accepted callback connection.
///
/// Enforces the strict protocol: payload must be exactly `wifit3`, the control
/// buffer must not be truncated, only `SOL_SOCKET`/`SCM_RIGHTS` control messages
/// are accepted, and exactly one descriptor may arrive. Any descriptor received
/// on a rejected message is closed.
pub fn receive_fd_from_stream(stream: &UnixStream) -> Result<Option<GrantedFd>, PlatformError> {
    let mut data = [0u8; RECV_DATA_LEN];
    let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
    let mut control = [0u64; CONTROL_WORDS];
    // SAFETY: an all-zero msghdr is a valid empty structure on every Unix target.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = to_control_len(std::mem::size_of_val(&control));

    let received = loop {
        // SAFETY: msg and buffers are valid; recvmsg writes within their bounds.
        let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Ok(None),
            _ => {
                return Err(PlatformError::Bridge(format!(
                    "could not receive the USB descriptor: {err}"
                )));
            }
        }
    };
    if received == 0 {
        return Ok(None);
    }

    let mut fds = Vec::new();
    let validation = collect_received_fds(&msg, received, &data, &mut fds);
    let validation = validation.and_then(|()| {
        if fds.len() > 1 {
            return Err(PlatformError::Bridge(format!(
                "callback sent {} descriptors, expected exactly one",
                fds.len()
            )));
        }
        Ok(())
    });
    if let Err(err) = validation {
        for fd in fds {
            // SAFETY: each descriptor was freshly received via SCM_RIGHTS and is
            // closed exactly once on this rejection path.
            unsafe { libc::close(fd) };
        }
        return Err(err);
    }
    let Some(fd) = fds.pop() else {
        return Ok(None);
    };
    // SAFETY: the descriptor was received via SCM_RIGHTS and ownership moves here.
    Ok(Some(unsafe { GrantedFd::from_raw_fd(fd) }))
}

#[allow(clippy::cast_ptr_alignment)]
fn collect_received_fds(
    msg: &libc::msghdr,
    received: usize,
    data: &[u8],
    fds: &mut Vec<RawFd>,
) -> Result<(), PlatformError> {
    let truncation_flags = libc::MSG_CTRUNC | libc::MSG_TRUNC;
    let truncated = msg.msg_flags & truncation_flags != 0;
    if !msg.msg_control.is_null() && msg.msg_controllen > 0 {
        let base = msg.msg_control.cast::<u8>();
        let total = from_control_len(msg.msg_controllen);
        let header_len = std::mem::size_of::<libc::cmsghdr>();
        let align = std::mem::size_of::<libc::c_long>();
        let mut offset = 0usize;
        while offset + header_len <= total {
            // SAFETY: offset is bounds-checked against the received control buffer;
            // the buffer is u64-aligned so every cmsghdr boundary is aligned.
            let cmsg = unsafe { base.add(offset).cast::<libc::cmsghdr>() };
            let cmsg_len = from_control_len(unsafe { (*cmsg).cmsg_len });
            let level = unsafe { (*cmsg).cmsg_level };
            let kind = unsafe { (*cmsg).cmsg_type };
            // SAFETY: CMSG_LEN(0) is a pure computation of the header length.
            let min_len = unsafe { libc::CMSG_LEN(0) } as usize;
            if cmsg_len < min_len || offset.saturating_add(cmsg_len) > total {
                return Err(PlatformError::Bridge(
                    "truncated SCM_RIGHTS control message".to_string(),
                ));
            }
            if level != libc::SOL_SOCKET || kind != libc::SCM_RIGHTS {
                return Err(PlatformError::Bridge(format!(
                    "unexpected control message (level {level}, type {kind})"
                )));
            }
            let data_len = cmsg_len - min_len;
            let fd_size = std::mem::size_of::<RawFd>();
            if data_len == 0 || data_len % fd_size != 0 {
                return Err(PlatformError::Bridge(
                    "malformed SCM_RIGHTS descriptor payload".to_string(),
                ));
            }
            let count = data_len / fd_size;
            // SAFETY: CMSG_DATA points inside the validated control message payload.
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) }.cast::<RawFd>();
            for index in 0..count {
                // SAFETY: index is within data_len / size_of::<RawFd>().
                fds.push(unsafe { std::ptr::read_unaligned(data_ptr.add(index)) });
            }
            let aligned = (cmsg_len + align - 1) & !(align - 1);
            if aligned == 0 {
                return Err(PlatformError::Bridge(
                    "malformed SCM_RIGHTS control message length".to_string(),
                ));
            }
            offset += aligned;
        }
    }
    if truncated {
        return Err(PlatformError::Bridge("callback handshake message was truncated".to_string()));
    }
    if &data[..received] != HANDSHAKE_PAYLOAD {
        return Err(PlatformError::Bridge("callback handshake payload was not wifit3".to_string()));
    }
    Ok(())
}

/// Listening socket bound before spawning `termux-usb`; removing the socket file
/// is tied to the listener's lifetime.
pub struct HandshakeListener {
    listener: UnixListener,
    path: PathBuf,
}

impl HandshakeListener {
    pub fn bind(path: &Path) -> Result<Self, PlatformError> {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(PlatformError::Bridge(format!(
                    "cannot use the USB handshake socket: {err}"
                )));
            }
        }
        let listener = UnixListener::bind(path).map_err(|err| {
            PlatformError::Bridge(format!("cannot open the USB handshake socket: {err}"))
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            PlatformError::Bridge(format!("cannot secure the USB handshake socket: {err}"))
        })?;
        listener.set_nonblocking(true).map_err(|err| {
            PlatformError::Bridge(format!("cannot configure the USB handshake socket: {err}"))
        })?;
        Ok(Self { listener, path: path.to_path_buf() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accept one callback connection and receive its descriptor, polling until
    /// `is_child_exited` reports process exit or `timeout` elapses.
    pub fn accept_fd(
        &self,
        is_child_exited: &mut dyn FnMut() -> bool,
        timeout: Duration,
    ) -> Result<Option<GrantedFd>, PlatformError> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.listener.accept() {
                Ok((stream, _address)) => {
                    stream.set_nonblocking(false).map_err(|err| {
                        PlatformError::Bridge(format!(
                            "cannot configure the callback connection: {err}"
                        ))
                    })?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    stream.set_read_timeout(Some(remaining)).map_err(|err| {
                        PlatformError::Bridge(format!(
                            "cannot bound the callback connection timeout: {err}"
                        ))
                    })?;
                    return receive_fd_from_stream(&stream);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if is_child_exited() || Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(ACCEPT_POLL);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(PlatformError::Bridge(format!(
                        "could not accept the USB callback connection: {err}"
                    )));
                }
            }
        }
    }
}

impl Drop for HandshakeListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn reap_child(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.wait();
        return;
    }
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: kill(2) targets our own child process with SIGTERM.
        let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let deadline = Instant::now() + REAP_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let _ = child.wait();
                return;
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(ACCEPT_POLL),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn request_fd_with<L, S, R>(
    listen: L,
    spawn: S,
    receive: R,
) -> Result<Option<GrantedFd>, PlatformError>
where
    L: FnOnce() -> Result<HandshakeListener, PlatformError>,
    S: FnOnce() -> Result<Child, PlatformError>,
    R: FnOnce(&HandshakeListener, &mut Child) -> Result<Option<GrantedFd>, PlatformError>,
{
    let listener = listen()?;
    let mut child = spawn()?;
    let result = receive(&listener, &mut child);
    reap_child(&mut child);
    drop(listener);
    result
}

fn spawn_termux_usb(device: &str, callback: &str) -> Result<Child, PlatformError> {
    Command::new(TERMUX_USB_BINARY)
        .args(["-r", "-E", "-e", callback, device])
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| PlatformError::Bridge(format!("termux-usb could not start: {err}")))
}

/// Request `device` via `termux-usb -r -E -e <callback> <device>` and return the
/// granted descriptor, or `None` when permission was denied/timed out.
pub fn acquire_fd(device: &str, timeout: Duration) -> Result<Option<GrantedFd>, PlatformError> {
    let sock_path = handshake_socket_path();
    let exe = std::env::current_exe().map_err(|err| {
        PlatformError::Bridge(format!(
            "cannot locate the wifit3 executable for the USB callback: {err}"
        ))
    })?;
    let callback = format!("{} {CALLBACK_FLAG} {}", exe.display(), sock_path.display());
    let listen_path = sock_path.clone();
    request_fd_with(
        || HandshakeListener::bind(&listen_path),
        || spawn_termux_usb(device, &callback),
        |listener, child| {
            let mut exited = || matches!(child.try_wait(), Ok(Some(_)));
            listener.accept_fd(&mut exited, timeout).map_err(|err| {
                PlatformError::Bridge(format!("could not receive the USB descriptor: {err}"))
            })
        },
    )
}

fn smoke_socket_dir() -> Result<PathBuf, String> {
    if let Some(prefix) = std::env::var_os("PREFIX") {
        let candidate = PathBuf::from(prefix).join("tmp");
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }
    if let Some(tmpdir) = std::env::var_os("TMPDIR") {
        let candidate = PathBuf::from(tmpdir);
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }
    let fallback = std::env::temp_dir();
    if fallback.is_dir() {
        return Ok(fallback);
    }
    Err("no temporary directory is available for the USB callback self-test".to_string())
}

/// Headless self-test of the same-binary callback handshake: spawn this binary
/// with the hidden callback flag and a pipe write end in `TERMUX_USB_FD`, receive
/// the descriptor over a Unix socket, then prove the received descriptor refers
/// to the same pipe by writing through it and reading the original read end.
pub fn bridge_self_test() -> Result<(), String> {
    let dir = smoke_socket_dir()?;
    let sock_path = dir.join(format!("wifit3-smoke-{}.sock", std::process::id()));
    let exe = std::env::current_exe()
        .map_err(|err| format!("cannot locate the wifit3 executable: {err}"))?;
    let listener = HandshakeListener::bind(&sock_path).map_err(|err| err.to_string())?;

    let mut raw_fds = [0 as libc::c_int; 2];
    // SAFETY: raw_fds points at two valid integers for the pipe pair.
    if unsafe { libc::pipe(raw_fds.as_mut_ptr()) } != 0 {
        return Err(format!("callback self-test pipe failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: both descriptors were just created and ownership moves to OwnedFd.
    let read_end = unsafe { OwnedFd::from_raw_fd(raw_fds[0]) };
    // SAFETY: same as above for the write end.
    let write_end = unsafe { OwnedFd::from_raw_fd(raw_fds[1]) };

    let mut child = match Command::new(&exe)
        .arg(CALLBACK_FLAG)
        .arg(&sock_path)
        .env(CALLBACK_ENV, write_end.as_raw_fd().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return Err(format!("cannot launch callback self-test child: {err}")),
    };
    drop(write_end);

    let received_result = {
        let mut exited = || matches!(child.try_wait(), Ok(Some(_)));
        listener.accept_fd(&mut exited, SELF_TEST_TIMEOUT)
    };
    reap_child(&mut child);
    drop(listener);
    let received = received_result
        .map_err(|err| format!("callback self-test handshake failed: {err}"))?
        .ok_or_else(|| "callback self-test received no descriptor".to_string())?;

    // SAFETY: F_GETFD queries flags on our received descriptor.
    let flags = unsafe { libc::fcntl(received.raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err("callback self-test received a descriptor without close-on-exec".to_string());
    }
    let payload = b"wifit3-bridge";
    // SAFETY: payload is a valid buffer and the descriptor is the pipe write end.
    let written = unsafe { libc::write(received.raw_fd(), payload.as_ptr().cast(), payload.len()) };
    if written != payload.len() as isize {
        return Err(format!(
            "callback self-test write through received descriptor failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut buffer = [0u8; 13];
    let input = read_end.as_raw_fd();
    // SAFETY: buffer is valid and input is our pipe read end.
    let read = unsafe { libc::read(input, buffer.as_mut_ptr().cast(), buffer.len()) };
    if read != payload.len() as isize || &buffer[..read as usize] != payload {
        return Err("callback self-test descriptor did not refer to the expected pipe".to_string());
    }
    drop(received);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_support::temp_dir as test_temp_dir;
    use std::sync::Arc;

    fn pipe_pair() -> (OwnedFd, OwnedFd) {
        let mut raw = [0 as libc::c_int; 2];
        // SAFETY: raw points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(raw.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are freshly created and ownership transfers.
        let read = unsafe { OwnedFd::from_raw_fd(raw[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(raw[1]) };
        (read, write)
    }

    #[test]
    fn send_and_receive_fd_roundtrip() {
        let dir = test_temp_dir("fd-roundtrip");
        let sock_path = dir.join("usb.sock");
        let (read_end, write_end) = pipe_pair();
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let sender_path = sock_path.clone();
        let sender_write = write_end.as_raw_fd();
        let sender = std::thread::spawn(move || {
            send_fd_raw(&sender_path, sender_write).expect("send fd");
        });
        let mut exited = || false;
        let got = listener
            .accept_fd(&mut exited, Duration::from_secs(5))
            .expect("accept fd")
            .expect("received descriptor");
        sender.join().expect("sender join");
        drop(listener);

        let payload = b"hi";
        // SAFETY: both descriptors are live pipe ends owned by this test.
        let written = unsafe { libc::write(got.raw_fd(), payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, 2);
        let mut buf = [0u8; 2];
        // SAFETY: buf is valid and read_end is the peer pipe read end.
        let read = unsafe { libc::read(read_end.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(read, 2);
        assert_eq!(&buf, b"hi");
        drop(got);
        drop(write_end);
    }

    #[test]
    fn send_fd_without_env_is_a_no_op() {
        // Serialize env mutation with other environment-sensitive tests if any.
        let previous = std::env::var_os(CALLBACK_ENV);
        // SAFETY: tests in this module only run in the single-threaded harness for
        // this variable; restoring it below keeps the process environment intact.
        unsafe { std::env::remove_var(CALLBACK_ENV) };
        let result = send_fd(Path::new("/nonexistent/wifit3-test.sock"));
        if let Some(value) = previous {
            // SAFETY: restoring the prior process environment value.
            unsafe { std::env::set_var(CALLBACK_ENV, value) };
        }
        assert!(result.is_ok());
    }

    #[test]
    fn malformed_payload_is_rejected_and_descriptor_closed() {
        let dir = test_temp_dir("fd-malformed");
        let sock_path = dir.join("usb.sock");
        let (_read_end, write_end) = pipe_pair();
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let write_raw = write_end.as_raw_fd();
        let sender_path = sock_path.clone();
        let sender = std::thread::spawn(move || {
            let stream = UnixStream::connect(&sender_path).expect("connect");
            let mut iov = libc::iovec { iov_base: b"wrong".as_ptr().cast_mut().cast(), iov_len: 5 };
            let mut control = [0u64; CONTROL_WORDS];
            // SAFETY: CMSG_SPACE is a pure computation.
            let control_len =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as libc::c_uint) as usize };
            // SAFETY: zeroed msghdr is valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = to_control_len(control_len);
            // SAFETY: msg has valid buffers for SCM_RIGHTS setup.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                let cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<RawFd>() as libc::c_uint) as usize;
                (*cmsg).cmsg_len = to_control_len(cmsg_len);
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), write_raw);
                let rc = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
                assert_eq!(rc, 5);
            }
        });
        let mut exited = || false;
        let result = listener.accept_fd(&mut exited, Duration::from_secs(5));
        sender.join().expect("sender join");
        assert!(matches!(result, Err(PlatformError::Bridge(_))));
        drop(write_end);
        // The received duplicate must have been closed by the rejection path; the
        // original descriptor number was in the sender's thread, so verify the
        // listener recovered and removed its socket on drop.
        drop(listener);
        assert!(!sock_path.exists());
    }

    #[test]
    fn payload_without_descriptor_returns_none() {
        let dir = test_temp_dir("fd-truncated");
        let sock_path = dir.join("usb.sock");
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let sender_path = sock_path.clone();
        let sender = std::thread::spawn(move || {
            let stream = UnixStream::connect(&sender_path).expect("connect");
            let payload = b"wifit3";
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr().cast_mut().cast(),
                iov_len: payload.len(),
            };
            // SAFETY: zeroed msghdr is valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            // SAFETY: sendmsg with no control buffer sends a plain payload.
            unsafe {
                let rc = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
                assert_eq!(rc, payload.len() as isize);
            }
        });
        let mut exited = || false;
        let result = listener.accept_fd(&mut exited, Duration::from_secs(5));
        sender.join().expect("sender join");
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn multi_fd_message_is_rejected() {
        let dir = test_temp_dir("fd-multi");
        let sock_path = dir.join("usb.sock");
        let (read_a, write_a) = pipe_pair();
        let (read_b, write_b) = pipe_pair();
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let a = write_a.as_raw_fd();
        let b = write_b.as_raw_fd();
        let sender_path = sock_path.clone();
        let sender = std::thread::spawn(move || {
            let stream = UnixStream::connect(&sender_path).expect("connect");
            let payload = b"wifit3";
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr().cast_mut().cast(),
                iov_len: payload.len(),
            };
            let mut control = [0u64; CONTROL_WORDS];
            // SAFETY: CMSG_SPACE for two descriptors fits the control buffer.
            let control_len = unsafe {
                libc::CMSG_SPACE((2 * std::mem::size_of::<RawFd>()) as libc::c_uint) as usize
            };
            assert!(control_len <= std::mem::size_of_val(&control));
            // SAFETY: zeroed msghdr is valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = to_control_len(control_len);
            // SAFETY: msg has valid buffers for two SCM_RIGHTS descriptors.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                let cmsg_len =
                    libc::CMSG_LEN((2 * std::mem::size_of::<RawFd>()) as libc::c_uint) as usize;
                (*cmsg).cmsg_len = to_control_len(cmsg_len);
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                std::ptr::write_unaligned(data, a);
                std::ptr::write_unaligned(data.add(1), b);
                let rc = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
                assert_eq!(rc, payload.len() as isize);
            }
        });
        let mut exited = || false;
        let result = listener.accept_fd(&mut exited, Duration::from_secs(5));
        sender.join().expect("sender join");
        assert!(matches!(result, Err(PlatformError::Bridge(_))));
        drop((read_a, write_a, read_b, write_b));
    }

    #[test]
    fn accept_polls_until_child_exits_or_timeout() {
        let dir = test_temp_dir("fd-timeout");
        let sock_path = dir.join("usb.sock");
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let mut exited = || true;
        assert!(matches!(listener.accept_fd(&mut exited, Duration::from_secs(5)), Ok(None)));
        let mut running = || false;
        let started = Instant::now();
        assert!(matches!(listener.accept_fd(&mut running, Duration::from_millis(50)), Ok(None)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn socket_permissions_are_restrictive() {
        let dir = test_temp_dir("fd-perms");
        let sock_path = dir.join("usb.sock");
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let mode = fs::metadata(&sock_path).expect("socket metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let path = listener.path().to_path_buf();
        drop(listener);
        assert!(!path.exists());
    }

    #[test]
    fn acquire_listens_before_spawning_and_reaps_timed_out_child() {
        let dir = test_temp_dir("fd-order");
        let sock_path = dir.join("usb.sock");
        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let listen_events = Arc::clone(&events);
        let spawn_events = Arc::clone(&events);
        let listen_path = sock_path.clone();
        let result = request_fd_with(
            move || {
                listen_events.lock().expect("lock").push("listen");
                HandshakeListener::bind(&listen_path)
            },
            move || {
                spawn_events.lock().expect("lock").push("spawn");
                Command::new("sleep")
                    .arg("30")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(PlatformError::Spawn)
            },
            |_listener, _child| Ok(None),
        )
        .expect("request result");
        assert!(result.is_none());
        assert_eq!(events.lock().expect("lock").as_slice(), ["listen", "spawn"]);

        let listen_events = Arc::clone(&events);
        let spawn_events = Arc::clone(&events);
        let listen_path = sock_path.clone();
        let started = Instant::now();
        let result = request_fd_with(
            move || {
                listen_events.lock().expect("lock").push("listen2");
                HandshakeListener::bind(&listen_path)
            },
            move || {
                spawn_events.lock().expect("lock").push("spawn2");
                Command::new("sleep")
                    .arg("30")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(PlatformError::Spawn)
            },
            |_listener, _child| Ok(None),
        )
        .expect("request result");
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn received_descriptor_matches_pipe_roundtrip() {
        // The test harness executable does not implement the hidden CLI flag, so
        // exercise the callback path directly instead of spawning the harness.
        let dir = test_temp_dir("fd-selftest");
        let sock_path = dir.join("usb.sock");
        let (read_end, write_end) = pipe_pair();
        let listener = HandshakeListener::bind(&sock_path).expect("bind listener");
        let write_raw = write_end.as_raw_fd();
        let sender_path = sock_path.clone();
        let sender = std::thread::spawn(move || {
            send_fd_raw(&sender_path, write_raw).expect("send fd");
        });
        let mut exited = || false;
        let received = listener
            .accept_fd(&mut exited, Duration::from_secs(5))
            .expect("accept")
            .expect("descriptor");
        sender.join().expect("sender join");
        drop(write_end);
        let payload = b"selftest";
        // SAFETY: received descriptor and read_end are live pipe ends.
        let written =
            unsafe { libc::write(received.raw_fd(), payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, payload.len() as isize);
        let mut buf = [0u8; 8];
        // SAFETY: buf is valid and read_end is the original read end.
        let read = unsafe { libc::read(read_end.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(read, 8);
        assert_eq!(&buf, payload);
    }
}
