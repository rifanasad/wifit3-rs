//! Starts hashcat with a keypress hook (`vault/tools/hashcat_keypress.py`).
//!
//! On POSIX, hashcat's stdin is a named pipe beside its log and [`send`] writes
//! a keypress into it. The baseline's Windows console-input path
//! (`hashcat_console.py` + `CONIN$`) is a separate parity target (plan §26.4)
//! and is not part of the linux/arm64/android build; on Windows (plan §13.2
//! release-matrix leg) the tool runs hashcat without a keypress channel,
//! exactly as the baseline does when the console helper is unavailable.

#[cfg(unix)]
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// hashcat's stdin on Windows: a console input buffer. Kept so [`send`] can
/// recognise the sentinel the (out-of-scope) Windows path would record.
#[allow(dead_code)]
pub const CONSOLE_INPUT: &str = "CONIN$";

/// A started hashcat process the tool can poll, terminate and kill.
///
/// The real implementation wraps [`std::process::Child`]; tests stand in a fake
/// with recorded calls, mirroring the baseline's `subprocess.Popen` mocks.
pub trait Proc: Send {
    /// `None` while running, `Some(exit code)` once it has exited.
    fn poll(&mut self) -> Option<i32>;
    /// Signal the process to stop (SIGTERM).
    fn terminate(&mut self) -> std::io::Result<()>;
    /// Wait up to `timeout` for exit; `Err(TimedOut)` when it is still running.
    fn wait(&mut self, timeout: Duration) -> std::io::Result<()>;
    /// Force-kill the process (SIGKILL).
    fn kill(&mut self) -> std::io::Result<()>;
}

/// The live [`std::process::Child`] behind a launched hashcat.
pub(crate) struct RealProc(std::process::Child);

impl Proc for RealProc {
    fn poll(&mut self) -> Option<i32> {
        match self.0.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(1)),
            Ok(None) => None,
            Err(_) => Some(1),
        }
    }

    fn terminate(&mut self) -> std::io::Result<()> {
        // POSIX sends SIGTERM; Windows has no POSIX signals, so the graceful
        // stop is TerminateProcess through `Child::kill` until the Windows
        // console keypress parity target lands (plan §26.4).
        #[cfg(unix)]
        {
            let pid = self.0.id();
            let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        }
        #[cfg(not(unix))]
        {
            self.0.kill()
        }
    }

    fn wait(&mut self, timeout: Duration) -> std::io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.0.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "process still running",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn kill(&mut self) -> std::io::Result<()> {
        self.0.kill()
    }
}

/// Start `cmd` with its output appended to `log_path`. Returns the process, its
/// pid, and the `stdin_path` for [`send`] (empty when no keypress channel could
/// be set up, which costs the user the pause button but not the job).
pub fn spawn(
    cmd: &[String],
    cwd: &Path,
    log_path: &Path,
) -> std::io::Result<(Box<dyn Proc>, u32, String)> {
    let Some((first, rest)) = cmd.split_first() else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty command"));
    };
    // Windows compiles the no-channel seam: no POSIX FIFO, no keypress path.
    #[cfg(unix)]
    let (stdin, stdin_path) = match open_keypress_channel(log_path) {
        Some((file, path)) => (Some(file), path),
        None => (None, String::new()),
    };
    #[cfg(not(unix))]
    let (stdin, stdin_path) = (None, String::new());
    let child = popen(first, rest, cwd, log_path, stdin)?;
    let pid = child.id();
    Ok((Box::new(RealProc(child)), pid, stdin_path))
}

/// Create the named-pipe keypress channel beside the log (POSIX only).
#[cfg(unix)]
fn open_keypress_channel(log_path: &Path) -> Option<(std::fs::File, String)> {
    let pipe = keys_pipe(log_path);
    match open_pipe_reader(&pipe) {
        Some(file) => Some((file, pipe.to_string_lossy().into_owned())),
        None => {
            tracing::warn!("hashcat will take no keypresses: could not create {}", pipe.display());
            None
        }
    }
}

/// Send one keypress to a running hashcat; false when it could not be delivered.
pub fn send(key: &str, pid: Option<u32>, stdin_path: &str) -> bool {
    let Some(pid) = pid else {
        return false;
    };
    if pid == 0 || stdin_path.is_empty() {
        return false;
    }
    write_pipe(Path::new(stdin_path), key)
}

#[cfg(unix)]
fn keys_pipe(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(".keys");
    PathBuf::from(name)
}

/// Open the fifo for reading and writing at once (so the open never blocks);
/// `None` when the filesystem cannot hold a fifo.
#[cfg(unix)]
fn open_pipe_reader(pipe: &Path) -> Option<std::fs::File> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;
    let _ = std::fs::remove_file(pipe);
    let c_path = std::ffi::CString::new(pipe.as_os_str().as_bytes()).ok()?;
    let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if result != 0 {
        return None;
    }
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd < 0 {
        let _ = std::fs::remove_file(pipe);
        return None;
    }
    Some(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn popen(
    first: &str,
    rest: &[String],
    cwd: &Path,
    log_path: &Path,
    stdin: Option<std::fs::File>,
) -> std::io::Result<std::process::Child> {
    let log = std::fs::OpenOptions::new().append(true).create(true).open(log_path)?;
    let stderr = log.try_clone()?;
    let mut command = Command::new(first);
    command.args(rest).current_dir(cwd).stdout(Stdio::from(log)).stderr(Stdio::from(stderr));
    match stdin {
        Some(file) => {
            command.stdin(Stdio::from(file));
        }
        None => {
            command.stdin(Stdio::null());
        }
    }
    // The baseline starts hashcat in a new session so a terminal signal does not
    // reach it; a new process group is the stable equivalent available on POSIX.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    command.spawn()
}

/// Write `key + "\n"` into the fifo; false when nothing is reading it (a hashcat
/// that has exited leaves its pipe behind, and opening it for writing is how we
/// find out — Linux answers `ENXIO`).
#[cfg(unix)]
fn write_pipe(pipe: &Path, key: &str) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;
    let Some(c_path) = std::ffi::CString::new(pipe.as_os_str().as_bytes()).ok() else {
        return false;
    };
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
    if fd < 0 {
        tracing::warn!("Could not send {key:?} to hashcat: nothing is reading {}", pipe.display());
        return false;
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let payload = format!("{key}\n");
    let result = file.write_all(payload.as_bytes());
    drop(file);
    if result.is_err() {
        tracing::warn!("Could not send {key:?} to hashcat through {}", pipe.display());
        return false;
    }
    true
}

/// Windows has no POSIX FIFO keypress channel (plan §26.4 parity target), so
/// delivery is a typed not-supported result: the job runs without pause keys.
#[cfg(not(unix))]
fn write_pipe(_pipe: &Path, _key: &str) -> bool {
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-keys-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn send_is_refused_without_a_pid_or_a_stdin_path() {
        assert!(!send("q", None, "/dev/null"));
        assert!(!send("q", Some(42), ""));
    }

    #[test]
    fn a_keypress_reaches_whoever_is_reading_the_pipe() {
        use std::os::unix::io::FromRawFd as _;
        let dir = temp_dir("reader");
        let pipe = dir.join("keys");
        assert_eq!(unsafe { libc::mkfifo(cstr(&pipe).as_ptr(), 0o600) }, 0);
        let reader = open(pipe.as_path());
        assert!(send("p", Some(1), &pipe.to_string_lossy()));
        let mut buf = [0u8; 8];
        let mut file = unsafe { std::fs::File::from_raw_fd(reader) };
        let read = file.read(&mut buf).unwrap();
        assert_eq!(read, 2);
        assert_eq!(&buf[..read], b"p\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_keypress_is_refused_when_nothing_is_reading_the_pipe() {
        let dir = temp_dir("no-reader");
        let pipe = dir.join("keys");
        assert_eq!(unsafe { libc::mkfifo(cstr(&pipe).as_ptr(), 0o600) }, 0);
        assert!(!send("p", Some(1), &pipe.to_string_lossy()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_gives_hashcat_a_named_pipe_beside_its_log() {
        let dir = temp_dir("spawn");
        let log = dir.join("job.log");
        let cmd = vec!["/bin/true".to_string()];
        let (proc, pid, stdin_path) = spawn(&cmd, &dir, &log).unwrap();
        assert!(pid > 0);
        assert_eq!(stdin_path, format!("{}{}", log.display(), ".keys"));
        assert!(Path::new(&stdin_path).exists());
        // /bin/true exits immediately; polling resolves it.
        let mut proc = proc;
        let _ = proc.wait(Duration::from_secs(2));
        assert!(proc.poll().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cstr(path: &Path) -> std::ffi::CString {
        use std::os::unix::ffi::OsStrExt as _;
        std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    fn open(path: &Path) -> libc::c_int {
        unsafe { libc::open(cstr(path).as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) }
    }
}
