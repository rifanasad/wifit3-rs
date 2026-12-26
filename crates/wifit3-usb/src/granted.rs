//! RAII ownership for a permission-granted USB descriptor.

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// A descriptor granted by Android/Termux. The descriptor is closed exactly once
/// when this value is dropped; it cannot be cloned or duplicated accidentally.
pub struct GrantedFd {
    fd: OwnedFd,
}

impl GrantedFd {
    pub fn from_owned(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Adopt a raw descriptor, transferring ownership to the returned value.
    ///
    /// # Safety
    ///
    /// The caller must own `fd` and must not close or reuse it afterwards.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Self {
        // SAFETY: the caller guarantees exclusive ownership of a valid descriptor.
        Self { fd: unsafe { OwnedFd::from_raw_fd(fd) } }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Verify the descriptor is still open and set close-on-exec on it.
    pub fn ensure_cloexec(&self) -> io::Result<()> {
        // SAFETY: fcntl only inspects/modifies flags on our own descriptor.
        let flags = unsafe { libc::fcntl(self.raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::FD_CLOEXEC == 0 {
            // SAFETY: F_SETFD takes an integer flag argument.
            let rc = unsafe { libc::fcntl(self.raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub fn is_open(&self) -> bool {
        // SAFETY: F_GETFD queries only whether our descriptor is valid.
        unsafe { libc::fcntl(self.raw_fd(), libc::F_GETFD) >= 0 }
    }

    /// True when the descriptor is invalid or the device behind it disconnected.
    ///
    /// Matches the baseline `fd_hung_up`: `poll(POLLERR|POLLHUP|POLLNVAL)` with a
    /// zero timeout; any poll error is treated as gone.
    pub fn hung_up(&self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.raw_fd(),
            events: libc::POLLERR | libc::POLLHUP | libc::POLLNVAL,
            revents: 0,
        };
        // SAFETY: pfd is a single initialized pollfd entry.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            return true;
        }
        rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
    }
}

impl AsRawFd for GrantedFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl fmt::Debug for GrantedFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantedFd({})", self.raw_fd())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipe_pair() -> (GrantedFd, GrantedFd) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are freshly created and ownership transfers here.
        let read = unsafe { GrantedFd::from_raw_fd(fds[0]) };
        let write = unsafe { GrantedFd::from_raw_fd(fds[1]) };
        (read, write)
    }

    #[test]
    fn granted_fd_sets_cloexec_and_is_open() {
        let _guard = crate::fd_test_lock();
        let (read, _write) = pipe_pair();
        assert!(read.is_open());
        read.ensure_cloexec().expect("set cloexec");
        // SAFETY: F_GETFD queries flags on the live descriptor.
        let flags = unsafe { libc::fcntl(read.raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn hung_up_detects_peer_closure_and_drop_closes() {
        let _guard = crate::fd_test_lock();
        let (read, write) = pipe_pair();
        assert!(!read.hung_up());
        let raw = read.raw_fd();
        drop(write);
        assert!(read.hung_up());
        drop(read);
        // SAFETY: F_GETFD on a closed descriptor returns -1/EBADF.
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
    }

    #[test]
    fn hung_up_treats_invalid_descriptor_as_gone() {
        let _guard = crate::fd_test_lock();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: ownership of both descriptors transfers to GrantedFd values.
        let read = unsafe { GrantedFd::from_raw_fd(fds[0]) };
        // SAFETY: ownership of the write end transfers here and closes it on drop.
        let write = unsafe { GrantedFd::from_raw_fd(fds[1]) };
        drop(write);
        assert!(read.hung_up());
        drop(read);
    }
}
