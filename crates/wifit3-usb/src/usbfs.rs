//! Pure-Rust usbfs transport over a permission-granted descriptor.
//!
//! Termux's patched libusb discovers a device by reading `/proc/self/fd/<fd>` and
//! using the granted usbfs descriptor directly. The Rust path does the same: derive
//! bus/address from the proc link, fetch the device descriptor with
//! `USBDEVFS_CONTROL`, and keep the descriptor owned by [`GrantedFd`].

use std::fmt;
use std::io;
use std::os::fd::RawFd;

use crate::{GrantedFd, UsbContext, UsbDeviceDescriptor, UsbSpeed};

// asm-generic ioctl encoding (x86_64, aarch64, and the other generic Linux/Android
// architectures used by the release matrix).
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | (ty << 8) | nr
}

#[repr(C)]
#[allow(dead_code)]
struct UsbdevfsCtrlTransfer {
    b_request_type: u8,
    b_request: u8,
    w_value: u16,
    w_index: u16,
    w_length: u16,
    timeout: u32,
    data: *mut libc::c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct UsbdevfsBulkTransfer {
    ep: u32,
    len: u32,
    timeout: u32,
    data: *mut libc::c_void,
}

const CTRL_TRANSFER_SIZE: usize = std::mem::size_of::<UsbdevfsCtrlTransfer>();
const BULK_TRANSFER_SIZE: usize = std::mem::size_of::<UsbdevfsBulkTransfer>();
const USBDEVFS_CONTROL: u32 = ioc(IOC_READ | IOC_WRITE, b'U' as u32, 0, CTRL_TRANSFER_SIZE);
const USBDEVFS_BULK: u32 = ioc(IOC_READ | IOC_WRITE, b'U' as u32, 2, BULK_TRANSFER_SIZE);
const USBDEVFS_GET_SPEED: u32 = ioc(IOC_NONE, b'U' as u32, 31, 0);

const USB_DESCRIPTOR_DEVICE: u8 = 1;
const USB_DIR_IN: u8 = 0x80;
const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
const USB_DT_DEVICE: u16 = 1;

/// Failures from the pure-Rust usbfs transport.
#[derive(Debug)]
pub enum UsbfsError {
    Io(io::Error),
    InvalidPath(String),
    InvalidDescriptor(String),
    InvalidRequest(String),
}

impl fmt::Display for UsbfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbfsError::Io(err) => write!(f, "usbfs I/O error: {err}"),
            UsbfsError::InvalidPath(path) => {
                write!(f, "granted descriptor does not resolve to a usbfs node: {path}")
            }
            UsbfsError::InvalidDescriptor(reason) => write!(f, "invalid USB descriptor: {reason}"),
            UsbfsError::InvalidRequest(reason) => write!(f, "invalid usbfs request: {reason}"),
        }
    }
}

impl std::error::Error for UsbfsError {}

impl From<io::Error> for UsbfsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parse `/dev/bus/usb/BBB/DDD` into `(bus, address)`.
pub fn parse_usbfs_path(link: &str) -> Result<(u8, u8), UsbfsError> {
    let Some(rest) = link.strip_prefix("/dev/bus/usb/") else {
        return Err(UsbfsError::InvalidPath(link.to_string()));
    };
    let mut parts = rest.split('/');
    let Some(bus_text) = parts.next() else {
        return Err(UsbfsError::InvalidPath(link.to_string()));
    };
    let Some(address_text) = parts.next() else {
        return Err(UsbfsError::InvalidPath(link.to_string()));
    };
    if parts.next().is_some() {
        return Err(UsbfsError::InvalidPath(link.to_string()));
    }
    let bus = bus_text.parse::<u8>().map_err(|_| UsbfsError::InvalidPath(link.to_string()))?;
    let address =
        address_text.parse::<u8>().map_err(|_| UsbfsError::InvalidPath(link.to_string()))?;
    Ok((bus, address))
}

fn map_speed(code: i32) -> UsbSpeed {
    match code {
        1 => UsbSpeed::Low,
        2 => UsbSpeed::Full,
        3 => UsbSpeed::High,
        5 => UsbSpeed::Super,
        _ => UsbSpeed::Unknown,
    }
}

fn parse_device_descriptor(
    bytes: &[u8],
    bus: u8,
    address: u8,
    speed: UsbSpeed,
) -> Result<UsbDeviceDescriptor, UsbfsError> {
    if bytes.len() < 18 {
        return Err(UsbfsError::InvalidDescriptor(format!(
            "device descriptor too short ({} bytes)",
            bytes.len()
        )));
    }
    if bytes[0] != 18 || bytes[1] != USB_DESCRIPTOR_DEVICE {
        return Err(UsbfsError::InvalidDescriptor(
            "unexpected device descriptor header".to_string(),
        ));
    }
    let vid = u16::from_le_bytes([bytes[8], bytes[9]]);
    let pid = u16::from_le_bytes([bytes[10], bytes[11]]);
    Ok(UsbDeviceDescriptor { bus, address, vid, pid, speed })
}

fn ioctl_read_speed(fd: RawFd) -> io::Result<i32> {
    // SAFETY: USBDEVFS_GET_SPEED returns the speed in the ioctl return value.
    let rc = unsafe { libc::ioctl(fd, USBDEVFS_GET_SPEED as _) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

fn control_transfer_fd(
    fd: RawFd,
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    data: &mut [u8],
    timeout_ms: u32,
) -> Result<usize, UsbfsError> {
    let length = u16::try_from(data.len())
        .map_err(|_| UsbfsError::InvalidRequest("control transfer exceeds 65535 bytes".into()))?;
    let mut ctrl = UsbdevfsCtrlTransfer {
        b_request_type: request_type,
        b_request: request,
        w_value: value,
        w_index: index,
        w_length: length,
        timeout: timeout_ms,
        data: data.as_mut_ptr().cast(),
    };
    // SAFETY: the kernel reads/writes the ctrltransfer struct and its data buffer
    // for the duration of the ioctl call.
    let rc = unsafe { libc::ioctl(fd, USBDEVFS_CONTROL as _, &mut ctrl) };
    if rc < 0 {
        return Err(UsbfsError::Io(io::Error::last_os_error()));
    }
    Ok(rc as usize)
}

fn bulk_transfer_fd(
    fd: RawFd,
    endpoint: u8,
    data: &mut [u8],
    timeout_ms: u32,
) -> Result<usize, UsbfsError> {
    let length = u32::try_from(data.len())
        .map_err(|_| UsbfsError::InvalidRequest("bulk transfer exceeds u32 length".into()))?;
    let mut bulk = UsbdevfsBulkTransfer {
        ep: u32::from(endpoint),
        len: length,
        timeout: timeout_ms,
        data: data.as_mut_ptr().cast(),
    };
    // SAFETY: the kernel reads/writes the bulktransfer struct and its data buffer
    // for the duration of the ioctl call.
    let rc = unsafe { libc::ioctl(fd, USBDEVFS_BULK as _, &mut bulk) };
    if rc < 0 {
        return Err(UsbfsError::Io(io::Error::last_os_error()));
    }
    Ok(rc as usize)
}

fn read_device_descriptor(
    granted: &GrantedFd,
    bus: u8,
    address: u8,
) -> Result<UsbDeviceDescriptor, UsbfsError> {
    let mut buffer = [0u8; 18];
    let n = control_transfer_fd(
        granted.raw_fd(),
        USB_DIR_IN,
        USB_REQ_GET_DESCRIPTOR,
        USB_DT_DEVICE << 8,
        0,
        &mut buffer,
        1_000,
    )?;
    if n != buffer.len() {
        return Err(UsbfsError::InvalidDescriptor(format!(
            "device descriptor read returned {n} bytes, expected 18"
        )));
    }
    let speed = ioctl_read_speed(granted.raw_fd()).map(map_speed).unwrap_or(UsbSpeed::Unknown);
    parse_device_descriptor(&buffer[..n], bus, address, speed)
}

/// One granted Android/Termux usbfs descriptor and the device reachable through it.
#[derive(Debug)]
pub struct UsbfsContext {
    path: String,
    granted: GrantedFd,
    descriptor: UsbDeviceDescriptor,
}

impl UsbfsContext {
    pub fn new(path: impl Into<String>, granted: GrantedFd) -> Result<Self, UsbfsError> {
        granted.ensure_cloexec()?;
        let proc_path = format!("/proc/self/fd/{}", granted.raw_fd());
        let link = std::fs::read_link(&proc_path).map_err(UsbfsError::Io)?;
        let link_text = link.to_string_lossy();
        let (bus, address) = parse_usbfs_path(&link_text)?;
        let descriptor = read_device_descriptor(&granted, bus, address)?;
        Ok(Self { path: path.into(), granted, descriptor })
    }

    pub fn descriptor(&self) -> &UsbDeviceDescriptor {
        &self.descriptor
    }

    pub fn granted(&self) -> &GrantedFd {
        &self.granted
    }

    pub fn control_transfer(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, UsbfsError> {
        control_transfer_fd(
            self.granted.raw_fd(),
            request_type,
            request,
            value,
            index,
            data,
            timeout_ms,
        )
    }

    pub fn bulk_transfer(
        &self,
        endpoint: u8,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, UsbfsError> {
        bulk_transfer_fd(self.granted.raw_fd(), endpoint, data, timeout_ms)
    }
}

impl UsbContext for UsbfsContext {
    fn path(&self) -> &str {
        &self.path
    }

    fn devices(&self) -> Vec<UsbDeviceDescriptor> {
        vec![self.descriptor.clone()]
    }

    fn hung_up(&self) -> bool {
        self.granted.hung_up()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_constants_match_generic_64bit_encoding() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(USBDEVFS_CONTROL, 0xc018_5500);
            assert_eq!(USBDEVFS_BULK, 0xc018_5502);
        }
        assert_eq!(USBDEVFS_GET_SPEED, 0x551f);
    }

    #[test]
    fn usbfs_path_parsing_matches_proc_link_format() {
        assert_eq!(parse_usbfs_path("/dev/bus/usb/001/002").expect("valid path"), (1, 2));
        assert_eq!(parse_usbfs_path("/dev/bus/usb/255/255").expect("valid path"), (255, 255));
        assert!(parse_usbfs_path("/dev/bus/usb/001").is_err());
        assert!(parse_usbfs_path("/dev/bus/usb/001/002/extra").is_err());
        assert!(parse_usbfs_path("/dev/bus/usb/001/abc").is_err());
        assert!(parse_usbfs_path("/dev/bus/usb/999/001").is_err());
        assert!(parse_usbfs_path("pipe:[1234]").is_err());
    }

    #[test]
    fn device_descriptor_parsing_extracts_vid_pid_and_rejects_garbage() {
        let mut raw = [0u8; 18];
        raw[0] = 18;
        raw[1] = USB_DESCRIPTOR_DEVICE;
        raw[8] = 0x57;
        raw[9] = 0x23;
        raw[10] = 0x20;
        raw[11] = 0x01;
        let parsed = parse_device_descriptor(&raw, 1, 2, UsbSpeed::High).expect("valid descriptor");
        assert_eq!(parsed.bus, 1);
        assert_eq!(parsed.address, 2);
        assert_eq!(parsed.vid, 0x2357);
        assert_eq!(parsed.pid, 0x0120);
        assert_eq!(parsed.speed, UsbSpeed::High);

        assert!(parse_device_descriptor(&raw[..17], 1, 2, UsbSpeed::High).is_err());
        let mut bad_type = raw;
        bad_type[1] = 2;
        assert!(parse_device_descriptor(&bad_type, 1, 2, UsbSpeed::High).is_err());
        let mut bad_len = raw;
        bad_len[0] = 16;
        assert!(parse_device_descriptor(&bad_len, 1, 2, UsbSpeed::High).is_err());
    }

    #[test]
    fn speed_mapping_covers_usbfs_values() {
        assert_eq!(map_speed(1), UsbSpeed::Low);
        assert_eq!(map_speed(2), UsbSpeed::Full);
        assert_eq!(map_speed(3), UsbSpeed::High);
        assert_eq!(map_speed(4), UsbSpeed::Unknown);
        assert_eq!(map_speed(5), UsbSpeed::Super);
        assert_eq!(map_speed(0), UsbSpeed::Unknown);
        assert_eq!(map_speed(99), UsbSpeed::Unknown);
    }

    #[test]
    fn usbfs_context_rejects_non_usbfs_fd_and_closes_it() {
        let _guard = crate::fd_test_lock();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: ownership of the read end transfers to GrantedFd.
        let read = unsafe { GrantedFd::from_raw_fd(fds[0]) };
        let raw = read.raw_fd();
        let context = UsbfsContext::new("/dev/bus/usb/001/002", read);
        assert!(context.is_err());
        // SAFETY: F_GETFD on the closed read end returns -1.
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
        // SAFETY: close the remaining write end.
        unsafe { libc::close(fds[1]) };
    }

    #[test]
    fn usbfs_ioctl_on_non_usbfs_fd_maps_to_io_error() {
        let _guard = crate::fd_test_lock();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut data = [0u8; 2];
        let err = control_transfer_fd(fds[0], 0x80, 0x06, 0x0100, 0, &mut data, 100);
        assert!(matches!(err, Err(UsbfsError::Io(_))));
        let err = bulk_transfer_fd(fds[0], 0x81, &mut data, 100);
        assert!(matches!(err, Err(UsbfsError::Io(_))));
        assert!(ioctl_read_speed(fds[0]).is_err());
        // SAFETY: close both raw pipe descriptors at the end of the test.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }
}
