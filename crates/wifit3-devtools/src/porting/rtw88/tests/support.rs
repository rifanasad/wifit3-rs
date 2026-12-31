//! Shared usbmon record builders and synthetic-capture wrappers for the
//! rtw88 replay tests.

use crate::porting::rtw88::{UsbPacket, parse_capture};
use crate::porting::testutil::{UsbRecord, epb, interface, section, setup_packet};

pub const LINKTYPE_USB_LINUX: u16 = 189;
pub const DEV: u8 = 3;
pub const OTHER_DEV: u8 = 5;
pub const BUS: u16 = 1;
pub const XFER_INTERRUPT: u8 = 1;
pub const XFER_CONTROL: u8 = 2;
pub const XFER_BULK: u8 = 3;

/// Vendor write submit (`bmRequestType` 0x40, `bRequest` 0x05).
pub fn ctrl_write(urb: u64, dev: u8, addr: u16, data: &[u8]) -> Vec<u8> {
    let setup = setup_packet(0x40, 0x05, addr, 0, data.len() as u16);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).setup(setup).encode(data)
}

/// Completion for a control submit.
pub fn ctrl_complete(urb: u64, dev: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_CONTROL, 0, dev).encode(data)
}

/// Vendor read submit (`bmRequestType` 0xc0, `bRequest` 0x05).
pub fn ctrl_read(urb: u64, dev: u8, addr: u16, length: u16) -> Vec<u8> {
    let setup = setup_packet(0xc0, 0x05, addr, 0, length);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).setup(setup).encode(&[])
}

/// Standard control submit (bRequest 0x06) that the extractor must ignore.
pub fn standard_ctrl(urb: u64, dev: u8) -> Vec<u8> {
    let setup = setup_packet(0x80, 0x06, 0x0100, 0, 64);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).setup(setup).encode(&[])
}

/// Bulk-OUT submit on `ep` (no direction bit).
pub fn bulk_out(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, true, XFER_BULK, ep, dev).encode(data)
}

/// Bulk-OUT completion (carries no data).
pub fn bulk_out_complete(urb: u64, dev: u8, ep: u8) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_BULK, ep, dev).encode(&[])
}

/// Bulk-IN submit on `ep` (direction bit set), no data on the submit.
pub fn bulk_in_submit(urb: u64, dev: u8, ep: u8) -> Vec<u8> {
    UsbRecord::new(urb, true, XFER_BULK, ep | 0x80, dev).encode(&[])
}

/// Bulk-IN completion carrying `data`.
pub fn bulk_in_complete(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_BULK, ep | 0x80, dev).encode(data)
}

/// Interrupt-IN completion carrying `data` (a channel the replay is blind to).
pub fn interrupt_in(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_INTERRUPT, ep | 0x80, dev).encode(data)
}

/// Wraps records in a little-endian pcapng with a microsecond usbmon
/// interface; record index `n` gets timestamp `n + 1` seconds.
pub fn capture(records: &[Vec<u8>]) -> Vec<u8> {
    let mut data = section(true);
    data.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, true));
    for (index, record) in records.iter().enumerate() {
        let stamp = ((index as u64) + 1) * 1_000_000;
        data.extend_from_slice(&epb(true, 0, stamp, record));
    }
    data
}

/// Convenience: decode `records` through `parse_capture`.
pub fn parse(records: &[Vec<u8>]) -> Vec<UsbPacket> {
    parse_capture(&capture(records)).expect("synthetic capture should parse")
}
