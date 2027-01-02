//! Shared usbmon record builders and synthetic-capture wrappers for the
//! rt2x00 replay tests.

use crate::porting::rt2x00::{UsbPacket, parse_capture};
use crate::porting::testutil::{UsbRecord, epb, interface, section, setup_packet};

pub const LINKTYPE_USB_LINUX: u16 = 189;
pub const DEV: u8 = 3;
pub const OTHER_DEV: u8 = 5;
pub const BUS: u16 = 1;
pub const XFER_INTERRUPT: u8 = 1;
pub const XFER_CONTROL: u8 = 2;
pub const XFER_BULK: u8 = 3;

/// Vendor register write (`bmRequestType` 0x40) with `data` on the submit.
pub fn ctrl_write(urb: u64, dev: u8, req: u8, addr: u16, data: &[u8]) -> Vec<u8> {
    let setup = setup_packet(0x40, req, 0, addr, data.len() as u16);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).bus(BUS).setup(setup).encode(data)
}

/// Vendor no-data single write (`bmRequestType` 0x40): value rides in wValue.
pub fn ctrl_write_value(urb: u64, dev: u8, req: u8, value: u16) -> Vec<u8> {
    let setup = setup_packet(0x40, req, value, 0, 0);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).bus(BUS).setup(setup).encode(&[])
}

/// Vendor register read (`bmRequestType` 0xc0); data arrives on completion.
pub fn ctrl_read(urb: u64, dev: u8, req: u8, addr: u16, length: u16) -> Vec<u8> {
    let setup = setup_packet(0xc0, req, 0, addr, length);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).bus(BUS).setup(setup).encode(&[])
}

/// Completion for a control submit.
pub fn ctrl_complete(urb: u64, dev: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_CONTROL, 0, dev).bus(BUS).encode(data)
}

/// Standard GET_DESCRIPTOR: bRequest 6 but bmRequestType 0x80, which the
/// extractor must ignore.
pub fn standard_descriptor(urb: u64, dev: u8) -> Vec<u8> {
    let setup = setup_packet(0x80, 6, 0x0100, 0, 64);
    UsbRecord::new(urb, true, XFER_CONTROL, 0, dev).bus(BUS).setup(setup).encode(&[])
}

/// Bulk-OUT submit on `ep` (no direction bit).
pub fn bulk_out(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, true, XFER_BULK, ep, dev).bus(BUS).encode(data)
}

/// Bulk-OUT completion carrying `data` (kept to document the baseline's
/// lack of an urb-type filter on bulk extraction).
pub fn bulk_out_complete_data(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_BULK, ep, dev).bus(BUS).encode(data)
}

/// Bulk-IN completion carrying `data`.
pub fn bulk_in_complete(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_BULK, ep | 0x80, dev).bus(BUS).encode(data)
}

/// Interrupt-IN completion carrying `data` (a channel the replay is blind to).
pub fn interrupt_in(urb: u64, dev: u8, ep: u8, data: &[u8]) -> Vec<u8> {
    UsbRecord::new(urb, false, XFER_INTERRUPT, ep | 0x80, dev).bus(BUS).encode(data)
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
