//! usbmon `mon_bin` record decoding.
//!
//! Record offsets match the layout the Python scripts use (`[WIRE]`):
//! `id` at 0, `type` ('S'/'C') at 8, `xfer_type` at 9, `epnum` (endpoint plus
//! direction bit) at 10, `devnum` at 11, `busnum` at 12, `flag_setup` at 14,
//! `len_cap` at 36, the setup packet at 40..48 and the data payload at 64.
//! Header integers are little-endian (the usbmon capture machine is x86/ARM
//! LE); the tshark baseline parses the same fields on the capture host.

use std::path::Path;

use super::Rtw88Error;
use super::capture::{RawFrame, parse_frames};

/// Fixed `mon_bin_hdr` length; the payload follows.
pub const USB_HEADER_LEN: usize = 64;
const OFF_TYPE: usize = 8;
const OFF_XFER: usize = 9;
const OFF_EP: usize = 10;
const OFF_DEV: usize = 11;
const OFF_BUS: usize = 12;
const OFF_FLAG_SETUP: usize = 14;
const OFF_LEN_CAP: usize = 36;
const OFF_SETUP: usize = 40;

/// One decoded usbmon packet.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbPacket {
    /// 1-based capture-wide frame number (tshark `frame.number`).
    pub frame: usize,
    /// Capture timestamp in epoch seconds (tshark `frame.time_epoch`).
    pub epoch: f64,
    /// URB id (tshark `usb.urb_id`); used by the ctrl-op pairing.
    pub urb_id: u64,
    /// `b'S'` for submit, `b'C'` for completion (tshark `usb.urb_type`).
    pub urb_type: u8,
    /// 0 iso, 1 interrupt, 2 control, 3 bulk (tshark `usb.transfer_type`).
    pub transfer_type: u8,
    /// Endpoint address including the 0x80 direction bit.
    pub endpoint: u8,
    /// Device address (tshark `usb.device_address`).
    pub device: u8,
    /// Bus number.
    pub bus: u16,
    /// Setup packet, valid when [`Self::has_setup`] is true.
    pub setup: [u8; 8],
    /// `flag_setup` byte: 0 when a setup packet follows, `'-'` otherwise.
    pub flag_setup: u8,
    /// Captured payload bytes (control data, bulk data or read response).
    pub data: Vec<u8>,
}

impl UsbPacket {
    /// True for a submit record.
    pub fn is_submit(&self) -> bool {
        self.urb_type == b'S'
    }

    /// True for a completion record.
    pub fn is_complete(&self) -> bool {
        self.urb_type == b'C'
    }

    /// True when the endpoint address has the IN bit set.
    pub fn direction_in(&self) -> bool {
        self.endpoint & 0x80 != 0
    }

    /// True when the usbmon header carries a setup packet.
    pub fn has_setup(&self) -> bool {
        self.flag_setup == 0
    }

    /// `bmRequestType` from the setup packet.
    pub fn bm_request_type(&self) -> u8 {
        self.setup[0]
    }

    /// `bRequest` from the setup packet.
    pub fn b_request(&self) -> u8 {
        self.setup[1]
    }

    /// `wValue` (little-endian) from the setup packet.
    pub fn w_value(&self) -> u16 {
        u16::from_le_bytes([self.setup[2], self.setup[3]])
    }

    /// `wIndex` (little-endian) from the setup packet.
    pub fn w_index(&self) -> u16 {
        u16::from_le_bytes([self.setup[4], self.setup[5]])
    }

    /// `wLength` (little-endian) from the setup packet.
    pub fn w_length(&self) -> u16 {
        u16::from_le_bytes([self.setup[6], self.setup[7]])
    }
}

/// Decodes one raw usbmon record.
pub fn parse_usbmon_record(frame: usize, epoch: f64, raw: &[u8]) -> Result<UsbPacket, Rtw88Error> {
    if raw.len() < USB_HEADER_LEN {
        return Err(Rtw88Error::MalformedRecord { frame, len: raw.len() });
    }
    let mut setup = [0u8; 8];
    setup.copy_from_slice(&raw[OFF_SETUP..OFF_SETUP + 8]);
    let len_cap =
        u32::from_le_bytes(raw[OFF_LEN_CAP..OFF_LEN_CAP + 4].try_into().expect("4 bytes"));
    let available = raw.len() - USB_HEADER_LEN;
    let want = (len_cap as usize).min(available);
    let data = raw[USB_HEADER_LEN..USB_HEADER_LEN + want].to_vec();
    Ok(UsbPacket {
        frame,
        epoch,
        urb_id: u64::from_le_bytes(raw[..8].try_into().expect("8 bytes")),
        urb_type: raw[OFF_TYPE],
        transfer_type: raw[OFF_XFER],
        endpoint: raw[OFF_EP],
        device: raw[OFF_DEV],
        bus: u16::from_le_bytes([raw[OFF_BUS], raw[OFF_BUS + 1]]),
        setup,
        flag_setup: raw[OFF_FLAG_SETUP],
        data,
    })
}

/// Parses every packet of a usbmon capture held in memory.
pub fn parse_capture(data: &[u8]) -> Result<Vec<UsbPacket>, Rtw88Error> {
    let frames: Vec<RawFrame> = parse_frames(data)?;
    frames
        .into_iter()
        .map(|frame| parse_usbmon_record(frame.number, frame.epoch, &frame.data))
        .collect()
}

/// Reads `path` and parses it as a usbmon capture.
pub fn load_capture(path: &Path) -> Result<Vec<UsbPacket>, Rtw88Error> {
    let data = std::fs::read(path).map_err(Rtw88Error::Io)?;
    parse_capture(&data)
}
