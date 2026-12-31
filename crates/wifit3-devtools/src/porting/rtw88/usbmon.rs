//! usbmon `mon_bin` record decoding (rtw88-facing API).
//!
//! Decoding lives in [`crate::porting::usbmon::packet`], shared with the
//! rt2x00 replay engine; this module keeps the rtw88 entry points and maps
//! [`crate::porting::usbmon::UsbmonError`] onto [`Rtw88Error`].

use std::path::Path;

use super::Rtw88Error;
use crate::porting::usbmon;

pub use crate::porting::usbmon::USB_HEADER_LEN;
pub use crate::porting::usbmon::UsbPacket;

/// Decodes one raw usbmon record.
pub fn parse_usbmon_record(frame: usize, epoch: f64, raw: &[u8]) -> Result<UsbPacket, Rtw88Error> {
    usbmon::parse_usbmon_record(frame, epoch, raw).map_err(Rtw88Error::from)
}

/// Parses every packet of a usbmon capture held in memory.
pub fn parse_capture(data: &[u8]) -> Result<Vec<UsbPacket>, Rtw88Error> {
    usbmon::parse_capture(data).map_err(Rtw88Error::from)
}

/// Reads `path` and parses it as a usbmon capture.
pub fn load_capture(path: &Path) -> Result<Vec<UsbPacket>, Rtw88Error> {
    usbmon::load_capture(path).map_err(Rtw88Error::from)
}
