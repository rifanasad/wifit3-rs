//! Native pcap/pcapng frame reader for usbmon captures (rtw88-facing API).
//!
//! The parser itself lives in [`crate::porting::usbmon`] so the rtw88 and
//! rt2x00 replay engines share it; this module keeps the original rtw88 entry
//! points and maps [`crate::porting::usbmon::UsbmonError`] onto [`Rtw88Error`].
//! Only usbmon link types 189 (USB_LINUX) and 220 (USB_LINUX_MMAPPED) are
//! accepted; other link types return [`Rtw88Error::UnsupportedLinktype`]
//! instead of silently misparsing.

use super::Rtw88Error;
use crate::porting::usbmon;

pub use crate::porting::usbmon::RawFrame;

/// Parses a capture (pcap or pcapng) into raw packet records.
pub fn parse_frames(data: &[u8]) -> Result<Vec<RawFrame>, Rtw88Error> {
    usbmon::parse_frames(data).map_err(Rtw88Error::from)
}
