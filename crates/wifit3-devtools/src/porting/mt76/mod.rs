//! Rust ports of the mt76-USB replay tooling:
//! `mt76usb_pcap_replay.py` ([`mt76usb`]) and `mt76_verify_replay.py`
//! ([`verify`]).
//!
//! Both engines consume a usbmon capture through the shared native
//! pcap/pcapng reader in [`crate::porting::usbmon`] instead of tshark and
//! expose library entry points over in-memory bytes or paths. Captures are
//! decoded from the raw usbmon record bytes at the script's documented
//! offsets, so the extraction semantics match the Python baselines.

pub mod error;
pub mod mt76usb;
pub mod record;
pub mod verify;

pub use error::Mt76Error;
pub use record::{MIN_RECORD, RawRecord, load_pcapng, parse_pcapng};
