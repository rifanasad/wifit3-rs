//! WPS attack primitives (`campaigns/wps/*`): PIN keyspace, BSSID-derived
//! default PINs, lockout tracking and offline PixieDust recovery.
//!
//! The live protocol machines (`WpsRegistrar`, `WpsEnrollee`) and the PIN/PBC
//! campaigns land in the following batches; the embedded factory-PIN database
//! already lives in `wifit3-crypto` (`wps_pindb`).

pub mod known_pins;
pub mod lock;
pub mod pins;
pub mod pixie;
pub mod wps_algos;

pub use known_pins::known_pins_for;
pub use lock::LockTracker;
pub use pins::{COMMON_PINS, full_pin, join_halves, split_pin};
pub use pixie::{
    DEFAULT_MODES, PixieBundle, PixieConfig, PixieMode, PixieResult, recover_pin, recover_pin_with,
};
pub use wps_algos::{
    pin_airocon, pin_asus, pin_computepin_28, pin_computepin_32, pin_dlink, pin_dlink1, pin_invnic,
    pin_trendnet, pin24, pins_for, pins_for_str,
};
