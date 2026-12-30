//! WPS attack primitives (`campaigns/wps/*`): PIN keyspace, BSSID-derived
//! default PINs, lockout tracking, offline PixieDust recovery and the two live
//! protocol machines — [`WpsRegistrar`] (we are the external registrar, PIN
//! attack) and [`WpsEnrollee`] (we are the enrollee, PBC capture).
//!
//! The PIN/PBC campaigns and the embedded factory-PIN database follow; the
//! database already lives in `wifit3-crypto` (`wps_pindb`).

pub mod enrollee;
pub mod known_pins;
pub mod lock;
pub mod pins;
pub mod pixie;
pub mod registrar;
pub mod wps_algos;

pub use enrollee::{WpsEnrollee, uuid_e};
pub use known_pins::known_pins_for;
pub use lock::LockTracker;
pub use pins::{COMMON_PINS, full_pin, join_halves, split_pin};
pub use pixie::{
    DEFAULT_MODES, PixieBundle, PixieConfig, PixieMode, PixieResult, recover_pin, recover_pin_with,
};
pub use registrar::{
    AttemptOutcome, IDENTITY_STALL, PinResult, WpsRegistrar, config_error_name, describe_frame,
    disassoc_reason, eapol_start_wait,
};
pub use wps_algos::{
    pin_airocon, pin_asus, pin_computepin_28, pin_computepin_32, pin_dlink, pin_dlink1, pin_invnic,
    pin_trendnet, pin24, pins_for, pins_for_str,
};

/// A recovered zero-length device password has no digits to show
/// (`campaigns/pin.py`'s `EMPTY_PIN_LABEL`; the PIN campaign reuses it).
pub const EMPTY_PIN_LABEL: &str = "<empty>";
