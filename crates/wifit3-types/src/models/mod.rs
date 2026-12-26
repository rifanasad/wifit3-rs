//! Domain models ported from the Python `wifit3.models` package.

pub mod access_point;
pub mod client;
pub mod device_id;
pub mod handshake;
pub mod handshake_crack;
pub mod identity;
pub mod jobs;

pub use access_point::{
    AP_RECOVERED_CAPTURE_TYPES, AccessPoint, CaptureKind, CaptureType, HASHLINE_CAPTURE_TYPES,
    MEDIATEK_CHIPSET, PSK_CAPTURE_TYPES, PersistedCapture, WPS_CAPTURE_TYPES, WepStats,
    credential_name, eap_only, is_mediatek_sae, no_passphrase,
};
pub use client::{Client, ClientStation};
pub use device_id::{DeviceID, NAME_MAX, ProductName, UsbDeviceIdentity};
pub use handshake::{
    EapolHandshake, EapolPacketView, Handshake, HandshakeMessage, MAX_COMPLETE_INSTANCES,
    MAX_MESSAGES, RETAINED_MESSAGES,
};
pub use handshake_crack::{
    CrackVerdict, CrackablePair, MessageInfo, NONCE_CORRECTION_BIT, NONCE_ERROR_CORRECTIONS,
    crackable_captures, crackable_pairs, crackable_pmkid_akm, describe, eapol_verdict,
    ft_identifiers_frame, handshake_akm_is_sae, handshake_messages, handshake_uncrackable_label,
    hc22000_line, messages_label, pmkid_crackable, uncrackable_label, withheld_capture_label,
};
pub use identity::{ApIdentity, ClientIdentity, IdKey, IdSource, IdentityAttrs};
pub use jobs::{
    JobAction, JobProgress, JobRecord, JobState, JobValue, ToolCapability, ToolName, ToolResult,
    ToolStatus,
};

#[cfg(test)]
mod tests;
