//! Server-side method negotiation order (hostapd eap_user model, EAPHammer-PARITY 3.1).
//!
//! Port of `eap/strategy.py`. `NEGOTIATION_STRATEGIES` is the Pass-1 outer/cleartext
//! table; `INNER_STRATEGIES` is the inner-method table used once a tunnel exists.

use crate::eap::packet::{EAP_TYPE_GTC, EAP_TYPE_MD5, EAP_TYPE_MSCHAPV2, EAP_TYPE_PEAP};

/// Ordered EAP method Type lists the server offers, in offer order.
pub fn negotiation_strategy(name: &str) -> Option<&'static [u8]> {
    match name {
        "cleartext" => Some(&[EAP_TYPE_GTC, EAP_TYPE_MD5]),
        "peap" => Some(&[EAP_TYPE_PEAP]),
        _ => None,
    }
}

/// The known outer strategy names, in declaration order.
pub const NEGOTIATION_STRATEGY_NAMES: [&str; 2] = ["cleartext", "peap"];

/// One PEAP/TTLS inner-method negotiation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerStrategy {
    /// Ordered IETF method Types the server offers inside the tunnel.
    pub methods: &'static [u8],
    /// PEAP version forced for the tunnel (1 is PEAPv1, no crypto-binding TLV).
    pub peap_version: u8,
}

/// Inner strategy table keyed by name.
pub fn inner_strategies() -> [(&'static str, InnerStrategy); 4] {
    [
        (
            "balanced",
            InnerStrategy {
                methods: &[EAP_TYPE_GTC, EAP_TYPE_MSCHAPV2, EAP_TYPE_MD5],
                peap_version: 1,
            },
        ),
        (
            "speed",
            InnerStrategy {
                methods: &[EAP_TYPE_MSCHAPV2, EAP_TYPE_GTC, EAP_TYPE_MD5],
                peap_version: 1,
            },
        ),
        ("gtc_downgrade", InnerStrategy { methods: &[EAP_TYPE_GTC], peap_version: 1 }),
        (
            "weakest",
            InnerStrategy {
                methods: &[EAP_TYPE_GTC, EAP_TYPE_MD5, EAP_TYPE_MSCHAPV2],
                peap_version: 1,
            },
        ),
    ]
}

/// Look up an inner strategy by name; the error lists the known names.
pub fn get_inner_strategy(name: &str) -> Result<InnerStrategy, String> {
    for (key, strategy) in inner_strategies() {
        if key == name {
            return Ok(strategy);
        }
    }
    let mut known: Vec<&str> = inner_strategies().iter().map(|(key, _)| *key).collect();
    known.sort_unstable();
    Err(format!("unknown inner strategy '{name}'; known: {}", known.join(", ")))
}

/// Pick the next method to offer: first in `offered` order that was never tried
/// and, when the supplicant sent a NAK list, appears in it. `None` when nothing
/// is left — the caller must fail the exchange (no mutually supported method).
pub fn next_method(
    offered: &[u8],
    tried: &std::collections::BTreeSet<u8>,
    nak_types: Option<&[u8]>,
) -> Option<u8> {
    for &method in offered {
        if tried.contains(&method) {
            continue;
        }
        if let Some(supported) = nak_types {
            if !supported.contains(&method) {
                continue;
            }
        }
        return Some(method);
    }
    None
}
