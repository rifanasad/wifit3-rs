//! Filename-safe text helpers mirrored from `wifit3.persist.common`.

const SSID_MAX: usize = 32;

/// Sanitize an SSID for filesystem path safety.
///
/// Every character outside `[A-Za-z0-9_-]` becomes `_`, the result is truncated to
/// 32 characters, and an empty result becomes `hidden`.
pub fn safe_ssid(ssid: Option<&str>) -> String {
    let base: String = ssid
        .unwrap_or("")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(SSID_MAX)
        .collect();
    if base.is_empty() { "hidden".to_string() } else { base }
}

/// `aa:bb:cc:dd:ee:ff` -> `aa-bb-cc-dd-ee-ff`.
pub fn bssid_to_dashed(bssid: &str) -> String {
    bssid.replace(':', "-").to_lowercase()
}

/// `aa-bb-cc-dd-ee-ff` -> `aa:bb:cc:dd:ee:ff`.
pub fn bssid_to_colon(dashed: &str) -> String {
    dashed.replace('-', ":").to_lowercase()
}
