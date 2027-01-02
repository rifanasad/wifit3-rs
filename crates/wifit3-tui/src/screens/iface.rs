//! Card-pool seam types shared by the Focus endpoints and modals.
//!
//! Mirrors the fields the baseline `WlanInterface`/`Driver` expose to the UI
//! (`name`, chipset/product naming, supported channels, fake-MAC support and
//! MAC address). Real drivers plug in by building a [`HostIface`]; tests build
//! them directly, so none of this needs radio hardware.

use crate::widgets::is_dfs_channel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FakeMacSupport {
    Unimplemented,
    #[default]
    None,
    FixedMac,
    Spoofable,
}

impl FakeMacSupport {
    /// Lower is more attack-capable (`fake_mac_rank` in `wlan/array.py`).
    pub fn rank(self) -> u8 {
        match self {
            Self::Spoofable => 0,
            Self::FixedMac => 1,
            Self::None => 2,
            Self::Unimplemented => 3,
        }
    }

    /// Cards that can host an EvilTwin/Enterprise/Portal twin.
    pub fn can_host(self) -> bool {
        matches!(self, Self::Spoofable | Self::FixedMac)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostIface {
    pub name: String,
    /// Driver-refined product name (`driver.product_name` in the baseline).
    pub driver_product_name: Option<String>,
    /// Static product name.
    pub product_name: Option<String>,
    pub chipset: Option<String>,
    pub description: Option<String>,
    pub supported_channels: Vec<u8>,
    pub fake_mac: FakeMacSupport,
    pub mac_address: Option<String>,
    pub current_channel: Option<u8>,
}

/// Human name for a card: driver product name, static product name, chipset,
/// else `"card"`.
pub fn display_name(iface: &HostIface) -> String {
    iface
        .driver_product_name
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| iface.product_name.as_deref().filter(|value| !value.is_empty()))
        .or_else(|| iface.chipset.as_deref().filter(|value| !value.is_empty()))
        .unwrap_or("card")
        .to_string()
}

pub fn fake_mac_rank(iface: &HostIface) -> u8 {
    iface.fake_mac.rank()
}

/// Bands present in a channel set: `2.4 GHz`, `5 GHz` or both, empty for none.
pub fn band_label(channels: &[u8]) -> String {
    let mut sorted = channels.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let has_24 = sorted.iter().any(|&channel| channel <= 14);
    let has_5 = sorted.iter().any(|&channel| channel > 14);
    match (has_24, has_5) {
        (true, true) => "2.4 GHz + 5 GHz".to_string(),
        (true, false) => "2.4 GHz".to_string(),
        (false, true) => "5 GHz".to_string(),
        (false, false) => String::new(),
    }
}

/// DFS channels allowed only when the target itself transmits there.
pub fn channel_allowed(channel: u8, target: u8) -> bool {
    channel == target || !is_dfs_channel(channel)
}

/// Baseline `_plus_one`: bump the last hex digit of a BSSID, wrapping at 16.
pub fn plus_one_bssid(bssid: &str) -> String {
    if bssid.is_empty() {
        return String::new();
    }
    let (head, last) = bssid.split_at(bssid.len() - 1);
    let bumped = last
        .chars()
        .next()
        .and_then(|ch| ch.to_digit(16))
        .map(|digit| format!("{:x}", (digit + 1) % 16))
        .unwrap_or_else(|| last.to_string());
    format!("{head}{bumped}")
}

/// Random BSSID with the locally-administered prefix `02:`. The five random
/// bytes are injected (`os.urandom(5)` in the baseline) so tests are stable.
pub fn random_bssid(bytes: [u8; 5]) -> String {
    let mut out = String::from("02");
    for byte in bytes {
        out.push_str(&format!(":{byte:02x}"));
    }
    out
}

/// Trimmed lowercase MAC form, or `None` when it does not match
/// `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`.
pub fn valid_bssid(text: &str) -> Option<String> {
    let bssid = text.trim().to_ascii_lowercase();
    let parts: Vec<&str> = bssid.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let ok =
        parts.iter().all(|part| part.len() == 2 && part.chars().all(|ch| ch.is_ascii_hexdigit()));
    ok.then_some(bssid)
}

/// Ellipsize an SSID that overflows the endpoint width (baseline default 24).
pub fn truncate_ssid(ssid: &str, max_len: usize) -> String {
    let count = ssid.chars().count();
    if count <= max_len {
        return ssid.to_string();
    }
    let keep: String = ssid.chars().take(max_len.saturating_sub(1)).collect();
    format!("{}…", keep.trim_end())
}

/// Python's `round` is half-to-even; baseline layout math depends on it.
pub fn round_ties_even(value: f64) -> i64 {
    value.round_ties_even() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_name_prefers_driver_then_product_then_chipset() {
        let mut iface = HostIface::default();
        assert_eq!(display_name(&iface), "card");
        iface.chipset = Some("MT7921".into());
        assert_eq!(display_name(&iface), "MT7921");
        iface.product_name = Some("Alfa".into());
        assert_eq!(display_name(&iface), "Alfa");
        iface.driver_product_name = Some("Alfa AWUS".into());
        assert_eq!(display_name(&iface), "Alfa AWUS");
    }

    #[test]
    fn fake_mac_ranks_and_can_host_match_baseline() {
        assert_eq!(FakeMacSupport::Spoofable.rank(), 0);
        assert_eq!(FakeMacSupport::FixedMac.rank(), 1);
        assert_eq!(FakeMacSupport::None.rank(), 2);
        assert_eq!(FakeMacSupport::Unimplemented.rank(), 3);
        assert!(FakeMacSupport::Spoofable.can_host());
        assert!(FakeMacSupport::FixedMac.can_host());
        assert!(!FakeMacSupport::None.can_host());
        assert!(!FakeMacSupport::Unimplemented.can_host());
    }

    #[test]
    fn band_label_matches_baseline() {
        assert_eq!(band_label(&[]), "");
        assert_eq!(band_label(&[1, 6, 11]), "2.4 GHz");
        assert_eq!(band_label(&[36, 149]), "5 GHz");
        assert_eq!(band_label(&[6, 36, 44]), "2.4 GHz + 5 GHz");
    }

    #[test]
    fn bssid_helpers_match_baseline() {
        assert_eq!(plus_one_bssid("aa:bb:cc:dd:ee:0f"), "aa:bb:cc:dd:ee:00");
        assert_eq!(plus_one_bssid("aa:bb:cc:dd:ee:3a"), "aa:bb:cc:dd:ee:3b");
        assert_eq!(random_bssid([0, 1, 2, 3, 4]), "02:00:01:02:03:04");
        assert_eq!(valid_bssid("  AA:BB:CC:DD:EE:FF "), Some("aa:bb:cc:dd:ee:ff".to_string()));
        assert_eq!(valid_bssid("aa:bb:cc:dd:ee"), None);
        assert_eq!(valid_bssid("aa:bb:cc:dd:ee:gg"), None);
    }

    #[test]
    fn truncate_ssid_ellipsizes_with_rstrip() {
        assert_eq!(truncate_ssid("short", 24), "short");
        let long = "abcdefghijklmnopqrstuvwxyz";
        assert_eq!(truncate_ssid(long, 24), "abcdefghijklmnopqrstuvw…");
        assert_eq!(round_ties_even(2.5), 2);
        assert_eq!(round_ties_even(3.5), 4);
    }
}
