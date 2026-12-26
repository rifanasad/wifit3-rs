//! Channel helpers: operating class, DFS and band from a channel number (`dot11.chan`).

use crate::error::{ProtocolError, Result};

/// Global operating class (802.11-2020 Table E-4) for a 20 MHz channel.
pub fn channel_operating_class(channel: i32) -> Result<u8> {
    if (1..=13).contains(&channel) {
        return Ok(81);
    }
    if channel == 14 {
        return Ok(82);
    }
    if (36..=48).contains(&channel) {
        return Ok(115);
    }
    if (52..=64).contains(&channel) {
        return Ok(118);
    }
    if (100..=144).contains(&channel) {
        return Ok(121);
    }
    if (149..=177).contains(&channel) {
        return Ok(125);
    }
    Err(ProtocolError::OperatingClassUnmapped(channel))
}

/// True for a 5 GHz DFS channel (UNII-2 52-64, UNII-2e 100-144).
pub const fn is_dfs_channel(channel: i32) -> bool {
    (channel >= 52 && channel <= 64) || (channel >= 100 && channel <= 144)
}

/// True when both channels sit in the same band (2.4 GHz <= 14, 5 GHz > 14).
pub const fn same_band(channel_a: i32, channel_b: i32) -> bool {
    (channel_a <= 14) == (channel_b <= 14)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operating_classes_match_annex_e() {
        assert_eq!(channel_operating_class(1), Ok(81));
        assert_eq!(channel_operating_class(13), Ok(81));
        assert_eq!(channel_operating_class(14), Ok(82));
        assert_eq!(channel_operating_class(36), Ok(115));
        assert_eq!(channel_operating_class(64), Ok(118));
        assert_eq!(channel_operating_class(100), Ok(121));
        assert_eq!(channel_operating_class(157), Ok(125));
        assert_eq!(
            channel_operating_class(200),
            Err(ProtocolError::OperatingClassUnmapped(200))
        );
    }

    #[test]
    fn band_and_dfs_helpers_match_baseline() {
        assert!(same_band(1, 11));
        assert!(same_band(36, 157));
        assert!(!same_band(6, 36));
        assert!(!same_band(14, 36));
        assert!(is_dfs_channel(52));
        assert!(is_dfs_channel(144));
        assert!(!is_dfs_channel(149));
    }
}
