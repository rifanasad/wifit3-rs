//! The CSA decoy channel (`campaigns/eviltwin/campaign.py::csa_target_channel`,
//! shared with the deauth campaign's CSA-only path).

/// `preferred` when set and not `ap_channel`, else a valid decoy in the AP's
/// own band it isn't on (a CSA to `ap_channel` itself does nothing, so
/// `preferred == ap_channel` also falls back).
pub fn csa_target_channel(ap_channel: u8, preferred: Option<u8>) -> u8 {
    if let Some(preferred) = preferred {
        if preferred != ap_channel {
            return preferred;
        }
    }
    if ap_channel > 14 {
        // 5 GHz: the target stays in-band.
        return if ap_channel == 36 { 40 } else { 36 };
    }
    if ap_channel == 1 { 6 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csa_target_channel_mirrors_the_baseline() {
        assert_eq!(csa_target_channel(1, None), 6); // 2.4G decoy
        assert_eq!(csa_target_channel(11, None), 1);
        assert_eq!(csa_target_channel(36, None), 40); // 5G target stays in-band
        assert_eq!(csa_target_channel(44, None), 36);
        // A preferred channel wins unless it is the AP's own.
        assert_eq!(csa_target_channel(6, Some(11)), 11);
        assert_eq!(csa_target_channel(6, Some(6)), 1);
    }
}
