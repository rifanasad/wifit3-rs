//! Enterprise launch modal: rogue-AP interface, channel, BSSID, inner method.
//!
//! Mirrors `focus_v2/enterprise_modal.py`. Unlike EvilTwin, mirroring the
//! target's BSSID on its channel is allowed (no collision check).

use super::campaign_inputs::EnterpriseInput;
use super::host_form::HostForm;
use super::iface::HostIface;

pub const TITLE: &str = "Enterprise";
pub const INVALID_BSSID: &str = "Invalid BSSID";
pub const INNER_METHODS: [(&str, &str); 4] = [
    ("Balanced (GTC, MSCHAPv2, MD5)", "balanced"),
    ("Speed (MSCHAPv2 first)", "speed"),
    ("Weakest", "weakest"),
    ("GTC downgrade", "gtc_downgrade"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseModal {
    pub form: HostForm,
    pub inner_index: usize,
    warn: Option<String>,
}

impl EnterpriseModal {
    pub fn new(target_bssid: &str, target_channel: u8, members: &[HostIface]) -> Self {
        Self {
            form: HostForm::new(target_bssid, target_channel, members, false),
            inner_index: 0,
            warn: None,
        }
    }

    pub fn title(&self) -> &'static str {
        TITLE
    }

    pub fn inner_labels() -> Vec<&'static str> {
        INNER_METHODS.iter().map(|(label, _)| *label).collect()
    }

    pub fn inner_strategy(&self) -> &'static str {
        INNER_METHODS[self.inner_index].1
    }

    pub fn warn(&self) -> Option<&str> {
        self.warn.as_deref()
    }

    pub fn set_inner_index(&mut self, index: usize) -> bool {
        if index >= INNER_METHODS.len() {
            return false;
        }
        self.inner_index = index;
        true
    }

    pub fn select_host(&mut self, index: usize) -> bool {
        self.form.select_host(index)
    }

    pub fn select_channel(&mut self, channel: u8) -> bool {
        self.form.select_channel(channel)
    }

    pub fn bssid_same(&mut self) -> bool {
        self.form.bssid_same()
    }

    pub fn bssid_plus_one(&mut self) -> bool {
        self.form.bssid_plus_one()
    }

    pub fn bssid_random(&mut self, bytes: [u8; 5]) -> bool {
        self.form.bssid_random(bytes)
    }

    pub fn set_bssid_text(&mut self, text: &str) {
        self.form.bssid_text = text.to_string();
    }

    /// Start: validate the BSSID and emit the typed choice.
    pub fn submit(&mut self) -> Result<EnterpriseInput, String> {
        let Some(bssid) = self.form.validated_bssid() else {
            self.warn = Some(INVALID_BSSID.to_string());
            return Err(INVALID_BSSID.to_string());
        };
        self.warn = None;
        Ok(EnterpriseInput::new(
            self.form.form_host_name(),
            self.form.channel,
            bssid,
            self.inner_strategy(),
        ))
    }

    /// Cancel dismisses with no input.
    pub fn cancel(self) -> Option<EnterpriseInput> {
        None
    }
}

impl HostForm {
    fn form_host_name(&self) -> Option<String> {
        self.selected_host_name().map(str::to_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::iface::FakeMacSupport;

    fn iface(name: &str, channels: &[u8], fake_mac: FakeMacSupport) -> HostIface {
        HostIface {
            name: name.into(),
            chipset: Some(name.to_ascii_uppercase()),
            supported_channels: channels.to_vec(),
            fake_mac,
            ..HostIface::default()
        }
    }

    #[test]
    fn defaults_mirror_target_and_allow_same_bssid() {
        let members = vec![
            iface("w0", &[6, 36], FakeMacSupport::Spoofable),
            iface("w1", &[6], FakeMacSupport::Spoofable),
        ];
        let mut modal = EnterpriseModal::new("00:00:00:00:00:01", 6, &members);
        assert_eq!(modal.title(), "Enterprise");
        assert_eq!(modal.form.channel, 6);
        assert_eq!(modal.form.bssid_text, "00:00:00:00:00:01");
        assert_eq!(modal.inner_strategy(), "balanced");
        assert_eq!(EnterpriseModal::inner_labels()[0], "Balanced (GTC, MSCHAPv2, MD5)");
        assert!(modal.set_inner_index(3));
        let input = modal.submit().expect("enterprise input");
        assert_eq!(input.host_iface.as_deref(), Some("w0"));
        assert_eq!(input.host_channel, 6);
        assert_eq!(input.host_bssid, "00:00:00:00:00:01");
        assert_eq!(input.inner_strategy, "gtc_downgrade");
        assert_eq!(input.strategy, "peap");
    }

    #[test]
    fn single_card_locks_channel_and_plus_ones_bssid() {
        let members = vec![iface("w0", &[6, 36], FakeMacSupport::Spoofable)];
        let modal = EnterpriseModal::new("00:00:00:00:0a:0f", 6, &members);
        assert_eq!(modal.form.channel, 6);
        assert_eq!(modal.form.bssid_text, "00:00:00:00:0a:00");
        assert_eq!(modal.form.channel_options(), vec![6]);
    }

    #[test]
    fn invalid_bssid_errors_and_valid_is_normalized() {
        let members = vec![iface("w0", &[6], FakeMacSupport::Spoofable)];
        let mut modal = EnterpriseModal::new("00:00:00:00:00:01", 6, &members);
        modal.set_bssid_text("nope");
        assert_eq!(modal.submit().unwrap_err(), "Invalid BSSID");
        assert_eq!(modal.warn(), Some("Invalid BSSID"));
        modal.set_bssid_text("  AA:BB:CC:DD:EE:FF ");
        let input = modal.submit().expect("valid");
        assert_eq!(input.host_bssid, "aa:bb:cc:dd:ee:ff");
        assert_eq!(modal.warn(), None);
    }

    #[test]
    fn host_change_updates_channel_and_non_spoofable_bssid() {
        let mut fixed = iface("w0", &[6], FakeMacSupport::FixedMac);
        fixed.mac_address = Some("02:11:22:33:44:55".into());
        let members = vec![fixed, iface("w1", &[36, 44], FakeMacSupport::Spoofable)];
        let mut modal = EnterpriseModal::new("00:00:00:00:00:01", 6, &members);
        // w1 (spoofable) sorts first, target channel not in [36,44] -> first channel.
        assert_eq!(modal.form.selected_host_name(), Some("w1"));
        assert_eq!(modal.form.channel, 36);
        assert!(!modal.form.bssid_disabled());
        // Switch to fixed host.
        assert!(modal.select_host(1));
        assert_eq!(modal.form.selected_host_name(), Some("w0"));
        assert_eq!(modal.form.channel, 6);
        assert!(modal.form.bssid_disabled());
        assert_eq!(modal.form.bssid_text, "02:11:22:33:44:55");
        assert_eq!(modal.cancel(), None);
    }
}
