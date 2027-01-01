//! Shared host/channel/BSSID form for the EvilTwin, Enterprise and Portal modals.
//!
//! Mirrors the common wiring in `eviltwin_modal.py`, `enterprise_modal.py`
//! and `portal_modal.py`: eligible hosts sorted by fake-MAC rank, a channel
//! list filtered for DFS (unless the target is there), the target-locked
//! single-card channel, and the non-spoofable BSSID lock.

use super::campaign_inputs::csa_target_channel;
use super::iface::{
    FakeMacSupport, HostIface, channel_allowed, display_name, fake_mac_rank, plus_one_bssid,
    random_bssid, valid_bssid,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostForm {
    pub target_bssid: String,
    pub target_channel: u8,
    pub single: bool,
    pub hosts: Vec<HostIface>,
    pub members: Vec<HostIface>,
    pub selected_host: usize,
    pub selected_punter: usize,
    pub channel: u8,
    pub bssid_text: String,
    prefer_csa: bool,
}

impl HostForm {
    pub fn new(
        target_bssid: &str,
        target_channel: u8,
        members: &[HostIface],
        prefer_csa: bool,
    ) -> Self {
        let mut hosts: Vec<HostIface> =
            members.iter().filter(|iface| iface.fake_mac.can_host()).cloned().collect();
        hosts.sort_by_key(fake_mac_rank);
        let single = members.len() == 1;
        let selected_punter = hosts
            .first()
            .and_then(|twin| {
                members
                    .iter()
                    .position(|iface| iface.name != twin.name)
                    .or_else(|| members.iter().position(|iface| iface.name == twin.name))
            })
            .unwrap_or(0);
        let mut form = Self {
            target_bssid: target_bssid.to_string(),
            target_channel,
            single,
            hosts,
            members: members.to_vec(),
            selected_host: 0,
            selected_punter,
            channel: target_channel,
            bssid_text: String::new(),
            prefer_csa,
        };
        form.channel = form.default_channel();
        form.bssid_text = form.default_bssid();
        form.sync_bssid_field();
        form
    }

    pub fn host(&self) -> Option<&HostIface> {
        self.hosts.get(self.selected_host)
    }

    pub fn host_names(&self) -> Vec<String> {
        self.hosts.iter().map(display_name).collect()
    }

    pub fn selected_host_name(&self) -> Option<&str> {
        self.host().map(|iface| iface.name.as_str())
    }

    pub fn punter_names(&self) -> Vec<String> {
        self.members.iter().map(display_name).collect()
    }

    pub fn selected_punter_name(&self) -> Option<&str> {
        self.members.get(self.selected_punter).map(|iface| iface.name.as_str())
    }

    /// Whether the selected host/twin and selected punter are the same card
    /// (also true when both are absent, matching `None is None` in Python).
    pub fn same_host_and_punter(&self) -> bool {
        self.selected_host_name() == self.selected_punter_name()
    }

    /// Channel choices for the selected host: target-locked when single,
    /// otherwise the host's channels minus DFS unless the target is there.
    pub fn channel_options(&self) -> Vec<u8> {
        if self.single {
            return vec![self.target_channel];
        }
        let channels: Vec<u8> = match self.host() {
            Some(host) => host.supported_channels.clone(),
            None => vec![self.target_channel],
        };
        channels.into_iter().filter(|&ch| channel_allowed(ch, self.target_channel)).collect()
    }

    pub fn channel_options_labeled(&self) -> Vec<(String, u8)> {
        self.channel_options()
            .into_iter()
            .map(|channel| (self.channel_label(channel), channel))
            .collect()
    }

    pub fn channel_label(&self, channel: u8) -> String {
        if channel == self.target_channel {
            format!("{channel} (target)")
        } else {
            channel.to_string()
        }
    }

    pub fn default_channel(&self) -> u8 {
        if self.single {
            return self.target_channel;
        }
        let channels: Vec<u8> = match self.host() {
            Some(host) => host.supported_channels.clone(),
            None => vec![self.target_channel],
        };
        if self.prefer_csa {
            let decoy = csa_target_channel(self.target_channel);
            for candidate in [decoy, self.target_channel] {
                if channels.contains(&candidate) {
                    return candidate;
                }
            }
        } else if channels.contains(&self.target_channel) {
            return self.target_channel;
        }
        channels.first().copied().unwrap_or(self.target_channel)
    }

    pub fn default_bssid(&self) -> String {
        if self.single { plus_one_bssid(&self.target_bssid) } else { self.target_bssid.clone() }
    }

    pub fn spoofable(&self) -> bool {
        self.host().is_some_and(|iface| iface.fake_mac == FakeMacSupport::Spoofable)
    }

    pub fn bssid_disabled(&self) -> bool {
        !self.spoofable()
    }

    pub fn sync_bssid_field(&mut self) {
        if self.spoofable() {
            return;
        }
        let target = self.target_bssid.clone();
        let value = self.host().map(|host| {
            host.mac_address.clone().filter(|mac| !mac.is_empty()).unwrap_or_else(|| target.clone())
        });
        if let Some(value) = value {
            self.bssid_text = value;
        }
    }

    /// Select a host by its sorted index; recomputes channel + BSSID field.
    pub fn select_host(&mut self, index: usize) -> bool {
        if index >= self.hosts.len() {
            return false;
        }
        self.selected_host = index;
        self.channel = self.default_channel();
        self.sync_bssid_field();
        true
    }

    pub fn select_punter(&mut self, index: usize) -> bool {
        if index >= self.members.len() {
            return false;
        }
        self.selected_punter = index;
        true
    }

    /// Select a channel from the current option list.
    pub fn select_channel(&mut self, channel: u8) -> bool {
        if self.single || !self.channel_options().contains(&channel) {
            return false;
        }
        self.channel = channel;
        true
    }

    pub fn bssid_same(&mut self) -> bool {
        if self.bssid_disabled() {
            return false;
        }
        self.bssid_text = self.target_bssid.clone();
        true
    }

    pub fn bssid_plus_one(&mut self) -> bool {
        if self.bssid_disabled() {
            return false;
        }
        self.bssid_text = plus_one_bssid(&self.target_bssid);
        true
    }

    pub fn bssid_random(&mut self, bytes: [u8; 5]) -> bool {
        if self.bssid_disabled() {
            return false;
        }
        self.bssid_text = random_bssid(bytes);
        true
    }

    pub fn validated_bssid(&self) -> Option<String> {
        valid_bssid(&self.bssid_text)
    }
}

#[cfg(test)]
mod tests;
