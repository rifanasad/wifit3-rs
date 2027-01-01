use super::*;

impl TableComponents {
    pub fn display_name(&self, bssid: &str, ssid: Option<&str>) -> String {
        let name = ssid.filter(|ssid| !ssid.is_empty()).unwrap_or(HIDDEN_SSID);
        match self.nicknames.get(&bssid.to_lowercase()).filter(|nick| !nick.is_empty()) {
            Some(nickname) => format!("{nickname} ({name})"),
            None => name.to_string(),
        }
    }

    pub fn row(&self, bssid: &str) -> Option<VaultTableRow> {
        let group = self.aps.get(bssid)?;
        let ssid = group.ssid.clone().unwrap_or_default();
        let name = self.display_name(bssid, group.ssid.as_deref());
        let badges = VaultBadges {
            psk: has_psk(&group.captures),
            psk_stale: self.stale.contains(bssid),
            pin: has_wps_pin(&group.captures),
            wep: has_wep_key(&group.captures),
        };
        let duplicate_ssid = self.ssid_counts().get(&ssid).copied().unwrap_or(0) > 1;
        let mut parts = vec![name.clone()];
        parts.extend(badges.labels().iter().map(|label| (*label).to_string()));
        if duplicate_ssid {
            parts.push(bssid.to_string());
        }
        Some(VaultTableRow {
            bssid: Bssid::parse(bssid).ok()?,
            ssid,
            name,
            badges,
            duplicate_ssid,
            text: parts.join(" "),
        })
    }

    pub fn rows(&self) -> Vec<VaultTableRow> {
        self.shown_bssids().iter().filter_map(|bssid| self.row(bssid)).collect()
    }

    fn ssid_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for group in self.aps.values() {
            *counts.entry(group.ssid.clone().unwrap_or_default()).or_insert(0) += 1;
        }
        counts
    }
}
