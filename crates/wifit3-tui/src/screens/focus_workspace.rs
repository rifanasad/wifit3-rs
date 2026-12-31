//! Headless workspace tying the Focus sub-components together.
//!
//! A lightweight view-model over [`CardEndpoint`], [`RouterEndpoint`],
//! [`ClientsList`], [`PacketDashboard`], [`LogBand`], [`TxDevicePicker`] and
//! [`CampaignControls`], plus the modal launch slots. `FocusScreen` owns one
//! and calls [`FocusWorkspace::set_target`] when its target changes so the
//! sub-components follow the selected AP without touching the screen's
//! existing snapshot/status contract.

use std::collections::BTreeMap;

use wifit3_types::{AccessPoint, IdSource};

use super::campaign_controls::CampaignControls;
use super::clients::{ClientSnapshot, ClientsList, FingerprintModal};
use super::decloak_modal::DecloakInputModal;
use super::endpoint_cards::{CardEndpoint, RouterEndpoint, RouterUpdate};
use super::enterprise_modal::EnterpriseModal;
use super::eviltwin_modal::EvilTwinModal;
use super::iface::{HostIface, display_name, truncate_ssid};
use super::log_band::LogBand;
use super::packet_dashboard::{PacketDashboard, dashboard_rows};
use super::portal_modal::PortalModal;
use super::tx_picker::TxDevicePicker;
use super::verify_menu::VerifyKeyMenu;
use super::wps_modal::WpsPinModal;

pub const HIDDEN_ESSID: &str = "‹hidden›";
const SSID_MAX_LEN: usize = 24;

#[derive(Debug, Clone)]
pub struct FocusWorkspace {
    pub router: RouterEndpoint,
    pub card: CardEndpoint,
    pub clients: ClientsList,
    pub dashboard: PacketDashboard,
    pub log: LogBand,
    pub picker: TxDevicePicker,
    pub controls: CampaignControls,
    pub wps: Option<WpsPinModal>,
    pub enterprise: Option<EnterpriseModal>,
    pub portal: Option<PortalModal>,
    pub eviltwin: Option<EvilTwinModal>,
    pub decloak: Option<DecloakInputModal>,
    pub verify_menu: Option<VerifyKeyMenu>,
    pub fingerprint: Option<FingerprintModal>,
    members: Vec<HostIface>,
    clients_snapshot: Vec<ClientSnapshot>,
    nickname: Option<String>,
}

impl Default for FocusWorkspace {
    fn default() -> Self {
        Self {
            router: RouterEndpoint::new(24, RouterUpdate::default()),
            card: CardEndpoint::new("no card", None, ""),
            clients: ClientsList::default(),
            dashboard: PacketDashboard::new(Vec::new()),
            log: LogBand::default(),
            picker: TxDevicePicker::default(),
            controls: CampaignControls::new(),
            wps: None,
            enterprise: None,
            portal: None,
            eviltwin: None,
            decloak: None,
            verify_menu: None,
            fingerprint: None,
            members: Vec::new(),
            clients_snapshot: Vec::new(),
            nickname: None,
        }
    }
}

/// `card_identity`: chipset text and own MAC for the pool (single card only).
pub fn card_identity(members: &[HostIface]) -> (String, Option<String>) {
    match members {
        [] => ("no card".to_string(), None),
        [only] => (display_name(only), only.mac_address.clone().filter(|mac| !mac.is_empty())),
        many => (format!("{} cards", many.len()), None),
    }
}

fn router_update(
    ap: Option<&AccessPoint>,
    guessid: Option<&str>,
    nickname: Option<&str>,
) -> RouterUpdate {
    let Some(ap) = ap else {
        return RouterUpdate::default();
    };
    let mut essid = match ap.ssid_displayable.as_deref().filter(|ssid| !ssid.is_empty()) {
        Some(ssid) => truncate_ssid(ssid, SSID_MAX_LEN),
        None => match guessid.filter(|guess| !guess.is_empty()) {
            Some(guess) => format!("{}?", truncate_ssid(guess, SSID_MAX_LEN)),
            None => HIDDEN_ESSID.to_string(),
        },
    };
    if let Some(nickname) = nickname.filter(|nick| !nick.is_empty()) {
        essid = truncate_ssid(&format!("{nickname} ({essid})"), SSID_MAX_LEN);
    }
    let summary = ap.identity.summary();
    RouterUpdate {
        essid,
        bssid: ap.bssid.to_string(),
        channel: ap.channel.get(),
        power_dbm: ap.signal(),
        signal: None,
        wps: ap.wps,
        has_m1: ap.identity.has_source(IdSource::WscM1),
        probing: false,
        probe_disabled: false,
        identity: summary.clone(),
        identity_details: (!summary.is_empty()).then_some(summary),
    }
}

impl FocusWorkspace {
    pub fn set_members(&mut self, members: &[HostIface]) {
        self.members = members.to_vec();
        let (chipset, bssid) = card_identity(members);
        self.card = CardEndpoint::new(&chipset, bssid.as_deref(), "");
    }

    pub fn set_clients(&mut self, clients: &[ClientSnapshot]) {
        self.clients_snapshot = clients.to_vec();
    }

    pub fn set_nickname(&mut self, nickname: Option<&str>) {
        self.nickname = nickname.map(str::to_string);
    }

    /// Point the workspace at `ap` (or clear it): router values, dashboard rows
    /// and TX picker follow the target and the stored pool/clients.
    pub fn set_target(&mut self, ap: Option<&AccessPoint>, guessid: Option<&str>) {
        let next = router_update(ap, guessid, self.nickname.as_deref());
        self.router.update(next);
        let channel = ap.map(|ap| ap.channel.get());
        let locked = self.controls.current().is_some();
        let current = self.members.first().cloned();
        self.picker.sync(&self.members, channel, current.as_ref(), locked);
        match ap {
            Some(ap) => {
                let bssid = ap.bssid.to_string();
                self.dashboard.reconfigure(dashboard_rows(ap), Some(&bssid), None);
                self.clients.sync(&self.clients_snapshot);
            }
            None => {
                self.dashboard.reconfigure(Vec::new(), None, None);
                self.clients.sync(&[]);
            }
        }
    }

    /// One dashboard sampling tick plus optional live packet-stat deltas.
    pub fn tick(&mut self, live: Option<&BTreeMap<String, u64>>) {
        self.dashboard.tick(live);
    }

    /// Append a log band line.
    pub fn log_line(&mut self, line: impl Into<String>) {
        self.log.write(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::clients::ClientSnapshot;
    use crate::screens::iface::FakeMacSupport;
    use wifit3_types::Bssid;

    fn ap() -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
        ap.ssid = Some("Alpha".into());
        ap.ssid_displayable = Some("Alpha".into());
        ap.channel = 6.into();
        ap.wps = true;
        ap
    }

    fn iface(name: &str, mac: &str) -> HostIface {
        HostIface {
            name: name.into(),
            chipset: Some(name.to_ascii_uppercase()),
            supported_channels: vec![6],
            fake_mac: FakeMacSupport::Spoofable,
            mac_address: Some(mac.into()),
            ..HostIface::default()
        }
    }

    #[test]
    fn target_configures_router_dashboard_clients_and_picker() {
        let mut ws = FocusWorkspace::default();
        ws.set_members(&[iface("w0", "02:00:00:00:00:01")]);
        ws.set_clients(&[ClientSnapshot {
            mac: "aa:bb:cc:dd:ee:01".into(),
            signal: -40,
            packets: 3,
            fingerprint: None,
        }]);
        assert_eq!(ws.card.chipset(), "W0");
        assert_eq!(ws.card.bssid(), Some("02:00:00:00:00:01"));
        ws.set_target(Some(&ap()), None);
        assert_eq!(ws.router.state.essid, "Alpha");
        assert_eq!(ws.router.state.channel, 6);
        assert!(ws.router.state.wps);
        assert!(!ws.router.state.has_m1);
        assert_eq!(ws.clients.title(), "CLIENTS (1)");
        let keys: Vec<&str> = ws.dashboard.rows().iter().map(|row| row.key).collect();
        assert!(keys.contains(&"eapol"));
        assert!(!ws.dashboard.rows().is_empty());
        assert!(!ws.picker.can_open());
        ws.tick(None);
        assert!(ws.dashboard.history("beacon").is_some());

        ws.set_target(None, None);
        assert_eq!(ws.router.state.essid, "");
        assert!(ws.dashboard.rows().is_empty());
        assert_eq!(ws.clients.title(), "CLIENTS (0)");
    }

    #[test]
    fn hidden_and_nickname_essid_follow_baseline() {
        let mut ws = FocusWorkspace::default();
        let mut hidden = ap();
        hidden.ssid_displayable = None;
        hidden.ssid = None;
        ws.set_target(Some(&hidden), Some("Alpha"));
        assert_eq!(ws.router.state.essid, "Alpha?");
        ws.set_target(Some(&hidden), None);
        assert_eq!(ws.router.state.essid, "‹hidden›");
        ws.set_nickname(Some("Home"));
        ws.set_target(Some(&ap()), None);
        assert_eq!(ws.router.state.essid, "Home (Alpha)");
        assert_eq!(card_identity(&[]).0, "no card");
        assert_eq!(card_identity(&[iface("w0", ""), iface("w1", "")]).0, "2 cards");
    }
}
