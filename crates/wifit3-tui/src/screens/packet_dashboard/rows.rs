use wifit3_types::AccessPoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashboardRow {
    pub key: &'static str,
    pub label: &'static str,
    pub color: &'static str,
    pub peak: u64,
    pub as_rate: bool,
}

pub const BEACON: DashboardRow =
    DashboardRow { key: "beacon", label: "beacon", color: "cyan", peak: 10, as_rate: true };
pub const DATA: DashboardRow =
    DashboardRow { key: "data", label: "data", color: "blue", peak: 240, as_rate: true };
pub const WEP_IV: DashboardRow =
    DashboardRow { key: "wep_iv", label: "wep iv", color: "green", peak: 120, as_rate: true };
pub const EAPOL: DashboardRow =
    DashboardRow { key: "eapol", label: "eapol", color: "green", peak: 4, as_rate: false };
pub const INJECT: DashboardRow =
    DashboardRow { key: "inject", label: "inject", color: "orange1", peak: 30, as_rate: true };
pub const DEAUTH: DashboardRow =
    DashboardRow { key: "deauth", label: "deauth", color: "red", peak: 12, as_rate: true };

/// The 5 dashboard rows for this target's family.
pub fn dashboard_rows(ap: &AccessPoint) -> Vec<DashboardRow> {
    let enc = ap.encryption.to_ascii_uppercase();
    let mut rows = vec![BEACON, DATA];
    if enc == "WEP" {
        rows.push(WEP_IV);
    } else if !enc.is_empty() && enc != "OPEN" {
        rows.push(EAPOL);
    }
    rows.extend([INJECT, DEAUTH]);
    rows
}
