//! Focus bottom-left clients list and its fingerprint popup.
//!
//! Mirrors `focus_v2/clients_list.py`: `ClientsList` reconciles client rows
//! against a snapshot (skip when identical, remove missing, add new, update
//! stats in place), keeps the `CLIENTS (n)` border title and toggles the
//! deauth controls. `FingerprintModal` shows the vendor emoji/label and the
//! OUI prefix, clamping its offset back on-screen.

use wifit3_types::ClientIdentity;

pub const DEAUTH_GLYPH: &str = "✕";
pub const DEAUTH_TOOLTIP: &str = "Deauthenticate Client";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSnapshot {
    pub mac: String,
    pub signal: i32,
    pub packets: u64,
    pub fingerprint: Option<ClientIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    pub mac: String,
    pub signal: i32,
    pub packets: u64,
    pub fingerprint: Option<ClientIdentity>,
    pub power_text: String,
    pub packets_text: String,
    pub fp_glyph: String,
    pub fp_tooltip: Option<String>,
    pub deauth_button: String,
    pub deauth_tooltip: &'static str,
    pub deauth_disabled: bool,
}

impl ClientRow {
    fn from_snapshot(client: &ClientSnapshot, deauth_disabled: bool) -> Self {
        let (fp_glyph, fp_tooltip) = match &client.fingerprint {
            Some(fp) => (fp.emoji.clone(), Some(fp.label.clone())),
            None => (String::new(), None),
        };
        Self {
            mac: client.mac.clone(),
            signal: client.signal,
            packets: client.packets,
            fingerprint: client.fingerprint.clone(),
            power_text: client.signal.to_string(),
            packets_text: client.packets.to_string(),
            fp_glyph,
            fp_tooltip,
            deauth_button: DEAUTH_GLYPH.to_string(),
            deauth_tooltip: DEAUTH_TOOLTIP,
            deauth_disabled,
        }
    }

    /// Repaint power/packets in place only on a real change.
    pub fn update_stats(&mut self, power: i32, packets: u64) -> bool {
        let mut changed = false;
        if power != self.signal {
            self.signal = power;
            self.power_text = power.to_string();
            changed = true;
        }
        if packets != self.packets {
            self.packets = packets;
            self.packets_text = packets.to_string();
            changed = true;
        }
        changed
    }
}

#[derive(Debug, Clone, Default)]
pub struct ClientsList {
    rows: Vec<ClientRow>,
    last_snapshot: Option<Vec<ClientSnapshot>>,
    deauth_enabled: Option<bool>,
}

impl ClientsList {
    pub fn new(initial: &[ClientSnapshot]) -> Self {
        let rows = initial.iter().map(|client| ClientRow::from_snapshot(client, false)).collect();
        Self { rows, last_snapshot: None, deauth_enabled: None }
    }

    pub fn rows(&self) -> &[ClientRow] {
        &self.rows
    }

    pub fn row(&self, mac: &str) -> Option<&ClientRow> {
        self.rows.iter().find(|row| row.mac == mac)
    }

    pub fn deauth_enabled(&self) -> bool {
        self.deauth_enabled.unwrap_or(true)
    }

    pub fn title(&self) -> String {
        format!("CLIENTS ({})", self.rows.len())
    }

    /// Reconcile rows against `clients`; returns whether the snapshot changed.
    pub fn sync(&mut self, clients: &[ClientSnapshot]) -> bool {
        if self.last_snapshot.as_deref() == Some(clients) {
            return false;
        }
        self.last_snapshot = Some(clients.to_vec());
        let disabled = !self.deauth_enabled();
        self.rows.retain(|row| clients.iter().any(|client| client.mac == row.mac));
        for client in clients {
            match self.rows.iter_mut().find(|row| row.mac == client.mac) {
                Some(row) => {
                    row.update_stats(client.signal, client.packets);
                }
                None => self.rows.push(ClientRow::from_snapshot(client, disabled)),
            }
        }
        true
    }

    /// Enable/disable every deauth control (`✕`); no-op when unchanged.
    /// Returns whether the state changed.
    pub fn set_deauth_enabled(&mut self, enabled: bool) -> bool {
        if self.deauth_enabled == Some(enabled) {
            return false;
        }
        self.deauth_enabled = Some(enabled);
        let disabled = !enabled;
        for row in &mut self.rows {
            row.deauth_disabled = disabled;
        }
        true
    }

    /// Open the fingerprint popup when `mac` has a fingerprint.
    pub fn fingerprint_modal(&self, mac: &str, offset: (i32, i32)) -> Option<FingerprintModal> {
        let row = self.row(mac)?;
        let fingerprint = row.fingerprint.clone()?;
        Some(FingerprintModal::new(mac, fingerprint, offset))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintModal {
    pub mac: String,
    pub fingerprint: ClientIdentity,
    pub offset: (i32, i32),
}

impl FingerprintModal {
    pub fn new(mac: &str, fingerprint: ClientIdentity, offset: (i32, i32)) -> Self {
        Self { mac: mac.to_string(), fingerprint, offset }
    }

    /// Two popup lines: the fingerprint label and the OUI prefix (`mac[:8]`).
    pub fn lines(&self) -> Vec<String> {
        let oui: String = self.mac.chars().take(8).collect();
        vec![
            format!("{} {}", self.fingerprint.emoji, self.fingerprint.label),
            format!("OUI: {oui}"),
        ]
    }

    /// Clamp the popup offset so the box stays on screen once its size is known.
    pub fn clamp_offset(
        &mut self,
        width: i32,
        height: i32,
        outer_width: i32,
        outer_height: i32,
    ) -> (i32, i32) {
        let max_x = (width - outer_width).max(0);
        let max_y = (height - outer_height).max(0);
        let x = self.offset.0.max(0).min(max_x);
        let y = self.offset.1.max(0).min(max_y);
        self.offset = (x, y);
        self.offset
    }

    /// Esc/backdrop closes the popup without a result.
    pub fn cancel(self) -> Option<ClientIdentity> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(mac: &str, signal: i32, packets: u64, fp: Option<ClientIdentity>) -> ClientSnapshot {
        ClientSnapshot { mac: mac.into(), signal, packets, fingerprint: fp }
    }

    #[test]
    fn sync_adds_updates_removes_and_titles() {
        let fp = ClientIdentity::new("📱", "Apple iPhone");
        let mut list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, Some(fp.clone()))]);
        assert_eq!(list.title(), "CLIENTS (1)");
        let row = list.row("aa:bb:cc:dd:ee:01").expect("row");
        assert_eq!(row.power_text, "-40");
        assert_eq!(row.packets_text, "10");
        assert_eq!(row.fp_glyph, "📱");
        assert_eq!(row.fp_tooltip.as_deref(), Some("Apple iPhone"));
        assert_eq!(row.deauth_button, "✕");
        assert_eq!(row.deauth_tooltip, "Deauthenticate Client");

        // First sync processes, second identical snapshot is a no-op.
        let same = [snap("aa:bb:cc:dd:ee:01", -40, 10, Some(fp.clone()))];
        assert!(list.sync(&same));
        assert!(!list.sync(&same));

        // Stats change in place.
        let updated = [snap("aa:bb:cc:dd:ee:01", -30, 25, Some(fp.clone()))];
        assert!(list.sync(&updated));
        assert_eq!(list.row("aa:bb:cc:dd:ee:01").expect("row").signal, -30);
        assert_eq!(list.row("aa:bb:cc:dd:ee:01").expect("row").packets_text, "25");

        // Add one, drop the other.
        let swapped = [snap("aa:bb:cc:dd:ee:02", -55, 3, None)];
        assert!(list.sync(&swapped));
        assert_eq!(list.title(), "CLIENTS (1)");
        assert!(list.row("aa:bb:cc:dd:ee:01").is_none());
        let row = list.row("aa:bb:cc:dd:ee:02").expect("row");
        assert_eq!(row.fp_glyph, "");
        assert_eq!(row.fp_tooltip, None);
    }

    #[test]
    fn deauth_toggle_is_idempotent_and_updates_rows() {
        let mut list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, None)]);
        assert!(list.set_deauth_enabled(true));
        assert!(!list.set_deauth_enabled(true));
        assert!(list.set_deauth_enabled(false));
        assert!(!list.set_deauth_enabled(false));
        assert!(list.row("aa:bb:cc:dd:ee:01").expect("row").deauth_disabled);
        assert!(list.set_deauth_enabled(true));
        assert!(!list.row("aa:bb:cc:dd:ee:01").expect("row").deauth_disabled);
        // New rows inherit the current toggle state.
        list.set_deauth_enabled(false);
        list.sync(&[snap("aa:bb:cc:dd:ee:02", -50, 1, None)]);
        assert!(list.row("aa:bb:cc:dd:ee:02").expect("row").deauth_disabled);
    }

    #[test]
    fn fingerprint_modal_lines_clamp_and_cancel() {
        let fp = ClientIdentity::new("🖥", "Linux PC");
        let mut modal = FingerprintModal::new("aa:bb:cc:dd:ee:ff", fp.clone(), (100, 50));
        assert_eq!(modal.lines(), vec!["🖥 Linux PC".to_string(), "OUI: aa:bb:cc".to_string()]);
        assert_eq!(modal.clamp_offset(80, 24, 30, 4), (50, 20));
        assert_eq!(modal.clamp_offset(10, 2, 30, 4), (0, 0));
        assert_eq!(modal.cancel(), None);

        let list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, None)]);
        assert!(list.fingerprint_modal("aa:bb:cc:dd:ee:01", (1, 2)).is_none());
    }
}
