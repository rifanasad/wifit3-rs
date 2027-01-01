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
mod tests;
