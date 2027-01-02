use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot};
use crate::widgets::EncryptionType;

use super::state::ScannerScreen;

const BINDINGS: &[(Key, &str)] = &[
    (Key::Up, "scanner:prev"),
    (Key::Down, "scanner:next"),
    (Key::Home, "scanner:top"),
    (Key::End, "scanner:bottom"),
    (Key::Enter, "scanner:open-focus"),
    (Key::Char('v'), "scanner:open-vault"),
    (Key::Char('s'), "scanner:cycle-sort"),
    (Key::Char('o'), "scanner:toggle-sort-dir"),
    (Key::Char('e'), "scanner:cycle-encryption"),
    (Key::Char('p'), "scanner:cycle-power"),
    (Key::Char('h'), "scanner:toggle-hide-silenced"),
];

impl Screen for ScannerScreen {
    fn id(&self) -> &'static str {
        "scanner"
    }

    fn bindings(&self) -> &'static [(Key, &'static str)] {
        BINDINGS
    }

    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> Result<ControlFlow, ScreenError> {
        let Event::Action(action) = event else {
            return Ok(ControlFlow::Continue);
        };
        match action.as_str() {
            "scanner:prev" | "scanner:next" | "scanner:top" | "scanner:bottom" => {
                self.move_selection(&action);
            }
            "scanner:cycle-sort" => {
                self.sort_column = self.sort_column.next();
                self.clamp_selection();
                self.status = format!("sort {}", self.sort_column.label());
            }
            "scanner:toggle-sort-dir" => {
                self.sort_reverse = !self.sort_reverse;
                self.clamp_selection();
                self.status = if self.sort_reverse { "sort desc" } else { "sort asc" }.to_string();
            }
            "scanner:cycle-encryption" => {
                self.filter.encryption = self.filter.encryption.next();
                self.selected = 0;
                self.status = format!("encrypt {}", self.filter.encryption.label());
            }
            "scanner:cycle-power" => {
                self.cycle_power();
                self.status = match self.filter.min_signal {
                    Some(value) => format!("power >{value}"),
                    None => "power all".to_string(),
                };
            }
            "scanner:toggle-hide-silenced" => {
                self.filter.hide_silenced = !self.filter.hide_silenced;
                self.clamp_selection();
                self.status =
                    if self.filter.hide_silenced { "hide silenced" } else { "show silenced" }
                        .to_string();
            }
            "scanner:open-focus" => {
                if self.selected_ap().is_some() {
                    self.status = "opening focus".to_string();
                    ctx.navigate(Navigation::Push("focus"))
                        .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
                } else {
                    self.status = "no AP selected".to_string();
                }
            }
            "scanner:open-vault" => {
                self.status = "opening vault".to_string();
                ctx.navigate(Navigation::Push("vault"))
                    .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
            }
            _ => {}
        }
        Ok(ControlFlow::Continue)
    }

    fn snapshot(&self) -> ScreenSnapshot {
        let rows = self.visible();
        let mut snapshot = ScreenSnapshot::new(self.id(), "Scanner");
        snapshot = snapshot.with_line(format!(
            "sort={} dir={} enc={} power={:?} hide_silenced={} selected={} status={}",
            self.sort_column.label(),
            if self.sort_reverse { "desc" } else { "asc" },
            self.filter.encryption.label(),
            self.filter.min_signal,
            self.filter.hide_silenced,
            self.selected,
            self.status
        ));
        for (index, ap) in rows.iter().enumerate() {
            let cursor = if index == self.selected { ">" } else { " " };
            let ssid = ap.ssid.as_deref().unwrap_or("<hidden>");
            snapshot = snapshot.with_line(format!(
                "{cursor} {} {} ch{} sig{} [{}]",
                ap.bssid,
                ssid,
                ap.channel.get(),
                ap.signal(),
                EncryptionType::from_ap(ap).label()
            ));
        }
        snapshot
    }
}
