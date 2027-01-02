//! Verify dropdown: one row per stored credential of the target.
//!
//! Mirrors `focus_v2/verify_menu.py`. Prompts are `"{kind}: {key_text}"`
//! padded to `value_width + 4` with the newest-capture date right-aligned and
//! dim in the baseline; here the date is plain right-aligned text. Dates use
//! UTC civil time (baseline `time.localtime` is local time, documented typed
//! difference) and `now` is injected so tests stay deterministic.

use wifit3_types::{CaptureType, credential_name};

pub const EMPTY_PIN_LABEL: &str = "<empty>";
const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyKey {
    pub kind: CaptureType,
    pub value: String,
    pub timestamp: Option<i64>,
}

impl VerifyKey {
    pub fn new(kind: CaptureType, value: &str, timestamp: Option<i64>) -> Self {
        Self { kind, value: value.to_string(), timestamp }
    }
}

/// A WEP key as printable ASCII when every byte is `0x20..0x7f`, else `None`.
pub fn wep_key_ascii(key_hex: &str) -> Option<String> {
    let bytes = hex_bytes(key_hex)?;
    if bytes.is_empty() || !bytes.iter().all(|&byte| (0x20..0x7f).contains(&byte)) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    for pair in chars.chunks(2) {
        let hi = pair[0].to_digit(16)?;
        let lo = pair[1].to_digit(16)?;
        bytes.push((hi * 16 + lo) as u8);
    }
    Some(bytes)
}

/// The key as the user types it: WEP in ASCII when printable, else hex.
pub fn key_text(key: &VerifyKey) -> String {
    match key.kind {
        CaptureType::Wep => wep_key_ascii(&key.value).unwrap_or_else(|| key.value.clone()),
        CaptureType::WpsPin => {
            if key.value.is_empty() {
                EMPTY_PIN_LABEL.to_string()
            } else {
                key.value.clone()
            }
        }
        _ => key.value.clone(),
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn date_parts(epoch: i64) -> (i64, u32, u32, i64, i64) {
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    (year, month, day, secs / 3600, (secs % 3600) / 60)
}

/// `today  19:37`, `Oct 22 19:37`, `Oct 22 2025`; `no date` for `None`.
pub fn date_text(epoch: Option<i64>, now: i64) -> String {
    let Some(epoch) = epoch else {
        return "no date".to_string();
    };
    let (year, month, day, hour, minute) = date_parts(epoch);
    let (now_year, now_month, now_day, _, _) = date_parts(now);
    if year != now_year {
        return format!("{} {day:02} {year}", MONTHS[(month - 1) as usize]);
    }
    if month == now_month && day == now_day {
        return format!("today  {hour:02}:{minute:02}");
    }
    format!("{} {day:02} {hour:02}:{minute:02}", MONTHS[(month - 1) as usize])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyKeyMenu {
    keys: Vec<VerifyKey>,
    offset: (i32, i32),
    now: i64,
}

impl VerifyKeyMenu {
    pub fn new(keys: Vec<VerifyKey>, offset: (i32, i32), now: i64) -> Self {
        Self { keys, offset, now }
    }

    pub fn keys(&self) -> &[VerifyKey] {
        &self.keys
    }

    pub fn offset(&self) -> (i32, i32) {
        self.offset
    }

    /// `PSK: hunter22    Sep 23 05:06`: values padded to `value_width + 4`,
    /// dates right-aligned to `date_width`.
    pub fn option_prompts(&self) -> Vec<String> {
        let values: Vec<String> = self
            .keys
            .iter()
            .map(|key| {
                let name = credential_name(key.kind).unwrap_or(key.kind.as_str());
                format!("{name}: {}", key_text(key))
            })
            .collect();
        let dates: Vec<String> =
            self.keys.iter().map(|key| date_text(key.timestamp, self.now)).collect();
        let value_width = values.iter().map(|value| value.chars().count()).max().unwrap_or(0);
        let date_width = dates.iter().map(|date| date.chars().count()).max().unwrap_or(0);
        values
            .iter()
            .zip(dates.iter())
            .map(|(value, date)| {
                let pad = value_width + 4 - value.chars().count();
                let date_pad = date_width - date.chars().count();
                let right = format!("{}{date}", " ".repeat(date_pad));
                format!("{value}{}{right}", " ".repeat(pad))
            })
            .collect()
    }

    /// Selecting an index dismisses with that key.
    pub fn select(&self, index: usize) -> Option<VerifyKey> {
        self.keys.get(index).cloned()
    }

    /// Esc / backdrop closes without a choice.
    pub fn cancel(self) -> Option<VerifyKey> {
        None
    }

    /// Clamp the popup offset so the option list stays on screen.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_text_covers_today_this_year_other_year_and_none() {
        // 2026-12-31 12:00 UTC
        let now = 1798718400;
        assert_eq!(date_text(None, now), "no date");
        assert_eq!(date_text(Some(now - 60), now), "today  11:59");
        // 2026-09-23 05:06 UTC
        let sep = 1790139960;
        assert_eq!(date_text(Some(sep), now), "Sep 23 05:06");
        // 2025-10-22 19:37 UTC
        let old = 1761161820;
        assert_eq!(date_text(Some(old), now), "Oct 22 2025");
    }

    #[test]
    fn key_text_formats_wep_ascii_and_empty_pin() {
        assert_eq!(key_text(&VerifyKey::new(CaptureType::Wep, "68656c6c6f", None)), "hello");
        assert_eq!(key_text(&VerifyKey::new(CaptureType::Wep, "00010203", None)), "00010203");
        assert_eq!(key_text(&VerifyKey::new(CaptureType::WpsPin, "", None)), "<empty>");
        assert_eq!(key_text(&VerifyKey::new(CaptureType::WpaPsk, "hunter22", None)), "hunter22");
        assert_eq!(wep_key_ascii("zz"), None);
    }

    #[test]
    fn prompts_pad_value_and_right_align_date() {
        let keys = vec![
            VerifyKey::new(CaptureType::WpaPsk, "hunter22", Some(1790139960)),
            VerifyKey::new(CaptureType::WpsPin, "12345670", Some(1798718400)),
        ];
        let menu = VerifyKeyMenu::new(keys, (10, 20), 1798718400);
        let prompts = menu.option_prompts();
        assert_eq!(prompts[0], "PSK: hunter22        Sep 23 05:06");
        assert_eq!(prompts[1], "WPS PIN: 12345670    today  12:00");
        assert_eq!(prompts[0].chars().count(), prompts[1].chars().count());
        assert_eq!(menu.select(1).expect("key").value, "12345670");
        assert_eq!(menu.select(9), None);
        assert_eq!(menu.clone().cancel(), None);
    }

    #[test]
    fn offset_clamps_inside_screen() {
        let keys = vec![VerifyKey::new(CaptureType::WpaPsk, "x", None)];
        let mut menu = VerifyKeyMenu::new(keys, (100, -5), 0);
        assert_eq!(menu.clamp_offset(80, 24, 30, 12), (50, 0));
        assert_eq!(menu.offset(), (50, 0));
        assert_eq!(menu.clamp_offset(10, 4, 30, 12), (0, 0));
    }
}
