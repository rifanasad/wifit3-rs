//! Signal bar and text-rendering helpers shared by the endpoint cards.
//!
//! Mirrors `focus_v2/signal_bar.py` glyph rendering with the block characters
//! inlined; the ESSID markup escaping lives here so both endpoint columns can
//! reuse it.

use crate::screens::iface::round_ties_even;

pub const FULL_SCALE_RATE: f64 = 9.77;
const EIGHTHS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

/// Plain-text reception bar for `rate` beacons/s. `None` warms up (full
/// track), `<= 0.05` is dead (`╳ ` plus the remaining blocks).
pub fn render_signal_bar(rate: Option<f64>, width: usize) -> String {
    let width = width.max(1);
    match rate {
        None => "█".repeat(width),
        Some(rate) if rate <= 0.05 => {
            format!("╳ {}", "█".repeat(width.saturating_sub(2)))
        }
        Some(rate) => {
            let filled = rate.min(FULL_SCALE_RATE) / FULL_SCALE_RATE * width as f64;
            let mut full = filled.trunc() as i64;
            let mut eighths = round_ties_even((filled - full as f64) * 8.0);
            if eighths == 8 {
                full += 1;
                eighths = 0;
            }
            let mut out = String::new();
            for index in 0..width as i64 {
                if index < full {
                    out.push('█');
                } else if index == full && eighths > 0 {
                    out.push(EIGHTHS[eighths.clamp(0, 8) as usize]);
                } else {
                    out.push('█');
                }
            }
            out
        }
    }
}

pub fn truncate(text: &str, max_len: usize) -> String {
    if text.chars().count() <= max_len {
        return text.to_string();
    }
    let keep: String = text.chars().take(max_len.saturating_sub(1)).collect();
    format!("{keep}…")
}

pub(crate) fn escape_markup(text: &str) -> String {
    text.replace('[', "\\[")
}
