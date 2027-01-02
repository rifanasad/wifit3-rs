use super::*;

pub const AUTHORIZED_TOOLTIP: &str = "authorized: PMKID or M3/M4 (the AP accepted this password)";
pub const CHALLENGE_TOOLTIP: &str = "challenge: No M3/M4 (could be a wrong password)";
pub const CRACKABLE_TOOLTIP: &str = "Commit is crackable via wordlists";
pub const MAYBE_CRACKABLE_TOOLTIP: &str = "Commit may not be crackable\nClick check to check.";
pub const UNCRACKABLE_TOOLTIP: &str = "Commit is not crackable\nAP is not vulnerable to weak PRNG";
pub const EMPTY_PIN_LABEL: &str = "<empty>";
pub const EXPAND_LABEL: &str = "▶";
pub const COLLAPSE_LABEL: &str = "▼";
pub const EXPAND_TOOLTIP: &str = "Show captures and verifications";
pub const COLLAPSE_TOOLTIP: &str = "Hide captures and verifications";
pub const STATUS_ADD_KEY: &str = "Add key";
pub const STATUS_KEYS: &str = "KEYS";
pub const STATUS_NONE_YET: &str = "none yet";
pub const STATUS_UNCRACKED_HASHES: &str = "UNCRACKED HASHES";
pub const STATUS_UNCRACKED_HANDSHAKES: &str = "UNCRACKED HANDSHAKES";
pub const DWPA_LABEL: &str = "DWPA";
pub const DWPA_TOOLTIP: &str = "Not implemented yet; work in progress";
pub const SHOW_AP_LABEL: &str = "Show AP";
pub const SHOW_AP_TOOLTIP: &str = "Focus this AP";

pub fn ljust(text: &str, width: usize) -> String {
    if text.chars().count() >= width {
        text.to_string()
    } else {
        format!("{text}{}", " ".repeat(width - text.chars().count()))
    }
}

pub fn verdict_column(authorized: bool) -> (&'static str, &'static str) {
    if authorized { ("authorized", "$text-success") } else { ("challenge", "$text-warning") }
}

pub fn verdict_tooltip(authorized: bool) -> &'static str {
    if authorized { AUTHORIZED_TOOLTIP } else { CHALLENGE_TOOLTIP }
}

pub fn row_content(
    epoch: Option<i64>,
    now: i64,
    pair: &str,
    client: &str,
    verdict: (&str, &str),
    show_client: bool,
    trailing: &[(&str, &str)],
) -> String {
    let mut columns = vec![
        (ljust(&date_text_at(epoch, now), 12), "$foreground-muted".to_string()),
        (ljust(pair, 5), String::new()),
    ];
    if show_client {
        columns.push((ljust(client, 6), "$text-secondary".to_string()));
    }
    columns.push((ljust(verdict.0, 10), verdict.1.to_string()));
    columns.extend(trailing.iter().map(|(text, style)| (text.to_string(), style.to_string())));
    columns.into_iter().map(|(text, _)| text).collect::<Vec<_>>().join(" ")
}

pub fn last_five(mac: &str) -> String {
    let chars: Vec<char> = mac.chars().collect();
    let start = chars.len().saturating_sub(5);
    chars[start..].iter().collect()
}
