//! Deterministic port of `scripts/generators/gen_wps_pindb.py`.
//!
//! Parses airgeddon `known_pins.db` text and fulvius `pins.csv` text into the
//! WPS PIN database structures: OUI -> static PINs, OUI -> algorithm names and
//! the static MODEL_PINS table. Pure library surface, no network, no process
//! spawn; callers read the files and pass the text.

use wifit3_crypto::pin_checksum;

/// OUI -> ordered pin/algorithm rows, sorted by OUI.
pub type PinRows = Vec<(String, Vec<String>)>;

/// Recognized algorithm names in the fulvius dataset (`ALGO_NAME_MAP`).
const ALGO_NAME_MAP: [(&str, &str); 10] = [
    ("zhao", "zhao"),
    ("computepin", "zhao"),
    ("asus", "asus"),
    ("dlink", "dlink"),
    ("dlink1", "dlink1"),
    ("airocon", "airocon"),
    ("thirtytwo", "computepin_32"),
    ("twentyeight", "computepin_28"),
    ("trend", "trendnet"),
    ("arcady", "arcadyan"),
];

/// Static model -> factory PIN table emitted verbatim by the generator.
pub const MODEL_PINS: &[(&str, &[&str])] = &[
    ("DIR-615", &["12345670", "68175542"]),
    ("DIR-645", &["12345670"]),
    ("DSL-2740R", &["68175542"]),
    ("WNR2000", &["12345670"]),
    ("HG532c", &["12345670"]),
    ("TD-W8961ND", &["12345670"]),
    ("TD-W8951ND", &["12345670"]),
];

/// `_normalize_pin`: keep 8-digit pins verbatim, complete 7-digit pins with the
/// WPS checksum digit, drop everything else.
// Unicode decimal digits: the Python `\D`/`\d` keep Nd digits, so parity keeps
// them too instead of collapsing to ASCII.
#[allow(clippy::is_digit_ascii_radix)]
pub fn normalize_pin(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_digit(10)).collect();
    match digits.chars().count() {
        8 => Some(digits),
        7 => {
            // Seven decimal digits always fit u32, so the fold cannot overflow.
            let mut seven: u32 = 0;
            for c in digits.chars() {
                seven = seven * 10 + c.to_digit(10).unwrap_or(0);
            }
            let cs = pin_checksum(seven);
            let cs_char = char::from_digit(u32::from(cs), 10)?;
            let mut out = digits;
            out.push(cs_char);
            Some(out)
        }
        _ => None,
    }
}

/// `load_airgeddon`: `PINDB["<6hex>"]="<space separated pins>"` entries.
///
/// Pins keep first-occurrence order per OUI with dedupe; the result is sorted
/// by OUI (the generator emits sorted keys).
pub fn load_airgeddon(text: &str) -> PinRows {
    let mut oui_pins: PinRows = PinRows::new();
    let needle = "PINDB[\"";
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(pos) = find_from(bytes, from, needle) {
        from = pos + needle.len();
        let Some(oui_end) = find_from(bytes, from, "\"]=\"") else { break };
        let oui_slice = &text[from..oui_end];
        let pins_start = oui_end + 4;
        let Some(close) = find_from(bytes, pins_start, "\"") else { break };
        from = close + 1;
        if oui_slice.len() != 6 || !oui_slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let pins_str = &text[pins_start..close];
        let norm_oui = oui_slice.to_ascii_uppercase();
        let mut pending: Vec<String> = Vec::new();
        for p in pins_str.split_whitespace() {
            if let Some(norm) = normalize_pin(p) {
                if !pending.iter().any(|x| x == &norm) {
                    pending.push(norm);
                }
            }
        }
        if pending.is_empty() {
            continue;
        }
        match oui_pins.iter_mut().find(|(o, _)| *o == norm_oui) {
            Some(slot) => {
                for pin in pending {
                    if !slot.1.iter().any(|x| x == &pin) {
                        slot.1.push(pin);
                    }
                }
            }
            None => oui_pins.push((norm_oui, pending)),
        }
    }
    oui_pins.sort_by(|a, b| a.0.cmp(&b.0));
    oui_pins
}

fn find_from(haystack: &[u8], from: usize, needle: &str) -> Option<usize> {
    let n = needle.as_bytes();
    if from > haystack.len() {
        return None;
    }
    haystack[from..].windows(n.len()).position(|w| w == n).map(|i| from + i)
}

/// `load_fulvius`: `item,OUI` csv lines. Algorithm names map to `OUI_ALGOS`,
/// everything else is a PIN merged into `existing` with dedupe.
///
/// Returns `(merged pins sorted by OUI, algorithms sorted by OUI)`. Pin order
/// per OUI preserves existing entries first, fulvius additions after.
pub fn load_fulvius(text: &str, existing: &[(String, Vec<String>)]) -> (PinRows, PinRows) {
    let mut merged: PinRows = existing.to_vec();
    let mut algos: PinRows = PinRows::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || !line.contains(',') {
            continue;
        }
        let mut parts = line.split(',');
        let Some(item_raw) = parts.next() else { continue };
        let Some(oui_raw) = parts.next() else { continue };
        let item = item_raw.trim().to_lowercase();
        let oui: String = oui_raw
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_uppercase();
        if oui.chars().count() != 6 {
            continue;
        }
        if let Some((_, algo_key)) = ALGO_NAME_MAP.iter().find(|(k, _)| *k == item) {
            let slot = match algos.iter_mut().find(|(o, _)| *o == oui) {
                Some(s) => s,
                None => {
                    algos.push((oui.clone(), Vec::new()));
                    algos.last_mut().unwrap()
                }
            };
            if !slot.1.iter().any(|x| x == algo_key) {
                slot.1.push(algo_key.to_string());
            }
        } else if let Some(norm) = normalize_pin(&item) {
            let slot = match merged.iter_mut().find(|(o, _)| *o == oui) {
                Some(s) => s,
                None => {
                    merged.push((oui.clone(), Vec::new()));
                    merged.last_mut().unwrap()
                }
            };
            if !slot.1.iter().any(|x| x == &norm) {
                slot.1.push(norm);
            }
        }
    }
    merged.sort_by(|a, b| a.0.cmp(&b.0));
    algos.sort_by(|a, b| a.0.cmp(&b.0));
    (merged, algos)
}
