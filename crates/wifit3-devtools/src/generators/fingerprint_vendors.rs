//! Deterministic port of `scripts/generators/gen_fingerprint_vendors.py`.
//!
//! Parses Wireshark's `manuf` feed text into the OUI -> vendor table the
//! fingerprint crate embeds. Pure library surface: input is feed text, output
//! is a sorted entry list. Downloading the feed (the Python `main()` network
//! half) stays out of the crate; callers read the file and pass the text.
//!
//! Ported semantics: IEEE MA-L/MA-M/MA-S widths keyed by hex nibbles,
//! iterative corporate-suffix stripping, special-case renames, and last-wins
//! dedupe per prefix. See the Python module for the original comments.

use crate::generators::GeneratorError;
use crate::generators::suffix_strip::strip_once;

/// IEEE only ever allocates at these three widths; `manuf`'s optional `/N`
/// suffix names bit-width, keyed by hex nibbles since allocations are
/// nibble-aligned.
const ALLOCATION_BITS: [u32; 3] = [24, 28, 36];

/// Registrants whose cleaned name is dropped from the table entirely.
const NOT_A_VENDOR: [&str; 2] = ["IEEE Registration Authority", "Private"];

/// Corrections that do not fit the suffix regex (see the Python original).
const SPECIAL_CASE: [(&str, &str); 4] = [
    ("At&T", "AT&T"),
    ("Samsung Electronics", "SAMSUNG Electronics"),
    ("Advanced Micro Devices", "AMD"),
    ("杭州德澜科技有限公司（HangZhou Delan Technology Co.,Ltd）", "DelanTech"),
];

/// Leading city/province words stripped from Chinese registrants.
const SKIP_START: [&str; 9] = [
    "shengzen",
    "shenzhen",
    "beijing",
    "shanghai",
    "wuhan",
    "hangzhou",
    "guangxi",
    "guangdong",
    "chengdu",
];

/// One parsed feed line: hex-nibble prefix (uppercase) and raw long name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManufEntry {
    pub prefix: String,
    pub long_name: String,
}

/// Python `str.title()`: uppercase a letter following a non-letter, lowercase
/// the rest (CPython word-boundary rule, apostrophes included).
fn python_title(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_alpha = false;
    for c in s.chars() {
        if prev_alpha {
            out.extend(c.to_lowercase());
        } else {
            out.extend(c.to_uppercase());
        }
        prev_alpha = c.is_alphabetic();
    }
    out
}

/// Python `str.isupper()`: at least one cased char, none of them lowercase.
fn python_isupper(s: &str) -> bool {
    let mut cased = 0;
    let mut upper = true;
    for c in s.chars() {
        if c.is_uppercase() || c.is_lowercase() {
            cased += 1;
            if !c.is_uppercase() {
                upper = false;
            }
        }
    }
    cased > 0 && upper
}

/// `_clean_name`: trim, glyph normalisation, leading Chinese city strip,
/// iterative suffix strip, title casing and special cases.
pub fn clean_vendor_name(org: &str) -> String {
    let mut name: String = org.trim().trim_matches('"').trim().to_string();
    name = name.replace("—", "-").replace("–", "-");
    name = name.replace("®", "").replace("™", "");
    let words: Vec<&str> = name.split_whitespace().collect();
    if words.len() > 1 && SKIP_START.contains(&words[0].to_lowercase().as_str()) {
        name = words[1..].join(" ");
    }
    loop {
        let prev = name.clone();
        let mut ch: Vec<char> = name.chars().collect();
        strip_once(&mut ch);
        name = ch.into_iter().collect::<String>().trim().to_string();
        if prev == name || name.is_empty() {
            break;
        }
    }
    if name.is_empty() {
        return org.trim().to_string();
    }
    let cleaned = if python_isupper(&name) { python_title(&name) } else { name };
    for (from, to) in SPECIAL_CASE {
        if cleaned == *from {
            return to.to_string();
        }
    }
    cleaned
}

/// `_parse_line`: one `<prefix>[/bits]<TAB>short<TAB>long` line.
///
/// Returns `Ok(None)` for comment/blank/unrecognised-width/malformed lines
/// (the Python helper returns `None` and `main()` skips them). A non-numeric
/// `/N` width is the one case where the Python script crashes with an
/// uncaught `ValueError`; here it is a typed error instead.
pub fn parse_manuf_line(line: &str) -> Result<Option<ManufEntry>, GeneratorError> {
    let line = line.trim_end_matches('\n');
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let fields: Vec<&str> = line.split('\t').filter(|f| !f.trim().is_empty()).collect();
    if fields.len() < 2 {
        return Ok(None);
    }
    let prefix_field = fields[0].trim();
    let long_name = if fields.len() >= 3 { fields[2].trim() } else { fields[1].trim() }.to_string();
    let (mac_part, bits_str) = match prefix_field.split_once('/') {
        Some((m, b)) => (m, b),
        None => (prefix_field, ""),
    };
    let bits: i64 = if bits_str.is_empty() {
        24
    } else {
        bits_str
            .trim()
            .parse::<i64>()
            .map_err(|_| GeneratorError::MalformedBitWidth { field: prefix_field.to_string() })?
    };
    if !ALLOCATION_BITS.contains(&(bits as u32)) {
        return Ok(None);
    }
    let nibbles = (bits / 4) as usize;
    let hex_digits: String =
        mac_part.chars().filter(|c| *c != ':' && *c != '-').collect::<String>().to_uppercase();
    let prefix: String = hex_digits.chars().take(nibbles).collect();
    if prefix.chars().count() != nibbles || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(None);
    }
    Ok(Some(ManufEntry { prefix, long_name }))
}

/// `main()`'s mapping loop: last-wins per prefix, `_NOT_A_VENDOR` dropped,
/// result sorted by prefix (the Python emit sorts the same way).
pub fn load_manuf(text: &str) -> Result<Vec<(String, String)>, GeneratorError> {
    let mut mapping: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let parsed = parse_manuf_line(line)?;
        let Some(entry) = parsed else { continue };
        let name = clean_vendor_name(&entry.long_name);
        if NOT_A_VENDOR.contains(&name.as_str()) {
            continue;
        }
        match mapping.iter_mut().find(|(p, _)| *p == entry.prefix) {
            Some(slot) => slot.1 = name,
            None => mapping.push((entry.prefix, name)),
        }
    }
    mapping.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(mapping)
}
