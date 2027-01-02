//! Deterministic port of `scripts/generators/scan_fingerprint_rules.py`.
//!
//! Scans the fingerprint rules (exposed read-only by `wifit3-fingerprint`)
//! against a vendor table so a human can spot over-matching before shipping.
//! Pure library surface: table entries in, report lines out, no downloads.

use wifit3_fingerprint::client::{GENERIC_EMOJI, client_rules, rule_pattern_matches};

/// `_SAMPLE`: how many matching vendor names the report prints per rule.
const SAMPLE: usize = 15;

/// `_distinct_vendors` + `main()`'s report, line by line in print order.
///
/// `table` is `(oui-prefix, vendor)` entries; lookups uppercase the prefix
/// exactly like the Python `VENDOR_BY_OUI[o.upper()]` membership test.
pub fn rule_scan_report(table: &[(&str, &str)]) -> Vec<String> {
    let mut vendors: Vec<&str> = table.iter().map(|(_, v)| *v).collect();
    vendors.sort_unstable();
    vendors.dedup();
    let mut lines = Vec::new();
    lines.push(format!(
        "{} OUIs, {} distinct vendor names. Generic = {}",
        table.len(),
        vendors.len(),
        GENERIC_EMOJI
    ));
    lines.push(String::new());
    let mut index: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
    for (k, v) in table {
        index.insert(k.to_ascii_uppercase(), *v);
    }
    for rule in client_rules() {
        match rule.pattern {
            Some(pattern) => {
                let hits: Vec<&str> = vendors
                    .iter()
                    .copied()
                    .filter(|v| rule_pattern_matches(pattern, &v.to_lowercase()))
                    .collect();
                lines.push(format!(
                    "{}  pattern {:?}  ->  {} distinct vendors",
                    rule.emoji,
                    pattern,
                    hits.len()
                ));
                for v in hits.iter().take(SAMPLE) {
                    lines.push(format!("      {v}"));
                }
                if hits.len() > SAMPLE {
                    lines.push(format!("      ... +{} more", hits.len() - SAMPLE));
                }
            }
            None => {
                let ouis = rule.ouis.unwrap_or(&[]);
                let mut named: Vec<&str> = Vec::new();
                let mut miss = 0;
                for o in ouis {
                    match index.get(&o.to_ascii_uppercase()) {
                        Some(v) => {
                            if !named.contains(v) {
                                named.push(v);
                            }
                        }
                        None => miss += 1,
                    }
                }
                named.sort();
                named.dedup();
                let named_repr = if named.is_empty() {
                    "(none in table)".to_string()
                } else {
                    format!("{named:?}")
                };
                let mut line =
                    format!("{}  {} OUIs  ->  table names: {}", rule.emoji, ouis.len(), named_repr);
                if miss > 0 {
                    line.push_str(&format!("  ({miss} not in table)"));
                }
                lines.push(line);
            }
        }
        lines.push(String::new());
    }
    lines
}
