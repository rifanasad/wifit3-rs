//! Retail product resolution, mirrored from `wifit3.id.product`.

use wifit3_types::{NAME_MAX, ProductName};

use crate::lookup_oui;

/// USB vendor IDs owned by chip makers rather than retail brands.
pub const CHIP_MAKER_VIDS: [u16; 4] = [0x0bda, 0x0e8d, 0x148f, 0x0cf3];

/// Brand -> `oui_vendor` regex from the pinned `chips/products.py` catalog.
pub const OUI_VENDOR_PATTERNS: &[(&str, &str)] = &[
    ("ALFA", "Alfa$"),
    ("Amped", "Amped Wireless\\b"),
    ("CC&C", "CC&C Technologies\\b"),
    ("COMFAST", "Four Seas Global Link\\b"),
    ("Edimax", "Edimax Technology\\b"),
    ("EDUP", "Edup International\\b"),
    ("Elecom", "Elecom\\b"),
    ("Fenvi", "Century Xinyang\\b"),
    ("LB-LINK", "Bilian Electronic\\b"),
    ("MediaTek", "MediaTek\\b"),
    ("Mercusys", "Mercusys Technologies\\b"),
    ("Panda", "Panda Wireless\\b"),
    ("Realtek", "Realtek Semiconductor\\b"),
    ("TOTOLINK", "Totolink\\b|Zioncom\\b"),
    ("TP-Link", "Tp-Link\\b"),
    ("Ubiquiti", "Ubiquiti\\b"),
];

/// The pinned `oui_vendor` regex for a product brand, when it has one.
pub fn oui_vendor_pattern(brand: &str) -> Option<&'static str> {
    OUI_VENDOR_PATTERNS.iter().find(|(name, _)| *name == brand).map(|(_, pattern)| *pattern)
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn matches_alternative(alternative: &str, vendor_lower: &str) -> bool {
    let (literal, require_boundary, require_end) =
        if let Some(literal) = alternative.strip_suffix("\\b") {
            (literal, true, false)
        } else if let Some(literal) = alternative.strip_suffix('$') {
            (literal, false, true)
        } else {
            (alternative, false, false)
        };
    let literal = literal.to_lowercase();
    if !vendor_lower.starts_with(&literal) {
        return false;
    }
    if require_end {
        return vendor_lower.len() == literal.len();
    }
    if require_boundary {
        return vendor_lower[literal.len()..].chars().next().is_none_or(|c| !is_word_char(c));
    }
    true
}

/// Apply the subset of Python `re.match(pattern, vendor, re.I)` used by the catalog.
pub fn pattern_matches(pattern: &str, vendor: &str) -> bool {
    let vendor_lower = vendor.to_lowercase();
    pattern.split('|').any(|alternative| matches_alternative(alternative, &vendor_lower))
}

fn is_chip_maker_vid(vid: u16) -> bool {
    CHIP_MAKER_VIDS.contains(&vid)
}

/// The product a VID:PID names; on a chip maker's VID or among several, the one whose
/// brand's `oui_vendor` matches the MAC's OUI vendor. `None` when the OUI picks none or several.
pub fn resolve_product<'a>(
    products: &'a [ProductName],
    vid: Option<u16>,
    mac: Option<&str>,
) -> Option<&'a ProductName> {
    if products.len() == 1 && !vid.is_some_and(is_chip_maker_vid) {
        return products.first();
    }
    if products.is_empty() {
        return None;
    }
    let mac = mac.filter(|value| !value.is_empty())?;
    let vendor = lookup_oui(mac)?;
    let mut matches = Vec::new();
    for product in products {
        if oui_vendor_pattern(&product.brand)
            .is_some_and(|pattern| pattern_matches(pattern, vendor))
        {
            matches.push(product);
        }
    }
    if matches.len() == 1 { matches.first().copied() } else { None }
}

/// `"Brand Model"` if it fits [`NAME_MAX`], else the model; the chipset when no product resolves.
pub fn display_name(
    chipset: &str,
    products: &[ProductName],
    vid: Option<u16>,
    mac: Option<&str>,
) -> String {
    let Some(product) = resolve_product(products, vid, mac) else {
        return if chipset.is_empty() { "card".to_string() } else { chipset.to_string() };
    };
    let branded = format!("{} {}", product.brand, product.model);
    if branded.chars().count() <= NAME_MAX { branded } else { product.model.clone() }
}
