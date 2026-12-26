//! SSID naming conventions, mirrored from `wifit3.id.ssid`.

fn is_separator(c: char) -> bool {
    c.is_whitespace() || c == '_' || c == '-'
}

fn is_band_tag(tag: &str) -> bool {
    let rest = if let Some(after) = tag.strip_prefix('2') {
        let after = if let Some(rest) = after.strip_prefix('.') {
            rest
        } else if let Some(rest) = after.strip_prefix('_') {
            rest
        } else {
            after
        };
        match after.strip_prefix('4') {
            Some(rest) => rest,
            None => return false,
        }
    } else if let Some(rest) = tag.strip_prefix('5') {
        rest
    } else if let Some(rest) = tag.strip_prefix('6') {
        rest
    } else {
        return false;
    };
    matches!(rest, "" | "g" | "ghz")
}

fn is_suffix_tag(tag: &str) -> bool {
    if matches!(tag, "guest" | "visitor" | "iot" | "smart") {
        return true;
    }
    is_band_tag(tag)
}

fn strip_one_suffix(ssid: &str) -> Option<&str> {
    for (index, c) in ssid.char_indices() {
        if !is_separator(c) {
            continue;
        }
        let mut start = index + c.len_utf8();
        while let Some(next) = ssid[start..].chars().next() {
            if !is_separator(next) {
                break;
            }
            start += next.len_utf8();
        }
        if is_suffix_tag(&ssid[start..].to_lowercase()) {
            return Some(&ssid[..index]);
        }
    }
    None
}

/// SSID without its trailing band and network-type tags: `"MyRouter-Guest 5G"` -> `"MyRouter"`.
pub fn strip_suffix(ssid: &str) -> String {
    let mut current = ssid;
    while let Some(stripped) = strip_one_suffix(current) {
        current = stripped;
    }
    current.to_string()
}
