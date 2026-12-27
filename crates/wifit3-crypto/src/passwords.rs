//! Wordlist expansion helpers, mirrored from `wifit3.crack.passwords`.
//!
//! Only the filesystem-facing pieces needed by the persistence layer live here;
//! SSID-variant generation and the default-passphrase list are provided by
//! [`crate::default_passwords`] and the cracker in later phases.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Version marker folded into the SSID-variants exhaustion identity.
pub const SSID_VARIANTS_VERSION: u32 = 2;

/// Expand `~` at the start of a path, like `Path.expanduser`.
fn expand_user(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return Path::new(&home).join(rest);
        }
    } else if raw == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(raw)
}

/// The existing files among `wordlist_paths`; a directory contributes the files
/// inside it, sorted by resolved path.
pub fn expand_wordlists(wordlist_paths: &[String]) -> Vec<PathBuf> {
    let mut expanded = Vec::new();
    for raw in wordlist_paths {
        let path = expand_user(raw);
        if path.is_dir() {
            let mut children: Vec<PathBuf> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    let candidate = entry.path();
                    if candidate.is_file() {
                        children.push(canonicalize_or_self(&candidate));
                    }
                }
            }
            children.sort();
            expanded.extend(children);
        } else if path.is_file() {
            expanded.push(canonicalize_or_self(&path));
        }
    }
    expanded
}

fn canonicalize_or_self(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

// ----- SSID variants / passphrase generation (baseline `crack/passwords.py`) -----

// ssid_passwords() fans each probed SSID out to 3 cases x (1 + len(SSID_SUFFIXES))
// = up to 15 passwords, each one PBKDF2, and caps the total.
const SSID_SUFFIXES: [&str; 4] = ["123", "1234", "12345678", "!"];
const MAX_SSID_PASSWORDS: usize = 1500;
const COMMON_SSID_SUFFIXES: [&str; 22] = [
    "1", "12", "12345", "123456", "1234567", "0", "00", "000", "0000", "1111", "111111",
    "11111111", "66666666", "88888888", "password", "wifi", "admin", "home", "@", "#", "!!",
    "!123",
];
const RECENT_YEAR_SUFFIXES: [&str; 3] = ["2026", "2025", "2024"];
const SEPARATORS: [&str; 3] = ["_", "-", "@"];
// SSID_SUFFIXES + ("123456",) + RECENT_YEAR_SUFFIXES
const SEPARATOR_SUFFIXES: [&str; 8] =
    ["123", "1234", "12345678", "!", "123456", "2026", "2025", "2024"];
// ("1",) + SSID_SUFFIXES
const LEET_SUFFIXES: [&str; 5] = ["1", "123", "1234", "12345678", "!"];
const MAX_NUMBER_DIGITS: usize = 4;

/// 8..63 bytes, as `derive_pmk` encodes the passphrase. Mirrors
/// `wifit3_protocol::wpa::is_valid_psk` (a crate this crate cannot depend on);
/// the `$HEX[...]` branch only matters for user-typed passphrases, and the
/// generated candidates are plain text.
fn psk_byte_len(psk: &str) -> usize {
    if let Some(inner) = psk.strip_prefix("$HEX[").and_then(|rest| rest.strip_suffix(']')) {
        if inner.len() % 2 == 0 && inner.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return inner.len() / 2;
        }
    }
    psk.len()
}

fn is_valid_psk(psk: &str) -> bool {
    (8..=63).contains(&psk_byte_len(psk))
}

fn push_unique(values: &mut Vec<String>, candidate: String) {
    if !values.contains(&candidate) {
        values.push(candidate);
    }
}

fn leet_replacement(character: char) -> Option<char> {
    match character {
        'a' | 'A' => Some('4'),
        'e' | 'E' => Some('3'),
        'i' | 'I' => Some('1'),
        'o' | 'O' => Some('0'),
        's' | 'S' => Some('5'),
        _ => None,
    }
}

fn leet_variants(value: &str) -> Vec<String> {
    // Ordered dict: each single replacement, then the fully-replaced string;
    // the first 16 survive (the baseline's `list(variants)[:16]`).
    let mut variants: Vec<String> = Vec::new();
    let mut replaced: Vec<char> = value.chars().collect();
    for (index, character) in value.chars().enumerate() {
        if let Some(replacement) = leet_replacement(character) {
            let mut candidate = String::new();
            candidate.extend(value.chars().take(index));
            candidate.push(replacement);
            candidate.extend(value.chars().skip(index + 1));
            push_unique(&mut variants, candidate);
            replaced[index] = replacement;
        }
    }
    let combined: String = replaced.into_iter().collect();
    if combined != value {
        push_unique(&mut variants, combined);
    }
    variants.truncate(16);
    variants
}

/// `base` + `number`, zero-padded only as far as 8 bytes needs, to at most 4
/// digits.
fn with_number(base: &str, number: u32) -> String {
    let pad = 8usize.saturating_sub(psk_byte_len(base)).min(MAX_NUMBER_DIGITS);
    format!("{base}{number:0>pad$}")
}

/// Passwords built from one SSID: its cases, suffixes, leetspeak and numbers
/// 0-9999.
pub fn ssid_variants(ssid: &str) -> Vec<String> {
    let mut bases: Vec<String> = Vec::new();
    push_unique(&mut bases, ssid.to_string());
    push_unique(&mut bases, ssid.to_lowercase());
    push_unique(&mut bases, ssid.to_uppercase());
    let mut candidates: Vec<String> = bases.clone();
    for base in &bases {
        for suffix in SSID_SUFFIXES {
            candidates.push(format!("{base}{suffix}"));
        }
    }
    for base in &bases {
        for leet_base in leet_variants(base) {
            candidates.push(leet_base.clone());
            for suffix in LEET_SUFFIXES {
                candidates.push(format!("{leet_base}{suffix}"));
            }
        }
    }
    for suffix in SEPARATOR_SUFFIXES {
        for base in &bases {
            for separator in SEPARATORS {
                candidates.push(format!("{base}{separator}{suffix}"));
            }
        }
    }
    for suffix in COMMON_SSID_SUFFIXES.iter().chain(RECENT_YEAR_SUFFIXES.iter()) {
        for base in &bases {
            candidates.push(format!("{base}{suffix}"));
        }
    }
    for number in 0..10_000u32 {
        for base in &bases {
            candidates.push(with_number(base, number));
        }
    }
    // Hash-set dedup (the baseline's `dict.fromkeys`): the candidate list runs
    // to ~30k entries, so an order-preserving Vec scan would be quadratic.
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique: Vec<String> = Vec::new();
    for candidate in candidates {
        if is_valid_psk(&candidate) && seen.insert(candidate.clone()) {
            unique.push(candidate);
        }
    }
    unique
}

/// The byte-path equivalent of [`ssid_variants`] for SSIDs that are not valid
/// UTF-8: the baseline surrogateescapes them, so case folding and leetspeak
/// only ever touch ASCII and every candidate keeps the original bytes (and
/// ends up `$HEX[...]`-encoded in [`all_ssid_variants`]).
fn ssid_variants_bytes(ssid_bytes: &[u8]) -> Vec<Vec<u8>> {
    let ascii_case = |bytes: &[u8], upper: bool| -> Vec<u8> {
        bytes
            .iter()
            .map(|&byte| match byte {
                b'a'..=b'z' if upper => byte - 32,
                b'A'..=b'Z' if !upper => byte + 32,
                other => other,
            })
            .collect()
    };
    let mut bases: Vec<Vec<u8>> = Vec::new();
    for candidate in
        [ssid_bytes.to_vec(), ascii_case(ssid_bytes, false), ascii_case(ssid_bytes, true)]
    {
        if !bases.contains(&candidate) {
            bases.push(candidate);
        }
    }
    let mut candidates: Vec<Vec<u8>> = bases.clone();
    let push_suffixed = |candidates: &mut Vec<Vec<u8>>, base: &[u8], suffix: &str| {
        let mut candidate = base.to_vec();
        candidate.extend_from_slice(suffix.as_bytes());
        candidates.push(candidate);
    };
    for base in &bases {
        for suffix in SSID_SUFFIXES {
            push_suffixed(&mut candidates, base, suffix);
        }
    }
    for base in &bases {
        for leet_base in leet_variants_bytes(base) {
            candidates.push(leet_base.clone());
            for suffix in LEET_SUFFIXES {
                push_suffixed(&mut candidates, &leet_base, suffix);
            }
        }
    }
    for suffix in SEPARATOR_SUFFIXES {
        for base in &bases {
            for separator in SEPARATORS {
                let mut candidate = base.to_vec();
                candidate.extend_from_slice(separator.as_bytes());
                candidate.extend_from_slice(suffix.as_bytes());
                candidates.push(candidate);
            }
        }
    }
    for suffix in COMMON_SSID_SUFFIXES.iter().chain(RECENT_YEAR_SUFFIXES.iter()) {
        for base in &bases {
            push_suffixed(&mut candidates, base, suffix);
        }
    }
    for number in 0..10_000u32 {
        for base in &bases {
            let pad = 8usize.saturating_sub(base.len()).min(MAX_NUMBER_DIGITS);
            let mut candidate = base.clone();
            candidate.extend_from_slice(format!("{number:0>pad$}").as_bytes());
            candidates.push(candidate);
        }
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut unique: Vec<Vec<u8>> = Vec::new();
    for candidate in candidates {
        if (8..=63).contains(&candidate.len()) && seen.insert(candidate.clone()) {
            unique.push(candidate);
        }
    }
    unique
}

fn leet_variants_bytes(value: &[u8]) -> Vec<Vec<u8>> {
    let mut variants: Vec<Vec<u8>> = Vec::new();
    let mut replaced: Vec<u8> = value.to_vec();
    for (index, &byte) in value.iter().enumerate() {
        let replacement = match byte {
            b'a' | b'A' => b'4',
            b'e' | b'E' => b'3',
            b'i' | b'I' => b'1',
            b'o' | b'O' => b'0',
            b's' | b'S' => b'5',
            _ => continue,
        };
        let mut candidate = value.to_vec();
        candidate[index] = replacement;
        if !variants.contains(&candidate) {
            variants.push(candidate);
        }
        replaced[index] = replacement;
    }
    if replaced != value && !variants.contains(&replaced) {
        variants.push(replaced);
    }
    variants.truncate(16);
    variants
}

/// [`crate::default_psks::default_psks`] of every `(SSID bytes, BSSID)`, then
/// their [`ssid_variants`], deduped; a password that is not UTF-8 becomes
/// `$HEX[...]`.
pub fn all_ssid_variants(networks: &[(Vec<u8>, String)]) -> Vec<String> {
    let mut unique: Vec<(Vec<u8>, String)> = Vec::new();
    for network in networks {
        if !unique.contains(network) {
            unique.push(network.clone());
        }
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut passwords: Vec<Vec<u8>> = Vec::new();
    let mut push_password = |passwords: &mut Vec<Vec<u8>>, candidate: Vec<u8>| {
        if seen.insert(candidate.clone()) {
            passwords.push(candidate);
        }
    };
    for (ssid_bytes, bssid) in &unique {
        // default_psks only consumes the BSSID, so the SSID decode is moot.
        let ssid = String::from_utf8_lossy(ssid_bytes);
        for psk in crate::default_psks::default_psks(&ssid, bssid) {
            push_password(&mut passwords, psk.into_bytes());
        }
    }
    for (ssid_bytes, _) in &unique {
        if let Ok(ssid) = std::str::from_utf8(ssid_bytes) {
            for psk in ssid_variants(ssid) {
                push_password(&mut passwords, psk.into_bytes());
            }
        } else {
            for psk in ssid_variants_bytes(ssid_bytes) {
                push_password(&mut passwords, psk);
            }
        }
    }
    passwords
        .into_iter()
        .map(|bytes| match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                let hex: String =
                    error.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
                format!("$HEX[{hex}]")
            }
        })
        .collect()
}

/// Every SSID as-is, then its cases and [`SSID_SUFFIXES`]; deduped, stopping
/// at [`MAX_SSID_PASSWORDS`].
pub fn ssid_passwords(ssids: &[String]) -> Vec<String> {
    let mut unique: Vec<String> = Vec::new();
    for ssid in ssids {
        push_unique(&mut unique, ssid.clone());
    }
    let mut candidates: Vec<String> = unique.clone();
    for ssid in &unique {
        let mut bases: Vec<String> = Vec::new();
        push_unique(&mut bases, ssid.clone());
        push_unique(&mut bases, ssid.to_lowercase());
        push_unique(&mut bases, ssid.to_uppercase());
        candidates.extend(bases.iter().cloned());
        for base in &bases {
            for suffix in SSID_SUFFIXES {
                candidates.push(format!("{base}{suffix}"));
            }
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut passwords: Vec<String> = Vec::new();
    for psk in candidates {
        if passwords.len() == MAX_SSID_PASSWORDS {
            break;
        }
        if is_valid_psk(&psk) && seen.insert(psk.clone()) {
            passwords.push(psk);
        }
    }
    passwords
}

/// The valid passphrases of a wordlist file (UTF-8 with invalid bytes dropped,
/// like the baseline's `errors="ignore"`).
pub fn read_passwords(path: &Path) -> Vec<String> {
    match std::fs::read(path) {
        Ok(bytes) => read_passwords_bytes(&bytes),
        Err(_) => Vec::new(),
    }
}

/// [`read_passwords`] over in-memory bytes (the embedded asset path).
pub fn read_passwords_bytes(bytes: &[u8]) -> Vec<String> {
    // Text-mode line scan on the raw bytes (newlines are ASCII, so the scan is
    // UTF-8-safe): `\n`, `\r`, and `\r\n` all end a line, and a file ending in
    // a break yields no trailing empty line.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\n' => {
                ranges.push((start, index));
                start = index + 1;
                index += 1;
            }
            b'\r' => {
                ranges.push((start, index));
                index += 1;
                if index < bytes.len() && bytes[index] == b'\n' {
                    index += 1;
                }
                start = index;
            }
            _ => index += 1,
        }
    }
    if start < bytes.len() {
        ranges.push((start, bytes.len()));
    }
    ranges
        .into_iter()
        .filter_map(|(start, end)| {
            let line = decode_utf8_ignore(&bytes[start..end]);
            if is_valid_psk(&line) { Some(line) } else { None }
        })
        .collect()
}

/// UTF-8 decode with invalid sequences dropped, like Python's
/// `errors="ignore"` (U+FFFD replacement would corrupt the line).
fn decode_utf8_ignore(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                return out;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..valid]).expect("valid UTF-8 prefix"));
                match error.error_len() {
                    Some(length) => rest = &rest[valid + length..],
                    // Truncated sequence at end of input: dropped.
                    None => return out,
                }
            }
        }
    }
}

#[cfg(test)]
mod variant_tests {
    use super::*;

    #[test]
    fn ssid_variants_start_with_the_cases_and_primary_suffixes() {
        let variants = ssid_variants("HomeNet");
        assert_eq!(
            &variants[..12],
            [
                "HomeNet123",
                "HomeNet1234",
                "HomeNet12345678",
                "HomeNet!",
                "homenet123",
                "homenet1234",
                "homenet12345678",
                "homenet!",
                "HOMENET123",
                "HOMENET1234",
                "HOMENET12345678",
                "HOMENET!",
            ]
        );
        let lowercase = ssid_variants("lowercase");
        assert_eq!(
            &lowercase[..10],
            [
                "lowercase",
                "LOWERCASE",
                "lowercase123",
                "lowercase1234",
                "lowercase12345678",
                "lowercase!",
                "LOWERCASE123",
                "LOWERCASE1234",
                "LOWERCASE12345678",
                "LOWERCASE!",
            ]
        );
    }

    #[test]
    fn ssid_variants_add_leetspeak_separators_and_common_suffixes() {
        let variants = ssid_variants("HomeNet");
        for expected in [
            "H0meNet1",
            "Hom3Net1",
            "H0m3N3t1",
            "HomeNet_123",
            "HomeNet-1234",
            "HomeNet@2026",
            "HomeNetpassword",
        ] {
            assert!(variants.iter().any(|psk| psk == expected), "{expected} missing");
        }
        let unique: std::collections::HashSet<&String> = variants.iter().collect();
        assert_eq!(unique.len(), variants.len());
        assert!(variants.iter().all(|psk| is_valid_psk(psk)));
    }

    #[test]
    fn ssid_variants_pad_numbers_only_as_far_as_eight_bytes_needs() {
        let ducky: std::collections::HashSet<String> = ssid_variants("ducky").into_iter().collect();
        for expected in ["ducky012", "ducky001", "ducky1234"] {
            assert!(ducky.contains(expected), "{expected} missing");
        }
        assert!(!ducky.contains("ducky12"));
        assert!(!ducky.contains("ducky0012"));
        let longname: std::collections::HashSet<String> =
            ssid_variants("longname").into_iter().collect();
        assert!(longname.contains("longname12"));
        assert!(longname.contains("longname9999"));
        assert!(!longname.contains("longname012"));
        assert!(ssid_variants("ab").len() < 100);
    }

    #[test]
    fn all_ssid_variants_try_every_default_psk_before_any_ssid_variant() {
        let variants = all_ssid_variants(&[
            (b"HomeNet".to_vec(), "02:ab:cd:00:00:01".to_string()),
            (b"CafeWifi".to_vec(), "02:ab:cd:00:00:02".to_string()),
        ]);
        let defaults: Vec<String> =
            crate::default_psks::default_psks("HomeNet", "02:ab:cd:00:00:01")
                .into_iter()
                .chain(crate::default_psks::default_psks("CafeWifi", "02:ab:cd:00:00:02"))
                .collect();
        assert_eq!(&variants[..defaults.len()], defaults.as_slice());
        let mut expected: Vec<String> = Vec::new();
        for psk in ssid_variants("HomeNet").into_iter().chain(ssid_variants("CafeWifi")) {
            if !expected.contains(&psk) {
                expected.push(psk);
            }
        }
        assert_eq!(&variants[defaults.len()..], expected.as_slice());
    }

    #[test]
    fn all_ssid_variants_builds_passwords_from_the_ssid_bytes() {
        for (ssid_bytes, password) in [
            (b"Caf\xc3\xa9".to_vec(), "Café1234".to_string()),
            (b"Caf\xe9".to_vec(), "$HEX[436166e93132333435363738]".to_string()),
            (b"\xd6\xd0\xce\xc4".to_vec(), "$HEX[d6d0cec43132333435363738]".to_string()),
        ] {
            let variants = all_ssid_variants(&[(ssid_bytes, "02:ab:cd:00:00:01".to_string())]);
            assert!(variants.iter().any(|psk| psk == &password), "{password} missing");
            // No lone surrogate reaches a wordlist or JSON.
            let joined = variants.join("");
            assert!(std::str::from_utf8(joined.as_bytes()).is_ok());
        }
    }

    #[test]
    fn ssid_passwords_tries_every_ssid_before_any_variant_and_stops_at_the_cap() {
        let passwords = ssid_passwords(&["HomeNet1".to_string(), "CafeWifi".to_string()]);
        assert_eq!(&passwords[..2], ["HomeNet1", "CafeWifi"]);
        assert!(ssid_passwords(&["HomeNet1".to_string()]).iter().any(|psk| psk == "homenet1123"));

        let ssids: Vec<String> = (0..2000).map(|index| format!("network{index:05}")).collect();
        let result = ssid_passwords(&ssids);
        assert_eq!(result.len(), MAX_SSID_PASSWORDS);
        assert_eq!(result, ssids[..MAX_SSID_PASSWORDS]);
    }

    #[test]
    fn read_passwords_strips_newlines_and_skips_invalid() {
        let dir = std::env::temp_dir().join(format!("wifit3_pw_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let wordlist = dir.join("words.txt");
        let mut data = b"password1\r\nshort\nhashcat!\n\xff\xfevalidpass\n".to_vec();
        data.extend_from_slice(&b"x".repeat(64));
        data.push(b'\n');
        std::fs::write(&wordlist, &data).expect("write");
        assert_eq!(read_passwords(&wordlist), vec!["password1", "hashcat!", "validpass"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_wordlists_resolves_files_and_directories() {
        let dir = std::env::temp_dir().join(format!("wifit3-pw-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("b.txt"), b"x").expect("b");
        std::fs::write(dir.join("a.txt"), b"y").expect("a");
        let single = dir.join("a.txt");

        let expanded = expand_wordlists(&[
            dir.to_string_lossy().into_owned(),
            single.to_string_lossy().into_owned(),
        ]);
        let names: Vec<String> = expanded
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        // Directory contributes a.txt then b.txt (sorted); the explicit file follows.
        assert_eq!(names, vec!["a.txt", "b.txt", "a.txt"]);

        let missing = expand_wordlists(&["/nonexistent/wordlist.txt".to_string()]);
        assert!(missing.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssid_variants_version_is_two() {
        assert_eq!(SSID_VARIANTS_VERSION, 2);
    }
}
