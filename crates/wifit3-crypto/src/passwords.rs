//! Wordlist expansion helpers, mirrored from `wifit3.crack.passwords`.
//!
//! Only the filesystem-facing pieces needed by the persistence layer live here;
//! SSID-variant generation and the default-passphrase list are provided by
//! [`crate::default_passwords`] and the cracker in later phases.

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
