use super::*;

pub const BROWSE_GLYPH: &str = "📁";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const CHECK_GLYPH: &str = "✅";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const MOUNT_PARENTS: [&str; 4] = ["/mnt", "/media", "/run/media", "/Volumes"];
pub const HINT_MULTI_FILES: &str = "Select multiple files with spacebar or click";
pub const HINT_MULTI_BOTH: &str = "Select multiple files or directories with spacebar";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const HINT_DIRS_ONLY: &str = "Select a directory";

pub trait PathFs {
    fn is_dir(&self, path: &str) -> bool;
    fn is_file(&self, path: &str) -> bool;
    fn list_dir(&self, path: &str) -> Vec<String>;
    fn glob_files(&self, pattern: &str) -> Vec<String>;
    fn cwd(&self) -> String;
    fn home(&self) -> String;
    fn user(&self) -> String;
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub struct RealPathFs;

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
fn path_is_dir(path: &std::path::Path) -> bool {
    std::fs::metadata(path).map(|meta| meta.is_dir()).unwrap_or(false)
}

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
fn path_is_file(path: &std::path::Path) -> bool {
    std::fs::metadata(path).map(|meta| meta.is_file()).unwrap_or(false)
}

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl PathFs for RealPathFs {
    fn is_dir(&self, path: &str) -> bool {
        path_is_dir(std::path::Path::new(path))
    }

    fn is_file(&self, path: &str) -> bool {
        path_is_file(std::path::Path::new(path))
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        let mut dirs: Vec<String> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.path().to_string_lossy().into_owned())
            .collect();
        dirs.sort_by(|left, right| {
            let left_name = base_name(left).to_lowercase();
            let right_name = base_name(right).to_lowercase();
            left_name.cmp(&right_name).then_with(|| left.cmp(right))
        });
        dirs
    }

    fn glob_files(&self, pattern: &str) -> Vec<String> {
        let path = std::path::Path::new(pattern);
        let parent = path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let parent = if parent.is_empty() { ".".to_string() } else { parent };
        let name_pattern = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| pattern.to_string());
        let mut matches = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let candidate = entry.path();
                if !candidate.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if wildcard_match(&name_pattern, &name) {
                    matches.push(candidate.to_string_lossy().into_owned());
                }
            }
        }
        matches.sort();
        matches
    }

    fn cwd(&self) -> String {
        std::env::current_dir()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".to_string())
    }

    fn home(&self) -> String {
        std::env::var("HOME").unwrap_or_else(|_| "/".to_string())
    }

    fn user(&self) -> String {
        std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).unwrap_or_default()
    }
}
