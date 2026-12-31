// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Headless path picker and PathInput (`ui/path_picker.py`).
//!
//! Filesystem access goes through [`PathFs`]: [`RealPathFs`] wraps `std::fs`,
//! tests pass deterministic doubles. Globbing supports `*`/`?` in the final
//! path segment only (typed difference: no recursive `**`).

pub const BROWSE_GLYPH: &str = "📁";
pub const CHECK_GLYPH: &str = "✅";
pub const MOUNT_PARENTS: [&str; 4] = ["/mnt", "/media", "/run/media", "/Volumes"];
pub const HINT_MULTI_FILES: &str = "Select multiple files with spacebar or click";
pub const HINT_MULTI_BOTH: &str = "Select multiple files or directories with spacebar";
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
pub struct RealPathFs;

fn path_is_dir(path: &std::path::Path) -> bool {
    std::fs::metadata(path).map(|meta| meta.is_dir()).unwrap_or(false)
}

fn path_is_file(path: &std::path::Path) -> bool {
    std::fs::metadata(path).map(|meta| meta.is_file()).unwrap_or(false)
}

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

pub fn base_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

pub fn parent_dir(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => ".".to_string(),
    }
}

pub fn expand_user(path: &str, fs: &dyn PathFs) -> String {
    if path == "~" {
        return fs.home();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        let home = fs.home();
        if home.ends_with('/') {
            return format!("{home}{rest}");
        }
        return format!("{home}/{rest}");
    }
    path.to_string()
}

pub fn nearest_dir(path: &str, fs: &dyn PathFs) -> String {
    let mut current = path.to_string();
    loop {
        if fs.is_dir(&current) {
            return current;
        }
        let parent = parent_dir(&current);
        if parent == current {
            break;
        }
        current = parent;
    }
    if path.starts_with('/') { "/".to_string() } else { fs.cwd() }
}

pub fn relative_to_cwd(path: &str, fs: &dyn PathFs) -> String {
    let cwd = fs.cwd();
    let cwd = cwd.trim_end_matches('/');
    if path == cwd {
        return ".".to_string();
    }
    let prefix = if cwd.is_empty() { "/".to_string() } else { format!("{cwd}/") };
    match path.strip_prefix(&prefix) {
        Some(relative) if !relative.starts_with("..") => relative.to_string(),
        _ => path.to_string(),
    }
}

/// Jump targets: home, `/`, then removable/extra mounts (`/mnt/<user>` expanded).
pub fn picker_roots(fs: &dyn PathFs) -> Vec<(String, String)> {
    let mut roots: Vec<(String, String)> =
        vec![("~".to_string(), fs.home()), ("/".to_string(), "/".to_string())];
    let user = fs.user();
    for parent in MOUNT_PARENTS {
        for child in fs.list_dir(parent) {
            if base_name(&child) == user {
                for grandchild in fs.list_dir(&child) {
                    roots.push((base_name(&grandchild).to_string(), grandchild));
                }
            } else {
                roots.push((base_name(&child).to_string(), child));
            }
        }
    }
    roots.into_iter().filter(|(_, path)| fs.is_dir(path)).collect()
}

#[derive(Debug, Clone)]
pub struct PickerOptions {
    pub directories_only: bool,
    pub title: String,
    pub prefer_relative: bool,
    pub multiple: bool,
    pub checkable_directories: bool,
    pub checked: Vec<String>,
}

impl Default for PickerOptions {
    fn default() -> Self {
        Self {
            directories_only: false,
            title: "Select".to_string(),
            prefer_relative: false,
            multiple: false,
            checkable_directories: false,
            checked: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathPickerModal {
    directories_only: bool,
    title: String,
    prefer_relative: bool,
    multiple: bool,
    checkable_directories: bool,
    checked: Vec<String>,
    root: String,
    path_input: String,
    parent_enabled: bool,
    notices: Vec<String>,
    dismissed: Option<Vec<String>>,
    cancelled: bool,
}

impl PathPickerModal {
    pub fn open(fs: &dyn PathFs, start: &str, options: PickerOptions) -> Self {
        let start = expand_user(start, fs);
        let root = if fs.is_dir(&start) { start } else { nearest_dir(&start, fs) };
        let path_input = root.clone();
        let parent_enabled = parent_dir(&root) != root;
        Self {
            directories_only: options.directories_only,
            title: options.title,
            prefer_relative: options.prefer_relative,
            multiple: options.multiple,
            checkable_directories: options.checkable_directories,
            checked: options.checked,
            root,
            path_input,
            parent_enabled,
            notices: Vec::new(),
            dismissed: None,
            cancelled: false,
        }
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn path_input(&self) -> &str {
        &self.path_input
    }

    pub fn parent_enabled(&self) -> bool {
        self.parent_enabled
    }

    pub fn checked(&self) -> &[String] {
        &self.checked
    }

    pub fn select_label(&self) -> String {
        if self.checked.is_empty() {
            "Select".to_string()
        } else {
            format!("Select ({})", self.checked.len())
        }
    }

    pub fn hint(&self) -> Option<&'static str> {
        if self.checkable_directories {
            Some(HINT_MULTI_BOTH)
        } else if self.multiple {
            Some(HINT_MULTI_FILES)
        } else {
            None
        }
    }

    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    pub fn dismissed(&self) -> Option<&[String]> {
        self.dismissed.as_deref()
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled
    }

    fn notify(&mut self, message: String) {
        self.notices.push(message);
    }

    fn sync_root(&mut self) {
        self.path_input = self.root.clone();
        self.parent_enabled = parent_dir(&self.root) != self.root;
    }

    pub fn highlight(&mut self, path: &str) {
        if !path.is_empty() {
            self.path_input = path.to_string();
        }
    }

    pub fn reroot(&mut self, directory: &str) {
        self.root = directory.to_string();
        self.sync_root();
    }

    pub fn press_parent(&mut self) {
        if self.parent_enabled {
            let parent = parent_dir(&self.root);
            self.reroot(&parent);
        }
    }

    pub fn jump_to(&mut self, target: &str, fs: &dyn PathFs) {
        if fs.is_dir(target) {
            self.reroot(target);
        }
    }

    pub fn submit_path(&mut self, value: &str, fs: &dyn PathFs) {
        let path = expand_user(value, fs);
        self.accept(&path, fs);
    }

    pub fn select(&mut self, fs: &dyn PathFs) {
        if !self.checked.is_empty() {
            let checked = self.checked.clone();
            self.dismiss_paths(&checked, fs);
            return;
        }
        let path = expand_user(&self.path_input, fs);
        self.accept(&path, fs);
    }

    pub fn toggle_check(&mut self, path: &str) {
        if let Some(index) = self.checked.iter().position(|item| item == path) {
            self.checked.remove(index);
        } else {
            self.checked.push(path.to_string());
        }
    }

    pub fn file_selected(&mut self, path: &str) {
        if self.multiple {
            self.toggle_check(path);
        }
    }

    pub fn action_toggle_check(&mut self, cursor: Option<&str>, fs: &dyn PathFs) {
        let Some(path) = cursor else {
            return;
        };
        if self.multiple && (self.checkable_directories || !fs.is_dir(path)) {
            self.toggle_check(path);
        }
    }

    pub fn accept(&mut self, path: &str, fs: &dyn PathFs) {
        if self.directories_only {
            if fs.is_dir(path) {
                self.dismiss_paths(&[path.to_string()], fs);
            } else {
                self.notify(format!("Not a directory: {path}"));
            }
            return;
        }
        if fs.is_dir(path) {
            self.reroot(path);
            return;
        }
        if !fs.is_file(path) && self.multiple {
            self.check_glob_matches(path, fs);
        } else if !fs.is_file(path) {
            self.notify(format!("No such file: {path}"));
        } else if self.multiple {
            self.toggle_check(path);
        } else {
            self.dismiss_paths(&[path.to_string()], fs);
        }
    }

    pub fn check_glob_matches(&mut self, pattern: &str, fs: &dyn PathFs) {
        let matches = fs.glob_files(pattern);
        if matches.is_empty() {
            self.notify(format!("No files match: {pattern}"));
            return;
        }
        let added: Vec<String> =
            matches.into_iter().filter(|item| !self.checked.contains(item)).collect();
        for item in &added {
            self.toggle_check(item);
        }
        self.notify(format!("Added {} files", added.len()));
    }

    fn dismiss_paths(&mut self, paths: &[String], fs: &dyn PathFs) {
        let result: Vec<String> = paths
            .iter()
            .map(|path| if self.prefer_relative { relative_to_cwd(path, fs) } else { path.clone() })
            .collect();
        self.dismissed = Some(result);
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.dismissed = None;
    }
}

#[derive(Debug, Clone, Default)]
pub struct PathInput {
    value: String,
    directories_only: bool,
    title: String,
    placeholder: String,
    prefer_relative: bool,
}

impl PathInput {
    pub fn new(
        value: &str,
        directories_only: bool,
        title: &str,
        placeholder: &str,
        prefer_relative: bool,
    ) -> Self {
        Self {
            value: value.to_string(),
            directories_only,
            title: title.to_string(),
            placeholder: placeholder.to_string(),
            prefer_relative,
        }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set_value(&mut self, value: &str) {
        self.value = value.to_string();
    }

    pub fn placeholder(&self) -> &str {
        &self.placeholder
    }

    pub fn label(&self) -> &'static str {
        BROWSE_GLYPH
    }

    pub fn browse(&self, fs: &dyn PathFs) -> PathPickerModal {
        let start = if self.value.is_empty() { fs.cwd() } else { self.value.clone() };
        PathPickerModal::open(
            fs,
            &start,
            PickerOptions {
                directories_only: self.directories_only,
                title: self.title.clone(),
                prefer_relative: self.prefer_relative,
                ..PickerOptions::default()
            },
        )
    }

    pub fn picked(&mut self, paths: Option<&[String]>) {
        if let Some(first) = paths.and_then(|items| items.first()) {
            self.value = first.clone();
        }
    }
}

#[cfg(test)]
#[path = "path_picker_tests.rs"]
mod tests;
