use super::*;

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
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
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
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
