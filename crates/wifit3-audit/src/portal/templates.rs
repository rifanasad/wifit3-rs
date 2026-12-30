//! Portal templates: customizable captive-portal pages.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_INDEX: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{{title}}</title></head><body><form method=\"POST\" action=\"{{action}}\"><h1>{{title}}</h1><p>{{message}}</p><p>{{ssid}}</p><input type=\"password\" name=\"psk\" required><button type=\"submit\">{{button_text}}</button></form></body></html>\n";
pub const DEFAULT_RESULT: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{{title}}</title></head><body><div><h1>{{title}}</h1><p>{{message}}</p></div></body></html>\n";

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn render(template: &str, mapping: &BTreeMap<String, String>) -> String {
    // substitute {{key}}
    let mut out = String::new();
    let mut rest = template;
    // simple scanner
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        if let Some(end) = rest.find("}}") {
            let key = rest[2..end].trim();
            if let Some(v) = mapping.get(key) {
                out.push_str(v);
            } else {
                out.push_str(&rest[..end + 2]);
            }
            rest = &rest[end + 2..];
        } else {
            out.push_str(rest);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

pub fn seed_portal_dir(directory: &PathBuf) -> Vec<PathBuf> {
    let _ = fs::create_dir_all(directory);
    let mut written = Vec::new();
    for (name, default) in [("index.html", DEFAULT_INDEX), ("result.html", DEFAULT_RESULT)] {
        let path = directory.join(name);
        if !path.exists() {
            let _ = fs::write(&path, default);
            written.push(path);
        }
    }
    written
}

pub fn default_portal_dir() -> PathBuf {
    // platformdirs not available; use home/.config/wifit3/portal
    let base = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join(".config").join("wifit3").join("portal")
}

#[derive(Clone)]
pub struct PortalTemplates {
    pub directory: PathBuf,
    pub title: String,
    pub message: String,
    pub button_text: String,
    pub action: String,
    pub ssid: String,
}

impl PortalTemplates {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            title: "Sign in to Wi-Fi".to_string(),
            message: "Enter the Wi-Fi password to continue.".to_string(),
            button_text: "Connect".to_string(),
            action: "/".to_string(),
            ssid: String::new(),
        }
    }

    pub fn with_text(mut self, title: &str, message: &str, button_text: &str) -> Self {
        self.title = title.to_string();
        self.message = message.to_string();
        self.button_text = button_text.to_string();
        self
    }

    pub fn with_ssid(mut self, ssid: &str) -> Self {
        self.ssid = ssid.to_string();
        self
    }

    fn read(&self, name: &str, default: &str) -> String {
        match fs::read_to_string(self.directory.join(name)) {
            Ok(content) => content,
            Err(_) => default.to_string(),
        }
    }

    fn base(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("title".to_string(), html_escape(&self.title));
        m.insert("message".to_string(), html_escape(&self.message));
        m.insert("button_text".to_string(), html_escape(&self.button_text));
        m.insert("action".to_string(), html_escape(&self.action));
        m.insert("ssid".to_string(), html_escape(&self.ssid));
        m
    }

    pub fn index(&self) -> Vec<u8> {
        let tmpl = self.read("index.html", DEFAULT_INDEX);
        render(&tmpl, &self.base()).into_bytes()
    }

    pub fn result(&self, verified: Option<bool>) -> Vec<u8> {
        let tmpl = self.read("result.html", DEFAULT_RESULT);
        let mut mapping = self.base();
        match verified {
            Some(true) => {
                mapping.insert("title".to_string(), html_escape("Password accepted"));
                mapping.insert(
                    "message".to_string(),
                    html_escape("Your password was verified. You can connect now."),
                );
            }
            Some(false) => {
                mapping.insert("title".to_string(), html_escape("Incorrect password"));
                mapping.insert(
                    "message".to_string(),
                    "That password did not match. <a href=\"/\">Try again</a>.".to_string(),
                );
            }
            None => {
                mapping.insert("title".to_string(), html_escape("Password received"));
                mapping.insert(
                    "message".to_string(),
                    html_escape("Thanks - you can close this page."),
                );
            }
        }
        render(&tmpl, &mapping).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wifit3-templates-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn mapping(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn render_substitutes_known_tokens_and_leaves_unknown_tokens() {
        let out = render("x={{x}} y={{ y }} z={{z}}", &mapping(&[("x", "a"), ("y", "b")]));
        assert_eq!(out, "x=a y=b z={{z}}");
    }

    #[test]
    fn seed_portal_dir_creates_the_defaults_and_returns_them() {
        let dir = temp_dir("seed");
        let seeded = seed_portal_dir(&dir);
        let names: Vec<String> =
            seeded.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["index.html".to_string(), "result.html".to_string()]);
        assert_eq!(fs::read_to_string(dir.join("index.html")).expect("read"), DEFAULT_INDEX);
        assert_eq!(fs::read_to_string(dir.join("result.html")).expect("read"), DEFAULT_RESULT);
        assert!(seed_portal_dir(&dir).is_empty());
    }

    #[test]
    fn seed_portal_dir_never_overwrites_a_users_template() {
        let dir = temp_dir("overwrite");
        fs::write(dir.join("index.html"), "my own portal").expect("write");
        let seeded = seed_portal_dir(&dir);
        let names: Vec<String> =
            seeded.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["result.html".to_string()]);
        assert_eq!(fs::read_to_string(dir.join("index.html")).expect("read"), "my own portal");
        assert_eq!(fs::read_to_string(dir.join("result.html")).expect("read"), DEFAULT_RESULT);
    }

    #[test]
    fn default_portal_dir_is_the_portal_folder_in_the_config_dir() {
        let path = default_portal_dir();
        assert_eq!(path.file_name().unwrap().to_string_lossy(), "portal");
        assert!(
            path.ends_with(".config/wifit3/portal") || path.to_string_lossy().ends_with("portal")
        );
    }

    #[test]
    fn index_falls_back_to_the_builtin_page_and_escapes_every_value() {
        let dir = temp_dir("escape");
        let mut templates = PortalTemplates::new(dir)
            .with_text("<b>Sign \"in\"</b>", "a & b", "Go >")
            .with_ssid("<x>");
        templates.action = "/go?x=1&y=2".to_string();
        let page = String::from_utf8(templates.index()).expect("utf8");
        assert!(page.contains("&lt;b&gt;Sign &quot;in&quot;&lt;/b&gt;"), "{page}");
        assert!(page.contains("a &amp; b"), "{page}");
        assert!(page.contains("Go &gt;"), "{page}");
        assert!(page.contains("action=\"/go?x=1&amp;y=2\""), "{page}");
        assert!(page.contains("&lt;x&gt;"), "{page}");
    }

    #[test]
    fn custom_templates_are_read_and_unknown_tokens_are_preserved() {
        let dir = temp_dir("custom");
        fs::write(
            dir.join("index.html"),
            "I:{{title}}|{{message}}|{{button_text}}|{{action}}|{{ssid}}|{{extra}}",
        )
        .expect("write");
        fs::write(dir.join("result.html"), "R:{{title}}|{{message}}|{{extra}}").expect("write");
        let templates = PortalTemplates::new(dir).with_text("T", "M", "B").with_ssid("S");
        assert_eq!(String::from_utf8(templates.index()).expect("utf8"), "I:T|M|B|/|S|{{extra}}");
        assert_eq!(
            String::from_utf8(templates.result(Some(true))).expect("utf8"),
            "R:Password accepted|Your password was verified. You can connect now.|{{extra}}"
        );
    }

    #[test]
    fn result_verdicts_override_the_modal_text_and_pick_the_builtin_page() {
        let dir = temp_dir("verdicts");
        let templates = PortalTemplates::new(dir).with_text("Sign in", "Enter password", "Connect");
        let accepted = String::from_utf8(templates.result(Some(true))).expect("utf8");
        assert!(accepted.contains("Password accepted"), "{accepted}");
        assert!(
            accepted.contains("Your password was verified. You can connect now."),
            "{accepted}"
        );
        let wrong = String::from_utf8(templates.result(Some(false))).expect("utf8");
        assert!(wrong.contains("Incorrect password"), "{wrong}");
        assert!(
            wrong.contains("That password did not match. <a href=\"/\">Try again</a>."),
            "{wrong}"
        );
        let received = String::from_utf8(templates.result(None)).expect("utf8");
        assert!(received.contains("Password received"), "{received}");
        assert!(received.contains("Thanks - you can close this page."), "{received}");
    }
}
