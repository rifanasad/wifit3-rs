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
