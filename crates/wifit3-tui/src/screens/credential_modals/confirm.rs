use super::*;

/// Strip Rich-style `[...]` markup tags (plain-text typed difference).
pub fn strip_markup(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'[') {
            out.push(chars.next().unwrap_or('['));
            continue;
        }
        if ch == '[' {
            let mut consumed = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                consumed.push(next);
                if next == ']' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                out.push('[');
                out.push_str(&consumed);
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[derive(Debug, Clone)]
pub struct ConfirmModal {
    prompt: String,
    focus: &'static str,
    dismissed: Option<bool>,
}

impl ConfirmModal {
    pub fn new(prompt: &str) -> Self {
        Self { prompt: strip_markup(prompt), focus: CONFIRM_NO, dismissed: None }
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    pub fn focus(&self) -> &'static str {
        self.focus
    }

    pub fn press_yes(&mut self) {
        self.dismissed = Some(true);
    }

    pub fn press_no(&mut self) {
        self.dismissed = Some(false);
    }

    pub fn cancel(&mut self) {
        self.dismissed = Some(false);
    }

    pub fn dismissed(&self) -> Option<bool> {
        self.dismissed
    }
}
