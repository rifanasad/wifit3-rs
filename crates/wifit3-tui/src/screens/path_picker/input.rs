use super::*;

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
