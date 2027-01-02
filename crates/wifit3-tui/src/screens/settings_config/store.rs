use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub trait ConfigStore {
    fn path(&self) -> String;
    fn read(&self) -> Result<Option<String>, String>;
    fn write(&self, text: &str) -> Result<(), String>;
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub struct FileConfigStore {
    pub path: String,
}

impl ConfigStore for FileConfigStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.to_string()),
        }
    }

    fn write(&self, text: &str) -> Result<(), String> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        std::fs::write(&self.path, text).map_err(|err| err.to_string())
    }
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub struct MemoryConfigStore {
    pub path: String,
    pub content: Option<String>,
    pub fail_read: Option<String>,
    pub fail_write: Option<String>,
}

impl ConfigStore for MemoryConfigStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        match &self.fail_read {
            Some(error) => Err(error.clone()),
            None => Ok(self.content.clone()),
        }
    }

    fn write(&self, _text: &str) -> Result<(), String> {
        match &self.fail_write {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

/// A memory store whose `write` succeeds and records the text.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub struct RecordingStore {
    pub path: String,
    pub written: std::rc::Rc<std::cell::RefCell<Option<String>>>,
    pub fail_write: Option<String>,
    pub content: Option<String>,
}

impl ConfigStore for RecordingStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        Ok(self.content.clone())
    }

    fn write(&self, text: &str) -> Result<(), String> {
        if let Some(error) = &self.fail_write {
            return Err(error.clone());
        }
        *self.written.borrow_mut() = Some(text.to_string());
        Ok(())
    }
}
