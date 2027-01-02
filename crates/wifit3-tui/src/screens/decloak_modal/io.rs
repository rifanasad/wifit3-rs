use super::super::decloak::{line_count_bytes, wordlist_head_bytes};

pub trait WordlistIo {
    fn is_file(&self, path: &str) -> bool;
    fn count_lines(&self, path: &str) -> Result<usize, String>;
    fn head(&self, path: &str, limit: usize) -> Result<Vec<String>, String>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealFs;

impl WordlistIo for RealFs {
    fn is_file(&self, path: &str) -> bool {
        std::fs::metadata(path).map(|meta| meta.is_file()).unwrap_or(false)
    }

    fn count_lines(&self, path: &str) -> Result<usize, String> {
        let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
        Ok(line_count_bytes(&bytes))
    }

    fn head(&self, path: &str, limit: usize) -> Result<Vec<String>, String> {
        let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
        Ok(wordlist_head_bytes(&bytes, limit))
    }
}
