//! Minimal TOML emitter/parser for [`super::settings_config::Config`].
//!
//! Matches `Config.save()` byte-for-byte for the fields the UI edits and reads
//! the subset of TOML that file can contain (plus legacy keys). Unknown tables
//! and keys are ignored on load (typed difference: no full TOML 1.0 parser).

mod emit;
mod parse;
mod parse_apply;

pub use emit::*;
pub use parse::*;
pub use parse_apply::*;

#[derive(Debug, Clone, PartialEq)]
pub enum TomlValue {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Array(Vec<TomlValue>),
}

pub fn fmt_string(value: &str) -> String {
    if !value.contains('\'') && !value.contains('\n') {
        format!("'{value}'")
    } else {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn fmt_float(value: f64) -> String {
    if value.fract() == 0.0 && value.is_finite() {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

pub fn fmt_value(value: &TomlValue) -> String {
    match value {
        TomlValue::Str(text) => fmt_string(text),
        TomlValue::Bool(true) => "true".to_string(),
        TomlValue::Bool(false) => "false".to_string(),
        TomlValue::Int(number) => number.to_string(),
        TomlValue::Float(number) => fmt_float(*number),
        TomlValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(fmt_value).collect();
            format!("[{}]", parts.join(", "))
        }
    }
}

fn array_str(items: &[String]) -> TomlValue {
    TomlValue::Array(items.iter().cloned().map(TomlValue::Str).collect())
}
