use super::*;

use std::collections::BTreeMap;

fn parse_string(value: &str) -> Result<String, String> {
    if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Err(format!("invalid string: {value}"))
}

fn split_array(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            current.push(ch);
            if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            ',' => {
                items.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        items.push(current.trim().to_string());
    }
    items
}

fn parse_value(raw: &str) -> Result<TomlValue, String> {
    let value = raw.trim();
    if value == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if value == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if value.starts_with('\'') || value.starts_with('"') {
        return parse_string(value).map(TomlValue::Str);
    }
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        let mut items = Vec::new();
        for item in split_array(inner) {
            items.push(parse_value(&item)?);
        }
        return Ok(TomlValue::Array(items));
    }
    if value.contains('.') || value.contains('e') || value.contains('E') {
        if let Ok(number) = value.parse::<f64>() {
            return Ok(TomlValue::Float(number));
        }
    }
    if let Ok(number) = value.parse::<i64>() {
        return Ok(TomlValue::Int(number));
    }
    Err(format!("invalid value: {value}"))
}

type Document = BTreeMap<String, BTreeMap<String, TomlValue>>;

pub fn parse_document(text: &str) -> Result<Document, String> {
    let mut doc: Document = BTreeMap::new();
    let mut section = String::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            doc.entry(section.clone()).or_default();
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", index + 1));
        };
        let key = key.trim().trim_matches('"').trim_matches('\'').to_string();
        let value = parse_value(raw.trim()).map_err(|err| format!("line {}: {err}", index + 1))?;
        doc.entry(section.clone()).or_default().insert(key, value);
    }
    Ok(doc)
}
