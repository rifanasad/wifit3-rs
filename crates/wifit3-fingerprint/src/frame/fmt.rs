//! The single recursive formatter over the plain-value union.
//!
//! Mirrors `scripts/id/frame.py`: lossy prettifying (bytes as text, zero
//! squeeze) happens only here, at render time, so diff stays lossless.

use super::types::{Frame, FrameIes, Value};
use super::vocab::{Labeled, Suite};

fn squeeze(v: &[u8]) -> String {
    let trimmed_len = v.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let znib = (v.len() - trimmed_len) * 2;
    let mut s = String::new();
    for b in &v[..trimmed_len] {
        s.push_str(&format!("{:02x}", b));
    }
    if znib > 3 {
        s.push('+');
        s.push_str(&znib.to_string());
        s.push('z');
    } else {
        s.clear();
        for b in v {
            s.push_str(&format!("{:02x}", b));
        }
    }
    s
}

pub fn fmt_value(v: &Value) -> String {
    match v {
        Value::Suite(Suite::Cipher(c)) => c.label().to_string(),
        Value::Suite(Suite::Akm(a)) => a.label().to_string(),
        Value::Suite(Suite::Int(i)) => i.to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Int(i) => i.to_string(),
        Value::Str(s) => s.clone(),
        Value::Bytes(b) => {
            if !b.is_empty() && b.iter().all(|x| (0x20..=0x7e).contains(x)) {
                format!("'{}'", String::from_utf8_lossy(b))
            } else {
                squeeze(b)
            }
        }
        Value::List(l) => {
            let inner: Vec<String> = l.iter().map(fmt_value).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Dict(d) => {
            let inner: Vec<String> =
                d.iter().map(|(k, v)| format!("{}={}", k, fmt_value(v))).collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::FlagHt(f) => f.render(),
        Value::FlagVht(f) => f.render(),
        Value::FlagExt(f) => f.render(),
        Value::FlagHeMac(f) => f.render(),
        Value::FlagHePhy(f) => f.render(),
        Value::FlagHeOp(f) => f.render(),
        Value::FlagHeColor(f) => f.render(),
    }
}

/// The IE body of a render line: `IE=...,IE=...` in walk order.
pub fn format_ies(ies: &FrameIes) -> String {
    let parts: Vec<String> =
        ies.iter().map(|(k, v)| format!("{}={}", k.label(), fmt_value(v))).collect();
    parts.join(",")
}

/// `src->dst [name] IE=...`, or None when no allowlisted IE was present.
pub fn render(frame: &Frame) -> Option<String> {
    if frame.ies.is_empty() {
        return None;
    }
    Some(format!("{}->{} [{}] {}", frame.src, frame.dst, frame.name, format_ies(&frame.ies)))
}
