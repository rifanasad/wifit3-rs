//! IE walk + frame header reduction.
//!
//! Mirrors `scripts/id/frame.py`: the allowlist is the vocabulary membership
//! itself; element 255 keys through `ExtIE` on its extension byte.

use super::types::{Frame, FrameError, FrameIes, IeKey};
use super::vendor::decode_key;
use super::vocab::{ExtIE, IE, Labeled};
use wifit3_protocol::ie::iter_information_elements;

/// Walk an IE body, keep allowlisted elements, decode each.
pub fn parse_ies(body: &[u8]) -> Result<FrameIes, FrameError> {
    let mut ies = FrameIes::new();
    for (tag, value, _raw) in iter_information_elements(body, 0) {
        let key = if tag == 255 && !value.is_empty() {
            match ExtIE::of(value[0] as u16) {
                Some(m) => IeKey::Ext(m),
                None => continue,
            }
        } else {
            match IE::of(tag as u16) {
                Some(m) => IeKey::Ie(m),
                None => continue,
            }
        };
        let inner = if tag == 255 && !value.is_empty() { &value[1..] } else { value };
        ies.insert(key, decode_key(key, inner));
    }
    Ok(ies)
}

const FRAME_NAMES: &[((u8, u8), &str)] = &[
    ((0, 0), "assoc_req"),
    ((0, 1), "assoc_resp"),
    ((0, 2), "reassoc_req"),
    ((0, 3), "reassoc_resp"),
    ((0, 4), "probe_req"),
    ((0, 5), "probe_resp"),
    ((0, 8), "beacon"),
    ((0, 10), "disassoc"),
    ((0, 11), "auth"),
    ((0, 12), "deauth"),
    ((0, 13), "action"),
    ((2, 0), "data"),
    ((2, 8), "qos_data"),
];

const IE_START: &[(u8, usize)] = &[(0, 28), (1, 30), (2, 34), (3, 30), (4, 24), (5, 36), (8, 36)];

fn frame_name(ftype: u8, subtype: u8) -> String {
    for ((f, s), name) in FRAME_NAMES {
        if *f == ftype && *s == subtype {
            return name.to_string();
        }
    }
    format!("type{}_sub{}", ftype, subtype)
}

fn mac_colon(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(":")
}

impl Frame {
    pub fn parse(raw: &[u8]) -> Result<Frame, FrameError> {
        if raw.len() < 24 {
            return Err(FrameError::TooShortFrame);
        }
        let fc0 = raw[0];
        let ftype = (fc0 >> 2) & 0x03;
        let subtype = (fc0 >> 4) & 0x0f;
        let name = frame_name(ftype, subtype);
        let start: Option<usize> = if ftype == 0 {
            IE_START.iter().find(|(s, _)| *s == subtype).map(|(_, off)| *off)
        } else {
            None
        };
        let ies = match start {
            Some(off) if off <= raw.len() => parse_ies(&raw[off..])?,
            _ => FrameIes::new(),
        };
        Ok(Frame { name, src: mac_colon(&raw[10..16]), dst: mac_colon(&raw[4..10]), ies })
    }
}

impl Frame {
    pub fn diff(&self, other: &Frame) -> super::types::FrameDiff {
        let a = &self.ies;
        let b = &other.ies;
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for (k, v) in b.iter() {
            if !a.contains(k) {
                added.push((k, v.clone()));
            }
        }
        for (k, v) in a.iter() {
            if !b.contains(k) {
                removed.push((k, v.clone()));
            }
        }
        for (k, v) in a.iter() {
            if let Some(o) = b.get(k) {
                if v != o {
                    changed.push((k, v.clone(), o.clone()));
                }
            }
        }
        super::types::FrameDiff { added, removed, changed }
    }
}
