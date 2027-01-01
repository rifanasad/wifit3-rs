//! IE decoders: one IE's bytes -> a lossless plain value.
//!
//! Mirrors `scripts/id/frame.py`: decoders are total, they never raise on short
//! or crafted input and bound their reads; raw IEs stay bytes so a diff cannot
//! miss a change.

use super::types::{Dict, Value};
use super::vocab::{Akm, Cipher, Labeled, Suite};
use wifit3_protocol::wsc::{
    ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER, ATTR_PRIMARY_DEV_TYPE,
    ATTR_SERIAL_NUMBER, parse_tlvs,
};

pub fn clamp(v: &[u8], a: usize, b: usize) -> &[u8] {
    if a >= v.len() {
        return &[];
    }
    let e = b.min(v.len());
    if e < a {
        return &[];
    }
    &v[a..e]
}

pub fn le_u16(v: &[u8]) -> u16 {
    if v.len() < 2 {
        let mut b = [0u8; 2];
        for (i, x) in v.iter().enumerate() {
            b[i] = *x;
        }
        return u16::from_le_bytes(b);
    }
    u16::from_le_bytes([v[0], v[1]])
}

pub fn be_u16(v: &[u8]) -> u16 {
    if v.len() < 2 {
        let mut b = [0u8; 2];
        for (i, x) in v.iter().enumerate() {
            b[1 - i] = *x;
        }
        return u16::from_be_bytes(b);
    }
    u16::from_be_bytes([v[0], v[1]])
}

pub fn le_u128(v: &[u8]) -> u128 {
    let n = v.len().min(16);
    let mut out: u128 = 0;
    for (i, x) in v.iter().enumerate().take(n) {
        out |= (*x as u128) << (8 * i);
    }
    out
}

pub fn field_value(head: &[u8], shift: u32, width: u32) -> u64 {
    let word = le_u128(head);
    let v = (word >> shift) & ((1u128 << width) - 1);
    v as u64
}

pub fn mask_bytes(fields: &[(&str, u32, u32)], head_len: usize) -> Vec<u8> {
    let mut mask: u128 = 0;
    for (_, s, w) in fields {
        if s + w <= (head_len * 8) as u32 {
            mask |= ((1u128 << w) - 1) << s;
        }
    }
    mask.to_le_bytes().to_vec()
}

fn g_format(rate: f64) -> String {
    // Python `:g` on exact halves: integral values print without a decimal part.
    if rate.fract() == 0.0 { format!("{}", rate as i64) } else { format!("{}", rate) }
}

pub fn rates(v: &[u8]) -> Vec<Value> {
    v.iter()
        .map(|b| {
            let rate = ((b & 0x7f) as f64) / 2.0;
            let mut s = g_format(rate);
            if b & 0x80 != 0 {
                s.push('b');
            }
            Value::Str(s)
        })
        .collect()
}

fn suite_of(b: &[u8], oui: &[u8; 3], cipher: bool) -> Value {
    if b.len() == 4 && b[..3] == oui[..] {
        let t = b[3];
        if cipher {
            match Cipher::of(t as u16) {
                Some(m) => Value::Suite(Suite::Cipher(m)),
                None => Value::Suite(Suite::Int(t)),
            }
        } else {
            match Akm::of(t as u16) {
                Some(m) => Value::Suite(Suite::Akm(m)),
                None => Value::Suite(Suite::Int(t)),
            }
        }
    } else {
        Value::Bytes(b.to_vec())
    }
}

fn cipher_suites(v: &[u8], oui: &[u8; 3], cipher: bool) -> Dict {
    let mut out = Dict::new();
    let group = suite_of(clamp(v, 2, 6), oui, cipher);
    out.insert("group", group);
    let mut i = 6usize;
    let avail = |i: usize| -> usize { ((v.len() as isize - i as isize - 2) / 4).max(0) as usize };
    let n = (le_u16(clamp(v, i, i + 2)) as usize).min(avail(i));
    i += 2;
    let mut pair = Vec::new();
    for k in 0..n {
        let s = suite_of(clamp(v, i + 4 * k, i + 4 * k + 4), oui, cipher);
        pair.push(s);
    }
    i += 4 * n;
    out.insert("pair", Value::List(pair));
    let m = (le_u16(clamp(v, i, i + 2)) as usize).min(avail(i));
    i += 2;
    let mut akm = Vec::new();
    for k in 0..m {
        let s = suite_of(clamp(v, i + 4 * k, i + 4 * k + 4), oui, !cipher);
        akm.push(s);
    }
    i += 4 * m;
    out.insert("akm", Value::List(akm));
    if v.len() >= i + 2 {
        out.insert("caps", Value::Bytes(clamp(v, i, i + 2).to_vec()));
    }
    out
}

pub fn rsn(v: &[u8]) -> Dict {
    cipher_suites(v, &[0x00, 0x0f, 0xac], true)
}

pub fn wpa(v: &[u8]) -> Dict {
    cipher_suites(v, &[0x00, 0x50, 0xf2], true)
}

const WSC_NAMES: [(u16, &str); 6] = [
    (ATTR_MANUFACTURER, "mfr"),
    (ATTR_MODEL_NAME, "model"),
    (ATTR_MODEL_NUMBER, "model_no"),
    (ATTR_DEV_NAME, "name"),
    (ATTR_SERIAL_NUMBER, "serial"),
    (ATTR_PRIMARY_DEV_TYPE, "dev_type"),
];

pub fn wsc(v: &[u8]) -> Dict {
    let attrs = parse_tlvs(v);
    let mut out = Dict::new();
    for (aid, label) in WSC_NAMES {
        if let Some(val) = attrs.get(&aid) {
            out.insert(label, Value::Bytes(val.clone()));
        }
    }
    out
}
