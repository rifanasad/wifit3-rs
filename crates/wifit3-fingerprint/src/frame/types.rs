//! Decoded frame values: the plain-value union the diff walks with `==`.
//!
//! Mirrors `scripts/id/frame.py`: values are bytes / str / bool / int / list /
//! dict / labeled enum / keep-bits flag, recursing to any depth so diff catches a
//! change at any nesting level. Dict equality is order-insensitive like Python.

use super::caps_he::{HeColorCaps, HeMacCaps, HeOpCaps, HePhyCaps};
use super::caps_wrap::ExtCaps;
use super::caps_wrap::HtCaps;
use super::caps_wrap::VhtCaps;
use super::vocab::{ExtIE, IE, Labeled, Suite};

/// An allowlisted IE key: element 255 decodes through `ExtIE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IeKey {
    Ie(IE),
    Ext(ExtIE),
}

impl IeKey {
    pub fn label(self) -> &'static str {
        match self {
            IeKey::Ie(k) => k.label(),
            IeKey::Ext(k) => k.label(),
        }
    }
}

/// A decoded value at any depth.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bytes(Vec<u8>),
    Str(String),
    Bool(bool),
    Int(u64),
    List(Vec<Value>),
    Dict(Dict),
    Suite(Suite),
    FlagHt(HtCaps),
    FlagVht(VhtCaps),
    FlagExt(ExtCaps),
    FlagHeMac(HeMacCaps),
    FlagHePhy(HePhyCaps),
    FlagHeOp(HeOpCaps),
    FlagHeColor(HeColorCaps),
}

/// Insertion-ordered string-keyed map with Python dict equality.
#[derive(Debug, Clone, Default)]
pub struct Dict(Vec<(String, Value)>);

impl Dict {
    pub fn new() -> Self {
        Dict(Vec::new())
    }
    pub fn insert(&mut self, key: impl Into<String>, value: Value) {
        let key = key.into();
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
            return;
        }
        self.0.push((key, value));
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn keys(&self) -> Vec<&str> {
        self.0.iter().map(|(k, _)| k.as_str()).collect()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
}

impl PartialEq for Dict {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        for (k, v) in &self.0 {
            match other.get(k) {
                Some(o) => {
                    if v != o {
                        return false;
                    }
                }
                None => return false,
            }
        }
        true
    }
}
impl Eq for Dict {}

/// Insertion-ordered IE map with Python dict equality (order-insensitive).
#[derive(Debug, Clone, Default)]
pub struct IeMap(Vec<(IeKey, Value)>);

impl IeMap {
    pub fn new() -> Self {
        IeMap(Vec::new())
    }
    pub fn insert(&mut self, key: IeKey, value: Value) {
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
            return;
        }
        self.0.push((key, value));
    }
    pub fn get(&self, key: IeKey) -> Option<&Value> {
        self.0.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }
    pub fn contains(&self, key: IeKey) -> bool {
        self.0.iter().any(|(k, _)| *k == key)
    }
    pub fn keys(&self) -> Vec<IeKey> {
        self.0.iter().map(|(k, _)| *k).collect()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (IeKey, &Value)> {
        self.0.iter().map(|(k, v)| (*k, v))
    }
}

impl PartialEq for IeMap {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        for (k, v) in &self.0 {
            match other.get(*k) {
                Some(o) => {
                    if v != o {
                        return false;
                    }
                }
                None => return false,
            }
        }
        true
    }
}
impl Eq for IeMap {}

/// The allowlisted, decoded IEs of a frame body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameIes {
    map: IeMap,
}

impl FrameIes {
    pub fn new() -> Self {
        FrameIes { map: IeMap::new() }
    }
    pub fn insert(&mut self, key: IeKey, value: Value) {
        self.map.insert(key, value);
    }
    pub fn get(&self, key: IeKey) -> Option<&Value> {
        self.map.get(key)
    }
    pub fn contains(&self, key: IeKey) -> bool {
        self.map.contains(key)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn keys(&self) -> Vec<IeKey> {
        self.map.keys()
    }
    pub fn iter(&self) -> impl Iterator<Item = (IeKey, &Value)> {
        self.map.iter()
    }
}

/// A management frame reduced to its allowlisted, decoded IEs.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub name: String,
    pub src: String,
    pub dst: String,
    pub ies: FrameIes,
}

/// What changed from one frame to another, keyed by IE.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FrameDiff {
    pub added: Vec<(IeKey, Value)>,
    pub removed: Vec<(IeKey, Value)>,
    pub changed: Vec<(IeKey, Value, Value)>,
}

impl FrameDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Typed parse errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame too short for an 802.11 header")]
    TooShortFrame,
}
