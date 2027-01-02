//! Named waivers for the mt76 verify engine.
//!
//! One waiver carries one named reason an op is not a plain wire match and
//! any of three predicates: `match` skips a wire op the port never emits,
//! `sub` accepts a deliberate port divergence at this op, and `extra` covers
//! a port op the wire has no counterpart for. All count against 100%.

use super::op::{Op, PortCall};

type MatchPredicate = Box<dyn Fn(&Op) -> bool>;
type SubPredicate = Box<dyn Fn(&PortCall, &Op) -> bool>;
type ExtraPredicate = Box<dyn Fn(&PortCall) -> bool>;

pub struct Waiver {
    pub name: String,
    pub why: String,
    match_op: Option<MatchPredicate>,
    sub_op: Option<SubPredicate>,
    extra_op: Option<ExtraPredicate>,
}

impl Waiver {
    pub fn new(name: impl Into<String>, why: impl Into<String>) -> Self {
        Self { name: name.into(), why: why.into(), match_op: None, sub_op: None, extra_op: None }
    }

    pub fn with_match(mut self, predicate: impl Fn(&Op) -> bool + 'static) -> Self {
        self.match_op = Some(Box::new(predicate));
        self
    }

    pub fn with_sub(mut self, predicate: impl Fn(&PortCall, &Op) -> bool + 'static) -> Self {
        self.sub_op = Some(Box::new(predicate));
        self
    }

    pub fn with_extra(mut self, predicate: impl Fn(&PortCall) -> bool + 'static) -> Self {
        self.extra_op = Some(Box::new(predicate));
        self
    }

    fn matches_op(&self, op: &Op) -> bool {
        self.match_op.as_ref().is_some_and(|predicate| predicate(op))
    }

    fn substitutes(&self, port: &PortCall, op: &Op) -> bool {
        self.sub_op.as_ref().is_some_and(|predicate| predicate(port, op))
    }

    fn extras(&self, port: &PortCall) -> bool {
        self.extra_op.as_ref().is_some_and(|predicate| predicate(port))
    }
}

/// Ordered waivers; the first covering waiver of each kind wins.
#[derive(Default)]
pub struct WaiverSet {
    waivers: Vec<Waiver>,
}

impl WaiverSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(waivers: impl IntoIterator<Item = Waiver>) -> Self {
        Self { waivers: waivers.into_iter().collect() }
    }

    pub fn add(&mut self, waiver: Waiver) -> &mut Self {
        self.waivers.push(waiver);
        self
    }

    pub fn waivers(&self) -> &[Waiver] {
        &self.waivers
    }

    pub fn first_match(&self, op: &Op) -> Option<&Waiver> {
        self.waivers.iter().find(|waiver| waiver.matches_op(op))
    }

    pub fn first_sub(&self, port: &PortCall, op: &Op) -> Option<&Waiver> {
        self.waivers.iter().find(|waiver| waiver.substitutes(port, op))
    }

    pub fn first_extra(&self, port: &PortCall) -> Option<&Waiver> {
        self.waivers.iter().find(|waiver| waiver.extras(port))
    }
}
