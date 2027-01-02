//! Ledger accounting for the mt76 verify walk.

use std::cmp::Reverse;

use super::op::Op;
use super::waiver::Waiver;

/// Per-waiver accounting: absolute wire op indices/frames consumed, plus
/// count of port-emitted ops with no wire counterpart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverBucket {
    pub name: String,
    pub why: String,
    pub ops: Vec<usize>,
    pub frames: Vec<usize>,
    pub n_extra: usize,
}

/// Counts each walked op as reproduced (by handler), waived (by name), or
/// the one frontier op. [`Self::coverage`] is `reproduced / total`.
#[derive(Debug, Clone, PartialEq)]
pub struct Ledger {
    pub total: usize,
    pub reproduced: usize,
    by_handler: Vec<(String, usize)>,
    pub waived: Vec<WaiverBucket>,
    pub frontier: Option<Op>,
    pub frontier_reason: String,
}

impl Ledger {
    pub fn new(total: usize) -> Self {
        Self {
            total,
            reproduced: 0,
            by_handler: Vec::new(),
            waived: Vec::new(),
            frontier: None,
            frontier_reason: String::new(),
        }
    }

    pub fn credit(&mut self, label: &str, n: usize) {
        self.reproduced += n;
        match self.by_handler.iter_mut().find(|(name, _)| name == label) {
            Some((_, count)) => *count += n,
            None => self.by_handler.push((label.to_string(), n)),
        }
    }

    /// Handler labels in insertion order (mirrors the baseline Counter).
    pub fn by_handler(&self) -> &[(String, usize)] {
        &self.by_handler
    }

    /// Pairs sorted by descending count, stable for ties.
    pub fn most_common(&self) -> Vec<(&str, usize)> {
        let mut pairs: Vec<(&str, usize)> =
            self.by_handler.iter().map(|(label, count)| (label.as_str(), *count)).collect();
        pairs.sort_by_key(|pair| Reverse(pair.1));
        pairs
    }

    fn bucket_mut(&mut self, name: &str, why: &str) -> &mut WaiverBucket {
        let position = match self.waived.iter().position(|bucket| bucket.name == name) {
            Some(position) => position,
            None => {
                self.waived.push(WaiverBucket {
                    name: name.to_string(),
                    why: why.to_string(),
                    ops: Vec::new(),
                    frames: Vec::new(),
                    n_extra: 0,
                });
                self.waived.len() - 1
            }
        };
        &mut self.waived[position]
    }

    pub fn waive(&mut self, waiver: &Waiver, op: &Op) {
        self.waive_fields(&waiver.name, &waiver.why, op.idx, op.frame);
    }

    pub(crate) fn waive_fields(&mut self, name: &str, why: &str, op_index: usize, frame: usize) {
        let bucket = self.bucket_mut(name, why);
        bucket.ops.push(op_index);
        bucket.frames.push(frame);
    }

    pub fn book_extra(&mut self, waiver: &Waiver) {
        self.book_extra_fields(&waiver.name, &waiver.why);
    }

    pub(crate) fn book_extra_fields(&mut self, name: &str, why: &str) {
        self.bucket_mut(name, why).n_extra += 1;
    }

    pub fn bucket(&self, name: &str) -> Option<&WaiverBucket> {
        self.waived.iter().find(|bucket| bucket.name == name)
    }

    pub fn waived_count(&self) -> usize {
        self.waived.iter().map(|bucket| bucket.ops.len() + bucket.n_extra).sum()
    }

    pub fn extras_count(&self) -> usize {
        self.waived.iter().map(|bucket| bucket.n_extra).sum()
    }

    /// Wire ops consumed by SKIP or SUBSTITUTE waivers (part of `total`,
    /// unlike extras).
    pub fn wire_waived(&self) -> usize {
        self.waived_count() - self.extras_count()
    }

    pub fn coverage(&self) -> f64 {
        if self.total == 0 { 0.0 } else { 100.0 * self.reproduced as f64 / self.total as f64 }
    }
}
