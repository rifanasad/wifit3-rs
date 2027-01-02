//! Ledger report and stack-trace rendering for [`Walk`].

use std::io::{self, Write};

use super::Walk;

impl Walk {
    /// The ops around `center`, arrowed at the stop point.
    pub fn stack_trace(&self, center: usize, before: usize, after: usize) -> String {
        let ops = &self.cap.ops;
        let lo = center.saturating_sub(before);
        let hi = (center + after + 1).min(ops.len()).max(lo);
        let mut lines = Vec::new();
        lines.push(format!(
            "    ... op {lo}..{} of {} (stopped at op {center}) ...",
            hi as isize - 1,
            ops.len()
        ));
        for j in lo..hi {
            let mark = if j == center { " >>> " } else { "     " };
            lines.push(format!("{mark}op {j:<5} {}", ops[j].fmt()));
        }
        lines.join("\n")
    }

    /// Trace with the baseline default of 10 ops on either side.
    pub fn stack_trace_default(&self, center: usize) -> String {
        self.stack_trace(center, 10, 10)
    }

    /// Renders the ledger report; returns 0 for 100% pass, 1 for a frontier,
    /// 2 for a clean-but-waived walk.
    pub fn report<W: Write>(&self, title: &str, out: &mut W) -> io::Result<i32> {
        let ledger = &self.ledger;
        let bar = "=".repeat(78);
        writeln!(out, "\n{bar}\n{title}\n{bar}")?;
        writeln!(
            out,
            "device dev{} · {} host-to-device ops · {} responses served as input\n",
            self.cap.dev,
            ledger.total,
            self.cap.responses.len()
        )?;

        writeln!(
            out,
            "REPRODUCED by real driver code: {} ops ({:.1}%)",
            ledger.reproduced,
            ledger.coverage()
        )?;
        for (label, n) in ledger.most_common() {
            if n != 0 {
                writeln!(out, "    {label:.<44} {n}")?;
            }
        }

        if !ledger.waived.is_empty() {
            let count = ledger.waived_count();
            let pct =
                if ledger.total == 0 { 0.0 } else { 100.0 * count as f64 / ledger.total as f64 };
            writeln!(
                out,
                "\nWAIVED (named, not replayed against the port): {count} ops ({pct:.1}%)"
            )?;
            for bucket in &ledger.waived {
                let total = bucket.ops.len() + bucket.n_extra;
                let where_base = if bucket.frames.is_empty() {
                    String::new()
                } else {
                    let min = bucket.frames.iter().min().copied().unwrap_or(0);
                    let max = bucket.frames.iter().max().copied().unwrap_or(0);
                    format!("frames {min}-{max}")
                };
                if bucket.n_extra != 0 {
                    let tags = if bucket.ops.is_empty() {
                        format!("{} port-extra", bucket.n_extra)
                    } else {
                        format!("{} port-extra + {} wire", bucket.n_extra, bucket.ops.len())
                    };
                    let where_text = if where_base.is_empty() {
                        "port-emitted, no wire op".to_string()
                    } else {
                        format!("{where_base}; port-emitted, no wire op")
                    };
                    writeln!(out, "    {:.<44} {total} ops  ({tags}; {where_text})", bucket.name)?;
                } else {
                    writeln!(out, "    {:.<44} {total} ops  ({where_base})", bucket.name)?;
                }
                writeln!(out, "        why: {}", bucket.why)?;
            }
        } else {
            writeln!(out, "\nWAIVED: none.")?;
        }

        if let Some(frontier) = &ledger.frontier {
            writeln!(
                out,
                "\nFRONTIER (first op nothing reproduces): op #{} = {}",
                frontier.idx,
                frontier.fmt()
            )?;
            writeln!(out, "    reason: {}", ledger.frontier_reason)?;
            writeln!(out, "    port this next.\n")?;
            writeln!(out, "{}", self.stack_trace_default(frontier.idx))?;
        } else if !self.done() {
            if let Some(next) = self.peek() {
                let remaining = ledger.total as isize - self.i as isize;
                writeln!(
                    out,
                    "\nUNWALKED TAIL: stopped at op #{} = {} ({remaining} ops remain)\n",
                    next.idx,
                    next.fmt()
                )?;
                writeln!(out, "{}", self.stack_trace_default(next.idx))?;
            }
        }

        let unaccounted =
            ledger.total as isize - ledger.reproduced as isize - ledger.wire_waived() as isize;
        let extra_note = if ledger.extras_count() != 0 {
            format!(" (+{} port-extra)", ledger.extras_count())
        } else {
            String::new()
        };
        writeln!(out, "\n{}", "-".repeat(78))?;
        writeln!(
            out,
            "COVERAGE: {}/{} = {:.1}% replayed against real driver code",
            ledger.reproduced,
            ledger.total,
            ledger.coverage()
        )?;
        writeln!(
            out,
            "          wire-waived {} · unaccounted {unaccounted}{extra_note}",
            ledger.wire_waived()
        )?;
        if ledger.frontier.is_none() && self.done() && ledger.waived_count() == 0 {
            writeln!(out, "RESULT: PASS. Every recorded op reproduced by real driver code.")?;
            return Ok(0);
        }
        if ledger.frontier.is_none() && self.done() {
            writeln!(
                out,
                "RESULT: CLEAN BUT WAIVED. No divergence, {} ops waived above. Not a 100% pass.",
                ledger.waived_count()
            )?;
            return Ok(2);
        }
        writeln!(out, "RESULT: FRONTIER. The walk stopped; see the op above and its trace.")?;
        Ok(1)
    }
}
