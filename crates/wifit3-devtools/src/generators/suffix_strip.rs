//! Corporate-suffix stripping ported from `gen_fingerprint_vendors.py`'s
//! `_SUFFIX_RE`. Split out so the vendor-table module stays under the line
//! budget; the matcher itself is unchanged.

// ---------------------------------------------------------------------------
// The Python regex is `,?\s*(alt)\.?\s*$` with ordered alternatives. This
// matcher replicates leftmost start, greedy quantifiers backtracking in regex
// order (rightmost quantifier first), ordered alternation, and the trailing
// `\.?\s*$` tail. Alternatives emit candidate end positions in greedy order;
// the first candidate whose tail matches wins, mirroring backtracking.
// ---------------------------------------------------------------------------

pub(crate) enum SuffixAlt {
    /// Literal, optionally followed by one dot (the alt's own `\.?`).
    Plain { lit: &'static str, dot: bool },
    /// `co\.,?\s*ltd\.?`
    CoLtd,
    /// `pty\.?\s*ltd\.?` / `pvt\.?\s*ltd\.?`
    PtyLtd { lit: &'static str },
}

pub(crate) const SUFFIX_ALTS: &[SuffixAlt] = &[
    SuffixAlt::Plain { lit: "incorporated", dot: false },
    SuffixAlt::Plain { lit: "inc", dot: true },
    SuffixAlt::Plain { lit: "llc", dot: true },
    SuffixAlt::Plain { lit: "ltd", dot: true },
    SuffixAlt::CoLtd,
    SuffixAlt::Plain { lit: "corporation", dot: false },
    SuffixAlt::Plain { lit: "corp", dot: true },
    SuffixAlt::Plain { lit: "gmbh", dot: false },
    SuffixAlt::Plain { lit: "s.a", dot: true },
    SuffixAlt::Plain { lit: "s.p.a", dot: true },
    SuffixAlt::Plain { lit: "b.v", dot: true },
    SuffixAlt::PtyLtd { lit: "pty" },
    SuffixAlt::PtyLtd { lit: "pvt" },
    SuffixAlt::Plain { lit: "ag", dot: false },
    SuffixAlt::Plain { lit: "company", dot: false },
    SuffixAlt::Plain { lit: "limited", dot: false },
    SuffixAlt::Plain { lit: "closed joint stock company", dot: false },
    SuffixAlt::Plain { lit: "open joint stock company", dot: false },
    SuffixAlt::Plain { lit: "jsc", dot: false },
    SuffixAlt::Plain { lit: "oao", dot: false },
    SuffixAlt::Plain { lit: "zao", dot: false },
    SuffixAlt::Plain { lit: "ooo", dot: false },
    SuffixAlt::Plain { lit: "systems", dot: false },
    SuffixAlt::Plain { lit: "holding", dot: false },
];

fn eq_ci_at(ch: &[char], at: usize, lit: &str) -> bool {
    let lc: Vec<char> = lit.chars().collect();
    ch.len() >= at + lc.len()
        && ch[at..at + lc.len()].iter().zip(&lc).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn ws_run(ch: &[char], at: usize) -> usize {
    ch[at..].iter().take_while(|c| c.is_whitespace()).count()
}

fn all_ws(ch: &[char], at: usize) -> bool {
    ch[at..].iter().all(|c| c.is_whitespace())
}

/// Trailing `\.?\s*$`: greedy dot first (spaces to end), then bare spaces.
fn tail_ok(ch: &[char], e: usize) -> bool {
    if ch.get(e) == Some(&'.') && all_ws(ch, e + 1) {
        return true;
    }
    all_ws(ch, e)
}

/// End candidates after one alternative at `at`, greedy order first.
fn alt_candidates(alt: &SuffixAlt, ch: &[char], at: usize) -> Vec<usize> {
    match alt {
        SuffixAlt::Plain { lit, dot } => {
            if !eq_ci_at(ch, at, lit) {
                return Vec::new();
            }
            let base = at + lit.chars().count();
            let mut cands = Vec::new();
            if *dot && ch.get(base) == Some(&'.') {
                cands.push(base + 1);
            }
            cands.push(base);
            cands
        }
        SuffixAlt::CoLtd => {
            if !eq_ci_at(ch, at, "co.") {
                return Vec::new();
            }
            let after_co = at + 3;
            let comma = ch.get(after_co) == Some(&',');
            let starts: Vec<usize> =
                if comma { vec![after_co + 1, after_co] } else { vec![after_co] };
            let mut cands = Vec::new();
            for start in starts {
                let m = ws_run(ch, start);
                for n in (0..=m).rev() {
                    let k = start + n;
                    if eq_ci_at(ch, k, "ltd") {
                        let e = k + 3;
                        if ch.get(e) == Some(&'.') {
                            cands.push(e + 1);
                        }
                        cands.push(e);
                    }
                }
            }
            cands
        }
        SuffixAlt::PtyLtd { lit } => {
            if !eq_ci_at(ch, at, lit) {
                return Vec::new();
            }
            let base = at + lit.chars().count();
            let dot = ch.get(base) == Some(&'.');
            let starts: Vec<usize> = if dot { vec![base + 1, base] } else { vec![base] };
            let mut cands = Vec::new();
            for start in starts {
                let m = ws_run(ch, start);
                for n in (0..=m).rev() {
                    let k = start + n;
                    if eq_ci_at(ch, k, "ltd") {
                        let e = k + 3;
                        if ch.get(e) == Some(&'.') {
                            cands.push(e + 1);
                        }
                        cands.push(e);
                    }
                }
            }
            cands
        }
    }
}

/// Leftmost index where `,?\s*(alt)\.?\s*$` matches, or `None`.
fn suffix_match(ch: &[char]) -> Option<usize> {
    for i in 0..ch.len() {
        let mut starts: Vec<usize> = Vec::new();
        if ch.get(i) == Some(&',') {
            starts.push(i + 1);
        }
        starts.push(i);
        for &start in &starts {
            let m = ws_run(ch, start);
            for n in (0..=m).rev() {
                let k = start + n;
                for alt in SUFFIX_ALTS {
                    for cand in alt_candidates(alt, ch, k) {
                        if tail_ok(ch, cand) {
                            return Some(i);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Strip one stacked corporate suffix; `false` when nothing matches.
pub(crate) fn strip_once(ch: &mut Vec<char>) -> bool {
    match suffix_match(ch) {
        Some(start) => {
            ch.truncate(start);
            true
        }
        None => false,
    }
}
