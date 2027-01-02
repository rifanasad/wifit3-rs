//! Ledger report and stack-trace rendering tests.

use super::super::*;
use super::common::*;

fn render(walk: &Walk, title: &str) -> (i32, String) {
    let mut out = Vec::new();
    let code = walk.report(title, &mut out).expect("report writes");
    (code, String::from_utf8(out).expect("utf8 report"))
}

fn dots(name: &str) -> String {
    ".".repeat(44 - name.len())
}

#[test]
fn report_pass_exact_output_and_exit_zero() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[0x12, 0x34]), bulk_op(1, 2, 0x08, &[1, 2])];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    walk.run::<(), &'static str>("bringup", |dev| {
        let _ = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 2u16)?;
        dev.write(0x08, &[1, 2])?;
        Ok(())
    })
    .unwrap();
    let bar = "=".repeat(78);
    let dash = "-".repeat(78);
    let mut expected = String::new();
    expected.push_str(&format!("\n{bar}\nPASS CASE\n{bar}\n"));
    expected.push_str("device dev3 · 2 host-to-device ops · 0 responses served as input\n\n");
    expected.push_str("REPRODUCED by real driver code: 2 ops (100.0%)\n");
    expected.push_str(&format!("    bringup{} 2\n", dots("bringup")));
    expected.push_str("\nWAIVED: none.\n");
    expected.push_str(&format!("\n{dash}\n"));
    expected.push_str("COVERAGE: 2/2 = 100.0% replayed against real driver code\n");
    expected.push_str("          wire-waived 0 · unaccounted 0\n");
    expected.push_str("RESULT: PASS. Every recorded op reproduced by real driver code.\n");
    let (code, report) = render(&walk, "PASS CASE");
    assert_eq!(report, expected);
    assert_eq!(code, 0);
}

#[test]
fn report_clean_but_waived_exact_output_and_exit_two() {
    let ops =
        vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[0xaa]), ctrl_op(1, 2, 0x40, 0x06, 0, 0x10, &[0xaa])];
    let ws = WaiverSet::with([
        Waiver::new("skip", "kernel probe").with_match(|op| op.idx == 0),
        Waiver::new("extra", "port reset").with_extra(|port| port.is_bulk && port.ep == 0x09),
    ]);
    let mut walk = Walk::new(capture(ops, vec![]), Some(ws), false);
    assert_eq!(walk.waive_own(None), 1);
    walk.run::<(), &'static str>("phase", |dev| {
        dev.write(0x09, &[1, 2, 3])?;
        dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[0xaa][..])?;
        Ok(())
    })
    .unwrap();
    let bar = "=".repeat(78);
    let dash = "-".repeat(78);
    let mut expected = String::new();
    expected.push_str(&format!("\n{bar}\nWAIVED CASE\n{bar}\n"));
    expected.push_str("device dev3 · 2 host-to-device ops · 0 responses served as input\n\n");
    expected.push_str("REPRODUCED by real driver code: 1 ops (50.0%)\n");
    expected.push_str(&format!("    phase{} 1\n", dots("phase")));
    expected.push_str("\nWAIVED (named, not replayed against the port): 2 ops (100.0%)\n");
    expected.push_str(&format!(
        "    skip{} 1 ops  (frames 1-1)\n        why: kernel probe\n",
        dots("skip")
    ));
    expected.push_str(&format!(
        "    extra{} 1 ops  (1 port-extra; port-emitted, no wire op)\n        why: port reset\n",
        dots("extra")
    ));
    expected.push_str(&format!("\n{dash}\n"));
    expected.push_str("COVERAGE: 1/2 = 50.0% replayed against real driver code\n");
    expected.push_str("          wire-waived 1 · unaccounted 0 (+1 port-extra)\n");
    expected.push_str(
        "RESULT: CLEAN BUT WAIVED. No divergence, 2 ops waived above. Not a 100% pass.\n",
    );
    let (code, report) = render(&walk, "WAIVED CASE");
    assert_eq!(report, expected);
    assert_eq!(code, 2);
}

#[test]
fn report_frontier_includes_reason_and_arrowed_trace() {
    let ops = vec![
        ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1, 2]),
        ctrl_op(1, 2, 0x40, 0x06, 0, 0x10, &[0xaa]),
        ctrl_op(2, 3, 0xC0, 0x07, 0, 0, &[0xbb]),
    ];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    let _ = walk.run::<(), &'static str>("bringup", |dev| {
        let _ = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 2u16)?;
        dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[0xbb][..])?;
        Ok(())
    });
    let (code, report) = render(&walk, "FRONTIER CASE");
    assert_eq!(code, 1);
    assert!(report.contains(
        "FRONTIER (first op nothing reproduces): op #1 = ctrl-WR [vend] breq=0x06 0x00000010=aa @f2\n"
    ));
    assert!(
        report.contains(
            "    reason: op #1: WRITE 0x00000010 value mismatch: port bb vs wire aa @f2\n"
        )
    );
    assert!(report.contains("    port this next.\n\n"));
    assert!(report.contains("    ... op 0..2 of 3 (stopped at op 1) ...\n"));
    assert!(report.contains("     op 0     ctrl-RD [vend] breq=0x07 0x00000000 @f1\n"));
    assert!(report.contains(" >>> op 1     ctrl-WR [vend] breq=0x06 0x00000010=aa @f2\n"));
    assert!(report.contains("     op 2     ctrl-RD [vend] breq=0x07 0x00000000 @f3\n"));
    assert!(report.contains("COVERAGE: 1/3 = 33.3% replayed against real driver code\n"));
    assert!(report.contains("          wire-waived 0 · unaccounted 2\n"));
    assert!(
        report.ends_with("RESULT: FRONTIER. The walk stopped; see the op above and its trace.\n")
    );
    assert!(!report.contains("UNWALKED TAIL"));
}

#[test]
fn report_unwalked_tail_shows_next_op_and_remaining_count() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1]), ctrl_op(1, 2, 0xC0, 0x07, 0, 1, &[2])];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    walk.run::<(), &'static str>("phase", |dev| {
        let _ = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 1u16)?;
        Ok(())
    })
    .unwrap();
    let (code, report) = render(&walk, "TAIL CASE");
    assert_eq!(code, 1);
    assert!(report.contains(
        "UNWALKED TAIL: stopped at op #1 = ctrl-RD [vend] breq=0x07 0x00000001 @f2 (1 ops remain)\n\n"
    ));
    assert!(report.contains("    ... op 0..1 of 2 (stopped at op 1) ...\n"));
    assert!(report.contains(" >>> op 1     ctrl-RD [vend] breq=0x07 0x00000001 @f2\n"));
    assert!(report.contains("COVERAGE: 1/2 = 50.0% replayed against real driver code\n"));
    assert!(report.contains("          wire-waived 0 · unaccounted 1\n"));
    assert!(!report.contains("FRONTIER ("));
}

#[test]
fn stack_trace_clips_window_and_marks_center() {
    let ops = (0..5).map(|i| ctrl_op(i, i + 1, 0xC0, 0x07, 0, i as u16, &[])).collect();
    let walk = Walk::new(capture(ops, vec![]), None, false);
    let trace = walk.stack_trace(2, 1, 1);
    let lines: Vec<&str> = trace.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "    ... op 1..3 of 5 (stopped at op 2) ...");
    assert_eq!(lines[1], "     op 1     ctrl-RD [vend] breq=0x07 0x00000001 @f2");
    assert_eq!(lines[2], " >>> op 2     ctrl-RD [vend] breq=0x07 0x00000002 @f3");
    assert_eq!(lines[3], "     op 3     ctrl-RD [vend] breq=0x07 0x00000003 @f4");
    let default = walk.stack_trace_default(0);
    assert!(default.starts_with("    ... op 0..4 of 5 (stopped at op 0) ...\n"));
    assert_eq!(default.lines().count(), 6);
    assert!(default.lines().nth(1).unwrap().starts_with(" >>> op 0"));
}

#[test]
fn stack_trace_handles_empty_ops() {
    let walk = Walk::new(capture(vec![], vec![]), None, false);
    assert_eq!(walk.stack_trace(0, 10, 10), "    ... op 0..-1 of 0 (stopped at op 0) ...");
}

#[test]
fn report_fresh_walk_reports_unwalked_tail_and_frontier() {
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[1])];
    let walk = Walk::new(capture(ops, vec![]), None, false);
    let (code, report) = render(&walk, "FRESH");
    assert_eq!(code, 1);
    assert!(report.contains("UNWALKED TAIL: stopped at op #0 = ctrl-WR [vend] breq=0x06 0x00000000=01 @f1 (1 ops remain)"));
    assert!(report.contains("COVERAGE: 0/1 = 0.0% replayed against real driver code"));
    assert!(report.contains("RESULT: FRONTIER."));
}
