//! `audit_coverage` output and blind-spot detection tests.

use super::support::{
    DEV, OTHER_DEV, bulk_in_complete, bulk_in_submit, bulk_out, bulk_out_complete, ctrl_complete,
    ctrl_write, interrupt_in, parse,
};
use crate::porting::rtw88::audit_coverage;

#[test]
fn audit_prints_reproduced_and_input_channels() {
    let records = vec![
        ctrl_write(1, DEV, 0x0100, &[1]),
        ctrl_complete(1, DEV, &[]),
        bulk_out(2, DEV, 0x01, &[2, 3]),
        bulk_out_complete(2, DEV, 0x01),
        bulk_in_submit(3, DEV, 0x04),
        bulk_in_complete(3, DEV, 0x04, &[4, 5]),
        ctrl_write(4, OTHER_DEV, 0x0100, &[9]),
    ];
    let packets = parse(&records);
    let mut out = Vec::new();
    let ok = audit_coverage(&packets, DEV, &mut out).expect("audit writes");
    assert!(ok);
    let text = String::from_utf8(out).expect("utf8");
    let expected = concat!(
        "  coverage audit (dev3), packets incl. completions:\n",
        "     control   ep 0x00        2  REPRODUCE  (control: vendor regs/FW; std enumeration is OS-level)\n",
        "     bulk      ep 0x01        2  REPRODUCE  (bulk-OUT: FW/TX)\n",
        "     bulk      ep 0x84        2  input only (bulk-IN RX, chip->host)\n",
    );
    assert_eq!(text, expected);
}

#[test]
fn audit_flags_a_blind_spot_and_returns_false() {
    let records = vec![interrupt_in(1, DEV, 0x03, &[0xaa]), ctrl_write(2, DEV, 0x0100, &[1])];
    let packets = parse(&records);
    let mut out = Vec::new();
    let ok = audit_coverage(&packets, DEV, &mut out).expect("audit writes");
    assert!(!ok);
    let text = String::from_utf8(out).expect("utf8");
    let expected = concat!(
        "  coverage audit (dev3), packets incl. completions:\n",
        "     interrupt ep 0x83        1  ** BLIND SPOT: interrupt IN -- driver may use this **\n",
        "     control   ep 0x00        1  REPRODUCE  (control: vendor regs/FW; std enumeration is OS-level)\n",
        "  !! the card uses a channel the replay does NOT reproduce -- investigate before trusting any PASS\n",
    );
    assert_eq!(text, expected);
}

#[test]
fn audit_with_no_traffic_prints_only_the_header() {
    let packets = parse(&[]);
    let mut out = Vec::new();
    let ok = audit_coverage(&packets, DEV, &mut out).expect("audit writes");
    assert!(ok);
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "  coverage audit (dev3), packets incl. completions:\n"
    );
}
