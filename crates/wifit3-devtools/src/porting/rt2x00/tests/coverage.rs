//! Coverage audit formatting and blind-spot detection tests.

use super::support::{
    DEV, OTHER_DEV, bulk_in_complete, bulk_out, ctrl_complete, ctrl_write, interrupt_in, parse,
};
use crate::porting::rt2x00::audit_coverage;

#[test]
fn renders_sorted_coverage_lines_and_accepts_known_channels() {
    let records = vec![
        ctrl_write(1, DEV, 6, 0x0100, &[1]),
        ctrl_complete(2, DEV, &[]),
        bulk_in_complete(3, DEV, 1, &[9]),
        bulk_out(4, DEV, 2, &[8, 7]),
        ctrl_write(5, OTHER_DEV, 6, 0x0100, &[1]),
    ];
    let packets = parse(&records);
    let mut out = Vec::new();
    let ok = audit_coverage(&packets, DEV, &mut out).expect("audit");
    assert!(ok);
    let text = String::from_utf8(out).expect("utf8");
    let expected = concat!(
        "  coverage audit (dev3):\n",
        "     control   ep 0x00        2  REPRODUCE  (control: vendor regs + EEPROM + FW chunks)\n",
        "     bulk      ep 0x02        1  out of scope (bulk-OUT TX frames; the bring-up gate is control-only)\n",
        "     bulk      ep 0x81        1  input only (bulk-IN RX, chip->host)\n",
    );
    assert_eq!(text, expected);
}

#[test]
fn flags_blind_spots_and_unknown_transfer_types() {
    let records = vec![interrupt_in(1, DEV, 1, &[1]), ctrl_write(2, DEV, 6, 0x0100, &[1])];
    let packets = parse(&records);
    let mut out = Vec::new();
    let ok = audit_coverage(&packets, DEV, &mut out).expect("audit");
    assert!(!ok);
    let text = String::from_utf8(out).expect("utf8");
    let expected = concat!(
        "  coverage audit (dev3):\n",
        "     interrupt ep 0x81        1  ** BLIND SPOT: interrupt IN **\n",
        "     control   ep 0x00        1  REPRODUCE  (control: vendor regs + EEPROM + FW chunks)\n",
    );
    assert_eq!(text, expected);

    let unknown =
        parse(&[crate::porting::testutil::UsbRecord::new(1, true, 4, 0, DEV).encode(&[])]);
    let mut out = Vec::new();
    let ok = audit_coverage(&unknown, DEV, &mut out).expect("audit");
    assert!(!ok);
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(
        text,
        concat!(
            "  coverage audit (dev3):\n",
            "     type0x04  ep 0x00        1  ** BLIND SPOT: type0x04 OUT **\n",
        )
    );
}
