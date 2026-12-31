//! `audit_coverage`: confront the complete card traffic and print the
//! per-transfer/endpoint breakdown, returning `false` on any channel the
//! replay does not reproduce.

use std::collections::HashMap;
use std::io::{self, Write};

use super::usbmon::UsbPacket;

const XFER_CONTROL: u8 = 0x02;
const XFER_BULK: u8 = 0x03;
const ENDPOINT_IN_BIT: u8 = 0x80;

fn transfer_name(transfer_type: u8) -> String {
    match transfer_type {
        0x00 => "iso".to_string(),
        0x01 => "interrupt".to_string(),
        0x02 => "control".to_string(),
        0x03 => "bulk".to_string(),
        other => format!("type0x{other:02x}"),
    }
}

/// Prints the coverage audit for `dev` to `out` and returns whether every
/// channel is either reproduced (control, bulk-OUT) or input-only (bulk-IN).
///
/// Output layout matches the baseline's `print` calls:
/// `  coverage audit (devN), packets incl. completions:` then one
/// `     <name:9> ep <ep:>4>  <count:>7>  <tag>` line per sorted
/// `(transfer_type, endpoint)` pair.
pub fn audit_coverage<W: Write>(packets: &[UsbPacket], dev: u8, out: &mut W) -> io::Result<bool> {
    let mut seen: HashMap<(u8, u8), usize> = HashMap::new();
    for packet in packets {
        if packet.device != dev {
            continue;
        }
        *seen.entry((packet.transfer_type, packet.endpoint)).or_insert(0) += 1;
    }
    let mut keys: Vec<(u8, u8)> = seen.keys().copied().collect();
    keys.sort_by_key(|&(ttype, ep)| (format!("0x{ttype:02x}"), format!("0x{ep:02x}")));

    writeln!(out, "  coverage audit (dev{dev}), packets incl. completions:")?;
    let mut ok = true;
    for key in keys {
        let (ttype, ep) = key;
        let count = seen[&key];
        let name = transfer_name(ttype);
        let is_in = ep & ENDPOINT_IN_BIT != 0;
        let ep_display = format!("0x{ep:02x}");
        let tag = if ttype == XFER_CONTROL {
            "REPRODUCE  (control: vendor regs/FW; std enumeration is OS-level)".to_string()
        } else if ttype == XFER_BULK && !is_in {
            "REPRODUCE  (bulk-OUT: FW/TX)".to_string()
        } else if ttype == XFER_BULK && is_in {
            "input only (bulk-IN RX, chip->host)".to_string()
        } else {
            ok = false;
            let direction = if is_in { "IN" } else { "OUT" };
            format!("** BLIND SPOT: {name} {direction} -- driver may use this **")
        };
        writeln!(out, "     {name:<9} ep {ep_display:>4}  {count:>7}  {tag}")?;
    }
    if !ok {
        writeln!(
            out,
            "  !! the card uses a channel the replay does NOT reproduce -- investigate before trusting any PASS"
        )?;
    }
    Ok(ok)
}
