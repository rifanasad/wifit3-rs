//! `audit_coverage`: confront all of the card's traffic so the replay cannot
//! be silently blind to a channel. Control is what the replay reproduces;
//! bulk-IN is RX input; bulk-OUT is out of scope for the control-only
//! bring-up gate; anything else is a blind spot.

use std::collections::HashMap;
use std::io::{self, Write};

use super::capture::UsbPacket;

const XFER_ISO: u8 = 0x00;
const XFER_INTERRUPT: u8 = 0x01;
const XFER_CONTROL: u8 = 0x02;
const XFER_BULK: u8 = 0x03;
const ENDPOINT_IN_BIT: u8 = 0x80;

fn transfer_name(transfer_type: u8) -> String {
    match transfer_type {
        XFER_ISO => "iso".to_string(),
        XFER_INTERRUPT => "interrupt".to_string(),
        XFER_CONTROL => "control".to_string(),
        XFER_BULK => "bulk".to_string(),
        other => format!("type0x{other:02x}"),
    }
}

/// Prints the coverage audit for `dev` to `out` and returns whether every
/// channel is reproduced or explicitly in/out of scope.
///
/// Output layout matches the baseline's `print` calls:
/// `  coverage audit (devN):` then one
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
    keys.sort_unstable();

    writeln!(out, "  coverage audit (dev{dev}):")?;
    let mut ok = true;
    for key in keys {
        let (ttype, ep) = key;
        let count = seen[&key];
        let name = transfer_name(ttype);
        let is_in = ep & ENDPOINT_IN_BIT != 0;
        let ep_display = format!("0x{ep:02x}");
        let tag = if ttype == XFER_CONTROL {
            "REPRODUCE  (control: vendor regs + EEPROM + FW chunks)".to_string()
        } else if ttype == XFER_BULK && is_in {
            "input only (bulk-IN RX, chip->host)".to_string()
        } else if ttype == XFER_BULK {
            "out of scope (bulk-OUT TX frames; the bring-up gate is control-only)".to_string()
        } else {
            ok = false;
            let direction = if is_in { "IN" } else { "OUT" };
            format!("** BLIND SPOT: {name} {direction} **")
        };
        writeln!(out, "     {name:<9} ep {ep_display:>4}  {count:>7}  {tag}")?;
    }
    Ok(ok)
}
