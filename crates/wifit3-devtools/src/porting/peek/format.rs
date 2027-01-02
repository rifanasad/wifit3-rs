//! Frame formatting for the peeked usbmon payload.

use super::{PAYLOAD_OFFSET, SETUP_OFFSET};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Formats one frame exactly as the baseline's `print` calls do.
///
/// `cap_len` is the captured length and must equal `data.len()`; the setup
/// line is emitted when `cap_len >= 48` and the payload line when
/// `cap_len > 64`, matching the baseline's conditions.
pub fn format_frame(frame_no: usize, cap_len: usize, data: &[u8]) -> String {
    debug_assert_eq!(cap_len, data.len());
    let mut out = String::new();
    out.push_str(&format!("--- frame {frame_no} (len {cap_len}) ---\n"));
    out.push_str(&format!(
        "  evt={} xfer={} ep=0x{:02x} dev={} bus={}\n",
        char_repr(data[8]),
        data[9],
        data[10],
        data[11],
        u16::from_le_bytes([data[12], data[13]]),
    ));
    if cap_len >= SETUP_OFFSET + 8 {
        let setup = &data[SETUP_OFFSET..SETUP_OFFSET + 8];
        out.push_str(&format!(
            "  setup: bmReq=0x{:02x} bReq=0x{:02x} wVal=0x{:04x} wIdx=0x{:04x} wLen=0x{:04x}\n",
            setup[0],
            setup[1],
            u16::from_le_bytes([setup[2], setup[3]]),
            u16::from_le_bytes([setup[4], setup[5]]),
            u16::from_le_bytes([setup[6], setup[7]]),
        ));
    }
    if cap_len > PAYLOAD_OFFSET {
        out.push_str(&format!(
            "  payload({}): {}\n",
            data.len() - PAYLOAD_OFFSET,
            hex_lower(&data[PAYLOAD_OFFSET..])
        ));
    }
    out
}

/// Python `repr` of a one-character `str`, for the `evt` byte: printable ASCII
/// stays bare, the usual escapes are used, everything else is `\xNN`.
fn char_repr(byte: u8) -> String {
    match byte {
        b'\\' => "\\\\".to_string(),
        b'\'' => "\\'".to_string(),
        b'\t' => "\\t".to_string(),
        b'\n' => "\\n".to_string(),
        b'\r' => "\\r".to_string(),
        0x20..=0x7e => format!("'{}'", byte as char),
        other => format!("'\\x{other:02x}'"),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
