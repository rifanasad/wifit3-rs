//! IEEE 802.3 CRC-32 (same polynomial/init as zlib and WEP ICV).

const POLY: u32 = 0xedb8_8320;

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 { (value >> 1) ^ POLY } else { value >> 1 };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = make_table();

pub fn crc_register(data: &[u8], mut register: u32) -> u32 {
    for &byte in data {
        let index = ((register ^ byte as u32) & 0xff) as usize;
        register = (register >> 8) ^ CRC_TABLE[index];
    }
    register
}

pub fn crc32(data: &[u8]) -> u32 {
    crc_register(data, 0xffff_ffff) ^ 0xffff_ffff
}

pub fn crc32_table(index: u8) -> u32 {
    CRC_TABLE[index as usize]
}

/// Undo one CRC step: recover the register before `byte` from the register after.
pub fn reverse_crc_byte(register_after: u32, byte: u8) -> u32 {
    let top = (register_after >> 24) as u8;
    let mut index = 0usize;
    while CRC_TABLE[index] >> 24 != top as u32 {
        index += 1;
    }
    let entry = CRC_TABLE[index];
    (((register_after ^ entry) << 8) & 0xffff_ffff) | ((index as u32 ^ byte as u32) & 0xff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_zlib_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b"hello world"), 0x0d4a_1185);
        assert_eq!(crc32(&[0u8; 32]), 0x190a_55ad);
        let residue = 0x2144_df1c;
        let cases: [&[u8]; 3] = [&b"hello"[..], b"test123", &[0u8; 36]];
        for data in cases {
            let icv = crc32(data).to_le_bytes();
            let mut blob = data.to_vec();
            blob.extend_from_slice(&icv);
            assert_eq!(crc32(&blob), residue);
        }
    }

    #[test]
    fn reverse_crc_byte_undoes_a_step() {
        let mut register = 0x1234_5678u32;
        for byte in [0u8, 1, 0x7f, 0x80, 0xff] {
            let after = (register >> 8) ^ crc32_table(((register ^ byte as u32) & 0xff) as u8);
            assert_eq!(reverse_crc_byte(after, byte), register);
            register = register.rotate_left(7) | 1;
        }
    }
}
