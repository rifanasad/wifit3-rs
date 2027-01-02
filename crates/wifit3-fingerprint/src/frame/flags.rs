//! Little-endian bitfield words with keep-unknown-bits semantics.
//!
//! Mirrors `scripts/id/frame.py` plain-`Flag(boundary=KEEP)` classes: unknown or
//! reserved bits stay in the word so a decode round-trips and a change in an
//! unnamed bit still diffs. Members of different flag classes are distinct types
//! and never compare equal, matching the cross-vocabulary rule of the vocab
//! enums.

/// An unnamed-bit-preserving flag word, little-endian bytes, trailing zero bytes
/// stripped so equality is by integer value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlagBits {
    bytes: Vec<u8>,
}

impl FlagBits {
    pub fn from_le(bytes: &[u8]) -> Self {
        let mut out = bytes.to_vec();
        while out.last() == Some(&0) {
            out.pop();
        }
        FlagBits { bytes: out }
    }

    pub fn from_u128(word: u128) -> Self {
        let mut out = Vec::new();
        let mut w = word;
        while w > 0 {
            out.push((w & 0xff) as u8);
            w >>= 8;
        }
        FlagBits { bytes: out }
    }

    pub fn zero() -> Self {
        FlagBits { bytes: Vec::new() }
    }

    /// Bit `bit` (0-based, little endian) is set?
    pub fn has_bit(&self, bit: u32) -> bool {
        let byte = (bit / 8) as usize;
        let off = (bit % 8) as u8;
        self.bytes.get(byte).is_some_and(|b| (b >> off) & 1 == 1)
    }

    pub fn set_bit(&mut self, bit: u32) {
        let byte = (bit / 8) as usize;
        let off = (bit % 8) as u8;
        while self.bytes.len() <= byte {
            self.bytes.push(0);
        }
        self.bytes[byte] |= 1 << off;
    }

    /// Set every bit of `mask` (little-endian value).
    pub fn or_mask(&mut self, mask: u128) {
        let mut m = mask;
        let mut i = 0;
        while m > 0 {
            let byte = (m & 0xff) as u8;
            if i < self.bytes.len() {
                self.bytes[i] |= byte;
            } else {
                self.bytes.push(byte);
            }
            m >>= 8;
            i += 1;
        }
        while self.bytes.last() == Some(&0) {
            self.bytes.pop();
        }
    }

    /// word & ~mask, bytewise over the shorter length padded with zeros.
    pub fn and_not(&self, mask: &[u8]) -> FlagBits {
        let n = self.bytes.len().max(mask.len());
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let b = *self.bytes.get(i).unwrap_or(&0);
            let m = *mask.get(i).unwrap_or(&0);
            out.push(b & !m);
        }
        FlagBits::from_le(&out)
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Little-endian value of the word as u128 (bits past 128 are dropped by
    /// callers only when a member table needs them; decode keeps them bytewise).
    pub fn as_u128(&self) -> u128 {
        let mut out: u128 = 0;
        for (i, b) in self.bytes.iter().enumerate() {
            if i < 16 {
                out |= (*b as u128) << (8 * i);
            }
        }
        out
    }

    /// Lowercase hex of the integer value, no leading zeros (empty word -> "0").
    pub fn hex(&self) -> String {
        if self.bytes.is_empty() {
            return "0".to_string();
        }
        let mut s = String::new();
        for b in self.bytes.iter().rev() {
            s.push_str(&format!("{:02x}", b));
        }
        while s.len() > 1 && s.starts_with('0') {
            s.remove(0);
        }
        s
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Render a flag word: named bits joined by `|` in member order, unnamed
/// residual as `+0xhex` (or bare hex when no name matched), `0` when empty.
pub fn fmt_flag(names: &[(&str, u128)], bits: &FlagBits) -> String {
    let mut text = String::new();
    let mut covered = FlagBits::zero();
    for (name, mask) in names {
        if bits.has_bit(msb(*mask)) {
            if !text.is_empty() {
                text.push('|');
            }
            text.push_str(name);
            covered.or_mask(*mask);
        }
    }
    let residual = bits.and_not(covered.bytes());
    if !residual.is_empty() {
        let hex = residual.hex();
        if text.is_empty() {
            text.push_str("0x");
            text.push_str(&hex);
        } else {
            text.push_str("+0x");
            text.push_str(&hex);
        }
    }
    if text.is_empty() {
        text.push('0');
    }
    text
}

fn msb(mask: u128) -> u32 {
    127 - mask.leading_zeros()
}
