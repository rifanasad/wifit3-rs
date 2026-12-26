use wifit3_crypto::crc32;
use wifit3_protocol::wep::{CRC32_RESIDUE, chop_last_byte_and_fixup, icv, wep_encrypt};

/// Deterministic xorshift64* so the random WEP vectors need no external crate.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn range(&mut self, low: usize, high: usize) -> usize {
        low + (self.next_u64() % (high - low) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

fn decrypt_with(body: &[u8], keystream: &[u8]) -> Vec<u8> {
    body.iter().zip(keystream.iter()).map(|(b, k)| b ^ k).collect()
}

#[test]
fn crc32_residue_constant() {
    let range: Vec<u8> = (0u8..36).collect();
    for data in [&b"hello"[..], &b"test123"[..], &range[..]] {
        let mut frame = data.to_vec();
        frame.extend_from_slice(&icv(data));
        assert_eq!(crc32(&frame), CRC32_RESIDUE);
    }
}

#[test]
fn chopchop_fixup_valid_for_correct_guess_only() {
    let mut rng = Rng::new(0x6a09_e667_f3bc_c909);
    for _ in 0..40 {
        let ks = rng.bytes(80);
        let data_len = rng.range(8, 40);
        let data = rng.bytes(data_len);
        let body = wep_encrypt(&ks, &data).expect("body");
        let mut plaintext = data.clone();
        plaintext.extend_from_slice(&icv(&data));
        let true_last = *plaintext.last().expect("last");

        let short = chop_last_byte_and_fixup(&body, true_last).expect("chop");
        assert_eq!(crc32(&decrypt_with(&short, &ks)), CRC32_RESIDUE);

        let wrong = chop_last_byte_and_fixup(&body, true_last ^ 0x5a).expect("chop");
        assert_ne!(crc32(&decrypt_with(&wrong, &ks)), CRC32_RESIDUE);
    }
}

#[test]
fn chopchop_exactly_one_valid_guess_per_step() {
    let mut rng = Rng::new(0xbb67_ae85_84ca_a73b);
    for _ in 0..120 {
        let ks = rng.bytes(48);
        let data_len = rng.range(8, 44);
        let data = rng.bytes(data_len);
        let body = wep_encrypt(&ks, &data).expect("body");
        let mut valid = Vec::new();
        for guess in 0u8..=255 {
            let chopped = chop_last_byte_and_fixup(&body, guess).expect("chop");
            if crc32(&decrypt_with(&chopped, &ks)) == CRC32_RESIDUE {
                valid.push(guess);
            }
        }
        let mut plaintext = data;
        let tag = icv(&plaintext);
        plaintext.extend_from_slice(&tag);
        let expected = *plaintext.last().expect("last");
        assert_eq!(valid.as_slice(), &[expected][..]);
    }
}

#[test]
fn chopchop_iterates_keeping_frames_valid() {
    let ks: Vec<u8> = (0..80).map(|i| (i * 3 + 1) as u8).collect();
    let mut rng = Rng::new(0x3c6e_f372_fe94_f82b);
    let data = rng.bytes(20);
    let mut body = wep_encrypt(&ks, &data).expect("body");
    for _ in 0..5 {
        let plain = decrypt_with(&body, &ks);
        assert_eq!(crc32(&plain), CRC32_RESIDUE);
        let last = *plain.last().expect("last");
        body = chop_last_byte_and_fixup(&body, last).expect("chop");
    }
}
