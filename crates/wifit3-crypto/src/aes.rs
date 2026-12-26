//! AES-128 block encryption/decryption, CBC mode and AES-CMAC (RFC 4493).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    InvalidLength,
}

impl fmt::Display for AesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("AES input length must be a multiple of 16 bytes"),
        }
    }
}

impl std::error::Error for AesError {}

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

type RoundKeys = [[u8; 16]; 11];

fn xtime(value: u8) -> u8 {
    (value << 1) ^ if value & 0x80 != 0 { 0x1b } else { 0 }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        b >>= 1;
        a = xtime(a);
    }
    product
}

fn expand_key(key: &[u8; 16]) -> RoundKeys {
    let mut words = [0u32; 44];
    for (i, word) in words.iter_mut().take(4).enumerate() {
        *word = u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    for i in 4..44 {
        let mut temp = words[i - 1];
        if i % 4 == 0 {
            temp = temp.rotate_left(8);
            temp = u32::from_be_bytes(temp.to_be_bytes().map(|b| SBOX[b as usize]));
            temp ^= (RCON[i / 4 - 1] as u32) << 24;
        }
        words[i] = words[i - 4] ^ temp;
    }
    let mut keys = [[0u8; 16]; 11];
    for (round, round_key) in keys.iter_mut().enumerate() {
        for column in 0..4 {
            round_key[column * 4..column * 4 + 4]
                .copy_from_slice(&words[round * 4 + column].to_be_bytes());
        }
    }
    keys
}

fn shift_rows(state: &mut [u8; 16], inverse: bool) {
    let original = *state;
    for row in 1..4 {
        for column in 0..4 {
            let source = if inverse {
                (column + 4 - row) % 4
            } else {
                (column + row) % 4
            };
            state[column * 4 + row] = original[source * 4 + row];
        }
    }
}

fn mix_columns(state: &mut [u8; 16], inverse: bool) {
    let original = *state;
    for (index, chunk) in original.chunks_exact(4).enumerate() {
        let col = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let mixed = if !inverse {
            let all = col[0] ^ col[1] ^ col[2] ^ col[3];
            [
                col[0] ^ all ^ xtime(col[0] ^ col[1]),
                col[1] ^ all ^ xtime(col[1] ^ col[2]),
                col[2] ^ all ^ xtime(col[2] ^ col[3]),
                col[3] ^ all ^ xtime(col[3] ^ col[0]),
            ]
        } else {
            [
                gf_mul(col[0], 14) ^ gf_mul(col[1], 11) ^ gf_mul(col[2], 13) ^ gf_mul(col[3], 9),
                gf_mul(col[0], 9) ^ gf_mul(col[1], 14) ^ gf_mul(col[2], 11) ^ gf_mul(col[3], 13),
                gf_mul(col[0], 13) ^ gf_mul(col[1], 9) ^ gf_mul(col[2], 14) ^ gf_mul(col[3], 11),
                gf_mul(col[0], 11) ^ gf_mul(col[1], 13) ^ gf_mul(col[2], 9) ^ gf_mul(col[3], 14),
            ]
        };
        state[index * 4..index * 4 + 4].copy_from_slice(&mixed);
    }
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for (byte, key_byte) in state.iter_mut().zip(round_key.iter()) {
        *byte ^= *key_byte;
    }
}

pub fn encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let keys = expand_key(key);
    let mut state = *block;
    add_round_key(&mut state, &keys[0]);
    for round in 1..10 {
        state = state.map(|b| SBOX[b as usize]);
        shift_rows(&mut state, false);
        mix_columns(&mut state, false);
        add_round_key(&mut state, &keys[round]);
    }
    state = state.map(|b| SBOX[b as usize]);
    shift_rows(&mut state, false);
    add_round_key(&mut state, &keys[10]);
    state
}

pub fn decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let keys = expand_key(key);
    let mut state = *block;
    add_round_key(&mut state, &keys[10]);
    for round in (1..10).rev() {
        shift_rows(&mut state, true);
        state = state.map(|b| INV_SBOX[b as usize]);
        add_round_key(&mut state, &keys[round]);
        mix_columns(&mut state, true);
    }
    shift_rows(&mut state, true);
    state = state.map(|b| INV_SBOX[b as usize]);
    add_round_key(&mut state, &keys[0]);
    state
}

pub fn aes128_encrypt(key: &[u8], block: &[u8]) -> Result<Vec<u8>, AesError> {
    let key_arr: [u8; 16] = key.try_into().map_err(|_| AesError::InvalidLength)?;
    let block_arr: [u8; 16] = block.try_into().map_err(|_| AesError::InvalidLength)?;
    Ok(encrypt_block(&key_arr, &block_arr).to_vec())
}

pub fn aes_cmac(key: &[u8], message: &[u8]) -> Result<[u8; 16], AesError> {
    let key_arr: [u8; 16] = key.try_into().map_err(|_| AesError::InvalidLength)?;
    let keys = expand_key(&key_arr);
    let zero = [0u8; 16];
    let l = encrypt_block(&key_arr, &zero);
    let k1 = double_block(l);
    let tail_len = message.len() % 16;
    let mut last = [0u8; 16];
    let body: &[u8];
    if !message.is_empty() && tail_len == 0 {
        body = &message[..message.len() - 16];
        let tail = &message[message.len() - 16..];
        for (slot, (tail_byte, key_byte)) in last.iter_mut().zip(tail.iter().zip(k1.iter())) {
            *slot = *tail_byte ^ *key_byte;
        }
    } else {
        body = &message[..message.len() - tail_len];
        let mut padded = [0u8; 16];
        padded[..tail_len].copy_from_slice(&message[message.len() - tail_len..]);
        padded[tail_len] = 0x80;
        let k2 = double_block(k1);
        for (slot, (pad_byte, key_byte)) in last.iter_mut().zip(padded.iter().zip(k2.iter())) {
            *slot = *pad_byte ^ *key_byte;
        }
    }
    let mut x = [0u8; 16];
    for chunk in body.chunks_exact(16) {
        for (slot, byte) in x.iter_mut().zip(chunk.iter()) {
            *slot ^= *byte;
        }
        x = encrypt_block(&key_arr, &x);
    }
    for (slot, byte) in x.iter_mut().zip(last.iter()) {
        *slot ^= *byte;
    }
    Ok(encrypt_block(&key_arr, &x))
}

fn double_block(block: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = block[0] & 0x80 != 0;
    let mut carry = 0u8;
    for (out_byte, &value) in out.iter_mut().zip(block.iter()).rev() {
        *out_byte = (value << 1) | carry;
        carry = value >> 7;
    }
    if msb {
        out[15] ^= 0x87;
    }
    out
}

pub fn aes128_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, AesError> {
    if key.len() != 16 || iv.len() != 16 || data.len() % 16 != 0 {
        return Err(AesError::InvalidLength);
    }
    let key_arr: [u8; 16] = key.try_into().map_err(|_| AesError::InvalidLength)?;
    let mut previous: [u8; 16] = iv.try_into().map_err(|_| AesError::InvalidLength)?;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        for (slot, (data_byte, prev_byte)) in
            block.iter_mut().zip(chunk.iter().zip(previous.iter()))
        {
            *slot = *data_byte ^ *prev_byte;
        }
        previous = encrypt_block(&key_arr, &block);
        out.extend_from_slice(&previous);
    }
    Ok(out)
}

pub fn aes128_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, AesError> {
    if key.len() != 16 || iv.len() != 16 || data.len() % 16 != 0 {
        return Err(AesError::InvalidLength);
    }
    let key_arr: [u8; 16] = key.try_into().map_err(|_| AesError::InvalidLength)?;
    let mut previous: [u8; 16] = iv.try_into().map_err(|_| AesError::InvalidLength)?;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let cipher: [u8; 16] = chunk.try_into().map_err(|_| AesError::InvalidLength)?;
        let decrypted = decrypt_block(&key_arr, &cipher);
        for (plain_byte, prev_byte) in decrypted.iter().zip(previous.iter()) {
            out.push(*plain_byte ^ *prev_byte);
        }
        previous = cipher;
    }
    Ok(out)
}

pub fn pkcs5_pad(data: &[u8], block: usize) -> Vec<u8> {
    let pad = block - (data.len() % block);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

pub fn pkcs5_unpad(data: &[u8]) -> Vec<u8> {
    let Some(&pad) = data.last() else { return Vec::new() };
    let pad = pad as usize;
    if pad < 1 || pad > 16 || pad > data.len() {
        return data.to_vec();
    }
    data[..data.len() - pad].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes128_fips197_block_vectors() {
        let key: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f").try_into().expect("key");
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().expect("pt");
        let ct = encrypt_block(&key, &pt);
        assert_eq!(hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(decrypt_block(&key, &ct), pt);
        assert_eq!(hex(&aes128_encrypt(&key, &pt).expect("encrypt")), hex(&ct));
    }

    #[test]
    fn aes_cmac_rfc4493_vectors() {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let message = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        );
        assert_eq!(
            hex(&aes_cmac(&key, b"").expect("cmac")),
            "bb1d6929e95937287fa37d129b756746"
        );
        assert_eq!(
            hex(&aes_cmac(&key, &message[..16]).expect("cmac")),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
        assert_eq!(
            hex(&aes_cmac(&key, &message[..40]).expect("cmac")),
            "dfa66747de9ae63030ca32611497c827"
        );
        assert_eq!(
            hex(&aes_cmac(&key, &message).expect("cmac")),
            "51f0bebf7e3b9d92fc49741779363cfe"
        );
        assert!(aes_cmac(&[0u8; 15], b"x").is_err());
        assert!(aes128_encrypt(&[0u8; 15], &[0u8; 16]).is_err());
    }

    #[test]
    fn aes_cbc_nist_and_padding() {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex("6bc1bee22e409f96e93d7e117393172a");
        let ct = aes128_cbc_encrypt(&key, &iv, &pt).expect("encrypt");
        assert_eq!(hex(&ct), "7649abac8119b246cee98e9b12e9197d");
        assert_eq!(aes128_cbc_decrypt(&key, &iv, &ct).expect("decrypt"), pt);
        let long: Vec<u8> = (0..48).collect();
        let ct = aes128_cbc_encrypt(&key, &iv, &long).expect("multi");
        assert_eq!(aes128_cbc_decrypt(&key, &iv, &ct).expect("multi"), long);
        assert!(aes128_cbc_encrypt(&[0u8; 16], &iv, &long[..15]).is_err());
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let padded = pkcs5_pad(&data, 16);
            assert_eq!(padded.len() % 16, 0);
            assert_eq!(pkcs5_unpad(&padded), data);
        }
        assert_eq!(pkcs5_unpad(&[1, 2, 0x20]), vec![1, 2, 0x20]);
        assert_eq!(pkcs5_unpad(&[]), Vec::<u8>::new());
    }
}
