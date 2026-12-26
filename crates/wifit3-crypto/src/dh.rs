//! Diffie-Hellman MODP group 5 (RFC 3526, 1536-bit) for WSC key derivation.

use std::fmt;
use std::sync::OnceLock;

pub const DH_GENERATOR: u64 = 2;
pub const PUBKEY_LEN: usize = 192;
const LIMBS: usize = 24;

const PRIME: [u64; LIMBS] = [
    0xffff_ffff_ffff_ffff,
    0xf174_6c08_ca23_7327,
    0x670c_354e_4abc_9804,
    0x9ed5_2907_7096_966d,
    0x1c62_f356_2085_52bb,
    0x8365_5d23_dca3_ad96,
    0x6916_3fa8_fd24_cf5f,
    0x98da_4836_1c55_d39a,
    0xc200_7cb8_a163_bf05,
    0x4928_6651_ece4_5b3d,
    0xae9f_2411_7c4b_1fe6,
    0xee38_6bfb_5a89_9fa5,
    0x0bff_5cb6_f406_b7ed,
    0xf44c_42e9_a637_ed6b,
    0xe485_b576_625e_7ec6,
    0x4fe1_356d_6d51_c245,
    0x302b_0a6d_f25f_1437,
    0xef95_19b3_cd3a_431b,
    0x514a_0879_8e34_04dd,
    0x020b_bea6_3b13_9b22,
    0x2902_4e08_8a67_cc74,
    0xc4c6_628b_80dc_1cd1,
    0xc90f_daa2_2168_c234,
    0xffff_ffff_ffff_ffff,
];

#[derive(Debug)]
pub enum DhError {
    Random(std::io::Error),
}

impl fmt::Display for DhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(error) => write!(f, "OS random source unavailable: {error}"),
        }
    }
}

impl std::error::Error for DhError {}

struct Context {
    n0inv: u64,
    r2: [u64; LIMBS],
}

fn cmp_limbs(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> std::cmp::Ordering {
    for index in (0..LIMBS).rev() {
        match a[index].cmp(&b[index]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_limbs(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; LIMBS] {
    let mut out = [0u64; LIMBS];
    let mut borrow = 0u64;
    for index in 0..LIMBS {
        let (difference, borrow1) = a[index].overflowing_sub(b[index]);
        let (difference, borrow2) = difference.overflowing_sub(borrow);
        out[index] = difference;
        borrow = u64::from(borrow1 || borrow2);
    }
    out
}

fn add_mod(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; LIMBS] {
    let mut out = [0u64; LIMBS];
    let mut carry = 0u128;
    for index in 0..LIMBS {
        let sum = a[index] as u128 + b[index] as u128 + carry;
        out[index] = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 || cmp_limbs(&out, &PRIME) != std::cmp::Ordering::Less {
        out = sub_limbs(&out, &PRIME);
    }
    out
}

fn mont_mul(a: &[u64; LIMBS], b: &[u64; LIMBS], ctx: &Context) -> [u64; LIMBS] {
    let mut t = [0u64; LIMBS + 2];
    for &b_word in b.iter() {
        let mut carry = 0u128;
        for j in 0..LIMBS {
            let sum = t[j] as u128 + a[j] as u128 * b_word as u128 + carry;
            t[j] = sum as u64;
            carry = sum >> 64;
        }
        let sum = t[LIMBS] as u128 + carry;
        t[LIMBS] = sum as u64;
        t[LIMBS + 1] = (sum >> 64) as u64;

        let factor = t[0].wrapping_mul(ctx.n0inv);
        let sum = t[0] as u128 + factor as u128 * PRIME[0] as u128;
        let mut carry = sum >> 64;
        for j in 1..LIMBS {
            let sum = t[j] as u128 + factor as u128 * PRIME[j] as u128 + carry;
            t[j - 1] = sum as u64;
            carry = sum >> 64;
        }
        let sum = t[LIMBS] as u128 + carry;
        t[LIMBS - 1] = sum as u64;
        t[LIMBS] = t[LIMBS + 1].wrapping_add((sum >> 64) as u64);
        t[LIMBS + 1] = 0;
    }
    let mut out = [0u64; LIMBS];
    out.copy_from_slice(&t[..LIMBS]);
    let mut extra = t[LIMBS];
    while extra != 0 || cmp_limbs(&out, &PRIME) != std::cmp::Ordering::Less {
        out = sub_limbs(&out, &PRIME);
        extra = 0;
    }
    out
}

fn context() -> &'static Context {
    static CTX: OnceLock<Context> = OnceLock::new();
    CTX.get_or_init(|| {
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(PRIME[0].wrapping_mul(inverse)));
        }
        let n0inv = inverse.wrapping_neg();
        let mut r2 = [0u64; LIMBS];
        r2[0] = 1;
        for _ in 0..(64 * LIMBS * 2) {
            r2 = add_mod(&r2, &r2);
        }
        Context { n0inv, r2 }
    })
}

fn from_be_bytes_raw(bytes: &[u8]) -> [u64; LIMBS] {
    let mut value = [0u64; LIMBS];
    for &byte in bytes {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            let mut carry = bit;
            for limb in value.iter_mut() {
                let upper = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = upper;
            }
        }
    }
    value
}

fn from_be_bytes(bytes: &[u8]) -> [u64; LIMBS] {
    let mut value = [0u64; LIMBS];
    for &byte in bytes {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            let mut carry = bit;
            for limb in value.iter_mut() {
                let upper = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = upper;
            }
            if carry != 0 || cmp_limbs(&value, &PRIME) != std::cmp::Ordering::Less {
                value = sub_limbs(&value, &PRIME);
            }
        }
    }
    value
}

fn to_be_bytes(value: &[u64; LIMBS]) -> [u8; PUBKEY_LEN] {
    let mut out = [0u8; PUBKEY_LEN];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(value.iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn modpow(base_bytes: &[u8], exponent: &[u8]) -> [u8; PUBKEY_LEN] {
    let ctx = context();
    let base = from_be_bytes(base_bytes);
    let base_mont = mont_mul(&base, &ctx.r2, ctx);
    let one = {
        let mut value = [0u64; LIMBS];
        value[0] = 1;
        value
    };
    let mut result = mont_mul(&one, &ctx.r2, ctx);
    for &byte in exponent {
        for shift in (0..8).rev() {
            result = mont_mul(&result, &result, ctx);
            if (byte >> shift) & 1 != 0 {
                result = mont_mul(&result, &base_mont, ctx);
            }
        }
    }
    to_be_bytes(&mont_mul(&result, &one, ctx))
}

pub fn dh_public_key(private: &[u8]) -> [u8; PUBKEY_LEN] {
    let generator = DH_GENERATOR.to_be_bytes();
    modpow(&generator, private)
}

pub fn dh_shared_secret(peer_public: &[u8], our_private: &[u8]) -> [u8; PUBKEY_LEN] {
    modpow(peer_public, our_private)
}

pub fn os_random(len: usize) -> Result<Vec<u8>, DhError> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom").map_err(DhError::Random)?;
    let mut out = vec![0u8; len];
    file.read_exact(&mut out).map_err(DhError::Random)?;
    Ok(out)
}

pub fn dh_generate_keypair() -> Result<(Vec<u8>, Vec<u8>), DhError> {
    let random = os_random(PUBKEY_LEN)?;
    let mut value = from_be_bytes_raw(&random);
    let mut modulus = PRIME;
    modulus[0] -= 2;
    if cmp_limbs(&value, &modulus) != std::cmp::Ordering::Less {
        value = sub_limbs(&value, &modulus);
    }
    value[0] += 2;
    let private = to_be_bytes(&value).to_vec();
    let public = dh_public_key(&private);
    Ok((private, public.to_vec()))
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
    fn dh_agrees_and_matches_python_vectors() {
        let private: Vec<u8> = (1u8..=192).collect();
        let public = dh_public_key(&private);
        assert_eq!(
            hex(&public),
            "2c04ac06358b138c9ef8d52f3bf7abae6b62c8b7107c34a28d58e88c9f660c09\
             945bf929157fb3953ebdf5afee17776f9990ca94d4d56dcd67efd6d0ddf5dcae\
             fae9414720239a93fa6499e2401b0dc026df2758261d0e980ec964fa7fa73d44\
             253a4543a02b7ef91372ea94e67378d1b0387a7df39987f45585becc6638b24d\
             1148e0615e8ec5326321c423daf718f753fe13419f13d1316436b3074aea76a3\
             e7f28f01e4e03f4ac69703590fdc767ee7373e8395ca0f41a9a4ae2bcc4a39b1"
        );
        let peer = vec![0xabu8; 192];
        assert_eq!(
            hex(&dh_shared_secret(&peer, &private)),
            "de6758f8f768d688f1933c8167698cc884ebe532bb9965adb67ad98217e6e723\
             dae14f9a0337e878242adb0e6332dd6965a26275627f5f31fb81d074845963c0\
             2356a454339cb691a0fb617ec854ab91141c3798dcec30fa6fb2144c6d46540e\
             3fa5d595e36bde053bf87a281d57e810c8aa369995f9293428815d7fa409743b\
             8f76ecb0380186aeb3a51bfaf35166ea5cb410ab85d214ea6903be9be296d5c4\
             2480482f079570b174961b00e5196b6c483879fc54b4d2e572833d752b41bdc2"
        );
        let (a_priv, a_pub) = dh_generate_keypair().expect("keypair a");
        let (b_priv, b_pub) = dh_generate_keypair().expect("keypair b");
        assert_eq!(a_pub.len(), PUBKEY_LEN);
        assert_eq!(dh_shared_secret(&b_pub, &a_priv), dh_shared_secret(&a_pub, &b_priv));
        assert_eq!(dh_shared_secret(&unhex("03"), &unhex("02"))[191], 9);
    }
}
