//! SAE group 19 (NIST P-256) password element: H2E, hunting-and-pecking and
//! PWE recovered from a captured commit element (baseline `crack/sae.py`).
//!
//! Fixed-width 256-bit arithmetic with big-endian byte-vector boundaries, the
//! project's representation for big integers. Not constant time.

use crate::hash::hmac_sha256;

/// A point on P-256, coordinates as 32-byte big-endian vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaePoint {
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U256([u64; 4]);

const P: U256 = U256([0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001]);
const N: U256 = U256([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);
const B: U256 = U256([
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
]);
const A: U256 = U256([0xffff_ffff_ffff_fffc, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001]);
const Z: U256 = U256([0xffff_ffff_ffff_fff5, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001]);
const P_MINUS_2: U256 =
    U256([0xffff_ffff_ffff_fffd, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001]);
const P_MINUS_1_HALF: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_7fff_ffff,
    0x8000_0000_0000_0000,
    0x7fff_ffff_8000_0000,
]);
const P_PLUS_1_QUARTER: U256 = U256([
    0x0000_0000_0000_0000,
    0x0000_0000_4000_0000,
    0x4000_0000_0000_0000,
    0x3fff_ffff_c000_0000,
]);

const P256_PRIME_LENGTH: usize = 32;
const HUNTING_AND_PECKING_ITERATIONS: usize = 40;

impl U256 {
    const ZERO: U256 = U256([0, 0, 0, 0]);
    const ONE: U256 = U256([1, 0, 0, 0]);

    fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0])
    }

    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 32 {
            return None;
        }
        let mut buffer = [0u8; 32];
        buffer[32 - bytes.len()..].copy_from_slice(bytes);
        let limb = |index: usize| -> u64 {
            let start = 32 - 8 * (index + 1);
            let mut word = [0u8; 8];
            word.copy_from_slice(&buffer[start..start + 8]);
            u64::from_be_bytes(word)
        };
        Some(Self([limb(0), limb(1), limb(2), limb(3)]))
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, limb) in self.0.iter().enumerate() {
            let start = 32 - 8 * (index + 1);
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn to_bytes_vec(self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn compare(&self, other: &Self) -> std::cmp::Ordering {
        for index in (0..4).rev() {
            match self.0[index].cmp(&other.0[index]) {
                std::cmp::Ordering::Equal => continue,
                order => return order,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn gte(&self, other: &Self) -> bool {
        self.compare(other) != std::cmp::Ordering::Less
    }

    fn bit(self, index: usize) -> bool {
        if index >= 256 {
            return false;
        }
        (self.0[index / 64] >> (index % 64)) & 1 != 0
    }

    fn add_with_carry(self, other: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for index in 0..4 {
            let total = u128::from(self.0[index]) + u128::from(other.0[index]) + carry;
            out[index] = total as u64;
            carry = total >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub_with_borrow(self, other: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for index in 0..4 {
            let difference = i128::from(self.0[index]) - i128::from(other.0[index]) - borrow;
            if difference < 0 {
                out[index] = (difference + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[index] = difference as u64;
                borrow = 0;
            }
        }
        (Self(out), borrow != 0)
    }
}

fn add_mod(left: U256, right: U256, modulus: U256) -> U256 {
    let (sum, carry) = left.add_with_carry(right);
    if carry || sum.gte(&modulus) { sum.sub_with_borrow(modulus).0 } else { sum }
}

fn sub_mod(left: U256, right: U256, modulus: U256) -> U256 {
    let (difference, borrow) = left.sub_with_borrow(right);
    if borrow { difference.add_with_carry(modulus).0 } else { difference }
}

fn reduce_wide(wide: &[u64; 8], modulus: U256) -> U256 {
    let mut remainder = U256::ZERO;
    for bit_index in (0..512).rev() {
        let limb = bit_index / 64;
        let bit = (wide[limb] >> (bit_index % 64)) & 1;
        let (shifted, overflow) = remainder.add_with_carry(remainder);
        let (shifted, carry) = shifted.add_with_carry(U256::from_u64(bit));
        remainder = shifted;
        if overflow || carry || remainder.gte(&modulus) {
            remainder = remainder.sub_with_borrow(modulus).0;
        }
    }
    remainder
}

fn mul_mod(left: U256, right: U256, modulus: U256) -> U256 {
    let mut product = [0u64; 8];
    for (i, &a) in left.0.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &b) in right.0.iter().enumerate() {
            let total = u128::from(product[i + j]) + u128::from(a) * u128::from(b) + carry;
            product[i + j] = total as u64;
            carry = total >> 64;
        }
        let mut index = i + 4;
        while carry != 0 && index < 8 {
            let total = u128::from(product[index]) + carry;
            product[index] = total as u64;
            carry = total >> 64;
            index += 1;
        }
    }
    reduce_wide(&product, modulus)
}

fn from_be_bytes_mod(bytes: &[u8], modulus: U256) -> U256 {
    let mut remainder = U256::ZERO;
    let base = U256::from_u64(256);
    for &byte in bytes {
        remainder = mul_mod(remainder, base, modulus);
        let (sum, carry) = remainder.add_with_carry(U256::from_u64(u64::from(byte)));
        remainder = if carry || sum.gte(&modulus) { sum.sub_with_borrow(modulus).0 } else { sum };
    }
    remainder
}

fn pow_mod(mut base: U256, exponent: U256, modulus: U256) -> U256 {
    let mut result = U256::ONE;
    base = reduce_wide(&[base.0[0], base.0[1], base.0[2], base.0[3], 0, 0, 0, 0], modulus);
    for bit_index in 0..256 {
        if exponent.bit(bit_index) {
            result = mul_mod(result, base, modulus);
        }
        base = mul_mod(base, base, modulus);
    }
    result
}

fn inverse_mod_p(value: U256) -> Option<U256> {
    if value.is_zero() {
        return None;
    }
    Some(pow_mod(value, P_MINUS_2, P))
}

fn inverse_mod_n(value: U256) -> Option<U256> {
    let reduced = reduce_wide(&[value.0[0], value.0[1], value.0[2], value.0[3], 0, 0, 0, 0], N);
    if reduced.is_zero() {
        return None;
    }
    let n_minus_2 = N.sub_with_borrow(U256::from_u64(2)).0;
    Some(pow_mod(reduced, n_minus_2, N))
}

fn curve_y_squared(x: U256) -> U256 {
    let x_squared = mul_mod(x, x, P);
    let x_cubed = mul_mod(x_squared, x, P);
    let a_x = mul_mod(A, x, P);
    let sum = add_mod(x_cubed, a_x, P);
    add_mod(sum, B, P)
}

fn is_quadratic_residue(value: U256) -> bool {
    let legendre = pow_mod(value, P_MINUS_1_HALF, P);
    legendre.is_zero() || legendre == U256::ONE
}

fn square_root(value: U256) -> U256 {
    pow_mod(value, P_PLUS_1_QUARTER, P)
}

type Affine = (U256, U256);
type Jacobian = (U256, U256, U256);

fn jac_double(point: Jacobian) -> Jacobian {
    let (x, y, z) = point;
    if z.is_zero() || y.is_zero() {
        return (U256::ZERO, U256::ZERO, U256::ZERO);
    }
    let delta = mul_mod(z, z, P);
    let gamma = mul_mod(y, y, P);
    let beta = mul_mod(x, gamma, P);
    let x_minus_delta = sub_mod(x, delta, P);
    let x_plus_delta = add_mod(x, delta, P);
    let alpha_base = mul_mod(x_minus_delta, x_plus_delta, P);
    let alpha = add_mod(add_mod(alpha_base, alpha_base, P), alpha_base, P);
    let alpha_squared = mul_mod(alpha, alpha, P);
    let eight_beta = {
        let twice = add_mod(beta, beta, P);
        let four = add_mod(twice, twice, P);
        add_mod(four, four, P)
    };
    let x3 = sub_mod(alpha_squared, eight_beta, P);
    let z3 = {
        let y_plus_z = add_mod(y, z, P);
        let sum = mul_mod(y_plus_z, y_plus_z, P);
        sub_mod(sub_mod(sum, gamma, P), delta, P)
    };
    let four_beta = {
        let twice = add_mod(beta, beta, P);
        add_mod(twice, twice, P)
    };
    let y3 = {
        let inner = sub_mod(four_beta, x3, P);
        let term = mul_mod(alpha, inner, P);
        let gamma_squared = mul_mod(gamma, gamma, P);
        let eight = {
            let twice = add_mod(gamma_squared, gamma_squared, P);
            let four = add_mod(twice, twice, P);
            add_mod(four, four, P)
        };
        sub_mod(term, eight, P)
    };
    (x3, y3, z3)
}

fn jac_add(left: Jacobian, right: Jacobian) -> Jacobian {
    let (x1, y1, z1) = left;
    let (x2, y2, z2) = right;
    if z1.is_zero() {
        return right;
    }
    if z2.is_zero() {
        return left;
    }
    let z1_squared = mul_mod(z1, z1, P);
    let z2_squared = mul_mod(z2, z2, P);
    let u1 = mul_mod(x1, z2_squared, P);
    let u2 = mul_mod(x2, z1_squared, P);
    let s1 = mul_mod(mul_mod(y1, z2, P), z2_squared, P);
    let s2 = mul_mod(mul_mod(y2, z1, P), z1_squared, P);
    if u1 == u2 {
        if s1 == s2 {
            return jac_double(left);
        }
        return (U256::ZERO, U256::ZERO, U256::ZERO);
    }
    let h = sub_mod(u2, u1, P);
    let two_h = add_mod(h, h, P);
    let i = mul_mod(two_h, two_h, P);
    let j = mul_mod(h, i, P);
    let r_base = sub_mod(s2, s1, P);
    let r = add_mod(r_base, r_base, P);
    let v = mul_mod(u1, i, P);
    let r_squared = mul_mod(r, r, P);
    let two_v = add_mod(v, v, P);
    let x3 = sub_mod(sub_mod(r_squared, j, P), two_v, P);
    let y3 = {
        let v_minus_x3 = sub_mod(v, x3, P);
        let term = mul_mod(r, v_minus_x3, P);
        let two_s1_j = {
            let s1_j = mul_mod(s1, j, P);
            add_mod(s1_j, s1_j, P)
        };
        sub_mod(term, two_s1_j, P)
    };
    let z3 = {
        let z_sum = add_mod(z1, z2, P);
        let squared = mul_mod(z_sum, z_sum, P);
        let z_product = sub_mod(sub_mod(squared, z1_squared, P), z2_squared, P);
        mul_mod(z_product, h, P)
    };
    (x3, y3, z3)
}

fn jac_to_affine(point: Jacobian) -> Option<Affine> {
    let (x, y, z) = point;
    if z.is_zero() {
        return None;
    }
    let z_inverse = inverse_mod_p(z)?;
    let z_inverse_squared = mul_mod(z_inverse, z_inverse, P);
    let z_inverse_cubed = mul_mod(z_inverse_squared, z_inverse, P);
    Some((mul_mod(x, z_inverse_squared, P), mul_mod(y, z_inverse_cubed, P)))
}

fn scalar_multiply(scalar: U256, point: Affine) -> Option<Affine> {
    if scalar.is_zero() {
        return None;
    }
    let mut result = (U256::ZERO, U256::ZERO, U256::ZERO);
    let mut addend = (point.0, point.1, U256::ONE);
    for bit_index in 0..256 {
        if scalar.bit(bit_index) {
            result = jac_add(result, addend);
        }
        addend = jac_double(addend);
    }
    jac_to_affine(result)
}

fn affine_add(left: Option<Affine>, right: Option<Affine>) -> Option<Affine> {
    match (left, right) {
        (None, None) => None,
        (None, Some(point)) | (Some(point), None) => Some(point),
        (Some(left), Some(right)) => {
            if left.0 == right.0 {
                if add_mod(left.1, right.1, P).is_zero() {
                    return None;
                }
                return jac_to_affine(jac_double((left.0, left.1, U256::ONE)));
            }
            let left_jac = (left.0, left.1, U256::ONE);
            let right_jac = (right.0, right.1, U256::ONE);
            jac_to_affine(jac_add(left_jac, right_jac))
        }
    }
}

fn affine_double(point: Affine) -> Option<Affine> {
    jac_to_affine(jac_double((point.0, point.1, U256::ONE)))
}

fn affine_from_point(point: &SaePoint) -> Option<Affine> {
    let x = U256::from_be_bytes(&point.x)?;
    let y = U256::from_be_bytes(&point.y)?;
    if !x.gte(&P) && !y.gte(&P) { Some((x, y)) } else { None }
}

fn point_from_affine(point: Affine) -> SaePoint {
    SaePoint { x: point.0.to_bytes_vec(), y: point.1.to_bytes_vec() }
}

/// Elliptic-curve point doubling.
/// A uniform value in `[floor, limit)`, by rejection sampling on 32 random
/// bytes (the baseline's `secrets.randbelow`).
fn random_below(limit: &U256, floor: u64) -> Option<U256> {
    loop {
        let random = crate::dh::os_random(32).ok()?;
        let value = U256::from_be_bytes(&random)?;
        if value.gte(&U256::from_u64(floor)) && value.compare(limit) == std::cmp::Ordering::Less {
            return Some(value);
        }
    }
}

/// A fresh random commit point, as a client sends one (the baseline's
/// `_generate_commit` point generation): a uniform scalar in `[2, P256_ORDER-1]`
/// and an x coordinate whose y² is a quadratic residue mod P256_PRIME, so a
/// square root exists. The AP checks the point is on the curve, never the
/// password behind it — we never send the Confirm.
pub fn random_commit_point() -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let scalar = random_below(&N, 2)?;
    loop {
        let element_x = random_below(&P, 0)?;
        let y_squared = curve_y_squared(element_x);
        if is_quadratic_residue(y_squared) {
            return Some((
                scalar.to_bytes_vec(),
                element_x.to_bytes_vec(),
                square_root(y_squared).to_bytes_vec(),
            ));
        }
    }
}

pub fn point_double(point: Option<&SaePoint>) -> Option<SaePoint> {
    let affine = affine_from_point(point?)?;
    affine_double(affine).map(point_from_affine)
}

/// Elliptic-curve point addition.
pub fn point_add(left: Option<&SaePoint>, right: Option<&SaePoint>) -> Option<SaePoint> {
    let left = match left {
        Some(point) => Some(affine_from_point(point)?),
        None => None,
    };
    let right = match right {
        Some(point) => Some(affine_from_point(point)?),
        None => None,
    };
    affine_add(left, right).map(point_from_affine)
}

/// Elliptic-curve scalar multiplication; `scalar` is big-endian.
pub fn point_multiply(scalar: &[u8], point: Option<&SaePoint>) -> Option<SaePoint> {
    let value = U256::from_be_bytes(scalar)?;
    let affine = affine_from_point(point?)?;
    scalar_multiply(value, affine).map(point_from_affine)
}

/// Negate a point: `(x, -y mod p)`.
pub fn point_negate(point: &SaePoint) -> Option<SaePoint> {
    let (x, y) = affine_from_point(point)?;
    let negated = sub_mod(U256::ZERO, y, P);
    Some(point_from_affine((x, negated)))
}

fn sswu(u: U256) -> Option<Affine> {
    let u_squared = mul_mod(u, u, P);
    let z_u_squared = mul_mod(Z, u_squared, P);
    let m = add_mod(z_u_squared, mul_mod(z_u_squared, z_u_squared, P), P);
    let x1 = if m.is_zero() {
        let denominator = mul_mod(Z, A, P);
        let inverse = inverse_mod_p(denominator)?;
        mul_mod(B, inverse, P)
    } else {
        let t = inverse_mod_p(m)?;
        let inverse_a = inverse_mod_p(A)?;
        let minus_b = sub_mod(U256::ZERO, B, P);
        let one_plus_t = add_mod(U256::ONE, t, P);
        mul_mod(mul_mod(minus_b, inverse_a, P), one_plus_t, P)
    };
    let x2 = mul_mod(z_u_squared, x1, P);
    let gx1 = curve_y_squared(x1);
    let (x, v) = if is_quadratic_residue(gx1) { (x1, gx1) } else { (x2, curve_y_squared(x2)) };
    let mut y = square_root(v);
    if (u.0[0] & 1) != (y.0[0] & 1) {
        y = sub_mod(U256::ZERO, y, P);
    }
    Some((x, y))
}

fn hkdf_extract(salt: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, &[data])
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut block: Vec<u8> = Vec::new();
    let mut output = Vec::with_capacity(length);
    let mut counter: u8 = 1;
    while output.len() < length {
        let digest = hmac_sha256(prk, &[&block, info, &[counter]]);
        block = digest.to_vec();
        output.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    output.truncate(length);
    output
}

/// PT = SSWU(u1) + SSWU(u2) over an SSID-salted password seed, without a
/// password identifier: hostap `sae_derive_pt_ecc()` + `sae_pwd_seed()`.
pub fn derive_pt(password: &[u8], ssid: &[u8]) -> Option<SaePoint> {
    let pwd_seed = hkdf_extract(ssid, password);
    let value_length = P256_PRIME_LENGTH + P256_PRIME_LENGTH.div_ceil(2);
    let u1 =
        from_be_bytes_mod(&hkdf_expand(&pwd_seed, b"SAE Hash to Element u1 P1", value_length), P);
    let u2 =
        from_be_bytes_mod(&hkdf_expand(&pwd_seed, b"SAE Hash to Element u2 P2", value_length), P);
    let left = sswu(u1)?;
    let right = sswu(u2)?;
    affine_add(Some(left), Some(right)).map(point_from_affine)
}

fn h2e_val(mac_a: &[u8; 6], mac_b: &[u8; 6]) -> U256 {
    let (high, low) = if mac_a > mac_b { (mac_a, mac_b) } else { (mac_b, mac_a) };
    let mut message = [0u8; 12];
    message[..6].copy_from_slice(high);
    message[6..].copy_from_slice(low);
    let digest = hmac_sha256(&[0u8; 32], &[&message]);
    let value = U256::from_be_bytes(&digest).unwrap_or(U256::ZERO);
    let n_minus_one = N.sub_with_borrow(U256::ONE).0;
    let remainder =
        reduce_wide(&[value.0[0], value.0[1], value.0[2], value.0[3], 0, 0, 0, 0], n_minus_one);
    remainder.add_with_carry(U256::ONE).0
}

/// PWE = scalar * PT for hash-to-element.
pub fn derive_pwe_from_pt(
    pt: Option<&SaePoint>,
    mac_a: &[u8; 6],
    mac_b: &[u8; 6],
) -> Option<SaePoint> {
    let point = affine_from_point(pt?)?;
    scalar_multiply(h2e_val(mac_a, mac_b), point).map(point_from_affine)
}

/// PT = scalar^-1 * PWE: the per-SSID crack target.
pub fn pt_from_pwe(pwe: &SaePoint, mac_a: &[u8; 6], mac_b: &[u8; 6]) -> Option<SaePoint> {
    let point = affine_from_point(pwe)?;
    let inverse = inverse_mod_n(h2e_val(mac_a, mac_b))?;
    scalar_multiply(inverse, point).map(point_from_affine)
}

fn hunting_and_pecking_mac_pair(mac_a: &[u8; 6], mac_b: &[u8; 6]) -> [u8; 12] {
    let (high, low) = if mac_a > mac_b { (mac_a, mac_b) } else { (mac_b, mac_a) };
    let mut pair = [0u8; 12];
    pair[..6].copy_from_slice(high);
    pair[6..].copy_from_slice(low);
    pair
}

/// PWE for a status-0 commit, stopping at the first counter whose pwd-value is
/// a valid x.
pub fn derive_pwe_hunting_and_pecking(
    password: &[u8],
    mac_a: &[u8; 6],
    mac_b: &[u8; 6],
) -> Option<SaePoint> {
    let mac_pair = hunting_and_pecking_mac_pair(mac_a, mac_b);
    let prime_bytes = P.to_be_bytes();
    let mut pwd_value_input = Vec::with_capacity(44);
    pwd_value_input.extend_from_slice(&[1, 0]);
    pwd_value_input.extend_from_slice(b"SAE Hunting and Pecking");
    pwd_value_input.extend_from_slice(&prime_bytes);
    pwd_value_input.extend_from_slice(&[0, 1]);
    for counter in 1..=200u8 {
        let mut message = password.to_vec();
        message.push(counter);
        let pwd_seed = hmac_sha256(&mac_pair, &[&message]);
        let pwd_value = hmac_sha256(&pwd_seed, &[&pwd_value_input]);
        let x = U256::from_be_bytes(&pwd_value).unwrap_or(U256::ZERO);
        if x.gte(&P) {
            continue;
        }
        let y_squared = curve_y_squared(x);
        if !is_quadratic_residue(y_squared) {
            continue;
        }
        let mut y = square_root(y_squared);
        if (y.0[0] & 1) != u64::from(pwd_seed[31] & 1) {
            y = sub_mod(U256::ZERO, y, P);
        }
        return Some(point_from_affine((x, y)));
    }
    None
}

/// COMMIT-ELEMENT = inverse(mask * PWE), so PWE = -(mask^-1 * COMMIT-ELEMENT).
pub fn pwe_from_commit(mask: &[u8], element: &SaePoint) -> Option<SaePoint> {
    let value = U256::from_be_bytes(mask)?;
    let inverse = inverse_mod_n(value)?;
    let (x, y) = affine_from_point(element)?;
    let negated = (x, sub_mod(U256::ZERO, y, P));
    scalar_multiply(inverse, negated).map(point_from_affine)
}

/// True when a counter in 1..40 maps `password` to `pwe_x`.
pub fn hunting_and_pecking_matches_x(
    password: &[u8],
    mac_a: &[u8; 6],
    mac_b: &[u8; 6],
    pwe_x: &[u8],
) -> bool {
    if pwe_x.len() > P256_PRIME_LENGTH {
        return false;
    }
    let mac_pair = hunting_and_pecking_mac_pair(mac_a, mac_b);
    let prime_bytes = P.to_be_bytes();
    let mut pwd_value_input = Vec::with_capacity(44);
    pwd_value_input.extend_from_slice(&[1, 0]);
    pwd_value_input.extend_from_slice(b"SAE Hunting and Pecking");
    pwd_value_input.extend_from_slice(&prime_bytes);
    pwd_value_input.extend_from_slice(&[0, 1]);
    let mut target = [0u8; P256_PRIME_LENGTH];
    target[P256_PRIME_LENGTH - pwe_x.len()..].copy_from_slice(pwe_x);
    for counter in 1..=HUNTING_AND_PECKING_ITERATIONS as u8 {
        let mut message = password.to_vec();
        message.push(counter);
        let pwd_seed = hmac_sha256(&mac_pair, &[&message]);
        let digest = hmac_sha256(&pwd_seed, &[&pwd_value_input]);
        if digest == target {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn point_double_and_add_are_consistent() {
        let pt = derive_pt(b"password", b"example").expect("pt");
        let twice = point_double(Some(&pt)).expect("2pt");
        let added = point_add(Some(&pt), Some(&pt)).expect("pt+pt");
        assert_eq!(twice, added);
        let triple = point_add(Some(&twice), Some(&pt)).expect("3pt");
        let scalar_three = point_multiply(&[3], Some(&pt)).expect("3*pt");
        assert_eq!(triple, scalar_three);
        let four = point_double(Some(&twice)).expect("4pt");
        assert_eq!(four, point_multiply(&[4], Some(&pt)).expect("4*pt"));
    }

    #[test]
    fn point_negate_and_infinity() {
        let pt = derive_pt(b"password", b"example").expect("pt");
        let negated = point_negate(&pt).expect("neg");
        assert_eq!(negated.x, pt.x);
        assert_ne!(negated.y, pt.y);
        assert!(point_add(Some(&pt), Some(&negated)).is_none());
        assert!(point_multiply(&[0], Some(&pt)).is_none());
        assert!(point_double(None).is_none());
        assert_eq!(point_add(Some(&pt), None), Some(pt.clone()));
    }

    #[test]
    fn derive_pt_is_deterministic_and_password_dependent() {
        let first = derive_pt(b"password", b"example").expect("pt");
        let second = derive_pt(b"password", b"example").expect("pt");
        let other = derive_pt(b"wrong", b"example").expect("pt");
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.x.len(), 32);
        assert_eq!(first.y.len(), 32);
    }

    #[test]
    fn hke_and_pt_round_trip() {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let pt = derive_pt(b"password", b"example").expect("pt");
        let pwe = derive_pwe_from_pt(Some(&pt), &mac_a, &mac_b).expect("pwe");
        let recovered = pt_from_pwe(&pwe, &mac_a, &mac_b).expect("pt");
        assert_eq!(recovered, pt);
        // Byte-order independence in the MAC pair.
        let pwe_swapped = derive_pwe_from_pt(Some(&pt), &mac_b, &mac_a).expect("pwe");
        assert_eq!(pwe, pwe_swapped);
    }

    #[test]
    fn hunting_and_pecking_matches_the_derived_x() {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let pwe = derive_pwe_hunting_and_pecking(b"password", &mac_a, &mac_b).expect("pwe");
        assert!(hunting_and_pecking_matches_x(b"password", &mac_a, &mac_b, &pwe.x));
        assert!(!hunting_and_pecking_matches_x(b"wrong", &mac_a, &mac_b, &pwe.x));
        assert!(!hunting_and_pecking_matches_x(b"password", &mac_a, &mac_b, &[0u8; 33]));
    }

    #[test]
    fn pwe_from_commit_inverts_the_commit_element() {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let pwe = derive_pwe_hunting_and_pecking(b"password", &mac_a, &mac_b).expect("pwe");
        // mask = 5; element = -(5 * pwe)
        let scaled = point_multiply(&[5], Some(&pwe)).expect("5*pwe");
        let element = point_negate(&scaled).expect("negate");
        let recovered = pwe_from_commit(&[5], &element).expect("recovered");
        assert_eq!(recovered, pwe);
    }

    #[test]
    fn known_derivation_matches_baseline_vectors() {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let pt = derive_pt(b"password", b"example").expect("pt");
        assert_eq!(hex(&pt.x), "9bf45609ec6273e78b0942ecba57e5f0d54e56095c2ba10f85769588979d5be0");
        assert_eq!(hex(&pt.y), "b0376f03df1a2d458a4e239a47ba20a24162ffbf236dad6ca511ec3d83a9fd2e");
        let pwe = derive_pwe_from_pt(Some(&pt), &mac_a, &mac_b).expect("pwe");
        assert_eq!(hex(&pwe.x), "684007e3d11ab305c03e1ef869806804e70946482f65505a60ab54da673b1446");
        assert_eq!(hex(&pwe.y), "768c7d393d4dd31fc54da4930bb52e693e1b18c39e911a3c990b9e87b53c5f1f");
        assert_eq!(pt_from_pwe(&pwe, &mac_a, &mac_b), Some(pt));
        let hunting =
            derive_pwe_hunting_and_pecking(b"password", &mac_a, &mac_b).expect("hunting pwe");
        assert_eq!(
            hex(&hunting.x),
            "b3782afd596fb9424bdf46cb8af7093ae45d6839b27d0ea4c8114bc1b00bb91f"
        );
        assert_eq!(
            hex(&hunting.y),
            "ab1b247e6c4c7bdd50bc2e8a34d143850036d1ea8bc04cf37944a33a4e72ed87"
        );
    }
}
