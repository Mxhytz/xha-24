//! The XHA-24 S-box: the AES S-box, derived at compile time.
//!
//! Nothing here is hand-copied. The table is computed from the definition
//! (multiplicative inverse in GF(2^8) mod x^8+x^4+x^3+x+1, then the AES affine
//! map), so it cannot drift from `src/sbox.js` without the KAT check failing.
//!
//! Properties that matter for the trail bounds: differential uniformity 4
//! (6 bits per active S-box), linearity 8 (3 bits), algebraic degree 7.

/// Multiplication in GF(2^8) with the AES reduction polynomial 0x11b.
pub const fn gf_mul(a: u8, b: u8) -> u8 {
    let mut aa = a as u16;
    let mut bb = b as u16;
    let mut p: u16 = 0;
    let mut i = 0;
    while i < 8 {
        if bb & 1 != 0 {
            p ^= aa;
        }
        let hi = aa & 0x80;
        aa = (aa << 1) & 0xff;
        if hi != 0 {
            aa ^= 0x1b;
        }
        bb >>= 1;
        i += 1;
    }
    p as u8
}

/// Multiplicative inverse in GF(2^8); 0 maps to 0 (as in AES).
pub const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut x: u16 = 1;
    while x < 256 {
        if gf_mul(a, x as u8) == 1 {
            return x as u8;
        }
        x += 1;
    }
    0
}

/// Branchless multiply by x in GF(2^8).
#[inline(always)]
pub fn xtime_ct(a: u8) -> u8 {
    (a << 1) ^ (0x1b & (a >> 7).wrapping_neg())
}

/// Branchless GF(2^8) multiplication. No branch depends on `a` or `b`.
#[inline(always)]
pub fn gf_mul_ct(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        a = xtime_ct(a);
        b >>= 1;
    }
    p
}

/// Multiplicative inverse via a^254: table-free and branchless for secret
/// input. 0 maps to 0.
#[inline(always)]
pub fn gf_inv_ct(a: u8) -> u8 {
    let sq = |x: u8| gf_mul_ct(x, x);
    let x2 = sq(a);
    let x3 = gf_mul_ct(x2, a);
    let x12 = sq(sq(x3));
    let x14 = gf_mul_ct(x12, x2);
    let x15 = gf_mul_ct(x12, x3);
    let mut x240 = x15;
    for _ in 0..4 {
        x240 = sq(x240);
    }
    gf_mul_ct(x240, x14)
}

/// AES S-box without a table lookup.
#[inline(always)]
pub fn sbox_ct(a: u8) -> u8 {
    let v = gf_inv_ct(a);
    v ^ v.rotate_left(1) ^ v.rotate_left(2) ^ v.rotate_left(3) ^ v.rotate_left(4) ^ 0x63
}

/// Inverse AES S-box without a table lookup.
pub fn inv_sbox_ct(s: u8) -> u8 {
    let v = s.rotate_left(1) ^ s.rotate_left(3) ^ s.rotate_left(6) ^ 0x05;
    gf_inv_ct(v)
}

// ---------------------------------------------------------------------------
// Bitsliced S-box spike: 128 byte positions in eight u128 bitplanes
// ---------------------------------------------------------------------------

/// Transpose one 8x8 bit matrix stored in a `u64`, byte `j` is row `j`.
/// Linear, so the basis-vector test in this module covers every input.
#[inline(always)]
fn transpose8(x: u64) -> u64 {
    let mut x = x;
    let t = (x ^ (x >> 7)) & 0x00AA00AA00AA00AA;
    x = x ^ t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000CCCC0000CCCC;
    x = x ^ t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x00000000F0F0F0F0;
    x ^ t ^ (t << 28)
}

/// Transpose 128 bytes into eight bitplanes. Bit `j` of plane `i` is bit `i`
/// of byte `j`.
pub fn transpose_128(input: &[u8; 128]) -> [u128; 8] {
    let mut planes = [0u128; 8];
    for g in 0..16 {
        let mut word = 0u64;
        for j in 0..8 {
            word |= (input[8 * g + j] as u64) << (8 * j);
        }
        let t = transpose8(word);
        for i in 0..8 {
            planes[i] |= (((t >> (8 * i)) & 0xff) as u128) << (8 * g);
        }
    }
    planes
}

/// Inverse of [`transpose_128`].
pub fn untranspose_128(planes: &[u128; 8]) -> [u8; 128] {
    let mut out = [0u8; 128];
    for g in 0..16 {
        let mut word = 0u64;
        for i in 0..8 {
            word |= (((planes[i] >> (8 * g)) & 0xff) as u64) << (8 * i);
        }
        let t = transpose8(word);
        for j in 0..8 {
            out[8 * g + j] = ((t >> (8 * j)) & 0xff) as u8;
        }
    }
    out
}

/// Multiply every byte by x in GF(2^8), on bitplanes.
#[inline(always)]
pub(crate) fn xtime_planes(a: &[u128; 8]) -> [u128; 8] {
    let hi = a[7];
    [hi, a[0] ^ hi, a[1], a[2] ^ hi, a[3] ^ hi, a[4], a[5], a[6]]
}

/// GF(2^8) multiplication on bitplanes.
#[inline(always)]
fn mul_planes(a: &[u128; 8], b: &[u128; 8]) -> [u128; 8] {
    let mut p = [0u128; 8];
    let mut aa = *a;
    for i in 0..8 {
        let mask = b[i];
        for j in 0..8 {
            p[j] ^= aa[j] & mask;
        }
        aa = xtime_planes(&aa);
    }
    p
}

#[inline(always)]
fn sq_planes(a: &[u128; 8]) -> [u128; 8] {
    // Squaring in GF(2^8) is linear: the cross terms vanish. This is the
    // matrix for x^8 + x^4 + x^3 + x + 1, so a squaring costs XORs instead of
    // a full 8x8 polynomial multiplication.
    [
        a[0] ^ a[4] ^ a[6],
        a[4] ^ a[6] ^ a[7],
        a[1] ^ a[5],
        a[4] ^ a[5] ^ a[6] ^ a[7],
        a[2] ^ a[4] ^ a[7],
        a[5] ^ a[6],
        a[3] ^ a[5],
        a[6] ^ a[7],
    ]
}

/// Multiplicative inverse via `a^254`, on bitplanes. Zero maps to zero.
#[inline(always)]
fn inv_planes(a: &[u128; 8]) -> [u128; 8] {
    let x2 = sq_planes(a);
    let x3 = mul_planes(&x2, a);
    let x12 = sq_planes(&sq_planes(&x3));
    let x14 = mul_planes(&x12, &x2);
    let x15 = mul_planes(&x12, &x3);
    let mut x240 = x15;
    for _ in 0..4 {
        x240 = sq_planes(&x240);
    }
    mul_planes(&x240, &x14)
}

/// AES S-box on eight bitplanes, including the affine map.
#[inline(always)]
pub fn sbox_planes(a: &[u128; 8]) -> [u128; 8] {
    let v = inv_planes(a);
    let mut out = [0u128; 8];
    for i in 0..8 {
        out[i] = v[i] ^ v[(i + 7) % 8] ^ v[(i + 6) % 8] ^ v[(i + 5) % 8] ^ v[(i + 4) % 8];
    }
    // 0x63 has bits 0, 1, 5 and 6 set.
    for i in [0usize, 1, 5, 6] {
        out[i] ^= u128::MAX;
    }
    out
}

/// The AES S-box on 128 bytes at once, including the two transposes.
pub fn sbox_bitsliced_128(input: &[u8; 128]) -> [u8; 128] {
    let planes = transpose_128(input);
    let out = sbox_planes(&planes);
    untranspose_128(&out)
}

const fn rotl8(x: u8, n: u32) -> u8 {
    (x << n) | (x >> (8 - n))
}

const fn make_sbox() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut a = 0usize;
    while a < 256 {
        let v = gf_inv(a as u8);
        t[a] = v ^ rotl8(v, 1) ^ rotl8(v, 2) ^ rotl8(v, 3) ^ rotl8(v, 4) ^ 0x63;
        a += 1;
    }
    t
}

const fn make_inv_sbox() -> [u8; 256] {
    let sbox = make_sbox();
    let mut t = [0u8; 256];
    let mut a = 0usize;
    while a < 256 {
        t[sbox[a] as usize] = a as u8;
        a += 1;
    }
    t
}

/// 64-byte-aligned S-box table.
///
/// The table is 256 bytes, so alignment makes it occupy exactly four 64-byte
/// cache lines at `SBOX + 0`, `SBOX + 64`, `SBOX + 128` and `SBOX + 192`.
/// The Flush+Reload cache harness targets those four lines directly.
#[repr(align(64))]
pub struct AlignedSbox([u8; 256]);

impl std::ops::Deref for AlignedSbox {
    type Target = [u8; 256];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub static SBOX: AlignedSbox = AlignedSbox(make_sbox());
pub static INV_SBOX: [u8; 256] = make_inv_sbox();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_aes_sbox() {
        // Spot values straight from FIPS 197.
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        assert_eq!(INV_SBOX[0x63], 0x00);
        assert_eq!(INV_SBOX[0xed], 0x53);
    }

    #[test]
    fn sbox_is_cache_line_aligned() {
        assert_eq!(SBOX.as_ptr() as usize % 64, 0);
    }

    #[test]
    fn inverse_round_trips() {
        for a in 0..=255u8 {
            assert_eq!(SBOX[INV_SBOX[a as usize] as usize], a);
        }
    }

    #[test]
    fn table_free_sbox_matches_table() {
        for a in 0..=255u8 {
            assert_eq!(sbox_ct(a), SBOX[a as usize]);
            assert_eq!(inv_sbox_ct(SBOX[a as usize]), a);
        }
    }

    #[test]
    fn bitsliced_sbox_matches_scalar() {
        let mut input = [0u8; 128];
        for (i, b) in input.iter_mut().enumerate() {
            *b = (i * 37 + 11) as u8;
        }
        let out = sbox_bitsliced_128(&input);
        for i in 0..128 {
            assert_eq!(out[i], sbox_ct(input[i]), "byte {i}");
        }
    }

    #[test]
    fn transpose8_matches_naive_on_basis() {
        fn naive(x: u64) -> u64 {
            let mut y = 0u64;
            for i in 0..8 {
                for j in 0..8 {
                    let bit = (x >> (8 * j + i)) & 1;
                    y |= bit << (8 * i + j);
                }
            }
            y
        }
        for b in 0..64 {
            assert_eq!(transpose8(1u64 << b), naive(1u64 << b), "bit {b}");
        }
    }

    #[test]
    fn transpose_128_matches_naive_and_round_trips() {
        for offset in [0u8, 128] {
            let mut input = [0u8; 128];
            for (i, b) in input.iter_mut().enumerate() {
                *b = offset.wrapping_add(i as u8);
            }
            let planes = transpose_128(&input);
            for j in 0..128 {
                for i in 0..8 {
                    let expected = ((input[j] >> i) & 1) as u128;
                    assert_eq!((planes[i] >> j) & 1, expected, "byte {j} bit {i}");
                }
            }
            assert_eq!(untranspose_128(&planes), input, "round trip");
        }
    }

    #[test]
    fn bitsliced_square_matches_scalar() {
        for offset in [0u8, 128] {
            let mut input = [0u8; 128];
            for (i, b) in input.iter_mut().enumerate() {
                *b = offset.wrapping_add(i as u8);
            }
            let planes = transpose_128(&input);
            let squared = untranspose_128(&sq_planes(&planes));
            for i in 0..128 {
                assert_eq!(squared[i], gf_mul(input[i], input[i]), "byte {i}");
            }
        }
    }

    #[test]
    fn bitsliced_sbox_covers_all_values() {
        for offset in [0u8, 128] {
            let mut input = [0u8; 128];
            for (i, b) in input.iter_mut().enumerate() {
                *b = offset.wrapping_add(i as u8);
            }
            let out = sbox_bitsliced_128(&input);
            for i in 0..128 {
                assert_eq!(out[i], SBOX[input[i] as usize], "byte {i}");
            }
        }
    }

    #[test]
    fn table_free_inverse_is_multiplicative_inverse() {
        assert_eq!(gf_inv_ct(0), 0);
        for a in 1..=255u8 {
            assert_eq!(gf_mul_ct(a, gf_inv_ct(a)), 1, "inverse of {a}");
        }
    }

    #[test]
    fn differential_uniformity_is_4() {
        // Count, for each input difference, the maximum number of output
        // pairs with the same output difference. AES achieves 4.
        let mut worst = 0usize;
        for d in 1..=255u8 {
            let mut counts = [0usize; 256];
            for x in 0..=255u8 {
                let a = SBOX[x as usize];
                let b = SBOX[(x ^ d) as usize];
                counts[(a ^ b) as usize] += 1;
            }
            let m = *counts.iter().max().unwrap();
            if d == 1 || m > worst {
                worst = m;
            }
        }
        assert_eq!(worst, 4);
    }
}
