//! AES-NI permutation for XHA-24 profiles whose width is a multiple of 16
//! columns: `/256` (32), `/256-H` (32), `/512` (64) and `/1024` (128).
//!
//! The XHA round is `AddRoundConstant, SubBytes, ShiftRows, MixColumns`.
//! `AESENC` computes `SubBytes, ShiftRows, MixColumns, AddRoundKey`, where its
//! ShiftRows is local to a 4-column AES block. A fixed byte pre-shuffle `P'`
//! turns that local shift into the global shift for any number of 4-column
//! blocks, and the round constant is folded into the next `AESENC` key. One
//! round is therefore
//!
//! ```text
//! y[i+1] = AESENC(P'(y[i]), rc[i+1])
//! ```
//!
//! with `y[0] = x[0] ^ rc[0]` and a final zero-key `AESENC`. `P'` moves the same
//! six bytes in every block (mask bytes 1, 2, 3, 6, 7 and 11) from the next
//! block, with the last block wrapping to the first. This is an implementation
//! of the same permutation, not a different construction: the tests compare it
//! byte for byte with `permutation::permute` at every supported width.
//!
//! AES-NI is data-independent on the x86-64 CPUs this path targets. It is still
//! a hardware assumption, not a proof. The scalar paths remain the reference;
//! the plane-resident bitsliced path is the keyed fallback at every supported
//! width, and `permute_fast` falls back to the scalar table path.

#![cfg(target_arch = "x86_64")]

use crate::permutation::round_constants;
use crate::wipe::wipe;
use std::arch::x86_64::*;

/// Bytes that move from the next 4-column block into this one. In AES layout
/// (`4 * column + row`) row `r` moves its first `r` columns.
const MASK: [u8; 16] = {
    let mut m = [0u8; 16];
    m[1] = 0xff;
    m[2] = 0xff;
    m[3] = 0xff;
    m[6] = 0xff;
    m[7] = 0xff;
    m[11] = 0xff;
    m
};

/// True when the CPU has the instructions this module needs.
pub fn available() -> bool {
    std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("avx")
}

/// Convert a round-constant table from row-major state bytes to AES layout for
/// `cols` columns (`cols` must be a multiple of 4).
fn convert_rc(cols: usize, rounds: usize) -> Vec<u8> {
    let bytes = 4 * cols;
    let mut out = vec![0u8; rounds * bytes];
    for (i, rc) in round_constants(rounds, cols).iter().enumerate() {
        let dst = &mut out[i * bytes..(i + 1) * bytes];
        for c in 0..cols {
            let j = 16 * (c / 4) + 4 * (c % 4);
            for r in 0..4 {
                dst[j + r] = rc[r * cols + c];
            }
        }
    }
    out
}

/// Round constants converted to AES layout, `rounds * 4 * cols` bytes.
///
/// The standard profiles have their own `OnceLock` so the hot paths do not
/// touch the mutex; any other width/round-count pair is cached behind it.
fn rc_aes(cols: usize, rounds: usize) -> &'static [u8] {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static P256: OnceLock<Vec<u8>> = OnceLock::new();
    static P256H: OnceLock<Vec<u8>> = OnceLock::new();
    static P512: OnceLock<Vec<u8>> = OnceLock::new();
    static P1024: OnceLock<Vec<u8>> = OnceLock::new();

    match (cols, rounds) {
        (32, 24) => P256.get_or_init(|| convert_rc(32, 24)).as_slice(),
        (32, 48) => P256H.get_or_init(|| convert_rc(32, 48)).as_slice(),
        (64, 48) => P512.get_or_init(|| convert_rc(64, 48)).as_slice(),
        (128, 96) => P1024.get_or_init(|| convert_rc(128, 96)).as_slice(),
        _ => {
            static CACHE: OnceLock<Mutex<HashMap<(usize, usize), &'static [u8]>>> =
                OnceLock::new();
            let mut map = CACHE
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .expect("AES-NI round-constant cache poisoned");
            if let Some(v) = map.get(&(cols, rounds)) {
                return *v;
            }
            let leaked: &'static [u8] = Box::leak(convert_rc(cols, rounds).into_boxed_slice());
            map.insert((cols, rounds), leaked);
            leaked
        }
    }
}

/// Transpose four 16-byte rows into four 16-byte AES blocks.
#[inline(always)]
unsafe fn transpose4(r0: __m128i, r1: __m128i, r2: __m128i, r3: __m128i) -> [__m128i; 4] {
    let t0 = _mm_unpacklo_epi8(r0, r1);
    let t1 = _mm_unpackhi_epi8(r0, r1);
    let t2 = _mm_unpacklo_epi8(r2, r3);
    let t3 = _mm_unpackhi_epi8(r2, r3);
    [
        _mm_unpacklo_epi16(t0, t2),
        _mm_unpackhi_epi16(t0, t2),
        _mm_unpacklo_epi16(t1, t3),
        _mm_unpackhi_epi16(t1, t3),
    ]
}

/// Inverse of `transpose4`: four AES blocks -> four 16-byte row chunks.
#[inline(always)]
unsafe fn inverse_transpose4(b0: __m128i, b1: __m128i, b2: __m128i, b3: __m128i) -> [__m128i; 4] {
    let t0 = _mm_unpacklo_epi8(b0, b1);
    let t1 = _mm_unpackhi_epi8(b0, b1);
    let t2 = _mm_unpacklo_epi8(b2, b3);
    let t3 = _mm_unpackhi_epi8(b2, b3);
    let c0 = _mm_unpacklo_epi16(t0, t2);
    let c1 = _mm_unpackhi_epi16(t0, t2);
    let c2 = _mm_unpacklo_epi16(t1, t3);
    let c3 = _mm_unpackhi_epi16(t1, t3);
    let u0 = _mm_unpacklo_epi8(c0, c1);
    let u1 = _mm_unpacklo_epi8(c2, c3);
    let u2 = _mm_unpackhi_epi8(c0, c1);
    let u3 = _mm_unpackhi_epi8(c2, c3);
    [
        _mm_unpacklo_epi16(u0, u1),
        _mm_unpackhi_epi16(u0, u1),
        _mm_unpacklo_epi16(u2, u3),
        _mm_unpackhi_epi16(u2, u3),
    ]
}

/// Row-major state of `COLS` columns -> `COLS / 4` AES blocks.
#[inline(always)]
unsafe fn load_transposed<const COLS: usize, const BLOCKS: usize>(
    state: &[u8],
) -> [__m128i; BLOCKS] {
    let base = state.as_ptr();
    let mut out = [_mm_setzero_si128(); BLOCKS];
    for g in 0..BLOCKS / 4 {
        let off = g * 16;
        let r0 = _mm_loadu_si128(base.add(off) as *const __m128i);
        let r1 = _mm_loadu_si128(base.add(COLS + off) as *const __m128i);
        let r2 = _mm_loadu_si128(base.add(2 * COLS + off) as *const __m128i);
        let r3 = _mm_loadu_si128(base.add(3 * COLS + off) as *const __m128i);
        let t = transpose4(r0, r1, r2, r3);
        out[4 * g] = t[0];
        out[4 * g + 1] = t[1];
        out[4 * g + 2] = t[2];
        out[4 * g + 3] = t[3];
    }
    out
}

/// `COLS / 4` AES blocks -> row-major state.
#[inline(always)]
unsafe fn store_transposed<const COLS: usize, const BLOCKS: usize>(
    state: &mut [u8],
    s: &[__m128i; BLOCKS],
) {
    let base = state.as_mut_ptr();
    for g in 0..BLOCKS / 4 {
        let t = inverse_transpose4(
            s[4 * g],
            s[4 * g + 1],
            s[4 * g + 2],
            s[4 * g + 3],
        );
        let off = g * 16;
        _mm_storeu_si128(base.add(off) as *mut __m128i, t[0]);
        _mm_storeu_si128(base.add(COLS + off) as *mut __m128i, t[1]);
        _mm_storeu_si128(base.add(2 * COLS + off) as *mut __m128i, t[2]);
        _mm_storeu_si128(base.add(3 * COLS + off) as *mut __m128i, t[3]);
    }
}

/// The actual permutation for `COLS` columns. Caller must have checked
/// `available()` and the state length.
#[target_feature(enable = "aes,sse4.1,avx")]
unsafe fn permute_inner<const COLS: usize, const BLOCKS: usize>(
    state: &mut [u8],
    rounds: usize,
) {
    if rounds == 0 {
        return;
    }
    let rc_all = rc_aes(COLS, rounds);
    let mask = _mm_loadu_si128(MASK.as_ptr() as *const __m128i);
    let mut s = load_transposed::<COLS, BLOCKS>(state);
    let mut rp = rc_all.as_ptr();

    for b in 0..BLOCKS {
        let rc = _mm_loadu_si128(rp.add(16 * b) as *const __m128i);
        s[b] = _mm_xor_si128(s[b], rc);
    }
    rp = rp.add(4 * COLS);

    // Rounds 1..rounds-1 use that round's constant as the AESENC key.
    for _ in 1..rounds {
        let s0 = s[0];
        for b in 0..BLOCKS - 1 {
            let x = _mm_blendv_epi8(s[b], s[b + 1], mask);
            let rc = _mm_loadu_si128(rp.add(16 * b) as *const __m128i);
            s[b] = _mm_aesenc_si128(x, rc);
        }
        let x = _mm_blendv_epi8(s[BLOCKS - 1], s0, mask);
        let rc = _mm_loadu_si128(rp.add(16 * (BLOCKS - 1)) as *const __m128i);
        s[BLOCKS - 1] = _mm_aesenc_si128(x, rc);
        rp = rp.add(4 * COLS);
    }

    // Last round: no following constant.
    let zero = _mm_setzero_si128();
    let s0 = s[0];
    for b in 0..BLOCKS - 1 {
        let x = _mm_blendv_epi8(s[b], s[b + 1], mask);
        s[b] = _mm_aesenc_si128(x, zero);
    }
    let x = _mm_blendv_epi8(s[BLOCKS - 1], s0, mask);
    s[BLOCKS - 1] = _mm_aesenc_si128(x, zero);

    store_transposed::<COLS, BLOCKS>(state, &s);
    // Best-effort wipe of the stack copy of the transposed state. The live
    // SIMD registers used by the rounds are outside source-level control.
    let s_bytes = core::slice::from_raw_parts_mut(s.as_mut_ptr() as *mut u8, BLOCKS * 16);
    wipe(s_bytes);
}

/// Run the AES-NI permutation if this CPU supports it and `cols` is one of the
/// supported widths (32, 64 or 128, so `state.len() == 4 * cols`).
///
/// Returns `false` without touching `state` otherwise, so the caller can fall
/// back to a scalar path.
pub fn permute(state: &mut [u8], cols: usize, rounds: usize) -> bool {
    if state.len() != 4 * cols || !available() {
        return false;
    }
    // SAFETY: length checked, and `available()` checked all target features.
    match cols {
        32 => unsafe { permute_inner::<32, 8>(state, rounds) },
        64 => unsafe { permute_inner::<64, 16>(state, rounds) },
        128 => unsafe { permute_inner::<128, 32>(state, rounds) },
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permutation::permute as permute_scalar;

    fn prng(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed;
        let mut out = vec![0u8; n];
        for b in out.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        out
    }

    #[test]
    fn matches_the_scalar_permutation() {
        if !available() {
            return;
        }
        for cols in [32usize, 64, 128] {
            let bytes = 4 * cols;
            for seed in 1..=8u64 {
                let input = prng(seed, bytes);
                for rounds in [0usize, 1, 2, 3, 4, 8, 12, 24, 48] {
                    let mut expected = input.clone();
                    permute_scalar(&mut expected, cols, rounds);
                    let mut actual = input.clone();
                    assert!(
                        permute(&mut actual, cols, rounds),
                        "AES-NI should be available for cols={cols}, rounds={rounds}"
                    );
                    assert_eq!(actual, expected, "cols={cols}, seed={seed}, rounds={rounds}");
                }
            }
        }
    }

    #[test]
    fn matches_scalar_on_profile_rounds() {
        if !available() {
            return;
        }
        for (cols, rounds) in [(32usize, 48usize), (64, 48), (128, 96)] {
            let bytes = 4 * cols;
            for seed in 1..=4u64 {
                let input = prng(seed, bytes);
                let mut expected = input.clone();
                permute_scalar(&mut expected, cols, rounds);
                let mut actual = input.clone();
                assert!(permute(&mut actual, cols, rounds));
                assert_eq!(actual, expected, "cols={cols}, seed={seed}, rounds={rounds}");
            }
        }
    }

    #[test]
    fn refuses_unsupported_widths_and_lengths() {
        if !available() {
            return;
        }
        let mut short = [0u8; 16];
        assert!(!permute(&mut short, 32, 24));
        assert_eq!(short, [0u8; 16]);

        // 16 and 48 columns are valid for the scalar permutation but not this
        // module; the caller must fall back without the state being touched.
        for cols in [16usize, 48] {
            let mut state = prng(99, 4 * cols);
            let before = state.clone();
            assert!(!permute(&mut state, cols, 24));
            assert_eq!(state, before);
        }
    }
}
