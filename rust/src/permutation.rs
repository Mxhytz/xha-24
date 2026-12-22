//! The XHA-24 permutation `π`.
//!
//! State: `4 * cols` bytes, row-major, `S[r][c] = state[r * cols + c]`.
//! One round is `AddRoundConstant → SubBytes → ShiftRows → MixColumns`:
//!
//! - AES S-box,
//! - ShiftRows offsets `(0, 1, 2, 3)`: row `r` rotates left by `r` columns,
//! - MixColumns `[2,3,1,1]` over GF(2^8) (branch number 5).
//!
//! Round constants are a splitmix64 stream: a full-state block of `4 * cols`
//! bytes per round, so a long schedule is not confined to a 64-dimensional
//! GF(2) subspace and every byte sees constant material. This mirrors
//! `src/permutation.js`.

use crate::sbox::{inv_sbox_ct, sbox_ct, INV_SBOX, SBOX};
use crate::wipe::wipe;
use std::sync::OnceLock;

pub const DEFAULT_ROUNDS: usize = 24;
pub const DEFAULT_COLS: usize = 32;

/// xtime: multiply by 2 in GF(2^8) mod 0x11b. Branchless.
#[inline(always)]
fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0x1b & (a >> 7).wrapping_neg())
}

/// Multiply by an arbitrary constant. Branchless.
#[inline(always)]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        a = xtime(a);
        b >>= 1;
    }
    p
}

const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const MIX1: u64 = 0xbf58_476d_1ce4_e5b9;
const MIX2: u64 = 0x94d0_49bb_1331_11eb;

/// splitmix64: add the gamma, then two xor-shift-multiply finalisers.
#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(GOLDEN_GAMMA);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(MIX1);
    z = (z ^ (z >> 27)).wrapping_mul(MIX2);
    z ^ (z >> 31)
}

/// Generate the round-constant table for `rounds` rounds at width `cols`.
/// Each round is a full-state block of `4 * cols` bytes.
pub fn make_round_constants(rounds: usize, cols: usize) -> Vec<Vec<u8>> {
    let block = 4 * cols;
    let words = (block + 7) / 8;
    let mut state: u64 = 0;
    let mut out = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let mut rc = vec![0u8; block];
        for w in 0..words {
            let z = splitmix64_next(&mut state);
            for j in 0..8 {
                let i = w * 8 + j;
                if i < block {
                    rc[i] = (z >> (8 * j)) as u8;
                }
            }
        }
        out.push(rc);
    }
    out
}

/// Round constants for the given round count and width, cached.
pub fn round_constants(rounds: usize, cols: usize) -> &'static [Vec<u8>] {
    static DEFAULT: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    // The 24-round, 32-column table is by far the most common; keep it in its
    // own static so the hot path never touches the mutex.
    if rounds == DEFAULT_ROUNDS && cols == DEFAULT_COLS {
        return DEFAULT.get_or_init(|| make_round_constants(DEFAULT_ROUNDS, DEFAULT_COLS));
    }
    // Non-default round counts are experimental; cache them behind a simple map.
    use std::collections::HashMap;
    use std::sync::Mutex;
    static CACHE: OnceLock<Mutex<HashMap<(usize, usize), &'static [Vec<u8>]>>> = OnceLock::new();
    let mut map = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("round-constant cache poisoned");
    if let Some(t) = map.get(&(cols, rounds)) {
        return t;
    }
    let leaked: &'static [Vec<u8>] =
        Box::leak(make_round_constants(rounds, cols).into_boxed_slice());
    map.insert((cols, rounds), leaked);
    leaked
}

/// Row `r` rotates left by `r` columns.
///
/// Implemented with an explicit 3-byte temporary plus `copy_within` (a memmove)
/// rather than `slice::rotate_left`, which for tiny shifts degenerates into
/// element-by-element swapping.
#[inline]
pub fn shift_rows(state: &mut [u8], cols: usize) {
    let mut tmp = [0u8; 3];
    for r in 1..4 {
        let base = r * cols;
        let row = &mut state[base..base + cols];
        tmp[..r].copy_from_slice(&row[..r]);
        row.copy_within(r.., 0);
        row[cols - r..].copy_from_slice(&tmp[..r]);
    }
    wipe(&mut tmp);
}

pub fn inv_shift_rows(state: &mut [u8], cols: usize) {
    let mut tmp = [0u8; 3];
    for r in 1..4 {
        let base = r * cols;
        let row = &mut state[base..base + cols];
        tmp[..r].copy_from_slice(&row[cols - r..]);
        row.copy_within(..cols - r, r);
        row[..r].copy_from_slice(&tmp[..r]);
    }
    wipe(&mut tmp);
}

/// AES MixColumns on every column.
///
/// The four rows are taken as disjoint slices and walked in lockstep, so the
/// inner loop has no strided indexing and no per-element bounds checks.
#[inline]
pub fn mix_columns(state: &mut [u8], cols: usize) {
    let (r0, rest) = state.split_at_mut(cols);
    let (r1, rest) = rest.split_at_mut(cols);
    let (r2, r3) = rest.split_at_mut(cols);
    for (((s0, s1), s2), s3) in r0
        .iter_mut()
        .zip(r1.iter_mut())
        .zip(r2.iter_mut())
        .zip(r3.iter_mut())
    {
        let (a0, a1, a2, a3) = (*s0, *s1, *s2, *s3);
        let (b0, b1, b2, b3) = (xtime(a0), xtime(a1), xtime(a2), xtime(a3));
        *s0 = b0 ^ b1 ^ a1 ^ a2 ^ a3;
        *s1 = a0 ^ b1 ^ b2 ^ a2 ^ a3;
        *s2 = a0 ^ a1 ^ b2 ^ b3 ^ a3;
        *s3 = b0 ^ a0 ^ a1 ^ a2 ^ b3;
    }
}

pub fn inv_mix_columns(state: &mut [u8], cols: usize) {
    let (r0, rest) = state.split_at_mut(cols);
    let (r1, rest) = rest.split_at_mut(cols);
    let (r2, r3) = rest.split_at_mut(cols);
    for (((s0, s1), s2), s3) in r0
        .iter_mut()
        .zip(r1.iter_mut())
        .zip(r2.iter_mut())
        .zip(r3.iter_mut())
    {
        let (a0, a1, a2, a3) = (*s0, *s1, *s2, *s3);
        *s0 = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        *s1 = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        *s2 = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        *s3 = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
}

/// Add the round constant: a full-state block.
#[inline]
fn add_round_constant(state: &mut [u8], _cols: usize, rc: &[u8]) {
    for (s, r) in state.iter_mut().zip(rc) {
        *s ^= *r;
    }
}

/// One round, in place.
#[inline]
pub fn apply_round(state: &mut [u8], cols: usize, rc: &[u8]) {
    add_round_constant(state, cols, rc);
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
    shift_rows(state, cols);
    mix_columns(state, cols);
}

/// `π`, in place.
pub fn permute(state: &mut [u8], cols: usize, rounds: usize) {
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    let rcs = round_constants(rounds, cols);
    for rc in rcs.iter() {
        apply_round(state, cols, rc);
    }
}

/// One round with the table-free S-box.
#[inline]
pub fn apply_round_ct(state: &mut [u8], cols: usize, rc: &[u8]) {
    add_round_constant(state, cols, rc);
    for b in state.iter_mut() {
        *b = sbox_ct(*b);
    }
    shift_rows(state, cols);
    mix_columns(state, cols);
}

/// Table-free `π`. Same output as `permute`, no secret-indexed table lookup.
pub fn permute_ct(state: &mut [u8], cols: usize, rounds: usize) {
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    let rcs = round_constants(rounds, cols);
    for rc in rcs.iter() {
        apply_round_ct(state, cols, rc);
    }
}

/// `π⁻¹`, in place.
pub fn invert(state: &mut [u8], cols: usize, rounds: usize) {
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    let rcs = round_constants(rounds, cols);
    for rc in rcs.iter().rev() {
        inv_mix_columns(state, cols);
        inv_shift_rows(state, cols);
        for b in state.iter_mut() {
            *b = INV_SBOX[*b as usize];
        }
        add_round_constant(state, cols, rc);
    }
}

/// Table-free `π⁻¹`. Same output as `invert`.
pub fn invert_ct(state: &mut [u8], cols: usize, rounds: usize) {
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    let rcs = round_constants(rounds, cols);
    for rc in rcs.iter().rev() {
        inv_mix_columns(state, cols);
        inv_shift_rows(state, cols);
        for b in state.iter_mut() {
            *b = inv_sbox_ct(*b);
        }
        add_round_constant(state, cols, rc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invert_round_trips() {
        for &(cols, rounds) in &[(32usize, 24usize), (64, 24), (128, 48)] {
            let mut s: Vec<u8> = (0..4 * cols).map(|i| (i * 37 + 11) as u8).collect();
            let orig = s.clone();
            permute(&mut s, cols, rounds);
            assert_ne!(s, orig, "permutation must change the state");
            invert(&mut s, cols, rounds);
            assert_eq!(s, orig, "invert must undo permute");
        }
    }

    #[test]
    fn table_free_permutation_matches_table() {
        for &(cols, rounds) in &[(32usize, 24usize), (64, 24), (128, 24)] {
            let s: Vec<u8> = (0..4 * cols).map(|i| (i * 53 + 7) as u8).collect();
            let mut table = s.clone();
            let mut ct = s.clone();
            permute(&mut table, cols, rounds);
            permute_ct(&mut ct, cols, rounds);
            assert_eq!(ct, table, "cols={cols} rounds={rounds}");
        }
    }

    #[test]
    fn table_free_inverse_matches_table() {
        for &(cols, rounds) in &[(32usize, 24usize), (64, 24)] {
            let s: Vec<u8> = (0..4 * cols).map(|i| (i * 29 + 3) as u8).collect();
            let mut table = s.clone();
            let mut ct = s.clone();
            invert(&mut table, cols, rounds);
            invert_ct(&mut ct, cols, rounds);
            assert_eq!(ct, table, "cols={cols} rounds={rounds}");
            permute_ct(&mut ct, cols, rounds);
            assert_eq!(ct, s, "invert_ct must round-trip");
        }
    }

    #[test]
    fn round_constants_are_a_prefix_stream() {
        let a = make_round_constants(48, DEFAULT_COLS);
        let b = make_round_constants(24, DEFAULT_COLS);
        assert_eq!(&a[..24], &b[..]);
    }
}
