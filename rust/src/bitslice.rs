//! Plane-resident permutation for `/256`, `/512` and `/1024`.
//!
//! The state is kept in eight bitplanes across all rounds. A 32-column chunk
//! is 128 bytes, one `u128` per plane holding the four rows of 32 columns.
//! Wider profiles keep one such `u128` per plane for each 32-column chunk.
//! The byte-oriented permutation is still the reference; this module is a
//! performance path and must agree with it byte-for-byte.

#[cfg(not(target_arch = "wasm32"))]
use crate::permutation::round_constants;
#[cfg(not(target_arch = "wasm32"))]
use crate::sbox::{transpose_128, untranspose_128, xtime_planes};
#[cfg(not(target_arch = "wasm32"))]
use crate::sbox_bp::sbox_planes_bp;
#[cfg(not(target_arch = "wasm32"))]
use crate::wipe::{wipe, wipe_u128, wipe_u32};

#[cfg(test)]
use crate::permutation::permute;

#[cfg(not(target_arch = "wasm32"))]
const COLS: usize = 32;
#[cfg(not(target_arch = "wasm32"))]
const BYTES: usize = 4 * COLS;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CHUNKS: usize = 4;

/// Row `r` rotates left by `r` columns, on each plane.
#[cfg(not(target_arch = "wasm32"))]
#[inline(always)]
fn shift_rows_planes(planes: &mut [u128; 8]) {
    for p in planes.iter_mut() {
        let mut r0 = *p as u32;
        let mut r1 = (*p >> 32) as u32;
        let mut r2 = (*p >> 64) as u32;
        let mut r3 = (*p >> 96) as u32;
        *p = (r0 as u128)
            | ((r1.rotate_right(1) as u128) << 32)
            | ((r2.rotate_right(2) as u128) << 64)
            | ((r3.rotate_right(3) as u128) << 96);
        wipe_u32(&mut r0);
        wipe_u32(&mut r1);
        wipe_u32(&mut r2);
        wipe_u32(&mut r3);
    }
}

/// AES MixColumns on all 32 columns at once, per plane.
///
/// The rows are bit vectors, not packed bytes: one bit position is one column.
/// Doubling is therefore `xtime_planes`, applied to the whole plane before the
/// four row chunks are combined.
#[cfg(not(target_arch = "wasm32"))]
#[inline(always)]
fn mix_columns_planes(planes: &mut [u128; 8]) {
    let mut doubled = xtime_planes(planes);
    for i in 0..8 {
        let a0 = planes[i] as u32;
        let a1 = (planes[i] >> 32) as u32;
        let a2 = (planes[i] >> 64) as u32;
        let a3 = (planes[i] >> 96) as u32;
        let b0 = doubled[i] as u32;
        let b1 = (doubled[i] >> 32) as u32;
        let b2 = (doubled[i] >> 64) as u32;
        let b3 = (doubled[i] >> 96) as u32;
        let n0 = b0 ^ b1 ^ a1 ^ a2 ^ a3;
        let n1 = a0 ^ b1 ^ b2 ^ a2 ^ a3;
        let n2 = a0 ^ a1 ^ b2 ^ b3 ^ a3;
        let n3 = b0 ^ a0 ^ a1 ^ a2 ^ b3;
        planes[i] = (n0 as u128)
            | ((n1 as u128) << 32)
            | ((n2 as u128) << 64)
            | ((n3 as u128) << 96);
    }
    for value in doubled.iter_mut() {
        wipe_u128(value);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline(always)]
fn add_round_constant(planes: &mut [u128; 8], rc: &[u128; 8]) {
    for i in 0..8 {
        planes[i] ^= rc[i];
    }
}

/// Round constants converted to planes once per round count.
#[cfg(not(target_arch = "wasm32"))]
fn constant_planes(rounds: usize) -> &'static [[u128; 8]] {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    // The `/256` default is the hot path; keep it out of the mutex.
    static DEFAULT: OnceLock<Vec<[u128; 8]>> = OnceLock::new();
    if rounds == 24 {
        return DEFAULT.get_or_init(|| {
            round_constants(24, COLS)
                .iter()
                .map(|rc| {
                    let bytes: &[u8; BYTES] =
                        rc.as_slice().try_into().expect("round constant length");
                    transpose_128(bytes)
                })
                .collect()
        });
    }

    static CACHE: OnceLock<Mutex<HashMap<usize, &'static [[u128; 8]]>>> = OnceLock::new();
    let mut map = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("bitslice round-constant cache poisoned");
    if let Some(v) = map.get(&rounds) {
        return v;
    }
    let planes: Vec<[u128; 8]> = round_constants(rounds, COLS)
        .iter()
        .map(|rc| {
            let bytes: &[u8; BYTES] = rc.as_slice().try_into().expect("round constant length");
            transpose_128(bytes)
        })
        .collect();
    let leaked: &'static [[u128; 8]] = Box::leak(planes.into_boxed_slice());
    map.insert(rounds, leaked);
    leaked
}

/// `/256` permutation with the state in planes across all rounds.
#[cfg(not(target_arch = "wasm32"))]
fn permute_planes_32(state: &mut [u8], rounds: usize) {
    let mut planes = transpose_128((&*state).try_into().expect("state length"));
    for rc in constant_planes(rounds) {
        add_round_constant(&mut planes, rc);
        planes = sbox_planes_bp(&planes);
        shift_rows_planes(&mut planes);
        mix_columns_planes(&mut planes);
    }
    let mut out = untranspose_128(&planes);
    state.copy_from_slice(&out);
    wipe(&mut out);
    for value in planes.iter_mut() {
        wipe_u128(value);
    }
}

/// Row `r` rotates left by `r` columns across every 32-column chunk.
#[cfg(not(target_arch = "wasm32"))]
fn shift_rows_planes_wide(planes: &mut [[u128; 8]; MAX_CHUNKS], chunks: usize) {
    for plane in 0..8 {
        for row in 1..4 {
            let r = row;
            let mut words = [0u32; MAX_CHUNKS];
            for chunk in 0..chunks {
                words[chunk] = (planes[chunk][plane] >> (32 * row)) as u32;
            }
            let shift = 32 * row;
            let mask = !(0xffff_ffffu128 << shift);
            for chunk in 0..chunks {
                let next = words[(chunk + 1) % chunks];
                let rotated = (words[chunk] >> r) | (next << (32 - r));
                planes[chunk][plane] =
                    (planes[chunk][plane] & mask) | ((rotated as u128) << shift);
            }
            for word in words.iter_mut() {
                wipe_u32(word);
            }
        }
    }
}

/// Round constants converted to per-chunk planes for wider profiles.
#[cfg(not(target_arch = "wasm32"))]
fn wide_constant_planes(cols: usize, rounds: usize) -> &'static [[[u128; 8]; MAX_CHUNKS]] {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn build(cols: usize, rounds: usize) -> Vec<[[u128; 8]; MAX_CHUNKS]> {
        let chunks = cols / 32;
        let rcs = round_constants(rounds, cols);
        let mut out = Vec::with_capacity(rounds);
        let mut buf = [0u8; BYTES];
        for rc in rcs {
            let mut packed = [[0u128; 8]; MAX_CHUNKS];
            for chunk in 0..chunks {
                for row in 0..4 {
                    let src = row * cols + chunk * 32;
                    buf[row * 32..(row + 1) * 32].copy_from_slice(&rc[src..src + 32]);
                }
                packed[chunk] = transpose_128(&buf);
            }
            out.push(packed);
        }
        out
    }

    static P512: OnceLock<Vec<[[u128; 8]; MAX_CHUNKS]>> = OnceLock::new();
    static P1024: OnceLock<Vec<[[u128; 8]; MAX_CHUNKS]>> = OnceLock::new();
    match (cols, rounds) {
        (64, 48) => P512.get_or_init(|| build(64, 48)),
        (128, 96) => P1024.get_or_init(|| build(128, 96)),
        _ => {
            static CACHE: OnceLock<Mutex<HashMap<(usize, usize), &'static [[[u128; 8]; MAX_CHUNKS]]>>> =
                OnceLock::new();
            let mut map = CACHE
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .expect("bitslice round-constant cache poisoned");
            if let Some(v) = map.get(&(cols, rounds)) {
                return v;
            }
            let planes: &'static [[[u128; 8]; MAX_CHUNKS]] =
                Box::leak(build(cols, rounds).into_boxed_slice());
            map.insert((cols, rounds), planes);
            planes
        }
    }
}

/// Wider profiles keep one `u128` per plane for each 32-column chunk.
#[cfg(not(target_arch = "wasm32"))]
fn permute_planes_wide(state: &mut [u8], cols: usize, rounds: usize) {
    let chunks = cols / 32;
    let mut planes = [[0u128; 8]; MAX_CHUNKS];
    let mut buf = [0u8; BYTES];
    for chunk in 0..chunks {
        for row in 0..4 {
            let src = row * cols + chunk * 32;
            buf[row * 32..(row + 1) * 32].copy_from_slice(&state[src..src + 32]);
        }
        planes[chunk] = transpose_128(&buf);
    }
    wipe(&mut buf);
    for rc in wide_constant_planes(cols, rounds) {
        for chunk in 0..chunks {
            let mut q = planes[chunk];
            for i in 0..8 {
                q[i] ^= rc[chunk][i];
            }
            planes[chunk] = sbox_planes_bp(&q);
            for value in q.iter_mut() {
                wipe_u128(value);
            }
        }
        shift_rows_planes_wide(&mut planes, chunks);
        for chunk in 0..chunks {
            mix_columns_planes(&mut planes[chunk]);
        }
    }
    for chunk in 0..chunks {
        let mut bytes = untranspose_128(&planes[chunk]);
        for row in 0..4 {
            let dst = row * cols + chunk * 32;
            state[dst..dst + 32].copy_from_slice(&bytes[row * 32..(row + 1) * 32]);
        }
        wipe(&mut bytes);
    }
    for chunk in 0..MAX_CHUNKS {
        for value in planes[chunk].iter_mut() {
            wipe_u128(value);
        }
    }
    wipe(&mut buf);
}

/// Plane-resident permutation for `cols = 32`, `64` or `128`.
pub fn permute_planes(state: &mut [u8], cols: usize, rounds: usize) {
    assert!(
        matches!(cols, 32 | 64 | 128),
        "the plane permutation supports cols = 32, 64 or 128"
    );
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    #[cfg(target_arch = "wasm32")]
    crate::bitslice_wasm::permute_planes(state, cols, rounds);
    #[cfg(not(target_arch = "wasm32"))]
    if cols == COLS {
        permute_planes_32(state, rounds);
    } else {
        permute_planes_wide(state, cols, rounds);
    }
}

/// Keyed permutation dispatch: AES-NI for every supported profile width when
/// the CPU has it, the plane-resident path otherwise, with the scalar
/// table-free path for unsupported widths.
pub fn permute_keyed(state: &mut [u8], cols: usize, rounds: usize) {
    #[cfg(target_arch = "x86_64")]
    if crate::aesni::permute(state, cols, rounds) {
        return;
    }
    if matches!(cols, 32 | 64 | 128) {
        permute_planes(state, cols, rounds);
    } else {
        crate::permutation::permute_ct(state, cols, rounds);
    }
}

/// Unkeyed fast dispatch: AES-NI when available, the table path otherwise.
/// Hash and XOF input is public, so the table fallback is fine.
pub fn permute_fast(state: &mut [u8], cols: usize, rounds: usize) {
    #[cfg(target_arch = "x86_64")]
    if crate::aesni::permute(state, cols, rounds) {
        return;
    }
    crate::permutation::permute(state, cols, rounds);
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn plane_stages_match_byte_stages() {
        use crate::permutation::{make_round_constants, mix_columns, shift_rows};
        use crate::sbox::SBOX;

        let mut input = [0u8; BYTES];
        for (i, b) in input.iter_mut().enumerate() {
            *b = (i * 37 + 11) as u8;
        }
        let rc = &make_round_constants(1, COLS)[0];
        let rc_planes = transpose_128(rc.as_slice().try_into().unwrap());

        let mut byte = input;
        for (i, b) in byte.iter_mut().enumerate() {
            *b ^= rc[i];
        }
        let mut planes = transpose_128(&input);
        add_round_constant(&mut planes, &rc_planes);
        assert_eq!(untranspose_128(&planes), byte, "add round constant");

        for b in byte.iter_mut() {
            *b = SBOX[*b as usize];
        }
        planes = sbox_planes_bp(&planes);
        assert_eq!(untranspose_128(&planes), byte, "sub bytes");

        shift_rows(&mut byte, COLS);
        shift_rows_planes(&mut planes);
        assert_eq!(untranspose_128(&planes), byte, "shift rows");

        mix_columns(&mut byte, COLS);
        mix_columns_planes(&mut planes);
        assert_eq!(untranspose_128(&planes), byte, "mix columns");
    }

    #[test]
    fn matches_the_byte_permutation() {
        for seed in 1..=8u64 {
            let input = prng(seed, BYTES);
            for rounds in [1usize, 2, 3, 4, 8, 12, 24, 48] {
                let mut expected = input.clone();
                permute(&mut expected, COLS, rounds);
                let mut actual = [0u8; BYTES];
                actual.copy_from_slice(&input);
                permute_planes(&mut actual, COLS, rounds);
                assert_eq!(actual.as_slice(), expected.as_slice(), "seed {seed}, rounds {rounds}");
            }
        }
    }

    #[test]
    fn zero_state_is_stable_under_both_paths() {
        let mut expected = vec![0u8; BYTES];
        permute(&mut expected, COLS, 24);
        let mut actual = [0u8; BYTES];
        permute_planes(&mut actual, COLS, 24);
        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    #[test]
    fn wide_planes_match_the_byte_permutation() {
        use crate::permutation::permute_ct;

        for &(cols, rounds) in &[
            (64usize, 48usize),
            (64, 24),
            (128, 96),
            (128, 24),
        ] {
            let bytes = 4 * cols;
            for seed in 1..=4u64 {
                let input = prng(seed, bytes);
                let mut expected = input.clone();
                permute(&mut expected, cols, rounds);
                let mut scalar_ct = input.clone();
                permute_ct(&mut scalar_ct, cols, rounds);
                assert_eq!(scalar_ct, expected, "cols {cols}, rounds {rounds}: scalar ct parity");
                let mut actual = input.clone();
                permute_planes(&mut actual, cols, rounds);
                assert_eq!(
                    actual, expected,
                    "cols {cols}, rounds {rounds}, seed {seed}: plane parity"
                );
            }
        }
    }
}
