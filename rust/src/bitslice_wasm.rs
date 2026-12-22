//! WebAssembly SIMD128 implementation of the plane-resident permutation.
//!
//! This module is compiled only for `wasm32` targets with the `simd128` feature
//! enabled. It computes exactly the same plane-based permutation as the scalar
//! `u128` code in `bitslice.rs`, but each plane is held in one 128-bit SIMD
//! register and the eight planes of a 32-column chunk stay vectorised across
//! the whole round schedule.

use core::arch::wasm32::*;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::permutation::round_constants;
use crate::wipe::{wipe_u64, wipe_v128};

const MAX_CHUNKS: usize = 4;

/// Wipe a `[v128; 8]` plane group or a larger nested plane array.
#[inline(always)]
fn wipe_planes<const N: usize>(planes: &mut [[v128; 8]; N]) {
    // SAFETY: nested arrays are contiguous and all lanes are initialized.
    let flat = unsafe {
        core::slice::from_raw_parts_mut(planes.as_mut_ptr() as *mut v128, N * 8)
    };
    wipe_v128(flat);
}

#[inline(always)]
fn wipe_plane(plane: &mut [v128; 8]) {
    wipe_v128(plane);
}

#[inline(always)]
fn xor(a: v128, b: v128) -> v128 {
    v128_xor(a, b)
}

#[inline(always)]
fn and(a: v128, b: v128) -> v128 {
    v128_and(a, b)
}

#[inline(always)]
fn not(a: v128) -> v128 {
    v128_not(a)
}

#[inline(always)]
fn zero() -> v128 {
    u32x4(0, 0, 0, 0)
}

/// Plane indices whose S-box output is complemented relative to the standard
/// Boyar-Peralta circuit. `sbox_planes` omits the four final NOT gates and the
/// caller folds the complement into the next round constant (the complement is
/// uniform across the state, so ShiftRows and MixColumns preserve it) and
/// applies it once after the last round.
const SBOX_XOR_MASK: [bool; 8] = [true, true, false, false, false, true, true, false];

/// Transpose one 8x8 bit matrix in each `u64` lane.
///
/// The SIMD lanes are independent, so this is exactly `transpose8` applied
/// to the low and high halves of the vector. The transpose is an involution.
#[inline(always)]
fn transpose_u64x2(x: v128) -> v128 {
    const MASK1: v128 = u64x2(0x00AA_00AA_00AA_00AA, 0x00AA_00AA_00AA_00AA);
    const MASK2: v128 = u64x2(0x0000_CCCC_0000_CCCC, 0x0000_CCCC_0000_CCCC);
    const MASK3: v128 = u64x2(0x0000_0000_F0F0_F0F0, 0x0000_0000_F0F0_F0F0);
    let t = and(xor(x, u64x2_shr(x, 7)), MASK1);
    let x = xor(xor(x, t), u64x2_shl(t, 7));
    let t = and(xor(x, u64x2_shr(x, 14)), MASK2);
    let x = xor(xor(x, t), u64x2_shl(t, 14));
    let t = and(xor(x, u64x2_shr(x, 28)), MASK3);
    xor(xor(x, t), u64x2_shl(t, 28))
}

/// Load 16 bytes from `ptr + offset` without assuming 16-byte alignment.
#[inline(always)]
unsafe fn load_v128(ptr: *const u8, offset: usize) -> v128 {
    core::ptr::read_unaligned(ptr.add(offset) as *const v128)
}

/// Store 16 bytes to `ptr + offset` without assuming 16-byte alignment.
#[inline(always)]
unsafe fn store_v128(ptr: *mut u8, offset: usize, v: v128) {
    core::ptr::write_unaligned(ptr.add(offset) as *mut v128, v);
}

/// Fused byte-interleave and first 16-bit transpose stage.
///
/// Inputs `x` and `y` are two adjacent transposed `v128` loads: low and high
/// `u64` lanes hold planes 0..7 for two 8-byte groups each. `LOW` selects
/// planes 0..3, otherwise planes 4..7.
#[inline(always)]
fn transpose_stage_a<const LOW: bool>(x: v128, y: v128) -> v128 {
    if LOW {
        i8x16_shuffle::<0, 8, 16, 24, 1, 9, 17, 25, 2, 10, 18, 26, 3, 11, 19, 27>(x, y)
    } else {
        i8x16_shuffle::<4, 12, 20, 28, 5, 13, 21, 29, 6, 14, 22, 30, 7, 15, 23, 31>(x, y)
    }
}

/// Inverse of [`transpose_stage_a`], recovering the two transposed loads.
#[inline(always)]
fn untranspose_stage_a<const SECOND: bool>(lo: v128, hi: v128) -> v128 {
    if SECOND {
        i8x16_shuffle::<2, 6, 10, 14, 18, 22, 26, 30, 3, 7, 11, 15, 19, 23, 27, 31>(lo, hi)
    } else {
        i8x16_shuffle::<0, 4, 8, 12, 16, 20, 24, 28, 1, 5, 9, 13, 17, 21, 25, 29>(lo, hi)
    }
}

#[inline(always)]
fn transpose_stage_b_lo(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<0, 1, 8, 9, 2, 3, 10, 11>(x, y)
}

#[inline(always)]
fn transpose_stage_b_hi(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<4, 5, 12, 13, 6, 7, 14, 15>(x, y)
}

#[inline(always)]
fn transpose_stage_c_lo(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<0, 1, 2, 3, 8, 9, 10, 11>(x, y)
}

#[inline(always)]
fn transpose_stage_c_hi(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<4, 5, 6, 7, 12, 13, 14, 15>(x, y)
}

#[inline(always)]
fn untranspose_stage_b_lo(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<0, 1, 4, 5, 8, 9, 12, 13>(x, y)
}

#[inline(always)]
fn untranspose_stage_b_hi(x: v128, y: v128) -> v128 {
    u16x8_shuffle::<2, 3, 6, 7, 10, 11, 14, 15>(x, y)
}

/// Transpose one chunk's 4 rows of 32 bytes into eight bitplanes.
#[inline]
fn transpose_chunk(src: &[u8], cols: usize, chunk: usize) -> [v128; 8] {
    let base = chunk * 32;
    let row0 = base;
    let row1 = cols + base;
    let row2 = 2 * cols + base;
    let row3 = 3 * cols + base;
    let v0 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row0)) };
    let v1 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row0 + 16)) };
    let v2 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row1)) };
    let v3 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row1 + 16)) };
    let v4 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row2)) };
    let v5 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row2 + 16)) };
    let v6 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row3)) };
    let v7 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), row3 + 16)) };

    let a0 = transpose_stage_a::<true>(v0, v1);
    let a1 = transpose_stage_a::<false>(v0, v1);
    let a2 = transpose_stage_a::<true>(v2, v3);
    let a3 = transpose_stage_a::<false>(v2, v3);
    let a4 = transpose_stage_a::<true>(v4, v5);
    let a5 = transpose_stage_a::<false>(v4, v5);
    let a6 = transpose_stage_a::<true>(v6, v7);
    let a7 = transpose_stage_a::<false>(v6, v7);

    let b0 = transpose_stage_b_lo(a0, a2);
    let b1 = transpose_stage_b_hi(a0, a2);
    let b2 = transpose_stage_b_lo(a1, a3);
    let b3 = transpose_stage_b_hi(a1, a3);
    let b4 = transpose_stage_b_lo(a4, a6);
    let b5 = transpose_stage_b_hi(a4, a6);
    let b6 = transpose_stage_b_lo(a5, a7);
    let b7 = transpose_stage_b_hi(a5, a7);

    [
        transpose_stage_c_lo(b0, b4),
        transpose_stage_c_hi(b0, b4),
        transpose_stage_c_lo(b1, b5),
        transpose_stage_c_hi(b1, b5),
        transpose_stage_c_lo(b2, b6),
        transpose_stage_c_hi(b2, b6),
        transpose_stage_c_lo(b3, b7),
        transpose_stage_c_hi(b3, b7),
    ]
}

/// Inverse of [`transpose_chunk`].
#[inline]
fn untranspose_chunk(planes: &[v128; 8], dst: &mut [u8], cols: usize, chunk: usize) {
    let y = *planes;
    let b0 = transpose_stage_c_lo(y[0], y[1]);
    let b4 = transpose_stage_c_hi(y[0], y[1]);
    let b1 = transpose_stage_c_lo(y[2], y[3]);
    let b5 = transpose_stage_c_hi(y[2], y[3]);
    let b2 = transpose_stage_c_lo(y[4], y[5]);
    let b6 = transpose_stage_c_hi(y[4], y[5]);
    let b3 = transpose_stage_c_lo(y[6], y[7]);
    let b7 = transpose_stage_c_hi(y[6], y[7]);

    let a0 = untranspose_stage_b_lo(b0, b1);
    let a2 = untranspose_stage_b_hi(b0, b1);
    let a1 = untranspose_stage_b_lo(b2, b3);
    let a3 = untranspose_stage_b_hi(b2, b3);
    let a4 = untranspose_stage_b_lo(b4, b5);
    let a6 = untranspose_stage_b_hi(b4, b5);
    let a5 = untranspose_stage_b_lo(b6, b7);
    let a7 = untranspose_stage_b_hi(b6, b7);

    let v0 = transpose_u64x2(untranspose_stage_a::<false>(a0, a1));
    let v1 = transpose_u64x2(untranspose_stage_a::<true>(a0, a1));
    let v2 = transpose_u64x2(untranspose_stage_a::<false>(a2, a3));
    let v3 = transpose_u64x2(untranspose_stage_a::<true>(a2, a3));
    let v4 = transpose_u64x2(untranspose_stage_a::<false>(a4, a5));
    let v5 = transpose_u64x2(untranspose_stage_a::<true>(a4, a5));
    let v6 = transpose_u64x2(untranspose_stage_a::<false>(a6, a7));
    let v7 = transpose_u64x2(untranspose_stage_a::<true>(a6, a7));

    let base = chunk * 32;
    let row0 = base;
    let row1 = cols + base;
    let row2 = 2 * cols + base;
    let row3 = 3 * cols + base;
    unsafe {
        store_v128(dst.as_mut_ptr(), row0, v0);
        store_v128(dst.as_mut_ptr(), row0 + 16, v1);
        store_v128(dst.as_mut_ptr(), row1, v2);
        store_v128(dst.as_mut_ptr(), row1 + 16, v3);
        store_v128(dst.as_mut_ptr(), row2, v4);
        store_v128(dst.as_mut_ptr(), row2 + 16, v5);
        store_v128(dst.as_mut_ptr(), row3, v6);
        store_v128(dst.as_mut_ptr(), row3 + 16, v7);
    }
}

/// Transpose two rows (the rate) of one 32-column chunk into one `u64` per plane.
///
/// The returned word carries row 0 in bits 0..31 and row 1 in bits 32..63,
/// matching the low 64 bits of the v128 plane.
#[inline]
fn transpose_rate_chunk(src: &[u8], cols: usize, chunk: usize) -> [u64; 8] {
    let base = chunk * 32;
    let v0 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), base)) };
    let v1 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), base + 16)) };
    let v2 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), cols + base)) };
    let v3 = unsafe { transpose_u64x2(load_v128(src.as_ptr(), cols + base + 16)) };

    let a0 = transpose_stage_a::<true>(v0, v1);
    let a1 = transpose_stage_a::<false>(v0, v1);
    let a2 = transpose_stage_a::<true>(v2, v3);
    let a3 = transpose_stage_a::<false>(v2, v3);

    let b0 = transpose_stage_b_lo(a0, a2);
    let b1 = transpose_stage_b_hi(a0, a2);
    let b2 = transpose_stage_b_lo(a1, a3);
    let b3 = transpose_stage_b_hi(a1, a3);

    [
        u64x2_extract_lane::<0>(b0),
        u64x2_extract_lane::<1>(b0),
        u64x2_extract_lane::<0>(b1),
        u64x2_extract_lane::<1>(b1),
        u64x2_extract_lane::<0>(b2),
        u64x2_extract_lane::<1>(b2),
        u64x2_extract_lane::<0>(b3),
        u64x2_extract_lane::<1>(b3),
    ]
}

/// Inverse of [`transpose_rate_chunk`].
#[inline]
fn untranspose_rate_chunk(words: &[u64; 8], dst: &mut [u8], cols: usize, chunk: usize) {
    let b0 = u64x2(words[0], words[1]);
    let b1 = u64x2(words[2], words[3]);
    let b2 = u64x2(words[4], words[5]);
    let b3 = u64x2(words[6], words[7]);

    let a0 = untranspose_stage_b_lo(b0, b1);
    let a2 = untranspose_stage_b_hi(b0, b1);
    let a1 = untranspose_stage_b_lo(b2, b3);
    let a3 = untranspose_stage_b_hi(b2, b3);

    let v0 = transpose_u64x2(untranspose_stage_a::<false>(a0, a1));
    let v1 = transpose_u64x2(untranspose_stage_a::<true>(a0, a1));
    let v2 = transpose_u64x2(untranspose_stage_a::<false>(a2, a3));
    let v3 = transpose_u64x2(untranspose_stage_a::<true>(a2, a3));

    let base = chunk * 32;
    unsafe {
        store_v128(dst.as_mut_ptr(), base, v0);
        store_v128(dst.as_mut_ptr(), base + 16, v1);
        store_v128(dst.as_mut_ptr(), cols + base, v2);
        store_v128(dst.as_mut_ptr(), cols + base + 16, v3);
    }
}

/// State kept in bitplanes across calls, for whole-message sponge and duplex use.
pub struct PlaneState {
    planes: [[v128; 8]; MAX_CHUNKS],
}

impl PlaneState {
    pub fn zero() -> Self {
        Self {
            planes: [[zero(); 8]; MAX_CHUNKS],
        }
    }

    pub fn from_bytes(cols: usize, state: &[u8]) -> Self {
        let mut out = Self::zero();
        out.load_bytes(cols, state);
        out
    }

    pub fn load_bytes(&mut self, cols: usize, state: &[u8]) {
        debug_assert_eq!(state.len(), 4 * cols);
        let chunks = cols / 32;
        for chunk in 0..chunks {
            self.planes[chunk] = transpose_chunk(state, cols, chunk);
        }
    }

    pub fn store_bytes(&self, cols: usize, state: &mut [u8]) {
        debug_assert_eq!(state.len(), 4 * cols);
        let chunks = cols / 32;
        for chunk in 0..chunks {
            untranspose_chunk(&self.planes[chunk], state, cols, chunk);
        }
    }

    pub fn permute(&mut self, cols: usize, rounds: usize) {
        match cols {
            32 => permute_in_place::<1>(&mut self.planes, cols, rounds),
            64 => permute_in_place::<2>(&mut self.planes, cols, rounds),
            128 => permute_in_place::<4>(&mut self.planes, cols, rounds),
            _ => panic!("the plane permutation supports cols = 32, 64 or 128"),
        }
    }

    /// Volatile-wipe every plane held by this state.
    pub fn wipe(&mut self) {
        wipe_planes(&mut self.planes);
    }

    /// XOR a full rate block (row 0 then row 1) into the state planes.
    pub fn xor_rate(&mut self, cols: usize, block: &[u8]) {
        debug_assert_eq!(block.len(), 2 * cols);
        let chunks = cols / 32;
        for chunk in 0..chunks {
            let mut words = transpose_rate_chunk(block, cols, chunk);
            for i in 0..8 {
                let plane = self.planes[chunk][i];
                let lane = u64x2_extract_lane::<0>(plane) ^ words[i];
                self.planes[chunk][i] = i64x2_replace_lane::<0>(plane, lane as i64);
            }
            for word in words.iter_mut() {
                wipe_u64(word);
            }
        }
    }

    /// Replace the rate lanes (rows 0 and 1) with a full rate block.
    pub fn write_rate(&mut self, cols: usize, block: &[u8]) {
        debug_assert_eq!(block.len(), 2 * cols);
        let chunks = cols / 32;
        for chunk in 0..chunks {
            let mut words = transpose_rate_chunk(block, cols, chunk);
            for i in 0..8 {
                self.planes[chunk][i] =
                    i64x2_replace_lane::<0>(self.planes[chunk][i], words[i] as i64);
            }
            for word in words.iter_mut() {
                wipe_u64(word);
            }
        }
    }

    /// Read the rate bytes (rows 0 and 1) into a `2 * cols` row-major buffer.
    pub fn read_rate(&self, cols: usize, out: &mut [u8]) {
        debug_assert_eq!(out.len(), 2 * cols);
        let chunks = cols / 32;
        for chunk in 0..chunks {
            let mut words = [0u64; 8];
            for i in 0..8 {
                words[i] = u64x2_extract_lane::<0>(self.planes[chunk][i]);
            }
            untranspose_rate_chunk(&words, out, cols, chunk);
            for word in words.iter_mut() {
                wipe_u64(word);
            }
        }
    }
}

impl Drop for PlaneState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// AES S-box on eight SIMD bitplanes, using the Boyar-Peralta circuit.
#[inline(always)]
fn sbox_planes(q: &[v128; 8]) -> [v128; 8] {
    let x0 = q[7];
    let x1 = q[6];
    let x2 = q[5];
    let x3 = q[4];
    let x4 = q[3];
    let x5 = q[2];
    let x6 = q[1];
    let x7 = q[0];

    let y14 = xor(x3, x5);
    let y13 = xor(x0, x6);
    let y9 = xor(x0, x3);
    let y8 = xor(x0, x5);
    let t0 = xor(x1, x2);
    let y1 = xor(t0, x7);
    let y4 = xor(y1, x3);
    let y12 = xor(y13, y14);
    let y2 = xor(y1, x0);
    let y5 = xor(y1, x6);
    let y3 = xor(y5, y8);
    let t1 = xor(x4, y12);
    let y15 = xor(t1, x5);
    let y20 = xor(t1, x1);
    let y6 = xor(y15, x7);
    let y10 = xor(y15, t0);
    let y11 = xor(y20, y9);
    let y7 = xor(x7, y11);
    let y17 = xor(y10, y11);
    let y19 = xor(y10, y8);
    let y16 = xor(t0, y11);
    let y21 = xor(y13, y16);
    let y18 = xor(x0, y16);

    let t2 = and(y12, y15);
    let t3 = and(y3, y6);
    let t4 = xor(t3, t2);
    let t5 = and(y4, x7);
    let t6 = xor(t5, t2);
    let t7 = and(y13, y16);
    let t8 = and(y5, y1);
    let t9 = xor(t8, t7);
    let t10 = and(y2, y7);
    let t11 = xor(t10, t7);
    let t12 = and(y9, y11);
    let t13 = and(y14, y17);
    let t14 = xor(t13, t12);
    let t15 = and(y8, y10);
    let t16 = xor(t15, t12);
    let t17 = xor(t4, t14);
    let t18 = xor(t6, t16);
    let t19 = xor(t9, t14);
    let t20 = xor(t11, t16);
    let t21 = xor(t17, y20);
    let t22 = xor(t18, y19);
    let t23 = xor(t19, y21);
    let t24 = xor(t20, y18);

    let t25 = xor(t21, t22);
    let t26 = and(t21, t23);
    let t27 = xor(t24, t26);
    let t28 = and(t25, t27);
    let t29 = xor(t28, t22);
    let t30 = xor(t23, t24);
    let t31 = xor(t22, t26);
    let t32 = and(t31, t30);
    let t33 = xor(t32, t24);
    let t34 = xor(t23, t33);
    let t35 = xor(t27, t33);
    let t36 = and(t24, t35);
    let t37 = xor(t36, t34);
    let t38 = xor(t27, t36);
    let t39 = and(t29, t38);
    let t40 = xor(t25, t39);

    let t41 = xor(t40, t37);
    let t42 = xor(t29, t33);
    let t43 = xor(t29, t40);
    let t44 = xor(t33, t37);
    let t45 = xor(t42, t41);
    let z0 = and(t44, y15);
    let z1 = and(t37, y6);
    let z2 = and(t33, x7);
    let z3 = and(t43, y16);
    let z4 = and(t40, y1);
    let z5 = and(t29, y7);
    let z6 = and(t42, y11);
    let z7 = and(t45, y17);
    let z8 = and(t41, y10);
    let z9 = and(t44, y12);
    let z10 = and(t37, y3);
    let z11 = and(t33, y4);
    let z12 = and(t43, y13);
    let z13 = and(t40, y5);
    let z14 = and(t29, y2);
    let z15 = and(t42, y9);
    let z16 = and(t45, y14);
    let z17 = and(t41, y8);

    let t46 = xor(z15, z16);
    let t47 = xor(z10, z11);
    let t48 = xor(z5, z13);
    let t49 = xor(z9, z10);
    let t50 = xor(z2, z12);
    let t51 = xor(z2, z5);
    let t52 = xor(z7, z8);
    let t53 = xor(z0, z3);
    let t54 = xor(z6, z7);
    let t55 = xor(z16, z17);
    let t56 = xor(z12, t48);
    let t57 = xor(t50, t53);
    let t58 = xor(z4, t46);
    let t59 = xor(z3, t54);
    let t60 = xor(t46, t57);
    let t61 = xor(z14, t57);
    let t62 = xor(t52, t58);
    let t63 = xor(t49, t58);
    let t64 = xor(z4, t59);
    let t65 = xor(t61, t62);
    let t66 = xor(z1, t63);
    let s0 = xor(t59, t63);
    let s6 = xor(t56, t62);
    let s7 = xor(t48, t60);
    let t67 = xor(t64, t65);
    let s3 = xor(t53, t66);
    let s4 = xor(t51, t66);
    let s5 = xor(t47, t65);
    let s1 = xor(t64, s3);
    let s2 = xor(t55, t67);

    [s7, s6, s5, s4, s3, s2, s1, s0]
}

/// AES MixColumns on all 32 columns at once, per SIMD plane.
///
/// Folding the `xtime` plane relations and the row rotation into the row
/// broadcast saves the separate `doubled` array and shuffles. With
/// `r1(v)` rotating vector lanes toward lower indices and
/// `x_i = a_i ^ r1(a_i)`, the output plane is
/// `r1(a_i) ^ r2(x_i) ^ (b_i ^ r1(b_i))`, and `b_i ^ r1(b_i)` is just one
/// `x_j`, or `x_j ^ x_7` for the three planes that mix in the high bit.
#[inline(always)]
fn mix_columns(planes: &mut [v128; 8]) {
    let mut a = *planes;
    let mut r1 = [zero(); 8];
    let mut x = [zero(); 8];
    let mut r2x = [zero(); 8];
    for i in 0..8 {
        r1[i] = i32x4_shuffle::<1, 2, 3, 0>(a[i], a[i]);
        x[i] = xor(a[i], r1[i]);
        r2x[i] = i32x4_shuffle::<2, 3, 0, 1>(x[i], x[i]);
    }
    let x7 = x[7];
    planes[0] = xor(xor(r1[0], r2x[0]), x7);
    planes[1] = xor(xor(r1[1], r2x[1]), xor(x[0], x7));
    planes[2] = xor(xor(r1[2], r2x[2]), x[1]);
    planes[3] = xor(xor(r1[3], r2x[3]), xor(x[2], x7));
    planes[4] = xor(xor(r1[4], r2x[4]), xor(x[3], x7));
    planes[5] = xor(xor(r1[5], r2x[5]), x[4]);
    planes[6] = xor(xor(r1[6], r2x[6]), x[5]);
    planes[7] = xor(xor(r1[7], r2x[7]), x[6]);
    wipe_v128(&mut r1);
    wipe_v128(&mut x);
    wipe_v128(&mut r2x);
    wipe_v128(&mut a);
}

/// ShiftRows on one 32-column chunk: rotate lanes 1, 2 and 3 by 1, 2 and 3 bits.
///
/// Doing the rotations in two stages (odd lanes by 1, then lanes 2 and 3 by 2)
/// halves the shift/blend sequence compared with rotating every lane three
/// times and selecting.
#[inline(always)]
fn shift_rows_single(planes: &mut [v128; 8]) {
    for p in planes.iter_mut() {
        let v = *p;
        let r1 = xor(u32x4_shr(v, 1), u32x4_shl(v, 31));
        let v = i32x4_shuffle::<0, 5, 2, 7>(v, r1);
        let r2 = xor(u32x4_shr(v, 2), u32x4_shl(v, 30));
        *p = i32x4_shuffle::<0, 1, 6, 7>(v, r2);
    }
}

/// ShiftRows for one plane across every chunk of the wider profiles.
///
/// Rotating every chunk by `BITS` with the bits of the next chunk shifted in
/// is the cross-chunk form of `rotate_right`. Blend only the row lanes whose
/// ShiftRows offset includes this stage. Both stages stay in locals so each
/// plane is loaded and stored once.
#[inline(always)]
fn shift_plane<const CHUNKS: usize>(
    planes: &mut [[v128; 8]; MAX_CHUNKS],
    p: usize,
) {
    let mut v = [zero(); CHUNKS];
    for c in 0..CHUNKS {
        v[c] = planes[c][p];
    }
    let mut rotated = [zero(); CHUNKS];
    for c in 0..CHUNKS {
        rotated[c] = xor(u32x4_shr(v[c], 1), u32x4_shl(v[(c + 1) % CHUNKS], 31));
    }
    for c in 0..CHUNKS {
        v[c] = i32x4_shuffle::<0, 5, 2, 7>(v[c], rotated[c]);
    }
    for c in 0..CHUNKS {
        rotated[c] = xor(u32x4_shr(v[c], 2), u32x4_shl(v[(c + 1) % CHUNKS], 30));
    }
    for c in 0..CHUNKS {
        planes[c][p] = i32x4_shuffle::<0, 1, 6, 7>(v[c], rotated[c]);
    }
    wipe_v128(&mut v[..CHUNKS]);
    wipe_v128(&mut rotated[..CHUNKS]);
}

#[inline(always)]
fn shift_rows_wide<const CHUNKS: usize>(planes: &mut [[v128; 8]; MAX_CHUNKS]) {
    shift_plane::<CHUNKS>(planes, 0);
    shift_plane::<CHUNKS>(planes, 1);
    shift_plane::<CHUNKS>(planes, 2);
    shift_plane::<CHUNKS>(planes, 3);
    shift_plane::<CHUNKS>(planes, 4);
    shift_plane::<CHUNKS>(planes, 5);
    shift_plane::<CHUNKS>(planes, 6);
    shift_plane::<CHUNKS>(planes, 7);
}

#[repr(C, align(16))]
struct RoundPlanes([[v128; 8]; MAX_CHUNKS]);

/// Transpose the 4x4 matrix of `u32` lanes for every plane.
///
/// Converts between the chunk layout (`[chunk][plane]`, lanes = rows) and the
/// row layout (`[row][plane]`, lanes = 32-column chunks). The transpose is an
/// involution.
#[inline(always)]
fn transpose_4x4_planes(src: &[[v128; 8]; 4]) -> [[v128; 8]; 4] {
    let mut out = [[zero(); 8]; 4];
    for p in 0..8 {
        let a = src[0][p];
        let b = src[1][p];
        let c = src[2][p];
        let d = src[3][p];
        let t0 = i32x4_shuffle::<0, 4, 1, 5>(a, b);
        let t1 = i32x4_shuffle::<2, 6, 3, 7>(a, b);
        let t2 = i32x4_shuffle::<0, 4, 1, 5>(c, d);
        let t3 = i32x4_shuffle::<2, 6, 3, 7>(c, d);
        out[0][p] = i32x4_shuffle::<0, 1, 4, 5>(t0, t2);
        out[1][p] = i32x4_shuffle::<2, 3, 6, 7>(t0, t2);
        out[2][p] = i32x4_shuffle::<0, 1, 4, 5>(t1, t3);
        out[3][p] = i32x4_shuffle::<2, 3, 6, 7>(t1, t3);
    }
    out
}

/// Round constants in the row layout for `cols = 128`.
#[repr(C, align(16))]
struct RowPlanes([[v128; 8]; 4]);

fn build_round_planes(cols: usize, rounds: usize) -> Vec<RoundPlanes> {
    let chunks = cols / 32;
    let rcs = round_constants(rounds, cols);
    let mut out = Vec::with_capacity(rounds);
    for (round, rc) in rcs.into_iter().enumerate() {
        let mut packed = [[zero(); 8]; MAX_CHUNKS];
        for chunk in 0..chunks {
            let mut p = transpose_chunk(&rc, cols, chunk);
            if round > 0 {
                for i in 0..8 {
                    if SBOX_XOR_MASK[i] {
                        p[i] = not(p[i]);
                    }
                }
            }
            packed[chunk] = p;
        }
        out.push(RoundPlanes(packed));
    }
    out
}

fn round_planes(cols: usize, rounds: usize) -> &'static [RoundPlanes] {
    static P256: OnceLock<Vec<RoundPlanes>> = OnceLock::new();
    static P256H: OnceLock<Vec<RoundPlanes>> = OnceLock::new();
    static P512: OnceLock<Vec<RoundPlanes>> = OnceLock::new();
    static P1024: OnceLock<Vec<RoundPlanes>> = OnceLock::new();
    match (cols, rounds) {
        (32, 24) => P256.get_or_init(|| build_round_planes(32, 24)),
        (32, 48) => P256H.get_or_init(|| build_round_planes(32, 48)),
        (64, 48) => P512.get_or_init(|| build_round_planes(64, 48)),
        (128, 96) => P1024.get_or_init(|| build_round_planes(128, 96)),
        _ => {
            static CACHE: OnceLock<Mutex<HashMap<(usize, usize), &'static [RoundPlanes]>>> =
                OnceLock::new();
            let mut map = CACHE
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .expect("wasm round-constant cache poisoned");
            if let Some(v) = map.get(&(cols, rounds)) {
                return v;
            }
            let leaked: &'static [RoundPlanes] =
                Box::leak(build_round_planes(cols, rounds).into_boxed_slice());
            map.insert((cols, rounds), leaked);
            leaked
        }
    }
}

fn row_planes_128(rounds: usize) -> &'static [RowPlanes] {
    fn build(rounds: usize) -> Vec<RowPlanes> {
        build_round_planes(128, rounds)
            .into_iter()
            .map(|rc| RowPlanes(transpose_4x4_planes(&rc.0)))
            .collect()
    }
    static P96: OnceLock<Vec<RowPlanes>> = OnceLock::new();
    if rounds == 96 {
        return P96.get_or_init(|| build(96));
    }
    static CACHE: OnceLock<Mutex<HashMap<usize, &'static [RowPlanes]>>> = OnceLock::new();
    let mut map = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("wasm row round-constant cache poisoned");
    if let Some(v) = map.get(&rounds) {
        return v;
    }
    let leaked: &'static [RowPlanes] = Box::leak(build(rounds).into_boxed_slice());
    map.insert(rounds, leaked);
    leaked
}

#[inline(always)]
fn rot_row<const R: u32>(v: v128) -> v128 {
    if R == 0 {
        v
    } else {
        let lo = u32x4_shr(v, R);
        let hi = u32x4_shl(v, 32 - R);
        let carry = i32x4_shuffle::<1, 2, 3, 0>(hi, hi);
        v128_or(lo, carry)
    }
}

#[inline(always)]
fn sbox_shift_row<const ROW: usize>(
    planes: &mut [[v128; 8]; 4],
    rc: &[[v128; 8]; 4],
) {
    let mut p = planes[ROW];
    for i in 0..8 {
        p[i] = xor(p[i], rc[ROW][i]);
    }
    let mut s = sbox_planes(&p);
    for i in 0..8 {
        planes[ROW][i] = if ROW == 0 {
            s[i]
        } else if ROW == 1 {
            rot_row::<1>(s[i])
        } else if ROW == 2 {
            rot_row::<2>(s[i])
        } else {
            rot_row::<3>(s[i])
        };
    }
    wipe_plane(&mut p);
    wipe_plane(&mut s);
}

#[inline(always)]
fn mix_plane_step<const I: usize>(
    a: [v128; 4],
    xprev: [v128; 4],
    x7: [v128; 4],
) -> ([v128; 4], [v128; 4]) {
    let xcur = [
        xor(a[0], a[1]),
        xor(a[1], a[2]),
        xor(a[2], a[3]),
        xor(a[3], a[0]),
    ];
    let mut out = [zero(); 4];
    for r in 0..4 {
        let base = xor(a[(r + 1) & 3], xcur[(r + 2) & 3]);
        out[r] = if I == 0 {
            xor(base, x7[r])
        } else if I == 1 || I == 3 || I == 4 {
            xor(xor(base, xprev[r]), x7[r])
        } else {
            xor(base, xprev[r])
        };
    }
    (out, xcur)
}

#[inline(always)]
fn mix_rows128(planes: &mut [[v128; 8]; 4]) {
    let mut a = [planes[0][7], planes[1][7], planes[2][7], planes[3][7]];
    let mut x7 = [
        xor(a[0], a[1]),
        xor(a[1], a[2]),
        xor(a[2], a[3]),
        xor(a[3], a[0]),
    ];
    let mut xprev = [zero(); 4];
    macro_rules! step {
        ($i:literal) => {{
            let mut a = [planes[0][$i], planes[1][$i], planes[2][$i], planes[3][$i]];
            let (mut out, mut xcur) = mix_plane_step::<$i>(a, xprev, x7);
            planes[0][$i] = out[0];
            planes[1][$i] = out[1];
            planes[2][$i] = out[2];
            planes[3][$i] = out[3];
            xprev = xcur;
            wipe_v128(&mut a);
            wipe_v128(&mut out);
            wipe_v128(&mut xcur);
        }};
    }
    step!(0);
    step!(1);
    step!(2);
    step!(3);
    step!(4);
    step!(5);
    step!(6);
    let mut a7 = [planes[0][7], planes[1][7], planes[2][7], planes[3][7]];
    let (mut out, _) = mix_plane_step::<7>(a7, xprev, x7);
    planes[0][7] = out[0];
    planes[1][7] = out[1];
    planes[2][7] = out[2];
    planes[3][7] = out[3];
    wipe_v128(&mut a);
    wipe_v128(&mut a7);
    wipe_v128(&mut out);
    wipe_v128(&mut x7);
    wipe_v128(&mut xprev);
}

#[inline(always)]
fn permute_rows128(planes: &mut [[v128; 8]; 4], rounds: usize) {
    for rc in row_planes_128(rounds) {
        sbox_shift_row::<0>(planes, &rc.0);
        sbox_shift_row::<1>(planes, &rc.0);
        sbox_shift_row::<2>(planes, &rc.0);
        sbox_shift_row::<3>(planes, &rc.0);
        mix_rows128(planes);
    }
    if rounds > 0 {
        for row in 0..4 {
            for i in 0..8 {
                if SBOX_XOR_MASK[i] {
                    planes[row][i] = not(planes[row][i]);
                }
            }
        }
    }
}

/// Convert two chunk-layout planes to row-pair layout for `cols = 64`.
///
/// Pair 0 holds rows 0 and 1 in its two `u64` lanes, pair 1 holds rows 2 and 3.
#[inline(always)]
fn chunks_to_pairs512(src: &[[v128; 8]; MAX_CHUNKS]) -> [[v128; 8]; 2] {
    let mut out = [[zero(); 8]; 2];
    for p in 0..8 {
        let v0 = src[0][p];
        let v1 = src[1][p];
        out[0][p] = i32x4_shuffle::<0, 4, 1, 5>(v0, v1);
        out[1][p] = i32x4_shuffle::<2, 6, 3, 7>(v0, v1);
    }
    out
}

#[inline(always)]
fn pairs512_to_chunks(src: &[[v128; 8]; 2]) -> [[v128; 8]; MAX_CHUNKS] {
    let mut out = [[zero(); 8]; MAX_CHUNKS];
    for p in 0..8 {
        let a = src[0][p];
        let b = src[1][p];
        out[0][p] = i32x4_shuffle::<0, 2, 4, 6>(a, b);
        out[1][p] = i32x4_shuffle::<1, 3, 5, 7>(a, b);
    }
    out
}

#[inline(always)]
fn rot_rows64(v: v128, amount: u32) -> v128 {
    v128_or(u64x2_shr(v, amount), u64x2_shl(v, 64 - amount))
}

#[inline(always)]
fn shift_pair0(v: v128) -> v128 {
    let rot = rot_rows64(v, 1);
    i32x4_shuffle::<0, 1, 6, 7>(v, rot)
}

#[inline(always)]
fn shift_pair1(v: v128) -> v128 {
    let rot = rot_rows64(v, 1);
    let w = i32x4_shuffle::<0, 1, 6, 7>(v, rot);
    rot_rows64(w, 2)
}

#[inline(always)]
fn sbox_shift_pair<const PAIR: usize>(
    planes: &mut [[v128; 8]; 2],
    rc: &[[v128; 8]; 2],
) {
    let mut p = planes[PAIR];
    for i in 0..8 {
        p[i] = xor(p[i], rc[PAIR][i]);
    }
    let mut s = sbox_planes(&p);
    for i in 0..8 {
        planes[PAIR][i] = if PAIR == 0 {
            shift_pair0(s[i])
        } else {
            shift_pair1(s[i])
        };
    }
    wipe_plane(&mut p);
    wipe_plane(&mut s);
}

#[inline(always)]
fn rot_rows_pair(v0: v128, v1: v128) -> [v128; 2] {
    [
        i32x4_shuffle::<2, 3, 4, 5>(v0, v1),
        i32x4_shuffle::<2, 3, 4, 5>(v1, v0),
    ]
}

#[inline(always)]
fn mix_plane_step512<const I: usize>(
    a: [v128; 2],
    xprev: [v128; 2],
    x7: [v128; 2],
) -> ([v128; 2], [v128; 2]) {
    let r1 = rot_rows_pair(a[0], a[1]);
    let x = [xor(a[0], r1[0]), xor(a[1], r1[1])];
    let extra0 = if I == 0 {
        x7[0]
    } else if I == 1 || I == 3 || I == 4 {
        xor(xprev[0], x7[0])
    } else {
        xprev[0]
    };
    let extra1 = if I == 0 {
        x7[1]
    } else if I == 1 || I == 3 || I == 4 {
        xor(xprev[1], x7[1])
    } else {
        xprev[1]
    };
    let out = [
        xor(xor(r1[0], x[1]), extra0),
        xor(xor(r1[1], x[0]), extra1),
    ];
    (out, x)
}

#[inline(always)]
fn mix_pairs512(planes: &mut [[v128; 8]; 2]) {
    let mut a7 = [planes[0][7], planes[1][7]];
    let mut r7 = rot_rows_pair(a7[0], a7[1]);
    let mut x7 = [xor(a7[0], r7[0]), xor(a7[1], r7[1])];
    let mut xprev = [zero(); 2];
    macro_rules! step {
        ($i:literal) => {{
            let mut a = [planes[0][$i], planes[1][$i]];
            let (mut out, mut xcur) = mix_plane_step512::<$i>(a, xprev, x7);
            planes[0][$i] = out[0];
            planes[1][$i] = out[1];
            xprev = xcur;
            wipe_v128(&mut a);
            wipe_v128(&mut out);
            wipe_v128(&mut xcur);
        }};
    }
    step!(0);
    step!(1);
    step!(2);
    step!(3);
    step!(4);
    step!(5);
    step!(6);
    let mut a7_end = [planes[0][7], planes[1][7]];
    let (mut out, _) = mix_plane_step512::<7>(a7_end, xprev, x7);
    planes[0][7] = out[0];
    planes[1][7] = out[1];
    wipe_v128(&mut a7);
    wipe_v128(&mut r7);
    wipe_v128(&mut a7_end);
    wipe_v128(&mut out);
    wipe_v128(&mut x7);
    wipe_v128(&mut xprev);
}

fn pair_planes512(rounds: usize) -> &'static [[[v128; 8]; 2]] {
    fn build(rounds: usize) -> Vec<[[v128; 8]; 2]> {
        build_round_planes(64, rounds)
            .into_iter()
            .map(|rc| {
                let mut out = [[zero(); 8]; 2];
                for p in 0..8 {
                    let v0 = rc.0[0][p];
                    let v1 = rc.0[1][p];
                    out[0][p] = i32x4_shuffle::<0, 4, 1, 5>(v0, v1);
                    out[1][p] = i32x4_shuffle::<2, 6, 3, 7>(v0, v1);
                }
                out
            })
            .collect()
    }
    static P48: OnceLock<Vec<[[v128; 8]; 2]>> = OnceLock::new();
    if rounds == 48 {
        return P48.get_or_init(|| build(48));
    }
    static CACHE: OnceLock<Mutex<HashMap<usize, &'static [[[v128; 8]; 2]]>>> = OnceLock::new();
    let mut map = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("wasm pair round-constant cache poisoned");
    if let Some(v) = map.get(&rounds) {
        return v;
    }
    let leaked: &'static [[[v128; 8]; 2]] = Box::leak(build(rounds).into_boxed_slice());
    map.insert(rounds, leaked);
    leaked
}

#[inline(always)]
fn permute_pairs512(planes: &mut [[v128; 8]; 2], rounds: usize) {
    for rc in pair_planes512(rounds) {
        sbox_shift_pair::<0>(planes, rc);
        sbox_shift_pair::<1>(planes, rc);
        mix_pairs512(planes);
    }
    if rounds > 0 {
        for pair in 0..2 {
            for i in 0..8 {
                if SBOX_XOR_MASK[i] {
                    planes[pair][i] = not(planes[pair][i]);
                }
            }
        }
    }
}

fn permute_in_place<const CHUNKS: usize>(
    planes: &mut [[v128; 8]; MAX_CHUNKS],
    cols: usize,
    rounds: usize,
) {
    if CHUNKS == 4 {
        let mut rows = transpose_4x4_planes(planes);
        permute_rows128(&mut rows, rounds);
        *planes = transpose_4x4_planes(&rows);
        wipe_planes(&mut rows);
        return;
    }
    if CHUNKS == 2 {
        let mut pairs = chunks_to_pairs512(planes);
        permute_pairs512(&mut pairs, rounds);
        *planes = pairs512_to_chunks(&pairs);
        wipe_planes(&mut pairs);
        return;
    }
    for rc in round_planes(cols, rounds) {
        for chunk in 0..CHUNKS {
            let mut p = planes[chunk];
            for i in 0..8 {
                p[i] = xor(p[i], rc.0[chunk][i]);
            }
            planes[chunk] = sbox_planes(&p);
            wipe_plane(&mut p);
        }
        if CHUNKS == 1 {
            shift_rows_single(&mut planes[0]);
        } else {
            shift_rows_wide::<CHUNKS>(planes);
        }
        for chunk in 0..CHUNKS {
            mix_columns(&mut planes[chunk]);
        }
    }
    if rounds > 0 {
        for chunk in 0..CHUNKS {
            for i in 0..8 {
                if SBOX_XOR_MASK[i] {
                    planes[chunk][i] = not(planes[chunk][i]);
                }
            }
        }
    }
}

fn permute_chunks<const CHUNKS: usize>(state: &mut [u8], cols: usize, rounds: usize) {
    let mut planes = [[zero(); 8]; MAX_CHUNKS];
    for chunk in 0..CHUNKS {
        planes[chunk] = transpose_chunk(state, cols, chunk);
    }
    permute_in_place::<CHUNKS>(&mut planes, cols, rounds);
    for chunk in 0..CHUNKS {
        untranspose_chunk(&planes[chunk], state, cols, chunk);
    }
    wipe_planes(&mut planes);
}

/// Plane-resident permutation for `cols = 32`, `64` or `128`, using SIMD128.
pub fn permute_planes(state: &mut [u8], cols: usize, rounds: usize) {
    assert!(
        matches!(cols, 32 | 64 | 128),
        "the plane permutation supports cols = 32, 64 or 128"
    );
    assert_eq!(state.len(), 4 * cols, "state must be 4*cols bytes");
    match cols {
        32 => permute_chunks::<1>(state, cols, rounds),
        64 => permute_chunks::<2>(state, cols, rounds),
        _ => permute_chunks::<4>(state, cols, rounds),
    }
}
