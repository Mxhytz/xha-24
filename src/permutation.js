'use strict';

/**
 * XHA-24: the permutation π.
 *
 * State: 4 rows × `cols` columns of bytes, row-major:
 *
 *     S[r][c] = state[r * cols + c]        r ∈ {0,1,2,3},  c ∈ {0..cols-1}
 *
 * One round is the AES-shaped SPN
 *
 *     AddRoundConstant → SubBytes → ShiftRows → MixColumns
 *
 * with:
 *   - AES S-box (δ = 4, λ = 32, degree 7)
 *   - ShiftRows offsets (0, 1, 2, 3), see docs/05-implementation-notes.md
 *   - AES MixColumns matrix [2,3,1,1] (branch number 5)
 *
 * The default round count is 24. Profiles use `3 * cols / 4` rounds, which is
 * 24 at 32 columns, 48 at 64 columns and 96 at 128 columns.
 */

const { SBOX, INV_SBOX, xtime, gmul, sboxCT, invSboxCT } = require('./sbox');
const { InvalidArgumentError } = require('./errors');
const native = require('./native');

const ROUNDS = 24;

const DEFAULT_COLS = 32;

/**
 * Round constants: a full-state block of `4 * cols` bytes per round. The
 * generator is splitmix64, a published counter-based mixer: add the golden
 * gamma to a 64-bit counter, then apply two xor-shift-multiply finalisers.
 * Integer multiplication is nonlinear over GF(2), so a long schedule is not
 * confined to a 64-dimensional subspace the way the earlier 64-bit xorshift
 * stream was. The generator and its fixed constants are published here so
 * anybody can regenerate the table.
 *
 * For a fixed width, the first `rounds` blocks are a prefix of a longer
 * stream, so raising the round count does not change earlier rounds. A wider
 * state consumes more words per round, so sets for different widths are
 * distinct streams.
 */
const GOLDEN_GAMMA = 0x9e3779b97f4a7c15n;
const MASK64 = 0xffffffffffffffffn;

function splitmix64Next(state) {
  state = (state + GOLDEN_GAMMA) & MASK64;
  let z = state;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return [state, z ^ (z >> 31n)];
}

function makeRoundConstants(rounds = ROUNDS, cols = DEFAULT_COLS) {
  const blockBytes = 4 * cols;
  const words = Math.ceil(blockBytes / 8);
  let state = 0n;
  const out = [];
  for (let i = 0; i < rounds; i++) {
    const rc = new Uint8Array(blockBytes);
    for (let w = 0; w < words; w++) {
      let z;
      [state, z] = splitmix64Next(state);
      for (let j = 0; j < 8 && w * 8 + j < blockBytes; j++) {
        rc[w * 8 + j] = Number((z >> BigInt(8 * j)) & 0xffn);
      }
    }
    out.push(rc);
  }
  return out;
}

const ROUND_CONSTANTS = makeRoundConstants();

/**
 * Round-constant tables for non-default widths and round counts. The cache key
 * includes the width, because a wider state consumes more constant bytes per
 * round.
 */
const RC_CACHE = new Map();

function checkRounds(rounds) {
  if (!Number.isInteger(rounds) || rounds < 1) {
    throw new InvalidArgumentError('rounds must be a positive integer');
  }
}

function roundConstantsFor(rounds, cols = DEFAULT_COLS) {
  checkRounds(rounds);
  if (rounds === ROUNDS && cols === DEFAULT_COLS) return ROUND_CONSTANTS;
  const key = `${cols}:${rounds}`;
  let table = RC_CACHE.get(key);
  if (!table) {
    table = makeRoundConstants(rounds, cols);
    RC_CACHE.set(key, table);
  }
  return table;
}

/**
 * Scratch for row rotation. Max shift is 3 bytes.
 * Module-level because the permutation is synchronous and single-threaded.
 */
const ROW_SCRATCH = new Uint8Array(4);

/** Row r is rotated left by r columns. Offsets are small and non-decomposing. */
function shiftRows(state, cols) {
  try {
    for (let r = 1; r < 4; r++) {
      const base = r * cols;
      for (let k = 0; k < r; k++) ROW_SCRATCH[k] = state[base + k];
      for (let c = 0; c < cols - r; c++) state[base + c] = state[base + c + r];
      for (let k = 0; k < r; k++) state[base + cols - r + k] = ROW_SCRATCH[k];
    }
  } finally {
    ROW_SCRATCH.fill(0);
  }
}

function invShiftRows(state, cols) {
  try {
    for (let r = 1; r < 4; r++) {
      const base = r * cols;
      for (let k = 0; k < r; k++) ROW_SCRATCH[k] = state[base + cols - r + k];
      for (let c = cols - 1; c >= r; c--) state[base + c] = state[base + c - r];
      for (let k = 0; k < r; k++) state[base + k] = ROW_SCRATCH[k];
    }
  } finally {
    ROW_SCRATCH.fill(0);
  }
}

/** AES MixColumns, applied to every column. */
function mixColumns(state, cols) {
  for (let c = 0; c < cols; c++) {
    const i0 = c;
    const i1 = cols + c;
    const i2 = 2 * cols + c;
    const i3 = 3 * cols + c;
    const a0 = state[i0];
    const a1 = state[i1];
    const a2 = state[i2];
    const a3 = state[i3];
    const b0 = xtime(a0);
    const b1 = xtime(a1);
    const b2 = xtime(a2);
    const b3 = xtime(a3);
    state[i0] = b0 ^ (b1 ^ a1) ^ a2 ^ a3;
    state[i1] = a0 ^ b1 ^ (b2 ^ a2) ^ a3;
    state[i2] = a0 ^ a1 ^ b2 ^ (b3 ^ a3);
    state[i3] = (b0 ^ a0) ^ a1 ^ a2 ^ b3;
  }
}

function invMixColumns(state, cols) {
  for (let c = 0; c < cols; c++) {
    const i0 = c;
    const i1 = cols + c;
    const i2 = 2 * cols + c;
    const i3 = 3 * cols + c;
    const a0 = state[i0];
    const a1 = state[i1];
    const a2 = state[i2];
    const a3 = state[i3];
    state[i0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
    state[i1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
    state[i2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
    state[i3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
  }
}

/**
 * Add the round constant: a full-state block. Every byte of the state sees
 * constant material each round.
 */
function addRoundConstant(state, r) {
  if (r.length !== state.length) {
    throw new InvalidArgumentError(`round constant must be ${state.length} bytes`);
  }
  for (let i = 0; i < state.length; i++) state[i] ^= r[i];
}

/**
 * Apply one round in place.
 * @param {Uint8Array} state 4 * cols bytes
 * @param {number} cols 32, 64 or 128
 * @param {number} round 0 .. rounds-1
 * @param {Uint8Array[]} rc round-constant table
 */
function applyRound(state, cols, round, rc = ROUND_CONSTANTS) {
  addRoundConstant(state, rc[round]);
  for (let i = 0; i < state.length; i++) state[i] = SBOX[state[i]];
  shiftRows(state, cols);
  mixColumns(state, cols);
  return state;
}

// ---------------------------------------------------------------------------
// Fast table path
// ---------------------------------------------------------------------------
//
// T-tables fold SubBytes, ShiftRows and MixColumns into four byte-indexed
// tables over packed 32-bit column words (row0 | row1<<8 | row2<<16 |
// row3<<24). It is a table path: the public API only selects it for public
// input or when the caller opts in. The bitsliced path below is table-free.

const T0 = new Int32Array(256);
const T1 = new Int32Array(256);
const T2 = new Int32Array(256);
const T3 = new Int32Array(256);
for (let x = 0; x < 256; x++) {
  const s = SBOX[x];
  const s2 = xtime(s);
  const s3 = s2 ^ s;
  T0[x] = s2 | (s << 8) | (s << 16) | (s3 << 24);
  T1[x] = s3 | (s2 << 8) | (s << 16) | (s << 24);
  T2[x] = s | (s3 << 8) | (s2 << 16) | (s << 24);
  T3[x] = s | (s << 8) | (s3 << 16) | (s2 << 24);
}

/** Scratch for the packed column words. Synchronous, single-threaded. */
const WORD_SCRATCH_A = new Int32Array(128);
const WORD_SCRATCH_B = new Int32Array(128);
const RC_WORD_CACHE = new Map();

function rcWordsFor(cols, rounds) {
  const key = `${cols}:${rounds}`;
  let table = RC_WORD_CACHE.get(key);
  if (table) return table;
  const rc = roundConstantsFor(rounds, cols);
  table = new Array(rounds);
  for (let r = 0; r < rounds; r++) {
    const rb = rc[r];
    const words = new Int32Array(cols);
    for (let c = 0; c < cols; c++) {
      words[c] =
        rb[c] |
        (rb[cols + c] << 8) |
        (rb[2 * cols + c] << 16) |
        (rb[3 * cols + c] << 24);
    }
    table[r] = words;
  }
  RC_WORD_CACHE.set(key, table);
  return table;
}

function canUseTablePath(cols) {
  return Number.isInteger(cols) && cols >= 4 && cols <= 128 && (cols & (cols - 1)) === 0;
}

function permuteTable(state, cols, rounds) {
  const rcWords = rcWordsFor(cols, rounds);
  const t0 = T0;
  const t1 = T1;
  const t2 = T2;
  const t3 = T3;
  const cur = WORD_SCRATCH_A;
  const nxt = WORD_SCRATCH_B;
  try {
    for (let c = 0; c < cols; c++) {
      cur[c] =
        state[c] |
        (state[cols + c] << 8) |
        (state[2 * cols + c] << 16) |
        (state[3 * cols + c] << 24);
    }
    const mask = cols - 1;
    let a = cur;
    let b = nxt;
    for (let r = 0; r < rounds; r++) {
      const k = rcWords[r];
      let w0 = a[0] ^ k[0];
      let w1 = a[1 & mask] ^ k[1 & mask];
      let w2 = a[2 & mask] ^ k[2 & mask];
      let w3 = a[3 & mask] ^ k[3 & mask];
      for (let c = 0; c < cols; c++) {
        b[c] =
          t0[w0 & 0xff] ^
          t1[(w1 >>> 8) & 0xff] ^
          t2[(w2 >>> 16) & 0xff] ^
          t3[w3 >>> 24];
        const j = (c + 4) & mask;
        w0 = w1;
        w1 = w2;
        w2 = w3;
        w3 = a[j] ^ k[j];
      }
      const t = a;
      a = b;
      b = t;
    }
    for (let c = 0; c < cols; c++) {
      const w = a[c];
      state[c] = w & 0xff;
      state[cols + c] = (w >>> 8) & 0xff;
      state[2 * cols + c] = (w >>> 16) & 0xff;
      state[3 * cols + c] = (w >>> 24) & 0xff;
    }
    return state;
  } finally {
    WORD_SCRATCH_A.fill(0, 0, cols);
    WORD_SCRATCH_B.fill(0, 0, cols);
  }
}

// ---------------------------------------------------------------------------
// Bitsliced table-free path
// ---------------------------------------------------------------------------
//
// The state transposes to eight bitplanes, each an Int32Array of 32-bit words:
// four words per 32-column chunk (one per row). Across all rounds the state
// stays in planes, so the two transposes are paid once per permutation. The
// S-box is the Boyar-Peralta circuit (same gate list as rust/src/sbox_bp.rs,
// which carries the BearSSL MIT notice).

const MAX_PLANE_WORDS = 16; // cols <= 128: 4 chunks * 4 rows
const PLANE_SCRATCH = new Int32Array(8 * MAX_PLANE_WORDS);
const PLANE_SCRATCH_B = new Int32Array(8 * MAX_PLANE_WORDS);
const RC_PLANE_CACHE = new Map();

/**
 * Byte-major state <-> bitplanes via SWAR 8x8 bit-matrix transpose (Hacker's
 * Delight `transpose8`, adapted to two 32-bit words). Each group of 8 bytes
 * packs in reverse column order; the transpose then yields one byte per plane
 * with bit i = bit p of column i, with no table lookup.
 */
function bytesToPlanes(state, cols, dst, base, words) {
  const chunks = cols >>> 5;
  for (let row = 0; row < 4; row++) {
    const rowBase = row * cols;
    for (let chunk = 0; chunk < chunks; chunk++) {
      const b = rowBase + chunk * 32;
      let p0 = 0;
      let p1 = 0;
      let p2 = 0;
      let p3 = 0;
      let p4 = 0;
      let p5 = 0;
      let p6 = 0;
      let p7 = 0;
      for (let g = 0; g < 4; g++) {
        const off = b + g * 8;
        let x =
          (state[off + 7] << 24) |
          (state[off + 6] << 16) |
          (state[off + 5] << 8) |
          state[off + 4];
        let y =
          (state[off + 3] << 24) |
          (state[off + 2] << 16) |
          (state[off + 1] << 8) |
          state[off];
        let t = (x ^ (x >> 7)) & 0x00aa00aa;
        x = x ^ t ^ (t << 7);
        t = (y ^ (y >> 7)) & 0x00aa00aa;
        y = y ^ t ^ (t << 7);
        t = (x ^ (x >> 14)) & 0x0000cccc;
        x = x ^ t ^ (t << 14);
        t = (y ^ (y >> 14)) & 0x0000cccc;
        y = y ^ t ^ (t << 14);
        t = (x & 0xf0f0f0f0) | ((y >> 4) & 0x0f0f0f0f);
        y = ((x << 4) & 0xf0f0f0f0) | (y & 0x0f0f0f0f);
        x = t;
        const sh = g * 8;
        p0 |= (y & 0xff) << sh;
        p1 |= ((y >>> 8) & 0xff) << sh;
        p2 |= ((y >>> 16) & 0xff) << sh;
        p3 |= ((y >>> 24) & 0xff) << sh;
        p4 |= (x & 0xff) << sh;
        p5 |= ((x >>> 8) & 0xff) << sh;
        p6 |= ((x >>> 16) & 0xff) << sh;
        p7 |= ((x >>> 24) & 0xff) << sh;
      }
      const idx = chunk * 4 + row;
      dst[base + idx] = p0;
      dst[base + words + idx] = p1;
      dst[base + 2 * words + idx] = p2;
      dst[base + 3 * words + idx] = p3;
      dst[base + 4 * words + idx] = p4;
      dst[base + 5 * words + idx] = p5;
      dst[base + 6 * words + idx] = p6;
      dst[base + 7 * words + idx] = p7;
    }
  }
}

function planesToBytes(state, cols, src, base, words) {
  const chunks = cols >>> 5;
  for (let row = 0; row < 4; row++) {
    const rowBase = row * cols;
    for (let chunk = 0; chunk < chunks; chunk++) {
      const idx = chunk * 4 + row;
      const p0 = src[base + idx];
      const p1 = src[base + words + idx];
      const p2 = src[base + 2 * words + idx];
      const p3 = src[base + 3 * words + idx];
      const p4 = src[base + 4 * words + idx];
      const p5 = src[base + 5 * words + idx];
      const p6 = src[base + 6 * words + idx];
      const p7 = src[base + 7 * words + idx];
      const b = rowBase + chunk * 32;
      for (let g = 0; g < 4; g++) {
        const sh = g * 8;
        const b7 = (p7 >>> sh) & 0xff;
        const b6 = (p6 >>> sh) & 0xff;
        const b5 = (p5 >>> sh) & 0xff;
        const b4 = (p4 >>> sh) & 0xff;
        const b3 = (p3 >>> sh) & 0xff;
        const b2 = (p2 >>> sh) & 0xff;
        const b1 = (p1 >>> sh) & 0xff;
        const b0 = (p0 >>> sh) & 0xff;
        let x = (b7 << 24) | (b6 << 16) | (b5 << 8) | b4;
        let y = (b3 << 24) | (b2 << 16) | (b1 << 8) | b0;
        let t = (x ^ (x >> 7)) & 0x00aa00aa;
        x = x ^ t ^ (t << 7);
        t = (y ^ (y >> 7)) & 0x00aa00aa;
        y = y ^ t ^ (t << 7);
        t = (x ^ (x >> 14)) & 0x0000cccc;
        x = x ^ t ^ (t << 14);
        t = (y ^ (y >> 14)) & 0x0000cccc;
        y = y ^ t ^ (t << 14);
        t = (x & 0xf0f0f0f0) | ((y >> 4) & 0x0f0f0f0f);
        y = ((x << 4) & 0xf0f0f0f0) | (y & 0x0f0f0f0f);
        x = t;
        const off = b + g * 8;
        state[off] = y & 0xff;
        state[off + 1] = (y >>> 8) & 0xff;
        state[off + 2] = (y >>> 16) & 0xff;
        state[off + 3] = (y >>> 24) & 0xff;
        state[off + 4] = x & 0xff;
        state[off + 5] = (x >>> 8) & 0xff;
        state[off + 6] = (x >>> 16) & 0xff;
        state[off + 7] = (x >>> 24) & 0xff;
      }
    }
  }
}

function rcPlanesFor(cols, rounds) {
  const key = `${cols}:${rounds}`;
  let table = RC_PLANE_CACHE.get(key);
  if (table) return table;
  const chunks = cols >>> 5;
  const words = chunks * 4;
  const rc = roundConstantsFor(rounds, cols);
  const stride = 8 * words;
  table = new Int32Array(rounds * stride);
  for (let r = 0; r < rounds; r++) {
    bytesToPlanes(rc[r], cols, table, r * stride, words);
  }
  RC_PLANE_CACHE.set(key, table);
  return table;
}

/** Boyar-Peralta S-box on planes, with this round's constant XORed in. */
function sboxPlanes(pl, words, rc, rcOff) {
  for (let w = 0; w < words; w++) {
    let x0 = pl[7 * words + w] ^ rc[rcOff + 7 * words + w];
    let x1 = pl[6 * words + w] ^ rc[rcOff + 6 * words + w];
    let x2 = pl[5 * words + w] ^ rc[rcOff + 5 * words + w];
    let x3 = pl[4 * words + w] ^ rc[rcOff + 4 * words + w];
    let x4 = pl[3 * words + w] ^ rc[rcOff + 3 * words + w];
    let x5 = pl[2 * words + w] ^ rc[rcOff + 2 * words + w];
    let x6 = pl[1 * words + w] ^ rc[rcOff + 1 * words + w];
    let x7 = pl[w] ^ rc[rcOff + w];

    const y14 = x3 ^ x5;
    const y13 = x0 ^ x6;
    const y9 = x0 ^ x3;
    const y8 = x0 ^ x5;
    const t0 = x1 ^ x2;
    const y1 = t0 ^ x7;
    const y4 = y1 ^ x3;
    const y12 = y13 ^ y14;
    const y2 = y1 ^ x0;
    const y5 = y1 ^ x6;
    const y3 = y5 ^ y8;
    const t1 = x4 ^ y12;
    const y15 = t1 ^ x5;
    const y20 = t1 ^ x1;
    const y6 = y15 ^ x7;
    const y10 = y15 ^ t0;
    const y11 = y20 ^ y9;
    const y7 = x7 ^ y11;
    const y17 = y10 ^ y11;
    const y19 = y10 ^ y8;
    const y16 = t0 ^ y11;
    const y21 = y13 ^ y16;
    const y18 = x0 ^ y16;

    const t2 = y12 & y15;
    const t3 = y3 & y6;
    const t4 = t3 ^ t2;
    const t5 = y4 & x7;
    const t6 = t5 ^ t2;
    const t7 = y13 & y16;
    const t8 = y5 & y1;
    const t9 = t8 ^ t7;
    const t10 = y2 & y7;
    const t11 = t10 ^ t7;
    const t12 = y9 & y11;
    const t13 = y14 & y17;
    const t14 = t13 ^ t12;
    const t15 = y8 & y10;
    const t16 = t15 ^ t12;
    const t17 = t4 ^ t14;
    const t18 = t6 ^ t16;
    const t19 = t9 ^ t14;
    const t20 = t11 ^ t16;
    const t21 = t17 ^ y20;
    const t22 = t18 ^ y19;
    const t23 = t19 ^ y21;
    const t24 = t20 ^ y18;

    const t25 = t21 ^ t22;
    const t26 = t21 & t23;
    const t27 = t24 ^ t26;
    const t28 = t25 & t27;
    const t29 = t28 ^ t22;
    const t30 = t23 ^ t24;
    const t31 = t22 ^ t26;
    const t32 = t31 & t30;
    const t33 = t32 ^ t24;
    const t34 = t23 ^ t33;
    const t35 = t27 ^ t33;
    const t36 = t24 & t35;
    const t37 = t36 ^ t34;
    const t38 = t27 ^ t36;
    const t39 = t29 & t38;
    const t40 = t25 ^ t39;

    const t41 = t40 ^ t37;
    const t42 = t29 ^ t33;
    const t43 = t29 ^ t40;
    const t44 = t33 ^ t37;
    const t45 = t42 ^ t41;
    const z0 = t44 & y15;
    const z1 = t37 & y6;
    const z2 = t33 & x7;
    const z3 = t43 & y16;
    const z4 = t40 & y1;
    const z5 = t29 & y7;
    const z6 = t42 & y11;
    const z7 = t45 & y17;
    const z8 = t41 & y10;
    const z9 = t44 & y12;
    const z10 = t37 & y3;
    const z11 = t33 & y4;
    const z12 = t43 & y13;
    const z13 = t40 & y5;
    const z14 = t29 & y2;
    const z15 = t42 & y9;
    const z16 = t45 & y14;
    const z17 = t41 & y8;

    const t46 = z15 ^ z16;
    const t47 = z10 ^ z11;
    const t48 = z5 ^ z13;
    const t49 = z9 ^ z10;
    const t50 = z2 ^ z12;
    const t51 = z2 ^ z5;
    const t52 = z7 ^ z8;
    const t53 = z0 ^ z3;
    const t54 = z6 ^ z7;
    const t55 = z16 ^ z17;
    const t56 = z12 ^ t48;
    const t57 = t50 ^ t53;
    const t58 = z4 ^ t46;
    const t59 = z3 ^ t54;
    const t60 = t46 ^ t57;
    const t61 = z14 ^ t57;
    const t62 = t52 ^ t58;
    const t63 = t49 ^ t58;
    const t64 = z4 ^ t59;
    const t65 = t61 ^ t62;
    const t66 = z1 ^ t63;
    const s0 = t59 ^ t63;
    const s6 = t56 ^ ~t62;
    const s7 = t48 ^ ~t60;
    const t67 = t64 ^ t65;
    const s3 = t53 ^ t66;
    const s4 = t51 ^ t66;
    const s5 = t47 ^ t65;
    const s1 = t64 ^ ~s3;
    const s2 = t55 ^ ~t67;

    pl[7 * words + w] = s0;
    pl[6 * words + w] = s1;
    pl[5 * words + w] = s2;
    pl[4 * words + w] = s3;
    pl[3 * words + w] = s4;
    pl[2 * words + w] = s5;
    pl[1 * words + w] = s6;
    pl[w] = s7;
  }
}

function shiftRowsPlanes(pl, words) {
  const chunks = words >>> 2;
  if (chunks === 1) {
    for (let p = 0; p < 8; p++) {
      const base = p << 2;
      let v = pl[base + 1];
      pl[base + 1] = (v >>> 1) | (v << 31);
      v = pl[base + 2];
      pl[base + 2] = (v >>> 2) | (v << 30);
      v = pl[base + 3];
      pl[base + 3] = (v >>> 3) | (v << 29);
    }
  } else if (chunks === 2) {
    for (let p = 0; p < 8; p++) {
      const base = p << 3;
      let a = pl[base + 1];
      let b = pl[base + 5];
      pl[base + 1] = (a >>> 1) | (b << 31);
      pl[base + 5] = (b >>> 1) | (a << 31);
      a = pl[base + 2];
      b = pl[base + 6];
      pl[base + 2] = (a >>> 2) | (b << 30);
      pl[base + 6] = (b >>> 2) | (a << 30);
      a = pl[base + 3];
      b = pl[base + 7];
      pl[base + 3] = (a >>> 3) | (b << 29);
      pl[base + 7] = (b >>> 3) | (a << 29);
    }
  } else if (chunks === 3) {
    for (let p = 0; p < 8; p++) {
      const base = p * 12;
      for (let row = 1; row < 4; row++) {
        const r = row;
        const s = 32 - r;
        const a = pl[base + row];
        const b = pl[base + 4 + row];
        const c = pl[base + 8 + row];
        pl[base + row] = (a >>> r) | (b << s);
        pl[base + 4 + row] = (b >>> r) | (c << s);
        pl[base + 8 + row] = (c >>> r) | (a << s);
      }
    }
  } else {
    // Guarded by canUseBitsliceCT: cols <= 128, so chunks === 4 here.
    for (let p = 0; p < 8; p++) {
      const base = p << 4;
      for (let row = 1; row < 4; row++) {
        const r = row;
        const s = 32 - r;
        const a = pl[base + row];
        const b = pl[base + 4 + row];
        const c = pl[base + 8 + row];
        const d = pl[base + 12 + row];
        pl[base + row] = (a >>> r) | (b << s);
        pl[base + 4 + row] = (b >>> r) | (c << s);
        pl[base + 8 + row] = (c >>> r) | (d << s);
        pl[base + 12 + row] = (d >>> r) | (a << s);
      }
    }
  }
}

// xtime maps output plane p from input plane MIX_Q[p], XORing the high plane
// MIX_HI[p] because x^8 = x^4 + x^3 + x + 1 (0x1b).

/**
 * One MixColumns pass, reading `src` and writing `dst`. The caller alternates
 * two plane buffers so no copy-back is needed between rounds. Each 32-column
 * chunk is loaded once into locals and all eight output planes are written in
 * one pass, which avoids re-reading the input planes for every output plane.
 */
function mixColumnsPlanes(src, dst, words) {
  const chunks = words >>> 2;
  for (let chunk = 0; chunk < chunks; chunk++) {
    const off = chunk * 4;
    const o0 = off;
    const o1 = words + off;
    const o2 = 2 * words + off;
    const o3 = 3 * words + off;
    const o4 = 4 * words + off;
    const o5 = 5 * words + off;
    const o6 = 6 * words + off;
    const o7 = 7 * words + off;

    const a00 = src[o0];
    const a01 = src[o0 + 1];
    const a02 = src[o0 + 2];
    const a03 = src[o0 + 3];
    const a10 = src[o1];
    const a11 = src[o1 + 1];
    const a12 = src[o1 + 2];
    const a13 = src[o1 + 3];
    const a20 = src[o2];
    const a21 = src[o2 + 1];
    const a22 = src[o2 + 2];
    const a23 = src[o2 + 3];
    const a30 = src[o3];
    const a31 = src[o3 + 1];
    const a32 = src[o3 + 2];
    const a33 = src[o3 + 3];
    const a40 = src[o4];
    const a41 = src[o4 + 1];
    const a42 = src[o4 + 2];
    const a43 = src[o4 + 3];
    const a50 = src[o5];
    const a51 = src[o5 + 1];
    const a52 = src[o5 + 2];
    const a53 = src[o5 + 3];
    const a60 = src[o6];
    const a61 = src[o6 + 1];
    const a62 = src[o6 + 2];
    const a63 = src[o6 + 3];
    const a70 = src[o7];
    const a71 = src[o7 + 1];
    const a72 = src[o7 + 2];
    const a73 = src[o7 + 3];

    // Output plane 0: b = plane 7.
    let b0 = a70;
    let b1 = a71;
    let b2 = a72;
    let b3 = a73;
    dst[o0] = b0 ^ b1 ^ a01 ^ a02 ^ a03;
    dst[o0 + 1] = a00 ^ b1 ^ b2 ^ a02 ^ a03;
    dst[o0 + 2] = a00 ^ a01 ^ b2 ^ b3 ^ a03;
    dst[o0 + 3] = b0 ^ a00 ^ a01 ^ a02 ^ b3;

    // Output plane 1: b = plane 0 ^ plane 7.
    b0 = a00 ^ a70;
    b1 = a01 ^ a71;
    b2 = a02 ^ a72;
    b3 = a03 ^ a73;
    dst[o1] = b0 ^ b1 ^ a11 ^ a12 ^ a13;
    dst[o1 + 1] = a10 ^ b1 ^ b2 ^ a12 ^ a13;
    dst[o1 + 2] = a10 ^ a11 ^ b2 ^ b3 ^ a13;
    dst[o1 + 3] = b0 ^ a10 ^ a11 ^ a12 ^ b3;

    // Output plane 2: b = plane 1.
    b0 = a10;
    b1 = a11;
    b2 = a12;
    b3 = a13;
    dst[o2] = b0 ^ b1 ^ a21 ^ a22 ^ a23;
    dst[o2 + 1] = a20 ^ b1 ^ b2 ^ a22 ^ a23;
    dst[o2 + 2] = a20 ^ a21 ^ b2 ^ b3 ^ a23;
    dst[o2 + 3] = b0 ^ a20 ^ a21 ^ a22 ^ b3;

    // Output plane 3: b = plane 2 ^ plane 7.
    b0 = a20 ^ a70;
    b1 = a21 ^ a71;
    b2 = a22 ^ a72;
    b3 = a23 ^ a73;
    dst[o3] = b0 ^ b1 ^ a31 ^ a32 ^ a33;
    dst[o3 + 1] = a30 ^ b1 ^ b2 ^ a32 ^ a33;
    dst[o3 + 2] = a30 ^ a31 ^ b2 ^ b3 ^ a33;
    dst[o3 + 3] = b0 ^ a30 ^ a31 ^ a32 ^ b3;

    // Output plane 4: b = plane 3 ^ plane 7.
    b0 = a30 ^ a70;
    b1 = a31 ^ a71;
    b2 = a32 ^ a72;
    b3 = a33 ^ a73;
    dst[o4] = b0 ^ b1 ^ a41 ^ a42 ^ a43;
    dst[o4 + 1] = a40 ^ b1 ^ b2 ^ a42 ^ a43;
    dst[o4 + 2] = a40 ^ a41 ^ b2 ^ b3 ^ a43;
    dst[o4 + 3] = b0 ^ a40 ^ a41 ^ a42 ^ b3;

    // Output plane 5: b = plane 4.
    b0 = a40;
    b1 = a41;
    b2 = a42;
    b3 = a43;
    dst[o5] = b0 ^ b1 ^ a51 ^ a52 ^ a53;
    dst[o5 + 1] = a50 ^ b1 ^ b2 ^ a52 ^ a53;
    dst[o5 + 2] = a50 ^ a51 ^ b2 ^ b3 ^ a53;
    dst[o5 + 3] = b0 ^ a50 ^ a51 ^ a52 ^ b3;

    // Output plane 6: b = plane 5.
    b0 = a50;
    b1 = a51;
    b2 = a52;
    b3 = a53;
    dst[o6] = b0 ^ b1 ^ a61 ^ a62 ^ a63;
    dst[o6 + 1] = a60 ^ b1 ^ b2 ^ a62 ^ a63;
    dst[o6 + 2] = a60 ^ a61 ^ b2 ^ b3 ^ a63;
    dst[o6 + 3] = b0 ^ a60 ^ a61 ^ a62 ^ b3;

    // Output plane 7: b = plane 6.
    b0 = a60;
    b1 = a61;
    b2 = a62;
    b3 = a63;
    dst[o7] = b0 ^ b1 ^ a71 ^ a72 ^ a73;
    dst[o7 + 1] = a70 ^ b1 ^ b2 ^ a72 ^ a73;
    dst[o7 + 2] = a70 ^ a71 ^ b2 ^ b3 ^ a73;
    dst[o7 + 3] = b0 ^ a70 ^ a71 ^ a72 ^ b3;
  }
}

function canUseBitsliceCT(cols) {
  return Number.isInteger(cols) && cols >= 32 && cols <= 128 && cols % 32 === 0;
}

function permuteBitsliceCT(state, cols, rounds) {
  const chunks = cols >>> 5;
  const words = chunks * 4;
  const rc = rcPlanesFor(cols, rounds);
  const rcStride = 8 * words;
  let cur = PLANE_SCRATCH;
  let out = PLANE_SCRATCH_B;
  try {
    bytesToPlanes(state, cols, cur, 0, words);
    for (let r = 0; r < rounds; r++) {
      sboxPlanes(cur, words, rc, r * rcStride);
      shiftRowsPlanes(cur, words);
      mixColumnsPlanes(cur, out, words);
      const t = cur;
      cur = out;
      out = t;
    }
    planesToBytes(state, cols, cur, 0, words);
    return state;
  } finally {
    PLANE_SCRATCH.fill(0, 0, 8 * words);
    PLANE_SCRATCH_B.fill(0, 0, 8 * words);
  }
}

/**
 * Apply π in place.
 * @param {Uint8Array} state 4 * cols bytes
 * @param {number} cols 32, 64 or 128
 * @param {number} rounds number of rounds (default 24)
 */
function permute(state, cols, rounds = ROUNDS) {
  if (state.length !== 4 * cols) throw new InvalidArgumentError(`state must be ${4 * cols} bytes`);
  if (native.canPermute(state, cols, rounds)) return native.permuteInPlace(state, cols, rounds, false);
  const rc = roundConstantsFor(rounds, cols);
  if (canUseTablePath(cols)) return permuteTable(state, cols, rounds);
  for (let round = 0; round < rounds; round++) applyRound(state, cols, round, rc);
  return state;
}

/**
 * One round with the table-free S-box. Same arithmetic as `applyRound`, but
 * no secret-dependent memory access.
 */
function applyRoundCT(state, cols, round, rc = ROUND_CONSTANTS) {
  addRoundConstant(state, rc[round]);
  for (let i = 0; i < state.length; i++) state[i] = sboxCT(state[i]);
  shiftRows(state, cols);
  mixColumns(state, cols);
  return state;
}

/**
 * Table-free π. Produces the same bytes as `permute` but does not index the
 * S-box by secret data. Widths that are multiples of 32 up to 128 use the
 * bitsliced Boyar-Peralta path; other widths fall back to the scalar
 * table-free loop.
 */
function permuteCT(state, cols, rounds = ROUNDS) {
  if (state.length !== 4 * cols) throw new InvalidArgumentError(`state must be ${4 * cols} bytes`);
  if (native.canPermute(state, cols, rounds)) return native.permuteInPlace(state, cols, rounds, true);
  const rc = roundConstantsFor(rounds, cols);
  if (canUseBitsliceCT(cols)) return permuteBitsliceCT(state, cols, rounds);
  for (let round = 0; round < rounds; round++) applyRoundCT(state, cols, round, rc);
  return state;
}

/** Apply π⁻¹ in place. */
function invert(state, cols, rounds = ROUNDS) {
  if (state.length !== 4 * cols) throw new InvalidArgumentError(`state must be ${4 * cols} bytes`);
  const rc = roundConstantsFor(rounds, cols);
  for (let round = rounds - 1; round >= 0; round--) {
    invMixColumns(state, cols);
    invShiftRows(state, cols);
    for (let i = 0; i < state.length; i++) state[i] = INV_SBOX[state[i]];
    addRoundConstant(state, rc[round]);
  }
  return state;
}

/** Table-free π⁻¹. Produces the same bytes as `invert`. */
function invertCT(state, cols, rounds = ROUNDS) {
  if (state.length !== 4 * cols) throw new InvalidArgumentError(`state must be ${4 * cols} bytes`);
  const rc = roundConstantsFor(rounds, cols);
  for (let round = rounds - 1; round >= 0; round--) {
    invMixColumns(state, cols);
    invShiftRows(state, cols);
    for (let i = 0; i < state.length; i++) state[i] = invSboxCT(state[i]);
    addRoundConstant(state, rc[round]);
  }
  return state;
}

native.markPristine(permute);
native.markPristine(permuteCT);

module.exports = {
  ROUNDS,
  ROUND_CONSTANTS,
  makeRoundConstants,
  roundConstantsFor,
  applyRound,
  applyRoundCT,
  permute,
  permuteCT,
  invert,
  invertCT,
  shiftRows,
  invShiftRows,
  mixColumns,
  invMixColumns,
};
