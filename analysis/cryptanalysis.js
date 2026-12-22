'use strict';

/**
 * XHA-24 cryptanalysis scans: symmetry, periodic subspaces, the 256-text
 * integral, concrete differentials, the constant schedule, fixed-delta
 * rotational-XOR, algebraic degree on a restricted subspace, and a clustering
 * budget.
 *
 * Every structural test has a positive control (constants removed, or the
 * embedded 4-column permutation), because a failed distinguisher means nothing
 * if the test could not have succeeded.
 *
 * Run: node analysis/cryptanalysis.js [--json out.json] [--quick]
 *      node analysis/cryptanalysis.js --higher-order --json out.json
 */

const fs = require('node:fs');
const path = require('node:path');


function gfMul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

function gfInv(a) {
  if (a === 0) return 0;
  for (let x = 1; x < 256; x++) if (gfMul(a, x) === 1) return x;
  return 0;
}

const rotl8 = (x, n) => ((x << n) | (x >>> (8 - n))) & 0xff;

const SBOX = new Uint8Array(256);
for (let a = 0; a < 256; a++) {
  const v = gfInv(a);
  SBOX[a] = (v ^ rotl8(v, 1) ^ rotl8(v, 2) ^ rotl8(v, 3) ^ rotl8(v, 4) ^ 0x63) & 0xff;
}

// MixColumns as an explicit matrix multiply: rows [2,3,1,1], [1,2,3,1], ...
const MUL2 = new Uint8Array(256);
const MUL3 = new Uint8Array(256);
for (let a = 0; a < 256; a++) {
  MUL2[a] = gfMul(a, 2);
  MUL3[a] = gfMul(a, 3);
}

function makeRoundConstants(rounds, cols) {
  const MASK = (1n << 64n) - 1n;
  const GAMMA = 0x9e3779b97f4a7c15n;
  const block = 4 * cols;
  const words = Math.ceil(block / 8);
  let state = 0n;
  const out = [];
  for (let i = 0; i < rounds; i++) {
    const rc = new Uint8Array(block);
    for (let w = 0; w < words; w++) {
      state = (state + GAMMA) & MASK;
      let z = state;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK;
      z ^= z >> 31n;
      for (let j = 0; j < 8 && w * 8 + j < block; j++) {
        rc[w * 8 + j] = Number((z >> BigInt(8 * j)) & 0xffn);
      }
    }
    out.push(rc);
  }
  return out;
}

const { PROFILES: PROFILE_TABLE } = require('../src/index');
const MAX_ROUNDS = Math.max(...Object.values(PROFILE_TABLE).map((p) => p.rounds));
const RC_CACHE = new Map();

function constantsFor(cols, rounds) {
  const key = `${cols}:${rounds}`;
  let t = RC_CACHE.get(key);
  if (!t) {
    t = makeRoundConstants(rounds, cols);
    RC_CACHE.set(key, t);
  }
  return t;
}

const RC = constantsFor(32, MAX_ROUNDS);

function roundInPlace(s, cols, rc, useConstants) {
  const n = 4 * cols;
  if (useConstants) {
    // A full-state constant block: every byte sees constant material.
    for (let i = 0; i < n; i++) s[i] ^= rc[i];
  }
  for (let i = 0; i < n; i++) s[i] = SBOX[s[i]];
  for (let r = 1; r < 4; r++) {
    const base = r * cols;
    const t = s.slice(base, base + r);
    for (let c = 0; c < cols - r; c++) s[base + c] = s[base + c + r];
    for (let k = 0; k < r; k++) s[base + cols - r + k] = t[k];
  }
  for (let c = 0; c < cols; c++) {
    const a0 = s[c];
    const a1 = s[cols + c];
    const a2 = s[2 * cols + c];
    const a3 = s[3 * cols + c];
    s[c] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3;
    s[cols + c] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3;
    s[2 * cols + c] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3];
    s[3 * cols + c] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3];
  }
}

function permute(state, cols, rounds, useConstants = true) {
  const rcs = constantsFor(cols, rounds);
  for (let r = 0; r < rounds; r++) roundInPlace(state, cols, rcs[r], useConstants);
  return state;
}


function prngFrom(seed) {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x & 0xff;
  };
}

function randomState(cols, next) {
  const s = new Uint8Array(4 * cols);
  for (let i = 0; i < s.length; i++) s[i] = next();
  return s;
}

const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

const TRANSFORMS = {
  colRotate: (s, cols, k) => {
    const out = new Uint8Array(s.length);
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < cols; c++) out[r * cols + c] = s[r * cols + ((c + k) % cols)];
    return out;
  },
  rowRotate: (s, cols, k) => {
    const out = new Uint8Array(s.length);
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < cols; c++) out[r * cols + c] = s[((r + k) % 4) * cols + c];
    return out;
  },
  byteRotate: (s, cols, k) => {
    const n = s.length;
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = s[(i + k) % n];
    return out;
  },
  reflectCols: (s, cols) => {
    const out = new Uint8Array(s.length);
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < cols; c++) out[r * cols + c] = s[r * cols + (cols - 1 - c)];
    return out;
  },
  reflectRows: (s, cols) => {
    const out = new Uint8Array(s.length);
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < cols; c++) out[r * cols + c] = s[(3 - r) * cols + c];
    return out;
  },
  reflectBytes: (s) => Uint8Array.from(s).reverse(),
  complement: (s) => s.map((v) => v ^ 0xff),
  xor0x80: (s) => s.map((v) => v ^ 0x80),
};


function selfCheck(kat) {
  const ref = require('../src/permutation');
  const { bytesToHex } = require('../src/util');
  const { PROFILES } = require('../src/index');
  const next = prngFrom(0x1234abcd);
  const failures = [];

  const katRc = kat.roundConstants.map((h) => bytesToHex(Uint8Array.from(Buffer.from(h, 'hex'))));
  const mine = RC.slice(0, katRc.length).map((r) => bytesToHex(r));
  if (mine.join() !== katRc.join()) failures.push('round constants differ from tests/kat.json');

  for (const p of Object.values(PROFILES)) {
    for (let t = 0; t < 40; t++) {
      const x = randomState(p.cols, next);
      const a = permute(x.slice(), p.cols, p.rounds);
      const b = ref.permute(x.slice(), p.cols, p.rounds);
      if (!eq(a, b)) {
        failures.push(`permute mismatch cols=${p.cols} rounds=${p.rounds}`);
        break;
      }
    }
  }
  return failures;
}


function symmetryScan(cols, rounds, useConstants, next) {
  const hits = [];
  const tested = [];
  const cases = [];
  for (const k of [1, 2, 3, 4, cols >> 1, cols - 1]) {
    if (k > 0 && k < cols) cases.push(['colRotate', k]);
  }
  for (const k of [1, 2, 3]) cases.push(['rowRotate', k]);
  for (const k of [1, 4, 16, cols]) if (k < 4 * cols) cases.push(['byteRotate', k]);
  for (const name of ['reflectCols', 'reflectRows', 'reflectBytes', 'complement', 'xor0x80'])
    cases.push([name, undefined]);

  for (const [name, k] of cases) {
    const sigma = (s) => TRANSFORMS[name](s, cols, k);
    let commutes = true;
    for (let t = 0; t < 8 && commutes; t++) {
      const x = randomState(cols, next);
      const lhs = permute(sigma(x.slice()), cols, rounds, useConstants);
      const rhs = sigma(permute(x.slice(), cols, rounds, useConstants));
      if (!eq(lhs, rhs)) commutes = false;
    }
    tested.push(`${name}${k === undefined ? '' : `(${k})`}`);
    if (commutes) hits.push(`${name}${k === undefined ? '' : `(${k})`}`);
  }
  return { tested: tested.length, hits };
}


function periodicState(cols, p, y) {
  const s = new Uint8Array(4 * cols);
  for (let r = 0; r < 4; r++) for (let c = 0; c < cols; c++) s[r * cols + c] = y[r * p + (c % p)];
  return s;
}

function isPeriodic(s, cols, p) {
  for (let r = 0; r < 4; r++)
    for (let c = p; c < cols; c++) if (s[r * cols + c] !== s[r * cols + (c % p)]) return false;
  return true;
}

function subspaceScan(cols, rounds, useConstants, p, next) {
  let invariant = 0;
  let matchesSmaller = 0;
  const trials = 8;
  for (let t = 0; t < trials; t++) {
    const y = new Uint8Array(4 * p);
    for (let i = 0; i < y.length; i++) y[i] = next();
    const out = permute(periodicState(cols, p, y.slice()), cols, rounds, useConstants);
    if (isPeriodic(out, cols, p)) {
      invariant++;
      if (p >= 4) {
        const small = permute(y.slice(), p, rounds, useConstants);
        let same = true;
        for (let r = 0; r < 4 && same; r++)
          for (let c = 0; c < cols; c++)
            if (out[r * cols + c] !== small[r * p + (c % p)]) {
              same = false;
              break;
            }
        if (same) matchesSmaller++;
      }
    }
  }
  return { p, invariant: invariant === trials, matchesSmallerCols: matchesSmaller === trials };
}

/** Bytes of a state that violate p-periodicity; 0 for a p-periodic input, max 4*(cols-p). */
function periodicityDeviation(s, cols, p) {
  let bad = 0;
  for (let r = 0; r < 4; r++)
    for (let c = p; c < cols; c++) if (s[r * cols + c] !== s[r * cols + (c % p)]) bad++;
  return bad;
}

/**
 * Track p-periodicity as rounds run. Every column receives one constant byte,
 * so the growth measures how the diagonal constant pattern leaks through
 * ShiftRows/MixColumns.
 */
function deviationGrowth(cols, p, maxRounds, next) {
  const lo = Array.from({ length: maxRounds + 1 }, () => Infinity);
  const hi = Array.from({ length: maxRounds + 1 }, () => 0);
  const trials = 8;
  const rcs = constantsFor(cols, maxRounds);
  for (let t = 0; t < trials; t++) {
    const y = new Uint8Array(4 * p);
    for (let i = 0; i < y.length; i++) y[i] = next();
    const s = periodicState(cols, p, y.slice());
    const at = (r, v) => {
      if (v < lo[r]) lo[r] = v;
      if (v > hi[r]) hi[r] = v;
    };
    at(0, periodicityDeviation(s, cols, p));
    for (let r = 0; r < maxRounds; r++) {
      roundInPlace(s, cols, rcs[r], true);
      at(r + 1, periodicityDeviation(s, cols, p));
    }
  }
  const max = 4 * (cols - p);
  return { p, max, minPerRound: lo, maxPerRound: hi, fullBy: lo.findIndex((d) => d === max) };
}

/** Column rotations that leave the injected constant pattern unchanged. */
function constantRotationInvariance(cols) {
  const vec = constantsFor(cols, 1)[0];
  const hits = [];
  for (let k = 1; k < cols; k++) {
    let same = true;
    for (let r = 0; r < 4 && same; r++)
      for (let c = 0; c < cols; c++)
        if (vec[r * cols + c] !== vec[r * cols + ((c + k) % cols)]) {
          same = false;
          break;
        }
    if (same) hits.push(k);
  }
  return hits;
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function hexOf(bytes) {
  return Buffer.from(bytes).toString('hex');
}

/**
 * Rotate the state bit string left by `r` bits. Bit 0 is the least significant
 * bit of byte 0. This is a rotation of the whole state, not a column rotation,
 * so it mixes rows.
 */
function rotlBits(s, r) {
  const n = s.length * 8;
  r = ((r % n) + n) % n;
  if (r === 0) return Uint8Array.from(s);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < n; i++) {
    const src = ((i - r) % n + n) % n;
    const bit = (s[src >> 3] >> (src & 7)) & 1;
    if (bit) out[i >> 3] |= 1 << (i & 7);
  }
  return out;
}

function candidateDeltas(nBytes) {
  const deltas = [];
  const zero = new Uint8Array(nBytes);
  deltas.push({ name: 'zero', bytes: zero });
  for (const [name, pos] of [['bit0', 0], ['bit7', 7], ['bit8', 8], ['bit15', 15]]) {
    if (pos < nBytes * 8) {
      const d = new Uint8Array(nBytes);
      d[pos >> 3] |= 1 << (pos & 7);
      deltas.push({ name, bytes: d });
    }
  }
  const repeat = new Uint8Array(nBytes);
  for (let i = 0; i < nBytes; i++) repeat[i] = 0x01;
  deltas.push({ name: 'byte01', bytes: repeat });
  return deltas;
}

/**
 * Does the round-constant schedule admit a fixed rotational-XOR defect?
 *
 * For a transform sigma that commutes with SubBytes, ShiftRows and MixColumns,
 * a fixed-delta RX characteristic needs `sigma(rc_i) ^ rc_i = delta` for the
 * same delta at every round. If the defects differ, the characteristic cannot
 * be concatenated. For a column rotation this condition is also sufficient at
 * the round level. For an arbitrary bit rotation it is only a schedule
 * diagnostic: the S-box is not invariant under that rotation.
 */
function rotationDefectScan(cols, rounds, transform, param, useConstants) {
  if (!useConstants) return { distinct: 1, constant: true, first: 'zero' };
  const rcs = constantsFor(cols, rounds);
  const defects = rcs.map((rc) => xorBytes(rc, transform(rc, cols, param)));
  const hexes = defects.map(hexOf);
  const distinct = new Set(hexes).size;
  return { distinct, constant: distinct === 1, first: hexes[0] };
}

/**
 * Rotational-XOR scan. For each transform sigma and input delta, compute
 * `D(x) = pi(sigma(x) ^ delta) ^ sigma(pi(x))` on several random states. A
 * fixed-delta RX characteristic exists when D(x) is the same for every x (then
 * that constant is the output delta). The no-constants run is the positive
 * control: column rotations with delta = 0 must produce D = 0.
 *
 * This tests exact constancy, not a truncated or probabilistic variant. A
 * failed scan therefore rules out the simple characteristic, not every
 * rotational-XOR attack.
 */
function rotationalXorScan(cols, rounds, useConstants, next, samples = 8) {
  const nBytes = 4 * cols;
  const nBits = nBytes * 8;
  const transforms = [];
  const bitRots = [...new Set([1, 8, 16, 32, 64, Math.floor(nBits / 2), nBits - 8])]
    .filter((r) => r > 0 && r < nBits)
    .sort((a, b) => a - b);
  for (const r of bitRots) transforms.push({ family: 'bitRotate', param: r, fn: (s, _c, p) => rotlBits(s, p) });
  for (const k of [...new Set([1, 2, 3, Math.floor(cols / 2)])].filter((k) => k > 0 && k < cols)) {
    transforms.push({ family: 'colRotate', param: k, fn: (s, c, p) => TRANSFORMS.colRotate(s, c, p) });
  }

  const deltas = candidateDeltas(nBytes);
  const rows = [];
  for (const t of transforms) {
    const defect = rotationDefectScan(cols, rounds, t.fn, t.param, useConstants);
    for (const d of deltas) {
      const seen = new Set();
      let example = null;
      for (let i = 0; i < samples; i++) {
        const x = randomState(cols, next);
        const rotated = t.fn(x, cols, t.param);
        for (let j = 0; j < nBytes; j++) rotated[j] ^= d.bytes[j];
        const left = permute(rotated, cols, rounds, useConstants);
        const right = t.fn(permute(x, cols, rounds, useConstants), cols, t.param);
        const out = xorBytes(left, right);
        if (example === null) example = hexOf(out);
        seen.add(hexOf(out));
      }
      rows.push({
        family: t.family,
        param: t.param,
        delta: d.name,
        defectDistinct: defect.distinct,
        defectConstant: defect.constant,
        distinctOutputs: seen.size,
        constantOutput: seen.size === 1,
        example,
      });
    }
  }
  const hits = rows.filter((r) => r.constantOutput);
  const best = rows.reduce((a, b) => (b.distinctOutputs < a.distinctOutputs ? b : a));
  return { samples, rows, hits, best };
}


/**
 * 256 texts differing in one byte. Balance is an algebraic identity over an
 * even number of texts, so constants do not affect it; this is a property of pi
 * itself. The balanced count is the minimum over trials. That suppresses
 * accidental balance while the frontier is alive, but after the frontier dies
 * the minimum can still flicker above zero; the all-values count is the
 * structural death marker.
 */
function integralScan(cols, maxRounds, next, trials = 3) {
  const n = 4 * cols;
  const R = maxRounds;
  const rcs = constantsFor(cols, R);
  const lo = Array.from({ length: R + 1 }, () => ({ allValues: Infinity, balanced: Infinity }));
  const hi = Array.from({ length: R + 1 }, () => ({ allValues: 0, balanced: 0 }));

  for (let t = 0; t < trials; t++) {
    const base = randomState(cols, next);
    const pos = (t % 4) * cols + t; // row 0, 1, 2, ... so the trials are not all in row 0
    const seen = Array.from({ length: R + 1 }, () => Array.from({ length: n }, () => new Uint8Array(256)));
    const xor = Array.from({ length: R + 1 }, () => new Uint8Array(n));

    const update = (r, s) => {
      for (let i = 0; i < n; i++) {
        seen[r][i][s[i]] = 1;
        xor[r][i] ^= s[i];
      }
    };

    for (let v = 0; v < 256; v++) {
      const s = base.slice();
      s[pos] = v;
      update(0, s);
      for (let r = 1; r <= R; r++) {
        roundInPlace(s, cols, rcs[r - 1], true);
        update(r, s);
      }
    }

    for (let r = 0; r <= R; r++) {
      let all = 0;
      let bal = 0;
      for (let i = 0; i < n; i++) {
        let distinct = 0;
        for (let v = 0; v < 256; v++) distinct += seen[r][i][v];
        if (distinct === 256) all++;
        if (xor[r][i] === 0) bal++;
      }
      if (all < lo[r].allValues) lo[r].allValues = all;
      if (all > hi[r].allValues) hi[r].allValues = all;
      if (bal < lo[r].balanced) lo[r].balanced = bal;
      if (bal > hi[r].balanced) hi[r].balanced = bal;
    }
  }

  return Array.from({ length: R + 1 }, (_, r) => ({
    rounds: r,
    allValues: lo[r].allValues,
    allValuesMax: hi[r].allValues,
    balanced: lo[r].balanced,
    balancedMax: hi[r].balanced,
    bytes: n,
  }));
}


/**
 * Higher-order integral: 2^(8*positions.length) texts spanning two or more
 * bytes. The count is the same balanced/all-values pair, but the algebraic
 * identity is now over a larger subspace. The one-position call is the positive
 * control: at cols = 32 it must reproduce the 12-round frontier from the
 * one-byte scan.
 *
 * This is exponential in the number of varying bytes, so only two positions are
 * practical. It is an empirical scan, not a division-property proof.
 */
function higherOrderIntegralScan(cols, maxRounds, next, positions, trials = 1) {
  const n = 4 * cols;
  const R = maxRounds;
  const rcs = constantsFor(cols, R);
  const N = 1 << (8 * positions.length);
  const lo = Array.from({ length: R + 1 }, () => ({ allValues: Infinity, balanced: Infinity }));
  const hi = Array.from({ length: R + 1 }, () => ({ allValues: 0, balanced: 0 }));

  for (let t = 0; t < trials; t++) {
    const base = randomState(cols, next);
    const seen = Array.from({ length: R + 1 }, () => Array.from({ length: n }, () => new Uint8Array(256)));
    const xor = Array.from({ length: R + 1 }, () => new Uint8Array(n));

    const update = (r, s) => {
      for (let i = 0; i < n; i++) {
        seen[r][i][s[i]] = 1;
        xor[r][i] ^= s[i];
      }
    };

    for (let v = 0; v < N; v++) {
      const s = base.slice();
      for (let j = 0; j < positions.length; j++) s[positions[j]] = (v >>> (8 * j)) & 0xff;
      update(0, s);
      for (let r = 1; r <= R; r++) {
        roundInPlace(s, cols, rcs[r - 1], true);
        update(r, s);
      }
    }

    for (let r = 0; r <= R; r++) {
      let all = 0;
      let bal = 0;
      for (let i = 0; i < n; i++) {
        let distinct = 0;
        for (let v = 0; v < 256; v++) distinct += seen[r][i][v];
        if (distinct === 256) all++;
        if (xor[r][i] === 0) bal++;
      }
      if (all < lo[r].allValues) lo[r].allValues = all;
      if (all > hi[r].allValues) hi[r].allValues = all;
      if (bal < lo[r].balanced) lo[r].balanced = bal;
      if (bal > hi[r].balanced) hi[r].balanced = bal;
    }
  }

  return {
    cols,
    maxRounds: R,
    positions,
    texts: N,
    trials,
    rows: Array.from({ length: R + 1 }, (_, r) => ({
      rounds: r,
      allValues: lo[r].allValues,
      allValuesMax: hi[r].allValues,
      balanced: lo[r].balanced,
      balancedMax: hi[r].balanced,
      bytes: n,
    })),
  };
}

/**
 * Balance-only higher-order integral. This is the same experiment as
 * `higherOrderIntegralScan`, but it drops the all-values counter. That counter
 * costs a 256-entry `seen` table per byte per round and is saturated long before
 * the balance frontier for three varying bytes. The balance counter is the
 * quantity of interest, and the one-byte and two-byte controls validate the
 * code path against the recorded scans.
 *
 * `texts` can be smaller than the full subspace for a timing pilot. A partial
 * run is not evidence: the summary records `partial` and the caller must label
 * it. At full size this is still an empirical scan, not a division-property
 * proof.
 */
function higherOrderIntegralBalanceScan(cols, maxRounds, next, positions, trials, texts) {
  const n = 4 * cols;
  const R = maxRounds;
  const rcs = constantsFor(cols, R);
  const fullTexts = 1 << (8 * positions.length);
  const N = texts === undefined ? fullTexts : texts;
  const lo = new Array(R + 1).fill(Infinity);
  const hi = new Array(R + 1).fill(0);

  for (let t = 0; t < trials; t++) {
    const base = randomState(cols, next);
    const xor = Array.from({ length: R + 1 }, () => new Uint8Array(n));

    for (let v = 0; v < N; v++) {
      const s = base.slice();
      for (let j = 0; j < positions.length; j++) s[positions[j]] = (v >>> (8 * j)) & 0xff;
      for (let i = 0; i < n; i++) xor[0][i] ^= s[i];
      for (let r = 1; r <= R; r++) {
        roundInPlace(s, cols, rcs[r - 1], true);
        for (let i = 0; i < n; i++) xor[r][i] ^= s[i];
      }
    }

    for (let r = 0; r <= R; r++) {
      let bal = 0;
      for (let i = 0; i < n; i++) if (xor[r][i] === 0) bal++;
      if (bal < lo[r]) lo[r] = bal;
      if (bal > hi[r]) hi[r] = bal;
    }
  }

  return {
    cols,
    maxRounds: R,
    positions,
    texts: N,
    fullTexts,
    partial: N !== fullTexts,
    trials,
    rows: Array.from({ length: R + 1 }, (_, r) => ({
      rounds: r,
      balanced: lo[r],
      balancedMax: hi[r],
      bytes: n,
    })),
  };
}


/**
 * Algebraic degree of a Boolean function on k variables, by the fast Mobius
 * transform. The input is the truth table in lexicographic order, 2^k bytes of
 * 0 or 1. The degree is the largest popcount of a non-zero coefficient.
 */
function mobiusDegree(values, k) {
  const a = Uint8Array.from(values);
  const N = 1 << k;
  for (let i = 0; i < k; i++) {
    const step = 1 << i;
    for (let base = 0; base < N; base += step << 1) {
      for (let j = 0; j < step; j++) a[base + step + j] ^= a[base + j];
    }
  }
  let deg = 0;
  for (let mask = 0; mask < N; mask++) {
    if (a[mask]) {
      const d = popcount(mask);
      if (d > deg) deg = d;
    }
  }
  return deg;
}

/**
 * Restrict the permutation to a k-bit input subspace and measure the algebraic
 * degree of sampled output bits, round by round. The degree can never exceed
 * k, so `min === k` means every sampled output bit is saturated. A low degree
 * would be a structural weakness; saturation is the expected negative result,
 * not a proof that the full permutation has high degree.
 *
 * The input bits are the first k bits of the state. The output positions are
 * evenly spaced over the state bit string, so the sample is not concentrated in
 * one row or column. This is a lower bound: it says nothing about output bits
 * that were not sampled.
 */
function algebraicDegreeScan(cols, rounds, useConstants, next, options = {}) {
  const k = options.k ?? 10;
  const outputBits = options.outputBits ?? 16;
  const trials = options.trials ?? 1;
  const nBytes = 4 * cols;
  const nBits = nBytes * 8;
  const N = 1 << k;
  const inBits = Array.from({ length: k }, (_, i) => i);
  // Keep a few input bits in the output sample: after one round they expose the
  // S-box degree 7, which is the positive control for the measurement. The rest
  // are spread over the state so the sample is not concentrated in one row.
  const outBits = [];
  const fixedBits = Math.min(4, k);
  for (let i = 0; i < fixedBits; i++) outBits.push(i);
  const spread = outputBits - fixedBits;
  for (let i = 0; i < spread; i++) {
    const pos = Math.floor(((i + 0.5) * nBits) / spread);
    if (!outBits.includes(pos)) outBits.push(pos);
  }
  const rcs = constantsFor(cols, rounds);
  const all = Array.from({ length: rounds + 1 }, () => []);

  for (let t = 0; t < trials; t++) {
    const base = randomState(cols, next);
    const vals = Array.from({ length: rounds + 1 }, () =>
      Array.from({ length: outputBits }, () => new Uint8Array(N)),
    );
    for (let v = 0; v < N; v++) {
      const s = base.slice();
      for (let i = 0; i < k; i++) {
        const bit = (v >> i) & 1;
        const pos = inBits[i];
        const mask = 1 << (pos & 7);
        s[pos >> 3] = (s[pos >> 3] & ~mask) | (bit ? mask : 0);
      }
      for (let j = 0; j < outputBits; j++) {
        const pos = outBits[j];
        vals[0][j][v] = (s[pos >> 3] >> (pos & 7)) & 1;
      }
      for (let r = 1; r <= rounds; r++) {
        roundInPlace(s, cols, rcs[r - 1], useConstants);
        for (let j = 0; j < outputBits; j++) {
          const pos = outBits[j];
          vals[r][j][v] = (s[pos >> 3] >> (pos & 7)) & 1;
        }
      }
    }
    for (let r = 0; r <= rounds; r++) {
      for (let j = 0; j < outBits.length; j++) all[r].push(mobiusDegree(vals[r][j], k));
    }
  }

  const perRound = all.map((ds, r) => ({
    rounds: r,
    min: Math.min(...ds),
    max: Math.max(...ds),
    saturated: ds.filter((d) => d === k).length,
    samples: ds.length,
  }));
  const firstNonZero = perRound.find((r) => r.max > 0)?.rounds ?? null;
  const firstMax = perRound.find((r) => r.max === k)?.rounds ?? null;
  return {
    cols,
    rounds,
    k,
    inputBits: [0, k - 1],
    outputBits: outBits.length,
    outBits,
    trials,
    perRound,
    firstNonZeroRound: firstNonZero,
    firstMaxRound: firstMax,
    finalMin: perRound[rounds].min,
    finalMax: perRound[rounds].max,
  };
}

/**
 * Clustering budget for a witness support. Each active S-box contributes at
 * most 6 bits of trail weight (AES DDT maximum 4, so 4/256 = 2^-6). A support
 * with `active` S-boxes bounds one trail by 2^-6*active. A cluster of N such
 * trails is bounded by N * 2^-6*active, so reaching a 2^-target differential
 * needs at least 2^(6*active - target) trails. This is arithmetic, not an
 * existence proof: it does not say that a cluster of that size exists, and a
 * real differential can also collect trails with different supports.
 */
function clusteringBudget(active, targetBits) {
  const perActive = 6;
  const trailBits = active * perActive;
  const extraBits = Math.max(0, trailBits - targetBits);
  return {
    active,
    perActive,
    trailBits,
    targetBits,
    extraBits,
    trailsNeededLog2: extraBits,
  };
}

/**
 * Measure reality against the trail model: propagate concrete pairs with one
 * active input byte through the real round function and count active output
 * bytes. w[0] = 1, w[i] = active bytes after round i = active S-boxes of round
 * i+1, so the cumulative sum is comparable to f(R).
 */
function differentialScan(cols, maxRounds, next, bases = 2) {
  const n = 4 * cols;
  const rcs = constantsFor(cols, maxRounds);
  const perRound = Array.from({ length: maxRounds + 1 }, () => ({ min: Infinity, max: 0 }));
  perRound[0] = { min: 1, max: 1 };
  let pairs = 0;

  for (let b = 0; b < bases; b++) {
    const x0 = randomState(cols, next);
    for (let pos = 0; pos < n; pos++) {
      for (let v = 1; v < 256; v++) {
        const a = x0.slice();
        const c = x0.slice();
        c[pos] ^= v;
        for (let r = 1; r <= maxRounds; r++) {
          roundInPlace(a, cols, rcs[r - 1], true);
          roundInPlace(c, cols, rcs[r - 1], true);
          let k = 0;
          for (let i = 0; i < n; i++) if (a[i] !== c[i]) k++;
          if (k < perRound[r].min) perRound[r].min = k;
          if (k > perRound[r].max) perRound[r].max = k;
        }
        pairs++;
      }
    }
  }

  const rows = [];
  let cumMin = 0;
  let cumMax = 0;
  for (let R = 1; R <= maxRounds; R++) {
    cumMin += perRound[R - 1].min;
    cumMax += perRound[R - 1].max;
    rows.push({
      rounds: R,
      minTotal: cumMin,
      maxTotal: cumMax,
      roundMin: perRound[R - 1].min,
      roundMax: perRound[R - 1].max,
    });
  }
  return { pairs, rows };
}


function toBig(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) v |= BigInt(bytes[i]) << BigInt(8 * i);
  return v;
}

/** Rank over GF(2) of the given byte rows, by reduced row echelon form. */
function bitRank(bytesList) {
  const basis = new Map(); // pivot bit -> row whose leading bit is that pivot
  let rank = 0;
  for (const bytes of bytesList) {
    let x = toBig(bytes);
    while (x !== 0n) {
      const bit = x.toString(2).length - 1; // highest set bit
      const p = basis.get(bit);
      if (p === undefined) {
        basis.set(bit, x);
        rank++;
        break;
      }
      x ^= p;
    }
  }
  return rank;
}

function constantScan(profiles) {
  const report = {};
  for (const p of profiles) {
    // The schedule length is the profile's round count, not a constant 24.
    const rows = constantsFor(p.cols, p.rounds);
    // A full-state block: every byte is touched.
    const touched = new Set();
    for (let i = 0; i < 4 * p.cols; i++) touched.add(i);
    const weights = rows.map((r) => r.reduce((a, b) => a + popcount(b), 0));
    report[p.key] = {
      cols: p.cols,
      schedule: p.rounds,
      stateBytes: 4 * p.cols,
      constantBytes: touched.size,
      touchedPositions: [...touched].sort((a, b) => a - b),
      coverage: Number(((touched.size / (4 * p.cols)) * 100).toFixed(2)),
      minWeight: Math.min(...weights),
      maxWeight: Math.max(...weights),
      distinctConstants: new Set(rows.map((r) => Buffer.from(r).toString('hex'))).size,
      rank: bitRank(rows),
    };
  }
  return report;
}

function popcount(v) {
  let c = 0;
  while (v) {
    c += v & 1;
    v >>= 1;
  }
  return c;
}


/** AES S-box difference distribution table (256 x 256 counts). */
function ddtTable() {
  const ddt = Array.from({ length: 256 }, () => new Uint16Array(256));
  for (let a = 0; a < 256; a++) {
    for (let x = 0; x < 256; x++) ddt[a][SBOX[x] ^ SBOX[x ^ a]]++;
  }
  return ddt;
}

/**
 * A witness is a support pattern, not a differential. The best probability any
 * trail with that support can have is (maxDDT / 256)^active = 2^(-6*active) for
 * the AES S-box. This recomputes the arithmetic independently of the MILP.
 */
function trailAudit(witnessPath, maxDDT) {
  const w = JSON.parse(fs.readFileSync(witnessPath, 'utf8'));
  const perRound = w.trail.slice(0, w.rounds).map((t) => t.length);
  const active = perRound.reduce((a, b) => a + b, 0);
  const log2Prob = active * Math.log2(maxDDT / 256);
  return {
    file: path.basename(witnessPath),
    cols: w.cols,
    rounds: w.rounds,
    status: w.status,
    declared: w.active_sboxes,
    counted: active,
    consistent: active === w.active_sboxes,
    perRound,
    steadyState: perRound.filter((n) => n === 8).length,
    maxDDT,
    log2TrailBound: log2Prob,
    trailBits: -log2Prob,
  };
}


function main() {
  const argv = process.argv.slice(2);
  const quick = argv.includes('--quick');
  const jsonAt = argv.indexOf('--json');
  const jsonOut = jsonAt >= 0 ? argv[jsonAt + 1] : null;

  const here = __dirname;
  const kat = JSON.parse(fs.readFileSync(path.join(here, '..', 'tests', 'kat.json'), 'utf8'));
  const next = prngFrom(0xc0ffee);

  if (argv.includes('--higher-order-3') || argv.includes('--three-byte')) {
    const cols = 32;
    const rounds = 16;
    const pilot = argv.includes('--pilot');
    const trials = pilot ? 1 : 2;
    const threeTexts = pilot ? 1 << 20 : 1 << 24;
    const controls = [
      { label: 'oneByteControl', positions: [0], texts: 1 << 8 },
      { label: 'twoByteControl', positions: [0, cols], texts: 1 << 16 },
    ];
    const threePositions = [0, cols, 1];
    const scans = {};
    const startedAll = Date.now();
    console.log(
      `balance-only higher-order integral, cols=${cols}, rounds=${rounds}, ` +
        `${trials} trial(s), ${pilot ? 'PILOT ' + threeTexts : threeTexts} three-byte texts`,
    );
    for (const control of controls) {
      const started = Date.now();
      const scan = higherOrderIntegralBalanceScan(
        cols,
        rounds,
        next,
        control.positions,
        trials,
        control.texts,
      );
      scans[control.label] = scan;
      console.log(
        `   ${control.label} positions=[${control.positions.join(',')}] texts=${scan.texts} ` +
          `seconds=${((Date.now() - started) / 1000).toFixed(1)}`,
      );
      console.log(`      balanced: ${scan.rows.map((r) => r.balanced).join(',')}`);
    }
    const startedThree = Date.now();
    const three = higherOrderIntegralBalanceScan(
      cols,
      rounds,
      next,
      threePositions,
      trials,
      threeTexts,
    );
    scans.threeByte = three;
    console.log(
      `   threeByte positions=[${threePositions.join(',')}] texts=${three.texts}` +
        `${three.partial ? ' (PARTIAL, timing only)' : ''} ` +
        `seconds=${((Date.now() - startedThree) / 1000).toFixed(1)}`,
    );
    console.log(`      balanced: ${three.rows.map((r) => r.balanced).join(',')}`);

    const firstZero = (scan) => scan.rows.find((r) => r.balanced === 0)?.rounds ?? null;
    const oneByteDeath = firstZero(scans.oneByteControl);
    const twoByteDeath = firstZero(scans.twoByteControl);
    const threeByteDeath = firstZero(three);
    const summary = {
      pilot,
      partial: three.partial,
      oneByteBalancedZero: oneByteDeath,
      twoByteBalancedZero: twoByteDeath,
      threeByteBalancedZero: threeByteDeath,
      threeByteExtensionRounds:
        threeByteDeath !== null && twoByteDeath !== null ? threeByteDeath - twoByteDeath : null,
      profile256Rounds: 24,
      profile256MarginAgainstThreeByte:
        threeByteDeath === null ? null : 24 - threeByteDeath,
      profile256RatioAgainstThreeByte:
        threeByteDeath === null ? null : 24 / threeByteDeath,
    };
    console.log(
      `   controls: one-byte death ${oneByteDeath}, two-byte death ${twoByteDeath}; ` +
        `three-byte death ${threeByteDeath === null ? 'not observed by round ' + rounds : threeByteDeath}`,
    );
    if (threeByteDeath !== null) {
      console.log(
        `   three-byte frontier extension over two-byte: ${summary.threeByteExtensionRounds} round(s); ` +
          `/256 margin ${summary.profile256MarginAgainstThreeByte} ` +
          `(${summary.profile256RatioAgainstThreeByte.toFixed(2)}x)`,
      );
    } else {
      console.log(
        `   three-byte balance survives the bounded window; no frontier claim past round ${rounds}`,
      );
    }
    if (pilot) {
      console.log('   PILOT ONLY: a partial subspace is a timing measurement, not an integral result');
    }
    console.log(`   total seconds=${((Date.now() - startedAll) / 1000).toFixed(1)}`);
    if (jsonOut) {
      fs.writeFileSync(
        path.resolve(jsonOut),
        JSON.stringify(
          {
            generated: new Date().toISOString(),
            cols,
            rounds,
            trials,
            pilot,
            scans,
            summary,
          },
          null,
          2,
        ),
      );
      console.log(`wrote ${path.resolve(jsonOut)}`);
    }
    return;
  }

  if (argv.includes('--higher-order') || argv.includes('--probe-higher-order')) {
    const cols = 32;
    const rounds = 24;
    const trials = 2;
    const scans = {};
    const labels = {
      oneByteControl: [0],
      sameColumn: [0, cols],
      differentColumns: [0, 1],
    };
    console.log(`higher-order integral, cols=${cols}, rounds=${rounds}, ${trials} trials per scan`);
    for (const [label, positions] of Object.entries(labels)) {
      const started = Date.now();
      const scan = higherOrderIntegralScan(cols, rounds, next, positions, trials);
      scans[label] = scan;
      const bal = scan.rows.map((r) => r.balanced);
      const all = scan.rows.map((r) => r.allValues);
      console.log(
        `   ${label} positions=[${positions.join(',')}] texts=${scan.texts} ` +
          `seconds=${((Date.now() - started) / 1000).toFixed(1)}`,
      );
      console.log(`      balanced: ${bal.join(',')}`);
      console.log(`      allValues: ${all.join(',')}`);
    }
    const firstZero = (scan, field) => scan.rows.find((r) => r[field] === 0)?.rounds ?? null;
    const summary = {
      oneByteAllValuesZero: firstZero(scans.oneByteControl, 'allValues'),
      oneByteBalancedZero: firstZero(scans.oneByteControl, 'balanced'),
      sameColumnBalancedZero: firstZero(scans.sameColumn, 'balanced'),
      differentColumnsBalancedZero: firstZero(scans.differentColumns, 'balanced'),
      twoByteExtensionRounds:
        firstZero(scans.sameColumn, 'balanced') - firstZero(scans.oneByteControl, 'allValues'),
      profile256Rounds: 24,
      profile256MarginAgainstTwoByte: 24 - firstZero(scans.sameColumn, 'balanced'),
      profile256RatioAgainstTwoByte: 24 / firstZero(scans.sameColumn, 'balanced'),
      profile256hRounds: 48,
      profile256hMarginAgainstTwoByte: 48 - firstZero(scans.sameColumn, 'balanced'),
      profile256hRatioAgainstTwoByte: 48 / firstZero(scans.sameColumn, 'balanced'),
    };
    console.log(
      `   one-byte control: balanced zero at ${summary.oneByteBalancedZero}, ` +
        `all-values zero at ${summary.oneByteAllValuesZero}`,
    );
    console.log(
      `   two bytes: balanced zero at ${summary.sameColumnBalancedZero} (same column) and ` +
        `${summary.differentColumnsBalancedZero} (different columns)`,
    );
    console.log(
      `   the two-byte integral extends the one-byte frontier by ` +
        `${summary.twoByteExtensionRounds} round; /256 keeps ` +
        `${summary.profile256MarginAgainstTwoByte} rounds of margin ` +
        `(${summary.profile256RatioAgainstTwoByte.toFixed(2)}x), /256-H keeps ` +
        `${summary.profile256hMarginAgainstTwoByte} (${summary.profile256hRatioAgainstTwoByte.toFixed(2)}x)`,
    );
    if (jsonOut) {
      fs.writeFileSync(
        path.resolve(jsonOut),
        JSON.stringify({ generated: new Date().toISOString(), cols, rounds, trials, scans, summary }, null, 2),
      );
      console.log(`wrote ${path.resolve(jsonOut)}`);
    }
    return;
  }
  const allProfiles = Object.values(require('../src/index').PROFILES).map((p) => ({
    name: p.name,
    cols: p.cols,
    rounds: p.rounds,
  }));
  // Geometry analyses (integral, constants) are keyed by width. The high-margin
  // profile shares `cols = 32` with `/256`, so it gets its own key rather than
  // overwriting the width entry.
  const widthProfiles = [];
  for (const p of allProfiles) {
    if (!widthProfiles.some((q) => q.cols === p.cols)) widthProfiles.push(p);
  }
  const analysisProfiles = [
    ...widthProfiles.map((p) => ({ ...p, key: `cols${p.cols}` })),
    ...allProfiles
      .filter((p) => !widthProfiles.includes(p))
      .map((p) => ({ ...p, key: `cols${p.cols}r${p.rounds}` })),
  ];

  const result = {
    generated: new Date().toISOString(),
    selfCheck: null,
    symmetry: {},
    subspace: {},
    integral: {},
    differential: {},
    constants: {},
    witness: {},
    rotationalXor: {},
    algebraicDegree: {},
    clustering: {},
  };
  const failures = selfCheck(kat);
  result.selfCheck = { ok: failures.length === 0, failures };
  console.log(`1. self-check: ${failures.length === 0 ? 'independent implementation agrees with src/ and the KAT constants' : failures.join('; ')}`);
  if (failures.length) process.exitCode = 1;
  console.log('\n2. symmetry scan (does pi commute with ...?)');
  for (const { cols, rounds: profileRounds } of analysisProfiles) {
    for (const rounds of [1, 2, 4, profileRounds]) {
      const on = symmetryScan(cols, rounds, true, next);
      const off = symmetryScan(cols, rounds, false, next);
      result.symmetry[`cols${cols}-r${rounds}`] = { withConstants: on.hits, withoutConstants: off.hits };
      console.log(
        `   cols=${cols} rounds=${String(rounds).padStart(2)}: ${on.hits.length}/${on.tested} commute with constants; ` +
          `${off.hits.length}/${off.tested} without constants` +
          (off.hits.length ? `  [${off.hits.join(', ')}]` : ''),
      );
    }
  }
  console.log('   (the "without constants" hits are the positive control: they prove the scan can detect symmetry)');
  console.log('\n3. invariant subspace: is the p-periodic subspace preserved?');
  for (const cols of [32, 64, 128]) {
    for (const p of [4, 8, 16, 32]) {
      if (p >= cols) continue;
      const withC = [1, 2, 3, 4].map((rounds) => subspaceScan(cols, rounds, true, p, next).invariant);
      const off = subspaceScan(cols, 1, false, p, next);
      result.subspace[`cols${cols}-p${p}`] = {
        withConstantsRounds: withC,
        withoutConstants: off.invariant,
        matchesSmaller: off.matchesSmallerCols,
      };
      console.log(
        `   cols=${cols} p=${String(p).padStart(2)}: with constants invariant at rounds 1..4 = [${withC.map(Number).join(',')}]; ` +
          `without constants invariant=${off.invariant}, equals the p=${p} permutation=${off.matchesSmallerCols}`,
      );
    }
  }
  console.log('   (without constants every p-periodic subspace is invariant, so the whole state collapses');
  console.log('    to a 4*p-byte permutation: that is the positive control, and it is the reason constants exist)');

  console.log('\n3b. how fast do the constants destroy p-periodicity? (bytes violating the pattern)');
  {
    const growth = {};
    for (const cols of quick ? [32] : [32, 64, 128]) {
      for (const p of [4, 8, 16]) {
        if (p >= cols) continue;
        const g = deviationGrowth(cols, p, 4, next);
        growth[`cols${cols}-p${p}`] = g;
        console.log(
          `   cols=${cols} p=${String(p).padStart(2)}: ${g.minPerRound.join(' -> ')} of max ${g.max} ` +
            `(min over 8 trials); fully non-periodic by round ${g.fullBy < 0 ? 'not within 4' : g.fullBy}`,
        );
      }
    }
    result.deviation = growth;
    const rot = {};
    for (const cols of [32, 64, 128]) {
      rot[cols] = constantRotationInvariance(cols);
      console.log(`   cols=${cols}: column rotations that fix the constant block: [${rot[cols].join(',')}] (empty = every k is broken)`);
    }
    result.constantRotations = rot;
  }
  console.log('\n4. integral (Square) property: 256 texts, one byte varies');
  const integralTargets = quick
    ? [{ cols: 32, rounds: 12, key: 'cols32' }]
    : [
        { cols: 4, rounds: 5, key: 'cols4' },
        ...analysisProfiles.map((p) => ({ cols: p.cols, rounds: p.rounds, key: p.key })),
      ];
  for (const { cols, rounds, key } of integralTargets) {
    const rows = integralScan(cols, rounds, next, quick ? 1 : 3);
    const n = 4 * cols;
    // Empirical frontier law: 4*cols balanced bytes up to round 3, then
    // 4 columns' worth (16 bytes) stop being balanced at round 4 and the dirty
    // frontier advances by 3 columns (= 12 bytes) per round thereafter.
    const law = rows.map((r) => (r.rounds <= 3 ? n : 4 * Math.max(0, cols - (8 + 3 * (r.rounds - 4)))));
    const worstFit = Math.max(...rows.map((r, i) => Math.abs(r.balanced - law[i])));
    const chance = n / 256; // expected balanced bytes for a random permutation
    const decisive = rows.filter((r) => r.balanced >= 16).map((r) => r.rounds).pop() ?? -1;
    const allBalanced = rows.filter((r) => r.balanced === n).map((r) => r.rounds).pop() ?? -1;
    // The balanced counter is a minimum over trials. After the structural
    // frontier dies it can flicker above zero by accident (probability 1/256
    // per byte), so the first zero is not a stable death marker. The all-values
    // counter tracks the frontier itself: a byte still takes every value only
    // while the varying byte has not merged with another varying byte.
    const zeroFrom = rows.find((r) => r.balanced === 0)?.rounds ?? null;
    const allValuesZeroFrom = rows.find((r) => r.allValues === 0)?.rounds ?? null;
    const flickerAfterZero = zeroFrom === null ? 0 : rows.filter((r) => r.rounds > zeroFrom && r.balanced > 0).length;
    // The frontier law assumes at least 8 columns. The 4-column control is the
    // embedded AES-shaped permutation, which dies at round 4.
    const death = cols >= 8 ? 4 + (cols - 8) / 3 : 4;
    result.integral[key] = {
      cols,
      rounds,
      rows,
      law,
      worstFit,
      chance,
      decisiveThrough: decisive,
      allBalancedThrough: allBalanced,
      zeroFrom,
      allValuesZeroFrom,
      flickerAfterZero,
      deathRound: death,
      margin: rounds - death,
      marginRatio: rounds / death,
      meets2x: rounds >= 2 * death,
      meets4x: rounds >= 4 * death,
    };
    console.log(
      `   cols=${cols} rounds=${rounds}: balanced bytes = [${rows.map((r) => r.balanced).join(',')}]`,
    );
    console.log(
      `             all bytes balanced through round ${allBalanced}; at least 16 balanced through round ${decisive} ` +
        `(random-permutation expectation ${chance.toFixed(1)}); first zero at round ${zeroFrom ?? 'n/a'}, ` +
        `all-values zero at round ${allValuesZeroFrom ?? 'n/a'}, flicker after first zero: ${flickerAfterZero} rounds`,
    );
    console.log(
      `             frontier law fits within ${worstFit} bytes; structural death at round ${death.toFixed(1)}; ` +
        `margin ${(rounds - death).toFixed(1)} rounds (${(rounds / death).toFixed(2)}x death${rounds >= 2 * death ? ', meets the 2x rule' : ''})`,
    );
  }
  console.log('   (cols=4 is the embedded AES-shaped permutation: it dies at round 4, as AES does)');
  console.log('\n5. concrete differential pairs (a single active input byte, both halves propagated)');
  const milp = { 1: 1, 2: 5, 3: 9, 4: 25, 5: 34, 6: 45 };
  const diffSets = quick
    ? [[32, 6, 1]]
    : [
        [32, 6, 2],
        [64, 4, 1],
        [128, 3, 1],
      ];
  const diffResults = {};
  for (const [cols, maxRounds, bases] of diffSets) {
    const d = differentialScan(cols, maxRounds, next, bases);
    diffResults[cols] = d;
    console.log(`   cols=${cols}, ${d.pairs} pairs enumerated:`);
    for (const row of d.rows) {
      const bound = milp[row.rounds];
      const cmp =
        bound === undefined ? '   ' : row.minTotal < bound ? '  <-- CONTRADICTS THE MODEL' : `  >= ${bound}`;
      console.log(
        `     rounds=${row.rounds}: per-round ${String(row.roundMin).padStart(3)}..${String(row.roundMax).padStart(3)}  ` +
          `total ${String(row.minTotal).padStart(3)}..${String(row.maxTotal).padStart(3)}${cmp}`,
      );
    }
  }
  result.differential = { milp, results: diffResults };
  console.log('   (a single-byte input cannot reach the model minimum; the minima come from sparse multi-byte');
  console.log('    inputs. Concrete single-byte trails are still never below the model, as they must not be.)');
  console.log('\n6. round constants');
  const cs = constantScan(analysisProfiles);
  result.constants = cs;
  for (const r of Object.values(cs)) {
    console.log(
      `   cols=${r.cols} rounds=${r.schedule}: ${r.constantBytes} of ${r.stateBytes} bytes (${r.coverage}%) get a constant; ` +
        `${r.distinctConstants}/${r.schedule} distinct; weight ${r.minWeight}..${r.maxWeight}; ` +
        `GF(2) rank ${r.rank}/${r.schedule}`,
    );
  }
  console.log('\n7. trail audit: what a witness certifies');
  const ddt = ddtTable();
  let maxDDT = 0;
  for (let a = 1; a < 256; a++) for (let b = 0; b < 256; b++) if (ddt[a][b] > maxDDT) maxDDT = ddt[a][b];
  result.maxDDT = maxDDT;
  for (const file of ['witness-cols32-r7.json', 'witness-cols32-r12.json', 'witness-cols32-r24.json']) {
    const p = path.join(here, file);
    if (!fs.existsSync(p)) continue;
    const r = trailAudit(p, maxDDT);
    result.witness[file] = r;
    console.log(
      `   ${file}: ${r.counted} active (declared ${r.declared}${r.consistent ? '' : ', MISMATCH'}), ` +
        `per-round ${r.perRound.join(',')}`,
    );
    console.log(
      `     max DDT entry ${r.maxDDT} -> any trail with this support has probability <= 2^${r.log2TrailBound.toFixed(1)} ` +
        `(${r.trailBits.toFixed(0)} trail bits)`,
    );
  }

  console.log('\n8. rotational-XOR: does a fixed input delta give a constant output difference?');
  const rotTargets = quick
    ? [{ cols: 32, rounds: 24, key: 'cols32' }]
    : analysisProfiles.map((p) => ({ cols: p.cols, rounds: p.rounds, key: p.key }));
  for (const { cols, rounds, key } of rotTargets) {
    const scan = rotationalXorScan(cols, rounds, true, next, quick ? 4 : 8);
    result.rotationalXor[key] = scan;
    const colRows = scan.rows.filter((r) => r.family === 'colRotate');
    const colDefects = [...new Set(colRows.map((r) => r.defectDistinct))].sort((a, b) => a - b);
    console.log(
      `   cols=${cols} rounds=${rounds}: ${scan.hits.length}/${scan.rows.length} fixed-delta hits; ` +
        `best ${scan.best.family}(${scan.best.param})/${scan.best.delta} had ${scan.best.distinctOutputs}/${scan.samples} distinct outputs`,
    );
    console.log(
      `             column-rotation constant defects: ${colDefects.join(', ')} distinct per schedule ` +
        `(1 would mean a fixed delta survives; ${rounds} means every round differs)`,
    );
  }
  {
    const control = rotationalXorScan(32, 24, false, next, quick ? 4 : 8);
    result.rotationalXor.controlNoConstants = control;
    const names = control.hits.map((h) => `${h.family}(${h.param})/${h.delta}`);
    console.log(
      `   positive control, constants off, cols=32 rounds=24: ${control.hits.length}/${control.rows.length} hits` +
        (names.length ? `  [${[...new Set(names)].join(', ')}]` : '  (THE CONTROL FAILED)'),
    );
  }

  console.log('\n9. algebraic degree of a restricted input subspace (a lower bound, not a proof)');
  const degreeTargets = quick
    ? [{ cols: 32, rounds: 24, key: 'cols32' }]
    : [
        { cols: 4, rounds: 5, key: 'cols4' },
        ...analysisProfiles.map((p) => ({ cols: p.cols, rounds: p.rounds, key: p.key })),
      ];
  for (const { cols, rounds, key } of degreeTargets) {
    const scan = algebraicDegreeScan(cols, rounds, true, next, { k: 10, outputBits: 16, trials: 1 });
    result.algebraicDegree[key] = scan;
    const head = scan.perRound.slice(0, Math.min(6, scan.perRound.length));
    console.log(
      `   cols=${cols} rounds=${rounds}, k=${scan.k}, ${scan.outputBits} output bits: ` +
        `max degree per round ${head.map((r) => r.max).join(',')}${scan.perRound.length > head.length ? ',...' : ''}; ` +
        `final min/max ${scan.finalMin}/${scan.finalMax}`,
    );
    console.log(
      `             max degree reaches k=${scan.k} at round ` +
        `${scan.firstMaxRound === null ? 'not within ' + rounds : scan.firstMaxRound}; ` +
        `no sampled bit below degree ${scan.finalMin} at round ${rounds}`,
    );
  }

  console.log('\n10. clustering budget: how many same-support trails would reach the target?');
  const clusterRows = [
    clusteringBudget(180, 256),
    clusteringBudget(180, 512),
    clusteringBudget(300, 512),
  ];
  result.clustering = { perActive: 6, rows: clusterRows };
  for (const r of clusterRows) {
    console.log(
      `   ${r.active} active S-boxes: ${r.trailBits} trail bits; a 2^-${r.targetBits} differential ` +
        `needs at least 2^${r.extraBits} trails of this support to reach that bound`,
    );
  }
  console.log('   (this is arithmetic on one support pattern, not evidence that such a cluster exists,');
  console.log('    and a real differential can also collect trails with other supports)');

  if (jsonOut) {
    fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(result, null, 2));
    console.log(`\nwrote ${path.resolve(jsonOut)}`);
  }
}

main();
