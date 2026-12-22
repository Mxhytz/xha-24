'use strict';

/**
 * Diffusion analysis (NOT a security proof).
 *
 * Two measurements:
 *
 *  1. Influence: for each input byte position, how many output byte positions
 *     can depend on it after r rounds. Exact (uses only the position structure
 *     of ShiftRows/MixColumns) and exposes a decomposing linear layer.
 *
 *  2. Differential activity: flip one input byte in a pseudo-random state and
 *     count how many state bytes differ after each round. A concrete trail,
 *     not the minimum over all trails.
 *
 * Neither measurement bounds differential/linear trail weight. That needs the
 * MILP model in analysis/milp_active_sboxes.py.
 *
 * Run: node scripts/analyse-diffusion.js
 */

const { applyRound, roundConstantsFor } = require('../src/permutation');

function prng(seed, n) {
  let x = seed >>> 0;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

function countDiff(a, b) {
  let n = 0;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) n++;
  return n;
}

/** Propagate the set of byte positions that can depend on the input. */
function influenceRound(affected, cols) {
  // SubBytes preserves positions; ShiftRows maps (r,c) -> (r, c-r mod cols).
  const shifted = new Set();
  for (const idx of affected) {
    const r = Math.floor(idx / cols);
    const c = idx % cols;
    shifted.add(r * cols + (((c - r) % cols) + cols) % cols);
  }
  // MixColumns: one active byte activates the whole 4-byte column.
  const out = new Set(shifted);
  for (let c = 0; c < cols; c++) {
    let hit = false;
    for (let r = 0; r < 4; r++) {
      if (shifted.has(r * cols + c)) {
        hit = true;
        break;
      }
    }
    if (hit) for (let r = 0; r < 4; r++) out.add(r * cols + c);
  }
  return out;
}

function influenceProfile(cols, rounds) {
  const size = 4 * cols;
  const perRound = Array.from({ length: rounds + 1 }, () => []);
  for (let pos = 0; pos < size; pos++) {
    let affected = new Set([pos]);
    perRound[0].push(affected.size);
    for (let r = 1; r <= rounds; r++) {
      affected = influenceRound(affected, cols);
      perRound[r].push(affected.size);
    }
  }
  return perRound.map((xs) => ({ min: Math.min(...xs), max: Math.max(...xs) }));
}

function differentialProfile(cols, rounds, samples = 3) {
  const size = 4 * cols;
  const rc = roundConstantsFor(rounds, cols);
  const perRound = Array.from({ length: rounds + 1 }, () => []);
  for (let pos = 0; pos < size; pos++) {
    for (let s = 0; s < samples; s++) {
      const base = prng(0x9e37 + pos * 131 + s * 7919, size);
      const a = base.slice();
      const b = base.slice();
      b[pos] ^= 0x01;
      perRound[0].push(countDiff(a, b));
      for (let r = 1; r <= rounds; r++) {
        applyRound(a, cols, r - 1, rc);
        applyRound(b, cols, r - 1, rc);
        perRound[r].push(countDiff(a, b));
      }
    }
  }
  return perRound.map((xs) => ({
    min: Math.min(...xs),
    max: Math.max(...xs),
    mean: xs.reduce((p, c) => p + c, 0) / xs.length,
  }));
}

function firstFull(list, size) {
  for (let r = 0; r < list.length; r++) if (list[r].min === size) return r;
  return null;
}

// cols and rounds come from the profile table, so this cannot drift from the code
const PROFILES = Object.values(require('../src/index').PROFILES).map((p) => [p.cols, p.rounds]);

for (const [cols, rounds] of PROFILES) {
  const size = 4 * cols;
  const inf = influenceProfile(cols, rounds);
  const dif = differentialProfile(cols, rounds);

  console.log(`\n=== cols=${cols}  state=${size} bytes (${size * 8} bits)  rounds=${rounds} ===`);
  console.log('round | influence min/max | differing bytes min / mean / max');
  for (let r = 0; r <= rounds; r++) {
    if (r <= 8 || r % 4 === 0 || r === rounds) {
      const mark = inf[r].min === size ? '  <- full influence' : '';
      console.log(
        `${String(r).padStart(5)} | ${String(inf[r].min).padStart(6)} /${String(inf[r].max).padStart(5)} |` +
          ` ${String(dif[r].min).padStart(5)} / ${dif[r].mean.toFixed(1).padStart(6)} / ${String(dif[r].max).padStart(5)}${mark}`,
      );
    }
  }
  console.log(`first round with full influence: ${firstFull(inf, size)}`);
}
