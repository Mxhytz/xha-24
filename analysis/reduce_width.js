'use strict';

/**
 * Check the column-reduction lemma on a concrete witness.
 *
 * Lemma. Fix `d | cols` with `d >= 4`. Map byte index `i = row·cols + col` of a
 * `cols`-wide trail to `row·d + (col mod d)`. The image is a valid `d`-wide
 * trail, and it has no more active S-boxes than the original.
 *
 * Why it holds: ShiftRows is `c -> (c + off) mod cols`, and reducing modulo `d`
 * commutes with it, because `off < d` and `d | cols`. MixColumns is per column;
 * merging columns can only add activity, so a merged column that is active
 * has weight at least that of any one of its constituents (hence >= 5), and
 * every merged entry is still bounded by the merged dummy.
 *
 * Consequence: f_d(R) <= f_cols(R) for every `d | cols`, `d >= 4`. Since
 * `4 | 32, 64, 128`, the AES-width (cols=4) minimum is a valid *lower* bound
 * for every XHA-24 profile, the only width-independent anchor available.
 *
 * This script is a check of the lemma on one trail, not a proof of it. It
 * fails loudly if the reduced trail violates a branch constraint or if the
 * count increases.
 *
 * Usage:
 *   node analysis/reduce_width.js analysis/witness-cols32-r12.json         # d=4
 *   node analysis/reduce_width.js analysis/witness-cols32-r12.json 8
 *
 * Exit code 0 = reduction is valid; 1 = lemma violated (bug in the argument or
 * in the witness).
 */

const fs = require('node:fs');

const BRANCH = 5;
const OFFSETS = [0, 1, 2, 3];

function reduceWitness({ cols, rounds, trail }, d) {
  const sets = trail.map((round) => new Set(round));
  const out = [];
  for (let r = 0; r <= rounds; r++) {
    const s = new Set();
    for (const i of sets[r]) {
      const row = Math.floor(i / cols);
      const col = i % cols;
      s.add(row * d + (col % d));
    }
    out.push(s);
  }
  return out;
}

function checkReduced(sets, d, rounds) {
  const errors = [];
  if (sets[0].size === 0) errors.push('reduced input activity is empty');

  for (const [r, s] of sets.entries()) {
    for (const i of s) {
      if (i < 0 || i >= 4 * d) errors.push(`round ${r}: reduced index ${i} out of range`);
    }
  }

  for (let r = 0; r < rounds; r++) {
    for (let c = 0; c < d; c++) {
      const a = OFFSETS.map((off, i) => sets[r].has(i * d + ((c + off) % d)));
      const b = [0, 1, 2, 3].map((i) => sets[r + 1].has(i * d + c));
      if (!a.some(Boolean) && !b.some(Boolean)) continue;
      const weight = a.filter(Boolean).length + b.filter(Boolean).length;
      if (weight < BRANCH) {
        errors.push(
          `round ${r}, column ${c}: weight ${weight} < branch ${BRANCH} ` +
            `(a=[${a.map(Number)}], b=[${b.map(Number)}])`,
        );
      }
    }
  }
  return errors;
}

const path = process.argv[2];
const d = Number(process.argv[3] || 4);
if (!path || !Number.isInteger(d) || d < 4) {
  console.error('usage: node analysis/reduce_width.js <witness.json> [d>=4]');
  process.exit(2);
}

const data = JSON.parse(fs.readFileSync(path, 'utf8'));
const { cols, rounds, active_sboxes } = data;

if (cols % d !== 0) {
  console.error(`cols=${cols} is not a multiple of d=${d}; the lemma does not apply`);
  process.exit(2);
}

const reduced = reduceWitness(data, d);
const errors = checkReduced(reduced, d, rounds);

const before = data.trail.slice(0, rounds).reduce((n, r) => n + r.length, 0);
const after = reduced.slice(0, rounds).reduce((n, s) => n + s.size, 0);

if (errors.length) {
  console.error(`INVALID reduction (${path}, cols=${cols} -> d=${d}):`);
  for (const e of errors.slice(0, 20)) console.error(`  - ${e}`);
  process.exit(1);
}
if (after > before) {
  console.error(`INVALID reduction: ${after} active S-boxes after reduction > ${before} before`);
  process.exit(1);
}
if (data.active_sboxes !== before) {
  console.error(`witness declares ${data.active_sboxes} but has ${before}; run verify_trail.js first`);
  process.exit(1);
}

console.log(
  `ok: cols=${cols} (${active_sboxes} active) -> cols=${d} (${after} active), every branch constraint holds`,
);
console.log(`  so f_${d}(${rounds}) <= ${after} <= ${before} = this trail's count`);
