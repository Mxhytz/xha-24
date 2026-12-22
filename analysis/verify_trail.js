'use strict';

/**
 * Independent verifier for an active-S-box witness produced by the MILP model.
 *
 * This deliberately re-implements the constraint check from scratch, in a
 * different language and a different data layout, so a solver bug (or a
 * modelling bug) cannot silently certify a wrong number.
 *
 * Usage:
 *   node analysis/verify_trail.js analysis/witness-cols32-r24.json
 *
 * Exit code 0 = witness is valid and the count matches; 1 = invalid.
 */

const fs = require('node:fs');

const BRANCH = 5;
const OFFSETS = [0, 1, 2, 3];

function verify({ cols, rounds, active_sboxes, trail }) {
  const n = 4 * cols;
  const errors = [];

  if (!Array.isArray(trail) || trail.length !== rounds + 1) {
    return [`trail must have ${rounds + 1} rounds, got ${Array.isArray(trail) ? trail.length : typeof trail}`];
  }

  // Normalise each round to a Set of indices.
  const sets = trail.map((round, r) => {
    const s = new Set();
    for (const i of round) {
      if (!Number.isInteger(i) || i < 0 || i >= n) errors.push(`round ${r}: index ${i} out of range`);
      else s.add(i);
    }
    return s;
  });

  // Nonzero input.
  if (sets[0].size === 0) errors.push('input activity is empty (a trail must start nonzero)');

  // Per-round MixColumns branch constraints.
  for (let r = 0; r < rounds; r++) {
    for (let c = 0; c < cols; c++) {
      const a = OFFSETS.map((off, i) => sets[r].has(i * cols + ((c + off) % cols)));
      const b = [0, 1, 2, 3].map((i) => sets[r + 1].has(i * cols + c));
      const any = a.some(Boolean) || b.some(Boolean);
      if (!any) continue;
      // d must be 1: enforce the MDS branch number.
      const weight = a.filter(Boolean).length + b.filter(Boolean).length;
      if (weight < BRANCH) {
        errors.push(
          `round ${r}, column ${c}: weight ${weight} < branch ${BRANCH} ` +
            `(a=[${a.map(Number)}], b=[${b.map(Number)}])`,
        );
      }
      // If the column is active, every byte on both sides must be "covered"
      // by the dummy d; in trail terms this means b nonempty iff a nonempty is
      // not required, but activity must not vanish: b empty with a nonempty is
      // already caught by the weight check (max a weight is 4 < 5).
    }
  }

  // Count.
  const counted = sets.slice(0, rounds).reduce((acc, s) => acc + s.size, 0);
  if (counted !== active_sboxes) {
    errors.push(`declared ${active_sboxes} active S-boxes, witness has ${counted}`);
  }

  return errors;
}

module.exports = { verify, BRANCH };

if (require.main === module) {
  const path = process.argv[2];
  if (!path) {
    console.error('usage: node analysis/verify_trail.js <witness.json>');
    process.exit(2);
  }

  const data = JSON.parse(fs.readFileSync(path, 'utf8'));
  const errors = verify(data);

  if (errors.length) {
    console.error(`INVALID witness (${path}):`);
    for (const e of errors.slice(0, 20)) console.error(`  - ${e}`);
    if (errors.length > 20) console.error(`  ... and ${errors.length - 20} more`);
    process.exit(1);
  }

  console.log(
    `valid: cols=${data.cols} rounds=${data.rounds} active S-boxes=${data.active_sboxes} ` +
      `(per-round: ${data.trail.slice(0, data.rounds).map((r) => r.length).join(',')})`,
  );
}
