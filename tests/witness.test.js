'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { verify } = require('../analysis/verify_trail');

const here = path.join(__dirname, '..', 'analysis');
const load = (name) => JSON.parse(fs.readFileSync(path.join(here, name), 'utf8'));

// Exact small-round minima at cols = 32, from analysis/bounds-cols32.json and
// the recorded witnesses. The partition bounds use these as building blocks:
// f(12) >= 2 * f(6) and f(24) >= 4 * f(6).
const F6 = 45;
const F7 = 52;

test('recorded witnesses are valid and declare the expected counts', () => {
  const cases = [
    ['witness-cols32-r7.json', 7, F7],
    ['witness-cols32-r12.json', 12, 90],
    ['witness-cols32-r24.json', 24, 180],
  ];
  for (const [file, rounds, active] of cases) {
    const data = load(file);
    assert.equal(data.cols, 32, file);
    assert.equal(data.rounds, rounds, file);
    assert.equal(data.active_sboxes, active, file);
    const errors = verify(data);
    assert.deepEqual(errors, [], `${file}: ${errors.join('; ')}`);
  }
});

test('partition arithmetic reproduces the exact 12 and 24 round minima', () => {
  assert.equal(2 * F6, 90);
  assert.equal(4 * F6, 180);
  assert.ok(F7 >= F6, 'the minimum is monotone in the round count');
});

test('the witness verifier rejects corrupted trails', () => {
  const valid = load('witness-cols32-r7.json');

  const wrongCount = structuredClone(valid);
  wrongCount.active_sboxes += 1;
  assert.ok(verify(wrongCount).some((error) => error.includes('declared')));

  const short = structuredClone(valid);
  short.trail.pop();
  assert.ok(verify(short).some((error) => error.includes('must have')));

  const branch = { cols: 4, rounds: 1, active_sboxes: 1, trail: [[0], [1]] };
  assert.ok(verify(branch).some((error) => error.includes('branch')));
});
