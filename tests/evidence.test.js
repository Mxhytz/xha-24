'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  audit,
  checkExactWitness,
  checkPartition,
  checkRowBase,
  partitionFloor,
} = require('../analysis/verify_evidence');

test('the recorded evidence is internally consistent', () => {
  const { errors, stats } = audit();
  assert.deepEqual(errors, []);
  assert.ok(stats.files >= 3, 'bounds files are present');
  assert.ok(stats.rows >= 12, 'rows are present');
  assert.ok(stats.witnesses >= 3, 'witnesses are present');
  assert.ok(stats.katRecords >= 40, 'frozen KAT records are present');
  const exact = new Map(
    stats.exact
      .filter((item) => item.cols === 32)
      .map((item) => [item.rounds, item.value]),
  );
  assert.equal(exact.get(7), 52);
  assert.equal(exact.get(12), 90);
  assert.equal(exact.get(24), 180);
});

test('partition arithmetic reproduces the 12 and 24 round floors', () => {
  const exact = new Map([[1, 1], [2, 5], [3, 9], [4, 25], [5, 34], [6, 45], [7, 52]]);
  assert.equal(partitionFloor(12, exact), 90);
  assert.equal(partitionFloor(24, exact), 180);
  assert.equal(partitionFloor(8, exact), 53);
});

test('a witness below a proven lower bound is rejected', () => {
  const row = {
    cols: 32,
    rounds: 8,
    status: 'FEASIBLE',
    active_sboxes: 52,
    lower_bound: 53,
    optimal: false,
  };
  assert.ok(checkRowBase(row, 32).some((error) => error.includes('below the proven lower bound')));
});

test('an optimal row with unequal bounds is rejected', () => {
  const row = {
    cols: 32,
    rounds: 8,
    status: 'OPTIMAL',
    active_sboxes: 60,
    lower_bound: 53,
    optimal: true,
  };
  assert.ok(checkRowBase(row, 32).some((error) => error.includes('unequal bounds')));
});

test('a weakened lower bound is rejected by the partition check', () => {
  const row = {
    cols: 32,
    rounds: 12,
    status: 'FEASIBLE',
    active_sboxes: 95,
    lower_bound: 89,
    optimal: false,
  };
  const exact = new Map([[6, 45]]);
  assert.ok(checkPartition(row, exact).some((error) => error.includes('weaker than')));
});

test('an exact witness above the partition floor is not accepted as exact', () => {
  const witness = {
    cols: 32,
    rounds: 12,
    active_sboxes: 91,
    certified_lower_bound: 91,
  };
  const row = { cols: 32, rounds: 12, lower_bound: 91 };
  const errors = checkExactWitness('fake.json', witness, row, new Map([[6, 45]]));
  assert.ok(errors.some((error) => error.includes('partition floor')));
});

test('a witness at the partition floor is accepted as exact', () => {
  const witness = {
    cols: 32,
    rounds: 12,
    active_sboxes: 90,
    certified_lower_bound: 90,
  };
  const row = { cols: 32, rounds: 12, lower_bound: 90 };
  assert.deepEqual(checkExactWitness('fake.json', witness, row, new Map([[6, 45]])), []);
});

test('an incumbent without a trail is rejected', () => {
  const row = {
    cols: 32,
    rounds: 8,
    status: 'FEASIBLE',
    active_sboxes: 60,
    lower_bound: 53,
    optimal: false,
  };
  assert.ok(checkRowBase(row, 32).some((error) => error.includes('needs a trail')));
});

test('a one-round trail that breaks the branch constraint is rejected', () => {
  const row = {
    cols: 4,
    rounds: 1,
    status: 'FEASIBLE',
    active_sboxes: 1,
    lower_bound: 1,
    optimal: false,
    trail: [[0], [1]],
  };
  assert.ok(checkRowBase(row, 4).some((error) => error.includes('branch')));
});
