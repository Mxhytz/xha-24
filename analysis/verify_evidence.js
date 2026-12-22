'use strict';

/**
 * Mechanical consistency check for the evidence artifacts.
 *
 * This is not a cryptanalytic proof. It checks that the recorded bounds,
 * witnesses and frozen vectors do not contradict each other or the code:
 *
 *   - every row is well formed and no witness is below a proven lower bound;
 *   - an "optimal" row really has equal upper and lower bounds;
 *   - a recorded trail verifies with the independent trail checker;
 *   - the 12- and 24-round exact values are backed by a verified witness that
 *     meets the partition floor, not by an incumbent;
 *   - every recorded lower bound is at least the partition floor implied by
 *     the smaller exact minima;
 *   - the windows table, the AES 4x4 validation values and the frozen KATs
 *     agree with the claims they support.
 *
 * A pass means the evidence is internally consistent. It does not mean the
 * solver's proofs are correct, the permutation is secure, or the design has
 * been reviewed. Those limits are stated in docs/15-assurance-case.md.
 *
 * Usage:
 *   node analysis/verify_evidence.js
 *
 * Exit code 0 = consistent, 1 = at least one contradiction, 2 = bad input.
 */

const fs = require('node:fs');
const path = require('node:path');

const { verify } = require('./verify_trail');
const { PROFILES } = require('../src');

const ROOT = path.resolve(__dirname, '..');
const ANALYSIS = path.join(ROOT, 'analysis');
const WITNESSES = [
  'witness-cols32-r7.json',
  'witness-cols32-r12.json',
  'witness-cols32-r24.json',
];
const KAT_GROUPS = ['hash', 'xof', 'mac', 'aead', 'siv', 'commit', 'sc'];
const STATUSES = new Set(['OPTIMAL', 'FEASIBLE', 'UNKNOWN']);

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function isHex(value) {
  return typeof value === 'string' && /^[0-9a-f]*$/.test(value);
}

function isNonNegativeInt(value) {
  return Number.isInteger(value) && value >= 0;
}

function partitionFloor(rounds, exact) {
  const dp = new Array(rounds + 1).fill(-1);
  dp[0] = 0;
  for (let r = 1; r <= rounds; r++) {
    for (const [length, value] of exact) {
      if (length < 1 || length >= rounds) continue;
      if (length <= r && dp[r - length] >= 0) {
        dp[r] = Math.max(dp[r], dp[r - length] + value);
      }
    }
  }
  return dp[rounds];
}

function checkRowBase(row, fileCols) {
  const errors = [];
  const where = `${fileCols}/${row.rounds}`;

  if (row.cols !== fileCols) {
    errors.push(`${where}: cols ${row.cols} does not match the file`);
  }
  if (!Number.isInteger(row.rounds) || row.rounds < 1) {
    errors.push(`${where}: rounds must be a positive integer`);
  }
  if (!STATUSES.has(row.status)) {
    errors.push(`${where}: unknown status ${row.status}`);
  }
  if (row.active_sboxes !== null && !isNonNegativeInt(row.active_sboxes)) {
    errors.push(`${where}: active_sboxes must be null or a non-negative integer`);
  }
  if (row.lower_bound !== null && !isNonNegativeInt(row.lower_bound)) {
    errors.push(`${where}: lower_bound must be null or a non-negative integer`);
  }
  if (
    isNonNegativeInt(row.active_sboxes)
    && isNonNegativeInt(row.lower_bound)
    && row.active_sboxes < row.lower_bound
  ) {
    errors.push(
      `${where}: witness ${row.active_sboxes} is below the proven lower bound ${row.lower_bound}`,
    );
  }

  if (row.optimal) {
    if (row.status !== 'OPTIMAL') {
      errors.push(`${where}: optimal is true but status is ${row.status}`);
    }
    if (!isNonNegativeInt(row.active_sboxes) || !isNonNegativeInt(row.lower_bound)) {
      errors.push(`${where}: an optimal row needs both bounds`);
    } else if (row.active_sboxes !== row.lower_bound) {
      errors.push(
        `${where}: optimal row has unequal bounds ${row.active_sboxes} / ${row.lower_bound}`,
      );
    }
  } else if (row.status === 'OPTIMAL') {
    errors.push(`${where}: status is OPTIMAL but optimal is false`);
  }

  if (row.status === 'FEASIBLE' && !isNonNegativeInt(row.active_sboxes)) {
    errors.push(`${where}: a feasible row needs a witness`);
  }
  if (isNonNegativeInt(row.active_sboxes) && !row.trail) {
    errors.push(`${where}: an incumbent needs a trail`);
  }

  if (row.trail) {
    const trailErrors = verify(row);
    for (const error of trailErrors) errors.push(`${where}: ${error}`);
  }

  return errors;
}

function checkPartition(row, exact) {
  const errors = [];
  if (!isNonNegativeInt(row.lower_bound) || !Number.isInteger(row.rounds)) return errors;

  const smaller = new Map(
    [...exact].filter(([rounds]) => rounds >= 1 && rounds < row.rounds),
  );
  const floor = partitionFloor(row.rounds, smaller);
  if (floor < 0) return errors;
  if (row.lower_bound < floor) {
    errors.push(
      `${row.cols}/${row.rounds}: lower bound ${row.lower_bound} is weaker than ` +
        `the partition floor ${floor} from ${JSON.stringify([...smaller])}`,
    );
  }
  return errors;
}

function checkExactWitness(file, witness, row, exact) {
  const errors = [];
  const smaller = new Map(
    [...exact].filter(([rounds]) => rounds >= 1 && rounds < witness.rounds),
  );
  const floor = partitionFloor(witness.rounds, smaller);
  if (witness.active_sboxes !== floor) {
    errors.push(
      `${file}: witness ${witness.active_sboxes} does not meet the partition floor ${floor}`,
    );
  }
  if (row.lower_bound !== floor) {
    errors.push(
      `${file}: row lower bound ${row.lower_bound} is not the partition floor ${floor}`,
    );
  }
  if (witness.active_sboxes !== row.lower_bound) {
    errors.push(
      `${file}: exact witness ${witness.active_sboxes} does not meet the row lower bound ${row.lower_bound}`,
    );
  }
  if (witness.certified_lower_bound !== row.lower_bound) {
    errors.push(
      `${file}: certified_lower_bound ${witness.certified_lower_bound} does not match the row`,
    );
  }
  return errors;
}

function audit() {
  const errors = [];
  const stats = {
    files: 0,
    rows: 0,
    optimal: 0,
    witnesses: 0,
    exact: [],
    katRecords: 0,
  };
  const rowsByCols = new Map();

  const files = fs
    .readdirSync(ANALYSIS)
    .filter((name) => /^bounds-cols\d+\.json$/.test(name))
    .sort();

  for (const name of files) {
    const fileCols = Number(name.match(/^bounds-cols(\d+)\.json$/)[1]);
    let rows;
    try {
      rows = readJson(path.join(ANALYSIS, name));
    } catch (error) {
      errors.push(`${name}: cannot parse (${error.message})`);
      continue;
    }
    if (!Array.isArray(rows)) {
      errors.push(`${name}: expected an array of rows`);
      continue;
    }
    stats.files++;
    if (!rowsByCols.has(fileCols)) rowsByCols.set(fileCols, []);
    const seen = new Set();
    for (const row of rows) {
      stats.rows++;
      if (seen.has(row.rounds)) errors.push(`${name}: duplicate row for ${row.rounds} rounds`);
      seen.add(row.rounds);
      rowsByCols.get(fileCols).push(row);
      errors.push(...checkRowBase(row, fileCols));
    }
  }

  const exactByCols = new Map();
  for (const [cols, rows] of rowsByCols) {
    const exact = new Map();
    for (const row of rows) {
      if (row.optimal && row.status === 'OPTIMAL' && row.active_sboxes === row.lower_bound) {
        exact.set(row.rounds, row.active_sboxes);
        stats.optimal++;
      }
    }
    exactByCols.set(cols, exact);
  }

  for (const file of WITNESSES) {
    const full = path.join(ANALYSIS, file);
    if (!fs.existsSync(full)) {
      errors.push(`${file}: missing witness`);
      continue;
    }
    let witness;
    try {
      witness = readJson(full);
    } catch (error) {
      errors.push(`${file}: cannot parse (${error.message})`);
      continue;
    }
    stats.witnesses++;
    for (const error of verify(witness)) errors.push(`${file}: ${error}`);

    const rows = rowsByCols.get(witness.cols) || [];
    const row = rows.find((candidate) => candidate.rounds === witness.rounds);
    if (!row) {
      errors.push(`${file}: no bounds row for ${witness.cols}/${witness.rounds}`);
      continue;
    }
    if (
      isNonNegativeInt(row.lower_bound)
      && witness.active_sboxes < row.lower_bound
    ) {
      errors.push(
        `${file}: witness ${witness.active_sboxes} is below the row lower bound ${row.lower_bound}`,
      );
    }
    if (
      witness.rounds === 7
      && witness.active_sboxes !== row.active_sboxes
    ) {
      errors.push(`${file}: witness count does not match the row`);
    }
    if (witness.rounds === 12 || witness.rounds === 24) {
      const exact = exactByCols.get(witness.cols) || new Map();
      errors.push(...checkExactWitness(file, witness, row, exact));
      exact.set(witness.rounds, witness.active_sboxes);
    }
  }

  for (const [cols, rows] of rowsByCols) {
    const exact = exactByCols.get(cols) || new Map();
    for (const row of rows) errors.push(...checkPartition(row, exact));
  }

  const windowsFile = path.join(ANALYSIS, 'windows-cols32.json');
  if (fs.existsSync(windowsFile)) {
    const windows = readJson(windowsFile);
    const rows = rowsByCols.get(32) || [];
    for (const [rounds, value] of Object.entries(windows)) {
      const row = rows.find((candidate) => candidate.rounds === Number(rounds));
      if (!row) errors.push(`windows-cols32.json: no row for ${rounds} rounds`);
      else if (!row.optimal || row.active_sboxes !== value) {
        errors.push(
          `windows-cols32.json: ${rounds} rounds records ${value}, row has ${row.active_sboxes}`,
        );
      }
    }
  } else {
    errors.push('windows-cols32.json: missing');
  }

  const aes = rowsByCols.get(4) || [];
  for (const [rounds, value] of [[1, 1], [2, 5], [3, 9], [4, 25]]) {
    const row = aes.find((candidate) => candidate.rounds === rounds);
    if (!row) errors.push(`bounds-cols4.json: missing ${rounds}-round AES validation row`);
    else if (!row.optimal || row.active_sboxes !== value) {
      errors.push(
        `bounds-cols4.json: ${rounds} rounds is ${row.active_sboxes}, expected AES value ${value}`,
      );
    }
  }

  const katFile = path.join(ROOT, 'tests', 'kat.json');
  if (!fs.existsSync(katFile)) {
    errors.push('tests/kat.json: missing');
  } else {
    const kat = readJson(katFile);
    if (!kat.meta || !/regression vectors only/.test(kat.meta.status || '')) {
      errors.push('tests/kat.json: meta.status must say these are regression vectors only');
    }
    if (!Array.isArray(kat.roundConstants) || kat.roundConstants.length !== 24) {
      errors.push('tests/kat.json: expected 24 round-constant records');
    } else {
      for (const [index, value] of kat.roundConstants.entries()) {
        if (!isHex(value) || value.length !== 256) {
          errors.push(`tests/kat.json: round constant ${index} is not 128 bytes`);
        }
      }
    }
    if (!Array.isArray(kat.permutation)) {
      errors.push('tests/kat.json: permutation group is missing');
    } else {
      for (const name of Object.keys(PROFILES)) {
        const profile = PROFILES[name];
        const vector = kat.permutation.find(
          (candidate) => candidate.cols === profile.cols && candidate.rounds === profile.rounds,
        );
        if (!vector) {
          errors.push(
            `tests/kat.json: no permutation vector for ${name} ` +
              `(cols=${profile.cols}, rounds=${profile.rounds})`,
          );
        } else if (
          !isHex(vector.input)
          || !isHex(vector.output)
          || vector.input.length !== 8 * profile.cols
          || vector.output.length !== 8 * profile.cols
        ) {
          errors.push(`tests/kat.json: permutation vector for ${name} has the wrong length`);
        }
      }
    }
    for (const group of KAT_GROUPS) {
      const records = kat[group];
      if (!Array.isArray(records) || records.length === 0) {
        errors.push(`tests/kat.json: ${group} group is missing or empty`);
        continue;
      }
      stats.katRecords += records.length;
      const seen = new Set();
      for (const record of records) {
        if (!Object.hasOwn(PROFILES, record.profile)) {
          errors.push(`tests/kat.json: ${group} record has unknown profile ${record.profile}`);
        }
        seen.add(record.profile);
      }
      for (const name of Object.keys(PROFILES)) {
        if (!seen.has(name)) errors.push(`tests/kat.json: ${group} has no ${name} record`);
      }
    }
  }

  if (!fs.existsSync(path.join(ROOT, 'rust', 'tests', 'vectors.txt'))) {
    errors.push('rust/tests/vectors.txt: missing');
  }

  stats.exact = [...exactByCols.entries()]
    .flatMap(([cols, exact]) => [...exact.entries()].map(([rounds, value]) => ({ cols, rounds, value })))
    .sort((a, b) => a.cols - b.cols || a.rounds - b.rounds);
  return { errors, stats, rowsByCols };
}

module.exports = {
  audit,
  checkExactWitness,
  checkRowBase,
  checkPartition,
  partitionFloor,
};

if (require.main === module) {
  const { errors, stats } = audit();
  if (errors.length > 0) {
    console.error(`evidence consistency check failed with ${errors.length} problem(s):`);
    for (const error of errors) console.error(`  ${error}`);
    process.exit(1);
  }
  console.log(
    `evidence consistency check passed: ${stats.files} bounds files, ` +
      `${stats.rows} rows, ${stats.optimal} model-relative optima, ` +
      `${stats.witnesses} witnesses, ${stats.katRecords} KAT records`,
  );
  console.log(
    `exact minima in the active-S-box model: ${stats.exact
      .map(({ cols, rounds, value }) => `f_${cols}(${rounds})=${value}`)
      .join(', ')}`,
  );
}
