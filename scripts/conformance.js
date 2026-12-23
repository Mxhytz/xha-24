'use strict';

/**
 * Non-normative conformance candidate runner.
 *
 * This checks that the frozen specification candidate, the known-answer
 * vectors and the reference implementation still agree. It is a consistency
 * and packaging check, not a security review, not a constant-time test and not
 * a standard.
 *
 * Checks performed:
 *   - the three SHA-256 rows in docs/18-spec-freeze-candidate.md match the
 *     frozen specification and both vector files;
 *   - tests/kat.json has the expected schema, profile coverage and field
 *     lengths;
 *   - rust/tests/vectors.txt has the expected 48-record operation mix;
 *   - the 24 round-constant blocks are re-derived from the splitmix64 rule in
 *     the specification and match tests/kat.json;
 *   - all 48 operation vectors are reproduced (including open round-trips for
 *     AEAD, SIV, commit and SC), for 72 vector checks in total.
 *
 * Usage:
 *   node scripts/conformance.js [--impl PATH] [--json]
 *
 * Without --impl the runner checks the reference implementation in src/. With
 * --impl it loads another CommonJS module that exposes the same public
 * operation names (permute, hash, xof, mac, seal, open, sivSeal, sivOpen,
 * commitSeal, commitOpen, scSeal, scOpen).
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const FREEZE_DOC = 'docs/18-spec-freeze-candidate.md';
const KAT_FILE = 'tests/kat.json';
const RUST_VECTORS_FILE = 'rust/tests/vectors.txt';
const EXPECTED_FROZEN = Object.freeze([
  'docs/03-spec-draft.md',
  KAT_FILE,
  RUST_VECTORS_FILE,
]);
const PROFILES = Object.freeze({
  '256': Object.freeze({ cols: 32, rounds: 24 }),
  '256h': Object.freeze({ cols: 32, rounds: 48 }),
  '512': Object.freeze({ cols: 64, rounds: 48 }),
  '1024': Object.freeze({ cols: 128, rounds: 96 }),
});
const OPERATION_GROUPS = Object.freeze({
  hash: 12,
  xof: 4,
  mac: 4,
  aead: 12,
  siv: 4,
  commit: 4,
  sc: 4,
});
const RUST_GROUPS = Object.freeze({
  permute: 4,
  hash: 12,
  xof: 4,
  mac: 4,
  aead: 12,
  siv: 4,
  commit: 4,
  sc: 4,
});
const REQUIRED_METHODS = Object.freeze([
  'permute',
  'hash',
  'xof',
  'mac',
  'seal',
  'open',
  'sivSeal',
  'sivOpen',
  'commitSeal',
  'commitOpen',
  'scSeal',
  'scOpen',
]);
const MANIFEST_ROW = /^\|\s*`([^`]+)`\s*\|\s*`([0-9a-f]{64})`\s*\|/gm;
const HEX_LOWER = /^[0-9a-f]*$/;
const HEX_EVEN_LOWER = /^(?:[0-9a-f]{2})*$/;

const GOLDEN_GAMMA = 0x9e3779b97f4a7c15n;
const MASK64 = 0xffffffffffffffffn;

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function toHex(bytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  return Buffer.from(bytes).toString('hex');
}

function fromHex(hex) {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function splitmix64Next(state) {
  state = (state + GOLDEN_GAMMA) & MASK64;
  let z = state;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return [state, z ^ (z >> 31n)];
}

function roundConstantsFromSpec(rounds = 24, cols = 32) {
  const blockBytes = 4 * cols;
  const words = Math.ceil(blockBytes / 8);
  let state = 0n;
  const out = [];
  for (let r = 0; r < rounds; r++) {
    const block = new Uint8Array(blockBytes);
    for (let w = 0; w < words; w++) {
      let z;
      [state, z] = splitmix64Next(state);
      for (let j = 0; j < 8 && w * 8 + j < blockBytes; j++) {
        block[w * 8 + j] = Number((z >> BigInt(8 * j)) & 0xffn);
      }
    }
    out.push(toHex(block));
  }
  return out;
}

function checkManifest(root = ROOT) {
  const errors = [];
  const docPath = path.join(root, FREEZE_DOC);
  const manifest = {};
  let candidate = null;
  if (!fs.existsSync(docPath)) {
    errors.push(`${FREEZE_DOC}: missing`);
    return { errors, candidate, manifest, files: 0 };
  }
  const text = fs.readFileSync(docPath, 'utf8');
  const title = text.match(/^# Specification freeze candidate:\s*(\S+)/m);
  if (title) candidate = title[1];
  else errors.push(`${FREEZE_DOC}: no candidate identifier heading`);

  const rows = [...text.matchAll(MANIFEST_ROW)].map((match) => ({
    file: match[1],
    hash: match[2],
  }));
  for (const row of rows) {
    if (Object.hasOwn(manifest, row.file)) {
      errors.push(`${FREEZE_DOC}: duplicate manifest row for ${row.file}`);
    }
    manifest[row.file] = row.hash;
  }
  for (const file of EXPECTED_FROZEN) {
    if (!Object.hasOwn(manifest, file)) {
      errors.push(`${FREEZE_DOC}: no manifest row for ${file}`);
    }
  }
  for (const file of Object.keys(manifest)) {
    if (!EXPECTED_FROZEN.includes(file)) {
      errors.push(`${FREEZE_DOC}: unexpected manifest row for ${file}`);
    }
  }

  let files = 0;
  for (const file of EXPECTED_FROZEN) {
    const expected = manifest[file];
    if (!expected) continue;
    const full = path.join(root, file);
    if (!fs.existsSync(full)) {
      errors.push(`${file}: frozen file is missing`);
      continue;
    }
    const actual = sha256(fs.readFileSync(full));
    if (actual !== expected) {
      errors.push(`${file}: SHA-256 ${actual} does not match pinned ${expected}`);
    } else {
      files++;
    }
  }
  return { errors, candidate, manifest, files };
}

function checkHexField(record, field, bytes, where, errors) {
  const value = record[field];
  if (typeof value !== 'string' || !HEX_LOWER.test(value) || value.length !== bytes * 2) {
    errors.push(`${where}: ${field} must be ${bytes} bytes of lowercase hex`);
    return null;
  }
  return value;
}

function checkVariableHexField(record, field, where, errors) {
  const value = record[field];
  if (typeof value !== 'string' || !HEX_EVEN_LOWER.test(value)) {
    errors.push(`${where}: ${field} must be even-length lowercase hex`);
    return null;
  }
  return value;
}

function validateKatSchema(kat) {
  const errors = [];
  if (!kat || typeof kat !== 'object' || Array.isArray(kat)) {
    return {
      errors: ['tests/kat.json: top level must be an object'],
      stats: { roundConstants: 0, permutation: 0, operationRecords: 0 },
    };
  }
  if (!kat.meta || typeof kat.meta !== 'object') {
    errors.push('tests/kat.json: meta object is missing');
  } else {
    if (typeof kat.meta.name !== 'string') errors.push('tests/kat.json: meta.name must be a string');
    if (typeof kat.meta.version !== 'string') errors.push('tests/kat.json: meta.version must be a string');
    if (
      typeof kat.meta.status !== 'string' ||
      !kat.meta.status.includes('regression vectors only')
    ) {
      errors.push('tests/kat.json: meta.status must say these are regression vectors only');
    }
  }

  let roundConstantCount = 0;
  if (!Array.isArray(kat.roundConstants) || kat.roundConstants.length !== 24) {
    errors.push('tests/kat.json: roundConstants must contain exactly 24 blocks');
  } else {
    for (let i = 0; i < kat.roundConstants.length; i++) {
      const value = kat.roundConstants[i];
      if (typeof value !== 'string' || !HEX_LOWER.test(value) || value.length !== 256) {
        errors.push(`tests/kat.json: roundConstants[${i}] must be 128 bytes of lowercase hex`);
      } else {
        roundConstantCount++;
      }
    }
  }

  let permutationCount = 0;
  if (!Array.isArray(kat.permutation) || kat.permutation.length !== 4) {
    errors.push('tests/kat.json: permutation must contain exactly 4 profile records');
  } else {
    const seen = new Set();
    for (let i = 0; i < kat.permutation.length; i++) {
      const record = kat.permutation[i];
      const where = `tests/kat.json: permutation[${i}]`;
      if (!record || typeof record !== 'object') {
        errors.push(`${where} must be an object`);
        continue;
      }
      const match = Object.entries(PROFILES).find(
        ([, p]) => p.cols === record.cols && p.rounds === record.rounds,
      );
      if (!match) {
        errors.push(`${where} has unknown cols/rounds ${JSON.stringify([record.cols, record.rounds])}`);
        continue;
      }
      const profileName = match[0];
      if (seen.has(profileName)) errors.push(`${where} duplicates profile ${profileName}`);
      seen.add(profileName);
      const stateBytes = 4 * match[1].cols;
      const input = checkHexField(record, 'input', stateBytes, where, errors);
      const output = checkHexField(record, 'output', stateBytes, where, errors);
      if (input !== null && output !== null) permutationCount++;
    }
    for (const profileName of Object.keys(PROFILES)) {
      if (!seen.has(profileName)) {
        errors.push(`tests/kat.json: permutation is missing profile ${profileName}`);
      }
    }
  }

  let operationRecords = 0;
  for (const [group, expectedCount] of Object.entries(OPERATION_GROUPS)) {
    const records = kat[group];
    if (!Array.isArray(records) || records.length !== expectedCount) {
      errors.push(`tests/kat.json: ${group} must contain exactly ${expectedCount} records`);
      if (!Array.isArray(records)) continue;
    }
    const seen = new Set();
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      const where = `tests/kat.json: ${group}[${i}]`;
      if (!record || typeof record !== 'object') {
        errors.push(`${where} must be an object`);
        continue;
      }
      const profile = PROFILES[record.profile];
      if (!profile) {
        errors.push(`${where} has unknown profile ${JSON.stringify(record.profile)}`);
        continue;
      }
      seen.add(record.profile);
      const cols = profile.cols;
      let key = null;
      let nonce = null;
      let ad = null;
      let message = null;
      let sealed = null;

      if (group === 'hash') {
        if (typeof record.label !== 'string') errors.push(`${where}: label must be a string`);
        message = checkVariableHexField(record, 'message', where, errors);
        checkHexField(record, 'digest', cols, where, errors);
      } else if (group === 'xof') {
        message = checkVariableHexField(record, 'message', where, errors);
        if (!Number.isInteger(record.outLen) || record.outLen < 0) {
          errors.push(`${where}: outLen must be a non-negative integer`);
        } else {
          checkHexField(record, 'output', record.outLen, where, errors);
        }
      } else if (group === 'mac') {
        key = checkHexField(record, 'key', cols, where, errors);
        message = checkVariableHexField(record, 'message', where, errors);
        checkHexField(record, 'tag', cols, where, errors);
      } else if (group === 'aead' || group === 'siv') {
        key = checkHexField(record, 'key', cols, where, errors);
        nonce = checkHexField(record, 'nonce', cols, where, errors);
        ad = checkVariableHexField(record, 'ad', where, errors);
        message = checkVariableHexField(record, 'message', where, errors);
        const expected = message === null ? null : message.length / 2 + cols;
        if (expected !== null) sealed = checkHexField(record, 'sealed', expected, where, errors);
      } else if (group === 'commit') {
        key = checkHexField(record, 'key', cols, where, errors);
        nonce = checkHexField(record, 'nonce', cols, where, errors);
        ad = checkVariableHexField(record, 'ad', where, errors);
        message = checkVariableHexField(record, 'message', where, errors);
        const expected = message === null ? null : message.length / 2 + 3 * cols;
        if (expected !== null) sealed = checkHexField(record, 'sealed', expected, where, errors);
      } else if (group === 'sc') {
        key = checkHexField(record, 'key', cols, where, errors);
        nonce = checkHexField(record, 'nonce', cols, where, errors);
        ad = checkVariableHexField(record, 'ad', where, errors);
        message = checkVariableHexField(record, 'message', where, errors);
        const expected = message === null ? null : message.length / 2 + 1 + 4 * cols;
        if (expected !== null) {
          sealed = checkHexField(record, 'sealed', expected, where, errors);
          if (sealed !== null && !sealed.startsWith('01')) {
            errors.push(`${where}: sealed must start with the XHA-24-SC version byte 01`);
          }
        }
      }

      if (
        record &&
        profile &&
        (group === 'hash' ||
          group === 'xof' ||
          group === 'mac' ||
          group === 'aead' ||
          group === 'siv' ||
          group === 'commit' ||
          group === 'sc')
      ) {
        // Count records whose required fields parsed, even when a later
        // semantic check failed; this makes the summary useful on failure.
        if (
          (group === 'hash' && message !== null) ||
          group === 'xof' ||
          group === 'mac' ||
          group === 'aead' ||
          group === 'siv' ||
          group === 'commit' ||
          group === 'sc'
        ) {
          if (key !== null || nonce !== null || ad !== null || message !== null || sealed !== null || group === 'hash' || group === 'xof') {
            operationRecords++;
          }
        }
      }
    }
    for (const profileName of Object.keys(PROFILES)) {
      if (!seen.has(profileName)) {
        errors.push(`tests/kat.json: ${group} has no ${profileName} record`);
      }
    }
  }

  return {
    errors,
    stats: {
      roundConstants: roundConstantCount,
      permutation: permutationCount,
      operationRecords,
    },
  };
}

function validateRustVectors(text) {
  const errors = [];
  const counts = Object.fromEntries(Object.keys(RUST_GROUPS).map((key) => [key, 0]));
  if (!text.includes('# generated by scripts/gen-rust-vectors.js')) {
    errors.push('rust/tests/vectors.txt: missing generated header');
  }
  if (!text.includes('# source: tests/kat.json')) {
    errors.push('rust/tests/vectors.txt: missing source comment');
  }
  const lines = text.split(/\r?\n/).filter((line) => line.length > 0 && !line.startsWith('#'));
  for (let i = 0; i < lines.length; i++) {
    const first = lines[i].split(/\s+/)[0];
    if (!Object.hasOwn(counts, first)) {
      errors.push(`rust/tests/vectors.txt: line ${i + 1} has unknown record type ${JSON.stringify(first)}`);
    } else {
      counts[first]++;
    }
  }
  for (const [group, expected] of Object.entries(RUST_GROUPS)) {
    if (counts[group] !== expected) {
      errors.push(`rust/tests/vectors.txt: ${group} has ${counts[group]} records, expected ${expected}`);
    }
  }
  return { errors, counts, total: lines.length };
}

function verifyVectors(kat, impl) {
  const failures = [];
  let checks = 0;

  const expectedRoundConstants = roundConstantsFromSpec(24, 32);
  for (let i = 0; i < expectedRoundConstants.length; i++) {
    checks++;
    const actual = Array.isArray(kat.roundConstants) ? kat.roundConstants[i] : undefined;
    if (actual !== expectedRoundConstants[i]) {
      failures.push(`roundConstants[${i}]: does not match the splitmix64 schedule in the specification`);
    }
  }

  function compareCall(name, fn, wantedHex) {
    checks++;
    let got;
    try {
      got = fn();
    } catch (error) {
      failures.push(`${name}: threw ${error.message}`);
      return;
    }
    const gotHex = toHex(got);
    if (gotHex === null) {
      failures.push(`${name}: did not return a Uint8Array`);
    } else if (gotHex !== wantedHex) {
      failures.push(`${name}: output mismatch`);
    }
  }

  for (let i = 0; i < kat.permutation.length; i++) {
    const v = kat.permutation[i];
    compareCall(
      `permutation[${i}] (cols=${v.cols}, rounds=${v.rounds})`,
      () => impl.permute(fromHex(v.input).slice(), v.cols, v.rounds),
      v.output,
    );
  }

  for (let i = 0; i < kat.hash.length; i++) {
    const v = kat.hash[i];
    compareCall(
      `hash[${i}] (${v.profile})`,
      () => impl.hash(v.profile, fromHex(v.message)),
      v.digest,
    );
  }

  for (let i = 0; i < kat.xof.length; i++) {
    const v = kat.xof[i];
    compareCall(
      `xof[${i}] (${v.profile})`,
      () => impl.xof(v.profile, fromHex(v.message), v.outLen),
      v.output,
    );
  }

  for (let i = 0; i < kat.mac.length; i++) {
    const v = kat.mac[i];
    compareCall(
      `mac[${i}] (${v.profile})`,
      () => impl.mac(v.profile, fromHex(v.key), fromHex(v.message)),
      v.tag,
    );
  }

  function checkSealedGroup(group, sealFn, openFn) {
    for (let i = 0; i < kat[group].length; i++) {
      const v = kat[group][i];
      const name = `${group}[${i}] (${v.profile})`;
      const key = fromHex(v.key);
      const nonce = fromHex(v.nonce);
      const ad = fromHex(v.ad);
      const message = fromHex(v.message);
      const sealed = fromHex(v.sealed);
      checks++;
      try {
        const got = sealFn(v, key, nonce, ad, message);
        const gotHex = toHex(got);
        if (gotHex !== v.sealed) {
          failures.push(`${name}: sealed output mismatch`);
          continue;
        }
        const opened = openFn(v, key, nonce, ad, sealed);
        if (opened === null) {
          failures.push(`${name}: open returned null`);
        } else if (toHex(opened) !== v.message) {
          failures.push(`${name}: open output mismatch`);
        }
      } catch (error) {
        failures.push(`${name}: threw ${error.message}`);
      }
    }
  }

  checkSealedGroup(
    'aead',
    (v, key, nonce, ad, message) => impl.seal(v.profile, key, nonce, ad, message),
    (v, key, nonce, ad, sealed) => impl.open(v.profile, key, nonce, ad, sealed),
  );
  checkSealedGroup(
    'siv',
    (v, key, nonce, ad, message) => impl.sivSeal(v.profile, key, nonce, ad, message),
    (v, key, nonce, ad, sealed) => impl.sivOpen(v.profile, key, nonce, ad, sealed),
  );
  checkSealedGroup(
    'commit',
    (v, key, nonce, ad, message) => impl.commitSeal(v.profile, key, nonce, ad, message),
    (v, key, nonce, ad, sealed) => impl.commitOpen(v.profile, key, nonce, ad, sealed),
  );
  checkSealedGroup(
    'sc',
    (v, key, nonce, ad, message) => impl.scSeal(v.profile, key, ad, message, { nonce }),
    (v, key, nonce, ad, sealed) => impl.scOpen(v.profile, key, ad, sealed),
  );

  return { checks, failures };
}

function checkImplementationShape(impl) {
  const errors = [];
  if (!impl || (typeof impl !== 'object' && typeof impl !== 'function')) {
    return ['implementation must export an object with the public operation names'];
  }
  for (const name of REQUIRED_METHODS) {
    if (typeof impl[name] !== 'function') {
      errors.push(`implementation is missing function ${name}`);
    }
  }
  return errors;
}

function runConformance(options = {}) {
  const root = options.root || ROOT;
  const impl = options.impl || require('../src');
  const implementation = options.implementation || 'reference src/index.js';
  const errors = [];
  const manifest = checkManifest(root);
  errors.push(...manifest.errors);

  let kat = null;
  let katErrors = ['tests/kat.json: missing'];
  let katStats = { roundConstants: 0, permutation: 0, operationRecords: 0 };
  const katPath = path.join(root, KAT_FILE);
  if (fs.existsSync(katPath)) {
    try {
      kat = JSON.parse(fs.readFileSync(katPath, 'utf8'));
      const schema = validateKatSchema(kat);
      katErrors = schema.errors;
      katStats = schema.stats;
      errors.push(...katErrors);
    } catch (error) {
      katErrors = [`tests/kat.json: cannot parse (${error.message})`];
      errors.push(...katErrors);
    }
  } else {
    errors.push(...katErrors);
  }

  let rust = { errors: ['rust/tests/vectors.txt: missing'], counts: {}, total: 0 };
  const rustPath = path.join(root, RUST_VECTORS_FILE);
  if (fs.existsSync(rustPath)) {
    rust = validateRustVectors(fs.readFileSync(rustPath, 'utf8'));
    errors.push(...rust.errors);
  } else {
    errors.push(...rust.errors);
  }

  const implErrors = checkImplementationShape(impl);
  errors.push(...implErrors);

  let vectors = { checks: 0, failures: [] };
  if (kat !== null && katErrors.length === 0 && implErrors.length === 0) {
    vectors = verifyVectors(kat, impl);
    errors.push(...vectors.failures);
    if (vectors.checks !== 72) {
      errors.push(`conformance runner expected 72 vector checks, ran ${vectors.checks}`);
    }
  }

  return {
    candidate: manifest.candidate,
    implementation,
    manifest: {
      files: manifest.files,
      expected: EXPECTED_FROZEN.length,
      manifest: manifest.manifest,
    },
    kat: katStats,
    rustVectors: {
      total: rust.total,
      counts: rust.counts,
    },
    vectors: {
      checks: vectors.checks,
      failures: vectors.failures.length,
    },
    errors,
    passed: errors.length === 0,
  };
}

function usage() {
  return `XHA-24 non-normative conformance candidate runner

Usage: node scripts/conformance.js [options]

  --impl PATH   verify another CommonJS implementation with the public
                operation names instead of src/index.js
  --json        machine-readable output
  -h, --help    show this help

The runner verifies the frozen manifest in docs/18-spec-freeze-candidate.md,
the schema and profile coverage of tests/kat.json, the record mix of
rust/tests/vectors.txt, the splitmix64 round constants, and all 48 operation
vectors including open round-trips (72 vector checks total). It is a
consistency check, not a standard, a security review or a constant-time test.`;
}

function parseArgs(argv) {
  const cfg = { json: false, implPath: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      console.log(usage());
      process.exit(0);
    } else if (arg === '--json') {
      cfg.json = true;
    } else if (arg === '--impl') {
      if (i + 1 >= argv.length) throw new Error('--impl needs a path');
      cfg.implPath = argv[++i];
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return cfg;
}

function main() {
  let cfg;
  try {
    cfg = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`error: ${error.message}`);
    console.error();
    console.error(usage());
    process.exit(2);
  }

  let impl;
  let implementation = 'reference src/index.js';
  if (cfg.implPath) {
    const target = path.resolve(process.cwd(), cfg.implPath);
    implementation = target;
    try {
      impl = require(target);
    } catch (error) {
      console.error(`conformance failed: cannot load --impl ${target}: ${error.message}`);
      process.exit(2);
    }
  }

  const result = runConformance({ impl, implementation });
  if (cfg.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.passed) {
    console.log(`conformance candidate: ${result.candidate} (non-normative)`);
    console.log(`manifest: ${result.manifest.files}/${result.manifest.expected} frozen files match the SHA-256 pin`);
    console.log(
      `KAT schema: ${result.kat.roundConstants} round constants, ` +
        `${result.kat.permutation} permutation records, ` +
        `${result.kat.operationRecords} operation records, all profiles covered`,
    );
    console.log(`implementation: ${result.implementation}`);
    console.log(
      `vectors: ${result.vectors.checks} checks passed ` +
        '(24 derived round constants and 48 operation records; open round-trips included)',
    );
    console.log(
      `rust vectors: ${result.rustVectors.total} records ` +
        `(${Object.entries(result.rustVectors.counts).map(([k, v]) => `${v} ${k}`).join(', ')})`,
    );
    console.log('conformance runner passed; this is not a security certification or a standard');
  } else {
    console.error(`conformance runner failed with ${result.errors.length} problem(s):`);
    for (const error of result.errors) console.error(`  ${error}`);
    process.exit(1);
  }
}

module.exports = {
  PROFILES,
  EXPECTED_FROZEN,
  OPERATION_GROUPS,
  RUST_GROUPS,
  roundConstantsFromSpec,
  checkManifest,
  validateKatSchema,
  validateRustVectors,
  verifyVectors,
  runConformance,
};

if (require.main === module) main();
