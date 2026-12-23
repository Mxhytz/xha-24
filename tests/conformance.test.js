'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  runConformance,
  roundConstantsFromSpec,
  validateKatSchema,
  validateRustVectors,
  checkManifest,
} = require('../scripts/conformance');
const {
  buildBundle,
  serializeBundle,
  checkBundleFile,
  defaultOutputPath,
} = require('../scripts/spec-bundle');

const ROOT = path.join(__dirname, '..');

test('conformance candidate passes all 72 vector checks', () => {
  const result = runConformance();
  assert.deepEqual(result.errors, []);
  assert.equal(result.passed, true);
  assert.equal(result.candidate, '0.2.0-candidate.4');
  assert.equal(result.manifest.files, 3);
  assert.equal(result.manifest.expected, 3);
  assert.equal(result.kat.roundConstants, 24);
  assert.equal(result.kat.permutation, 4);
  assert.equal(result.kat.operationRecords, 44);
  assert.equal(result.rustVectors.total, 48);
  assert.equal(result.vectors.checks, 72);
  assert.equal(result.vectors.failures, 0);
});

test('conformance runner re-derives the splitmix64 round constants', () => {
  const derived = roundConstantsFromSpec(24, 32);
  assert.equal(derived.length, 24);
  assert.ok(derived.every((block) => /^[0-9a-f]{256}$/.test(block)));
  const kat = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'kat.json'), 'utf8'));
  assert.deepEqual(derived, kat.roundConstants);
});

test('conformance runner rejects a wrong implementation', () => {
  const reference = require('../src');
  const broken = { ...reference, hash: () => new Uint8Array(32) };
  const result = runConformance({ impl: broken, implementation: 'broken test double' });
  assert.equal(result.passed, false);
  assert.ok(result.errors.some((error) => error.startsWith('hash[0]')));
  assert.ok(result.vectors.failures > 0);
});

test('conformance runner rejects a missing public operation', () => {
  const reference = require('../src');
  const broken = { ...reference };
  delete broken.scOpen;
  const result = runConformance({ impl: broken, implementation: 'missing scOpen' });
  assert.equal(result.passed, false);
  assert.ok(result.errors.some((error) => error.includes('scOpen')));
  assert.equal(result.vectors.checks, 0);
});

test('KAT schema validation catches length and profile errors', () => {
  const kat = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'kat.json'), 'utf8'));
  const ok = validateKatSchema(kat);
  assert.deepEqual(ok.errors, []);
  assert.deepEqual(ok.stats, { roundConstants: 24, permutation: 4, operationRecords: 44 });

  const badDigest = structuredClone(kat);
  badDigest.hash[0].digest = '00';
  const digestResult = validateKatSchema(badDigest);
  assert.ok(digestResult.errors.some((error) => error.includes('digest')));

  const badProfile = structuredClone(kat);
  badProfile.sc[0].profile = 'unknown';
  const profileResult = validateKatSchema(badProfile);
  assert.ok(profileResult.errors.some((error) => error.includes('unknown profile')));
});

test('Rust vector validation catches record-count errors', () => {
  const text = fs.readFileSync(path.join(ROOT, 'rust', 'tests', 'vectors.txt'), 'utf8');
  const ok = validateRustVectors(text);
  assert.deepEqual(ok.errors, []);
  assert.equal(ok.total, 48);
  assert.equal(ok.counts.aead, 12);
  assert.equal(ok.counts.permute, 4);

  const lines = text.split(/\r?\n/);
  const firstRecord = lines.findIndex((line) => line.length > 0 && !line.startsWith('#'));
  lines.splice(firstRecord, 1);
  const missing = validateRustVectors(lines.join('\n'));
  assert.ok(missing.errors.some((error) => error.includes('permute has 3 records')));
  assert.equal(missing.total, 47);
});

test('freeze manifest check rejects a changed frozen file', () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-freeze-'));
  try {
    const files = [
      'docs/03-spec-draft.md',
      'docs/18-spec-freeze-candidate.md',
      'tests/kat.json',
      'rust/tests/vectors.txt',
    ];
    for (const file of files) {
      const target = path.join(temp, file);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.copyFileSync(path.join(ROOT, file), target);
    }
    assert.deepEqual(checkManifest(temp).errors, []);
    fs.appendFileSync(path.join(temp, 'tests', 'kat.json'), '\n');
    const changed = checkManifest(temp);
    assert.equal(changed.files, 2);
    assert.ok(changed.errors.some((error) => error.includes('tests/kat.json')));
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('spec bundle is deterministic and contains the frozen inputs', () => {
  const bundle = buildBundle(ROOT);
  const serialized = serializeBundle(bundle);
  assert.equal(serializeBundle(buildBundle(ROOT)), serialized);
  assert.equal(bundle.format, 'xha-24-spec-bundle/1');
  assert.equal(bundle.candidate, '0.2.0-candidate.4');
  assert.equal(bundle.manifest.length, 3);
  assert.deepEqual(
    bundle.manifest.map((entry) => entry.file),
    ['docs/03-spec-draft.md', 'tests/kat.json', 'rust/tests/vectors.txt'],
  );

  const specBytes = fs.readFileSync(path.join(ROOT, 'docs', '03-spec-draft.md'));
  const rustBytes = fs.readFileSync(path.join(ROOT, 'rust', 'tests', 'vectors.txt'));
  const katBytes = fs.readFileSync(path.join(ROOT, 'tests', 'kat.json'));
  assert.equal(bundle.specification.text, specBytes.toString('utf8'));
  assert.equal(bundle.vectors.rustVectors.text, rustBytes.toString('utf8'));
  assert.deepEqual(bundle.vectors.kat.json, JSON.parse(katBytes.toString('utf8')));

  const bytesOf = {
    'docs/03-spec-draft.md': specBytes,
    'tests/kat.json': katBytes,
    'rust/tests/vectors.txt': rustBytes,
  };
  for (const entry of bundle.manifest) {
    const digest = crypto.createHash('sha256').update(bytesOf[entry.file]).digest('hex');
    assert.equal(entry.sha256, digest);
    assert.equal(entry.bytes, bytesOf[entry.file].length);
  }
});

test('committed spec bundle matches a fresh build and detects tampering', () => {
  const bundle = buildBundle(ROOT);
  const artifact = defaultOutputPath(bundle, ROOT);
  const check = checkBundleFile(ROOT);
  assert.equal(check.ok, true);
  assert.equal(check.file, artifact);
  assert.equal(check.expectedSha256, check.actualSha256);

  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-bundle-'));
  try {
    const copy = path.join(temp, 'bundle.json');
    const original = fs.readFileSync(artifact);
    fs.writeFileSync(copy, original);
    assert.equal(checkBundleFile(ROOT, copy).ok, true);
    const changed = Buffer.from(original);
    changed[changed.length - 2] ^= 0x01;
    fs.writeFileSync(copy, changed);
    const mismatch = checkBundleFile(ROOT, copy);
    assert.equal(mismatch.ok, false);
    assert.notEqual(mismatch.expectedSha256, mismatch.actualSha256);
    assert.ok(mismatch.error.includes('bundle differs'));
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
