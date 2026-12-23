'use strict';

/**
 * Verify the non-normative specification freeze candidate.
 *
 * `docs/18-spec-freeze-candidate.md` records SHA-256 hashes for the
 * specification and both vector files. This script recomputes them. A mismatch
 * means the candidate no longer describes the working tree: either record a new
 * candidate or revert the change.
 *
 * Run with `npm run spec:check`. CI and `npm run verify` run this as a
 * consistency gate; a passing check confirms the pinned candidate matches the
 * working tree, not that the candidate is a standard or independently
 * reviewed.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DOC = path.join(ROOT, 'docs', '18-spec-freeze-candidate.md');
const MANIFEST_ROW = /^\|\s*`([^`]+)`\s*\|\s*`([0-9a-f]{64})`\s*\|/gm;

function fail(message) {
  console.error(`spec freeze check failed: ${message}`);
  process.exit(1);
}

if (!fs.existsSync(DOC)) fail('docs/18-spec-freeze-candidate.md is missing');

const text = fs.readFileSync(DOC, 'utf8');
const rows = [...text.matchAll(MANIFEST_ROW)].map((match) => ({
  file: match[1],
  hash: match[2],
}));

if (rows.length === 0) fail('no manifest rows found in docs/18-spec-freeze-candidate.md');

for (const { file, hash } of rows) {
  const absolute = path.join(ROOT, file);
  if (!fs.existsSync(absolute)) fail(`${file} is listed in the manifest but does not exist`);
  const actual = crypto.createHash('sha256').update(fs.readFileSync(absolute)).digest('hex');
  if (actual !== hash) {
    fail(`${file} hashes to ${actual}, but the candidate pins ${hash}`);
  }
}

const identifier = text.match(/XHA-24 spec ([0-9.]+-candidate\.[0-9]+)/);
const label = identifier ? identifier[1] : 'unknown';
console.log(`spec freeze candidate passed: ${rows.length} files match ${label}`);
