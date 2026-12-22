'use strict';

/**
 * Run every `tests/*.test.js` file with the Node test runner.
 *
 * The file list is built from the directory rather than from a shell glob,
 * because glob expansion differs between shells and Node versions. This keeps
 * `npm test` identical on Windows, Linux and CI.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const testsDir = path.join(__dirname, '..', 'tests');
const files = fs.readdirSync(testsDir)
  .filter((name) => name.endsWith('.test.js'))
  .sort()
  .map((name) => path.join(testsDir, name));

if (files.length === 0) {
  console.error('no test files found');
  process.exit(1);
}

const coverage = process.argv.includes('--coverage');
const args = ['--test'];
if (coverage) args.push('--experimental-test-coverage');
args.push(...files);

const result = spawnSync(process.execPath, args, { stdio: 'inherit' });
process.exit(result.status === null ? 1 : result.status);
