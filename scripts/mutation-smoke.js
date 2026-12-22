'use strict';

/**
 * Mutation smoke test.
 *
 * A frozen-vector suite is only useful if it fails when the primitive changes.
 * This script breaks one exported permutation function or the first round
 * constant in a preload, runs the KAT suite, and requires a non-zero exit. It is
 * a smoke check, not full mutation testing: three targeted faults, one test
 * file, no mutation-score claim. Both accelerators are disabled so the injected
 * JavaScript faults actually run; accelerator parity is checked by
 * `tests/native.test.js` and `tests/wasm.test.js`.
 */

const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PRELOAD = path.join(__dirname, 'mutation-preload.js');
const TEST = path.join(ROOT, 'tests', 'kat.test.js');
const PATTERN = 'KAT: (hash|AEAD seal and open)';
const MUTATIONS = ['table-flip', 'tablefree-flip', 'round-constant-flip'];

let missed = 0;
for (const mutation of MUTATIONS) {
  const result = spawnSync(
    process.execPath,
    ['--require', PRELOAD, '--test', '--test-name-pattern', PATTERN, TEST],
    {
      cwd: ROOT,
      env: {
        ...process.env,
        XHA_MUTATION: mutation,
        XHA24_NO_NATIVE: '1',
        XHA24_NO_WASM: '1',
      },
      encoding: 'utf8',
    },
  );
  if (result.status === 0) {
    console.error(`mutation smoke failed: ${mutation} was not caught by tests/kat.test.js`);
    missed++;
  }
}

if (missed > 0) process.exit(1);
console.log(`mutation smoke passed: all ${MUTATIONS.length} injected faults were caught`);
