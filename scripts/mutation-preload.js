'use strict';

/**
 * Preload for the mutation smoke test. It replaces one exported permutation
 * function (or the first round constant) before the test file loads `../src`,
 * so the internal `require` bindings receive the mutant.
 */

const path = require('node:path');

const mutation = process.env.XHA_MUTATION;
const perm = require(path.join(__dirname, '..', 'src', 'permutation.js'));

function flipFirstByte(fn) {
  return (...args) => {
    const out = fn(...args);
    out[0] ^= 0x01;
    return out;
  };
}

if (mutation === 'table-flip') {
  perm.permute = flipFirstByte(perm.permute);
} else if (mutation === 'tablefree-flip') {
  perm.permuteCT = flipFirstByte(perm.permuteCT);
} else if (mutation === 'round-constant-flip') {
  perm.ROUND_CONSTANTS[0][0] ^= 0x01;
} else if (mutation !== undefined) {
  throw new Error(`unknown mutation: ${mutation}`);
}
