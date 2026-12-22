'use strict';

/** Deterministic byte generator so failures can be reproduced from the seed. */
function prng(seed, n) {
  let x = seed >>> 0;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

function utf8(s) {
  return new TextEncoder().encode(s);
}

function popcount(v) {
  let c = 0;
  while (v) {
    c += v & 1;
    v >>= 1;
  }
  return c;
}

const PROFILES = ['256', '512', '1024'];

module.exports = { prng, utf8, popcount, PROFILES };
