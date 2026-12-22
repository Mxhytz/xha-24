'use strict';

/**
 * Tests for the dual-lane research prototype.
 *
 * These are consistency and diffusion checks, not security evidence. A pass
 * means the prototype does what the note says it does; it does not mean the
 * construction is safe.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const ds = require('./dual-sponge');
const xha = require('../src');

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

function popcount(v) {
  let c = 0;
  while (v) {
    c += v & 1;
    v >>= 1;
  }
  return c;
}

test('dual-sponge: output length and determinism at every width', () => {
  for (const cols of [32, 64, 128]) {
    const msg = prng(cols, 37);
    const a = ds.hash(cols, msg, cols);
    const b = ds.hash(cols, msg, cols);
    assert.equal(a.length, cols);
    assert.deepEqual(a, b, `cols=${cols} is deterministic`);
  }
});

test('dual-sponge: different messages and lengths diverge', () => {
  const a = ds.hash(32, new Uint8Array(0), 32);
  const b = ds.hash(32, new Uint8Array([0]), 32);
  const c = ds.hash(32, new Uint8Array([1]), 32);
  const d = ds.hash(32, prng(1, 129), 32);
  assert.notDeepEqual(a, b);
  assert.notDeepEqual(b, c);
  assert.notDeepEqual(a, d);
  assert.notDeepEqual(a, new Uint8Array(32), 'output is not the zero state');
});

test('dual-sponge: crossMix is bijective', () => {
  for (const rate of [64, 128, 256]) {
    const a = prng(rate + 1, rate);
    const b = prng(rate + 2, rate);
    const a0 = Uint8Array.from(a);
    const b0 = Uint8Array.from(b);
    ds.crossMix(a, b, rate);

    // Invert the Feistel round: a'[i] = b[(i+1) % rate],
    // b'[i] = a[i] ^ rotl(b[(i+1) % rate]).
    const ra = new Uint8Array(rate);
    const rb = new Uint8Array(rate);
    for (let i = 0; i < rate; i++) {
      const next = a[i];
      ra[i] = b[i] ^ (((next << 1) | (next >>> 7)) & 0xff);
      rb[(i + 1) % rate] = next;
    }
    assert.deepEqual(ra, a0, `rate=${rate} recovers A`);
    assert.deepEqual(rb, b0, `rate=${rate} recovers B`);
  }
});

test('dual-sponge: single-bit input flips change about half the output bits', () => {
  const msg = prng(9, 65);
  const base = ds.hash(32, msg, 32);
  let total = 0;
  for (let bit = 0; bit < 8; bit++) {
    const flipped = Uint8Array.from(msg);
    flipped[0] ^= 1 << bit;
    const out = ds.hash(32, flipped, 32);
    let diff = 0;
    for (let i = 0; i < out.length; i++) diff += popcount(out[i] ^ base[i]);
    total += diff;
  }
  const ratio = total / (8 * 32 * 8);
  assert.ok(ratio > 0.35 && ratio < 0.65, `avalanche ratio ${ratio.toFixed(3)}`);
});

test('dual-sponge: multi-block messages are handled and differ from the single sponge', () => {
  const rate = 64;
  const msg = prng(12, rate * 2 + 7);
  const one = ds.hash(32, msg, 32);
  const two = ds.hash(32, msg, 32);
  assert.deepEqual(one, two);
  assert.notDeepEqual(one, xha.hash('256', msg), 'the prototype is a distinct construction');
});
