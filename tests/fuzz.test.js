'use strict';

/**
 * Deterministic property fuzzing.
 *
 * Every case is derived from a fixed seed, so a failure is reproducible. The
 * goal is breadth, not speed: random lengths, random AD, random tamper
 * positions, every profile, and both permutation paths.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const xha = require('../src');
const { prng, utf8 } = require('./helpers');

const PROFILES = ['256', '256h', '512', '1024'];
const ROUNDS = 24;

function lengths(seed) {
  const r = prng(seed, 4);
  return {
    ad: r[0] % 41,
    msg: (r[1] * 3 + r[2]) % 193,
    nonce: (r[3] % 7) + 1,
  };
}

test('fuzz: AEAD round-trip and single-bit tamper rejection', () => {
  for (const spec of PROFILES) {
    const p = xha.PROFILES[spec];
    for (let i = 0; i < ROUNDS; i++) {
      const seed = 0x1000 + i * 17 + p.cols;
      const { ad: adLen, msg: msgLen } = lengths(seed);
      const key = prng(seed + 1, p.keyBytes);
      const nonce = prng(seed + 2, p.nonceBytes);
      const ad = prng(seed + 3, adLen);
      const msg = prng(seed + 4, msgLen);

      const sealed = xha.seal(spec, key, nonce, ad, msg);
      assert.equal(sealed.length, msgLen + p.tagBytes, `${spec} frame length`);
      assert.deepEqual(xha.open(spec, key, nonce, ad, sealed), msg, `${spec} open`);

      const at = prng(seed + 5, 1)[0] % sealed.length;
      const bad = sealed.slice();
      bad[at] ^= 0x01;
      assert.equal(xha.open(spec, key, nonce, ad, bad), null, `${spec} tamper at ${at}`);
    }
  }
});

test('fuzz: SIV round-trip, nonce reuse and wrong nonce rejection', () => {
  for (const spec of PROFILES) {
    const p = xha.PROFILES[spec];
    for (let i = 0; i < ROUNDS / 2; i++) {
      const seed = 0x2000 + i * 19 + p.cols;
      const { ad: adLen, msg: msgLen } = lengths(seed);
      const key = prng(seed + 1, p.keyBytes);
      const nonce = prng(seed + 2, p.nonceBytes);
      const ad = prng(seed + 3, adLen);
      const msg = prng(seed + 4, msgLen);

      const one = xha.sivSeal(spec, key, nonce, ad, msg);
      assert.deepEqual(xha.sivOpen(spec, key, nonce, ad, one), msg, `${spec} siv open`);

      const two = xha.sivSeal(spec, key, nonce, ad, msg);
      assert.deepEqual(one, two, `${spec} SIV is deterministic`);

      const other = prng(seed + 6, p.nonceBytes);
      assert.equal(xha.sivOpen(spec, key, other, ad, one), null, `${spec} wrong nonce`);
    }
  }
});

test('fuzz: commit and SC frames round-trip', () => {
  for (const spec of PROFILES) {
    const p = xha.PROFILES[spec];
    for (let i = 0; i < ROUNDS / 2; i++) {
      const seed = 0x3000 + i * 23 + p.cols;
      const { ad: adLen, msg: msgLen } = lengths(seed);
      const key = prng(seed + 1, p.keyBytes);
      const nonce = prng(seed + 2, p.nonceBytes);
      const ad = prng(seed + 3, adLen);
      const msg = prng(seed + 4, msgLen);

      const committed = xha.commitSeal(spec, key, nonce, ad, msg);
      assert.deepEqual(xha.commitOpen(spec, key, nonce, ad, committed), msg, `${spec} commit`);
      const broken = committed.slice();
      broken[broken.length - 1] ^= 0x01;
      assert.equal(xha.commitOpen(spec, key, nonce, ad, broken), null, `${spec} commit tamper`);

      const framed = xha.scSeal(spec, key, ad, msg, { nonce });
      assert.deepEqual(xha.scOpen(spec, key, ad, framed), msg, `${spec} sc`);
      const frameBad = framed.slice();
      frameBad[0] ^= 0x01;
      assert.equal(xha.scOpen(spec, key, ad, frameBad), null, `${spec} sc version`);
    }
  }
});

test('fuzz: hash, XOF and KDF lengths are exact and deterministic', () => {
  for (const spec of PROFILES) {
    const p = xha.PROFILES[spec];
    for (let i = 0; i < ROUNDS / 2; i++) {
      const seed = 0x4000 + i * 29 + p.cols;
      const msg = prng(seed, (prng(seed + 1, 1)[0] * 5) % 257);
      const key = prng(seed + 2, p.keyBytes);

      const digest = xha.hash(spec, msg);
      assert.equal(digest.length, p.cols, `${spec} digest length`);
      assert.deepEqual(xha.hash(spec, msg), digest, `${spec} digest deterministic`);

      const outLen = prng(seed + 3, 1)[0] % 129;
      assert.equal(xha.xof(spec, msg, outLen).length, outLen, `${spec} xof length`);

      const kdfLen = (prng(seed + 4, 1)[0] % 96) + 1;
      assert.equal(xha.kdf(spec, key, utf8('label'), kdfLen).length, kdfLen, `${spec} kdf length`);
    }
  }
});

test('fuzz: table and table-free paths agree on random inputs', () => {
  const CT_ROUNDS = 6;
  for (const spec of ['256', '256h']) {
    const p = xha.PROFILES[spec];
    for (let i = 0; i < CT_ROUNDS; i++) {
      const seed = 0x5000 + i * 31 + p.cols;
      const msg = prng(seed, (prng(seed + 1, 1)[0] * 3) % 97);
      const key = prng(seed + 2, p.keyBytes);
      const nonce = prng(seed + 3, p.nonceBytes);

      assert.deepEqual(
        xha.hash(spec, msg, { tableFree: true }),
        xha.hash(spec, msg, { tableFree: false }),
        `${spec} hash paths`,
      );
      assert.deepEqual(
        xha.seal(spec, key, nonce, new Uint8Array(0), msg, { tableFree: true }),
        xha.seal(spec, key, nonce, new Uint8Array(0), msg, { tableFree: false }),
        `${spec} seal paths`,
      );
    }
  }
});
