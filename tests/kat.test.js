'use strict';

/**
 * Verify tests/kat.json against the current implementation.
 * Regenerate with: node scripts/gen-kat.js
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const xha = require('../src');
const sc = require('../src/sc');
const perm = require('../src/permutation');
const { hexToBytes, bytesToHex } = require('../src/util');

const kat = JSON.parse(fs.readFileSync(path.join(__dirname, 'kat.json'), 'utf8'));

test('KAT: round constants', () => {
  assert.equal(kat.roundConstants.length, perm.ROUNDS);
  kat.roundConstants.forEach((hex, i) => {
    assert.equal(bytesToHex(perm.ROUND_CONSTANTS[i]), hex, `round ${i}`);
  });
});

test('KAT: raw permutation', () => {
  for (const v of kat.permutation) {
    const input = hexToBytes(v.input);
    const out = perm.permute(input.slice(), v.cols, v.rounds);
    assert.equal(bytesToHex(out), v.output, `cols=${v.cols} rounds=${v.rounds}`);
    const back = perm.invert(out.slice(), v.cols, v.rounds);
    assert.equal(bytesToHex(back), v.input, `inverse cols=${v.cols} rounds=${v.rounds}`);
  }
});

test('KAT: hash', () => {
  for (const v of kat.hash) {
    assert.equal(bytesToHex(xha.hash(v.profile, hexToBytes(v.message))), v.digest, `${v.profile}/${v.label}`);
  }
});

test('KAT: xof', () => {
  for (const v of kat.xof) {
    const out = xha.xof(v.profile, hexToBytes(v.message), v.outLen);
    assert.equal(bytesToHex(out), v.output, v.profile);
  }
});

test('KAT: mac', () => {
  for (const v of kat.mac) {
    const tag = xha.mac(v.profile, hexToBytes(v.key), hexToBytes(v.message));
    assert.equal(bytesToHex(tag), v.tag, v.profile);
  }
});

test('KAT: AEAD seal and open', () => {
  for (const v of kat.aead) {
    const key = hexToBytes(v.key);
    const nonce = hexToBytes(v.nonce);
    const ad = hexToBytes(v.ad);
    const msg = hexToBytes(v.message);
    const sealed = xha.seal(v.profile, key, nonce, ad, msg);
    assert.equal(bytesToHex(sealed), v.sealed, `${v.profile}/${v.label}`);
    assert.deepEqual(xha.open(v.profile, key, nonce, ad, hexToBytes(v.sealed)), msg, `${v.profile}/${v.label} open`);
  }
});

test('KAT: SIV seal and open', () => {
  for (const v of kat.siv) {
    const key = hexToBytes(v.key);
    const nonce = hexToBytes(v.nonce);
    const ad = hexToBytes(v.ad);
    const msg = hexToBytes(v.message);
    const sealed = xha.sivSeal(v.profile, key, nonce, ad, msg);
    assert.equal(bytesToHex(sealed), v.sealed, v.profile);
    assert.deepEqual(xha.sivOpen(v.profile, key, nonce, ad, hexToBytes(v.sealed)), msg, `${v.profile} open`);
  }
});

test('KAT: committing AEAD seal and open', () => {
  for (const v of kat.commit) {
    const key = hexToBytes(v.key);
    const nonce = hexToBytes(v.nonce);
    const ad = hexToBytes(v.ad);
    const msg = hexToBytes(v.message);
    const sealed = xha.commitSeal(v.profile, key, nonce, ad, msg);
    assert.equal(bytesToHex(sealed), v.sealed, v.profile);
    assert.deepEqual(xha.commitOpen(v.profile, key, nonce, ad, hexToBytes(v.sealed)), msg, `${v.profile} open`);
  }
});

test('KAT: XHA-24-SC seal and open', () => {
  for (const v of kat.sc) {
    const p = xha.PROFILES[v.profile];
    const key = hexToBytes(v.key);
    const nonce = hexToBytes(v.nonce);
    const ad = hexToBytes(v.ad);
    const msg = hexToBytes(v.message);
    const sealed = sc.seal(p.cols, key, nonce, ad, msg, p.rounds);
    assert.equal(bytesToHex(sealed), v.sealed, v.profile);
    assert.deepEqual(xha.scOpen(v.profile, key, ad, hexToBytes(v.sealed)), msg, `${v.profile} open`);
  }
});

test('KAT: every sealed vector rejects a flipped bit', () => {
  for (const v of kat.aead) {
    const sealed = hexToBytes(v.sealed);
    for (let i = 0; i < sealed.length; i++) {
      const bad = sealed.slice();
      bad[i] ^= 1;
      assert.equal(
        xha.open(v.profile, hexToBytes(v.key), hexToBytes(v.nonce), hexToBytes(v.ad), bad),
        null,
        `${v.profile}/${v.label} byte ${i}`,
      );
    }
  }
});

test('KAT: every committing vector rejects a flipped bit', () => {
  for (const v of kat.commit) {
    const sealed = hexToBytes(v.sealed);
    for (let i = 0; i < sealed.length; i++) {
      const bad = sealed.slice();
      bad[i] ^= 1;
      assert.equal(
        xha.commitOpen(v.profile, hexToBytes(v.key), hexToBytes(v.nonce), hexToBytes(v.ad), bad),
        null,
        `${v.profile} byte ${i}`,
      );
    }
  }
});

test('KAT: every SC vector rejects a flipped bit', () => {
  for (const v of kat.sc) {
    const sealed = hexToBytes(v.sealed);
    for (let i = 0; i < sealed.length; i++) {
      const bad = sealed.slice();
      bad[i] ^= 1;
      assert.equal(
        xha.scOpen(v.profile, hexToBytes(v.key), hexToBytes(v.ad), bad),
        null,
        `${v.profile} byte ${i}`,
      );
    }
  }
});
