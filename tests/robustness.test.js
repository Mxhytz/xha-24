'use strict';

/**
 * Robustness of the open functions.
 *
 * A verifier sees attacker-chosen bytes. These tests assert that malformed
 * input is rejected by returning null, and never by throwing or by returning a
 * plaintext. They are deterministic: every position and length uses a fixed
 * generator, so a failure names the exact input.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const xha = require('../src');
const { prng, PROFILES } = require('./helpers');

const AD = new TextEncoder().encode('robustness');

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(700, prof.keyBytes);
  const nonce = prng(701, prof.nonceBytes);

  test(`open returns null for truncated and malformed lengths (${p})`, () => {
    const limit = Math.min(prof.rateBits / 8 + 2, 128);
    for (let len = 0; len < limit; len++) {
      const input = prng(800 + len, len);
      let result;
      assert.doesNotThrow(() => {
        result = xha.open(p, key, nonce, AD, input);
      }, `threw at len=${len}`);
      assert.equal(result, null, `accepted malformed input at len=${len}`);
    }
  });

  test(`commitOpen returns null for malformed lengths (${p})`, () => {
    const limit = Math.min(3 * prof.cols + 8, 128);
    for (let len = 0; len < limit; len++) {
      const input = prng(900 + len, len);
      let result;
      assert.doesNotThrow(() => {
        result = xha.commitOpen(p, key, nonce, AD, input);
      }, `threw at len=${len}`);
      assert.equal(result, null, `accepted malformed input at len=${len}`);
    }
  });

  test(`scOpen rejects truncation at frame boundaries (${p})`, () => {
    const msg = new TextEncoder().encode('frame');
    const sealed = xha.scSeal(p, key, AD, msg, { nonce });
    const positions = new Set([0, 1, 2, prof.cols, prof.cols + 1, 1 + prof.cols + prof.tagBytes]);
    for (let len = 0; len < 8; len++) positions.add(len);
    for (let len = 3; len > 0; len--) positions.add(sealed.length - len);
    for (const len of positions) {
      if (len < 0 || len >= sealed.length) continue;
      assert.equal(
        xha.scOpen(p, key, AD, sealed.subarray(0, len)),
        null,
        `accepted truncation at len=${len}`,
      );
    }
    const extended = new Uint8Array(sealed.length + 1);
    extended.set(sealed);
    extended[sealed.length] = 0x00;
    assert.equal(xha.scOpen(p, key, AD, extended), null, 'accepted a trailing byte');
  });

  test(`scOpen rejects wrong version bytes (${p})`, () => {
    const msg = new TextEncoder().encode('version');
    const sealed = xha.scSeal(p, key, AD, msg, { nonce });
    for (const version of [0x00, 0x02, 0x03, 0x7f, 0x80, 0xff]) {
      const bad = sealed.slice();
      bad[0] = version;
      assert.equal(xha.scOpen(p, key, AD, bad), null, `accepted version ${version}`);
    }
  });

  test(`empty and non-byte inputs are rejected without throwing (${p})`, () => {
    assert.equal(xha.open(p, key, nonce, AD, new Uint8Array(0)), null);
    assert.equal(xha.commitOpen(p, key, nonce, AD, new Uint8Array(0)), null);
    assert.equal(xha.scOpen(p, key, AD, new Uint8Array(0)), null);
    assert.equal(xha.open(p, key, nonce, AD, 'not bytes'), null);
    assert.equal(xha.scOpen(p, key, AD, []), null);
  });
}

test('cross-profile and cross-mode frames are rejected', () => {
  const p256 = xha.PROFILES['256'];
  const p512 = xha.PROFILES['512'];
  const key256 = prng(310, p256.keyBytes);
  const key512 = prng(311, p512.keyBytes);
  const nonce256 = prng(312, p256.nonceBytes);
  const nonce512 = prng(313, p512.nonceBytes);
  const ad = new TextEncoder().encode('cross-profile');
  const msg = new Uint8Array(64).fill(0x5a);

  const sc256 = xha.scSeal('256', key256, ad, msg, { nonce: nonce256 });
  const sc512 = xha.scSeal('512', key512, ad, msg, { nonce: nonce512 });
  assert.equal(xha.scOpen('512', key512, ad, sc256), null, '256 frame under 512');
  assert.equal(xha.scOpen('256', key256, ad, sc512), null, '512 frame under 256');

  const aead256 = xha.seal('256', key256, nonce256, ad, msg);
  const aead512 = xha.seal('512', key512, nonce512, ad, msg);
  assert.equal(xha.open('512', key512, nonce512, ad, aead256), null, '256 AEAD under 512');
  assert.equal(xha.open('256', key256, nonce256, ad, aead512), null, '512 AEAD under 256');

  const siv256 = xha.sivSeal('256', key256, nonce256, ad, msg);
  assert.equal(xha.open('256', key256, nonce256, ad, siv256), null, 'SIV frame under plain AEAD');
  assert.equal(xha.sivOpen('256', key256, nonce256, ad, aead256), null, 'plain AEAD under SIV');

  const com256 = xha.commitSeal('256', key256, nonce256, ad, msg);
  assert.equal(xha.commitOpen('256', key256, nonce256, ad, sc256), null, 'SC frame under commit');
  assert.equal(xha.scOpen('256', key256, ad, com256), null, 'commit frame under SC');

  const extended = new Uint8Array(siv256.length + 1);
  extended.set(siv256);
  extended[siv256.length] = 0x00;
  assert.equal(
    xha.sivOpen('256', key256, nonce256, ad, extended),
    null,
    'SIV frame with a trailing byte',
  );
});
