'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const xha = require('../src');
const sc = require('../src/sc');
const { concat } = require('../src/util');
const { prng, utf8, PROFILES } = require('./helpers');

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(1, prof.keyBytes);
  const nonce = prng(2, prof.nonceBytes);
  const ad = utf8('associated data');

  test(`AEAD round-trip across block boundaries (${p})`, () => {
    const rate = prof.rateBits / 8;
    const lengths = [0, 1, rate - 2, rate - 1, rate, rate + 1, 2 * rate, 2 * rate + 7];
    for (const len of lengths) {
      const msg = prng(100 + len, len);
      const sealed = xha.seal(p, key, nonce, ad, msg);
      assert.equal(sealed.length, len + prof.tagBytes);
      const opened = xha.open(p, key, nonce, ad, sealed);
      assert.notEqual(opened, null, `failed at len=${len}`);
      assert.deepEqual(opened, msg, `mismatch at len=${len}`);
    }
  });

  test(`AEAD accepts empty AD and empty message (${p})`, () => {
    const sealed = xha.seal(p, key, nonce, new Uint8Array(0), new Uint8Array(0));
    assert.equal(sealed.length, prof.tagBytes);
    assert.deepEqual(xha.open(p, key, nonce, new Uint8Array(0), sealed), new Uint8Array(0));
  });

  test(`AEAD rejects tampering (${p})`, () => {
    const msg = utf8('attack at dawn');
    const sealed = xha.seal(p, key, nonce, ad, msg);
    const flip = (buf, i) => {
      const c = buf.slice();
      c[i] ^= 0x01;
      return c;
    };
    for (const i of [0, 1, msg.length - 1]) {
      assert.equal(xha.open(p, key, nonce, ad, flip(sealed, i)), null, `ciphertext byte ${i}`);
    }
    for (const i of [sealed.length - 1, sealed.length - prof.tagBytes]) {
      assert.equal(xha.open(p, key, nonce, ad, flip(sealed, i)), null, `tag byte ${i}`);
    }
    assert.equal(xha.open(p, key, nonce, concat(ad, new Uint8Array([0])), sealed), null);
    assert.equal(xha.open(p, key, flip(nonce, 0), ad, sealed), null);
    assert.equal(xha.open(p, flip(key, 0), nonce, ad, sealed), null);
    assert.equal(xha.open(p, key, nonce, ad, sealed.subarray(0, prof.tagBytes - 1)), null);
  });

  test(`AEAD ciphertext differs from plaintext (${p})`, () => {
    const msg = new Uint8Array(prof.rateBits / 8).fill(0x00);
    const sealed = xha.seal(p, key, nonce, new Uint8Array(0), msg);
    assert.notDeepEqual(sealed.subarray(0, msg.length), msg);
  });

  test(`AEAD nonce length is enforced (${p})`, () => {
    assert.throws(
      () => xha.seal(
        p,
        key,
        new Uint8Array(prof.nonceBytes - 1),
        new Uint8Array(0),
        new Uint8Array(0),
      ),
      /nonce must be/,
    );
  });
}

// ---------------------------------------------------------------------------
// SIV
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(7, prof.keyBytes);
  const nonce = prng(8, prof.nonceBytes);
  const ad = utf8('ad');

  test(`SIV round-trip (${p})`, () => {
    for (const len of [0, 1, 32, 64, 65, 200]) {
      const msg = prng(300 + len, len);
      const sealed = xha.sivSeal(p, key, nonce, ad, msg);
      assert.equal(sealed.length, len + prof.tagBytes);
      assert.deepEqual(xha.sivOpen(p, key, nonce, ad, sealed), msg, `len=${len}`);
    }
  });

  test(`SIV is deterministic for identical inputs (${p})`, () => {
    const msg = utf8('same');
    assert.deepEqual(xha.sivSeal(p, key, nonce, ad, msg), xha.sivSeal(p, key, nonce, ad, msg));
  });

  test(`SIV nonce reuse with different messages changes the tag (${p})`, () => {
    const a = xha.sivSeal(p, key, nonce, ad, utf8('one'));
    const b = xha.sivSeal(p, key, nonce, ad, utf8('two'));
    assert.notDeepEqual(a.subarray(0, prof.tagBytes), b.subarray(0, prof.tagBytes));
  });

  test(`SIV rejects tampering (${p})`, () => {
    const msg = utf8('secret');
    const sealed = xha.sivSeal(p, key, nonce, ad, msg);
    const c = sealed.slice();
    c[c.length - 1] ^= 1;
    assert.equal(xha.sivOpen(p, key, nonce, ad, c), null);
    const t = sealed.slice();
    t[0] ^= 1;
    assert.equal(xha.sivOpen(p, key, nonce, ad, t), null);
    assert.equal(xha.sivOpen(p, key, nonce, concat(ad, new Uint8Array([0])), sealed), null);
    assert.equal(xha.sivOpen(p, key, nonce, ad, sealed.subarray(0, prof.tagBytes - 1)), null);
  });
}

// ---------------------------------------------------------------------------
// Committing AEAD
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(9, prof.keyBytes);
  const nonce = prng(10, prof.nonceBytes);
  const ad = utf8('commit header');

  test(`committing AEAD round-trip (${p})`, () => {
    const rate = prof.rateBits / 8;
    for (const len of [0, 1, rate - 1, rate, rate + 1, 200]) {
      const msg = prng(400 + len, len);
      const sealed = xha.commitSeal(p, key, nonce, ad, msg);
      assert.equal(sealed.length, msg.length + 3 * prof.tagBytes);
      assert.deepEqual(xha.commitOpen(p, key, nonce, ad, sealed), msg, `len=${len}`);
    }
  });

  test(`committing AEAD commitment is exactly one rate block (${p})`, () => {
    const msg = utf8('rate block');
    const sealed = xha.commitSeal(p, key, nonce, ad, msg);
    assert.equal(sealed.length - msg.length - prof.tagBytes, prof.rateBits / 8);
    assert.equal(sealed.length - msg.length - prof.tagBytes, 2 * prof.cols);
    const plain = xha.seal(p, key, nonce, ad, msg);
    assert.deepEqual(sealed.subarray(0, plain.length), plain, 'inner ciphertext unchanged');
  });

  test(`committing AEAD rejects a commitment truncated to n bits (${p})`, () => {
    const msg = utf8('truncate');
    const sealed = xha.commitSeal(p, key, nonce, ad, msg);
    const short = sealed.subarray(0, sealed.length - prof.tagBytes);
    assert.equal(xha.commitOpen(p, key, nonce, ad, short), null);
  });

  test(`committing AEAD is deterministic (${p})`, () => {
    const msg = utf8('same input');
    assert.deepEqual(
      xha.commitSeal(p, key, nonce, ad, msg),
      xha.commitSeal(p, key, nonce, ad, msg),
    );
  });

  test(`committing AEAD rejects tampering in every region (${p})`, () => {
    const msg = utf8('commit me');
    const sealed = xha.commitSeal(p, key, nonce, ad, msg);
    const flip = (buf, i) => {
      const c = buf.slice();
      c[i] ^= 0x01;
      return c;
    };
    const positions = [
      0,
      msg.length - 1,
      msg.length,
      sealed.length - 2 * prof.tagBytes,
      sealed.length - 1,
    ];
    for (const i of positions) {
      assert.equal(xha.commitOpen(p, key, nonce, ad, flip(sealed, i)), null, `byte ${i}`);
    }
  });

  test(`committing AEAD binds the key, nonce, AD and length (${p})`, () => {
    const msg = utf8('bound');
    const sealed = xha.commitSeal(p, key, nonce, ad, msg);
    assert.equal(xha.commitOpen(p, prng(99, prof.keyBytes), nonce, ad, sealed), null);
    assert.equal(xha.commitOpen(p, key, prng(98, prof.nonceBytes), ad, sealed), null);
    assert.equal(xha.commitOpen(p, key, nonce, concat(ad, new Uint8Array([0])), sealed), null);
    assert.equal(xha.commitOpen(p, key, nonce, ad, sealed.subarray(0, sealed.length - 1)), null);
  });

  test(`committing AEAD commitment changes with the message (${p})`, () => {
    const a = xha.commitSeal(p, key, nonce, ad, utf8('one'));
    const b = xha.commitSeal(p, key, nonce, ad, utf8('two'));
    assert.notDeepEqual(
      a.subarray(a.length - 2 * prof.tagBytes),
      b.subarray(b.length - 2 * prof.tagBytes),
    );
  });
}

// ---------------------------------------------------------------------------
// XHA-24-SC: SIV, commitment and a framed nonce
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(500, prof.keyBytes);
  const nonce = prng(501, prof.nonceBytes);
  const ad = utf8('sc header');
  const msg = utf8('sc message');

  test(`XHA-24-SC round-trip and frame layout (${p})`, () => {
    const sealed = sc.seal(prof.cols, key, nonce, ad, msg, prof.rounds);
    assert.equal(sealed[0], xha.SC_VERSION);
    assert.deepEqual(sealed.subarray(1, 1 + prof.cols), nonce, 'nonce is in the frame');
    assert.equal(sealed.length, 1 + msg.length + 4 * prof.tagBytes);
    assert.deepEqual(xha.scOpen(p, key, ad, sealed), msg);
  });

  test(`XHA-24-SC generates a fresh nonce by default (${p})`, () => {
    const a = xha.scSeal(p, key, ad, msg);
    const b = xha.scSeal(p, key, ad, msg);
    assert.notDeepEqual(a.subarray(1, 1 + prof.cols), b.subarray(1, 1 + prof.cols));
    assert.deepEqual(xha.scOpen(p, key, ad, a), msg);
    assert.deepEqual(xha.scOpen(p, key, ad, b), msg);
  });

  test(`XHA-24-SC rejects tampering in every region (${p})`, () => {
    const sealed = sc.seal(prof.cols, key, nonce, ad, msg, prof.rounds);
    for (let i = 0; i < sealed.length; i++) {
      const bad = sealed.slice();
      bad[i] ^= 0x01;
      assert.equal(xha.scOpen(p, key, ad, bad), null, `byte ${i}`);
    }
  });

  test(`XHA-24-SC rejects a wrong version byte (${p})`, () => {
    const sealed = sc.seal(prof.cols, key, nonce, ad, msg, prof.rounds);
    const bad = sealed.slice();
    bad[0] = 0x02;
    assert.equal(xha.scOpen(p, key, ad, bad), null);
  });

  test(`XHA-24-SC binds the key, nonce and AD (${p})`, () => {
    const sealed = sc.seal(prof.cols, key, nonce, ad, msg, prof.rounds);
    assert.equal(xha.scOpen(p, prng(502, prof.keyBytes), ad, sealed), null);
    assert.equal(xha.scOpen(p, key, concat(ad, new Uint8Array([0])), sealed), null);
    const otherNonce = sealed.slice();
    otherNonce[1] ^= 0x01;
    assert.equal(xha.scOpen(p, key, ad, otherNonce), null);
  });

  test(`XHA-24-SC resists nonce reuse and still commits (${p})`, () => {
    const one = sc.seal(prof.cols, key, nonce, ad, utf8('one'), prof.rounds);
    const two = sc.seal(prof.cols, key, nonce, ad, utf8('two'), prof.rounds);
    assert.notDeepEqual(
      one.subarray(1 + prof.cols),
      two.subarray(1 + prof.cols),
      'tag and keystream change',
    );
    assert.notDeepEqual(
      one.subarray(one.length - 2 * prof.tagBytes),
      two.subarray(two.length - 2 * prof.tagBytes),
      'commitment changes',
    );
  });

  test(`XHA-24-SC is not interchangeable with S or C (${p})`, () => {
    const sealed = sc.seal(prof.cols, key, nonce, ad, msg, prof.rounds);
    assert.equal(xha.sivOpen(p, key, nonce, ad, sealed), null);
    assert.equal(xha.commitOpen(p, key, nonce, ad, sealed), null);
    const plainSiv = xha.sivSeal(p, key, nonce, ad, msg);
    assert.equal(xha.scOpen(p, key, ad, plainSiv), null);
    const plainCommit = xha.commitSeal(p, key, nonce, ad, msg);
    assert.equal(xha.scOpen(p, key, ad, plainCommit), null);
  });
}

test('high-margin profile round-trips and rejects tampering', () => {
  const key = prng(811, 32);
  const nonce = prng(812, 32);
  const ad = utf8('hm ad');
  const msg = prng(813, 41);

  const sealed = xha.seal('256h', key, nonce, ad, msg);
  assert.deepEqual(xha.open('256h', key, nonce, ad, sealed), msg);

  const bad = sealed.slice();
  bad[0] ^= 0x01;
  assert.equal(xha.open('256h', key, nonce, ad, bad), null);

  const scSealed = xha.scSeal('256h', key, ad, msg, { nonce });
  assert.deepEqual(xha.scOpen('256h', key, ad, scSealed), msg);
});

test('high-margin and default frames are not interchangeable', () => {
  const key = prng(821, 32);
  const nonce = prng(822, 32);
  const ad = utf8('profile binding');
  const msg = prng(823, 33);

  const base = xha.seal('256', key, nonce, ad, msg);
  const high = xha.seal('256h', key, nonce, ad, msg);
  assert.notDeepEqual(base, high, 'different rounds give different frames');
  assert.equal(xha.open('256h', key, nonce, ad, base), null);
  assert.equal(xha.open('256', key, nonce, ad, high), null);
});
