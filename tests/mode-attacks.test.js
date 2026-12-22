'use strict';

/**
 * Mode-level adversarial checks.
 *
 * These are attacks that are expected to work, and attacks that are expected
 * to fail. A check without a positive control is not evidence, so the nonce
 * reuse test breaks the plain AEAD first and then shows the SIV profile does
 * not have the same failure.
 *
 * Status: experimental. Passing these tests means the documented behaviour is
 * reproducible, not that the design is secure.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');

const xha = require('../src');
const { DOMAIN, pad, Sponge } = require('../src/sponge');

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

function xor(...arrays) {
  const n = arrays[0].length;
  const out = new Uint8Array(n);
  for (const a of arrays) {
    assert.equal(a.length, n);
    for (let i = 0; i < n; i++) out[i] ^= a[i];
  }
  return out;
}

const utf8 = (s) => new TextEncoder().encode(s);
const PROFILES = ['256', '512', '1024'];

// ---------------------------------------------------------------------------
// Nonce reuse
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(101, prof.keyBytes);
  const nonce = prng(102, prof.nonceBytes);
  const ad = utf8('mode attack');

  test(`nonce reuse breaks the plain AEAD on the first block (${p})`, () => {
    const rate = prof.rateBits / 8;
    const m1 = prng(103, rate);
    const m2 = prng(104, rate);
    const c1 = xha.seal(p, key, nonce, ad, m1);
    const c2 = xha.seal(p, key, nonce, ad, m2);
    const body1 = c1.subarray(0, m1.length);
    const body2 = c2.subarray(0, m2.length);

    assert.deepEqual(xor(body1, body2), xor(m1, m2));
    assert.deepEqual(xor(body1, body2, m2), m1, 'known plaintext recovers the other');
  });

  test(`nonce reuse stops leaking after one rate block (${p})`, () => {
    const rate = prof.rateBits / 8;
    const m1 = prng(105, rate + 7);
    const m2 = prng(106, rate + 7);
    const body1 = xha.seal(p, key, nonce, ad, m1).subarray(0, m1.length);
    const body2 = xha.seal(p, key, nonce, ad, m2).subarray(0, m2.length);

    assert.deepEqual(
      xor(body1.subarray(0, rate), body2.subarray(0, rate)),
      xor(m1.subarray(0, rate), m2.subarray(0, rate)),
      'first block is a two-time pad',
    );
    assert.notDeepEqual(
      xor(body1.subarray(rate), body2.subarray(rate)),
      xor(m1.subarray(rate), m2.subarray(rate)),
      'later blocks absorb the ciphertext, so the pad does not repeat',
    );
  });

  test(`SIV does not reuse the keystream under nonce reuse (${p})`, () => {
    const m1 = prng(107, 64);
    const m2 = prng(108, 64);
    const s1 = xha.sivSeal(p, key, nonce, ad, m1);
    const s2 = xha.sivSeal(p, key, nonce, ad, m2);
    const t1 = s1.subarray(0, prof.tagBytes);
    const t2 = s2.subarray(0, prof.tagBytes);

    assert.notDeepEqual(t1, t2, 'different messages produce different tags');
    assert.notDeepEqual(
      xor(s1.subarray(prof.tagBytes), s2.subarray(prof.tagBytes)),
      xor(m1, m2),
      'the tag is the nonce, so the keystream changes',
    );
  });
}

// ---------------------------------------------------------------------------
// Commitment field stripping
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const prof = xha.PROFILES[p];
  const key = prng(201, prof.keyBytes);
  const nonce = prng(202, prof.nonceBytes);
  const ad = utf8('commit attack');

  test(`stripping the commitment field leaves a valid plain AEAD ciphertext (${p})`, () => {
    const msg = utf8('strip me');
    const committed = xha.commitSeal(p, key, nonce, ad, msg);
    const stripped = committed.subarray(0, committed.length - 2 * prof.tagBytes);

    assert.deepEqual(
      xha.open(p, key, nonce, ad, stripped),
      msg,
      'the inner ciphertext is still valid',
    );
    assert.equal(
      xha.commitOpen(p, key, nonce, ad, stripped),
      null,
      'the committed parser rejects the stripped value',
    );
  });

  test(`a plain AEAD ciphertext is not accepted as committed (${p})`, () => {
    const msg = utf8('not committed');
    const plain = xha.seal(p, key, nonce, ad, msg);
    assert.equal(xha.commitOpen(p, key, nonce, ad, plain), null);
  });
}

// ---------------------------------------------------------------------------
// Domain separation, with a deliberately broken positive control
// ---------------------------------------------------------------------------

test('domain separation differs where a domain-ignoring padding collides', () => {
  const rate = 64;
  const msg = prng(301, 100);

  function brokenPad(data, rate, domain) {
    const blocks = Math.floor((data.length + 1) / rate) + 1;
    const out = new Uint8Array(blocks * rate);
    out.set(data, 0);
    out[data.length] = 0x01; // ignores the domain argument on purpose
    out[out.length - 1] = 0x80;
    return out;
  }

  assert.deepEqual(
    brokenPad(msg, rate, 0x01),
    brokenPad(msg, rate, 0x02),
    'the positive control collides across domains',
  );
  assert.notDeepEqual(pad(msg, rate, 0x01), pad(msg, rate, 0x02));
  assert.notDeepEqual(pad(msg, rate, 0x03), pad(msg, rate, 0x11));
});

// ---------------------------------------------------------------------------
// Length extension: Merkle-Damgard positive control, sponge negative check
// ---------------------------------------------------------------------------

test('length extension works on a Merkle-Damgard toy and has no sponge state to resume from', () => {
  // This toy is deliberately not XHA-24. It has a 32-byte chaining value, a
  // 64-byte block and SHA-256 as the fixed-length compression, so the classic
  // extension attack has a controlled target. It proves the attack mechanics,
  // not that XHA-24 is or is not extendable.
  const BLOCK = 64;
  const DIGEST = 32;

  function sha256(...parts) {
    const h = createHash('sha256');
    for (const part of parts) h.update(part);
    return new Uint8Array(h.digest());
  }

  function mdPad(len) {
    const padded = Math.ceil((len + 1 + 8) / BLOCK) * BLOCK;
    const out = new Uint8Array(padded - len);
    out[0] = 0x80;
    let bits = BigInt(len) * 8n;
    for (let i = 0; i < 8; i++) {
      out[out.length - 1 - i] = Number(bits & 0xffn);
      bits >>= 8n;
    }
    return out;
  }

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const part of parts) {
      out.set(part, off);
      off += part.length;
    }
    return out;
  }

  function toyMd(message) {
    const padded = concat(message, mdPad(message.length));
    let chain = new Uint8Array(DIGEST);
    for (let off = 0; off < padded.length; off += BLOCK) {
      chain = sha256(chain, padded.subarray(off, off + BLOCK));
    }
    return chain;
  }

  function toyMdExtend(digest, prefixLen, suffix) {
    const tail = concat(suffix, mdPad(prefixLen + suffix.length));
    let chain = digest;
    for (let off = 0; off < tail.length; off += BLOCK) {
      chain = sha256(chain, tail.subarray(off, off + BLOCK));
    }
    return chain;
  }

  const secret = utf8('secret-key');
  const message = utf8('amount=10');
  const suffix = utf8('&admin=1');

  const original = toyMd(concat(secret, message));
  const glue = mdPad(secret.length + message.length);
  const prefixLen = secret.length + message.length + glue.length;
  const forged = toyMdExtend(original, prefixLen, suffix);
  const target = toyMd(concat(secret, message, glue, suffix));
  assert.deepEqual(forged, target, 'positive control: the MD toy is extendable');

  // The real sponge digest is only `cols` bytes of a `4*cols` state. An
  // attacker who knows the digest must still guess the rest of the rate and
  // the whole capacity. Two different guesses produce different values, so
  // the digest alone is not a resumable state. This is a negative check, not
  // a proof that no extension attack exists.
  const digest = xha.hash('256', concat(secret, message));
  assert.equal(digest.length, DIGEST);

  function spongeAttempt(fill) {
    const guess = new Uint8Array(4 * 32);
    guess.set(digest, 0);
    guess.fill(fill, DIGEST);
    const sp = new Sponge(32, 24);
    sp.domain = DOMAIN.HASH;
    sp.state.set(guess);
    sp.absorb(suffix);
    return sp.squeeze(DIGEST);
  }

  const zeros = spongeAttempt(0x00);
  const ones = spongeAttempt(0xff);
  assert.notDeepEqual(zeros, ones, 'the missing state bytes change the result');
  assert.notDeepEqual(
    zeros,
    xha.hash('256', concat(secret, message, suffix)),
    'a digest-guess does not reproduce a plain append',
  );
});
