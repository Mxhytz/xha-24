'use strict';

/**
 * XHA-24-S: misuse-resistant AEAD (SIV construction).
 *
 *     K1 ‖ K2 = KDF(K, "XHA-24-SIV", 2·|K|)
 *     T       = MAC(K1, N ‖ len(AD) ‖ AD ‖ len(M) ‖ M)        |T| = |K|
 *     C       = raw-duplex-encrypt(K2, nonce = T, AD, M)
 *     output  = T ‖ C
 *
 * Properties that follow from the construction (not from the permutation):
 *
 *   - Reusing (K, N) with different messages yields different T, hence a
 *     different keystream: no two-time pad.
 *   - Reusing (K, N, M) reproduces the same output, so the only thing leaked
 *     is "this exact message was sent again".
 *   - Decryption recomputes T and compares in constant time before releasing
 *     any plaintext.
 *
 * The length prefixes make `N ‖ AD ‖ M` injective for variable-length AD/M.
 */

const { permute, ROUNDS } = require('./permutation');
const { mac, kdf } = require('./sponge');
const { encryptOnly, decryptOnly } = require('./aead');
const { concat, toBytes, toKeyBytes, u64be, ctEqual, wipe } = require('./util');
const { InvalidArgumentError, InvalidKeyError, InvalidNonceError } = require('./errors');
const native = require('./native');

const LABEL = 'XHA-24-SIV';

function splitKey(cols, key, rounds = ROUNDS, label = LABEL, permuteFn = permute) {
  const derived = kdf(cols, key, label, 2 * cols, rounds, permuteFn);
  return {
    kMac: derived.subarray(0, cols),
    kEnc: derived.subarray(cols, 2 * cols),
  };
}

function tagInput(nonce, ad, message) {
  return concat(toBytes(nonce), u64be(ad.length), ad, u64be(message.length), message);
}

function sivSeal(cols, key, nonce, ad, plaintext, rounds = ROUNDS, label = LABEL, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    label === LABEL &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const n = toBytes(nonce);
    const a = toBytes(ad);
    const m = toBytes(plaintext);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    const k = toKeyBytes(key);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      return native.accelerator.sivSeal(cols, rounds, k, n, a, m);
    }
  }
  const n = toBytes(nonce);
  const a = toBytes(ad);
  const m = toBytes(plaintext);
  if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
  const { kMac, kEnc } = splitKey(cols, key, rounds, label, permuteFn);
  let tagInputBytes = null;
  let tag = null;
  let ct = null;
  try {
    tagInputBytes = tagInput(n, a, m);
    tag = mac(cols, kMac, tagInputBytes, cols, rounds, permuteFn);
    ct = encryptOnly(cols, kEnc, tag, a, m, rounds, permuteFn);
    return concat(tag, ct);
  } finally {
    if (tagInputBytes !== null) wipe(tagInputBytes);
    if (tag !== null) wipe(tag);
    if (ct !== null) wipe(ct);
    wipe(kMac);
    wipe(kEnc);
  }
}

function sivOpen(cols, key, nonce, ad, sealed, rounds = ROUNDS, label = LABEL, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    label === LABEL &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    const n = toBytes(nonce);
    const a = toBytes(ad);
    const s = toBytes(sealed);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (s.length < cols) return null;
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      return native.accelerator.sivOpen(cols, rounds, k, n, a, s);
    }
  }
  const k = toKeyBytes(key);
  const n = toBytes(nonce);
  const a = toBytes(ad);
  const s = toBytes(sealed);
  if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
  if (s.length < cols) return null;
  const tag = s.subarray(0, cols);
  const ct = s.subarray(cols);
  const { kMac, kEnc } = splitKey(cols, k, rounds, label, permuteFn);
  let m = null;
  let tagInputBytes = null;
  let expected = null;
  try {
    m = decryptOnly(cols, kEnc, tag, a, ct, rounds, permuteFn);
    tagInputBytes = tagInput(n, a, m);
    expected = mac(cols, kMac, tagInputBytes, cols, rounds, permuteFn);
    if (!ctEqual(tag, expected)) {
      return null;
    }
    const out = m;
    m = null;
    return out;
  } finally {
    if (m !== null) wipe(m);
    if (tagInputBytes !== null) wipe(tagInputBytes);
    if (expected !== null) wipe(expected);
    wipe(kMac);
    wipe(kEnc);
  }
}

module.exports = { LABEL, splitKey, tagInput, sivSeal, sivOpen };
