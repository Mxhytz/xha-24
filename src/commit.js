'use strict';

/**
 * XHA-24-C: committing AEAD (encrypt-then-commit).
 *
 *     C    = XHA-24-A.Seal(K, N, AD, M)          (ct ‖ tag)
 *     Kcom = H(0x07, K ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
 *     out  = C ‖ Kcom
 *
 * Kcom binds the key and the full (N, AD, M) tuple. Opening verifies the AEAD
 * tag first, then recomputes Kcom over the recovered message. No plaintext is
 * returned before both checks pass.
 *
 * |Kcom| = 2·cols = rate. A commitment is a collision in the commitment hash,
 * so an `n`-bit output only gives 2^{n/2}. At one full rate block the sponge
 * collision bound becomes min(2^{c/2}, 2^{2n/2}) = 2^n: the capacity term and
 * the output term meet, and the commitment is n-bit.
 *
 * Cost: one extra hash over the message and one extra rate-sized field.
 */

const { permute, ROUNDS } = require('./permutation');
const { DOMAIN, spongeHash } = require('./sponge');
const aead = require('./aead');
const { concat, toBytes, toKeyBytes, u64be, ctEqual, wipe } = require('./util');
const { InvalidArgumentError, InvalidKeyError, InvalidNonceError } = require('./errors');
const native = require('./native');

function commitInput(key, nonce, ad, message) {
  return concat(key, nonce, u64be(ad.length), ad, u64be(message.length), message);
}

function commitment(cols, key, nonce, ad, message, rounds, permuteFn = permute) {
  const k = toKeyBytes(key);
  const n = toBytes(nonce);
  if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
  if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
  const input = commitInput(k, n, toBytes(ad), toBytes(message));
  try {
    return spongeHash(cols, DOMAIN.COMMIT, input, 2 * cols, rounds, permuteFn);
  } finally {
    wipe(input);
  }
}

function commitSeal(cols, key, nonce, ad, plaintext, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    const n = toBytes(nonce);
    const a = toBytes(ad);
    const m = toBytes(plaintext);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      return native.accelerator.commitSeal(cols, rounds, k, n, a, m);
    }
  }
  const k = toKeyBytes(key);
  const n = toBytes(nonce);
  const a = toBytes(ad);
  const m = toBytes(plaintext);
  let sealedBody = null;
  let kcom = null;
  try {
    sealedBody = aead.seal(cols, k, n, a, m, rounds, permuteFn);
    kcom = commitment(cols, k, n, a, m, rounds, permuteFn);
    return concat(sealedBody, kcom);
  } finally {
    if (sealedBody !== null) wipe(sealedBody);
    if (kcom !== null) wipe(kcom);
  }
}

function commitOpen(cols, key, nonce, ad, sealed, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    const n = toBytes(nonce);
    const a = toBytes(ad);
    const s = toBytes(sealed);
    if (s.length < 3 * cols) return null;
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      return native.accelerator.commitOpen(cols, rounds, k, n, a, s);
    }
  }
  const k = toKeyBytes(key);
  const n = toBytes(nonce);
  const a = toBytes(ad);
  const s = toBytes(sealed);
  if (s.length < 3 * cols) return null;
  const body = s.subarray(0, s.length - 2 * cols);
  const kcom = s.subarray(s.length - 2 * cols);
  const m = aead.open(cols, k, n, a, body, rounds, permuteFn);
  if (m === null) return null;
  let expected = null;
  try {
    expected = commitment(cols, k, n, a, m, rounds, permuteFn);
    if (!ctEqual(kcom, expected)) {
      wipe(m);
      return null;
    }
    return m;
  } catch (err) {
    wipe(m);
    throw err;
  } finally {
    if (expected !== null) wipe(expected);
  }
}

module.exports = { commitInput, commitment, commitSeal, commitOpen };
