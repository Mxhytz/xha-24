'use strict';

/**
 * XHA-24-SC: SIV, key commitment and a self-describing frame.
 *
 * One call that combines the properties an AEAD is reviewed on, so a
 * caller cannot ship only some of them:
 *
 *   - misuse resistance (SIV): reusing a nonce leaks message equality only;
 *   - key commitment (CMT-1 / CMT-4) at the 2^n level;
 *   - a self-contained frame with a version byte and the nonce, so there is no
 *     out-of-band nonce to reuse by accident;
 *   - a domain byte for this profile alone, so its commitment cannot collide
 *     with the plain committing profile.
 *
 *     v      = 0x01
 *     N      = nonce, |N| = cols
 *     T ‖ C  = SIV(K, N, AD, M)                     // label "XHA-24-SC"
 *     Kcom   = H(0x08, K ‖ v ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)   |Kcom| = 2·cols
 *     out    = v ‖ N ‖ T ‖ C ‖ Kcom
 *
 * The label and the commitment domain keep every SC output distinct from the
 * S and C profiles even for identical inputs. The nonce is public; it is in
 * the frame so decryption needs nothing else.
 *
 * This does not make the construction proven. It makes the mode layer answer
 * the questions an AEAD review asks (misuse, commitment, framing) in one place.
 * The permutation assumption is unchanged.
 */

const { permute, ROUNDS } = require('./permutation');
const { DOMAIN, spongeHash } = require('./sponge');
const { sivSeal, sivOpen } = require('./siv');
const { concat, toBytes, toKeyBytes, u64be, ctEqual, randomBytes, wipe } = require('./util');
const { InvalidArgumentError, InvalidKeyError, InvalidNonceError } = require('./errors');
const native = require('./native');

const VERSION = 0x01;
const LABEL = 'XHA-24-SC';
const COMMIT_DOMAIN = DOMAIN.COMMIT_SC;

function commitmentInput(key, nonce, ad, message) {
  return concat(
    key,
    Uint8Array.of(VERSION),
    nonce,
    u64be(ad.length),
    ad,
    u64be(message.length),
    message,
  );
}

function commitment(cols, key, nonce, ad, message, rounds, permuteFn = permute) {
  const input = commitmentInput(toKeyBytes(key), toBytes(nonce), toBytes(ad), toBytes(message));
  try {
    return spongeHash(
      cols,
      COMMIT_DOMAIN,
      input,
      2 * cols,
      rounds,
      permuteFn,
    );
  } finally {
    wipe(input);
  }
}

/** Deterministic core: the caller supplies the nonce. Used by tests and KATs. */
function seal(cols, key, nonce, ad, plaintext, rounds = ROUNDS, permuteFn = permute) {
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
      return native.accelerator.scSeal(cols, rounds, k, n, a, m);
    }
  }
  const k = toKeyBytes(key);
  const n = toBytes(nonce);
  const a = toBytes(ad);
  const m = toBytes(plaintext);
  if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
  if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
  let body = null;
  let kcom = null;
  try {
    body = sivSeal(cols, k, n, a, m, rounds, LABEL, permuteFn);
    kcom = commitment(cols, k, n, a, m, rounds, permuteFn);
    return concat(Uint8Array.of(VERSION), n, body, kcom);
  } finally {
    if (body !== null) wipe(body);
    if (kcom !== null) wipe(kcom);
  }
}

/** Parse the frame, verify SIV then commitment, return plaintext or null. */
function open(cols, key, ad, sealed, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    const s = toBytes(sealed);
    const minimum = 1 + 4 * cols;
    if (s.length < minimum) return null;
    if (s[0] !== VERSION) return null;
    const a = toBytes(ad);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      return native.accelerator.scOpen(cols, rounds, k, a, s);
    }
  }
  const k = toKeyBytes(key);
  const s = toBytes(sealed);
  const minimum = 1 + 4 * cols;
  if (s.length < minimum) return null;
  if (s[0] !== VERSION) return null;
  const n = s.subarray(1, 1 + cols);
  const body = s.subarray(1 + cols, s.length - 2 * cols);
  const kcom = s.subarray(s.length - 2 * cols);
  const m = sivOpen(cols, k, n, ad, body, rounds, LABEL, permuteFn);
  if (m === null) return null;
  let expected = null;
  try {
    expected = commitment(cols, k, n, ad, m, rounds, permuteFn);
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

/** Convenience: generate a fresh nonce unless one is supplied. */
function sealRandom(cols, key, ad, plaintext, options = {}) {
  const nonce = options.nonce === undefined ? randomBytes(cols) : toBytes(options.nonce);
  const rounds = options.rounds === undefined ? ROUNDS : options.rounds;
  const permuteFn = options.permuteFn === undefined ? permute : options.permuteFn;
  return seal(cols, key, nonce, ad, plaintext, rounds, permuteFn);
}

module.exports = { VERSION, LABEL, COMMIT_DOMAIN, commitment, seal, open, sealRandom };
