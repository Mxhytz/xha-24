'use strict';

/**
 * XHA-24: duplex AEAD.
 *
 * Double-keyed initialisation and finalisation (Ascon-style), so the key is
 * present in both the rate and the capacity halves of the state.
 *
 * Geometry (all lengths scale with `cols`):
 *
 *     state    = 4 * cols bytes
 *     rate     = 2 * cols bytes
 *     key      =     cols bytes
 *     nonce    =     cols bytes
 *     tag      =     cols bytes
 *
 * Init:
 *     rate      = key ‖ nonce
 *     capacity  = key ‖ 0x11 ‖ 0^(cols-1)
 *     π(state)
 *
 * Associated data:
 *     absorb pad(AD, rate, 0x12), one π per block
 *
 * Encryption (per rate-sized chunk of length n):
 *     C_i = P_i ⊕ rate(state)[0..n)
 *     rate(state)[0..n) = C_i
 *     rate(state)[n..rate) = 0            (only when n < rate)
 *     π(state)
 *
 * Finalisation:
 *     rate[0..key)     ⊕= key
 *     capacity[0..key) ⊕= key
 *     rate[rate-1]     ⊕= 0x13
 *     π(state)
 *     T = rate(state)[0..tag)
 *
 * Decryption is the mirror image, so the state evolves identically. Plaintext
 * is buffered and only released after the tag comparison succeeds.
 */

const { permute, ROUNDS } = require('./permutation');
const { pad } = require('./sponge');
const { concat, toBytes, toKeyBytes, ctEqual, wipe } = require('./util');
const { InvalidArgumentError, InvalidKeyError, InvalidNonceError } = require('./errors');
const native = require('./native');

const INIT_MARK = 0x11;
const AD_MARK = 0x12;
const FINAL_MARK = 0x13;

class Duplex {
  constructor(cols, key, rounds = ROUNDS, permuteFn = permute) {
    if (cols !== 32 && cols !== 64 && cols !== 128) throw new InvalidArgumentError('cols must be 32, 64 or 128');
    const k = toKeyBytes(key);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    this.cols = cols;
    this.rate = 2 * cols;
    this.key = k.slice();
    this.state = new Uint8Array(4 * cols);
    this.rounds = rounds;
    this.permuteFn = permuteFn;
    this.started = false;
  }

  init(nonce) {
    const n = toBytes(nonce);
    if (n.length !== this.cols) throw new InvalidNonceError(`nonce must be ${this.cols} bytes`);
    const { state, rate, cols, key } = this;
    // rate = key ‖ nonce  (exactly fills the rate)
    state.set(key, 0);
    state.set(n, cols);
    // capacity = key ‖ 0x11 ‖ 0^(cols-1)
    state.set(key, rate);
    state[rate + cols] = INIT_MARK;
    this.started = true;
    this.permuteFn(state, cols, this.rounds);
    return this;
  }

  absorbAD(ad) {
    this.#requireStarted();
    const a = toBytes(ad);
    const padded = pad(a, this.rate, AD_MARK);
    try {
      for (let off = 0; off < padded.length; off += this.rate) {
        for (let i = 0; i < this.rate; i++) this.state[i] ^= padded[off + i];
        this.permuteFn(this.state, this.cols, this.rounds);
      }
      return this;
    } finally {
      wipe(padded);
    }
  }

  encrypt(plaintext) {
    this.#requireStarted();
    const pt = toBytes(plaintext);
    const ct = new Uint8Array(pt.length);
    const { state, rate, cols } = this;
    for (let off = 0; off < pt.length; off += rate) {
      const n = Math.min(rate, pt.length - off);
      for (let i = 0; i < n; i++) {
        const c = pt[off + i] ^ state[i];
        ct[off + i] = c;
        state[i] = c;
      }
      for (let i = n; i < rate; i++) state[i] = 0;
      this.permuteFn(state, cols, this.rounds);
    }
    return ct;
  }

  decrypt(ciphertext) {
    this.#requireStarted();
    const ct = toBytes(ciphertext);
    const pt = new Uint8Array(ct.length);
    const { state, rate, cols } = this;
    for (let off = 0; off < ct.length; off += rate) {
      const n = Math.min(rate, ct.length - off);
      for (let i = 0; i < n; i++) {
        pt[off + i] = ct[off + i] ^ state[i];
        state[i] = ct[off + i];
      }
      for (let i = n; i < rate; i++) state[i] = 0;
      this.permuteFn(state, cols, this.rounds);
    }
    return pt;
  }

  finalise() {
    this.#requireStarted();
    const { state, rate, cols, key } = this;
    for (let i = 0; i < cols; i++) {
      state[i] ^= key[i];
      state[rate + i] ^= key[i];
    }
    state[rate - 1] ^= FINAL_MARK;
    this.permuteFn(state, cols, this.rounds);
    return state.slice(0, cols);
  }

  #requireStarted() {
    if (!this.started) throw new InvalidArgumentError('Duplex.init(nonce) must be called first');
  }

  /**
   * Overwrite key and state. Best-effort: the JavaScript engine may keep
   * copies, but the typed arrays this object owns no longer hold secrets.
   */
  destroy() {
    this.key.fill(0);
    this.state.fill(0);
    this.started = false;
    return this;
  }
}

function seal(cols, key, nonce, ad, plaintext, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    const n = toBytes(nonce);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      const a = toBytes(ad);
      const m = toBytes(plaintext);
      return native.accelerator.seal(cols, rounds, k, n, a, m);
    }
  }
  const d = new Duplex(cols, key, rounds, permuteFn);
  let ct = null;
  let tag = null;
  try {
    d.init(nonce);
    d.absorbAD(ad);
    ct = d.encrypt(plaintext);
    tag = d.finalise();
    return concat(ct, tag);
  } finally {
    if (ct !== null) wipe(ct);
    if (tag !== null) wipe(tag);
    d.destroy();
  }
}

function open(cols, key, nonce, ad, sealed, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    const s = toBytes(sealed);
    if (s.length < cols) return null;
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    const n = toBytes(nonce);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      const a = toBytes(ad);
      return native.accelerator.open(cols, rounds, k, n, a, s);
    }
  }
  const k = toKeyBytes(key);
  const s = toBytes(sealed);
  const tagLen = cols;
  if (s.length < tagLen) return null;
  const ct = s.subarray(0, s.length - tagLen);
  const tag = s.subarray(s.length - tagLen);
  const d = new Duplex(cols, k, rounds, permuteFn);
  let pt = null;
  try {
    d.init(nonce);
    d.absorbAD(ad);
    pt = d.decrypt(ct);
    const expected = d.finalise();
    try {
      if (!ctEqual(tag, expected)) {
        wipe(pt);
        pt = null;
        return null;
      }
      const out = pt;
      pt = null;
      return out;
    } finally {
      wipe(expected);
    }
  } finally {
    if (pt !== null) wipe(pt);
    d.destroy();
  }
}

/**
 * Raw duplex encryption without a trailing tag. Used by SIV, where the
 * synthetic IV *is* the authentication tag. Never expose this directly.
 */
function encryptOnly(cols, key, nonce, ad, plaintext, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    const n = toBytes(nonce);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      const a = toBytes(ad);
      const m = toBytes(plaintext);
      return native.accelerator.encryptOnly(cols, rounds, k, n, a, m);
    }
  }
  const d = new Duplex(cols, key, rounds, permuteFn);
  try {
    d.init(nonce);
    d.absorbAD(ad);
    return d.encrypt(plaintext);
  } finally {
    d.destroy();
  }
}

function decryptOnly(cols, key, nonce, ad, ciphertext, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128)
  ) {
    const k = toKeyBytes(key);
    if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
    const n = toBytes(nonce);
    if (n.length !== cols) throw new InvalidNonceError(`nonce must be ${cols} bytes`);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new InvalidArgumentError('rounds must be a positive integer');
    }
    if (rounds <= native.MAX_ROUNDS) {
      const a = toBytes(ad);
      const c = toBytes(ciphertext);
      return native.accelerator.decryptOnly(cols, rounds, k, n, a, c);
    }
  }
  const d = new Duplex(cols, key, rounds, permuteFn);
  try {
    d.init(nonce);
    d.absorbAD(ad);
    return d.decrypt(ciphertext);
  } finally {
    d.destroy();
  }
}

module.exports = {
  INIT_MARK,
  AD_MARK,
  FINAL_MARK,
  Duplex,
  seal,
  open,
  encryptOnly,
  decryptOnly,
};
