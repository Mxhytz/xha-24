'use strict';

/**
 * XHA-24: sponge, hash, XOF, MAC and KDF.
 *
 * Profile-independent geometry (everything scales with `cols`):
 *
 *     state     = 4 * cols bytes
 *     rate      = 2 * cols bytes   (= half the state)
 *     capacity  = 2 * cols bytes   (= half the state)
 *
 *     cols = 32   -> 1024-bit state, 512-bit capacity, 256-bit security
 *     cols = 64   -> 2048-bit state, 1024-bit capacity, 512-bit security
 *     cols = 128  -> 4096-bit state, 2048-bit capacity, 1024-bit security
 *                    (experimental; needs more than 24 rounds, see the profile)
 *
 * Padding is pad10*1 with a domain byte placed immediately after the message:
 *
 *     blocks = floor((len + 1) / rate) + 1
 *     out[len] = domain
 *     out[out.length - 1] = 0x80
 *
 * The domain byte is therefore never overwritten by the 0x80 terminator, which
 * is what makes the encoding injective. `domain` must never be 0x00.
 */

const { permute, ROUNDS } = require('./permutation');
const { concat, toBytes, toKeyBytes, u64be, ctEqual, wipe } = require('./util');
const { InvalidArgumentError, InvalidKeyError } = require('./errors');
const native = require('./native');

const DOMAIN = Object.freeze({
  HASH: 0x01,
  XOF: 0x02,
  MAC: 0x03,
  KDF: 0x06,
  COMMIT: 0x07,
  COMMIT_SC: 0x08,
});

function pad(data, rate, domain) {
  if (domain === 0x00) throw new InvalidArgumentError('domain byte must not be 0x00');
  if (domain > 0xff) throw new InvalidArgumentError('domain byte out of range');
  const blocks = Math.floor((data.length + 1) / rate) + 1;
  const out = new Uint8Array(blocks * rate);
  out.set(data, 0);
  out[data.length] = domain;
  out[out.length - 1] = 0x80;
  return out;
}

class Sponge {
  constructor(cols, rounds = ROUNDS, permuteFn = permute) {
    if (cols !== 32 && cols !== 64 && cols !== 128) throw new InvalidArgumentError('cols must be 32, 64 or 128');
    if (!Number.isInteger(rounds) || rounds < 1) throw new InvalidArgumentError('rounds must be a positive integer');
    this.cols = cols;
    this.rounds = rounds;
    this.rate = 2 * cols;
    this.state = new Uint8Array(4 * cols);
    this.permuteFn = permuteFn;
  }

  permute() {
    this.permuteFn(this.state, this.cols, this.rounds);
    return this;
  }

  absorbBlock(block) {
    if (block.length !== this.rate) throw new InvalidArgumentError(`block must be ${this.rate} bytes`);
    for (let i = 0; i < this.rate; i++) this.state[i] ^= block[i];
    return this.permute();
  }

  absorb(data) {
    const padded = pad(toBytes(data), this.rate, this.domain);
    try {
      for (let off = 0; off < padded.length; off += this.rate) {
        this.absorbBlock(padded.subarray(off, off + this.rate));
      }
      return this;
    } finally {
      wipe(padded);
    }
  }

  squeeze(outLen) {
    if (!Number.isSafeInteger(outLen) || outLen < 0) {
      throw new InvalidArgumentError('outLen must be a non-negative safe integer');
    }
    const out = new Uint8Array(outLen);
    let off = 0;
    while (off < outLen) {
      const n = Math.min(this.rate, outLen - off);
      out.set(this.state.subarray(0, n), off);
      off += n;
      if (off < outLen) this.permute();
    }
    return out;
  }

  /** Overwrite the state. Best-effort: the engine may retain copies. */
  destroy() {
    this.state.fill(0);
    return this;
  }
}

/** One-shot sponge with an explicit domain byte. */
function spongeHash(cols, domain, data, outLen, rounds = ROUNDS, permuteFn = permute) {
  if (
    native.accelerator !== null &&
    native.isPristine(permuteFn) &&
    (cols === 32 || cols === 64 || cols === 128) &&
    Number.isInteger(domain) &&
    domain >= 1 &&
    domain <= 0xff &&
    Number.isInteger(rounds) &&
    rounds >= 1 &&
    rounds <= native.MAX_ROUNDS
  ) {
    const bytes = toBytes(data);
    if (!Number.isSafeInteger(outLen) || outLen < 0) {
      throw new InvalidArgumentError('outLen must be a non-negative safe integer');
    }
    return native.accelerator.spongeHash(cols, domain, bytes, outLen, rounds);
  }
  const sp = new Sponge(cols, rounds, permuteFn);
  try {
    sp.domain = domain;
    sp.absorb(data);
    return sp.squeeze(outLen);
  } finally {
    sp.destroy();
  }
}

function hash(cols, data, rounds = ROUNDS, permuteFn = permute) {
  return spongeHash(cols, DOMAIN.HASH, data, cols, rounds, permuteFn);
}

function xof(cols, data, outLen, rounds = ROUNDS, permuteFn = permute) {
  return spongeHash(cols, DOMAIN.XOF, data, outLen, rounds, permuteFn);
}

/**
 * Keyed sponge. The key is a fixed-length prefix (cols bytes), so
 * `key ‖ message` is injective for a fixed profile.
 */
function mac(cols, key, message, outLen = cols, rounds = ROUNDS, permuteFn = permute) {
  const k = toKeyBytes(key);
  if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
  const input = concat(k, toBytes(message));
  try {
    return spongeHash(cols, DOMAIN.MAC, input, outLen, rounds, permuteFn);
  } finally {
    wipe(input);
  }
}

/**
 * Derive `outLen` bytes from a key and a public label. Length-prefixing the
 * label keeps distinct labels from colliding even if one is a prefix of another.
 */
function kdf(cols, key, label, outLen, rounds = ROUNDS, permuteFn = permute) {
  const k = toKeyBytes(key);
  if (k.length !== cols) throw new InvalidKeyError(`key must be ${cols} bytes`);
  const l = toBytes(label);
  const input = concat(k, u64be(l.length), l);
  try {
    return spongeHash(cols, DOMAIN.KDF, input, outLen, rounds, permuteFn);
  } finally {
    wipe(input);
  }
}

module.exports = {
  DOMAIN,
  pad,
  Sponge,
  spongeHash,
  hash,
  xof,
  mac,
  kdf,
  ctEqual,
};
