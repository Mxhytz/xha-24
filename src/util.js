'use strict';

/**
 * XHA-24: small byte utilities.
 *
 * Everything here is deliberately boring: no cleverness, no hidden allocation
 * tricks, no Buffer-specific behaviour. The reference implementation favours
 * being obviously correct over being fast.
 */

const HEX = '0123456789abcdef';

const { InvalidArgumentError, InvalidKeyError } = require('./errors');

function toBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value)) {
    const out = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const b = value[i];
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        throw new InvalidArgumentError(`byte at index ${i} is not an integer in 0..255`);
      }
      out[i] = b;
    }
    return out;
  }
  throw new TypeError('expected Uint8Array, string, ArrayBuffer or number[]');
}

/**
 * Convert a key argument. Strings are rejected even though `toBytes` accepts
 * them for messages: a passphrase-shaped string silently becomes a key whose
 * bytes are UTF-8, and callers almost never mean that. Use a KDF and an
 * explicit byte array instead.
 */
function toKeyBytes(value) {
  if (typeof value === 'string') {
    throw new InvalidKeyError('keys must be byte arrays, not strings; derive bytes from a passphrase with a KDF');
  }
  return toBytes(value);
}

function concat(...parts) {
  const arrays = parts.map(toBytes);
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/** Constant-time comparison. Returns false on length mismatch (length is public). */
function ctEqual(a, b) {
  const x = toBytes(a);
  const y = toBytes(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

function bytesToHex(bytes) {
  const b = toBytes(bytes);
  let s = '';
  for (let i = 0; i < b.length; i++) s += HEX[b[i] >> 4] + HEX[b[i] & 15];
  return s;
}

function hexToBytes(hex) {
  if (typeof hex !== 'string') throw new TypeError('expected hex string');
  const clean = hex.replace(/[\s:_-]/g, '').toLowerCase();
  if (clean.length % 2 !== 0) throw new InvalidArgumentError('hex string has odd length');
  if (!/^[0-9a-f]*$/.test(clean)) throw new InvalidArgumentError('hex string contains a non-hex character');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

/** Big-endian 64-bit length prefix (used to make variable-length inputs injective). */
function u64be(n) {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new InvalidArgumentError('length must be a non-negative safe integer');
  }
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 7; i >= 0; i--) {
    out[i] = v & 0xff;
    v = Math.floor(v / 256);
  }
  return out;
}

function zeros(n) {
  return new Uint8Array(n);
}

/** Overwrite a byte array in place. Best-effort: JavaScript may retain copies. */
function wipe(bytes) {
  if (bytes instanceof Uint8Array) bytes.fill(0);
  return bytes;
}

/** Secure random bytes. Throws rather than falling back to a weak source. */
function randomBytes(n) {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new InvalidArgumentError('length must be a non-negative safe integer');
  }
  const out = new Uint8Array(n);
  const web = globalThis.crypto;
  if (web && typeof web.getRandomValues === 'function') {
    web.getRandomValues(out);
    return out;
  }
  const node = require('node:crypto');
  if (typeof node.randomFillSync === 'function') {
    node.randomFillSync(out);
    return out;
  }
  throw new Error('no secure random source available');
}

module.exports = {
  toBytes,
  toKeyBytes,
  concat,
  ctEqual,
  bytesToHex,
  hexToBytes,
  u64be,
  zeros,
  wipe,
  randomBytes,
};
