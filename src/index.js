'use strict';

/**
 * XHA-24: public API.
 *
 *   const xha = require('./src');
 *   const ct = xha.seal('256', key, nonce, ad, message);   // ct ‖ tag
 *   const pt = xha.open('256', key, nonce, ad, ct);        // Uint8Array | null
 *
 *   const sc = xha.scSeal('256', key, ad, message);   // v ‖ nonce ‖ tag ‖ ct ‖ commitment
 *   const ok = xha.scOpen('256', key, ad, sc);         // Uint8Array | null
 *
 * WARNING: EXPERIMENTAL, UNREVIEWED. Do not protect real data with this.
 */

const { permute, permuteCT, invert, invertCT, ROUNDS } = require('./permutation');
const sponge = require('./sponge');
const aead = require('./aead');
const siv = require('./siv');
const commit = require('./commit');
const sc = require('./sc');
const { toBytes, toKeyBytes, bytesToHex, hexToBytes, ctEqual, concat } = require('./util');
const {
  XhaError,
  InvalidProfileError,
  InvalidArgumentError,
  InvalidKeyError,
  InvalidNonceError,
} = require('./errors');

const VERSION = '0.2.0';

const PROFILES = Object.freeze({
  '256': Object.freeze({
    name: 'XHA-24/256',
    cols: 32,
    rounds: 24,
    stateBits: 1024,
    rateBits: 512,
    capacityBits: 512,
    securityBits: 256,
    keyBytes: 32,
    nonceBytes: 32,
    tagBytes: 32,
  }),
  '512': Object.freeze({
    name: 'XHA-24/512',
    cols: 64,
    rounds: 48,
    stateBits: 2048,
    rateBits: 1024,
    capacityBits: 1024,
    securityBits: 512,
    keyBytes: 64,
    nonceBytes: 64,
    tagBytes: 64,
  }),
  '1024': Object.freeze({
    name: 'XHA-24/1024',
    cols: 128,
    rounds: 96,
    stateBits: 4096,
    rateBits: 2048,
    capacityBits: 2048,
    securityBits: 1024,
    keyBytes: 128,
    nonceBytes: 128,
    tagBytes: 128,
    experimental: true,
  }),
  '256h': Object.freeze({
    name: 'XHA-24/256-H',
    cols: 32,
    rounds: 48,
    stateBits: 1024,
    rateBits: 512,
    capacityBits: 512,
    securityBits: 256,
    keyBytes: 32,
    nonceBytes: 32,
    tagBytes: 32,
    highMargin: true,
  }),
});

function profile(spec) {
  if (typeof spec === 'string') {
    const p = PROFILES[spec];
    if (!p) throw new InvalidProfileError(`unknown profile "${spec}" (use "256", "512", "1024" or "256h")`);
    return p;
  }
  if (typeof spec === 'number') {
    if (spec === 32) return PROFILES['256'];
    if (spec === 64) return PROFILES['512'];
    if (spec === 128) return PROFILES['1024'];
  }
  if (spec && typeof spec === 'object') {
    const name = { 32: '256', 64: '512', 128: '1024' }[spec.cols];
    if (name) {
      // A profile object may carry descriptive fields. It may select a known
      // round count for that width, including the high-margin variant, but it
      // may not invent a weaker one.
      if (spec.rounds === undefined) return PROFILES[name];
      const match = Object.values(PROFILES).find(
        (p) => p.cols === spec.cols && p.rounds === spec.rounds,
      );
      if (match) return match;
      const allowed = Object.values(PROFILES)
        .filter((p) => p.cols === spec.cols)
        .map((p) => p.rounds)
        .join(' or ');
      throw new InvalidProfileError(`rounds is fixed by the profile (${allowed})`);
    }
  }
  throw new InvalidProfileError('profile must be "256", "512", "1024", "256h", 32, 64, 128, or a profile object');
}

/**
 * Validate the option bag and select a permutation.
 *
 * Keyed modes default to the table-free path, because the table path indexes
 * memory with secret state. Unkeyed hash and XOF default to the table path,
 * because their input is public and the table-free path costs more. An explicit
 * `tableFree: false` selects the table path for benchmarking, and
 * `tableFree: true` always selects the table-free path. The option is an
 * implementation choice, not a proof of constant-time execution.
 *
 * `constantTime` is the old name. It still works, but it promised a property
 * the implementation does not prove, so `tableFree` is the supported spelling.
 */
function permuteFor(options = {}, p, defaultTableFree = false) {
  if (options === null || typeof options !== 'object') {
    throw new InvalidArgumentError('options must be an object');
  }
  // A truthy non-boolean must not silently select the table path.
  for (const name of ['tableFree', 'constantTime']) {
    if (options[name] !== undefined && typeof options[name] !== 'boolean') {
      throw new InvalidArgumentError(`${name} must be a boolean`);
    }
  }
  if (
    options.tableFree !== undefined &&
    options.constantTime !== undefined &&
    options.tableFree !== options.constantTime
  ) {
    throw new InvalidArgumentError('tableFree and constantTime disagree; constantTime is a deprecated alias');
  }
  // Rounds are a property of the profile. A redundant exact match is allowed;
  // any other value is an error rather than a silent no-op.
  if (p && options.rounds !== undefined && options.rounds !== p.rounds) {
    throw new InvalidArgumentError(`rounds is fixed by the profile (${p.rounds})`);
  }
  const selected = options.tableFree === undefined ? options.constantTime : options.tableFree;
  const useTableFree = selected === undefined ? defaultTableFree : selected;
  return useTableFree ? permuteCT : permute;
}

const api = {
  VERSION,
  PROFILES,
  ROUNDS,
  DOMAIN: sponge.DOMAIN,
  profile,

  // error types
  XhaError,
  InvalidProfileError,
  InvalidArgumentError,
  InvalidKeyError,
  InvalidNonceError,

  // permutation (exposed for analysis and tests)
  permute,
  permuteCT,
  invert,
  invertCT,

  // hashing
  hash(spec, data, options = {}) {
    const p = profile(spec);
    return sponge.hash(p.cols, toBytes(data), p.rounds, permuteFor(options, p));
  },
  xof(spec, data, outLen, options = {}) {
    const p = profile(spec);
    if (!Number.isSafeInteger(outLen) || outLen < 0) {
      throw new InvalidArgumentError('outLen must be a non-negative safe integer');
    }
    return sponge.xof(p.cols, toBytes(data), outLen, p.rounds, permuteFor(options, p));
  },
  mac(spec, key, message, outLen, options = {}) {
    const p = profile(spec);
    if (outLen !== undefined && (!Number.isSafeInteger(outLen) || outLen < 0)) {
      throw new InvalidArgumentError('outLen must be a non-negative safe integer');
    }
    return sponge.mac(
      p.cols,
      key,
      message,
      outLen === undefined ? p.tagBytes : outLen,
      p.rounds,
      permuteFor(options, p, true),
    );
  },
  kdf(spec, key, label, outLen, options = {}) {
    const p = profile(spec);
    if (!Number.isSafeInteger(outLen) || outLen < 0) {
      throw new InvalidArgumentError('outLen must be a non-negative safe integer');
    }
    return sponge.kdf(p.cols, key, label, outLen, p.rounds, permuteFor(options, p, true));
  },

  // AEAD
  seal(spec, key, nonce, ad, plaintext, options = {}) {
    const p = profile(spec);
    return aead.seal(p.cols, key, nonce, ad, plaintext, p.rounds, permuteFor(options, p, true));
  },
  open(spec, key, nonce, ad, sealed, options = {}) {
    const p = profile(spec);
    return aead.open(p.cols, key, nonce, ad, sealed, p.rounds, permuteFor(options, p, true));
  },

  // SIV (misuse-resistant)
  sivSeal(spec, key, nonce, ad, plaintext, options = {}) {
    const p = profile(spec);
    return siv.sivSeal(p.cols, key, nonce, ad, plaintext, p.rounds, undefined, permuteFor(options, p, true));
  },
  sivOpen(spec, key, nonce, ad, sealed, options = {}) {
    const p = profile(spec);
    return siv.sivOpen(p.cols, key, nonce, ad, sealed, p.rounds, undefined, permuteFor(options, p, true));
  },

  // Committing AEAD (encrypt-then-commit)
  commitSeal(spec, key, nonce, ad, plaintext, options = {}) {
    const p = profile(spec);
    return commit.commitSeal(p.cols, key, nonce, ad, plaintext, p.rounds, permuteFor(options, p, true));
  },
  commitOpen(spec, key, nonce, ad, sealed, options = {}) {
    const p = profile(spec);
    return commit.commitOpen(p.cols, key, nonce, ad, sealed, p.rounds, permuteFor(options, p, true));
  },

  // XHA-24-SC: SIV + commitment + framed nonce. Generates the nonce unless
  // options.nonce is supplied. The round count cannot be overridden.
  scSeal(spec, key, ad, plaintext, options = {}) {
    const p = profile(spec);
    return sc.sealRandom(p.cols, key, ad, plaintext, {
      nonce: options.nonce,
      rounds: p.rounds,
      permuteFn: permuteFor(options, p, true),
    });
  },
  scOpen(spec, key, ad, sealed, options = {}) {
    const p = profile(spec);
    return sc.open(p.cols, key, ad, sealed, p.rounds, permuteFor(options, p, true));
  },
  SC_VERSION: sc.VERSION,

  // utilities
  toBytes,
  toKeyBytes,
  concat,
  ctEqual,
  bytesToHex,
  hexToBytes,
};

module.exports = api;
