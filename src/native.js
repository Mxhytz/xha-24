'use strict';

/**
 * Optional accelerators for the JavaScript API.
 *
 * The pure-JavaScript implementation in `src/` remains the reference and the
 * final fallback. Two optional tiers can serve selected whole-message
 * operations when the built-in permutation is pristine:
 *
 *   1. the N-API addon built from the Rust AES-NI core (`native/`), when the
 *      host CPU reports AES-NI;
 *   2. the portable WebAssembly module built from the same Rust core (`wasm/`),
 *      which has no AES-NI path and runs the SIMD128 plane-resident table-free
 *      code for whole-message operations (engines without SIMD128 fall back
 *      to pure JavaScript).
 *
 * Both produce the same bytes as the JavaScript code; neither changes any
 * profile, round count or output.
 *
 * `XHA24_NO_NATIVE=1` or `true` disables the N-API addon. `XHA24_NO_WASM=1` or
 * `true` disables the WebAssembly module. `XHA24_NO_ACCEL=1` or `true` disables
 * both. Override the addon path with `XHA24_NATIVE_PATH`; it is exclusive, so an
 * invalid path falls back to pure JavaScript without trying the WebAssembly
 * tier. Override the module path with `XHA24_WASM_PATH`; it is exclusive for
 * the WebAssembly tier.
 *
 * WARNING: experimental and unreviewed, like the rest of this repository.
 */

const fs = require('node:fs');
const path = require('node:path');

const PRISTINE = Symbol.for('xha24.pristine-permutation');
const MAX_ROUNDS = 0xffffffff;
const REQUIRED_EXPORTS = [
  'available',
  'permuteInPlace',
  'spongeHash',
  'seal',
  'open',
  'encryptOnly',
  'decryptOnly',
  'sivSeal',
  'sivOpen',
  'commitSeal',
  'commitOpen',
  'scSeal',
  'scOpen',
];

function nativeDisabled() {
  const value = process.env.XHA24_NO_NATIVE;
  const all = process.env.XHA24_NO_ACCEL;
  return value === '1' || value === 'true' || all === '1' || all === 'true';
}

function candidates() {
  if (process.env.XHA24_NATIVE_PATH) return [process.env.XHA24_NATIVE_PATH];
  return [
    path.join(__dirname, '..', 'native', 'xha24_native.node'),
    path.join(
      __dirname,
      '..',
      'native',
      'prebuilds',
      `${process.platform}-${process.arch}`,
      'xha24_native.node',
    ),
  ];
}

function loadAddon() {
  if (nativeDisabled()) return null;
  for (const candidate of candidates()) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const addon = require(candidate);
      if (!addon || typeof addon !== 'object') continue;
      let complete = true;
      for (const name of REQUIRED_EXPORTS) {
        if (typeof addon[name] !== 'function') {
          complete = false;
          break;
        }
      }
      if (!complete) continue;
      if (!addon.available()) continue;
      return addon;
    } catch {
      // A missing, stale or incompatible binary simply falls back to JS.
    }
  }
  return null;
}

const addon = loadAddon();

// An explicit native override keeps its documented exclusive semantics: an
// invalid override falls back to pure JavaScript instead of a bundled tier.
let wasmAddon = null;
if (addon === null && !process.env.XHA24_NATIVE_PATH) {
  try {
    wasmAddon = require('./wasm').addon;
  } catch {
    wasmAddon = null;
  }
}

const accelerator = addon || wasmAddon;
const mode = addon !== null ? 'native' : wasmAddon !== null ? 'wasm' : 'pure';

function markPristine(fn) {
  if (typeof fn === 'function') fn[PRISTINE] = true;
  return fn;
}

function isPristine(fn) {
  return typeof fn === 'function' && fn[PRISTINE] === true;
}

function canPermute(state, cols, rounds) {
  return (
    accelerator !== null &&
    state instanceof Uint8Array &&
    (cols === 32 || cols === 64 || cols === 128) &&
    Number.isInteger(rounds) &&
    rounds >= 1 &&
    rounds <= MAX_ROUNDS
  );
}

function permuteInPlace(state, cols, rounds, tableFree) {
  accelerator.permuteInPlace(state, cols, rounds, tableFree);
  return state;
}

module.exports = {
  addon,
  wasm: wasmAddon,
  accelerator,
  mode,
  MAX_ROUNDS,
  markPristine,
  isPristine,
  canPermute,
  permuteInPlace,
};
