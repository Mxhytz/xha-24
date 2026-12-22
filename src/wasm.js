'use strict';

/**
 * Optional WebAssembly accelerator for the JavaScript API.
 *
 * Loaded by `src/native.js` when the N-API addon is not present or is disabled.
 * The module is built from the same Rust core as the addon, but WebAssembly
 * has no AES round instruction, so whole-message operations run the SIMD128
 * plane-resident table-free path instead of AES-NI (the scalar table path is
 * used when explicitly selected). An engine without SIMD128 rejects the module
 * and falls back to pure JavaScript. The pure-JavaScript implementation
 * remains the reference and final fallback. Output bytes are unchanged.
 *
 * Disable with `XHA24_NO_WASM=1` or `XHA24_NO_WASM=true` (also
 * `XHA24_NO_ACCEL=1` or `true` disables both accelerators). Override the module
 * path with `XHA24_WASM_PATH=/path/to/xha24_wasm.wasm`; the override is
 * exclusive, so an invalid path falls back to pure JavaScript.
 *
 * WARNING: experimental and unreviewed, like the rest of this repository.
 */

const fs = require('node:fs');
const path = require('node:path');

const MAX_ROUNDS = 0xffffffff;
const MAX_BYTES = 0x7fff0000;
const REQUIRED_EXPORTS = [
  'memory',
  'xha24_alloc',
  'xha24_dealloc',
  'xha24_permute',
  'xha24_sponge_hash',
  'xha24_seal',
  'xha24_open',
  'xha24_encrypt_only',
  'xha24_decrypt_only',
  'xha24_siv_seal',
  'xha24_siv_open',
  'xha24_commit_seal',
  'xha24_commit_open',
  'xha24_sc_seal',
  'xha24_sc_open',
];

function wasmDisabled() {
  const value = process.env.XHA24_NO_WASM;
  const all = process.env.XHA24_NO_ACCEL;
  return value === '1' || value === 'true' || all === '1' || all === 'true';
}

function candidates() {
  if (process.env.XHA24_WASM_PATH) return [process.env.XHA24_WASM_PATH];
  return [path.join(__dirname, '..', 'wasm', 'xha24_wasm.wasm')];
}

function loadBackend() {
  if (wasmDisabled()) return null;
  for (const candidate of candidates()) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const module = new WebAssembly.Module(fs.readFileSync(candidate));
      const instance = new WebAssembly.Instance(module, {});
      const exports = instance.exports;
      let complete = true;
      for (const name of REQUIRED_EXPORTS) {
        const kind = name === 'memory' ? 'object' : 'function';
        if (!exports[name] || typeof exports[name] !== kind) {
          complete = false;
          break;
        }
      }
      if (!complete) continue;
      if (!(exports.memory instanceof WebAssembly.Memory)) continue;
      return createBackend(exports);
    } catch {
      // A missing or incompatible module falls back to pure JavaScript.
    }
  }
  return null;
}

function createBackend(exports) {
  const memory = exports.memory;
  let scratchPtr = 0;
  let scratchCap = 0;

  function wipeRegion(base, len) {
    if (len > 0) new Uint8Array(memory.buffer).fill(0, base, base + len);
  }

  function ensure(total) {
    if (!Number.isSafeInteger(total) || total < 0 || total > MAX_BYTES) {
      throw new RangeError('input or output too large for the WebAssembly accelerator');
    }
    if (total > scratchCap) {
      let cap = scratchCap || 4096;
      while (cap < total) {
        cap *= 2;
        if (cap > MAX_BYTES) {
          cap = total;
          break;
        }
      }
      const newPtr = exports.xha24_alloc(cap) >>> 0;
      if (newPtr === 0) throw new Error('WebAssembly accelerator allocation failed');
      if (scratchPtr && scratchCap) {
        // Wipe the old scratch region before returning it to the allocator.
        wipeRegion(scratchPtr, scratchCap);
        exports.xha24_dealloc(scratchPtr, scratchCap);
      }
      scratchPtr = newPtr;
      scratchCap = cap;
    }
    return new Uint8Array(memory.buffer);
  }

  function bytes(value, name) {
    if (!(value instanceof Uint8Array)) {
      throw new TypeError(`${name} must be a Uint8Array`);
    }
    return value;
  }

  function checkColsRounds(cols, rounds) {
    if (cols !== 32 && cols !== 64 && cols !== 128) {
      throw new RangeError('cols must be 32, 64 or 128');
    }
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new RangeError('rounds must be a positive integer');
    }
    if (rounds > MAX_ROUNDS) throw new RangeError('rounds out of range');
  }

  function checkKeyNonce(cols, key, nonce) {
    if (key.length !== cols) throw new RangeError(`key must be ${cols} bytes`);
    if (nonce.length !== cols) throw new RangeError(`nonce must be ${cols} bytes`);
  }

  function checkOutLen(outLen) {
    if (!Number.isSafeInteger(outLen) || outLen < 0) {
      throw new RangeError('output length must be a non-negative safe integer');
    }
    return outLen;
  }

  /**
   * Copy `arrays` into the scratch region, run `call(base, offsets, outPtr)`,
   * and copy the written output into a fresh JavaScript-owned Uint8Array.
   * Returns null when `call` reports authentication failure.
   *
   * The used scratch region (inputs and output) is wiped in a `finally` block
   * on success, authentication failure and thrown errors.
   */
  function withOutput(arrays, outLen, call) {
    let total = 0;
    const offsets = [];
    for (const array of arrays) {
      offsets.push(total);
      total += array.byteLength;
    }
    const outOffset = total;
    total += outLen;
    let view = ensure(total);
    const base = scratchPtr;
    try {
      for (let i = 0; i < arrays.length; i++) {
        if (arrays[i].byteLength > 0) view.set(arrays[i], base + offsets[i]);
      }
      const outPtr = base + outOffset;
      const status = call(base, offsets, outPtr);
      view = new Uint8Array(memory.buffer);
      if (!status) return null;
      const out = new Uint8Array(outLen);
      if (outLen > 0) out.set(view.subarray(outPtr, outPtr + outLen));
      return out;
    } finally {
      wipeRegion(base, total);
    }
  }

  const backend = {
    available() {
      return true;
    },

    permuteInPlace(state, cols, rounds, tableFree) {
      bytes(state, 'state');
      checkColsRounds(cols, rounds);
      if (state.length !== 4 * cols) {
        throw new RangeError(`state must be ${4 * cols} bytes`);
      }
      let view = ensure(state.length);
      const base = scratchPtr;
      try {
        if (state.length > 0) view.set(state, base);
        const status = exports.xha24_permute(
          base,
          state.length,
          cols,
          rounds,
          tableFree ? 1 : 0,
        );
        if (!status) throw new Error('WebAssembly permutation failed');
        view = new Uint8Array(memory.buffer);
        state.set(view.subarray(base, base + state.length));
      } finally {
        wipeRegion(base, state.length);
      }
    },

    spongeHash(cols, domain, data, outLen, rounds) {
      checkColsRounds(cols, rounds);
      if (!Number.isInteger(domain) || domain < 1 || domain > 0xff) {
        throw new RangeError('domain byte out of range');
      }
      bytes(data, 'data');
      checkOutLen(outLen);
      return withOutput([data], outLen, (base, offsets, outPtr) =>
        exports.xha24_sponge_hash(
          cols,
          domain,
          base + offsets[0],
          data.length,
          outPtr,
          outLen,
          rounds,
        ),
      );
    },

    seal(cols, rounds, key, nonce, ad, plaintext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(plaintext, 'plaintext');
      checkKeyNonce(cols, key, nonce);
      return withOutput([key, nonce, ad, plaintext], plaintext.length + cols, (base, off, outPtr) =>
        exports.xha24_seal(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          plaintext.length,
          outPtr,
          plaintext.length + cols,
        ),
      );
    },

    open(cols, rounds, key, nonce, ad, sealed) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(sealed, 'sealed');
      checkKeyNonce(cols, key, nonce);
      if (sealed.length < cols) return null;
      return withOutput([key, nonce, ad, sealed], sealed.length - cols, (base, off, outPtr) =>
        exports.xha24_open(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          sealed.length,
          outPtr,
          sealed.length - cols,
        ),
      );
    },

    encryptOnly(cols, rounds, key, nonce, ad, plaintext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(plaintext, 'plaintext');
      checkKeyNonce(cols, key, nonce);
      return withOutput([key, nonce, ad, plaintext], plaintext.length, (base, off, outPtr) =>
        exports.xha24_encrypt_only(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          plaintext.length,
          outPtr,
          plaintext.length,
        ),
      );
    },

    decryptOnly(cols, rounds, key, nonce, ad, ciphertext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(ciphertext, 'ciphertext');
      checkKeyNonce(cols, key, nonce);
      return withOutput([key, nonce, ad, ciphertext], ciphertext.length, (base, off, outPtr) =>
        exports.xha24_decrypt_only(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          ciphertext.length,
          outPtr,
          ciphertext.length,
        ),
      );
    },

    sivSeal(cols, rounds, key, nonce, ad, plaintext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(plaintext, 'plaintext');
      checkKeyNonce(cols, key, nonce);
      const outLen = cols + plaintext.length;
      return withOutput([key, nonce, ad, plaintext], outLen, (base, off, outPtr) =>
        exports.xha24_siv_seal(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          plaintext.length,
          outPtr,
          outLen,
        ),
      );
    },

    sivOpen(cols, rounds, key, nonce, ad, sealed) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(sealed, 'sealed');
      checkKeyNonce(cols, key, nonce);
      if (sealed.length < cols) return null;
      const outLen = sealed.length - cols;
      return withOutput([key, nonce, ad, sealed], outLen, (base, off, outPtr) =>
        exports.xha24_siv_open(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          sealed.length,
          outPtr,
          outLen,
        ),
      );
    },

    commitSeal(cols, rounds, key, nonce, ad, plaintext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(plaintext, 'plaintext');
      checkKeyNonce(cols, key, nonce);
      const outLen = plaintext.length + 3 * cols;
      return withOutput([key, nonce, ad, plaintext], outLen, (base, off, outPtr) =>
        exports.xha24_commit_seal(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          plaintext.length,
          outPtr,
          outLen,
        ),
      );
    },

    commitOpen(cols, rounds, key, nonce, ad, sealed) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(sealed, 'sealed');
      checkKeyNonce(cols, key, nonce);
      if (sealed.length < 3 * cols) return null;
      const outLen = sealed.length - 3 * cols;
      return withOutput([key, nonce, ad, sealed], outLen, (base, off, outPtr) =>
        exports.xha24_commit_open(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          sealed.length,
          outPtr,
          outLen,
        ),
      );
    },

    scSeal(cols, rounds, key, nonce, ad, plaintext) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(nonce, 'nonce');
      bytes(ad, 'ad');
      bytes(plaintext, 'plaintext');
      checkKeyNonce(cols, key, nonce);
      const outLen = 1 + 4 * cols + plaintext.length;
      return withOutput([key, nonce, ad, plaintext], outLen, (base, off, outPtr) =>
        exports.xha24_sc_seal(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          nonce.length,
          base + off[2],
          ad.length,
          base + off[3],
          plaintext.length,
          outPtr,
          outLen,
        ),
      );
    },

    scOpen(cols, rounds, key, ad, sealed) {
      checkColsRounds(cols, rounds);
      bytes(key, 'key');
      bytes(ad, 'ad');
      bytes(sealed, 'sealed');
      if (key.length !== cols) throw new RangeError(`key must be ${cols} bytes`);
      if (sealed.length < 1 + 4 * cols) return null;
      const outLen = sealed.length - (1 + 4 * cols);
      return withOutput([key, ad, sealed], outLen, (base, off, outPtr) =>
        exports.xha24_sc_open(
          cols,
          rounds,
          base + off[0],
          key.length,
          base + off[1],
          ad.length,
          base + off[2],
          sealed.length,
          outPtr,
          outLen,
        ),
      );
    },
  };

  return backend;
}

const addon = loadBackend();

module.exports = {
  addon,
  MAX_ROUNDS,
  MAX_BYTES,
  // Internal: lets tests supply instrumented WebAssembly exports and inspect
  // scratch-memory wiping. Not part of the package API.
  _createBackend: createBackend,
};
