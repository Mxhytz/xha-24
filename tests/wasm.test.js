'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const WASM_PATH = path.join(ROOT, 'wasm', 'xha24_wasm.wasm');
const HAS_WASM = fs.existsSync(WASM_PATH);
const WASM_SKIP = HAS_WASM ? false : 'WebAssembly module not built';

const xha = require('../src');

const ENV_KEYS = [
  'XHA24_NO_NATIVE',
  'XHA24_NATIVE_PATH',
  'XHA24_NO_WASM',
  'XHA24_NO_ACCEL',
  'XHA24_WASM_PATH',
];

function runChild(code, env = {}) {
  const merged = { ...process.env };
  for (const name of ENV_KEYS) {
    if (!(name in env)) delete merged[name];
  }
  Object.assign(merged, env);
  const res = spawnSync(process.execPath, ['-e', code], {
    cwd: ROOT,
    env: merged,
    encoding: 'utf8',
    timeout: 120000,
  });
  assert.equal(res.status, 0, `child failed: ${res.stderr}`);
  return res.stdout.trim();
}

function hex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function loaderInfo(env) {
  return JSON.parse(runChild(
    `
      const n = require('./src/native');
      process.stdout.write(JSON.stringify({
        mode: n.mode,
        addon: n.addon !== null,
        wasm: n.wasm !== null,
        accelerator: n.accelerator !== null,
        acceleratorIsWasm: n.accelerator !== null && n.accelerator === n.wasm,
      }));
    `,
    env,
  ));
}

test('XHA24_NO_NATIVE=1 and true select the WebAssembly tier', { skip: WASM_SKIP }, () => {
  for (const value of ['1', 'true']) {
    const info = loaderInfo({ XHA24_NO_NATIVE: value });
    assert.equal(info.mode, 'wasm', `XHA24_NO_NATIVE=${value}`);
    assert.equal(info.addon, false);
    assert.equal(info.wasm, true);
    assert.equal(info.accelerator, true);
    assert.equal(info.acceleratorIsWasm, true);
  }
});

test('XHA24_NO_WASM and XHA24_NO_ACCEL disable the WebAssembly tier', { skip: WASM_SKIP }, () => {
  for (const value of ['1', 'true']) {
    const noNativeNoWasm = loaderInfo({ XHA24_NO_NATIVE: '1', XHA24_NO_WASM: value });
    assert.deepEqual(
      noNativeNoWasm,
      { mode: 'pure', addon: false, wasm: false, accelerator: false, acceleratorIsWasm: false },
      `XHA24_NO_WASM=${value} with native disabled`,
    );

    const allDisabled = loaderInfo({ XHA24_NO_ACCEL: value });
    assert.deepEqual(
      allDisabled,
      { mode: 'pure', addon: false, wasm: false, accelerator: false, acceleratorIsWasm: false },
      `XHA24_NO_ACCEL=${value}`,
    );

    // Disabling only the wasm tier leaves the native addon decision alone.
    const noWasm = loaderInfo({ XHA24_NO_WASM: value });
    assert.equal(noWasm.wasm, false, `XHA24_NO_WASM=${value}`);
    assert.equal(noWasm.accelerator, noWasm.addon);
    assert.equal(noWasm.mode, noWasm.addon ? 'native' : 'pure');
  }
});

test('XHA24_WASM_PATH is an exclusive override', { skip: WASM_SKIP }, () => {
  const msg = Uint8Array.from([1, 2, 3]);
  const expected = hex(xha.hash('256', msg));
  const missing = path.join(os.tmpdir(), `xha24-missing-${process.pid}.wasm`);
  for (const override of [missing, path.join(ROOT, 'package.json')]) {
    const parsed = JSON.parse(runChild(
      `
        const n = require('./src/native');
        const api = require('./src');
        process.stdout.write(JSON.stringify({
          mode: n.mode,
          wasm: n.wasm !== null,
          hex: Buffer.from(api.hash('256', Uint8Array.from([1, 2, 3]))).toString('hex'),
        }));
      `,
      { XHA24_NO_NATIVE: '1', XHA24_WASM_PATH: override },
    ));
    assert.equal(parsed.mode, 'pure', `override ${override}`);
    assert.equal(parsed.wasm, false);
    assert.equal(parsed.hex, expected);
  }

  const valid = loaderInfo({ XHA24_NO_NATIVE: '1', XHA24_WASM_PATH: WASM_PATH });
  assert.equal(valid.mode, 'wasm');
  assert.equal(valid.wasm, true);

  // The disable flags win even when a path override is also set.
  const disabled = loaderInfo({
    XHA24_NO_NATIVE: '1',
    XHA24_NO_WASM: '1',
    XHA24_WASM_PATH: WASM_PATH,
  });
  assert.equal(disabled.mode, 'pure');
  assert.equal(disabled.wasm, false);
});

test('a non-pristine permuteFn bypasses whole-message wasm dispatch', { skip: WASM_SKIP }, () => {
  const parsed = JSON.parse(runChild(
    `
      const sponge = require('./src/sponge');
      const perm = require('./src/permutation');
      const api = require('./src');
      const msg = Uint8Array.from({ length: 64 }, (_, i) => i);
      let calls = 0;
      const wrapped = (state, cols, rounds) => {
        calls++;
        return perm.permuteCT(state, cols, rounds);
      };
      const out = sponge.hash(32, msg, 24, wrapped);
      process.stdout.write(JSON.stringify({
        mode: require('./src/native').mode,
        calls,
        hex: Buffer.from(out).toString('hex'),
        expected: Buffer.from(api.hash('256', msg)).toString('hex'),
      }));
    `,
    { XHA24_NO_NATIVE: '1' },
  ));
  assert.equal(parsed.mode, 'wasm');
  assert.ok(parsed.calls > 0, 'wrapped permutation was called');
  assert.equal(parsed.hex, parsed.expected);
});

const PARITY_SCRIPT = `
  const assert = require('node:assert/strict');
  const api = require('./src');
  const aead = require('./src/aead');
  const native = require('./src/native');
  const hex = (bytes) => Buffer.from(bytes).toString('hex');

  const inputs = (profile) => {
    const p = api.PROFILES[profile];
    return {
      key: Uint8Array.from({ length: p.keyBytes }, (_, i) => (i * 7 + 1) & 0xff),
      nonce: Uint8Array.from({ length: p.nonceBytes }, (_, i) => (i * 11 + 3) & 0xff),
      ad: Uint8Array.from([0, 1, 2, 3, 250, 251]),
      msg: Uint8Array.from({ length: 333 }, (_, i) => (i * 13 + 5) & 0xff),
    };
  };

  const flipLast = (bytes) => {
    const copy = Uint8Array.from(bytes);
    copy[copy.length - 1] ^= 1;
    return copy;
  };

  if (native.mode === 'wasm') {
    assert.ok(native.wasm !== null);
    assert.equal(native.wasm.available(), true);
  }

  function fresh(value, len, label) {
    assert.ok(value instanceof Uint8Array, label + ': must be a Uint8Array');
    assert.ok(value.buffer instanceof ArrayBuffer, label + ': must be ArrayBuffer-backed');
    assert.equal(value.byteOffset, 0, label + ': byteOffset must be 0');
    assert.equal(value.buffer.byteLength, len, label + ': buffer must be exact-size');
  }

  const results = {};
  for (const profile of ['256', '512', '1024', '256h']) {
    const p = api.PROFILES[profile];
    const { key, nonce, ad, msg } = inputs(profile);
    const snapshot = [key, nonce, ad, msg].map(hex);

    const sealed = api.seal(profile, key, nonce, ad, msg);
    const opened = api.open(profile, key, nonce, ad, sealed);
    const siv = api.sivSeal(profile, key, nonce, ad, msg);
    const sivOpened = api.sivOpen(profile, key, nonce, ad, siv);
    const commit = api.commitSeal(profile, key, nonce, ad, msg);
    const commitOpened = api.commitOpen(profile, key, nonce, ad, commit);
    const sc = api.scSeal(profile, key, ad, msg, { nonce });
    const scOpened = api.scOpen(profile, key, ad, sc);

    const encrypted = aead.encryptOnly(p.cols, key, nonce, ad, msg, p.rounds);
    const decrypted = aead.decryptOnly(p.cols, key, nonce, ad, encrypted, p.rounds);

    const state = Uint8Array.from({ length: 4 * p.cols }, (_, i) => (i * 29 + 7) & 0xff);
    const table = Uint8Array.from(state);
    const ctState = Uint8Array.from(state);
    api.permute(table, p.cols, p.rounds);
    api.permuteCT(ctState, p.cols, p.rounds);

    const empty = new Uint8Array(0);
    const emptySealed = api.seal(profile, key, nonce, ad, empty);
    const emptySiv = api.sivSeal(profile, key, nonce, ad, empty);
    const emptyCommit = api.commitSeal(profile, key, nonce, ad, empty);
    const emptySc = api.scSeal(profile, key, ad, empty, { nonce });

    results[profile] = {
      hash: hex(api.hash(profile, msg)),
      seal: hex(sealed),
      open: hex(opened),
      sivSeal: hex(siv),
      sivOpen: hex(sivOpened),
      commitSeal: hex(commit),
      commitOpen: hex(commitOpened),
      scSeal: hex(sc),
      scOpen: hex(scOpened),
      encryptOnly: hex(encrypted),
      decryptOnly: hex(decrypted),
      permuteTable: hex(table),
      permuteCT: hex(ctState),
      emptyHash: hex(api.hash(profile, empty)),
      emptySeal: hex(emptySealed),
      emptyOpen: hex(api.open(profile, key, nonce, ad, emptySealed)),
      emptySivSeal: hex(emptySiv),
      emptySivOpen: hex(api.sivOpen(profile, key, nonce, ad, emptySiv)),
      emptyCommitSeal: hex(emptyCommit),
      emptyCommitOpen: hex(api.commitOpen(profile, key, nonce, ad, emptyCommit)),
      emptyScSeal: hex(emptySc),
      emptyScOpen: hex(api.scOpen(profile, key, ad, emptySc)),
    };

    if (native.mode === 'wasm') {
      const wasm = native.wasm;

      fresh(wasm.spongeHash(p.cols, api.DOMAIN.HASH, msg, p.cols, p.rounds), p.cols, profile + ' direct hash');
      assert.equal(
        hex(wasm.spongeHash(p.cols, api.DOMAIN.HASH, msg, p.cols, p.rounds)),
        results[profile].hash,
        profile + ': direct spongeHash',
      );

      const directSeal = wasm.seal(p.cols, p.rounds, key, nonce, ad, msg);
      fresh(directSeal, msg.length + p.cols, profile + ' direct seal');
      assert.equal(hex(directSeal), results[profile].seal, profile + ': direct seal');
      assert.equal(
        hex(wasm.open(p.cols, p.rounds, key, nonce, ad, sealed)),
        hex(msg),
        profile + ': direct open',
      );

      const directSiv = wasm.sivSeal(p.cols, p.rounds, key, nonce, ad, msg);
      fresh(directSiv, msg.length + p.cols, profile + ' direct sivSeal');
      assert.equal(hex(directSiv), results[profile].sivSeal, profile + ': direct sivSeal');
      assert.equal(
        hex(wasm.sivOpen(p.cols, p.rounds, key, nonce, ad, siv)),
        hex(msg),
        profile + ': direct sivOpen',
      );

      const directCommit = wasm.commitSeal(p.cols, p.rounds, key, nonce, ad, msg);
      fresh(directCommit, msg.length + 3 * p.cols, profile + ' direct commitSeal');
      assert.equal(hex(directCommit), results[profile].commitSeal, profile + ': direct commitSeal');
      assert.equal(
        hex(wasm.commitOpen(p.cols, p.rounds, key, nonce, ad, commit)),
        hex(msg),
        profile + ': direct commitOpen',
      );

      const directSc = wasm.scSeal(p.cols, p.rounds, key, nonce, ad, msg);
      fresh(directSc, 1 + 4 * p.cols + msg.length, profile + ' direct scSeal');
      assert.equal(hex(directSc), results[profile].scSeal, profile + ': direct scSeal');
      assert.equal(
        hex(wasm.scOpen(p.cols, p.rounds, key, ad, sc)),
        hex(msg),
        profile + ': direct scOpen',
      );

      const directEncrypted = wasm.encryptOnly(p.cols, p.rounds, key, nonce, ad, msg);
      fresh(directEncrypted, msg.length, profile + ' direct encryptOnly');
      assert.equal(hex(directEncrypted), results[profile].encryptOnly, profile + ': direct encryptOnly');
      const directDecrypted = wasm.decryptOnly(p.cols, p.rounds, key, nonce, ad, directEncrypted);
      fresh(directDecrypted, msg.length, profile + ' direct decryptOnly');
      assert.equal(hex(directDecrypted), hex(msg), profile + ': direct decryptOnly');

      const emptyHash = wasm.spongeHash(p.cols, api.DOMAIN.HASH, new Uint8Array(0), p.cols, p.rounds);
      fresh(emptyHash, p.cols, profile + ' direct empty hash');
      assert.equal(hex(emptyHash), results[profile].emptyHash);
      const directEmptySeal = wasm.seal(p.cols, p.rounds, key, nonce, ad, new Uint8Array(0));
      fresh(directEmptySeal, p.cols, profile + ' direct empty seal');
      assert.equal(hex(directEmptySeal), results[profile].emptySeal);

      const badSeal = flipLast(sealed);
      const badSiv = flipLast(siv);
      const badCommit = flipLast(commit);
      const badSc = flipLast(sc);
      assert.equal(api.open(profile, key, nonce, ad, badSeal), null);
      assert.equal(wasm.open(p.cols, p.rounds, key, nonce, ad, badSeal), null);
      assert.equal(api.sivOpen(profile, key, nonce, ad, badSiv), null);
      assert.equal(wasm.sivOpen(p.cols, p.rounds, key, nonce, ad, badSiv), null);
      assert.equal(api.commitOpen(profile, key, nonce, ad, badCommit), null);
      assert.equal(wasm.commitOpen(p.cols, p.rounds, key, nonce, ad, badCommit), null);
      assert.equal(api.scOpen(profile, key, ad, badSc), null);
      assert.equal(wasm.scOpen(p.cols, p.rounds, key, ad, badSc), null);
      assert.equal(wasm.open(p.cols, p.rounds, key, nonce, ad, new Uint8Array(p.cols - 1)), null);
      assert.equal(wasm.sivOpen(p.cols, p.rounds, key, nonce, ad, new Uint8Array(p.cols - 1)), null);
      assert.equal(wasm.commitOpen(p.cols, p.rounds, key, nonce, ad, new Uint8Array(3 * p.cols - 1)), null);
      assert.equal(wasm.scOpen(p.cols, p.rounds, key, ad, new Uint8Array(1 + 4 * p.cols - 1)), null);
    }

    assert.deepEqual([key, nonce, ad, msg].map(hex), snapshot, profile + ': inputs unchanged');
  }

  process.stdout.write(JSON.stringify({ mode: native.mode, results }));
`;

test(
  'wasm tier matches pure-JS bytes, returns fresh owned outputs and rejects tampering',
  { skip: WASM_SKIP },
  () => {
    const pure = JSON.parse(runChild(PARITY_SCRIPT, {
      XHA24_NO_NATIVE: '1',
      XHA24_NO_WASM: '1',
    }));
    const wasm = JSON.parse(runChild(PARITY_SCRIPT, { XHA24_NO_NATIVE: '1' }));
    assert.equal(pure.mode, 'pure');
    assert.equal(wasm.mode, 'wasm');
    assert.deepEqual(wasm.results, pure.results);
  },
);

function instantiateWasm() {
  const module = new WebAssembly.Module(fs.readFileSync(WASM_PATH));
  return new WebAssembly.Instance(module, {}).exports;
}

function allZero(bytes) {
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== 0) return false;
  return true;
}

test('wasm linear-memory ABI zeroes allocations, wipes dealloc and failed-open output', { skip: WASM_SKIP }, () => {
  const exports = instantiateWasm();

  const block = exports.xha24_alloc(96) >>> 0;
  assert.notEqual(block, 0);
  assert.ok(allZero(new Uint8Array(exports.memory.buffer, block, 96)), 'alloc returns zeroed memory');
  new Uint8Array(exports.memory.buffer, block, 96).fill(0xa5);
  exports.xha24_dealloc(block, 96);
  assert.ok(allZero(new Uint8Array(exports.memory.buffer, block, 96)), 'dealloc wipes the block');

  const reused = exports.xha24_alloc(96) >>> 0;
  assert.ok(allZero(new Uint8Array(exports.memory.buffer, reused, 96)), 'reused storage is zeroed');
  new Uint8Array(exports.memory.buffer, reused, 96).fill(0x5a);
  exports.xha24_dealloc(reused, 96);
  assert.ok(allZero(new Uint8Array(exports.memory.buffer, reused, 96)));

  const cols = 32;
  const rounds = 24;
  const key = Uint8Array.from({ length: cols }, (_, i) => (i * 7 + 1) & 0xff);
  const nonce = Uint8Array.from({ length: cols }, (_, i) => (i * 11 + 3) & 0xff);
  const ad = Uint8Array.from([1, 2, 3, 4, 5]);
  const msg = Uint8Array.from({ length: 40 }, (_, i) => (i * 13 + 5) & 0xff);

  const arena = exports.xha24_alloc(4096) >>> 0;
  const off = { key: 0, nonce: 64, ad: 128, msg: 192, sealed: 320, out: 768 };
  const mem = () => new Uint8Array(exports.memory.buffer);
  mem().set(key, arena + off.key);
  mem().set(nonce, arena + off.nonce);
  mem().set(ad, arena + off.ad);
  mem().set(msg, arena + off.msg);

  const seal = (outLen) => exports.xha24_seal(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.msg, msg.length,
    arena + off.sealed, outLen,
  );
  const open = (outLen) => exports.xha24_open(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.sealed, msg.length + cols,
    arena + off.out, outLen,
  );

  // AEAD: a failed open wipes the whole output region.
  assert.equal(seal(msg.length + cols), 1);
  mem().fill(0xcc, arena + off.out, arena + off.out + msg.length);
  assert.equal(open(msg.length), 1);
  assert.deepEqual(mem().slice(arena + off.out, arena + off.out + msg.length), msg);
  mem()[arena + off.sealed + msg.length + cols - 1] ^= 1;
  mem().fill(0xcc, arena + off.out, arena + off.out + msg.length);
  assert.equal(open(msg.length), 0);
  assert.ok(allZero(mem().slice(arena + off.out, arena + off.out + msg.length)), 'failed aead open output wiped');

  // SIV: tampering the tag still writes candidate plaintext; the ABI wipes it.
  const sivSeal = () => exports.xha24_siv_seal(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.msg, msg.length,
    arena + off.sealed, cols + msg.length,
  );
  const sivOpen = () => exports.xha24_siv_open(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.sealed, cols + msg.length,
    arena + off.out, msg.length,
  );
  assert.equal(sivSeal(), 1);
  mem()[arena + off.sealed] ^= 1;
  mem().fill(0xcc, arena + off.out, arena + off.out + msg.length);
  assert.equal(sivOpen(), 0);
  assert.ok(allZero(mem().slice(arena + off.out, arena + off.out + msg.length)), 'failed siv open output wiped');

  // Committing AEAD: tamper the trailing commitment after AEAD decryption.
  const commitLen = msg.length + 3 * cols;
  const commitSeal = () => exports.xha24_commit_seal(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.msg, msg.length,
    arena + off.sealed, commitLen,
  );
  const commitOpen = () => exports.xha24_commit_open(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.sealed, commitLen,
    arena + off.out, msg.length,
  );
  assert.equal(commitSeal(), 1);
  mem()[arena + off.sealed + commitLen - 1] ^= 1;
  mem().fill(0xcc, arena + off.out, arena + off.out + msg.length);
  assert.equal(commitOpen(), 0);
  assert.ok(allZero(mem().slice(arena + off.out, arena + off.out + msg.length)), 'failed commit open output wiped');

  // SC: tamper the trailing commitment after SIV decryption.
  const scLen = 1 + 4 * cols + msg.length;
  const scSeal = () => exports.xha24_sc_seal(
    cols, rounds,
    arena + off.key, cols,
    arena + off.nonce, cols,
    arena + off.ad, ad.length,
    arena + off.msg, msg.length,
    arena + off.sealed, scLen,
  );
  const scOpen = () => exports.xha24_sc_open(
    cols, rounds,
    arena + off.key, cols,
    arena + off.ad, ad.length,
    arena + off.sealed, scLen,
    arena + off.out, msg.length,
  );
  assert.equal(scSeal(), 1);
  mem()[arena + off.sealed + scLen - 1] ^= 1;
  mem().fill(0xcc, arena + off.out, arena + off.out + msg.length);
  assert.equal(scOpen(), 0);
  assert.ok(allZero(mem().slice(arena + off.out, arena + off.out + msg.length)), 'failed sc open output wiped');

  exports.xha24_dealloc(arena, 4096);
});

test('wasm adapter wipes scratch memory on success, failure, throw and reallocation', { skip: WASM_SKIP }, () => {
  const { _createBackend } = require('../src/wasm');
  const raw = instantiateWasm();
  const wrapped = {};
  for (const [name, value] of Object.entries(raw)) wrapped[name] = value;
  const allocs = [];
  const deallocs = [];
  wrapped.xha24_alloc = (len) => {
    const ptr = raw.xha24_alloc(len) >>> 0;
    allocs.push({ ptr, len });
    return ptr;
  };
  wrapped.xha24_dealloc = (ptr, len) => {
    const ptr32 = ptr >>> 0;
    const snapshot = new Uint8Array(raw.memory.buffer, ptr32, len);
    deallocs.push({ ptr: ptr32, len, zero: allZero(snapshot) });
    return raw.xha24_dealloc(ptr, len);
  };
  const backend = _createBackend(wrapped);

  const cols = 32;
  const rounds = 24;
  const key = Uint8Array.from({ length: cols }, (_, i) => (i * 7 + 1) & 0xff);
  const nonce = Uint8Array.from({ length: cols }, (_, i) => (i * 11 + 3) & 0xff);
  const ad = Uint8Array.from([1, 2, 3, 4, 5]);
  const msg = Uint8Array.from({ length: 48 }, (_, i) => (i * 13 + 5) & 0xff);

  const scratchZero = () => {
    const { ptr, len } = allocs[allocs.length - 1];
    return allZero(new Uint8Array(raw.memory.buffer, ptr, len));
  };
  const scratchSnapshot = () => {
    const { ptr, len } = allocs[allocs.length - 1];
    return allZero(new Uint8Array(raw.memory.buffer, ptr, len));
  };

  let observed = null;
  wrapped.xha24_seal = (...args) => {
    const status = raw.xha24_seal(...args);
    observed = scratchSnapshot();
    return status;
  };
  const sealed = backend.seal(cols, rounds, key, nonce, ad, msg);
  assert.equal(sealed.length, msg.length + cols);
  assert.equal(observed, false, 'scratch held inputs and output during seal');
  assert.ok(scratchZero(), 'seal leaves scratch zeroed');
  assert.equal(allocs.length, 1);
  assert.equal(allocs[0].len, 4096);

  wrapped.xha24_open = (...args) => {
    const status = raw.xha24_open(...args);
    observed = scratchSnapshot();
    return status;
  };
  const opened = backend.open(cols, rounds, key, nonce, ad, sealed);
  assert.deepEqual(opened, msg);
  assert.equal(observed, false);
  assert.ok(scratchZero(), 'open leaves scratch zeroed');

  const tampered = Uint8Array.from(sealed);
  tampered[tampered.length - 1] ^= 1;
  assert.equal(backend.open(cols, rounds, key, nonce, ad, tampered), null);
  assert.equal(observed, false);
  assert.ok(scratchZero(), 'failed open leaves scratch zeroed');

  // A larger message forces reallocation: the old scratch is wiped before
  // dealloc, and the new region is wiped after use.
  const big = Uint8Array.from({ length: 6000 }, (_, i) => (i * 17 + 9) & 0xff);
  const bigSealed = backend.seal(cols, rounds, key, nonce, ad, big);
  assert.equal(bigSealed.length, big.length + cols);
  assert.equal(allocs.length, 2);
  assert.equal(deallocs.length, 1);
  assert.equal(deallocs[0].ptr, allocs[0].ptr);
  assert.equal(deallocs[0].len, allocs[0].len);
  assert.equal(deallocs[0].zero, true, 'old scratch wiped before dealloc');
  assert.ok(scratchZero(), 'new scratch zeroed after use');

  // A thrown engine/adapter error still runs the finally wipe.
  const sealWithSnapshot = wrapped.xha24_seal;
  wrapped.xha24_seal = (...args) => {
    sealWithSnapshot(...args);
    throw new Error('injected seal failure');
  };
  assert.throws(() => backend.seal(cols, rounds, key, nonce, ad, msg), /injected seal failure/);
  wrapped.xha24_seal = sealWithSnapshot;
  assert.equal(observed, false);
  assert.ok(scratchZero(), 'thrown seal error leaves scratch zeroed');

  wrapped.xha24_permute = (...args) => {
    const status = raw.xha24_permute(...args);
    observed = scratchSnapshot();
    return status;
  };
  const state = Uint8Array.from({ length: 4 * cols }, (_, i) => (i * 3 + 1) & 0xff);
  const before = Uint8Array.from(state);
  backend.permuteInPlace(state, cols, rounds, true);
  assert.notDeepEqual(state, before);
  assert.equal(observed, false);
  assert.ok(scratchZero(), 'permutation leaves scratch zeroed');

  wrapped.xha24_permute = (...args) => {
    raw.xha24_permute(...args);
    throw new Error('injected permute failure');
  };
  assert.throws(
    () => backend.permuteInPlace(state, cols, rounds, true),
    /injected permute failure/,
  );
  assert.ok(scratchZero(), 'thrown permutation error leaves scratch zeroed');
});
