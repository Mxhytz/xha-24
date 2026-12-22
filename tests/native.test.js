'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');

const xha = require('../src');
const native = require('../src/native');

const ROOT = path.resolve(__dirname, '..');
const ADDON_PATH = path.join(ROOT, 'native', 'xha24_native.node');

function runChild(code, env = {}) {
  const merged = { ...process.env, ...env };
  for (const name of [
    'XHA24_NO_NATIVE',
    'XHA24_NATIVE_PATH',
    'XHA24_NO_WASM',
    'XHA24_NO_ACCEL',
    'XHA24_WASM_PATH',
  ]) {
    if (!(name in env)) delete merged[name];
  }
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

function inputs(profile) {
  const p = xha.PROFILES[profile];
  return {
    key: Uint8Array.from({ length: p.keyBytes }, (_, i) => (i * 7 + 1) & 0xff),
    nonce: Uint8Array.from({ length: p.nonceBytes }, (_, i) => (i * 11 + 3) & 0xff),
    ad: Uint8Array.from([0, 1, 2, 3, 250, 251]),
    msg: Uint8Array.from({ length: 333 }, (_, i) => (i * 13 + 5) & 0xff),
  };
}

function outputs(api, profile) {
  const { key, nonce, ad, msg } = inputs(profile);
  const sealed = api.seal(profile, key, nonce, ad, msg);
  const siv = api.sivSeal(profile, key, nonce, ad, msg);
  const commit = api.commitSeal(profile, key, nonce, ad, msg);
  const sc = api.scSeal(profile, key, ad, msg, { nonce });
  return {
    hash: hex(api.hash(profile, msg)),
    seal: hex(sealed),
    open: hex(api.open(profile, key, nonce, ad, sealed)),
    sivSeal: hex(siv),
    sivOpen: hex(api.sivOpen(profile, key, nonce, ad, siv)),
    commitSeal: hex(commit),
    commitOpen: hex(api.commitOpen(profile, key, nonce, ad, commit)),
    scSeal: hex(sc),
    scOpen: hex(api.scOpen(profile, key, ad, sc)),
  };
}

test('XHA24_NO_NATIVE=1 and true disable the addon', () => {
  for (const value of ['1', 'true']) {
    const out = runChild(
      "const n = require('./src/native'); process.stdout.write(String(n.addon === null));",
      { XHA24_NO_NATIVE: value },
    );
    assert.equal(out, 'true', `XHA24_NO_NATIVE=${value}`);
  }
});

test('an invalid XHA24_NATIVE_PATH is an exclusive override and falls back to JS', () => {
  const missing = path.join(os.tmpdir(), `xha24-missing-${process.pid}.node`);
  for (const override of [missing, path.join(ROOT, 'package.json')]) {
    const out = runChild(
      `
        const n = require('./src/native');
        const api = require('./src');
        const hash = api.hash('256', new Uint8Array([1, 2, 3]));
        process.stdout.write(JSON.stringify({ addon: n.addon === null, wasm: n.wasm === null, mode: n.mode, hex: Buffer.from(hash).toString('hex') }));
      `,
      { XHA24_NATIVE_PATH: override },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.addon, true, `override ${override} must not fall back to the bundled addon`);
    assert.equal(parsed.wasm, true, `override ${override} must not fall back to WebAssembly`);
    assert.equal(parsed.mode, 'pure', `override ${override} must use pure JS`);
    assert.equal(parsed.hex, hex(xha.hash('256', new Uint8Array([1, 2, 3]))));
  }
});

test('a non-pristine permuteFn bypasses whole-message native dispatch', () => {
  const sponge = require('../src/sponge');
  const perm = require('../src/permutation');
  const msg = Uint8Array.from({ length: 64 }, (_, i) => i);
  let calls = 0;
  const wrapped = (state, cols, rounds) => {
    calls++;
    return perm.permuteCT(state, cols, rounds);
  };
  const out = sponge.hash(32, msg, 24, wrapped);
  assert.ok(calls > 0, 'wrapped permutation was called');
  assert.equal(hex(out), hex(xha.hash('256', msg)));
});

test(
  'native addon matches pure-JS bytes, returns direct-write outputs and rejects tampering',
  { skip: native.addon === null ? 'native addon not available on this host' : false },
  () => {
    assert.equal(typeof native.addon.available, 'function');
    assert.equal(native.addon.available(), true);

    // Explicit override pointing at the bundled addon must load in a clean process.
    if (require('node:fs').existsSync(ADDON_PATH)) {
      const loaded = runChild(
        "const n = require('./src/native'); process.stdout.write(String(n.addon !== null));",
        { XHA24_NATIVE_PATH: ADDON_PATH },
      );
      assert.equal(loaded, 'true');
    }

    const pureScript = `
      const api = require('./src');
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
      const out = {};
      for (const profile of ['256', '512', '1024', '256h']) {
        const { key, nonce, ad, msg } = inputs(profile);
        const sealed = api.seal(profile, key, nonce, ad, msg);
        const siv = api.sivSeal(profile, key, nonce, ad, msg);
        const commit = api.commitSeal(profile, key, nonce, ad, msg);
        const sc = api.scSeal(profile, key, ad, msg, { nonce });
        out[profile] = {
          hash: hex(api.hash(profile, msg)),
          seal: hex(sealed),
          open: hex(api.open(profile, key, nonce, ad, sealed)),
          sivSeal: hex(siv),
          sivOpen: hex(api.sivOpen(profile, key, nonce, ad, siv)),
          commitSeal: hex(commit),
          commitOpen: hex(api.commitOpen(profile, key, nonce, ad, commit)),
          scSeal: hex(sc),
          scOpen: hex(api.scOpen(profile, key, ad, sc)),
        };
      }
      process.stdout.write(JSON.stringify({ mode: require('./src/native').mode, results: out }));
    `;
    const pure = JSON.parse(runChild(pureScript, {
      XHA24_NO_NATIVE: '1',
      XHA24_NO_WASM: '1',
    }));
    assert.equal(pure.mode, 'pure');
    for (const profile of Object.keys(xha.PROFILES)) {
      assert.deepEqual(outputs(xha, profile), pure.results[profile], `${profile}: native vs pure JS`);
    }

    for (const profile of Object.keys(xha.PROFILES)) {
      const p = xha.PROFILES[profile];
      const { key, nonce, ad, msg } = inputs(profile);
      const sealed = xha.seal(profile, key, nonce, ad, msg);
      const siv = xha.sivSeal(profile, key, nonce, ad, msg);
      const commit = xha.commitSeal(profile, key, nonce, ad, msg);
      const sc = xha.scSeal(profile, key, ad, msg, { nonce });

      const directHash = native.addon.spongeHash(p.cols, xha.DOMAIN.HASH, msg, p.cols, p.rounds);
      assert.ok(directHash instanceof Uint8Array);
      assert.ok(directHash.buffer instanceof ArrayBuffer);
      assert.equal(directHash.byteOffset, 0);
      assert.equal(directHash.buffer.byteLength, p.cols);
      assert.equal(hex(directHash), hex(xha.hash(profile, msg)), `${profile}: direct spongeHash`);

      const directSeal = native.addon.seal(p.cols, p.rounds, key, nonce, ad, msg);
      assert.ok(directSeal.buffer instanceof ArrayBuffer);
      assert.equal(directSeal.buffer.byteLength, msg.length + p.cols);
      assert.equal(hex(directSeal), hex(sealed), `${profile}: direct seal`);
      assert.equal(
        hex(native.addon.open(p.cols, p.rounds, key, nonce, ad, sealed)),
        hex(msg),
        `${profile}: direct open`,
      );
      assert.equal(
        hex(native.addon.sivOpen(p.cols, p.rounds, key, nonce, ad, siv)),
        hex(msg),
        `${profile}: direct sivOpen`,
      );
      assert.equal(
        hex(native.addon.commitOpen(p.cols, p.rounds, key, nonce, ad, commit)),
        hex(msg),
        `${profile}: direct commitOpen`,
      );
      assert.equal(
        hex(native.addon.scOpen(p.cols, p.rounds, key, ad, sc)),
        hex(msg),
        `${profile}: direct scOpen`,
      );

      const flipLast = (bytes) => {
        const copy = Uint8Array.from(bytes);
        copy[copy.length - 1] ^= 1;
        return copy;
      };
      const badSeal = flipLast(sealed);
      const badSiv = flipLast(siv);
      const badCommit = flipLast(commit);
      const badSc = flipLast(sc);
      assert.equal(xha.open(profile, key, nonce, ad, badSeal), null);
      assert.equal(native.addon.open(p.cols, p.rounds, key, nonce, ad, badSeal), null);
      assert.equal(xha.sivOpen(profile, key, nonce, ad, badSiv), null);
      assert.equal(native.addon.sivOpen(p.cols, p.rounds, key, nonce, ad, badSiv), null);
      assert.equal(xha.commitOpen(profile, key, nonce, ad, badCommit), null);
      assert.equal(native.addon.commitOpen(p.cols, p.rounds, key, nonce, ad, badCommit), null);
      assert.equal(xha.scOpen(profile, key, ad, badSc), null);
      assert.equal(native.addon.scOpen(p.cols, p.rounds, key, ad, badSc), null);
    }
  },
);
