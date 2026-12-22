'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

function runPureChild(code) {
  const merged = { ...process.env };
  for (const name of [
    'XHA24_NO_NATIVE',
    'XHA24_NATIVE_PATH',
    'XHA24_NO_WASM',
    'XHA24_NO_ACCEL',
    'XHA24_WASM_PATH',
  ]) {
    delete merged[name];
  }
  merged.XHA24_NO_ACCEL = '1';
  const res = spawnSync(process.execPath, ['-e', code], {
    cwd: ROOT,
    env: merged,
    encoding: 'utf8',
    timeout: 120000,
  });
  assert.equal(res.status, 0, `child failed: ${res.stderr}`);
  return res.stdout.trim();
}

const SPY_PREAMBLE = `
  const assert = require('node:assert/strict');
  const native = require('./src/native');
  assert.equal(native.mode, 'pure');

  const proto = Object.getPrototypeOf(Uint8Array.prototype);
  const origFill = proto.fill;
  let fills = [];
  proto.fill = function (value, start, end) {
    if (value === 0) {
      let hadNonZero = false;
      for (let i = 0; i < this.length; i++) {
        if (this[i] !== 0) { hadNonZero = true; break; }
      }
      const res = origFill.call(this, value, start, end);
      fills.push({ array: this, hadNonZero });
      return res;
    }
    return origFill.call(this, value, start, end);
  };

  function allZero(array) {
    for (let i = 0; i < array.length; i++) if (array[i] !== 0) return false;
    return true;
  }

  function capture(fn) {
    fills = [];
    const result = fn();
    const wipes = fills.map((f) => ({
      length: f.array.length,
      hadNonZero: f.hadNonZero,
      zeroNow: allZero(f.array),
    }));
    fills = [];
    return { result, wipes };
  }

  function assertAllWiped(wipes, label) {
    for (const w of wipes) {
      assert.equal(w.zeroNow, true, label + ': wiped array still nonzero (len ' + w.length + ')');
    }
  }

  function hadWipe(wipes, length) {
    return wipes.some((w) => w.length === length && w.hadNonZero);
  }
`;

test('pure-JS permutation scratch arrays are wiped on return and after a throw', () => {
  runPureChild(`
    ${SPY_PREAMBLE}
    const perm = require('./src/permutation');

    function stateFor(cols) {
      return Uint8Array.from({ length: 4 * cols }, (_, i) => ((i * 37 + 11) & 0xff) || 1);
    }

    function throwingState(cols) {
      const target = new Uint8Array(4 * cols);
      return new Proxy(target, {
        get(t, prop) {
          if (prop === 'length') return t.length;
          const value = Reflect.get(t, prop, t);
          return typeof value === 'function' ? value.bind(t) : value;
        },
        set(t, prop, value) {
          if (typeof prop === 'string' && /^[0-9]+$/.test(prop)) {
            throw new Error('state write blocked');
          }
          return Reflect.set(t, prop, value, t);
        },
      });
    }

    // Table path: both packed-word scratch arrays held state and are zeroed.
    const table = capture(() => perm.permute(stateFor(32), 32, 24));
    assert.equal(table.wipes.length, 2);
    for (const w of table.wipes) {
      assert.equal(w.length, 128);
      assert.equal(w.hadNonZero, true, 'word scratch held data before wipe');
      assert.equal(w.zeroNow, true);
    }
    assert.deepEqual(table.wipes, table.wipes.map((w) => ({ length: 128, hadNonZero: true, zeroNow: true })));

    const tableThrow = capture(() => {
      assert.throws(() => perm.permute(throwingState(32), 32, 24), /state write blocked/);
    });
    assert.equal(tableThrow.wipes.length, 2);
    for (const w of tableThrow.wipes) {
      assert.equal(w.hadNonZero, true, 'word scratch wiped after throw');
      assert.equal(w.zeroNow, true);
    }

    // Table-free bitsliced path: both plane scratch arrays for every width.
    for (const cols of [32, 64, 128]) {
      const ct = capture(() => perm.permuteCT(stateFor(cols), cols, 24));
      assert.equal(ct.wipes.length, 2, 'cols=' + cols);
      for (const w of ct.wipes) {
        assert.equal(w.length, 128, 'cols=' + cols);
        assert.equal(w.hadNonZero, true, 'plane scratch held data before wipe cols=' + cols);
        assert.equal(w.zeroNow, true, 'cols=' + cols);
      }

      const ctThrow = capture(() => {
        assert.throws(() => perm.permuteCT(throwingState(cols), cols, 24), /state write blocked/);
      });
      assert.equal(ctThrow.wipes.length, 2, 'throw cols=' + cols);
      for (const w of ctThrow.wipes) {
        assert.equal(w.hadNonZero, true, 'plane scratch wiped after throw cols=' + cols);
        assert.equal(w.zeroNow, true, 'cols=' + cols);
      }
    }

    // Scalar paths use the row-rotation scratch.
    const rowState = Uint8Array.from({ length: 4 * 48 }, (_, i) => (i % 251) + 1);
    const shifted = capture(() => perm.shiftRows(Uint8Array.from(rowState), 48));
    assert.ok(shifted.wipes.length >= 1);
    assert.ok(shifted.wipes.some((w) => w.length === 4 && w.hadNonZero));
    assertAllWiped(shifted.wipes, 'shiftRows');

    const unshifted = capture(() => perm.invShiftRows(Uint8Array.from(rowState), 48));
    assert.ok(unshifted.wipes.some((w) => w.length === 4 && w.hadNonZero));
    assertAllWiped(unshifted.wipes, 'invShiftRows');
  `);
});

test('pure-JS modes wipe temporary buffers and rejected plaintexts without touching inputs', () => {
  runPureChild(`
    ${SPY_PREAMBLE}
    const api = require('./src');

    const cols = 32;
    const key = Uint8Array.from({ length: cols }, (_, i) => (i * 7 + 1) & 0xff);
    const nonce = Uint8Array.from({ length: cols }, (_, i) => (i * 11 + 3) & 0xff);
    const ad = Uint8Array.from([1, 2, 3, 4, 5]);
    const msg = Uint8Array.from({ length: 37 }, (_, i) => (i * 13 + 5) & 0xff);
    const len = msg.length;
    const snap = (a) => Buffer.from(a).toString('hex');
    const initial = [key, nonce, ad, msg].map(snap);

    // Sponge helpers: key material and padded input copies are wiped.
    const hashStep = capture(() => api.hash('256', msg));
    assert.equal(hashStep.result.length, cols);
    assertAllWiped(hashStep.wipes, 'hash');
    assert.ok(hadWipe(hashStep.wipes, 2 * cols), 'hash wipes padded input');
    assert.ok(hadWipe(hashStep.wipes, 4 * cols), 'hash wipes sponge state');

    const macStep = capture(() => api.mac('256', key, msg));
    assert.equal(macStep.result.length, cols);
    assertAllWiped(macStep.wipes, 'mac');
    assert.ok(hadWipe(macStep.wipes, cols + len), 'mac wipes concatenated key input');
    assert.ok(hadWipe(macStep.wipes, 4 * cols), 'mac wipes sponge state');

    const kdfStep = capture(() => api.kdf('256', key, 'label', 48));
    assert.equal(kdfStep.result.length, 48);
    assertAllWiped(kdfStep.wipes, 'kdf');
    assert.ok(hadWipe(kdfStep.wipes, cols + 8 + 5), 'kdf wipes concatenated key input');
    assert.ok(hadWipe(kdfStep.wipes, 4 * cols), 'kdf wipes sponge state');

    // AEAD.
    const sealStep = capture(() => api.seal('256', key, nonce, ad, msg));
    const sealed = sealStep.result;
    assert.equal(sealed.length, len + cols);
    assertAllWiped(sealStep.wipes, 'seal');
    assert.ok(hadWipe(sealStep.wipes, len), 'seal wipes temporary ciphertext');
    assert.ok(hadWipe(sealStep.wipes, cols), 'seal wipes tag and key copy');
    assert.ok(hadWipe(sealStep.wipes, 4 * cols), 'seal wipes duplex state');

    const openStep = capture(() => api.open('256', key, nonce, ad, sealed));
    assert.deepEqual(openStep.result, msg);
    assertAllWiped(openStep.wipes, 'open');
    assert.ok(hadWipe(openStep.wipes, cols), 'open wipes expected tag');
    assert.ok(!hadWipe(openStep.wipes, len), 'successful open returns plaintext unwiped');

    const badSealed = Uint8Array.from(sealed);
    badSealed[badSealed.length - 1] ^= 1;
    const badSealedSnap = snap(badSealed);
    const badOpenStep = capture(() => api.open('256', key, nonce, ad, badSealed));
    assert.equal(badOpenStep.result, null);
    assertAllWiped(badOpenStep.wipes, 'failed open');
    assert.ok(hadWipe(badOpenStep.wipes, len), 'failed open wipes candidate plaintext');
    assert.equal(snap(badSealed), badSealedSnap, 'caller-owned tampered input untouched');

    // SIV.
    const sivSealStep = capture(() => api.sivSeal('256', key, nonce, ad, msg));
    const siv = sivSealStep.result;
    assert.equal(siv.length, len + cols);
    assertAllWiped(sivSealStep.wipes, 'sivSeal');
    assert.ok(hadWipe(sivSealStep.wipes, len), 'sivSeal wipes temporary ciphertext');
    assert.ok(hadWipe(sivSealStep.wipes, cols), 'sivSeal wipes tag and split keys');

    const sivOpenStep = capture(() => api.sivOpen('256', key, nonce, ad, siv));
    assert.deepEqual(sivOpenStep.result, msg);
    assertAllWiped(sivOpenStep.wipes, 'sivOpen');
    assert.ok(hadWipe(sivOpenStep.wipes, cols), 'sivOpen wipes expected tag and split keys');
    assert.ok(!hadWipe(sivOpenStep.wipes, len), 'successful sivOpen returns plaintext unwiped');

    const badSiv = Uint8Array.from(siv);
    badSiv[0] ^= 1;
    const badSivStep = capture(() => api.sivOpen('256', key, nonce, ad, badSiv));
    assert.equal(badSivStep.result, null);
    assertAllWiped(badSivStep.wipes, 'failed sivOpen');
    assert.ok(hadWipe(badSivStep.wipes, len), 'failed sivOpen wipes candidate plaintext');

    // Committing AEAD.
    const commitSealStep = capture(() => api.commitSeal('256', key, nonce, ad, msg));
    const commit = commitSealStep.result;
    assert.equal(commit.length, len + 3 * cols);
    assertAllWiped(commitSealStep.wipes, 'commitSeal');
    assert.ok(hadWipe(commitSealStep.wipes, len), 'commitSeal wipes temporary ciphertext');
    assert.ok(hadWipe(commitSealStep.wipes, 2 * cols), 'commitSeal wipes commitment input/output');

    const commitOpenStep = capture(() => api.commitOpen('256', key, nonce, ad, commit));
    assert.deepEqual(commitOpenStep.result, msg);
    assertAllWiped(commitOpenStep.wipes, 'commitOpen');
    assert.ok(!hadWipe(commitOpenStep.wipes, len), 'successful commitOpen returns plaintext unwiped');

    const badCommit = Uint8Array.from(commit);
    badCommit[badCommit.length - 1] ^= 1;
    const badCommitStep = capture(() => api.commitOpen('256', key, nonce, ad, badCommit));
    assert.equal(badCommitStep.result, null);
    assertAllWiped(badCommitStep.wipes, 'failed commitOpen commitment');
    assert.ok(hadWipe(badCommitStep.wipes, len), 'failed commitment wipes recovered plaintext');

    const badCommitTag = Uint8Array.from(commit);
    badCommitTag[len + cols - 1] ^= 1;
    const badCommitTagStep = capture(() => api.commitOpen('256', key, nonce, ad, badCommitTag));
    assert.equal(badCommitTagStep.result, null);
    assertAllWiped(badCommitTagStep.wipes, 'failed commitOpen tag');
    assert.ok(hadWipe(badCommitTagStep.wipes, len), 'failed AEAD tag wipes candidate plaintext');

    // SC framed profile.
    const scSealStep = capture(() => api.scSeal('256', key, ad, msg, { nonce }));
    const sc = scSealStep.result;
    assert.equal(sc.length, 1 + 4 * cols + len);
    assertAllWiped(scSealStep.wipes, 'scSeal');
    assert.ok(hadWipe(scSealStep.wipes, len), 'scSeal wipes temporary ciphertext');
    assert.ok(hadWipe(scSealStep.wipes, 2 * cols), 'scSeal wipes commitment input/output');

    const scOpenStep = capture(() => api.scOpen('256', key, ad, sc));
    assert.deepEqual(scOpenStep.result, msg);
    assertAllWiped(scOpenStep.wipes, 'scOpen');
    assert.ok(!hadWipe(scOpenStep.wipes, len), 'successful scOpen returns plaintext unwiped');

    const badScCommit = Uint8Array.from(sc);
    badScCommit[badScCommit.length - 1] ^= 1;
    const badScCommitStep = capture(() => api.scOpen('256', key, ad, badScCommit));
    assert.equal(badScCommitStep.result, null);
    assertAllWiped(badScCommitStep.wipes, 'failed scOpen commitment');
    assert.ok(hadWipe(badScCommitStep.wipes, len), 'failed SC commitment wipes recovered plaintext');

    const badScBody = Uint8Array.from(sc);
    badScBody[1 + cols] ^= 1;
    const badScBodyStep = capture(() => api.scOpen('256', key, ad, badScBody));
    assert.equal(badScBodyStep.result, null);
    assertAllWiped(badScBodyStep.wipes, 'failed scOpen body');
    assert.ok(hadWipe(badScBodyStep.wipes, len), 'failed SC SIV body wipes candidate plaintext');

    // Caller-owned inputs are never wiped.
    assert.deepEqual([key, nonce, ad, msg].map(snap), initial);
  `);
});
