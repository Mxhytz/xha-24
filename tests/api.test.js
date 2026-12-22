'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const xha = require('../src');
const { bytesToHex, hexToBytes } = require('../src/util');
const { prng, utf8, PROFILES } = require('./helpers');

test('ctEqual', () => {
  assert.equal(xha.ctEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(xha.ctEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(xha.ctEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])), false);
});

test('Duplex.destroy wipes key and state', () => {
  const { Duplex } = require('../src/aead');
  const d = new Duplex(32, new Uint8Array(32).fill(0xa5), 24);
  d.init(new Uint8Array(32).fill(0x5a));
  assert.ok(d.key.some((b) => b !== 0));
  d.destroy();
  assert.ok(d.key.every((b) => b === 0));
  assert.ok(d.state.every((b) => b === 0));
  assert.equal(d.started, false);
});

test('Sponge.destroy wipes state', () => {
  const { Sponge } = require('../src/sponge');
  const s = new Sponge(32, 24);
  s.domain = 0x01;
  s.absorb(prng(71, 9));
  assert.ok(s.state.some((b) => b !== 0));
  s.destroy();
  assert.ok(s.state.every((b) => b === 0));
});

test('hex round-trip', () => {
  const b = prng(11, 77);
  assert.deepEqual(hexToBytes(bytesToHex(b)), b);
});

test('hexToBytes rejects non-hex characters', () => {
  assert.throws(() => hexToBytes('0g'), /non-hex/);
  assert.throws(() => hexToBytes('zz'), /non-hex/);
  assert.throws(() => hexToBytes('0x'), /non-hex/);
});

test('VERSION matches package.json', () => {
  const pkg = require('../package.json');
  assert.equal(typeof xha.VERSION, 'string');
  assert.equal(xha.VERSION, pkg.version, 'src VERSION and package.json agree');
});

test('profile() returns frozen profile objects and rejects unknown specs', () => {
  assert.equal(xha.profile('256'), xha.PROFILES['256']);
  assert.equal(xha.profile(32), xha.PROFILES['256']);
  assert.equal(xha.profile(64), xha.PROFILES['512']);
  assert.equal(xha.profile(128), xha.PROFILES['1024']);
  assert.equal(xha.profile({ cols: 32 }), xha.PROFILES['256']);
  assert.equal(xha.profile({ cols: 32, rounds: 48 }), xha.PROFILES['256h']);
  assert.throws(() => xha.profile('2048'), xha.InvalidProfileError);
  assert.throws(() => xha.profile(16), xha.InvalidProfileError);
  assert.throws(() => xha.profile({ cols: 16 }), xha.InvalidProfileError);
  assert.throws(() => xha.profile(null), xha.InvalidProfileError);
});

test('public error classes are distinct and share a base', () => {
  const { XhaError, InvalidProfileError, InvalidArgumentError, InvalidKeyError, InvalidNonceError } = xha;
  for (const E of [InvalidProfileError, InvalidArgumentError, InvalidKeyError, InvalidNonceError]) {
    assert.ok(new E('x') instanceof XhaError, `${E.name} extends XhaError`);
    assert.ok(new E('x') instanceof Error, `${E.name} extends Error`);
    assert.equal(new E('x').name, E.name);
  }
  const classes = new Set([XhaError, InvalidProfileError, InvalidArgumentError, InvalidKeyError, InvalidNonceError]);
  assert.equal(classes.size, 5, 'error classes are distinct');
});

test('typed errors identify the failing argument', () => {
  const key = new Uint8Array(32);
  const nonce = new Uint8Array(32);
  assert.throws(() => xha.hash('2048', new Uint8Array(0)), xha.InvalidProfileError);
  assert.throws(() => xha.xof('256', new Uint8Array(0), -1), xha.InvalidArgumentError);
  assert.throws(() => xha.mac('256', new Uint8Array(31), new Uint8Array(0)), xha.InvalidKeyError);
  assert.throws(() => xha.seal('256', key, new Uint8Array(31), new Uint8Array(0), new Uint8Array(0)), xha.InvalidNonceError);
  assert.throws(() => xha.sivSeal('256', key, new Uint8Array(31), new Uint8Array(0), new Uint8Array(0)), xha.InvalidNonceError);
  assert.throws(() => xha.scSeal('256', new Uint8Array(31), new Uint8Array(0), new Uint8Array(0)), xha.InvalidKeyError);
});

test('output lengths must be non-negative safe integers', () => {
  const key = new Uint8Array(32);
  const msg = new Uint8Array(0);
  for (const n of [-1, 1.5, NaN, Infinity, 2 ** 53]) {
    assert.throws(() => xha.xof('256', msg, n), xha.InvalidArgumentError, `xof ${n}`);
    assert.throws(() => xha.kdf('256', key, 'label', n), xha.InvalidArgumentError, `kdf ${n}`);
  }
  assert.throws(() => xha.mac('256', key, msg, 2 ** 53), xha.InvalidArgumentError);
  assert.equal(xha.xof('256', msg, 0).length, 0);
  assert.equal(xha.xof('256', msg, 1).length, 1);
});

test('random byte lengths must be non-negative safe integers', () => {
  const { randomBytes } = require('../src/util');
  for (const n of [-1, 1.5, 2 ** 53]) {
    assert.throws(() => randomBytes(n), xha.InvalidArgumentError, `randomBytes ${n}`);
  }
  assert.equal(randomBytes(0).length, 0);
});

test('numeric array inputs are validated, not reduced modulo 256', () => {
  assert.deepEqual(xha.toBytes([0, 1, 255]), new Uint8Array([0, 1, 255]));
  assert.throws(() => xha.toBytes([256]), xha.InvalidArgumentError);
  assert.throws(() => xha.toBytes([-1]), xha.InvalidArgumentError);
  assert.throws(() => xha.toBytes([1.5]), xha.InvalidArgumentError);
  assert.throws(() => xha.toBytes(['a']), xha.InvalidArgumentError);
  assert.throws(() => xha.hash('256', [256]), xha.InvalidArgumentError);
});

test('tableFree and options are strictly validated', () => {
  const msg = new Uint8Array(1);
  assert.throws(() => xha.hash('256', msg, { tableFree: 'yes' }), xha.InvalidArgumentError);
  assert.throws(() => xha.seal('256', new Uint8Array(32), new Uint8Array(32), new Uint8Array(0), msg, { tableFree: 1 }), xha.InvalidArgumentError);
  assert.throws(() => xha.hash('256', msg, null), xha.InvalidArgumentError);
  assert.equal(xha.hash('256', msg, { tableFree: false }).length, 32);
  assert.equal(xha.hash('256', msg, { tableFree: true }).length, 32);
});

test('the deprecated constantTime alias still selects the same path', () => {
  const msg = new Uint8Array(3);
  const key = new Uint8Array(32).fill(9);
  assert.deepEqual(xha.hash('256', msg, { constantTime: true }), xha.hash('256', msg, { tableFree: true }));
  assert.deepEqual(xha.mac('256', key, msg, 32, { constantTime: true }), xha.mac('256', key, msg, 32, { tableFree: true }));
  assert.throws(() => xha.hash('256', msg, { constantTime: 'yes' }), xha.InvalidArgumentError);
  assert.throws(
    () => xha.hash('256', msg, { tableFree: true, constantTime: false }),
    /deprecated alias/,
  );
});

test('string keys are rejected but strings remain valid messages', () => {
  const key = '0123456789abcdef0123456789abcdef';
  const nonce = new Uint8Array(32);
  const ad = new Uint8Array(0);
  const msg = new Uint8Array(1);
  assert.throws(() => xha.toKeyBytes(key), xha.InvalidKeyError);
  assert.throws(() => xha.mac('256', key, msg), xha.InvalidKeyError);
  assert.throws(() => xha.kdf('256', key, 'label', 32), xha.InvalidKeyError);
  assert.throws(() => xha.seal('256', key, nonce, ad, msg), xha.InvalidKeyError);
  assert.throws(() => xha.open('256', key, nonce, ad, new Uint8Array(0)), xha.InvalidKeyError);
  assert.throws(() => xha.sivSeal('256', key, nonce, ad, msg), xha.InvalidKeyError);
  assert.throws(() => xha.sivOpen('256', key, nonce, ad, new Uint8Array(0)), xha.InvalidKeyError);
  assert.throws(() => xha.commitSeal('256', key, nonce, ad, msg), xha.InvalidKeyError);
  assert.throws(() => xha.commitOpen('256', key, nonce, ad, new Uint8Array(0)), xha.InvalidKeyError);
  assert.throws(() => xha.scSeal('256', key, ad, msg), xha.InvalidKeyError);
  assert.throws(() => xha.scOpen('256', key, ad, new Uint8Array(0)), xha.InvalidKeyError);
  assert.equal(xha.hash('256', 'abc').length, 32);
});

test('profile lookup', () => {
  assert.equal(xha.PROFILES['256'].cols, 32);
  assert.equal(xha.PROFILES['512'].cols, 64);
  assert.equal(xha.PROFILES['1024'].cols, 128);
  assert.equal(xha.PROFILES['256h'].cols, 32);
  assert.equal(xha.PROFILES['256h'].rounds, 48);
  assert.throws(() => xha.hash('2048', new Uint8Array(0)), /unknown profile/);
  assert.equal(xha.hash(32, new Uint8Array(0)).length, 32);
  assert.equal(xha.hash(64, new Uint8Array(0)).length, 64);
  assert.equal(xha.hash(128, new Uint8Array(0)).length, 128);
  assert.equal(xha.hash('256h', new Uint8Array(0)).length, 32);
});

test('profile objects cannot override the round count', () => {
  assert.equal(xha.hash({ cols: 32 }, new Uint8Array(0)).length, 32);
  assert.equal(xha.hash({ cols: 64, rounds: 48 }, new Uint8Array(0)).length, 64);
  assert.equal(xha.hash({ cols: 32, rounds: 48 }, new Uint8Array(0)).length, 32);
  assert.throws(
    () => xha.hash({ cols: 32, rounds: 1 }, new Uint8Array(0)),
    /rounds is fixed by the profile/,
  );
  assert.throws(
    () => xha.scSeal({ cols: 32, rounds: 8 }, new Uint8Array(32), new Uint8Array(0), new Uint8Array(0)),
    /rounds is fixed by the profile/,
  );
});

test('every public mode rejects a round-count override', () => {
  const key = new Uint8Array(32).fill(7);
  const nonce = new Uint8Array(32).fill(8);
  const ad = new Uint8Array(0);
  const msg = new Uint8Array(3);
  const bad = { rounds: 1 };
  const calls = [
    () => xha.hash('256', msg, bad),
    () => xha.xof('256', msg, 8, bad),
    () => xha.mac('256', key, msg, 32, bad),
    () => xha.kdf('256', key, 'label', 8, bad),
    () => xha.seal('256', key, nonce, ad, msg, bad),
    () => xha.open('256', key, nonce, ad, new Uint8Array(0), bad),
    () => xha.sivSeal('256', key, nonce, ad, msg, bad),
    () => xha.sivOpen('256', key, nonce, ad, new Uint8Array(0), bad),
    () => xha.commitSeal('256', key, nonce, ad, msg, bad),
    () => xha.commitOpen('256', key, nonce, ad, new Uint8Array(0), bad),
    () => xha.scSeal('256', key, ad, msg, bad),
    () => xha.scOpen('256', key, ad, new Uint8Array(0), bad),
  ];
  for (const call of calls) {
    assert.throws(call, /rounds is fixed by the profile/);
  }

  // A redundant exact match is a no-op, and a profile object may select the
  // high-margin count for its width.
  assert.equal(xha.hash('256', msg, { rounds: 24 }).length, 32);
  assert.equal(xha.hash({ cols: 32, rounds: 48 }, msg).length, 32);
});

test('hash, xof, mac and kdf accept tableFree and match the table path', () => {
  const key = prng(31, 32);
  const msg = prng(32, 45);
  const ct = { tableFree: true };
  const table = { tableFree: false };

  assert.deepEqual(xha.hash('256', msg, ct), xha.hash('256', msg, table));
  assert.deepEqual(xha.xof('256', msg, 71, ct), xha.xof('256', msg, 71, table));
  assert.deepEqual(xha.mac('256', key, msg, undefined, ct), xha.mac('256', key, msg, undefined, table));
  assert.deepEqual(xha.kdf('256', key, 'label', 48, ct), xha.kdf('256', key, 'label', 48, table));
});

test('keyed modes and hash accept the table-free path with identical bytes', () => {
  const key = prng(33, 32);
  const nonce = prng(34, 32);
  const ad = utf8('ad');
  const msg = prng(35, 23);
  const table = { tableFree: false };

  assert.deepEqual(xha.mac('256', key, msg), xha.mac('256', key, msg, undefined, { tableFree: true }));
  assert.deepEqual(xha.seal('256', key, nonce, ad, msg), xha.seal('256', key, nonce, ad, msg, { tableFree: true }));
  assert.deepEqual(xha.sivSeal('256', key, nonce, ad, msg), xha.sivSeal('256', key, nonce, ad, msg, { tableFree: true }));
  assert.deepEqual(xha.commitSeal('256', key, nonce, ad, msg), xha.commitSeal('256', key, nonce, ad, msg, { tableFree: true }));
  assert.deepEqual(xha.scSeal('256', key, ad, msg, { nonce }), xha.scSeal('256', key, ad, msg, { nonce, tableFree: true }));
  assert.deepEqual(xha.hash('256', msg), xha.hash('256', msg, table));
});

test('keyed modes select the table-free permutation by default', () => {
  const indexPath = require.resolve('../src');
  const savedIndex = require.cache[indexPath];
  const perm = require('../src/permutation');
  const origTable = perm.permute;
  const origCT = perm.permuteCT;
  let tableCalls = 0;
  let ctCalls = 0;
  perm.permute = (...args) => { tableCalls++; return origTable(...args); };
  perm.permuteCT = (...args) => { ctCalls++; return origCT(...args); };

  delete require.cache[indexPath];
  try {
    const fresh = require('../src');
    const key = new Uint8Array(32);
    const nonce = new Uint8Array(32);
    const msg = new Uint8Array(1);

    fresh.seal('256', key, nonce, new Uint8Array(0), msg);
    assert.ok(ctCalls > 0, 'keyed seal uses the table-free path');
    assert.equal(tableCalls, 0, 'keyed seal does not use the table path');

    tableCalls = 0;
    ctCalls = 0;
    fresh.hash('256', msg);
    assert.ok(tableCalls > 0, 'unkeyed hash uses the table path');
    assert.equal(ctCalls, 0, 'unkeyed hash does not use the table-free path');
  } finally {
    perm.permute = origTable;
    perm.permuteCT = origCT;
    delete require.cache[indexPath];
    if (savedIndex) require.cache[indexPath] = savedIndex;
  }
});

test('AEAD table-free path is byte-identical and cross-opens', () => {
  const key = prng(41, 32);
  const nonce = prng(42, 32);
  const ad = utf8('associated data');
  const msg = prng(43, 37);
  const ct = { tableFree: true };
  const table = { tableFree: false };

  const tableSealed = xha.seal('256', key, nonce, ad, msg, table);
  const ctSealed = xha.seal('256', key, nonce, ad, msg, ct);
  assert.deepEqual(ctSealed, tableSealed);

  assert.deepEqual(xha.open('256', key, nonce, ad, ctSealed, ct), msg);
  assert.deepEqual(xha.open('256', key, nonce, ad, tableSealed, ct), msg);
  assert.deepEqual(xha.open('256', key, nonce, ad, ctSealed, table), msg);
});

test('SIV and committing AEAD table-free paths match and cross-open', () => {
  const key = prng(51, 32);
  const nonce = prng(52, 32);
  const ad = utf8('aad');
  const msg = prng(53, 29);
  const ct = { tableFree: true };
  const table = { tableFree: false };

  const sivTable = xha.sivSeal('256', key, nonce, ad, msg, table);
  const sivCT = xha.sivSeal('256', key, nonce, ad, msg, ct);
  assert.deepEqual(sivCT, sivTable);
  assert.deepEqual(xha.sivOpen('256', key, nonce, ad, sivCT, ct), msg);
  assert.deepEqual(xha.sivOpen('256', key, nonce, ad, sivTable, ct), msg);

  const comTable = xha.commitSeal('256', key, nonce, ad, msg, table);
  const comCT = xha.commitSeal('256', key, nonce, ad, msg, ct);
  assert.deepEqual(comCT, comTable);
  assert.deepEqual(xha.commitOpen('256', key, nonce, ad, comCT, ct), msg);
  assert.deepEqual(xha.commitOpen('256', key, nonce, ad, comTable, ct), msg);
});

test('SC table-free path is byte-identical and cross-opens', () => {
  const key = prng(61, 32);
  const nonce = prng(62, 32);
  const ad = utf8('aad');
  const msg = prng(63, 33);
  const ct = { tableFree: true };

  const table = xha.scSeal('256', key, ad, msg, { nonce, tableFree: false });
  const ctSealed = xha.scSeal('256', key, ad, msg, { nonce, tableFree: true });
  assert.deepEqual(ctSealed, table);

  assert.deepEqual(xha.scOpen('256', key, ad, ctSealed, ct), msg);
  assert.deepEqual(xha.scOpen('256', key, ad, table, ct), msg);
});

test('profile geometry and round counts agree with the frozen vectors', () => {  // Round counts follow `3 * cols / 4`. The KAT permutation vectors record
  // their own round count; if a profile changes without regenerating the
  // vectors, this fails instead of silently certifying an unused permutation.
  const kat = require('./kat.json');
  for (const p of PROFILES) {
    const prof = xha.PROFILES[p];
    assert.equal(prof.stateBits, 32 * prof.cols, `${p}: state = 4*cols bytes`);
    assert.equal(prof.rateBits, 16 * prof.cols, `${p}: rate = 2*cols bytes`);
    assert.equal(prof.capacityBits, 16 * prof.cols, `${p}: capacity = 2*cols bytes`);
    const v = kat.permutation.find(
      (k) => k.cols === prof.cols && k.rounds === prof.rounds,
    );
    assert.ok(v, `${p}: a vector for cols=${prof.cols} rounds=${prof.rounds}`);
    assert.equal(v.input.length / 2, 4 * prof.cols, `${p}: vector input length`);
  }

  const hm = xha.PROFILES['256h'];
  const v = kat.permutation.find((k) => k.cols === hm.cols && k.rounds === hm.rounds);
  assert.ok(v, '256h: a vector for the high-margin permutation');
  assert.equal(v.input.length / 2, 4 * hm.cols, '256h: vector input length');
});

test('round count follows 3*cols/4 and clears the one-byte integral margin by 2x', () => {
  // docs/06-cryptanalysis.md: the one-byte (256-text) integral property dies at
  // 4 + (cols - 8)/3 rounds, independent of everything else. This assertion is
  // about that model only. The three-byte scan at cols = 32 moves the frontier
  // to 14 rounds, so /256 is at 1.71x against it; docs/14-round-count-decision.md
  // records that trigger and the decision to hold 24 in this revision. Do not
  // read this test as a general 2x claim.
  for (const p of PROFILES) {
    const prof = xha.PROFILES[p];
    assert.equal(prof.rounds, (3 * prof.cols) / 4, `${p}: rounds = 3*cols/4`);
    const death = 4 + (prof.cols - 8) / 3;
    assert.ok(
      prof.rounds >= 2 * death,
      `${p}: ${prof.rounds} rounds vs integral death at ${death.toFixed(2)}`,
    );
  }

  const hm = xha.PROFILES['256h'];
  assert.equal(hm.rounds, (3 * hm.cols) / 2, '256h: rounds = 3*cols/2');
  const death = 4 + (hm.cols - 8) / 3;
  assert.ok(
    hm.rounds >= 4 * death,
    `256h: ${hm.rounds} rounds vs integral death at ${death.toFixed(2)}`,
  );
});
