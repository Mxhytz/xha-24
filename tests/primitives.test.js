'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const xha = require('../src');
const { SBOX, INV_SBOX, gmul, xtime, gmulCT, gfInvCT, sboxCT, invSboxCT } = require('../src/sbox');
const { pad } = require('../src/sponge');
const perm = require('../src/permutation');
const { bytesToHex } = require('../src/util');
const { prng, utf8, popcount, PROFILES } = require('./helpers');

// ---------------------------------------------------------------------------
// S-box and field arithmetic
// ---------------------------------------------------------------------------

test('S-box is a permutation and INV_SBOX is its inverse', () => {
  const seen = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    assert.equal(seen[SBOX[i]], 0, `SBOX is not injective at ${i}`);
    seen[SBOX[i]] = 1;
    assert.equal(INV_SBOX[SBOX[i]], i);
  }
  assert.equal(SBOX[0x00], 0x63);
  assert.equal(SBOX[0x53], 0xed);
});

test('GF(2^8) multiplication agrees with the bitwise definition', () => {
  for (let a = 0; a < 256; a++) {
    for (let b = 0; b < 256; b++) {
      let p = 0;
      let x = a;
      for (let i = 0; i < 8; i++) {
        if ((b >> i) & 1) p ^= x;
        x = xtime(x);
      }
      assert.equal(gmul(a, b), p, `gmul(${a},${b})`);
    }
  }
});

test('table-free S-box matches the table for all 256 inputs', () => {
  for (let i = 0; i < 256; i++) {
    assert.equal(sboxCT(i), SBOX[i], `sboxCT(${i})`);
    assert.equal(invSboxCT(SBOX[i]), i, `invSboxCT(${SBOX[i]})`);
  }
});

test('table-free GF inversion returns the multiplicative inverse', () => {
  assert.equal(gfInvCT(0), 0);
  for (let a = 1; a < 256; a++) {
    assert.equal(gmulCT(a, gfInvCT(a)), 1, `inverse of ${a}`);
  }
});

// ---------------------------------------------------------------------------
// Round components
// ---------------------------------------------------------------------------

for (const cols of [32, 64]) {
  test(`ShiftRows and invShiftRows round-trip (cols=${cols})`, () => {
    const s = prng(0x1234 + cols, 4 * cols);
    const t = s.slice();
    perm.shiftRows(t, cols);
    perm.invShiftRows(t, cols);
    assert.deepEqual(t, s);
  });

  test(`MixColumns and invMixColumns round-trip (cols=${cols})`, () => {
    const s = prng(0x5678 + cols, 4 * cols);
    const t = s.slice();
    perm.mixColumns(t, cols);
    perm.invMixColumns(t, cols);
    assert.deepEqual(t, s);
  });

  test(`MixColumns matches the AES reference column (cols=${cols})`, () => {
    // FIPS-197 example column: db 13 53 45 -> 8e 4d a1 bc
    const s = new Uint8Array(4 * cols);
    s[0] = 0xdb;
    s[cols] = 0x13;
    s[2 * cols] = 0x53;
    s[3 * cols] = 0x45;
    perm.mixColumns(s, cols);
    assert.equal(s[0], 0x8e);
    assert.equal(s[cols], 0x4d);
    assert.equal(s[2 * cols], 0xa1);
    assert.equal(s[3 * cols], 0xbc);
  });

  test(`permute and invert round-trip (cols=${cols})`, () => {
    for (let i = 0; i < 8; i++) {
      const s = prng(0xabc000 + i * 97 + cols, 4 * cols);
      const t = s.slice();
      perm.permute(t, cols);
      assert.notDeepEqual(t, s, 'permutation must change the state');
      perm.invert(t, cols);
      assert.deepEqual(t, s, `round-trip failed for seed ${i}`);
    }
  });

  test(`permute is deterministic (cols=${cols})`, () => {
    const s = prng(42 + cols, 4 * cols);
    assert.deepEqual(perm.permute(s.slice(), cols), perm.permute(s.slice(), cols));
  });
}

// The active-S-box model assumes the linear layer has branch number 5. That
// follows from MixColumns being MDS: every square submatrix must be
// nonsingular. Check all 69 minors over GF(2^8), then check that the
// implementation really is this matrix on every scalar multiple of a basis
// vector and on random additive pairs. The scope is the AES matrix and the
// first column of the implementation; the other columns use the same code.
const MIX_MATRIX = [
  [2, 3, 1, 1],
  [1, 2, 3, 1],
  [1, 1, 2, 3],
  [3, 1, 1, 2],
];

function detGF(matrix) {
  if (matrix.length === 0) return 1;
  if (matrix.length === 1) return matrix[0][0];
  let sum = 0;
  for (let col = 0; col < matrix.length; col++) {
    if (matrix[0][col] === 0) continue;
    const minor = matrix.slice(1).map((row) => row.filter((_, index) => index !== col));
    sum ^= gmul(matrix[0][col], detGF(minor));
  }
  return sum;
}

function subsets(values, size) {
  if (size === 0) return [[]];
  if (values.length < size) return [];
  const [head, ...tail] = values;
  return [
    ...subsets(tail, size - 1).map((rest) => [head, ...rest]),
    ...subsets(tail, size),
  ];
}

function mixOneColumn(values, cols = 32) {
  const state = new Uint8Array(4 * cols);
  for (let row = 0; row < 4; row++) state[row * cols] = values[row];
  perm.mixColumns(state, cols);
  return [0, 1, 2, 3].map((row) => state[row * cols]);
}

test('MixColumns is MDS: every square minor is nonzero', () => {
  const indices = [0, 1, 2, 3];
  let checked = 0;
  for (let size = 1; size <= 4; size++) {
    for (const rows of subsets(indices, size)) {
      for (const cols of subsets(indices, size)) {
        const minor = rows.map((row) => cols.map((col) => MIX_MATRIX[row][col]));
        assert.notEqual(
          detGF(minor),
          0,
          `singular ${size}x${size} minor rows=${rows} cols=${cols}`,
        );
        checked++;
      }
    }
  }
  assert.equal(checked, 69);
});

test('MixColumns matches the MDS matrix on every basis scalar', () => {
  for (let basis = 0; basis < 4; basis++) {
    for (let value = 0; value < 256; value++) {
      const input = [0, 0, 0, 0];
      input[basis] = value;
      const output = mixOneColumn(input);
      for (let row = 0; row < 4; row++) {
        assert.equal(
          output[row],
          gmul(value, MIX_MATRIX[row][basis]),
          `basis=${basis} value=${value} row=${row}`,
        );
      }
    }
  }
});

test('MixColumns is additive on random input pairs', () => {
  for (let i = 0; i < 200; i++) {
    const x = [...prng(0x5eed00 + i, 4)];
    const y = [...prng(0x6eed00 + i, 4)];
    const sum = x.map((value, index) => value ^ y[index]);
    const fx = mixOneColumn(x);
    const fy = mixOneColumn(y);
    const fsum = mixOneColumn(sum);
    for (let row = 0; row < 4; row++) {
      assert.equal(fsum[row], fx[row] ^ fy[row], `row=${row} case=${i}`);
    }
  }
});

test('every active-column support reaches branch number 5', () => {
  for (let mask = 1; mask < 16; mask++) {
    const input = [0, 0, 0, 0];
    for (let row = 0; row < 4; row++) if ((mask >> row) & 1) input[row] = 1;
    const output = mixOneColumn(input);
    const weight = input.filter(Boolean).length + output.filter(Boolean).length;
    assert.ok(weight >= 5, `support ${mask.toString(2)} has weight ${weight}`);
  }
});

test('table-free permutation matches the table permutation', () => {
  for (const cols of [32, 64, 128]) {
    for (const rounds of [1, 3, 24]) {
      const s = prng(0xfeed00 + cols + rounds, 4 * cols);
      const table = s.slice();
      const ct = s.slice();
      perm.permute(table, cols, rounds);
      perm.permuteCT(ct, cols, rounds);
      assert.deepEqual(ct, table, `cols=${cols} rounds=${rounds}`);
    }
  }
});

function scalarPermute(state, cols, rounds) {
  const rc = perm.roundConstantsFor(rounds, cols);
  for (let r = 0; r < rounds; r++) perm.applyRound(state, cols, r, rc);
  return state;
}

test('fast table and bitsliced paths match scalar rounds at other widths', () => {
  // Power-of-two widths use the packed T-table path; multiples of 32 use the
  // bitsliced path; other widths must fall back to the scalar loops.
  for (const [cols, rounds] of [[4, 1], [4, 3], [8, 2], [16, 5], [48, 2], [96, 3], [128, 2]]) {
    const s = prng(0xfa5700 + cols * 17 + rounds, 4 * cols);
    const expected = scalarPermute(s.slice(), cols, rounds);
    const table = s.slice();
    const ct = s.slice();
    perm.permute(table, cols, rounds);
    perm.permuteCT(ct, cols, rounds);
    assert.deepEqual(table, expected, `table cols=${cols} rounds=${rounds}`);
    assert.deepEqual(ct, expected, `ct cols=${cols} rounds=${rounds}`);
  }
});

test('wide profile round counts agree across table, bitsliced and scalar loops', () => {
  for (const [cols, rounds] of [[32, 48], [64, 48], [96, 48], [128, 96]]) {
    const s = prng(0x51de00 + cols + rounds, 4 * cols);
    const expected = scalarPermute(s.slice(), cols, rounds);
    const table = s.slice();
    const ct = s.slice();
    perm.permute(table, cols, rounds);
    perm.permuteCT(ct, cols, rounds);
    assert.deepEqual(table, expected, `table cols=${cols} rounds=${rounds}`);
    assert.deepEqual(ct, expected, `ct cols=${cols} rounds=${rounds}`);
  }
});

test('table-free inverse matches the table inverse and round-trips', () => {
  for (const cols of [32, 64]) {
    for (const rounds of [1, 3, 24]) {
      const s = prng(0xbeef00 + cols + rounds, 4 * cols);
      const table = s.slice();
      const ct = s.slice();
      perm.invert(table, cols, rounds);
      perm.invertCT(ct, cols, rounds);
      assert.deepEqual(ct, table, `cols=${cols} rounds=${rounds}`);
      perm.permuteCT(ct, cols, rounds);
      assert.deepEqual(ct, s);
    }
  }
});

test('permute rejects the wrong state length', () => {
  assert.throws(() => perm.permute(new Uint8Array(128), 64), /must be 256 bytes/);
  assert.throws(() => perm.permute(new Uint8Array(256), 32), /must be 128 bytes/);
});

test('permute rejects a non-positive or fractional round count', () => {
  assert.throws(() => perm.permute(new Uint8Array(128), 32, 0), /positive integer/);
  assert.throws(() => perm.permuteCT(new Uint8Array(128), 32, 1.5), /positive integer/);
  assert.throws(() => perm.invert(new Uint8Array(128), 32, -1), /positive integer/);
});

test('round constants are distinct and reproducible', () => {
  const a = perm.makeRoundConstants();
  const b = perm.makeRoundConstants();
  assert.equal(a.length, 24);
  const seen = new Set();
  for (let i = 0; i < a.length; i++) {
    assert.deepEqual(a[i], b[i]);
    assert.equal(a[i].length, 128);
    const hex = bytesToHex(a[i]);
    assert.ok(!seen.has(hex), `duplicate round constant at ${i}`);
    seen.add(hex);
  }
});

test('round constants scale with the width and are a prefix stream', () => {
  // A full-state block, so a wider state consumes more constant bytes.
  assert.equal(perm.makeRoundConstants(24, 64)[0].length, 256);
  assert.equal(perm.makeRoundConstants(24, 128)[0].length, 512);
  // For a fixed width, a longer schedule extends the same stream.
  const long = perm.makeRoundConstants(48, 32);
  assert.deepEqual(long.slice(0, 24), perm.ROUND_CONSTANTS);
  assert.equal(perm.roundConstantsFor(48, 32).length, 48);
});

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

test('padding is injective across public and internal domains', () => {
  const rate = 64;
  const seen = new Set();
  // 0x01, 0x02, 0x03 and 0x06..0x08 are public; 0x11..0x13 are the AEAD
  // capacity init, AD and finalise markers. 0x04 and 0x05 are unused.
  for (const domain of [0x01, 0x02, 0x03, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13]) {
    for (let len = 0; len <= 3 * rate + 2; len++) {
      const data = prng(len + 1, len);
      const out = pad(data, rate, domain);
      assert.equal(out.length % rate, 0);
      assert.equal(out[len], domain, `domain clobbered at len=${len}`);
      assert.equal(out[out.length - 1], 0x80);
      const key = bytesToHex(out);
      assert.ok(!seen.has(key), `padding collision at len=${len}, domain=${domain}`);
      seen.add(key);
    }
  }
});

test('padding rejects the 0x00 domain byte', () => {
  assert.throws(() => pad(new Uint8Array(0), 64, 0x00), /must not be 0x00/);
});

test('padding is minimal and keeps the terminator after the domain byte', () => {
  const rate = 64;
  for (let len = 0; len < 4 * rate; len++) {
    const out = pad(new Uint8Array(len), rate, 0x01);
    const expectedBlocks = Math.floor(len / rate) + (len % rate === rate - 1 ? 2 : 1);
    assert.equal(out.length, expectedBlocks * rate, `block count at len=${len}`);
    assert.equal(out[len], 0x01);
    assert.equal(out[out.length - 1], 0x80);
    assert.ok(out.length - 1 > len);
  }
});

// ---------------------------------------------------------------------------
// Hash, XOF, MAC and KDF
// ---------------------------------------------------------------------------

for (const p of PROFILES) {
  const tagLen = xha.PROFILES[p].tagBytes;

  test(`hash output length and determinism (${p})`, () => {
    const m = utf8('abc');
    const h = xha.hash(p, m);
    assert.equal(h.length, tagLen);
    assert.deepEqual(h, xha.hash(p, m));
  });

  test(`hash is sensitive to every input bit (${p})`, () => {
    const base = xha.hash(p, new Uint8Array(37));
    for (let bit = 0; bit < 37 * 8; bit++) {
      const m = new Uint8Array(37);
      m[bit >> 3] ^= 1 << (bit & 7);
      const h = xha.hash(p, m);
      assert.notDeepEqual(h, base);
      // A single flipped bit should change roughly half the output bits.
      let diff = 0;
      for (let i = 0; i < h.length; i++) diff += popcount(h[i] ^ base[i]);
      assert.ok(diff > h.length * 2, `weak avalanche at bit ${bit}: ${diff} bits`);
    }
  });

  test(`hash is not confused with xof or mac (${p})`, () => {
    const m = new Uint8Array(16).fill(0x5a);
    const h = xha.hash(p, m);
    const x = xha.xof(p, m, tagLen);
    assert.notDeepEqual(h, x);
    const k = new Uint8Array(tagLen).fill(1);
    const t = xha.mac(p, k, m);
    assert.notDeepEqual(h, t);
    assert.notDeepEqual(x, t);
  });

  test(`xof is a prefix-consistent stream (${p})`, () => {
    const m = utf8('stream me');
    const long = xha.xof(p, m, 300);
    for (const n of [0, 1, 31, 32, 63, 64, 65, 128, 299]) {
      assert.deepEqual(xha.xof(p, m, n), long.subarray(0, n));
    }
  });

  test(`mac depends on key and message (${p})`, () => {
    const m = utf8('message');
    const k1 = new Uint8Array(tagLen).fill(1);
    const k2 = new Uint8Array(tagLen).fill(2);
    const t = xha.mac(p, k1, m);
    assert.equal(t.length, tagLen);
    assert.notDeepEqual(t, xha.mac(p, k2, m));
    assert.notDeepEqual(t, xha.mac(p, k1, utf8('messagf')));
  });

  test(`kdf separates labels and lengths (${p})`, () => {
    const k = new Uint8Array(tagLen).fill(3);
    const a = xha.kdf(p, k, 'A', 32);
    const b = xha.kdf(p, k, 'B', 32);
    assert.notDeepEqual(a, b);
    assert.deepEqual(xha.kdf(p, k, 'A', 64).subarray(0, 32), a);
  });

  test(`key length is enforced (${p})`, () => {
    assert.throws(
      () => xha.mac(p, new Uint8Array(tagLen + 1), new Uint8Array(0)),
      /key must be/,
    );
    assert.throws(
      () => xha.seal(p, new Uint8Array(tagLen + 1), new Uint8Array(tagLen), new Uint8Array(0), new Uint8Array(0)),
      /key must be/,
    );
  });
}
