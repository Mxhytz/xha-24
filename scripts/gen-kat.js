'use strict';

/**
 * Generate the known-answer-test file (tests/kat.json).
 *
 * These vectors freeze the current behaviour of the reference implementation.
 * They are *regression* vectors, not standardised test vectors: XHA-24 has no
 * standard, and these values may change if the design changes.
 *
 * Run: node scripts/gen-kat.js
 */

const fs = require('node:fs');
const path = require('node:path');

const xha = require('../src');
const sc = require('../src/sc');
const perm = require('../src/permutation');
const { bytesToHex } = require('../src/util');

function pattern(n, seed = 0) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (seed + i * 37 + ((i * i) >> 3)) & 0xff;
  return out;
}

function utf8(s) {
  return new TextEncoder().encode(s);
}

const vectors = {};
const PROFILE_KEYS = Object.keys(xha.PROFILES);

// --- round constants -------------------------------------------------------
vectors.roundConstants = perm.ROUND_CONSTANTS.map(bytesToHex);

// --- raw permutation -------------------------------------------------------
// The round count is part of the vector and is taken from the profile table, so
// a consumer that assumes "24 always" cannot reproduce it and the KATs cannot
// drift from `src/index.js`.
vectors.permutation = [];
const { PROFILES } = require('../src/index');
for (const p of Object.values(PROFILES)) {
  const { cols, rounds } = p;
  const input = new Uint8Array(4 * cols);
  for (let i = 0; i < input.length; i++) input[i] = i & 0xff;
  const out = perm.permute(input.slice(), cols, rounds);
  vectors.permutation.push({
    cols,
    rounds,
    input: bytesToHex(input),
    output: bytesToHex(out),
  });
}

// --- hash ------------------------------------------------------------------
vectors.hash = [];
for (const profile of PROFILE_KEYS) {
  for (const [label, msg] of [
    ['empty', new Uint8Array(0)],
    ['abc', utf8('abc')],
    ['block-128', pattern(128, 1)],
  ]) {
    vectors.hash.push({
      profile,
      label,
      message: bytesToHex(msg),
      digest: bytesToHex(xha.hash(profile, msg)),
    });
  }
}

// --- xof -------------------------------------------------------------------
vectors.xof = [];
for (const profile of PROFILE_KEYS) {
  const msg = utf8('XHA-24 XOF test');
  vectors.xof.push({
    profile,
    message: bytesToHex(msg),
    outLen: 96,
    output: bytesToHex(xha.xof(profile, msg, 96)),
  });
}

// --- mac -------------------------------------------------------------------
vectors.mac = [];
for (const profile of PROFILE_KEYS) {
  const p = xha.PROFILES[profile];
  const key = pattern(p.keyBytes, 7);
  const msg = utf8('MAC me');
  vectors.mac.push({
    profile,
    key: bytesToHex(key),
    message: bytesToHex(msg),
    tag: bytesToHex(xha.mac(profile, key, msg)),
  });
}

// --- AEAD ------------------------------------------------------------------
vectors.aead = [];
for (const profile of PROFILE_KEYS) {
  const p = xha.PROFILES[profile];
  const key = pattern(p.keyBytes, 11);
  const nonce = pattern(p.nonceBytes, 23);
  for (const [label, ad, msg] of [
    ['empty', new Uint8Array(0), new Uint8Array(0)],
    ['short', utf8('header'), utf8('hello world')],
    ['block-plus', pattern(p.rateBits / 8 + 5, 31), pattern(p.rateBits / 8 + 5, 41)],
  ]) {
    const sealed = xha.seal(profile, key, nonce, ad, msg);
    vectors.aead.push({
      profile,
      label,
      key: bytesToHex(key),
      nonce: bytesToHex(nonce),
      ad: bytesToHex(ad),
      message: bytesToHex(msg),
      sealed: bytesToHex(sealed),
    });
  }
}

// --- SIV -------------------------------------------------------------------
vectors.siv = [];
for (const profile of PROFILE_KEYS) {
  const p = xha.PROFILES[profile];
  const key = pattern(p.keyBytes, 53);
  const nonce = pattern(p.nonceBytes, 61);
  const ad = utf8('siv header');
  const msg = utf8('siv message');
  vectors.siv.push({
    profile,
    key: bytesToHex(key),
    nonce: bytesToHex(nonce),
    ad: bytesToHex(ad),
    message: bytesToHex(msg),
    sealed: bytesToHex(xha.sivSeal(profile, key, nonce, ad, msg)),
  });
}

// --- committing AEAD --------------------------------------------------------
vectors.commit = [];
for (const profile of PROFILE_KEYS) {
  const p = xha.PROFILES[profile];
  const key = pattern(p.keyBytes, 71);
  const nonce = pattern(p.nonceBytes, 79);
  const ad = utf8('commit header');
  const msg = utf8('commit message');
  vectors.commit.push({
    profile,
    key: bytesToHex(key),
    nonce: bytesToHex(nonce),
    ad: bytesToHex(ad),
    message: bytesToHex(msg),
    sealed: bytesToHex(xha.commitSeal(profile, key, nonce, ad, msg)),
  });
}

// --- XHA-24-SC ---------------------------------------------------------
vectors.sc = [];
for (const profile of PROFILE_KEYS) {
  const p = xha.PROFILES[profile];
  const key = pattern(p.keyBytes, 83);
  const nonce = pattern(p.nonceBytes, 89);
  const ad = utf8('sc header');
  const msg = utf8('sc message');
  vectors.sc.push({
    profile,
    key: bytesToHex(key),
    nonce: bytesToHex(nonce),
    ad: bytesToHex(ad),
    message: bytesToHex(msg),
    sealed: bytesToHex(sc.seal(p.cols, key, nonce, ad, msg, p.rounds)),
  });
}

vectors.meta = {
  name: 'XHA-24 reference known-answer tests',
  version: '0.1.0',
  status: 'experimental, unreviewed, regression vectors only, not a standard',
  generated: new Date().toISOString(),
};

const outPath = path.join(__dirname, '..', 'tests', 'kat.json');
fs.writeFileSync(outPath, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`wrote ${outPath}`);
console.log(`  hash ${vectors.hash.length}, xof ${vectors.xof.length}, mac ${vectors.mac.length}, aead ${vectors.aead.length}, siv ${vectors.siv.length}, commit ${vectors.commit.length}, sc ${vectors.sc.length}`);
