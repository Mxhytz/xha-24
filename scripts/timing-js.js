'use strict';

/**
 * Timing harness for the JavaScript API tiers.
 *
 * This is a dudect-style fixed-versus-random test, not a proof of
 * constant-time execution. It measures one workload at a time in the tier
 * selected by the environment flags consumed by `src/native.js`:
 *
 *   - default: the N-API addon when present (AES-NI Rust core);
 *   - XHA24_NO_NATIVE=1: the WebAssembly module (SIMD128 plane path);
 *   - XHA24_NO_ACCEL=1: the pure-JavaScript fallback.
 *
 * For every sample the harness picks the class (fixed or random) with a
 * seeded 32-bit PRNG, prepares the input outside the timed region, times one
 * public API call (or a fixed batch), and applies Welch's t-test to the
 * trimmed per-sample times. The positive control does twice the arithmetic
 * work for class 1; the negative control does the same work for both classes.
 *
 * Workloads:
 *   - `control-constant`: fixed arithmetic loop, both classes.
 *   - `control-leaky`: twice the arithmetic loop for class 1.
 *   - `permute-keyed` and `permute-keyed-{256h,512,1024}`: `api.permuteCT` on a
 *     fixed or random state at each profile.
 *   - `seal-{256,256h,512,1024}`: `api.seal` on fixed or random key, nonce, AD
 *     and 64-byte message, including wrapper, dispatch, copying and allocation.
 *   - `open-{256,256h,512,1024}`: `api.open` on fixed or random valid sealed
 *     inputs and the same public wrapper.
 *   - `open-fail-{256,256h,512,1024}`: `api.open` with a valid ciphertext
 *     whose tag is flipped at the first versus the last tag byte; both classes
 *     must return null. This screens failure handling for failure-position timing.
 *   - `siv-seal-*`, `siv-open-*`, `commit-seal-*`, `commit-open-*`,
 *     `sc-seal-*`, `sc-open-*`: the other public keyed modes at all four
 *     profiles.
 *   - `siv-fail-256`, `commit-fail-256`, `sc-commit-fail-256`: failure-path
 *     screens at `/256` for the SIV tag, the committing-profile commitment and
 *     the SC-frame commitment. Both classes return null.
 *   - `malformed-version-{256,1024}` and `malformed-short-{256,1024}`:
 *     malformed SC frames that fail the version check or the minimum-length
 *     check; both classes return null.
 *   - `ct-eq`: `api.ctEqual` on equal versus one-bit-different 32-byte tags,
 *     100 calls per sample.
 *
 * The harness runs in one Node process, so V8 JIT compilation and garbage
 * collection are part of the measurement. It is a screening test on one
 * machine and one input model. It is not a cache-timing test, and WebAssembly
 * engine or JIT timing is not a constant-time guarantee.
 *
 * Run: node scripts/timing-js.js [options]
 * Self-test: npm run timing:js:smoke
 */

const os = require('node:os');
const xha = require('../src');
const native = require('../src/native');

const TAG_LEN = 32;
const MESSAGE_LEN = 64;
const AD_LEN = 16;
const CONTROL_ITERS = 20000;
const COMPARE_ITERS = 100;
const TRIM_FRACTION = 0.01;
const DEFAULT_SEED = 0x9e3779b9;
const SINK = new Int32Array(1);

function usage() {
  return `XHA-24 JavaScript timing harness

Usage: node scripts/timing-js.js [options]

  --samples N       samples per workload (default 20000, minimum 100)
  --warmup N        discarded warm-up samples per workload (default 5000)
  --batch N         workload executions per timed sample (default 1)
  --seed N          class-order seed, decimal or 0x-prefixed 32-bit value
                    (default 0x9e3779b9)
  --label TEXT      machine or run label recorded in the output
  --only LIST       comma-separated workload name substrings, e.g. seal,ct-eq
  --json            machine-readable output
  --quick           --samples 2000 --warmup 1000
  --self-test       run the controls and fail if the synthetic leak is missed
  -h, --help        show this help

Workloads:
  control-constant, control-leaky,
  permute-keyed, permute-keyed-256h, permute-keyed-512, permute-keyed-1024,
  seal-256, seal-256h, seal-512, seal-1024,
  open-256, open-256h, open-512, open-1024,
  open-fail-256, open-fail-256h, open-fail-512, open-fail-1024,
  siv-seal-256, siv-open-256, commit-seal-256, commit-open-256,
  sc-seal-256, sc-open-256, and the same six modes at 256h, 512 and 1024,
  siv-fail-256, commit-fail-256, sc-commit-fail-256,
  malformed-version-256, malformed-version-1024,
  malformed-short-256, malformed-short-1024, ct-eq

The open-fail workloads compare a tag flipped at the first versus the last tag
byte, with the plaintext and every other byte identical. The other fail
workloads compare two positions in the SIV tag, committing-profile commitment
or SC commitment. Malformed-version compares two invalid version bytes; both
classes fail the version check. Malformed-short compares fixed and random
content at one length below the minimum SC frame. Every rejection workload
returns null in both classes. The fail and malformed workloads screen the
public wrapper, not a constant-time claim.

Tier selection is by environment:
  default            native addon when present, otherwise WebAssembly or pure
  XHA24_NO_NATIVE=1  WebAssembly when present, otherwise pure
  XHA24_NO_ACCEL=1   pure JavaScript

This is a local measurement, not a constant-time guarantee. Run on a quiet
machine and record the tier, Node version and CPU with the result.`;
}

function parseSeed(value) {
  let parsed;
  if (/^0x[0-9a-f]+$/i.test(value)) {
    parsed = BigInt(value);
  } else if (/^[0-9]+$/.test(value)) {
    parsed = BigInt(value);
  } else {
    throw new Error(`--seed expects a 32-bit integer, got ${JSON.stringify(value)}`);
  }
  if (parsed < 0n || parsed > 0xffffffffn) {
    throw new Error('--seed must fit in 32 bits');
  }
  return Number(parsed);
}

function parseArgs(argv) {
  const cfg = {
    samples: 20000,
    warmup: 5000,
    batch: 1,
    seed: DEFAULT_SEED,
    json: false,
    label: '',
    only: [],
    selfTest: false,
  };
  let samplesSet = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      return argv[++i];
    };
    if (arg === '-h' || arg === '--help') {
      console.log(usage());
      process.exit(0);
    } else if (arg === '--json') {
      cfg.json = true;
    } else if (arg === '--quick') {
      cfg.samples = 2000;
      cfg.warmup = 1000;
      samplesSet = true;
    } else if (arg === '--self-test') {
      cfg.selfTest = true;
    } else if (arg === '--samples') {
      const value = next();
      if (!/^[0-9]+$/.test(value)) throw new Error(`--samples expects a non-negative integer, got ${JSON.stringify(value)}`);
      cfg.samples = Number(value);
      samplesSet = true;
    } else if (arg === '--warmup') {
      const value = next();
      if (!/^[0-9]+$/.test(value)) throw new Error(`--warmup expects a non-negative integer, got ${JSON.stringify(value)}`);
      cfg.warmup = Number(value);
    } else if (arg === '--batch') {
      const value = next();
      if (!/^[0-9]+$/.test(value)) throw new Error(`--batch expects a non-negative integer, got ${JSON.stringify(value)}`);
      cfg.batch = Number(value);
    } else if (arg === '--seed') {
      cfg.seed = parseSeed(next());
    } else if (arg === '--label') {
      cfg.label = next();
    } else if (arg === '--only') {
      for (const part of next().split(',')) {
        const trimmed = part.trim();
        if (trimmed) cfg.only.push(trimmed);
      }
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isSafeInteger(cfg.samples) || cfg.samples < 100) {
    throw new Error('--samples must be at least 100');
  }
  if (!Number.isSafeInteger(cfg.warmup) || cfg.warmup < 0) {
    throw new Error('--warmup must be a non-negative integer');
  }
  if (!Number.isSafeInteger(cfg.batch) || cfg.batch < 1) {
    throw new Error('--batch must be at least 1');
  }
  if (cfg.selfTest) {
    cfg.only = ['control'];
    if (!samplesSet) {
      cfg.samples = 5000;
      cfg.warmup = 1000;
    }
  }
  return cfg;
}

// ---------------------------------------------------------------------------
// Reproducible PRNG (mulberry32)
// ---------------------------------------------------------------------------

class Rng {
  constructor(seed) {
    this.state = seed >>> 0;
  }

  nextU32() {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0);
  }

  nextBool() {
    return (this.nextU32() & 1) === 1;
  }

  nextIndex(n) {
    return this.nextU32() % n;
  }
}

function bytesFromRng(rng, len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = rng.nextU32() & 0xff;
  return out;
}

function fixedBytes(len, multiplier, addend) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (i * multiplier + addend) & 0xff;
  return out;
}

function stringSeed(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
  }
  return h >>> 0;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

function trimmed(values, fraction) {
  const sorted = Float64Array.from(values);
  sorted.sort();
  let cut = Math.floor(sorted.length * fraction);
  cut = Math.min(cut, Math.floor(Math.max(0, sorted.length - 2) / 2));
  if (cut === 0) return sorted;
  return sorted.subarray(cut, sorted.length - cut);
}

function mean(values) {
  if (values.length === 0) return 0;
  let sum = 0;
  for (let i = 0; i < values.length; i++) sum += values[i];
  return sum / values.length;
}

function variance(values, m) {
  if (values.length < 2) return 0;
  let sum = 0;
  for (let i = 0; i < values.length; i++) {
    const d = values[i] - m;
    sum += d * d;
  }
  return sum / (values.length - 1);
}

function welchT(a, b) {
  if (a.length < 2 || b.length < 2) return 0;
  const ma = mean(a);
  const mb = mean(b);
  const va = variance(a, ma);
  const vb = variance(b, mb);
  const denom = Math.sqrt(va / a.length + vb / b.length);
  if (denom === 0) {
    if (Math.abs(ma - mb) <= Number.EPSILON) return 0;
    return ma > mb ? Infinity : -Infinity;
  }
  return (ma - mb) / denom;
}

function summarize(zero, one) {
  const a = trimmed(zero, TRIM_FRACTION);
  const b = trimmed(one, TRIM_FRACTION);
  const mean0 = mean(a);
  const mean1 = mean(b);
  const sd0 = Math.sqrt(variance(a, mean0));
  const sd1 = Math.sqrt(variance(b, mean1));
  const t = welchT(a, b);
  const diffPct = mean0 > 0 ? ((mean1 - mean0) / mean0) * 100 : 0;
  let verdict = 'no evidence';
  if (!Number.isFinite(t) || Math.abs(t) >= 10) verdict = 'LEAK';
  else if (Math.abs(t) >= 4.5) verdict = 'suspicious';
  return {
    n0: zero.length,
    n1: one.length,
    mean0,
    mean1,
    sd0,
    sd1,
    t,
    diffPct,
    verdict,
  };
}

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

class ControlConstant {
  constructor() {
    this.name = 'control-constant';
    this.profile = null;
    this.cols = null;
    this.rounds = null;
    this.seed = 0x01234567;
    this.work = this.seed;
    this.scratch = new Int32Array(32);
    for (let i = 0; i < this.scratch.length; i++) {
      this.scratch[i] = (i * 2654435761) | 0;
    }
  }

  prepare() {
    this.work = this.seed;
  }

  run() {
    const s = this.scratch;
    let x = this.work | 0;
    for (let i = 0; i < CONTROL_ITERS; i++) {
      x = (Math.imul(x ^ s[i & 31], 1664525) + 1013904223) | 0;
    }
    this.work = x;
    SINK[0] = (SINK[0] ^ x) | 0;
  }
}

class ControlLeaky {
  constructor() {
    this.name = 'control-leaky';
    this.profile = null;
    this.cols = null;
    this.rounds = null;
    this.seed = 0x01234567;
    this.secret = false;
    this.work = this.seed;
    this.scratch = new Int32Array(32);
    for (let i = 0; i < this.scratch.length; i++) {
      this.scratch[i] = (i * 2654435761) | 0;
    }
  }

  prepare(cls) {
    this.secret = cls;
    this.work = this.seed;
  }

  run() {
    const s = this.scratch;
    const iters = this.secret ? CONTROL_ITERS * 2 : CONTROL_ITERS;
    let x = this.work | 0;
    for (let i = 0; i < iters; i++) {
      x = (Math.imul(x ^ s[i & 31], 1664525) + 1013904223) | 0;
    }
    this.work = x;
    SINK[0] = (SINK[0] ^ x) | 0;
  }
}

const PROFILE_NAMES = ['256', '256h', '512', '1024'];
const WIDE_PROFILE_NAMES = ['256h', '512', '1024'];

function profileInfo(profile) {
  const p = xha.PROFILES[profile];
  if (!p) throw new Error(`unknown profile: ${profile}`);
  return p;
}

class PermuteKeyedWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    const stateLen = 4 * p.cols;
    this.name = profile === '256' ? 'permute-keyed' : `permute-keyed-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    this.fixed = fixedBytes(stateLen, 37, 11);
    const rng = new Rng(0xc0ffee12 ^ stringSeed(this.name));
    this.random = [];
    for (let i = 0; i < 64; i++) this.random.push(bytesFromRng(rng, stateLen));
    this.work = new Uint8Array(stateLen);
  }

  prepare(cls, rng) {
    const idx = rng.nextIndex(this.random.length);
    const fixedSrc = this.fixed;
    const randomSrc = this.random[idx];
    // Touch both pools in the same order for both classes, then leave the
    // selected bytes in the common working buffer. The timed call reads only
    // `this.work`, whose address is class-independent.
    this.work.set(fixedSrc);
    this.work.set(randomSrc);
    this.work.set(cls ? randomSrc : fixedSrc);
  }

  run() {
    xha.permuteCT(this.work, this.cols, this.rounds);
    let acc = 0;
    const w = this.work;
    for (let i = 0; i < w.length; i++) acc ^= w[i];
    SINK[0] = (SINK[0] ^ acc) | 0;
  }
}

function fixedInput(p) {
  return {
    key: fixedBytes(p.keyBytes, 29, 7),
    nonce: fixedBytes(p.nonceBytes, 31, 13),
    ad: fixedBytes(AD_LEN, 17, 3),
    msg: fixedBytes(MESSAGE_LEN, 19, 5),
  };
}

function randomInput(rng, p) {
  return {
    key: bytesFromRng(rng, p.keyBytes),
    nonce: bytesFromRng(rng, p.nonceBytes),
    ad: bytesFromRng(rng, AD_LEN),
    msg: bytesFromRng(rng, MESSAGE_LEN),
  };
}

function copyInput(dst, src) {
  dst.key.set(src.key);
  dst.nonce.set(src.nonce);
  dst.ad.set(src.ad);
  dst.msg.set(src.msg);
  if (dst.sealed !== undefined) dst.sealed.set(src.sealed);
}

const SEAL_OF = {
  seal: 'seal',
  open: 'seal',
  'siv-seal': 'siv-seal',
  'siv-open': 'siv-seal',
  'commit-seal': 'commit-seal',
  'commit-open': 'commit-seal',
  'sc-seal': 'sc-seal',
  'sc-open': 'sc-seal',
};

const OPEN_MODES = new Set(['open', 'siv-open', 'commit-open', 'sc-open']);

function sealOnce(sealMode, profile, inp) {
  switch (sealMode) {
    case 'seal':
      return xha.seal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    case 'siv-seal':
      return xha.sivSeal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    case 'commit-seal':
      return xha.commitSeal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    case 'sc-seal':
      return xha.scSeal(profile, inp.key, inp.ad, inp.msg, { nonce: inp.nonce });
    default:
      throw new Error(`unknown seal mode: ${sealMode}`);
  }
}

function openOnce(mode, profile, inp) {
  switch (mode) {
    case 'open':
      return xha.open(profile, inp.key, inp.nonce, inp.ad, inp.sealed);
    case 'siv-open':
      return xha.sivOpen(profile, inp.key, inp.nonce, inp.ad, inp.sealed);
    case 'commit-open':
      return xha.commitOpen(profile, inp.key, inp.nonce, inp.ad, inp.sealed);
    case 'sc-open':
      return xha.scOpen(profile, inp.key, inp.ad, inp.sealed);
    default:
      throw new Error(`unknown open mode: ${mode}`);
  }
}

class ModeWorkload {
  constructor(mode, profile) {
    const p = profileInfo(profile);
    this.name = `${mode}-${profile}`;
    this.mode = mode;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    this.isOpen = OPEN_MODES.has(mode);
    this.fixed = fixedInput(p);
    const rng = new Rng(stringSeed(this.name));
    this.random = [];
    for (let i = 0; i < 64; i++) this.random.push(randomInput(rng, p));
    if (this.isOpen) {
      const sealMode = SEAL_OF[mode];
      this.fixed.sealed = sealOnce(sealMode, profile, this.fixed);
      for (let i = 0; i < this.random.length; i++) {
        this.random[i].sealed = sealOnce(sealMode, profile, this.random[i]);
      }
      const check = openOnce(mode, profile, this.fixed);
      if (check === null || !sameBytes(check, this.fixed.msg)) {
        throw new Error(`${this.name}: fixed vector does not round-trip`);
      }
    }
    // Copy every input into one set of buffers so that the two classes use the
    // same addresses. Selecting preallocated objects directly would confound
    // the class with heap layout, which matters at native-tier speed.
    this.current = {
      key: new Uint8Array(p.keyBytes),
      nonce: new Uint8Array(p.nonceBytes),
      ad: new Uint8Array(AD_LEN),
      msg: new Uint8Array(MESSAGE_LEN),
    };
    if (this.isOpen) {
      this.current.sealed = new Uint8Array(this.fixed.sealed.length);
    }
  }

  prepare(cls, rng) {
    // Touch both pools in the same order for both classes, then copy the
    // selected bytes into the common buffers. The timed call reads only
    // `this.current`, whose addresses are class-independent.
    const idx = rng.nextIndex(this.random.length);
    const fixedSrc = this.fixed;
    const randomSrc = this.random[idx];
    copyInput(this.current, fixedSrc);
    copyInput(this.current, randomSrc);
    copyInput(this.current, cls ? randomSrc : fixedSrc);
  }

  run() {
    const inp = this.current;
    if (this.isOpen) {
      const out = openOnce(this.mode, this.profile, inp);
      let acc = out === null ? -1 : 0;
      if (out !== null) {
        for (let i = 0; i < out.length; i++) acc ^= out[i];
      }
      SINK[0] = (SINK[0] ^ acc) | 0;
    } else {
      const out = sealOnce(SEAL_OF[this.mode], this.profile, inp);
      let acc = 0;
      for (let i = 0; i < out.length; i++) acc ^= out[i];
      SINK[0] = (SINK[0] ^ acc) | 0;
    }
  }
}

class OpenFailWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `open-fail-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    const sealed = xha.seal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    this.sealed = sealed;
    this.tagStart = sealed.length - p.tagBytes;
    this.current = {
      key: inp.key.slice(),
      nonce: inp.nonce.slice(),
      ad: inp.ad.slice(),
      sealed: new Uint8Array(sealed.length),
    };
    // Validate both failure positions in the constructor so the timed call is
    // known to take the rejection path for both classes.
    const first = sealed.slice();
    first[this.tagStart] ^= 1;
    const last = sealed.slice();
    last[sealed.length - 1] ^= 1;
    if (xha.open(profile, inp.key, inp.nonce, inp.ad, first) !== null) {
      throw new Error(`${this.name}: first-tag-byte flip did not fail`);
    }
    if (xha.open(profile, inp.key, inp.nonce, inp.ad, last) !== null) {
      throw new Error(`${this.name}: last-tag-byte flip did not fail`);
    }
  }

  prepare(cls) {
    // Class 0 flips the first tag byte; class 1 flips the last tag byte. Both
    // use the same sealed buffer and every other byte is identical.
    this.current.sealed.set(this.sealed);
    const pos = cls ? this.sealed.length - 1 : this.tagStart;
    this.current.sealed[pos] ^= 1;
  }

  run() {
    const c = this.current;
    const out = xha.open(this.profile, c.key, c.nonce, c.ad, c.sealed);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class SivFailWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `siv-fail-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    const sealed = xha.sivSeal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    this.sealed = sealed;
    // The SIV tag is the first `cols` bytes of the sealed output.
    this.first = 0;
    this.last = p.cols - 1;
    this.current = {
      key: inp.key.slice(),
      nonce: inp.nonce.slice(),
      ad: inp.ad.slice(),
      sealed: new Uint8Array(sealed.length),
    };
    for (const pos of [this.first, this.last]) {
      const mutated = sealed.slice();
      mutated[pos] ^= 1;
      if (xha.sivOpen(profile, inp.key, inp.nonce, inp.ad, mutated) !== null) {
        throw new Error(`${this.name}: tag flip at ${pos} did not fail`);
      }
    }
  }

  prepare(cls) {
    this.current.sealed.set(this.sealed);
    const pos = cls ? this.last : this.first;
    this.current.sealed[pos] ^= 1;
  }

  run() {
    const c = this.current;
    const out = xha.sivOpen(this.profile, c.key, c.nonce, c.ad, c.sealed);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class CommitFailWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `commit-fail-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    const sealed = xha.commitSeal(profile, inp.key, inp.nonce, inp.ad, inp.msg);
    this.sealed = sealed;
    // The committing AEAD appends a rate-sized commitment to the sealed body.
    this.first = sealed.length - 2 * p.cols;
    this.last = sealed.length - 1;
    this.current = {
      key: inp.key.slice(),
      nonce: inp.nonce.slice(),
      ad: inp.ad.slice(),
      sealed: new Uint8Array(sealed.length),
    };
    for (const pos of [this.first, this.last]) {
      const mutated = sealed.slice();
      mutated[pos] ^= 1;
      if (xha.commitOpen(profile, inp.key, inp.nonce, inp.ad, mutated) !== null) {
        throw new Error(`${this.name}: commitment flip at ${pos} did not fail`);
      }
    }
  }

  prepare(cls) {
    this.current.sealed.set(this.sealed);
    const pos = cls ? this.last : this.first;
    this.current.sealed[pos] ^= 1;
  }

  run() {
    const c = this.current;
    const out = xha.commitOpen(this.profile, c.key, c.nonce, c.ad, c.sealed);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class ScCommitFailWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `sc-commit-fail-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    const sealed = xha.scSeal(profile, inp.key, inp.ad, inp.msg, { nonce: inp.nonce });
    this.sealed = sealed;
    // The SC frame ends with a rate-sized commitment.
    this.first = sealed.length - 2 * p.cols;
    this.last = sealed.length - 1;
    this.current = {
      key: inp.key.slice(),
      ad: inp.ad.slice(),
      sealed: new Uint8Array(sealed.length),
    };
    for (const pos of [this.first, this.last]) {
      const mutated = sealed.slice();
      mutated[pos] ^= 1;
      if (xha.scOpen(profile, inp.key, inp.ad, mutated) !== null) {
        throw new Error(`${this.name}: SC commitment flip at ${pos} did not fail`);
      }
    }
  }

  prepare(cls) {
    this.current.sealed.set(this.sealed);
    const pos = cls ? this.last : this.first;
    this.current.sealed[pos] ^= 1;
  }

  run() {
    const c = this.current;
    const out = xha.scOpen(this.profile, c.key, c.ad, c.sealed);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class MalformedVersionWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `malformed-version-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    this.key = inp.key.slice();
    this.ad = inp.ad.slice();
    const len = 1 + 4 * p.cols + MESSAGE_LEN;
    const fixedFrame = fixedBytes(len, 23, 9);
    fixedFrame[0] = 0x00;
    const rng = new Rng(stringSeed(this.name));
    this.random = [];
    for (let i = 0; i < 64; i++) {
      const frame = bytesFromRng(rng, len);
      frame[0] = 0xff;
      this.random.push(frame);
    }
    this.fixedFrame = fixedFrame;
    this.frame = new Uint8Array(len);
    if (xha.scOpen(profile, this.key, this.ad, fixedFrame) !== null) {
      throw new Error(`${this.name}: invalid version byte did not fail`);
    }
    if (xha.scOpen(profile, this.key, this.ad, this.random[0]) !== null) {
      throw new Error(`${this.name}: random invalid version byte did not fail`);
    }
  }

  prepare(cls, rng) {
    const idx = rng.nextIndex(this.random.length);
    const fixedSrc = this.fixedFrame;
    const randomSrc = this.random[idx];
    this.frame.set(fixedSrc);
    this.frame.set(randomSrc);
    this.frame.set(cls ? randomSrc : fixedSrc);
  }

  run() {
    const out = xha.scOpen(this.profile, this.key, this.ad, this.frame);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class MalformedShortWorkload {
  constructor(profile = '256') {
    const p = profileInfo(profile);
    this.name = `malformed-short-${profile}`;
    this.profile = profile;
    this.cols = p.cols;
    this.rounds = p.rounds;
    const inp = fixedInput(p);
    this.key = inp.key.slice();
    this.ad = inp.ad.slice();
    // One byte below the minimum SC frame length: 1 + 4 * cols.
    const len = 4 * p.cols;
    this.fixedFrame = fixedBytes(len, 23, 9);
    const rng = new Rng(stringSeed(this.name));
    this.random = [];
    for (let i = 0; i < 64; i++) this.random.push(bytesFromRng(rng, len));
    this.frame = new Uint8Array(len);
    if (xha.scOpen(profile, this.key, this.ad, this.fixedFrame) !== null) {
      throw new Error(`${this.name}: short frame did not fail`);
    }
    if (xha.scOpen(profile, this.key, this.ad, this.random[0]) !== null) {
      throw new Error(`${this.name}: random short frame did not fail`);
    }
  }

  prepare(cls, rng) {
    const idx = rng.nextIndex(this.random.length);
    const fixedSrc = this.fixedFrame;
    const randomSrc = this.random[idx];
    this.frame.set(fixedSrc);
    this.frame.set(randomSrc);
    this.frame.set(cls ? randomSrc : fixedSrc);
  }

  run() {
    const out = xha.scOpen(this.profile, this.key, this.ad, this.frame);
    SINK[0] = (SINK[0] ^ (out === null ? 1 : 0)) | 0;
  }
}

class CtEqWorkload {
  constructor() {
    this.name = 'ct-eq';
    this.profile = null;
    this.cols = null;
    this.rounds = null;
    this.a = fixedBytes(TAG_LEN, 29, 7);
    this.tag = new Uint8Array(TAG_LEN);
  }

  prepare(cls) {
    // Both classes use the same source and destination buffers. Class 1 flips
    // one byte, so only the compared contents differ, not the addresses.
    this.tag.set(this.a);
    this.tag[0] = this.a[0] ^ (cls ? 1 : 0);
  }

  run() {
    let acc = 0;
    for (let i = 0; i < COMPARE_ITERS; i++) {
      // `| 0` converts the boolean without a class-dependent ternary branch in
      // the harness. The branch, if any, belongs inside the public API.
      acc ^= xha.ctEqual(this.a, this.tag) | 0;
    }
    SINK[0] = (SINK[0] ^ acc) | 0;
  }
}

// ---------------------------------------------------------------------------
// Measurement and output
// ---------------------------------------------------------------------------

function measure(workload, cfg, rng) {
  const total = cfg.warmup + cfg.samples;
  const zero = [];
  const one = [];
  for (let i = 0; i < total; i++) {
    const cls = rng.nextBool();
    workload.prepare(cls, rng);
    const start = process.hrtime.bigint();
    for (let b = 0; b < cfg.batch; b++) workload.run();
    const elapsed = Number(process.hrtime.bigint() - start) / cfg.batch;
    if (i >= cfg.warmup) {
      if (cls) one.push(elapsed);
      else zero.push(elapsed);
    }
  }
  return summarize(zero, one);
}

function cpuModel() {
  const cpus = os.cpus();
  return cpus && cpus.length > 0 && cpus[0].model ? cpus[0].model.trim() : 'unknown';
}

function jsonEscape(value) {
  return JSON.stringify(String(value)).slice(1, -1);
}

function padLeft(value, width) {
  return String(value).padStart(width, ' ');
}

function formatT(t) {
  if (Number.isFinite(t)) return t.toFixed(2);
  return t > 0 ? 'inf' : '-inf';
}

function printHuman(cfg, results) {
  console.log('XHA-24 JavaScript timing harness (dudect-style Welch t-test)');
  console.log(
    `samples=${cfg.samples} warmup=${cfg.warmup} batch=${cfg.batch} ` +
      `seed=0x${cfg.seed.toString(16).padStart(8, '0')} ` +
      `trim=${(TRIM_FRACTION * 100).toFixed(0)}% platform=${process.platform} ` +
      `arch=${process.arch} tier=${native.mode} profiles=${PROFILE_NAMES.join(',')}`,
  );
  console.log(`node=${process.version} cpu=${cpuModel()}`);
  if (cfg.label) console.log(`label=${cfg.label}`);
  console.log();
  console.log(
    `${'workload'.padEnd(22)} ${padLeft('n0', 7)} ${padLeft('n1', 7)} ` +
      `${padLeft('mean0_ns', 12)} ${padLeft('mean1_ns', 12)} ` +
      `${padLeft('diff', 9)} ${padLeft('t', 9)}  verdict`,
  );
  for (const { name, summary } of results) {
    console.log(
      `${name.padEnd(22)} ${padLeft(summary.n0, 7)} ${padLeft(summary.n1, 7)} ` +
        `${padLeft(summary.mean0.toFixed(1), 12)} ${padLeft(summary.mean1.toFixed(1), 12)} ` +
        `${padLeft(`${summary.diffPct.toFixed(2)}%`, 9)} ` +
        `${padLeft(formatT(summary.t), 9)}  ${summary.verdict}`,
    );
  }
  console.log();
  console.log('|t| >= 10: timing depends on the class; 4.5 <= |t| < 10: suspicious;');
  console.log('|t| < 4.5: no evidence at this sample size. Means are 1% trimmed.');
  console.log('Workload names encode the profile: 256, 256h, 512, 1024.');
  console.log('open-fail-* compares a tag flipped at the first versus the last tag byte;');
  console.log('*-fail-* and malformed-* reject both classes and return null. Public API');
  console.log('calls include JavaScript wrapper, dispatch and copy cost. This is not a');
  console.log('cache test or a constant-time proof; the WebAssembly and native tiers run');
  console.log('inside Node, so engine and JIT timing is included.');
}

function printJson(cfg, results) {
  const seed = `0x${cfg.seed.toString(16).padStart(8, '0')}`;
  console.log('{');
  console.log(`  "label": "${jsonEscape(cfg.label)}",`);
  console.log(`  "node": "${jsonEscape(process.version)}",`);
  console.log(`  "platform": "${jsonEscape(process.platform)}",`);
  console.log(`  "arch": "${jsonEscape(process.arch)}",`);
  console.log(`  "cpu": "${jsonEscape(cpuModel())}",`);
  console.log(`  "tier": "${jsonEscape(native.mode)}",`);
  console.log('  "profiles": [');
  PROFILE_NAMES.forEach((profile, i) => {
    const p = xha.PROFILES[profile];
    console.log(
      `    {"profile": "${profile}", "cols": ${p.cols}, "rounds": ${p.rounds}}` +
        `${i + 1 < PROFILE_NAMES.length ? ',' : ''}`,
    );
  });
  console.log('  ],');
  console.log(`  "samples": ${cfg.samples},`);
  console.log(`  "warmup": ${cfg.warmup},`);
  console.log(`  "batch": ${cfg.batch},`);
  console.log(`  "seed": "${seed}",`);
  console.log(`  "trim_fraction": ${TRIM_FRACTION},`);
  console.log('  "results": [');
  results.forEach(({ name, profile, cols, rounds, summary }, i) => {
    const t = Number.isFinite(summary.t) ? summary.t.toFixed(6) : 'null';
    const profileJson = profile === null ? 'null' : `"${jsonEscape(profile)}"`;
    const colsJson = cols === null ? 'null' : String(cols);
    const roundsJson = rounds === null ? 'null' : String(rounds);
    console.log('    {');
    console.log(`      "name": "${jsonEscape(name)}",`);
    console.log(`      "profile": ${profileJson},`);
    console.log(`      "cols": ${colsJson},`);
    console.log(`      "rounds": ${roundsJson},`);
    console.log(`      "n0": ${summary.n0},`);
    console.log(`      "n1": ${summary.n1},`);
    console.log(`      "mean0_ns": ${summary.mean0.toFixed(3)},`);
    console.log(`      "mean1_ns": ${summary.mean1.toFixed(3)},`);
    console.log(`      "sd0_ns": ${summary.sd0.toFixed(3)},`);
    console.log(`      "sd1_ns": ${summary.sd1.toFixed(3)},`);
    console.log(`      "diff_pct": ${summary.diffPct.toFixed(6)},`);
    console.log(`      "t": ${t},`);
    console.log(`      "verdict": "${summary.verdict}"`);
    console.log(`    }${i + 1 < results.length ? ',' : ''}`);
  });
  console.log('  ]');
  console.log('}');
}

function main() {
  let cfg;
  try {
    cfg = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`error: ${error.message}`);
    console.error();
    console.error(usage());
    process.exit(2);
  }

  const wants = (name) => cfg.only.length === 0 || cfg.only.some((needle) => name.includes(needle));
  const specs = [
    ['control-constant', () => new ControlConstant()],
    ['control-leaky', () => new ControlLeaky()],
    ['permute-keyed', () => new PermuteKeyedWorkload('256')],
    ...WIDE_PROFILE_NAMES.map((profile) => [
      `permute-keyed-${profile}`,
      () => new PermuteKeyedWorkload(profile),
    ]),
    ...PROFILE_NAMES.flatMap((profile) => [
      [`seal-${profile}`, () => new ModeWorkload('seal', profile)],
      [`open-${profile}`, () => new ModeWorkload('open', profile)],
    ]),
    ...PROFILE_NAMES.map((profile) => [
      `open-fail-${profile}`,
      () => new OpenFailWorkload(profile),
    ]),
    ...PROFILE_NAMES.flatMap((profile) => [
      [`siv-seal-${profile}`, () => new ModeWorkload('siv-seal', profile)],
      [`siv-open-${profile}`, () => new ModeWorkload('siv-open', profile)],
      [`commit-seal-${profile}`, () => new ModeWorkload('commit-seal', profile)],
      [`commit-open-${profile}`, () => new ModeWorkload('commit-open', profile)],
      [`sc-seal-${profile}`, () => new ModeWorkload('sc-seal', profile)],
      [`sc-open-${profile}`, () => new ModeWorkload('sc-open', profile)],
    ]),
    ['siv-fail-256', () => new SivFailWorkload('256')],
    ['commit-fail-256', () => new CommitFailWorkload('256')],
    ['sc-commit-fail-256', () => new ScCommitFailWorkload('256')],
    ['malformed-version-256', () => new MalformedVersionWorkload('256')],
    ['malformed-version-1024', () => new MalformedVersionWorkload('1024')],
    ['malformed-short-256', () => new MalformedShortWorkload('256')],
    ['malformed-short-1024', () => new MalformedShortWorkload('1024')],
    ['ct-eq', () => new CtEqWorkload()],
  ];
  const workloads = specs
    .filter(([name]) => wants(name))
    .map(([, make]) => make());

  if (workloads.length === 0) {
    console.error(`error: no workload matches --only ${JSON.stringify(cfg.only)}`);
    process.exit(2);
  }

  const rng = new Rng(cfg.seed);
  const results = [];
  for (const workload of workloads) {
    results.push({
      name: workload.name,
      profile: workload.profile === undefined ? null : workload.profile,
      cols: workload.cols === undefined ? null : workload.cols,
      rounds: workload.rounds === undefined ? null : workload.rounds,
      summary: measure(workload, cfg, rng),
    });
  }

  if (cfg.json) printJson(cfg, results);
  else printHuman(cfg, results);

  if (cfg.selfTest) {
    let failed = false;
    const leaky = results.find((entry) => entry.name === 'control-leaky');
    const constant = results.find((entry) => entry.name === 'control-constant');
    if (leaky && Math.abs(leaky.summary.t) >= 10) {
      console.error(`timing self-test: synthetic leak detected (|t| = ${Math.abs(leaky.summary.t).toFixed(1)})`);
    } else if (leaky) {
      console.error(
        `timing self-test FAILED: synthetic leak not detected (|t| = ${Math.abs(leaky.summary.t).toFixed(2)}); ` +
          'run on a quieter machine or with more samples',
      );
      failed = true;
    } else {
      console.error('timing self-test FAILED: control-leaky did not run');
      failed = true;
    }
    if (constant && Math.abs(constant.summary.t) >= 10) {
      console.error(
        `timing self-test FAILED: negative control reported a leak (|t| = ${Math.abs(constant.summary.t).toFixed(1)}); ` +
          'the harness or machine is biased',
      );
      failed = true;
    } else if (constant) {
      console.error(`timing self-test: negative control clean (|t| = ${Math.abs(constant.summary.t).toFixed(2)})`);
    } else {
      console.error('timing self-test FAILED: control-constant did not run');
      failed = true;
    }
    if (failed) process.exit(1);
    console.error('timing self-test passed');
  }
}

main();
