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
 * Workloads, all on the `/256` profile (cols = 32, 24 rounds):
 *   - `control-constant`: fixed arithmetic loop, both classes.
 *   - `control-leaky`: twice the arithmetic loop for class 1.
 *   - `permute-keyed`: `api.permuteCT` on a fixed or random 128-byte state.
 *   - `seal-256`: `api.seal` on a fixed or random key, nonce, AD and 64-byte
 *     message, including wrapper, dispatch, copying and output allocation.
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

const COLS = 32;
const ROUNDS = 24;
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

Workloads: control-constant, control-leaky, permute-keyed, seal-256, ct-eq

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

class PermuteKeyedWorkload {
  constructor() {
    this.name = 'permute-keyed';
    this.fixed = fixedBytes(4 * COLS, 37, 11);
    const rng = new Rng(0xc0ffee12);
    this.random = [];
    for (let i = 0; i < 64; i++) this.random.push(bytesFromRng(rng, 4 * COLS));
    this.work = new Uint8Array(4 * COLS);
  }

  prepare(cls, rng) {
    // Touch both pools for both classes so the class changes the bytes in the
    // common working buffer, not which source address is read.
    const idx = rng.nextIndex(this.random.length);
    const randomSrc = this.random[idx];
    const fixedSrc = this.fixed;
    const src = cls ? randomSrc : fixedSrc;
    this.work.set(src);
  }

  run() {
    xha.permuteCT(this.work, COLS, ROUNDS);
    let acc = 0;
    const w = this.work;
    for (let i = 0; i < w.length; i++) acc ^= w[i];
    SINK[0] = (SINK[0] ^ acc) | 0;
  }
}

function sealInputsFromRng(rng) {
  return {
    key: bytesFromRng(rng, COLS),
    nonce: bytesFromRng(rng, COLS),
    ad: bytesFromRng(rng, AD_LEN),
    msg: bytesFromRng(rng, MESSAGE_LEN),
  };
}

class SealWorkload {
  constructor() {
    this.name = 'seal-256';
    this.fixed = {
      key: fixedBytes(COLS, 29, 7),
      nonce: fixedBytes(COLS, 31, 13),
      ad: fixedBytes(AD_LEN, 17, 3),
      msg: fixedBytes(MESSAGE_LEN, 19, 5),
    };
    const rng = new Rng(0x5ea1c0de);
    this.random = [];
    for (let i = 0; i < 64; i++) this.random.push(sealInputsFromRng(rng));
    // Copy every input into one set of buffers so that the two classes use the
    // same addresses. Selecting preallocated objects directly would confound
    // the class with heap layout, which matters at native-tier speed.
    this.current = {
      key: new Uint8Array(COLS),
      nonce: new Uint8Array(COLS),
      ad: new Uint8Array(AD_LEN),
      msg: new Uint8Array(MESSAGE_LEN),
    };
  }

  prepare(cls, rng) {
    // Touch both pools for both classes. The class then changes the bytes
    // copied into the common working buffers, not which pool is read, so a
    // pending source load cannot be mistaken for a data-dependent cost.
    const idx = rng.nextIndex(this.random.length);
    const randomSrc = this.random[idx];
    const fixedSrc = this.fixed;
    const src = cls ? randomSrc : fixedSrc;
    this.current.key.set(src.key);
    this.current.nonce.set(src.nonce);
    this.current.ad.set(src.ad);
    this.current.msg.set(src.msg);
  }

  run() {
    const inp = this.current;
    const out = xha.seal('256', inp.key, inp.nonce, inp.ad, inp.msg);
    let acc = 0;
    for (let i = 0; i < out.length; i++) acc ^= out[i];
    SINK[0] = (SINK[0] ^ acc) | 0;
  }
}

class CtEqWorkload {
  constructor() {
    this.name = 'ct-eq';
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
      `arch=${process.arch} tier=${native.mode}`,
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
  console.log('All workloads use the /256 profile (cols 32, 24 rounds). The public');
  console.log('API calls include JavaScript wrapper, dispatch and copy cost. This');
  console.log('is not a cache test or a constant-time proof; the WebAssembly and');
  console.log('native tiers run inside Node, so engine and JIT timing is included.');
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
  console.log('  "profile": "256",');
  console.log(`  "cols": ${COLS},`);
  console.log(`  "rounds": ${ROUNDS},`);
  console.log(`  "samples": ${cfg.samples},`);
  console.log(`  "warmup": ${cfg.warmup},`);
  console.log(`  "batch": ${cfg.batch},`);
  console.log(`  "seed": "${seed}",`);
  console.log(`  "trim_fraction": ${TRIM_FRACTION},`);
  console.log('  "results": [');
  results.forEach(({ name, summary }, i) => {
    const t = Number.isFinite(summary.t) ? summary.t.toFixed(6) : 'null';
    console.log('    {');
    console.log(`      "name": "${jsonEscape(name)}",`);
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
  const workloads = [
    new ControlConstant(),
    new ControlLeaky(),
    new PermuteKeyedWorkload(),
    new SealWorkload(),
    new CtEqWorkload(),
  ].filter((workload) => wants(workload.name));

  if (workloads.length === 0) {
    console.error(`error: no workload matches --only ${JSON.stringify(cfg.only)}`);
    process.exit(2);
  }

  const rng = new Rng(cfg.seed);
  const results = [];
  for (const workload of workloads) {
    results.push({ name: workload.name, summary: measure(workload, cfg, rng) });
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
