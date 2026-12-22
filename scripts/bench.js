'use strict';

/**
 * Throughput benchmark for the JavaScript implementation.
 *
 * The pure-JavaScript code is the reference and stays usable without any
 * accelerator build. When `native/xha24_native.node` is available (and the CPU
 * has AES-NI), whole-message operations dispatch to the optional N-API addon.
 * When the N-API addon is unavailable or disabled, a matching
 * `wasm/xha24_wasm.wasm` module (built from the same Rust core, software paths)
 * can serve the same operations; otherwise the pure-JS fallback runs. These
 * numbers document the implementation, not the design's potential: the pure-JS
 * fallback runs at a few MiB/s and a bitsliced or AES-NI implementation is a
 * different measurement.
 *
 * Protocol: `--kib` message (default 1 MiB), 3 warmup calls, then `--runs`
 * timed samples per case (default 3) of `seconds` each. The median is reported
 * and the best sample is kept in the JSON. Shared-host load only lowers
 * throughput, so take recorded numbers from an idle machine and never treat
 * timing as security evidence. Use a smaller message such as `--kib 64` for the
 * pure-JS fallback, whose keyed modes are several orders of magnitude slower.
 *
 * Run: node scripts/bench.js [secondsPerCase] [--runs N] [--kib N] [--json]
 */

const os = require('node:os');
const xha = require('../src');
const native = require('../src/native');

function parseArgs(argv) {
  let seconds = 0.5;
  let runs = 3;
  let kib = 1024;
  let json = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') {
      json = true;
    } else if (arg === '--runs') {
      runs = Number(argv[++i]);
    } else if (arg === '--kib') {
      kib = Number(argv[++i]);
    } else if (/^\d*\.?\d+$/.test(arg)) {
      seconds = Number(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error('seconds must be positive');
  if (!Number.isInteger(runs) || runs < 1) throw new Error('--runs must be a positive integer');
  if (!Number.isInteger(kib) || kib < 1) throw new Error('--kib must be a positive integer');
  return { seconds, runs, kib, json };
}

const { seconds: SECONDS, runs: RUNS, kib: MESSAGE_KIB, json: JSON_OUT } = parseArgs(process.argv.slice(2));

const MiB = 1024 * 1024;
const MESSAGE_BYTES = MESSAGE_KIB * 1024;
const SIZE_LABEL = MESSAGE_KIB % 1024 === 0 ? `${MESSAGE_KIB / 1024} MiB` : `${MESSAGE_KIB} KiB`;
const MODE_INFO = {
  native: {
    mode: 'js+native',
    label: 'JS + native addon (AES-NI Rust core)',
  },
  wasm: {
    mode: 'js+wasm',
    label: 'JS + WebAssembly module (software Rust core)',
  },
  pure: {
    mode: 'js-pure',
    label: 'JS pure fallback (no accelerator)',
  },
};
const mode = MODE_INFO[native.mode].mode;
const modeLabel = MODE_INFO[native.mode].label;

function prng(seed, n) {
  let x = seed >>> 0;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

function median(sorted) {
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function bench(bytesPerOp, fn) {
  for (let i = 0; i < 3; i++) fn();
  const samples = [];
  for (let run = 0; run < RUNS; run++) {
    const deadline = process.hrtime.bigint() + BigInt(Math.floor(SECONDS * 1e9));
    let ops = 0;
    const start = process.hrtime.bigint();
    while (process.hrtime.bigint() < deadline) {
      fn();
      ops++;
    }
    const elapsed = Number(process.hrtime.bigint() - start) / 1e9;
    samples.push((ops * bytesPerOp) / elapsed / MiB);
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return { median: median(sorted), best: sorted[sorted.length - 1], samples };
}

const jsonRows = [];

for (const profile of Object.keys(xha.PROFILES)) {
  const p = xha.PROFILES[profile];
  const key = prng(1, p.keyBytes);
  const nonce = prng(2, p.nonceBytes);
  const ad = prng(3, 64);
  const msg = prng(4, MESSAGE_BYTES);
  const sealed = xha.seal(profile, key, nonce, ad, msg);

  const cases = [
    ['hash', `hash (${SIZE_LABEL})`, msg.length, () => xha.hash(profile, msg)],
    ['seal', `seal (${SIZE_LABEL})`, msg.length, () => xha.seal(profile, key, nonce, ad, msg)],
    ['open', `open (${SIZE_LABEL})`, msg.length, () => xha.open(profile, key, nonce, ad, sealed)],
    ['sivSeal', `sivSeal (${SIZE_LABEL})`, msg.length, () => xha.sivSeal(profile, key, nonce, ad, msg)],
  ];

  if (!JSON_OUT) {
    console.log(`\nXHA-24/${profile}  state=${p.stateBits} bits  rate=${p.rateBits} bits`);
  }
  for (const [name, label, bytesPerOp, fn] of cases) {
    const stats = bench(bytesPerOp, fn);
    jsonRows.push({
      profile,
      cols: p.cols,
      rounds: p.rounds,
      case: name,
      label,
      message_bytes: bytesPerOp,
      median_mibps: Number(stats.median.toFixed(3)),
      best_mibps: Number(stats.best.toFixed(3)),
      samples_mibps: stats.samples.map((v) => Number(v.toFixed(3))),
    });
    if (!JSON_OUT) {
      const nsPerByte = stats.median > 0 ? 953.674 / stats.median : Infinity;
      console.log(
        `  ${label.padEnd(18)} median ${stats.median.toFixed(2).padStart(9)} MiB/s   ` +
          `best ${stats.best.toFixed(2).padStart(9)} MiB/s   ${nsPerByte.toFixed(2).padStart(7)} ns/byte`,
      );
    }
  }
}

if (JSON_OUT) {
  const cpus = os.cpus();
  const output = {
    mode,
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    cpu: cpus.length > 0 ? cpus[0].model : 'unknown',
    message_kib: MESSAGE_KIB,
    seconds_per_sample: SECONDS,
    runs: RUNS,
    protocol: '3 warmups per case, timed samples of seconds_per_sample; median and best reported',
    results: jsonRows,
  };
  process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
} else {
  const cpu = os.cpus()[0]?.model ?? 'unknown CPU';
  console.log('');
  console.log(`mode: ${modeLabel}`);
  console.log(`node ${process.version} ${process.platform}-${process.arch}; ${cpu}`);
  console.log(
    `protocol: ${SIZE_LABEL} message, 3 warmups, ${RUNS} sample(s) of ${SECONDS}s per case; median shown (best in JSON)`,
  );
  console.log('note: host load depresses throughput; record artifacts from an idle machine, and timing is not security evidence.');
}
