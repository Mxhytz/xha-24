'use strict';

/**
 * Compare XHA-24 against the primitives it is usually measured against.
 *
 * This is a throughput comparison on one machine, not a security comparison.
 * The built-ins use Node's OpenSSL bindings, so AES-GCM and ChaCha20-Poly1305
 * get hardware or highly optimised code. The XHA-24 JavaScript rows use the
 * optional native N-API addon when it is loaded, label `(JS+native)`; else the
 * optional WebAssembly module, label `(JS+wasm)`; else pure JavaScript, label
 * `(JS pure)`. The labels are detected from the loader, not assumed.
 *
 * Protocol: 3 warmup calls and `--runs` timed samples per case (default 3) of
 * `seconds` each; the median is reported. The Rust row is read from
 * `cargo run --bin xha24-bench -- --json` with the same run count and message
 * sizes. Host load depresses throughput; record numbers from an idle machine.
 *
 * Run: node scripts/compare-bench.js [seconds] [--runs N] [--markdown]
 */

const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const xha = require('../src');
const native = require('../src/native');

function parseArgs(argv) {
  let seconds = 0.4;
  let runs = 3;
  let markdown = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--markdown') {
      markdown = true;
    } else if (arg === '--runs') {
      runs = Number(argv[++i]);
    } else if (/^\d*\.?\d+$/.test(arg)) {
      seconds = Number(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error('seconds must be positive');
  if (!Number.isInteger(runs) || runs < 1) throw new Error('--runs must be a positive integer');
  return { seconds, runs, markdown };
}

const { seconds, runs: RUNS, markdown } = parseArgs(process.argv.slice(2));
const MiB = 1024 * 1024;
const msg = Buffer.alloc(MiB, 0x5a);
// Keyed XHA-24 rows use a 64 KiB message so the comparison stays quick on the
// pure-JS fallback. The reported number is still MiB/s.
const KEYED_KIB = 64;
const keyedMsg = Buffer.alloc(KEYED_KIB * 1024, 0x5a);
const ad = Buffer.alloc(64, 0xa5);

const MODE_INFO = {
  native: {
    tag: 'JS+native',
    label: 'JS+native (optional N-API AES-NI addon)',
  },
  wasm: {
    tag: 'JS+wasm',
    label: 'JS+wasm (optional WebAssembly software tier)',
  },
  pure: {
    tag: 'JS pure',
    label: 'JS pure (no accelerator)',
  },
};
const modeTag = MODE_INFO[native.mode].tag;
const modeLabel = MODE_INFO[native.mode].label;

function bench(bytesPerOp, fn) {
  for (let i = 0; i < 3; i++) fn();
  const samples = [];
  for (let run = 0; run < RUNS; run++) {
    const deadline = process.hrtime.bigint() + BigInt(Math.floor(seconds * 1e9));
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
  const mid = sorted.length >> 1;
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return { median, best: sorted[sorted.length - 1], samples };
}

function hasHash(name) {
  return crypto.getHashes().includes(name);
}

function hasCipher(name) {
  return crypto.getCiphers().includes(name);
}

function hashBench(name) {
  if (!hasHash(name)) return null;
  return bench(msg.length, () => crypto.createHash(name).update(msg).digest()).median;
}

function aeadBench(name, keyLen, ivLen) {
  if (!hasCipher(name)) return null;
  const key = Buffer.alloc(keyLen, 0x11);
  const iv = Buffer.alloc(ivLen, 0x22);
  return bench(msg.length, () => {
    const c = crypto.createCipheriv(name, key, iv);
    c.setAAD(ad);
    c.update(msg);
    c.final();
    c.getAuthTag();
  }).median;
}

function rustRows() {
  const candidates = [];
  if (process.env.USERPROFILE) {
    candidates.push(path.join(process.env.USERPROFILE, '.cargo', 'bin', 'cargo.exe'));
  }
  candidates.push('cargo');

  for (const cargo of candidates) {
    const res = spawnSync(
      cargo,
      [
        'run',
        '--release',
        '--manifest-path',
        'rust/Cargo.toml',
        '--bin',
        'xha24-bench',
        '--',
        String(seconds),
        '--runs',
        String(RUNS),
        '--keyed-kib',
        String(KEYED_KIB),
        '--json',
      ],
      { encoding: 'utf8', cwd: path.join(__dirname, '..'), timeout: 600000 },
    );
    if (res.status !== 0 || !res.stdout) continue;
    try {
      const parsed = JSON.parse(res.stdout);
      return parsed.flatMap((r) => [
        {
          label: `${xha.PROFILES[r.profile]?.name ?? `XHA-24/${r.profile}`} hash (Rust)`,
          mbps: r.hash,
          group: 'xha-rust',
        },
        {
          label: `${xha.PROFILES[r.profile]?.name ?? `XHA-24/${r.profile}`} seal (Rust, keyed, ${KEYED_KIB} KiB)`,
          mbps: r.seal,
          group: 'xha-rust',
        },
      ]);
    } catch {
      // Try the next cargo location.
    }
  }
  return null;
}

const rows = [
  { label: 'SHA-256', mbps: hashBench('sha256'), group: 'builtin' },
  { label: 'SHA3-256', mbps: hashBench('sha3-256'), group: 'builtin' },
  { label: 'SHA3-512', mbps: hashBench('sha3-512'), group: 'builtin' },
  {
    label: 'AES-256-GCM',
    mbps: aeadBench('aes-256-gcm', 32, 12),
    group: 'builtin',
  },
  {
    label: 'ChaCha20-Poly1305',
    mbps: aeadBench('chacha20-poly1305', 32, 12),
    group: 'builtin',
  },
];

for (const profile of Object.keys(xha.PROFILES)) {
  const p = xha.PROFILES[profile];
  const key = new Uint8Array(p.keyBytes).fill(0x11);
  const nonce = new Uint8Array(p.nonceBytes).fill(0x22);
  const u8 = new Uint8Array(msg);
  const k8 = new Uint8Array(keyedMsg);
  const ad8 = new Uint8Array(ad);
  const hashStats = bench(msg.length, () => xha.hash(profile, u8));
  const sealStats = bench(keyedMsg.length, () => xha.seal(profile, key, nonce, ad8, k8));
  rows.push({
    label: `${p.name} hash (${modeTag})`,
    mbps: hashStats.median,
    group: 'xha-js',
  });
  rows.push({
    label: `${p.name} seal (${modeTag}, ${KEYED_KIB} KiB)`,
    mbps: sealStats.median,
    group: 'xha-js',
  });
}

const rust = rustRows();
if (rust) rows.push(...rust);

const valid = rows.filter((r) => Number.isFinite(r.mbps) && r.mbps > 0);
const fastest = Math.max(...valid.map((r) => r.mbps));
const aes = rows.find((r) => r.label === 'AES-256-GCM' && Number.isFinite(r.mbps));
const reference = aes ? aes.mbps : fastest;

function format(mbps) {
  return `${mbps.toFixed(1)} MiB/s`;
}

function ratio(mbps) {
  const r = mbps / reference;
  if (r >= 1) return `${r.toFixed(2)}x`;
  const inv = 1 / r;
  return inv >= 10 ? `1/${inv.toFixed(0)}x` : `1/${inv.toFixed(2)}x`;
}

if (markdown) {
  console.log('| Primitive | Throughput | vs AES-256-GCM |');
  console.log('|---|---:|---:|');
  for (const r of rows) {
    if (!Number.isFinite(r.mbps)) {
      console.log(`| ${r.label} | not available | n/a |`);
    } else {
      console.log(`| ${r.label} | ${format(r.mbps)} | ${ratio(r.mbps)} |`);
    }
  }
} else {
  console.log(
    `Throughput: hash on a 1 MiB message, keyed XHA-24 on ${KEYED_KIB} KiB ` +
      `(median of ${RUNS} x ${seconds}s per case, Node ${process.version})`,
  );
  console.log(`XHA-24 JS mode: ${modeLabel}`);
  console.log('');
  console.log('  primitive                          throughput       vs AES-256-GCM');
  for (const r of rows) {
    const t = Number.isFinite(r.mbps) ? format(r.mbps).padStart(12) : 'not available'.padStart(12);
    const v = Number.isFinite(r.mbps) ? ratio(r.mbps).padStart(16) : 'n/a'.padStart(16);
    console.log(`  ${r.label.padEnd(34)} ${t} ${v}`);
  }
  if (!rust) {
    console.log('');
    console.log('  Rust rows skipped: cargo not found or the build failed.');
  }
  console.log('');
  console.log(`  Built-ins use Node/OpenSSL. XHA-24 JS rows use ${modeTag}.`);
  console.log('  XHA-24 timing is a median of repeated samples; host load depresses throughput.');
  console.log('  Record measurements from an idle machine. This is a speed comparison, not a security comparison.');
}
