'use strict';

/**
 * Build the optional WebAssembly accelerator and place it where `src/wasm.js`
 * looks for it.
 *
 * Run: npm run wasm:build
 *
 * Requires the `wasm32-unknown-unknown` Rust target and compiles `wasm/`
 * against the same Rust core as the N-API addon. The output is a single
 * portable `.wasm` module copied to `wasm/xha24_wasm.wasm`.
 *
 * The module requires WebAssembly SIMD128. The repository `.cargo/config.toml`
 * sets `target-feature=+simd128` for the wasm target; an external `RUSTFLAGS`
 * overrides Cargo config, so include `-C target-feature=+simd128` if you set
 * one. Engines without SIMD128 reject the module and the loader falls back to
 * pure JavaScript.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const WASM_DIR = path.join(ROOT, 'wasm');
const MANIFEST = path.join(WASM_DIR, 'Cargo.toml');
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? path.resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : path.join(WASM_DIR, 'target');
const TARGET = 'wasm32-unknown-unknown';
const RELEASE_DIR = path.join(TARGET_DIR, TARGET, 'release');
const artifact = path.join(RELEASE_DIR, 'xha24_wasm.wasm');
const destination = path.join(WASM_DIR, 'xha24_wasm.wasm');
const cargo = process.env.CARGO || 'cargo';

const result = spawnSync(
  cargo,
  [
    'build',
    '--release',
    '--target',
    TARGET,
    '--manifest-path',
    MANIFEST,
  ],
  { cwd: ROOT, stdio: 'inherit' },
);

if (result.error) {
  console.error(`wasm:build could not run ${cargo}: ${result.error.message}`);
  process.exit(1);
}
if (result.status !== 0) {
  process.exit(result.status === null ? 1 : result.status);
}
if (!fs.existsSync(artifact)) {
  console.error(`wasm:build succeeded but ${artifact} is missing`);
  process.exit(1);
}

fs.mkdirSync(path.dirname(destination), { recursive: true });
fs.copyFileSync(artifact, destination);
const bytes = fs.statSync(destination).size;
console.log(`wasm:build copied ${path.relative(ROOT, destination)} (${bytes} bytes)`);
