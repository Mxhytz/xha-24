'use strict';

/**
 * Build the optional N-API accelerator and place it where `src/native.js`
 * looks for it.
 *
 * Run: npm run native:build
 *
 * The build is platform-specific: it compiles `native/` against the local
 * Rust toolchain and copies the resulting cdylib to `native/xha24_native.node`.
 * On Windows `native/build.rs` locates an N-API import library; set
 * `XHA24_NODE_LIB` to override the search if needed.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const NATIVE_DIR = path.join(ROOT, 'native');
const MANIFEST = path.join(NATIVE_DIR, 'Cargo.toml');
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? path.resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : path.join(NATIVE_DIR, 'target');
const RELEASE_DIR = path.join(TARGET_DIR, 'release');

function libraryName() {
  if (process.platform === 'win32') return 'xha24_native.dll';
  if (process.platform === 'darwin') return 'libxha24_native.dylib';
  return 'libxha24_native.so';
}

const library = path.join(RELEASE_DIR, libraryName());
const destination = path.join(NATIVE_DIR, 'xha24_native.node');
const cargo = process.env.CARGO || 'cargo';

const result = spawnSync(cargo, ['build', '--release', '--manifest-path', MANIFEST], {
  cwd: ROOT,
  stdio: 'inherit',
});

if (result.error) {
  console.error(`native:build could not run ${cargo}: ${result.error.message}`);
  process.exit(1);
}
if (result.status !== 0) {
  process.exit(result.status === null ? 1 : result.status);
}
if (!fs.existsSync(library)) {
  console.error(`native:build succeeded but ${library} is missing`);
  process.exit(1);
}

fs.mkdirSync(path.dirname(destination), { recursive: true });
fs.copyFileSync(library, destination);
const bytes = fs.statSync(destination).size;
console.log(`native:build copied ${path.relative(ROOT, destination)} (${bytes} bytes)`);
