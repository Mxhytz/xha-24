'use strict';

/**
 * Build and verify the deterministic, self-contained specification bundle.
 *
 * The bundle is a single JSON document containing the frozen specification
 * text, the parsed primary vectors (tests/kat.json) and the rendered Rust
 * vector transcript (rust/tests/vectors.txt), plus the candidate identifier and
 * the SHA-256 manifest it was built from.
 *
 * It is non-normative and has no timestamp, absolute path, host name or other
 * environment-dependent field. Two builds from the same working tree are
 * byte-identical.
 *
 * Usage:
 *   node scripts/spec-bundle.js [--out PATH] [--check] [--stdout]
 *
 * With no options it writes analysis/spec-bundle-<candidate>.json. With
 * --check it compares the frozen artifact on disk with a fresh build and exits
 * nonzero on any difference. It is a packaging and drift check, not a
 * standard, a security review or a constant-time test.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { EXPECTED_FROZEN, checkManifest } = require('./conformance');

const ROOT = path.resolve(__dirname, '..');
const FORMAT = 'xha-24-spec-bundle/1';
const ROLES = Object.freeze({
  'docs/03-spec-draft.md': 'specification',
  'tests/kat.json': 'primary vectors and round-constant blocks',
  'rust/tests/vectors.txt': 'second-implementation vector transcript',
});
const PACKAGE_FILE = 'package.json';

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function readFrozenFiles(root) {
  const manifest = checkManifest(root);
  if (manifest.errors.length > 0) {
    throw new Error(`cannot build bundle: ${manifest.errors.join('; ')}`);
  }
  const entries = [];
  for (const file of EXPECTED_FROZEN) {
    const absolute = path.join(root, file);
    const bytes = fs.readFileSync(absolute);
    const hash = sha256(bytes);
    const pinned = manifest.manifest[file];
    if (hash !== pinned) {
      throw new Error(
        `cannot build bundle: ${file} hashes to ${hash}, but docs/18 pins ${pinned}`,
      );
    }
    entries.push({ file, sha256: hash, bytes: bytes.length, role: ROLES[file] });
  }
  return { candidate: manifest.candidate, entries };
}

function buildBundle(root = ROOT) {
  const { candidate, entries } = readFrozenFiles(root);
  if (!candidate) throw new Error('cannot build bundle: no candidate identifier found');

  const pkgPath = path.join(root, PACKAGE_FILE);
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const specPath = path.join(root, 'docs/03-spec-draft.md');
  const katPath = path.join(root, 'tests/kat.json');
  const rustPath = path.join(root, 'rust/tests/vectors.txt');

  const specBytes = fs.readFileSync(specPath);
  const katBytes = fs.readFileSync(katPath);
  const rustBytes = fs.readFileSync(rustPath);

  return {
    format: FORMAT,
    candidate,
    status: 'candidate, non-normative, unreviewed',
    warning: 'experimental, unreviewed, do not protect real data with this',
    package: {
      name: typeof pkg.name === 'string' ? pkg.name : null,
      version: typeof pkg.version === 'string' ? pkg.version : null,
    },
    manifest: entries,
    specification: {
      path: 'docs/03-spec-draft.md',
      encoding: 'utf8',
      text: specBytes.toString('utf8'),
    },
    vectors: {
      kat: {
        path: 'tests/kat.json',
        encoding: 'json',
        json: JSON.parse(katBytes.toString('utf8')),
      },
      rustVectors: {
        path: 'rust/tests/vectors.txt',
        encoding: 'utf8',
        text: rustBytes.toString('utf8'),
      },
    },
  };
}

function serializeBundle(bundle) {
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

function defaultOutputPath(bundle, root = ROOT) {
  return path.join(root, 'analysis', `spec-bundle-${bundle.candidate}.json`);
}

function checkBundleFile(root = ROOT, target = null) {
  const bundle = buildBundle(root);
  const serialized = serializeBundle(bundle);
  const file = target ? path.resolve(target) : defaultOutputPath(bundle, root);
  if (!fs.existsSync(file)) {
    return {
      ok: false,
      file,
      bundle,
      expectedSha256: sha256(serialized),
      actualSha256: null,
      error: 'bundle artifact is missing',
    };
  }
  const actual = fs.readFileSync(file);
  const actualSha256 = sha256(actual);
  const expectedSha256 = sha256(serialized);
  if (actual.equals(Buffer.from(serialized, 'utf8'))) {
    return { ok: true, file, bundle, expectedSha256, actualSha256, error: null };
  }
  const sizeNote =
    actual.length === Buffer.byteLength(serialized, 'utf8')
      ? 'same length, different bytes'
      : `expected ${Buffer.byteLength(serialized, 'utf8')} bytes, found ${actual.length}`;
  return {
    ok: false,
    file,
    bundle,
    expectedSha256,
    actualSha256,
    error: `bundle differs from a fresh build (${sizeNote})`,
  };
}

function usage() {
  return `XHA-24 deterministic specification bundle

Usage: node scripts/spec-bundle.js [options]

  --out PATH   write the bundle to PATH (default analysis/spec-bundle-<candidate>.json)
  --check      compare the existing artifact with a fresh build; do not write
  --stdout     print the bundle JSON to stdout
  -h, --help   show this help

The bundle is non-normative and deterministic: it contains the pinned
specification and both vector files with no timestamp or host-specific field.
It is a packaging and drift check, not a standard or a security review.`;
}

function parseArgs(argv) {
  const cfg = { out: null, check: false, stdout: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      console.log(usage());
      process.exit(0);
    } else if (arg === '--out') {
      if (i + 1 >= argv.length) throw new Error('--out needs a path');
      cfg.out = argv[++i];
    } else if (arg === '--check') {
      cfg.check = true;
    } else if (arg === '--stdout') {
      cfg.stdout = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return cfg;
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

  let bundle;
  let serialized;
  try {
    bundle = buildBundle(ROOT);
    serialized = serializeBundle(bundle);
  } catch (error) {
    console.error(`spec bundle failed: ${error.message}`);
    process.exit(1);
  }

  if (cfg.check) {
    const target = cfg.out ? path.resolve(cfg.out) : defaultOutputPath(bundle, ROOT);
    const result = checkBundleFile(ROOT, target);
    if (result.ok) {
      console.log(
        `spec bundle check passed: ${path.relative(ROOT, result.file)} ` +
          `matches ${bundle.candidate} (sha256 ${result.expectedSha256})`,
      );
      return;
    }
    console.error(`spec bundle check failed: ${path.relative(ROOT, result.file)}: ${result.error}`);
    if (result.actualSha256) {
      console.error(`  expected sha256 ${result.expectedSha256}`);
      console.error(`  actual   sha256 ${result.actualSha256}`);
    }
    process.exit(1);
  }

  if (cfg.out || !cfg.stdout) {
    const target = cfg.out ? path.resolve(cfg.out) : defaultOutputPath(bundle, ROOT);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, serialized, 'utf8');
    console.log(
      `wrote ${path.relative(ROOT, target)} (${Buffer.byteLength(serialized, 'utf8')} bytes, ` +
        `sha256 ${sha256(serialized)})`,
    );
  }

  if (cfg.stdout) process.stdout.write(serialized);
}

module.exports = {
  FORMAT,
  ROLES,
  buildBundle,
  serializeBundle,
  defaultOutputPath,
  checkBundleFile,
};

if (require.main === module) main();
