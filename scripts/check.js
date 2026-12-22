'use strict';

/**
 * Repository hygiene checks.
 *
 *   node scripts/check.js
 *
 * Fails on:
 *   - em dashes in source, documentation or data files;
 *   - a markdown link that points at a missing local file;
 *   - a document number that has no matching file;
 *   - a missing generated artifact.
 *
 * These are the checks that a reviewer would otherwise do by hand and that
 * break silently when a file is renamed.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const SKIP = /node_modules|[\\/]target[\\/]|[\\/]\.git[\\/]|__pycache__/;
const TEXT_EXTENSIONS = new Set([
  '.md', '.js', '.rs', '.py', '.json', '.toml', '.yml', '.yaml', '.txt', '.cjs', '.mjs',
]);
const CHECKED_NAMES = new Set(['.editorconfig', '.gitignore']);

const problems = [];

function report(file, message) {
  problems.push(`${path.relative(ROOT, file)}: ${message}`);
}

function walk(dir, visit) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (SKIP.test(full)) continue;
    if (entry.isDirectory()) walk(full, visit);
    else visit(full);
  }
}

function isTextFile(file) {
  return TEXT_EXTENSIONS.has(path.extname(file)) || CHECKED_NAMES.has(path.basename(file));
}

function checkEmDashes(file, text) {
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.includes('\u2014')) {
      report(file, `em dash on line ${i + 1}`);
    }
  });
}

function checkMarkdownLinks(file, text) {
  if (path.extname(file) !== '.md') return;
  const linkPattern = /\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
  let match;
  while ((match = linkPattern.exec(text)) !== null) {
    const target = match[1];
    if (/^(https?:|mailto:|#)/.test(target)) continue;
    const clean = decodeURI(target.split('#')[0]);
    const resolved = path.resolve(path.dirname(file), clean);
    if (!fs.existsSync(resolved)) {
      report(file, `markdown link points to a missing path: ${target}`);
    }
  }
}

function checkDocumentReferences(file, text) {
  const docNames = text.match(/\b\d{2}-[a-z0-9-]+\.md\b/g) || [];
  for (const name of docNames) {
    if (!fs.existsSync(path.join(ROOT, 'docs', name))) {
      report(file, `reference to a missing document: ${name}`);
    }
  }
  const shortRefs = text.match(/\bdocs\/(\d{2})\b/g) || [];
  for (const ref of shortRefs) {
    const number = ref.slice(-2);
    const hasFile = fs.readdirSync(path.join(ROOT, 'docs')).some((name) => name.startsWith(`${number}-`));
    if (!hasFile) report(file, `reference to a document number with no file: ${ref}`);
  }
}

walk(ROOT, (file) => {
  if (!isTextFile(file)) return;
  const text = fs.readFileSync(file, 'utf8');
  checkEmDashes(file, text);
  checkMarkdownLinks(file, text);
  checkDocumentReferences(file, text);
});

for (const artifact of ['tests/kat.json', 'rust/tests/vectors.txt']) {
  if (!fs.existsSync(path.join(ROOT, artifact))) {
    problems.push(`${artifact}: generated artifact is missing`);
  }
}

// The public version must be one number in one place. If these drift, a
// consumer sees a package version that does not match the API constant.
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const indexSource = fs.readFileSync(path.join(ROOT, 'src', 'index.js'), 'utf8');
const versionMatch = indexSource.match(/^const VERSION = '([^']+)';$/m);
if (!versionMatch) {
  problems.push('src/index.js: no VERSION constant found');
} else if (versionMatch[1] !== pkg.version) {
  problems.push(
    `src/index.js: VERSION ${versionMatch[1]} does not match package.json ${pkg.version}`,
  );
}

const docs = fs.readdirSync(path.join(ROOT, 'docs'))
  .filter((name) => /^\d{2}-[a-z0-9-]+\.md$/.test(name))
  .sort();
const numbers = docs.map((name) => Number(name.slice(0, 2)));
for (let i = 0; i < numbers.length; i++) {
  if (numbers[i] !== i + 1) {
    problems.push(`docs: numbering is not contiguous at ${docs[i]}`);
    break;
  }
}

if (problems.length > 0) {
  console.error(`check failed with ${problems.length} problem(s):`);
  for (const problem of problems) console.error(`  ${problem}`);
  process.exit(1);
}

console.log(`check passed: ${docs.length} documents, no em dashes, all local links resolve`);
