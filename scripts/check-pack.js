'use strict';

/**
 * Check the *packed* artifact, not the working tree.
 *
 * `npm run check` verifies links in the repository, where `analysis/`,
 * `research/`, `rust/`, `native/` and `wasm/` exist. The npm package publishes
 * `docs/` and the accelerator docs and binaries but not those directories, so a
 * link can pass locally and break for every consumer of the package. This
 * script asks npm for the real file list and resolves every relative Markdown
 * link in the packed files against it.
 */

const { execSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function packedFiles() {
  const raw = execSync('npm pack --dry-run --json', {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const parsed = JSON.parse(raw);
  const entry = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!entry || !Array.isArray(entry.files)) {
    throw new Error('npm pack returned no file list');
  }
  return new Set(entry.files.map((file) => file.path.replace(/\\/g, '/')));
}

function stripFencedCode(markdown) {
  return markdown.replace(/^```[\s\S]*?^```/gm, '');
}

function linksIn(markdown) {
  const links = [];
  const pattern = /!?\[[^\]]*\]\(\s*(<[^>]+>|[^)\s]+)(?:\s+"[^"]*")?\s*\)/g;
  let match;
  while ((match = pattern.exec(markdown)) !== null) {
    let target = match[1];
    if (target.startsWith('<') && target.endsWith('>')) target = target.slice(1, -1);
    links.push(target);
  }
  return links;
}

function isExternal(target) {
  return (
    target.startsWith('#') ||
    target.startsWith('/') ||
    /^(?:https?|mailto|tel|data):/i.test(target)
  );
}

function main() {
  const files = packedFiles();
  const markdown = [...files].filter((file) => file.endsWith('.md')).sort();
  const errors = [];
  let checked = 0;

  for (const file of markdown) {
    const text = stripFencedCode(fs.readFileSync(path.join(ROOT, file), 'utf8'));
    const dir = path.posix.dirname(file);
    for (const rawTarget of linksIn(text)) {
      if (isExternal(rawTarget)) continue;
      const target = rawTarget.split('#')[0].split('?')[0];
      if (!target) continue;
      checked++;
      const candidate = path.posix.normalize(path.posix.join(dir, target));
      if (candidate.startsWith('..')) {
        errors.push(`${file}: ${rawTarget} points outside the package`);
        continue;
      }
      if (files.has(candidate)) continue;
      if ([...files].some((packed) => packed.startsWith(`${candidate}/`))) continue;
      if (fs.existsSync(path.join(ROOT, candidate))) {
        errors.push(`${file}: ${rawTarget} exists in the repository but is not packaged`);
      } else {
        errors.push(`${file}: ${rawTarget} does not exist`);
      }
    }
  }

  if (errors.length > 0) {
    console.error(`pack check failed with ${errors.length} problem(s):`);
    for (const error of errors) console.error(`  ${error}`);
    process.exit(1);
  }
  console.log(`pack check passed: ${markdown.length} Markdown files, ${checked} relative links`);
}

try {
  main();
} catch (error) {
  console.error(`pack check failed: ${error.message}`);
  process.exit(1);
}
