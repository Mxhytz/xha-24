#!/usr/bin/env node
'use strict';

/**
 * Tiny CLI for the XHA-24 reference implementation.
 *
 *   node bin/xha24.js hash  256 <file>            # 32-byte digest, hex
 *   node bin/xha24.js xof   256 <file> 64         # 64 bytes, hex
 *
 * Keyed commands take the key from the environment or a file, never from the
 * command line, so it does not land in shell history or the process list:
 *
 *   XHA24_KEY=<hex> node bin/xha24.js mac 256 <file>
 *   node bin/xha24.js seal 256 --key-file key.bin <noncehex> <adhex> <file>
 *   node bin/xha24.js open 256 --key-hex-file key.hex <noncehex> <adhex> <file|hex:...>
 *
 * Key sources (exactly one):
 *   XHA24_KEY            hex key in the environment
 *   --key-file PATH      raw key bytes
 *   --key-hex-file PATH  hex text (whitespace around it is ignored)
 *
 * `-` as a file argument means stdin. Binary output is written raw to stdout
 * for `open`/`siv-open`/`commit-open`/`sc-open`, hex for everything else.
 * Since the seal commands print hex, the open commands accept `--in-hex` to
 * read hex text from a file or stdin. They also accept a `hex:` prefix in
 * place of a file path.
 *
 * ⚠ Experimental. Do not protect real data with this.
 */

const fs = require('node:fs');
const path = require('node:path');

const xha = require('../src');
const { hexToBytes, bytesToHex } = require('../src/util');

function fail(message, code = 2) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

function readInput(arg, { inHex = false } = {}) {
  if (inHex) {
    if (typeof arg === 'string' && arg.startsWith('hex:')) return hexToBytes(arg.slice(4));
    const text = arg === undefined || arg === '-'
      ? fs.readFileSync(0, 'utf8')
      : fs.readFileSync(path.resolve(arg), 'utf8');
    return hexToBytes(text.trim());
  }
  if (arg === undefined || arg === '-') return new Uint8Array(fs.readFileSync(0));
  if (typeof arg === 'string' && arg.startsWith('hex:')) return hexToBytes(arg.slice(4));
  return new Uint8Array(fs.readFileSync(path.resolve(arg)));
}

function usage(code = 2) {
  const text = fs.readFileSync(__filename, 'utf8');
  const m = text.match(/\/\*\*([\s\S]*?)\*\//);
  process.stderr.write((m ? m[1] : '').replace(/^ \* ?/gm, '') + '\n');
  process.exit(code);
}

function need(args, n) {
  if (args.length < n) usage();
}

function noExtra(args, max) {
  if (args.length > max) {
    fail('too many arguments; keys are never accepted as command-line arguments. ' +
      'Use XHA24_KEY, --key-file or --key-hex-file.');
  }
}

/** Strip key options from `args` and resolve exactly one key source. */
function keyArgs(args, { allowHexInput = false } = {}) {
  const positionals = [];
  let file = null;
  let hexFile = null;
  let inHex = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--key-file' || arg === '--key-hex-file') {
      const value = args[++i];
      if (value === undefined) fail(`${arg} needs a path`);
      if (arg === '--key-file') file = value;
      else hexFile = value;
    } else if (arg.startsWith('--key-file=')) {
      file = arg.slice('--key-file='.length);
    } else if (arg.startsWith('--key-hex-file=')) {
      hexFile = arg.slice('--key-hex-file='.length);
    } else if (arg === '--in-hex') {
      inHex = true;
    } else if (arg.startsWith('--in-hex=')) {
      fail('--in-hex is a flag and does not take a value');
    } else {
      positionals.push(arg);
    }
  }

  if (inHex && !allowHexInput) {
    fail('--in-hex is only valid for open, siv-open, commit-open and sc-open');
  }

  const sources = [];
  if (process.env.XHA24_KEY !== undefined) {
    sources.push(['XHA24_KEY', () => hexToBytes(process.env.XHA24_KEY.trim())]);
  }
  if (file !== null) {
    sources.push([file, () => new Uint8Array(fs.readFileSync(path.resolve(file)))]);
  }
  if (hexFile !== null) {
    sources.push([hexFile, () => hexToBytes(fs.readFileSync(path.resolve(hexFile), 'utf8').trim())]);
  }
  if (sources.length > 1) fail('provide exactly one key source: XHA24_KEY, --key-file or --key-hex-file');
  return { key: sources.length === 1 ? sources[0][1]() : null, args: positionals, inHex };
}

function requireKey(parsed) {
  if (parsed.key === null) {
    fail('a key is required; set XHA24_KEY (hex) or pass --key-file / --key-hex-file');
  }
  return parsed.key;
}

function main(argv) {
  const [cmd, profile, ...rest] = argv;
  if (!cmd || cmd === '-h' || cmd === '--help') usage(0);

  switch (cmd) {
    case 'hash': {
      const parsed = keyArgs(rest);
      if (parsed.key !== null) fail('hash does not use a key');
      need(parsed.args, 1);
      noExtra(parsed.args, 1);
      process.stdout.write(`${bytesToHex(xha.hash(profile, readInput(parsed.args[0])))}\n`);
      break;
    }
    case 'xof': {
      const parsed = keyArgs(rest);
      if (parsed.key !== null) fail('xof does not use a key');
      need(parsed.args, 2);
      noExtra(parsed.args, 2);
      const n = Number(parsed.args[1]);
      process.stdout.write(`${bytesToHex(xha.xof(profile, readInput(parsed.args[0]), n))}\n`);
      break;
    }
    case 'mac': {
      const parsed = keyArgs(rest);
      const key = requireKey(parsed);
      need(parsed.args, 1);
      noExtra(parsed.args, 1);
      process.stdout.write(`${bytesToHex(xha.mac(profile, key, readInput(parsed.args[0])))}\n`);
      break;
    }
    case 'seal': {
      const parsed = keyArgs(rest);
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const out = xha.seal(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2]));
      process.stdout.write(`${bytesToHex(out)}\n`);
      break;
    }
    case 'open': {
      const parsed = keyArgs(rest, { allowHexInput: true });
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const pt = xha.open(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2], { inHex: parsed.inHex }));
      if (pt === null) fail('authentication failed', 1);
      process.stdout.write(pt);
      break;
    }
    case 'siv-seal': {
      const parsed = keyArgs(rest);
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const out = xha.sivSeal(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2]));
      process.stdout.write(`${bytesToHex(out)}\n`);
      break;
    }
    case 'siv-open': {
      const parsed = keyArgs(rest, { allowHexInput: true });
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const pt = xha.sivOpen(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2], { inHex: parsed.inHex }));
      if (pt === null) fail('authentication failed', 1);
      process.stdout.write(pt);
      break;
    }
    case 'commit-seal': {
      const parsed = keyArgs(rest);
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const out = xha.commitSeal(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2]));
      process.stdout.write(`${bytesToHex(out)}\n`);
      break;
    }
    case 'commit-open': {
      const parsed = keyArgs(rest, { allowHexInput: true });
      const key = requireKey(parsed);
      need(parsed.args, 3);
      noExtra(parsed.args, 3);
      const pt = xha.commitOpen(profile, key, hexToBytes(parsed.args[0]), hexToBytes(parsed.args[1]), readInput(parsed.args[2], { inHex: parsed.inHex }));
      if (pt === null) fail('authentication failed', 1);
      process.stdout.write(pt);
      break;
    }
    case 'sc-seal': {
      const parsed = keyArgs(rest);
      const key = requireKey(parsed);
      need(parsed.args, 2);
      noExtra(parsed.args, 3);
      const options = parsed.args[2] === undefined ? {} : { nonce: hexToBytes(parsed.args[2]) };
      const out = xha.scSeal(profile, key, hexToBytes(parsed.args[0]), readInput(parsed.args[1]), options);
      process.stdout.write(`${bytesToHex(out)}\n`);
      break;
    }
    case 'sc-open': {
      const parsed = keyArgs(rest, { allowHexInput: true });
      const key = requireKey(parsed);
      need(parsed.args, 2);
      noExtra(parsed.args, 2);
      const pt = xha.scOpen(profile, key, hexToBytes(parsed.args[0]), readInput(parsed.args[1], { inHex: parsed.inHex }));
      if (pt === null) fail('authentication failed', 1);
      process.stdout.write(pt);
      break;
    }
    default:
      usage();
  }
}

try {
  main(process.argv.slice(2));
} catch (err) {
  process.stderr.write(`error: ${err.message}\n`);
  process.exit(1);
}
