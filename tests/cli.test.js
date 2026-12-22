'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'xha24.js');
const KEY = '11'.repeat(32);
const NONCE = '22'.repeat(32);
const MESSAGE = 'cli test message';

function run(args, extraEnv = {}, options = {}) {
  const env = { ...process.env };
  delete env.XHA24_KEY;
  Object.assign(env, extraEnv);
  return spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, env, encoding: 'utf8', ...options });
}

test('CLI takes the key from XHA24_KEY and round-trips', () => {
  const sealed = run(['seal', '256', NONCE, '', `hex:${Buffer.from(MESSAGE).toString('hex')}`], { XHA24_KEY: KEY });
  assert.equal(sealed.status, 0, sealed.stderr);
  assert.match(sealed.stdout.trim(), /^[0-9a-f]+$/);

  const opened = run(['open', '256', NONCE, '', `hex:${sealed.stdout.trim()}`], { XHA24_KEY: KEY });
  assert.equal(opened.status, 0, opened.stderr);
  assert.equal(opened.stdout, MESSAGE);
});

test('CLI opens hex text emitted by every seal command', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-cli-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const messageHex = `hex:${Buffer.from(MESSAGE).toString('hex')}`;
  const cases = [
    { name: 'seal', seal: ['seal', '256', NONCE, '', messageHex], open: ['open', '256', NONCE, ''] },
    { name: 'siv', seal: ['siv-seal', '256', NONCE, '', messageHex], open: ['siv-open', '256', NONCE, ''] },
    { name: 'commit', seal: ['commit-seal', '256', NONCE, '', messageHex], open: ['commit-open', '256', NONCE, ''] },
    { name: 'sc', seal: ['sc-seal', '256', '', messageHex, NONCE], open: ['sc-open', '256', ''] }
  ];
  const sealedOutputs = new Map();

  for (const item of cases) {
    const sealed = run(item.seal, { XHA24_KEY: KEY });
    assert.equal(sealed.status, 0, `${item.name} seal: ${sealed.stderr}`);
    assert.match(sealed.stdout.trim(), /^[0-9a-f]+$/);
    sealedOutputs.set(item.name, sealed.stdout);

    const sealedPath = path.join(dir, `${item.name}.hex`);
    fs.writeFileSync(sealedPath, sealed.stdout);
    const opened = run([...item.open, '--in-hex', sealedPath], { XHA24_KEY: KEY });
    assert.equal(opened.status, 0, `${item.name} open: ${opened.stderr}`);
    assert.equal(opened.stdout, MESSAGE);
  }

  const piped = run([...cases[3].open, '--in-hex', '-'], { XHA24_KEY: KEY }, { input: sealedOutputs.get('sc') });
  assert.equal(piped.status, 0, `sc stdin open: ${piped.stderr}`);
  assert.equal(piped.stdout, MESSAGE);
});

test('CLI open still reads raw sealed bytes without --in-hex', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-cli-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const messageHex = `hex:${Buffer.from(MESSAGE).toString('hex')}`;
  const sealed = run(['seal', '256', NONCE, '', messageHex], { XHA24_KEY: KEY });
  assert.equal(sealed.status, 0, sealed.stderr);

  const sealedPath = path.join(dir, 'sealed.bin');
  fs.writeFileSync(sealedPath, Buffer.from(sealed.stdout.trim(), 'hex'));
  const opened = run(['open', '256', NONCE, '', sealedPath], { XHA24_KEY: KEY });
  assert.equal(opened.status, 0, opened.stderr);
  assert.equal(opened.stdout, MESSAGE);
});

test('CLI rejects --in-hex outside open commands', () => {
  const result = run(['seal', '256', NONCE, '', 'hex:6162', '--in-hex'], { XHA24_KEY: KEY });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /--in-hex is only valid for open/);
});

test('CLI accepts a raw key file and a hex key file', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-cli-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const rawPath = path.join(dir, 'key.bin');
  const hexPath = path.join(dir, 'key.hex');
  fs.writeFileSync(rawPath, Buffer.from(KEY, 'hex'));
  fs.writeFileSync(hexPath, `${KEY}\n`);

  for (const flag of ['--key-file', '--key-hex-file']) {
    const keyPath = flag === '--key-file' ? rawPath : hexPath;
    const sealed = run(['seal', '256', flag, keyPath, NONCE, '', `hex:${Buffer.from(MESSAGE).toString('hex')}`]);
    assert.equal(sealed.status, 0, sealed.stderr);
    const opened = run(['open', '256', flag, keyPath, NONCE, '', `hex:${sealed.stdout.trim()}`]);
    assert.equal(opened.status, 0, opened.stderr);
    assert.equal(opened.stdout, MESSAGE);
  }
});

test('CLI rejects a key on the command line', () => {
  const args = ['seal', '256', KEY, NONCE, '', `hex:${Buffer.from(MESSAGE).toString('hex')}`];
  const result = run(args, { XHA24_KEY: KEY });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /keys are never accepted as command-line arguments/);

  const mac = run(['mac', '256', KEY, 'hex:616263'], { XHA24_KEY: KEY });
  assert.equal(mac.status, 2);
  assert.match(mac.stderr, /keys are never accepted as command-line arguments/);
});

test('CLI requires exactly one key source', () => {
  const missing = run(['mac', '256', 'hex:616263']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /a key is required/);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xha-cli-'));
  try {
    const rawPath = path.join(dir, 'key.bin');
    fs.writeFileSync(rawPath, Buffer.from(KEY, 'hex'));
    const both = run(['mac', '256', '--key-file', rawPath, 'hex:616263'], { XHA24_KEY: KEY });
    assert.equal(both.status, 2);
    assert.match(both.stderr, /exactly one key source/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI hash works without a key and rejects one', () => {
  const digest = run(['hash', '256', 'hex:616263']);
  assert.equal(digest.status, 0, digest.stderr);
  assert.equal(digest.stdout.trim(), '9cb34f63a96c1a7abdadabd7d2d344e8f87d2cf952c29ab1a7ab5155c7927bec');

  const withKey = run(['hash', '256', 'hex:616263'], { XHA24_KEY: KEY });
  assert.equal(withKey.status, 2);
  assert.match(withKey.stderr, /hash does not use a key/);
});
