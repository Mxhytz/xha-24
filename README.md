# XHA-24

An experimental sponge-based suite with one permutation behind hash, XOF, MAC,
KDF, AEAD, SIV and a committing profile. Three widths, 1024, 2048 and 4096 bits,
plus a high-margin profile at the narrowest width.

> **EXPERIMENTAL AND UNREVIEWED. DO NOT PROTECT REAL DATA WITH THIS.**
>
> XHA-24 is a research design with a reference implementation, a second
> implementation for cross-checking, and reproducible vectors. It is not a
> standard, has not been audited, and is not a replacement for AES-GCM,
> ChaCha20-Poly1305, SHA-256 or SHA-3. If you need cryptography in production,
> use one of those.

## Overview

The suite is built from one 4-row permutation over byte columns. The number of
columns `cols` sets the profile: 32, 64 or 128, giving states of 1024, 2048 and
4096 bits. The round count follows from that parameter.

What the design offers:

- One permutation for every function, so there is one round function to
  implement and review rather than five.
- A 512-bit capacity in `/256` and a 1024-bit capacity in `/512`, giving 256-bit
  and 512-bit generic security respectively.
- SIV as a first-class profile, so nonce misuse leaks message equality rather
  than plaintext.
- A committing profile and `XHA-24-SC`, which combines SIV, a framed nonce, a
  version byte and a `2n`-bit commitment field in one call.
- A high-margin profile, `XHA-24/256-H`, that raises the integral margin at
  roughly twice the per-byte cost without raising generic security.
- The AES S-box, not a new one.

What it does not offer: more than `c/2` security, a proof that the permutation
behaves like an ideal one, a verified constant-time implementation, or speed
competitive with AES. See `docs/04-scaling-the-bound.md` for the capacity
ceiling, `docs/07-mode-security.md` for the mode assumptions, and
`docs/10-production-readiness.md` for the production gaps.

## Quick start

```js
const xha = require('./src');

const key   = new Uint8Array(32);
const nonce = new Uint8Array(32);
const ad    = new TextEncoder().encode('header');
const msg   = new TextEncoder().encode('hello world');

const sealed = xha.seal('256', key, nonce, ad, msg);    // ciphertext || tag
const opened = xha.open('256', key, nonce, ad, sealed); // Uint8Array or null

const hardened = xha.seal('256h', key, nonce, ad, msg);  // same security, 48 rounds

const ctSealed = xha.seal('256', key, nonce, ad, msg, { tableFree: true });

const digest = xha.hash('256', msg);
const stream = xha.xof('256', msg, 128);
const tag    = xha.mac('256', key, msg);
const siv    = xha.sivSeal('256', key, nonce, ad, msg);
const com    = xha.commitSeal('256', key, nonce, ad, msg);
const sc     = xha.scSeal('256', key, ad, msg);     // v || nonce || tag || ct || commitment
const back   = xha.scOpen('256', key, ad, sc);
```

`scSeal` generates the nonce from a secure random source unless
`options.nonce` is supplied. The deterministic core `sc.seal(...)` exists for
tests and known-answer vectors.

Every public mode accepts `{ tableFree: true }`, and every keyed mode uses the
table-free path by default. The option selects the table-free S-box and
permutation, produces the same bytes as the table path, and removes
secret-indexed table lookups and secret-dependent branches from the permutation.
In pure JavaScript it costs roughly twice the table path on this machine; with
an optional accelerator loaded, keyed and unkeyed operations dispatch to the
Rust core at every supported width. It is not a constant-time guarantee: the
engine and CPU are outside the code's control.

The old option name, `constantTime`, is still accepted as a deprecated alias.
Supplying both names with different values is an error. New code should use
`tableFree`. Pass `{ tableFree: false }` to select the table path for
benchmarking. Unkeyed `hash` and `xof` use the table path by default because
their input is public; they accept `{ tableFree: true }` as well.

Keys must be explicit byte arrays. A string is valid as a message or label but
is rejected as a key, because a passphrase-shaped string would silently become
its UTF-8 bytes. Derive key bytes with a KDF first.

## Accelerator tiers

The package includes two optional accelerator tiers loaded by `src/native.js`:

- The N-API addon (`native/`, built from the Rust AES-NI core) is tried first
  and is enabled when a compatible binary is present and the CPU supports
  AES-NI. Disable it with `XHA24_NO_NATIVE=1`.
- When the addon is not loaded, a portable WebAssembly module (`wasm/`, built
  from the same Rust core) serves the same operations with a SIMD128-vectorised
  bitsliced plane-resident software path. An engine without SIMD128 falls back
  to pure JavaScript. Disable it with `XHA24_NO_WASM=1`, or disable both with
  `XHA24_NO_ACCEL=1`.

Neither tier changes any profile, round count or output byte. See
`native/README.md` and `wasm/README.md` for the loader contracts, ABI and
failure-cleanup behavior.

## Command line

```console
$ node bin/xha24.js hash 256 package.json
$ node bin/xha24.js seal 256 --key-file key.bin <noncehex> <adhex> message.bin > sealed.hex
$ node bin/xha24.js open 256 --key-file key.bin <noncehex> <adhex> --in-hex sealed.hex > message.bin
$ node bin/xha24.js commit-seal 256 --key-hex-file key.hex <noncehex> <adhex> message.bin > sealed.hex
$ node bin/xha24.js commit-open 256 --key-hex-file key.hex <noncehex> <adhex> --in-hex sealed.hex > message.bin
$ XHA24_KEY=<keyhex> node bin/xha24.js sc-seal 256 <adhex> message.bin > sealed.hex
$ XHA24_KEY=<keyhex> node bin/xha24.js sc-open 256 <adhex> --in-hex sealed.hex > message.bin
$ node bin/xha24.js --help
```

The seal commands print hex text. Use `--in-hex` when feeding that text back
to `open`, `siv-open`, `commit-open` or `sc-open`; without it those commands
read raw bytes. A `hex:...` argument is also accepted in place of a sealed
file path.

Keys are never accepted as positional arguments, so they do not land in shell
history or the process list. Use exactly one of `XHA24_KEY` (hex in the
environment), `--key-file` (raw bytes) or `--key-hex-file` (hex text).

## Profiles

| Profile | State | Rate | Capacity | Key | Nonce | Tag | Rounds | Generic security |
|---|---|---|---|---|---|---|---|---|
| `XHA-24/256` | 1024 bit | 512 bit | 512 bit | 256 bit | 256 bit | 256 bit | 24 | 256 bit |
| `XHA-24/256-H` | 1024 bit | 512 bit | 512 bit | 256 bit | 256 bit | 256 bit | 48 | 256 bit |
| `XHA-24/512` | 2048 bit | 1024 bit | 1024 bit | 512 bit | 512 bit | 512 bit | 48 | 512 bit |
| `XHA-24/1024` | 4096 bit | 2048 bit | 2048 bit | 1024 bit | 1024 bit | 1024 bit | 96 | 1024 bit |

Generic security is `c/2`, and it equals the key, tag and preimage level.
Collision resistance is half of that (128, 256 and 512 bits) because the digest
is 256, 512 or 1024 bits. `docs/07-mode-security.md` §1 gives the per-property
split.

Round counts follow `rounds = 3*cols/4`. A fixed round count would lose margin
as the state grows. The one-byte scan's all-values counter reaches zero at 12,
23 and 44 rounds, matching the empirical frontier model
`4 + (cols - 8)/3` within one round. The rule keeps the one-byte margin at
2.00x to 2.18x the frontier death (`docs/06-cryptanalysis.md`). A two-byte
higher-order scan at `cols = 32` moves the frontier to 13 rounds, and a bounded
three-byte scan moves it to 14, so `/256` keeps 10 rounds (1.71x) against the
strongest integral tested. The 2x figure is a heuristic, not a bound.
`docs/14-round-count-decision.md` records the decision: `/256` stays at 24 in
this revision, the three-byte result fires the round-count trigger, and 26
remains rejected (26 gives 1.86x; 28 is the strict 2x point).

`XHA-24/256-H` is the same 1024-bit state as `/256` with 48 rounds instead of
24. Generic security stays at 256 bits because the 512-bit capacity sets that
ceiling. The integral margin is 34 rounds (3.43x) against the three-byte
frontier, or 36 rounds (4.00x) against the one-byte frontier. Per-byte cost is
roughly double that of `/256`.

`/1024` is an experiment, not a recommendation. A single flipped bit reaches
every byte at round 12 for `cols=32`, 22 for `cols=64` and 44 for `cols=128`.
The 96-round schedule costs twice as much per byte as `/512` and is present to
show that the family scales.

## Design

State is 4 rows by `cols` columns of bytes, row-major. Each round applies:

1. AddRoundConstant: XOR a full-state round-constant block.
2. SubBytes: the AES S-box on every byte.
3. ShiftRows: row `r` rotated left by `r` columns.
4. MixColumns: the AES `[2,3,1,1]` MDS matrix on every column.

Round constants come from splitmix64: a 64-bit counter, the golden gamma and
two xor-shift-multiply finalisers. Each round XORs a `4*cols`-byte block, so
every state byte sees constant material. The generator is in
`src/permutation.js`, so the table is reproducible. It is nonlinear over GF(2),
and the recorded schedules have full GF(2) rank at every profiled round count.

Modes use sponge padding `pad10*1` with a domain byte: `0x01` hash, `0x02` XOF,
`0x03` MAC, `0x06` KDF, `0x07` commit and `0x08` commitment for the `XHA-24-SC`
profile. SIV derives its keys with the KDF label `XHA-24-SIV` and tags with the
MAC domain. The AEAD profile uses internal markers `0x11` (capacity init),
`0x12` (AD) and `0x13` (final) and a double-keyed duplex, with key material in
both rate and capacity.

### A design error and its correction

The first draft used ShiftRows offsets `(0, 8, 16, 24)` for the 32-column state,
which splits the state into eight independent residue classes and turns the
permutation into a product of eight AES-like permutations. The implementation
uses offsets `(0, 1, 2, 3)`, which preserves the AES diagonal shape and keeps
the dependency graph connected. `npm run analyse` shows the influence of one
byte growing from 1 to 4 to 16 and reaching the whole state at round 12 for
`cols=32` and round 22 for `cols=64`. The full account is in
`docs/05-implementation-notes.md`.

## What is and is not established

| Claim | Status |
|---|---|
| Implementation is self-consistent (round-trip, determinism, KATs) | Tested by `npm test` |
| Permutation is invertible | Tested on random states and fixed vectors |
| Padding is injective and preserves the domain byte | Tested across lengths and domains |
| No decomposing linear layer | Checked by influence analysis |
| MILP model reproduces AES (1, 5, 9, 25 active S-boxes) | `analysis/milp_active_sboxes.py` |
| MixColumns has branch number 5 | Exhaustive MDS test over all 69 square minors, plus implementation basis and additivity tests |
| Recorded bounds, witnesses and KATs are internally consistent | `npm run evidence` |
| Third implementation matches every frozen vector | `analysis/python_reference.py`, written from the specification; `npm run python:test` |
| Frozen vectors catch a broken permutation | `npm run mutation:smoke`; three targeted faults, not a mutation score |
| Keys are explicit bytes, and CLI keys stay off argv | API and CLI tests |
| Packaged docs do not link to repository-only files | `npm run pack:check` against `npm pack --dry-run` |
| At least 5 active S-boxes per 2 rounds | MILP, exact |
| At least 25 active S-boxes per 4 rounds | MILP, exact (34, 45 and 52 for 5, 6 and 7) |
| 12-round minimum is exactly 90 active S-boxes at `cols=32` | `2 x f(6)` lower bound plus a verified 90 trail |
| 24-round minimum is exactly 180 active S-boxes at `cols=32` | `4 x f(6)` lower bound plus a verified 180 trail |
| 24/48/96-round minimum of at least 150/300/600 active S-boxes at any width | Column reduction mod 4 plus the exact 4-round value |
| Differential trail weight of at least 900/1800/3600 bits | Follows from the bounds above |
| Rotational symmetry and periodic invariant subspaces | None with the real constants; all of them without, as a positive control |
| Fixed-delta rotational-XOR characteristic | None in 66 rotation/delta candidates at 32/64/128 columns; spot check, not a proof |
| Algebraic degree of a 10-bit restriction | Max degree 10 by round 4/5/9 at 32/64/128 columns; lower bound on sampled bits |
| Clustering budget | 180 active S-boxes give 1080 trail bits; 2^568 same-support trails would be needed to reach 2^-512, 2^824 to reach 2^-256. Existence unproven |
| Table-free S-box and permutation | Default for keyed modes; Rust and the optional JS addon use AES-NI at 32, 64 and 128 columns on supporting CPUs, with plane-resident bitsliced fallbacks at every width in Rust and the WebAssembly tier, and table-free JS paths in pure JS; byte-for-byte equal to the table path; no secret-indexed lookup in the source |
| Fixed-versus-random timing of the Rust and JavaScript tiers | Measured at 20,000 samples on one machine with positive controls. Rust all-width r4: positive controls `abs(t) = 246.38`/`334.54`, largest real `abs(t) = 2.66`. JavaScript r3, 50 workloads (2 controls and 48 real) on native, wasm and pure tiers (controls, `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and short frames at `/256` and `/1024`, `ctEqual`): all 48 real workloads `no evidence` in all six runs, positive controls `abs(t) = 198.15` to `251.18`, negative control at most `2.89`, largest real `abs(t) = 4.08` (pure human `seal-256h`; JSON maxima 3.35 native, 3.02 wasm, 3.59 pure). An earlier 23-workload r2 wasm human `open-fail-1024` cell (`t = -4.76`) did not reproduce (`1.25` JSON, `-1.88` targeted 60,000-sample repeat); r3 repeated it with no evidence (`-1.79` human, `1.33` JSON). Not a constant-time proof; see `docs/17-side-channel.md` |
| Targeted Flush+Reload cache timing of the table S-box | `rust/src/bin/cache-timing.rs` (`npm run timing:cache`), one x86-64 CPU, five 20,000-sample runs pinned to CPU 0 with 64-byte-aligned `SBOX`, covering all four S-box cache lines and 14 workloads at 32, 64 and 128 columns. Every `table-round*` workload (`table-round`, `-512`, `-1024`) showed `LEAK` in all five runs (`|t| = 208.569` to `355.319`), confirming expected secret-indexed table-line access; controls behaved (`control-leaky` `|t| = 190.081` to `262.416`, `control-constant` `|t| <= 2.340`); all 45 table-free cells (`ct-round*`, `ct-permute*`, `plane-permute*`, including full 24/48/96-round permutations) reported `no evidence` (`|t| <= 3.54`). Not key recovery, not a full table-path cache audit or a constant-time proof; see `docs/17-side-channel.md` section 4.8. Historical one-line r1 results remain in section 4.7 |
| Best-effort zeroization and scratch cleanup | Volatile wipes in Rust, built-in sink wipe-on-failure, native output guard, zeroed wasm allocations and deallocation/failure wipes, wasm adapter `finally` scratch wipes, pure-JS scratch/temp/failed-plaintext wipes. Not an exhaustive-erasure guarantee; see `docs/17-side-channel.md` section 9 |
| Non-normative conformance candidate and specification bundle | `npm run spec:check` recomputes the freeze-candidate SHA-256 manifest; `npm run conformance` checks the frozen manifest, KAT schema, Rust vector mix, re-derived splitmix64 round constants and all 48 operation vectors (72 vector checks); `npm run spec:bundle:check` verifies the deterministic `xha-24-spec-bundle/1` artifact in the package (99,264 bytes, SHA-256 `426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`). CI and `npm run verify` run the manifest check, and CI also runs the conformance and bundle checks, as internal consistency gates. Not a standard, independent test or review; see `docs/19-conformance-candidate.md` |
| Integral margin over the frontier death | One-byte: 12.0 rounds at `/256`, 25.33 at `/512`, 52.0 at `/1024` (2.00x, 2.12x, 2.18x). Three-byte at `cols = 32`: 14-round frontier, so 10.0 rounds (1.71x) at `/256` and 34 (3.43x) at `/256-H`. The frontier model is empirical |
| Even-split boomerang budget | 2^824 same-support quartets at `/256`, 2^1904 at `/256-H`, 2^1544 at `/512`, 2^3344 at `/1024` to reach 2^-256. Arithmetic on single-trail pairs; clusters and asymmetric splits open |
| IND-CCA and INT-CTXT for the duplex | Reduction sketch, conditional on an ideal permutation |
| MRAE for SIV | Reduction sketch; the key split is closed by a PRF hybrid |
| Key commitment (CMT-1 and CMT-4) | Reduced to hash collision at the `2^n` level |
| `XHA-24-SC` profile | Combines the SIV and commitment bounds; same permutation assumption |
| Nonce reuse and commitment stripping behaviour | Executed and recorded in `docs/08-adversarial.md` |
| Throughput against AES-GCM, SHA-2 and SHA-3 | Measured; see `docs/09-comparison.md` for the losses |

The short version: the code works, the trail bounds are recorded rather than
assumed, and the mode-level security case is unfinished. The permutation remains
a conjecture. `npm run evidence` checks the recorded bounds, witnesses,
partition floors and frozen vectors for internal contradictions, not for a wrong
model or an unreviewed design; `docs/15-assurance-case.md` states that scope.
`npm run python:test` checks a third implementation written from
`docs/03-spec-draft.md` against all 72 frozen vectors. It is a cross-check, not
independent assurance: the same project produced the specification, both
implementations and the vectors.

`npm run pack:check` resolves every relative Markdown link in the published
artifact. `npm run check` sees the working tree, where `analysis/`, `research/`,
`rust/`, `native/` and `wasm/` are present, while the package publishes `docs/`
and the accelerator documentation and binaries only.

The API rejects non-safe integer output lengths, but it does not impose an
arbitrary byte cap. A caller that accepts untrusted sizes must bound message, AD,
XOF and KDF output lengths itself; `docs/16-open-issues.md` records that gap.

`XHA-24-SC` is the profile that differs most from AES-GCM in the mode layer.
AES-GCM is not misuse-resistant, is not key-committing and does not include its
nonce in the output. `XHA-24-SC` provides all three in one call. Those properties
belong to the construction and do not claim greater security: the permutation is
unproven, the keyed reference path is table-free but not proven constant-time,
and nothing here has been reviewed.

## Performance

Performance depends on which implementation path is active. On the development
machine (Intel i5-6200U, 15 W, Node v24.20.0) the pure-JavaScript fallback hashes
at 8.70 MiB/s for `/256`, 5.03 MiB/s for `/512`, 2.79 MiB/s for `/1024` and
5.07 MiB/s for `/256-H`, and seals at 6.12, 3.47, 1.82 and 2.82 MiB/s on a
64 KiB message (`analysis/bench-js-pure-r2.json`, 2026-12-22; the earlier
`analysis/bench-js-pure-r1.json` recorded 10.4, 6.03, 3.07, 4.33 and 5.84,
3.15, 1.29, 1.88 under different sample lengths and shared-host load).

The optional native addon runs the Rust AES-NI core at all three widths when the
CPU supports `aes`, `sse4.1` and `avx`. With the addon loaded, the JavaScript API
reaches the 400 MiB/s target for `/256` hash, seal and open:
`analysis/bench-js-native-r1.json` records medians of 485.9, 420.8 and
417.6 MiB/s (best 490.9, 424.6 and 418.8). SIV, `/256-H` and the wider profiles
remain below 400 MiB/s.

When the addon is absent or disabled, the WebAssembly module runs the same Rust
core through a SIMD128-vectorised bitsliced plane-resident path; it has no
AES-NI path. `analysis/bench-js-wasm-r4.json` records `/256`, `/512`, `/1024` and
`/256-H` hash rates of 51.79, 30.71, 15.69 and 27.26 MiB/s and seal rates of
46.92, 29.20, 15.10 and 25.95 MiB/s on a 64 KiB message (medians; best hash
51.95/31.12/15.98/27.47). Those rates are about 5.4x to 9.2x the pure-JavaScript
rate and about 3.4x to 9.4x below the native addon; they remain far below
400 MiB/s. The Rust artifact is `analysis/bench-rust-r4.json`:

| Profile | Pure JS hash | JS + native hash | JS + wasm hash | Rust hash | Pure JS seal | JS + native seal | JS + wasm seal | Rust seal |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `/256` | 8.70 | 485.9 | 51.79 | 498.5 | 6.12 | 420.8 | 46.92 | 433.0 |
| `/512` | 5.03 | 216.6 | 30.71 | 176.5 | 3.47 | 159.7 | 29.20 | 171.5 |
| `/1024` | 2.79 | 59.9 | 15.69 | 60.0 | 1.82 | 52.3 | 15.10 | 57.7 |
| `/256-H` | 5.07 | 179.2 | 27.26 | 224.4 | 2.82 | 174.2 | 25.95 | 210.0 |

All values are MiB/s. Pure-JS rows use 64 KiB messages; the dedicated JS+native
artifact uses a 1 MiB message; JS+wasm uses 64 KiB; Rust hash rows use 1 MiB
and Rust keyed rows use 64 KiB. The CPU throttles under sustained AES load and
host load moves the numbers between runs; the `/256` seal spans roughly 329 to
433 MiB/s across artifacts. See `analysis/README.md` for the protocol.

The `/256` speed with AES-NI is mostly hardware: one XHA round is an AES round
with a global ShiftRows, so the Rust and addon paths run 24 AES rounds per
128-byte state. Against AES-256-GCM on the same machine, `/256` hash and seal
are about 1.5x to 2.2x slower with the addon and `/512` to `/1024` are about 3x
to 13x slower; pure JavaScript is about 82x to 391x slower than AES-256-GCM and
about 21x to 71x slower than the addon. The WebAssembly tier sits between the
native path and pure JavaScript. The keyed default costs more than the table
path, and the wider profiles and pure JavaScript are substantially slower. The
full comparison, including the cases where XHA-24 loses on features, is in
`docs/09-comparison.md`.

## Research

`research/` holds one isolated prototype, `XHA-24-DS`, a coupled dual-lane
sponge built on the same permutation. It is not part of the public API, has no
security argument, has not graduated to `src/`, and is not a roadmap. Run its
tests with `npm run research` and read `research/dual-sponge.md` for the
construction, measured diffusion ratio and limits.

## Repository layout

```
src/            public primitive (JavaScript reference implementation)
tests/          tests for the public primitive
research/       one isolated dual-lane sponge prototype
bin/            command-line interface
scripts/        KAT generation, comparison, diffusion and hygiene checks
analysis/       MILP bounds, trail witnesses, cryptanalysis scans
rust/           second implementation for cross-checking and measurement
native/         optional N-API accelerator built from the Rust AES-NI core
wasm/           optional WebAssembly accelerator built from the Rust SIMD128 software core
docs/           design, specification, security argument and evidence
```

`STRUCTURE.md` is the full map. `docs/README.md` indexes the documents.
`analysis/README.md`, `research/README.md` and `rust/README.md` cover their
directories.

## Development

```console
$ npm test              # property, robustness, KAT and mode-attack suites
$ npm run evidence      # bounds, witness, partition and KAT consistency audit
$ npm run check         # repository hygiene: em dashes and document references
$ npm run spec:check    # recompute the spec freeze candidate's SHA-256 manifest
$ npm run conformance   # non-normative conformance candidate: manifest, schema, constants, 72 vector checks
$ npm run spec:bundle:check # verify the deterministic spec/vector bundle bytes
$ npm run verify        # full local sequence: tests, evidence, consistency gates, cross-checks
$ npm run kat           # regenerate tests/kat.json
$ npm run attacks       # mode-level attack checks only
$ npm run research      # dual-lane research prototype tests
$ npm run analyse       # diffusion table
$ npm run native:build  # build the optional N-API addon; XHA24_NO_NATIVE=1 disables it
$ npm run wasm:build    # build the optional WebAssembly module; XHA24_NO_WASM=1 disables it
$ npm run bench         # JavaScript throughput (native addon, else WebAssembly, else pure JS)
$ npm run compare       # comparison against Node built-ins and Rust

$ npm run bounds        # MILP: exact 1-7 round minima (requires ortools)
$ npm run bounds:test   # floor-rule tests, no solver required
$ npm run verify-trail  # independent check of a solver witness
$ npm run reduce-width  # column-reduction lemma on a witness
$ npm run cryptanalysis # symmetry, subspace, integral, differential, RX, degree scans
$ npm run cryptanalysis:higher-order # two-byte integral at cols=32
$ npm run cryptanalysis:3byte # bounded three-byte integral at cols=32 (about 18 min)

$ npm run rust:test     # second implementation: unit tests
$ npm run rust:kat      # cross-check Rust against the JavaScript vectors
$ npm run diff          # randomised JS versus Rust differential check
$ npm run rust:bench    # Rust throughput
$ npm run timing:smoke  # Rust timing harness self-test: positive and negative controls
$ npm run timing        # Rust fixed-versus-random timing run (20,000 samples, all widths)
$ npm run timing:js:smoke  # JavaScript timing harness self-test
$ npm run timing:js        # JavaScript public-API timing; set XHA24_NO_NATIVE=1 or XHA24_NO_ACCEL=1 for wasm or pure
$ npm run timing:cache:smoke # Flush+Reload cache harness self-test (x86-64)
$ npm run timing:cache     # Flush+Reload test of S-box cache lines (--line 0..3, x86-64)
```

`npm run verify` includes `spec:check`, the conformance runner and the bundle
check as internal consistency gates. The JavaScript and Windows CI jobs and the
publish workflow run `spec:check`, `conformance` and `spec:bundle:check` as
consistency gates (the publish workflow runs them before publishing); none of
these makes the candidate normative or replaces independent review.

Contributions follow `CONTRIBUTING.md`. Security reports follow `SECURITY.md`.

## Status

- Version 0.2.2, pre-alpha.
- Reviewed by nobody. Suitable for reading, testing and attacking.
- Not suitable for protecting data.
- Production readiness is a gap analysis, not a claim: see
  [`docs/10-production-readiness.md`](docs/10-production-readiness.md).
- What "compete in security" means against AES, SHA-2, SHA-3 and BLAKE3 is in
  [`docs/12-security-comparison.md`](docs/12-security-comparison.md). XHA-24
  loses on assurance, side-channel resistance and speed.
- The claim-by-claim status is in
  [`docs/13-evidence-ledger.md`](docs/13-evidence-ledger.md).
- Open gaps that keep the project experimental are in
  [`docs/16-open-issues.md`](docs/16-open-issues.md).

## License

MIT. See `LICENSE`.
