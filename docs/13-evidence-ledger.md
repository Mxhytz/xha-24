# Evidence ledger

Status: **experimental, unreviewed, do not protect real data with this.**

This document separates what the repository has actually established from what
it has only argued or measured. It records the evidence that can be checked, the
scope of each item, and the gaps that remain open.

## 1. Labels

| Label | Meaning |
|---|---|
| Proven | A mathematical argument with its assumptions stated, or a finite exhaustive check whose scope is named. "Proven" never means the primitive is secure; it means the stated statement is established. |
| Measured | A recorded run, reproducible with a named command and artifact. A measurement is not a proof and can miss an attack class. |
| Argued | A reduction sketch conditional on an assumption such as an ideal permutation. The assumption is not discharged. |
| Open | No evidence, or only a failed search. |

## 2. Ledger

| # | Claim | Status | Evidence | Scope and limitation |
|---|---|---|---|---|
| 1 | The round function is invertible and the permutation is a bijection | Proven, tested | Each layer is invertible; inverse round-trip on random states; KAT vectors | Bijection is not a security property |
| 2 | The independent analysis implementation agrees with `src/` and the frozen vectors | Measured | `node analysis/cryptanalysis.js`, self-check section; `npm test` | Agreement checks implementation, not design |
| 2b | A third implementation written from the specification agrees with every frozen vector | Tested | `analysis/python_reference.py`, `analysis/test_python_reference.py`, `npm run python:test`; 72 checks | Cross-check only. The same project wrote the specification, both implementations and the vectors, so this is not independent assurance |
| 3 | Every state byte receives constant material and the schedule has full GF(2) rank | Measured | `analysis/cryptanalysis-r1.json`, `constants`; 24/24, 48/48 and 96/96 at the three widths; 48/48 for the 48-round profile | Hygiene, not a proof against differential or linear attacks |
| 4 | No tested symmetry survives the constants | Measured | 18 transforms at 1, 2, 4 and profile rounds; 0 hits with constants, 6 column rotations without them as the positive control | Only the tested transforms and widths |
| 5 | No tested p-periodic subspace is invariant with the constants | Measured | `p = 4, 8, 16, 32`; rounds 1 to 4; all widths | Only the tested subspaces and short round counts |
| 6 | The 256-text one-byte integral follows a frontier model and dies at 12, 22.67 and 44 rounds | Measured | `integral` in `analysis/cryptanalysis-r1.json`; all-values zero at 12, 23 and 44; balanced counts fit within 0, 1 and 3 bytes | Empirical model, not a theorem. The balanced counter flickers after death. Bit-based division property is open |
| 6b | A two-byte `2^16` integral at `cols = 32` keeps 4 or 5 balanced bytes at round 12 and dies at round 13 | Measured | `analysis/higher-order-r1.json`; two position pairs, two trials; the one-byte control dies at round 12 | One width, two position pairs, two trials. Not a division-property proof. The bounded three-byte case is row 6c; other triples and wider widths are open |
| 6c | A bounded three-byte `2^24` integral at `cols = 32` dies at round 14, one round beyond the two-byte scan | Measured | `analysis/higher-order-3byte-r1.json`; one position triple, two trials, 16-round window, balance-only; controls die at 12 and 13 | One width, one triple, two trials. Not a division-property proof. The all-values counter was not recorded, and other triples and wider widths are open. `/256` margin is 10 rounds (1.71x), not 11 (1.85x) |
| 7 | The exact active-S-box minima are `f(5)=34`, `f(6)=45`, `f(7)=52`, `f(12)=90`, `f(24)=180` at `cols = 32` | Proven within the MILP relaxation | MILP lower bounds plus independently verified witnesses; `analysis/witness-cols32-r12.json`, `r24.json`; `tests/witness.test.js` | A witness certifies a support pattern, not a realisable differential; clustering is open |
| 8 | The width-independent floors are 150, 300 and 600 active S-boxes at 24, 48 and 96 rounds | Proven within the MILP relaxation | Column reduction mod 4 plus the exact 4-round value | Characteristic weight only, not differential probability |
| 9 | Concrete single-byte differentials never fall below the MILP model | Measured | `differential` in the recorded artifact; all `4*cols*255` pairs at `cols = 32` | A consistency check, not a proof of the bound |
| 10 | No fixed-delta rotational-XOR characteristic was found in the tested set | Measured | `rotationalXor`; 0/66 at 32/64/128 columns and at 48 rounds at 32; control 4/66 with constants removed | Exact constancy only, 8 samples, 7 bit rotations, 4 column rotations, 6 deltas. Probabilistic RX and related-key RX are open |
| 11 | A 10-bit input restriction reaches algebraic degree 10 by round 4, 5 and 9 at 32, 64 and 128 columns | Measured | `algebraicDegree`; 16 sampled output bits; first six rounds and final min/max recorded | Lower bound on sampled bits, not the full permutation. Larger subspaces and all output bits are open |
| 12 | A cluster would need 2^824 same-support trails to reach 2^-256, or 2^568 to reach 2^-512, from the 180-active witness | Arithmetic | `clustering`; 180 x 6 = 1080 trail bits | Existence is unproven; trails with other supports are not counted |
| 12b | An even-split single-trail boomerang would need 2^824 same-support quartets at `/256`, 2^1904 at `/256-H`, 2^1544 at `/512` and 2^3344 at `/1024` to reach 2^-256 | Arithmetic | `docs/06-cryptanalysis.md` §7e; exact 12- and 24-round minima plus the width-independent floors | Even split only; clusters in either half, asymmetric splits and the switch are not covered |
| 13 | IND-CCA and INT-CTXT for the duplex | Argued | Reduction sketch in `docs/07-mode-security.md` | Conditional on an ideal permutation; no concrete bound |
| 14 | MRAE for SIV, and CMT-1/CMT-4 for the commitment field | Argued | Reduction sketches in `docs/07-mode-security.md` | Conditional; multi-user and nonce-misuse cases are not closed |
| 14b | A Merkle-Damgard length-extension positive control succeeds, while a digest-only sponge resumption check fails | Tested | `tests/mode-attacks.test.js`; a SHA-256-compression toy and a guessed-capacity sponge attempt | The toy proves the attack mechanics; the sponge check is a negative control, not a proof that no extension attack exists |
| 15 | Keyed modes default to a table-free permutation and agree byte-for-byte with the table path | Measured | JavaScript and Rust tests; 32, 64 and 128 columns; Rust and the optional JS addon dispatch to AES-NI at every width when the CPU supports it; without AES-NI Rust keyed modes use the plane-resident bitsliced path at every supported width and the optional WebAssembly tier uses that plane path, vectorised with SIMD128, for whole-message operations (with pure JS table-free fallback) | No broad cache measurement; targeted Flush+Reload tests of all four S-box cache lines (row 15f) observe the expected table-path access. The fixed-versus-random timing result is row 15b. Not a constant-time proof; scalar table-free remains only for unsupported widths |
| 15b | A fixed-versus-random timing test does not find class-dependent timing in the Rust keyed permutation at 32, 64 and 128 columns, the direct plane paths at those widths, the tag comparison, or 50 JavaScript API workloads on the native, WebAssembly and pure tiers | Measured | `docs/17-side-channel.md`, `analysis/timing-r4.json`, `analysis/timing-r4.txt` (all-width Rust), `analysis/timing-js-native-r3.*`, `analysis/timing-js-wasm-r3.*`, `analysis/timing-js-pure-r3.*` (JavaScript tiers, 50 workloads), historical `analysis/timing-js-*-r2.*` (23 workloads) and targeted `analysis/timing-js-wasm-open-fail-1024-r2.json`, `analysis/timing-js-*-r1.*` (`/256`), `analysis/timing-r3.*` (AES-NI `/256`) and `analysis/timing-r2.*` (plane `/256`); `npm run timing:smoke`, `npm run timing:js:smoke` | One CPU and compiler, one input model, 20,000 samples; Rust pinned to CPU 0, JavaScript runs not pinned; JavaScript public API covers controls, `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and short frames at `/256` and `/1024`, and `ctEqual`; other failure positions, arbitrary malformed inputs, validation errors and masked implementations are untimed. r4 positive control `abs(t) = 246.38` and `334.54`, largest real `abs(t) = 2.66`; JavaScript r3 positive controls 198.15 to 251.18, negative control at most 2.89, largest real `abs(t)` 3.35 native, 3.02 wasm and 3.59 pure in the JSON runs (human maxima 3.34, 2.54 and 4.08), all 48 real workloads `no evidence` in all six runs; earlier r2 wasm human `open-fail-1024` cell `t = -4.76` was borderline and did not reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat (`-1.88`), and r3 repeated `open-fail-1024` with no evidence (wasm human `-1.79`, JSON `1.33`); the table path's null result is not a safety argument; separate targeted Flush+Reload tests cover all four Rust table S-box cache lines (row 15f) and are not a full cache audit; WebAssembly engine/JIT timing is included but not a constant-time guarantee; AES-NI is assumed data-independent |
| 15c | The optional N-API addon matches pure-JS outputs for every profile and operation, writes into an exact-size owned buffer, rejects tampered tags, and wipes that buffer on failed opens, length panics or typed-array creation errors | Tested | `tests/native.test.js`, `npm test`, `npm run native:build`, `cargo test --manifest-path native/Cargo.toml --release` (`OutputGuard` tests); `native/src/lib.rs` | Requires a built addon for the parity runs; one platform/ABI; pure JavaScript remains the reference; speed parity is not security evidence; zeroization is best-effort source-level cleanup, not exhaustive erasure (row 15e) |
| 15d | The optional WebAssembly tier loads through its env flags and exclusive path override, matches pure-JS outputs for every profile and operation, returns fresh exact-size owned buffers, rejects tampered tags, zeroes allocations, wipes deallocated memory and failed-open output, and its JS adapter wipes used scratch | Tested | `tests/wasm.test.js`, `npm test`, `npm run wasm:build`; `wasm/xha24_wasm.wasm` is a 104,531-byte module with no imports, exports the linear-memory ABI (15 exports), and requires SIMD128; `.cargo/config.toml` enables `+simd128` | Requires a built module and a SIMD128-capable engine for parity (otherwise falls back to pure JS); no AES-NI path; engine/JIT timing is included in the 50-workload public-API screen in row 15b and is not a constant-time guarantee; speed parity is not security evidence; wipes are best-effort and do not cover compiler/register/allocator/engine copies or caller-owned inputs (row 15e, [`17-side-channel.md`](17-side-channel.md) section 9) |
| 15e | Built-in paths perform best-effort source-level zeroization and scratch cleanup: Rust volatile wipes and drop impls, built-in sink wipe-on-failure, native `OutputGuard`, zeroed wasm alloc and dealloc wipe, whole-output wipe on failed wasm calls, adapter `finally` scratch wipes, and pure-JS scratch/temp/failed-plaintext wipes | Tested | `tests/wipe.test.js`, `tests/wasm.test.js`, Rust unit tests (`wipe`, sink, `failed_open_wipes_written_output`), native `OutputGuard` tests; [`17-side-channel.md`](17-side-channel.md) section 9 | Best-effort, not an exhaustive-erasure guarantee: Rust compiler temporaries, registers, allocator metadata/copies, JavaScript/WebAssembly engine internals, successful outputs and caller-owned inputs are outside it; custom `ByteSink` implementations inherit a no-op `wipe_written` and must discard or wipe unauthenticated output themselves; tests observe explicit wipe call sites, not all copies; no formal memory-hardening tool is present; not constant-time evidence |
| 15f | Targeted x86-64 Flush+Reload tests detect the expected secret-indexed cache-line access in one round of the table S-box path on all four S-box cache lines at 32, 64 and 128 columns, while table-free one-round and full scalar/plane permutation workloads show no evidence on those lines | Measured | `rust/src/bin/cache-timing.rs` (`xha24-cache-timing`), `npm run timing:cache`, `npm run timing:cache:smoke`; `docs/17-side-channel.md` sections 4.7 and 4.8; r2 `analysis/cache-timing-r2.txt`, `analysis/cache-timing-r2.json`, `analysis/cache-timing-r2-line0.json`, `analysis/cache-timing-r2-line1.json`, `analysis/cache-timing-r2-line3.json` (five separate 20,000-sample runs, 2,000 warm-up, CPU 0, 2026-12-28, 64-byte-aligned `SBOX`); historical r1 `analysis/cache-timing-r1.txt`, `analysis/cache-timing-r1.json` (two runs, CPU 0, 2026-12-25) | One Intel i5-6200U CPU, Windows 10 Pro 19045, rustc 1.100.1. r2 `--line N` targets each of the four 64-byte S-box lines (`SBOX + 0`, `64`, `128`, `192`) with 14 workloads per run: controls, `table-round*`, `ct-round*`, `ct-permute*` and `plane-permute*` at 32/24, 64/48 and 128/96 columns. `table-round*` class 0 uses the baseline S-box line and class 1 a random state covering the table; synthetic `control-leaky` and negative `control-constant` controls. All 15 `table-round*` cells report `LEAK` (`|t| = 208.569` to `355.319`); `control-leaky` `190.081` to `262.416`; `control-constant` `|t| <= 2.340`; all 45 table-free cells report `no evidence` (`|t| <= 3.54`; family maxima 3.54 `ct-round*`, 2.057 `ct-permute*`, 2.370 `plane-permute*`). The expected table leaks confirm the documented cache risk on all four S-box lines; not key recovery, not a full table-path cache audit, not a constant-time proof; non-S-box cache lines, a full table-path permutation, the `/256-H` 48-round schedule in this harness, Prime+Probe, other CPUs/engines, power, fault and speculative attacks remain open |
| 16 | Key generation, separation and rotation guidance | Guidance | `docs/11-key-and-nonce-management.md` | Not enforced by the API |
| 17 | Independent external review | Open | None | The largest gap |
| 18 | Frozen normative specification | Candidate only | `docs/03-spec-draft.md` is non-normative; [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) pins a hash manifest; [`19-conformance-candidate.md`](19-conformance-candidate.md) adds an internal runner and bundle | The candidate is not normative and has not been independently reviewed; any frozen-item change needs a new candidate |
| 18b | The conformance candidate runner, freeze manifest and deterministic specification bundle agree internally with the frozen hashes, KAT schema, Rust vector mix, derived round constants and vectors | Tested | `scripts/check-spec-freeze.js`, `scripts/conformance.js`, `scripts/spec-bundle.js`, `tests/conformance.test.js`, `analysis/spec-bundle-0.2.0-candidate.4.json`, [`19-conformance-candidate.md`](19-conformance-candidate.md); `npm run spec:check`, `npm run conformance`, `npm run spec:bundle:check` | 72 vector checks plus schema, determinism and tamper checks; `--impl` accepts another CommonJS module; all three checks run in CI and `spec:check` is in `npm run verify`; internal consistency only, the same project wrote the specification, vectors and implementation; not a standard, independent conformance test, review or timing test |
| 19 | Standardisation and deployment history | Open | None | No field history |
| 20 | Throughput against AES-GCM, SHA-2, SHA-3 and BLAKE3 | Measured | `docs/09-comparison.md`, `analysis/bench-rust-r4.json`, `analysis/bench-js-native-r1.json`, `analysis/bench-js-wasm-r4.json`, `analysis/bench-js-pure-r2.json` (earlier pure run `analysis/bench-js-pure-r1.json`; earlier wasm runs `analysis/bench-js-wasm-r3.json`, `analysis/bench-js-wasm-r2.json` and pre-SIMD128 baseline `analysis/bench-js-wasm-r1.json`) | With the optional JS addon or Rust, `/256` hash and seal are 1.5x to 1.7x slower than AES-256-GCM and the wider profiles 3x to 13x slower on this machine because all use AES-NI, which is not a design win. The portable WebAssembly tier records 51.79/30.71/15.69/27.26 MiB/s hash and 46.92/29.20/15.10/25.95 MiB/s seal for `/256`/`/512`/`/1024`/`/256-H` (medians, 64 KiB), about 1.2x to 1.7x its SIMD128 r2 run, 2.6x to 4.1x its pre-SIMD128 baseline, 5.4x to 9.2x faster than pure JS and 3.4x to 9.4x slower than the addon. Pure JS r2 records 8.70/5.03/2.79/5.07 MiB/s hash and 6.12/3.47/1.82/2.82 MiB/s seal, 21x to 71x slower than the addon; keyed modes rose about 5% to 57% from r1 while the unchanged hash table-path control fell 10.4 to 8.70 MiB/s (0.5 s vs 0.25 s samples and shared-host load). Remeasured 2026-12-22 for pure JS after the MixColumns local-load optimisation; Rust and wasm tiers remeasured 2026-12-18/20 |
| 21 | The recorded bounds, witnesses, partition floors and frozen vectors are internally consistent | Tested | `analysis/verify_evidence.js`, `npm run evidence`, `tests/evidence.test.js` | Internal consistency only; it does not verify the solver's lower-bound proofs or the security of the design |
| 22 | Every relative Markdown link in the packed artifact resolves | Tested | `scripts/check-pack.js`, `npm run pack:check`; `npm pack --dry-run` | Link integrity only; it does not check prose or unpublished repository material |

## 3. Open gaps

The following facts keep the design experimental:

1. There is no external cryptanalysis and no independent review.
2. The specification is a draft. A non-normative candidate with a hash
   manifest exists ([`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md)),
   and [`19-conformance-candidate.md`](19-conformance-candidate.md) adds an
   internal conformance runner and deterministic bundle, but it is not a
   standard and has not been independently reviewed; the runner and bundle are
   internal consistency and packaging checks.
3. There is no verified constant-time implementation. Fixed-versus-random
   timing measurements cover the Rust keyed and plane paths at 32, 64 and 128
   columns and 50 JavaScript public-API workloads (2 controls and 48 real) on
   the native, WebAssembly and pure tiers
   ([`17-side-channel.md`](17-side-channel.md)), including historical `/256`
   and 23-workload runs. They cover one machine and one input model; other
   failure positions, arbitrary malformed inputs, validation errors and masked
   implementations are untimed, one wasm human `open-fail-1024` cell in the r2
   run was borderline and did not reproduce. Targeted Flush+Reload cache tests
   (row 15f, [`17-side-channel.md`](17-side-channel.md) sections 4.7 and 4.8)
   observed the expected secret-indexed S-box line access on all four S-box
   cache lines at 32, 64 and 128 columns on the same CPU and found no evidence
   on those lines for `ct-round*`, `ct-permute*` and `plane-permute*`; they
   cover one CPU and one table alignment, not a full table-path permutation, a
   full cache audit or constant-time proof. The timing results are not a proof
   of constant-time execution.
4. There is no deployment history, no failure history and no standardisation.
5. The permutation is a conjecture, not a proven object.
6. The mode arguments are sketches, not machine-checked proofs.
7. Differential clustering, boomerang attacks and bit-based integral analysis
   are not closed.
8. Zeroization is best-effort source-level cleanup (row 15e): there is no
   verified exhaustive-erasure policy or independent memory-hardening tool for
   compiler temporaries, registers, allocator copies or JavaScript/WebAssembly
   engine internals.

A larger state, more rounds, a table-free path and a longer test suite do not
remove any of those facts. They make specific claims checkable. They do not make
the construction independently trusted.

## 4. Recent changes

- The round constants cover the full state and have full GF(2) rank at every
  profiled width. The coverage is design hygiene, not a proven attack fix.
- Keyed modes default to the table-free permutation. Rust and the optional
  N-API addon dispatch to AES-NI at every width on supporting CPUs; without
  AES-NI, Rust keyed modes use the plane-resident bitsliced path at every
  supported width. The optional WebAssembly tier has no AES-NI path and uses
  that SIMD128-vectorised plane path for whole-message operations. Built-in
  paths perform best-effort zeroization and scratch cleanup (row 15e).
- The exact trail bounds `f(5)=34`, `f(6)=45`, `f(7)=52`, `f(12)=90` and
  `f(24)=180` are closed by MILP lower bounds and verified witnesses.
- Rotational-XOR, algebraic-degree and clustering-budget scans were added, as
  were two-byte and bounded three-byte higher-order integrals. The three-byte
  scan at `cols = 32` moves the frontier to 14 rounds; `/256` keeps 10 rounds
  (1.71x) and `/256-H` keeps 34 (3.43x). The round-count decision is in
  [`14-round-count-decision.md`](14-round-count-decision.md).
- An even-split boomerang budget was added. Asymmetric splits and clusters
  remain open.
- A native MiniSat backend was added for rounds greater than 7. A timeout is
  `UNKNOWN`, never UNSAT, and `run_bounds.py` falls back to CP-SAT and merges
  certified bounds.
- A targeted x86-64 Flush+Reload cache-timing harness
  (`rust/src/bin/cache-timing.rs`, `xha24-cache-timing`, `npm run timing:cache`,
  `npm run timing:cache:smoke`) was added on 2026-12-25 and extended on
  2026-12-28, with no crypto-core, output, KAT, vector, profile or round-count
  change. The 2026-12-25 r1 runs (`analysis/cache-timing-r1.txt`,
  `analysis/cache-timing-r1.json`, two separate 20,000-sample runs pinned to
  CPU 0) target the single 64-byte line at `SBOX + 128`: `control-constant`
  `t = 0.44`/`0.130`, `control-leaky` `310.50`/`256.913`, `table-round`
  `348.92`/`343.338`, `ct-round` `-1.92`/`-0.103`, `plane-permute`
  `1.47`/`1.178`. The r2 harness aligns Rust `SBOX` to 64 bytes (layout only),
  adds `--line 0..3`, 32/64/128-column variants and full table-free scalar and
  plane permutations, and recorded five separate 20,000-sample runs pinned to
  CPU 0 on 2026-12-28 (`analysis/cache-timing-r2.txt`, `cache-timing-r2.json`,
  `cache-timing-r2-line0.json`, `cache-timing-r2-line1.json`,
  `cache-timing-r2-line3.json`). All 15 `table-round*` cells report `LEAK`
  (`|t| = 208.569` to `355.319`), controls behave (`control-leaky` `|t|` 190.081
  to 262.416, `control-constant` `|t| <= 2.340`) and all 45 table-free cells
  report `no evidence` (`|t| <= 3.54`). The cache tests cover one CPU and one
  table alignment; they are not key recovery, a full table-path cache audit or
  a constant-time proof (row 15f, sections 4.7 and 4.8).
- Fixed-versus-random timing harnesses cover every supported Rust keyed and
  plane path at 20,000 samples (`analysis/timing-r4.*`) and 50 JavaScript
  public-API workloads (2 controls and 48 real) on the native, WebAssembly and
  pure tiers (`analysis/timing-js-*-r3.*`; historical 23-workload
  `analysis/timing-js-*-r2.*` and `/256` `analysis/timing-js-*-r1.*`).
  Positive controls are detected (r3 `abs(t) = 198.15` to `251.18`), all six
  r3 runs reported no evidence for every real workload, and the largest real
  `abs(t)` was 4.08 (pure human `seal-256h`; JSON maxima 3.35 native, 3.02
  wasm and 3.59 pure). One wasm human `open-fail-1024` cell in the earlier r2
  run was borderline at `t = -4.76` and did not reproduce in the JSON run
  (`1.25`) or a 60,000-sample targeted repeat (`-1.88`); r3 repeated the
  workload with no evidence (`-1.79` human, `1.33` JSON). The timing runs are
  one-machine screens, not constant-time proofs. See
  [`17-side-channel.md`](17-side-channel.md).
- The pure-JavaScript `mixColumnsPlanes` local-load optimisation on 2026-12-22
  changed no output bytes, profiles, round counts or frozen vectors.
  `analysis/bench-js-pure-r2.json` records keyed modes about 5% to 57% above
  `analysis/bench-js-pure-r1.json` (0.5 s vs 0.25 s samples and different
  shared-host load; the unchanged hash table-path control fell from 10.4 to
  8.70 MiB/s), leaving pure JavaScript 5.4x to 9.2x slower than the WebAssembly
  tier and 21x to 71x slower than the addon. The pure timing r2 run is
  consistent (`permute-keyed` about 9.2 us JSON vs 11.5 us r1 human), but these
  are single-run shared-host measurements.
- Best-effort zeroization and scratch cleanup were added across Rust, the
  native addon, the WebAssembly ABI/adapter and pure JavaScript, with unit and
  integration tests. The wipes are source-level cleanup, not exhaustive
  erasure.
- A non-normative specification freeze candidate was recorded in
  [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md). It pins the v0.2
  specification and both vector files by SHA-256 and states what is not frozen.
  A non-normative conformance candidate runner and deterministic specification
  bundle were added in [`19-conformance-candidate.md`](19-conformance-candidate.md):
  `npm run conformance` checks the manifest, KAT/Rust schemas, derived round
  constants and 72 vector checks, and `npm run spec:bundle:check` verifies the
  99,264-byte bundle artifact `analysis/spec-bundle-0.2.0-candidate.4.json`
  (SHA-256 `426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`),
  now included in the package. `npm run spec:check`, `npm run conformance` and
  `npm run spec:bundle:check` run in CI as consistency gates, and `spec:check`
  is included in `npm run verify`. The tools are internal consistency and
  packaging checks, not a standard, independent review or conformance test.
- Earlier accelerator work (the plane-resident permutation, AES-NI at `/256`
  and then all widths, the N-API addon and the WebAssembly tier) is recorded in
  [`05-implementation-notes.md`](05-implementation-notes.md) and
  [`09-comparison.md`](09-comparison.md). It changed no output bytes, KAT,
  differential record, profile or round count.

## 5. Non-claims

- No claim above AES-256, SHA-2, SHA-3 or BLAKE3 in assurance.
- No claim of production readiness.
- No claim that the table-free path is constant-time.
- No claim that the permutation is secure.
- No claim that the internal evidence audit in
  [`15-assurance-case.md`](15-assurance-case.md) is independent assurance. It
  checks consistency; it does not add reviewers.

## 6. What would improve the evidence

The sequence is the same as in `docs/12-security-comparison.md` section 7:

1. Freeze a normative specification and publish immutable vectors. A
   non-normative hash-pinned candidate exists in
   [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md), with an
   internal conformance runner and deterministic bundle in
   [`19-conformance-candidate.md`](19-conformance-candidate.md); the normative
   freeze remains open.
2. Obtain independent cryptanalysis of the permutation and the modes.
3. Close boomerang, clustering and bit-based integral analysis, extend the
   higher-order integral scan to three bytes and the wider widths, cover
   asymmetric boomerang splits, and extend the rotational-XOR and
   algebraic-degree scans.
4. Measure the implementation with dudect or an equivalent tool on more
   platforms and engines, extend the targeted cache test to a full table-path
   permutation, non-S-box cache lines and other cache attacks, add power and
   fault tests and public-API timing for other failure positions and arbitrary
   malformed inputs, and add a masked implementation. Fixed-versus-random
   measurements now cover the Rust keyed and plane paths at 32, 64 and 128
   columns and 50 JavaScript public-API workloads (2 controls and 48 real) on
   the native, WebAssembly and pure tiers in
   [`17-side-channel.md`](17-side-channel.md); targeted Flush+Reload tests
   cover all four table S-box lines at 32, 64 and 128 columns, reporting the
   expected table-path line access and no evidence for one-round table-free and
   full scalar/plane permutation table-free workloads (sections 4.7 and 4.8).
   Non-S-box cache lines, the `/256-H` 48-round schedule in the cache harness,
   error paths, power, other engines and masked coverage remain open.
5. Add multi-user and nonce-misuse arguments for the modes.
6. Publish the results, including negative ones, and wait for others to attack
   them.
7. Accumulate time without a break.

Until then, the description is experimental research with reproducible
evidence, not a production cipher.

## 7. Reproducing

    npm test                              # unit, KAT, mode and witness tests
    npm run evidence                      # bounds, witness, partition and KAT audit
    npm run spec:check                    # recompute the freeze candidate SHA-256 manifest
    npm run conformance                   # non-normative manifest, schema, constants and 72 vector checks
    npm run spec:bundle:check             # verify deterministic spec/vector bundle bytes
    npm run timing:smoke                  # Rust timing self-test
    npm run timing:js:smoke               # JavaScript timing self-test
    npm run timing:cache:smoke            # Flush+Reload cache harness self-test
    npm run timing:cache                  # Flush+Reload S-box cache test, --line 0..3 (x86-64)
    npm run check                         # repository consistency checks
    npm run cryptanalysis                 # full scan, writes analysis/cryptanalysis-r1.json
    npm run cryptanalysis:higher-order    # two-byte integral, writes analysis/higher-order-r1.json
    npm run cryptanalysis:3byte           # bounded three-byte integral, about 18 minutes
    npm run bounds:test                   # MILP harness tests
    npm run verify-trail                  # independent witness check
    npm run rust:test                     # Rust unit tests
    npm run rust:kat                      # Rust against the JavaScript vectors
    npm run diff                          # randomised JavaScript/Rust differential check

The recorded artifact for the current round is
`analysis/cryptanalysis-r1.json`; the analysis document is
`docs/06-cryptanalysis.md`.
