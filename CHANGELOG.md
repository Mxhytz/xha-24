# Changelog

All notable changes are recorded here. The project is pre-alpha: a minor bump
may change output bytes and therefore every frozen vector.

## Unreleased

### Removed

- Cleaned up repository documentation on 2026-12-21 with no code, output, KAT,
  vector, profile or round-count change. Removed the repository-only `tought/`
  directory, rewrote the former review-disposition document as
  `docs/16-open-issues.md`, removed the abandoned research planning notes
  (`research/directions.md`, `research/future-directions.md`) and the
  future-work sections, and tightened `README.md`, `STRUCTURE.md`,
  `docs/README.md` and the evidence and assurance documents. `npm run research`
  still runs the dual-sponge prototype.

### Changed

- Bumped `@mxhytz/xha-24` to `0.2.2` on 2026-12-28 with the four-line
  cache-timing extension, aligned `SBOX`, r2 evidence artifacts and updated
  documentation. `src/index.js` reports version `0.2.2`; the non-normative spec
  bundle was regenerated with the updated
  package metadata (99,264 bytes, SHA-256
  `426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`); the
  pinned candidate inputs and vectors are unchanged. The recorded hash was
  updated in `README.md`, `STRUCTURE.md`, `analysis/README.md`, `docs/13` and
  `docs/19`.
- Extended the x86-64 Flush+Reload cache-timing harness
  (`rust/src/bin/cache-timing.rs`) on 2026-12-28 to cover all four S-box cache
  lines with `--line N` (`0..3`, default `2`; baseline line 0, or line 2 when
  targeting line 0), three width profiles (32/24, 64/48 and 128/96 columns) and
  14 workloads per run, including full table-free scalar (`ct-permute*`) and
  plane (`plane-permute*`) permutations, with no crypto-core, output, KAT,
  profile, round-count or frozen-vector change. Rust `SBOX` is now 64-byte
  aligned (`AlignedSbox`), changing memory layout only so the 256-byte table
  occupies exactly four cache lines. Five separate 20,000-sample runs pinned to
  CPU 0 on 2026-12-28 (`analysis/cache-timing-r2.txt`, `cache-timing-r2.json`,
  `cache-timing-r2-line0.json`, `cache-timing-r2-line1.json`,
  `cache-timing-r2-line3.json`) recorded all 15 `table-round*` cells as `LEAK`
  (`|t| = 208.569` to `355.319`), `control-leaky` `|t|` 190.081 to 262.416,
  `control-constant` `|t| <= 2.340` and all 45 table-free cells as `no evidence`
  (`|t| <= 3.54`). This is one CPU and one table alignment; it does not cover a
  full table-path permutation, non-S-box cache lines, the `/256-H` 48-round
  schedule in this harness, other cache attacks or other CPUs/engines, and is
  not key recovery, a full cache audit or a constant-time proof. Updated
  `docs/17-side-channel.md` (new section 4.8; historical r1 remains section
  4.7), `docs/13-evidence-ledger.md`, `docs/15-assurance-case.md`,
  `docs/10-production-readiness.md`, `docs/12-security-comparison.md`,
  `docs/09-comparison.md`, `docs/08-adversarial.md`,
  `docs/05-implementation-notes.md`, `docs/07-mode-security.md`,
  `docs/16-open-issues.md`, `README.md`, `SECURITY.md`, `analysis/README.md`,
  `STRUCTURE.md`, `rust/README.md`, `native/README.md` and `wasm/README.md`.
- Published `@mxhytz/xha-24@0.2.1` on 2026-12-26 with the full GitHub-tracked
  source tree in the npm package: the `files` allowlist now includes the Rust,
  native, WebAssembly, C++, analysis, research, test and workflow sources while
  excluding local build artifacts (`target/`, `minisat-build/`, object files,
  executables, `__pycache__`) and the untracked overview PDF. `src/index.js`
  now reports version `0.2.1`, and the non-normative spec bundle was regenerated
  with the updated package metadata (99,264 bytes, SHA-256
  `46433bde97769f2845564afef4ddc263b447eb822ce2d3578e2630a305a85591`); the
  pinned candidate inputs and vectors are unchanged. The recorded hash was
  updated in `README.md`, `STRUCTURE.md`, `analysis/README.md`, `docs/13` and
  `docs/19`.
- Added a targeted x86-64 Flush+Reload cache-timing harness
  (`rust/src/bin/cache-timing.rs`, `xha24-cache-timing`, `npm run timing:cache`,
  `npm run timing:cache:smoke`) on 2026-12-25 with no crypto-core, output, KAT,
  profile, vector or round-count change. Two separate 20,000-sample runs pinned
  to CPU 0 (`analysis/cache-timing-r1.txt`, `analysis/cache-timing-r1.json`)
  target the 64-byte line at `SBOX + 128`: `control-constant` reports
  `t = 0.44`/`0.130`, `control-leaky` detects the synthetic line access at
  `t = 310.50`/`256.913`, `table-round` observes the expected secret-indexed
  S-box line access at `t = 348.92`/`343.338`, and table-free `ct-round` and
  `plane-permute` report no evidence on that line (`t = -1.92`/`1.47` and
  `-0.103`/`1.178`). This is one CPU, one cache line, one round at 32 columns
  and one 32-column plane permutation; it is not key recovery, a full cache
  audit or a constant-time proof. Updated `docs/17-side-channel.md`,
  `docs/13-evidence-ledger.md`, `docs/15-assurance-case.md`,
  `docs/10-production-readiness.md`, `docs/12-security-comparison.md`,
  `docs/09-comparison.md`, `docs/08-adversarial.md`,
  `docs/05-implementation-notes.md`, `docs/07-mode-security.md`,
  `docs/16-open-issues.md`, `README.md`, `SECURITY.md`, `analysis/README.md`,
  `STRUCTURE.md`, `rust/README.md`, `native/README.md` and `wasm/README.md`.
- Extended the JavaScript timing harness on 2026-12-23 to 50 workloads and
  recorded six r3 artifacts (`analysis/timing-js-{native,wasm,pure}-r3.{txt,json}`)
  with no crypto-core, output, KAT, profile, vector or round-count change. The
  50 workloads (2 controls and 48 real) cover `permuteCT`, `seal`, `open`,
  SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC
  failure screens at `/256`, malformed SC version and short frames at `/256`
  and `/1024`, and `ctEqual`; every rejection workload validates that both
  classes return `null`. Separate human and JSON runs at 20,000 samples across
  the native, WebAssembly and pure tiers detected positive controls from
  `abs(t) = 198.15` to `251.18`, kept the negative control at or below `2.89`,
  and reported `no evidence` for every real workload in all six runs (largest
  real `abs(t) = 4.08`, pure human `seal-256h`; largest real JSON `abs(t)` 3.35
  native, 3.02 wasm, 3.59 pure). The earlier r2 wasm human `open-fail-1024`
  cell (`t = -4.76`) was repeated with no evidence (`t = -1.79` human, `1.33`
  JSON). Updated `docs/17-side-channel.md`, `docs/05-implementation-notes.md`,
  `docs/08-adversarial.md`, `docs/09-comparison.md`,
  `docs/10-production-readiness.md`, `docs/12-security-comparison.md`,
  `docs/13-evidence-ledger.md`, `docs/15-assurance-case.md`,
  `docs/16-open-issues.md`, `docs/19-conformance-candidate.md`, `README.md`,
  `analysis/README.md` and `STRUCTURE.md`. These are one-machine screening
  measurements, not a constant-time proof or a cache test.
- Wired the non-normative consistency checks into CI and the local verify
  sequence on 2026-12-23 with no frozen-file, output, KAT, profile or
  round-count change. `npm run spec:check`, `npm run conformance` and
  `npm run spec:bundle:check` now run in the JavaScript and Windows CI jobs and
  the publish workflow, and `spec:check` was added to `npm run verify`. The
  timing harness remains a manual check, not a CI gate. The gates check
  internal consistency only; they do not make the candidate normative or
  replace independent review.
- Added a non-normative conformance candidate runner and deterministic
  specification bundle on 2026-12-22 with no change to output bytes, KATs,
  frozen vectors, profiles or round counts. `scripts/conformance.js`
  (`npm run conformance`, `--impl`, `--json`) verifies the three-hash manifest
  in `docs/18-spec-freeze-candidate.md`, the `tests/kat.json` schema and
  profile coverage, the 48-record Rust vector mix, the splitmix64 round
  constants and all 48 operation vectors (72 vector checks). `scripts/spec-bundle.js`
  (`npm run spec:bundle`, `npm run spec:bundle:check`) builds and verifies the
  deterministic `xha-24-spec-bundle/1` artifact
  `analysis/spec-bundle-0.2.0-candidate.4.json` (99,264 bytes, SHA-256
  `acddd17c71a9b6f70aa705f87b37e4b7e536d3ec65d9ef8b4dc845283c87c4fc`), now
  included in the npm package. Added `docs/19-conformance-candidate.md` and
  `tests/conformance.test.js` (9 tests); `npm test` now runs 239 tests and
  `npm run verify` includes both new checks. These are internal consistency and
  packaging checks, not a standard, independent conformance test, security
  review or constant-time test.
- Extended the JavaScript timing harness on 2026-12-22 to 23 workloads without
  changing the crypto core or any output: controls, `permute-keyed*` and
  `seal`/`open` at all four profiles, `open-fail-{256,1024}` (first vs last tag
  byte flipped), SIV/commit/SC seal/open at `/256`, and `ct-eq`. Recorded
  human and JSON runs for the native, WebAssembly and pure tiers
  (`analysis/timing-js-*-r2.{txt,json}`; JSON schema adds top-level `profiles`
  and per-result `profile`/`cols`/`rounds`). Positive controls were detected in
  all six runs (`smallest abs(t) = 197.07`), the negative control stayed below
  `1.17`, and all JSON real-workload cells were `no evidence` (largest real
  `abs(t)` 2.73 native, 1.94 wasm, 1.92 pure). The wasm human `open-fail-1024`
  cell was borderline (`t = -4.76`) and did not reproduce in the JSON run
  (`1.25`) or a targeted 60,000-sample repeat
  (`analysis/timing-js-wasm-open-fail-1024-r2.json`, `t = -1.88`); it is
  recorded as non-reproduced, not as proof of constant-time execution. Updated
  `docs/17-side-channel.md`, `docs/09-comparison.md`,
  `docs/10-production-readiness.md`, the evidence and assurance documents.
- Optimised the pure-JavaScript table-free `mixColumnsPlanes` in
  `src/permutation.js` on 2026-12-22 to load each 32-column chunk once into
  locals and write all eight output planes in one pass. Output bytes, KATs,
  profiles, round counts and frozen vectors are unchanged. The 64 KiB
  benchmark `analysis/bench-js-pure-r2.json` (0.5 s samples) records keyed modes
  about 5% to 57% above `analysis/bench-js-pure-r1.json` (0.25 s samples;
  shared-host load moved the unchanged hash table-path control down from 10.4
  to 8.70 MiB/s): `seal-256` 5.84 to 6.12, `seal-512` 3.15 to 3.47,
  `seal-1024` 1.29 to 1.82 and `seal-256h` 1.88 to 2.82 MiB/s. Pure JavaScript
  is now about 5.4x to 9.2x slower than the WebAssembly tier and 21x to 71x
  slower than the native addon on this machine; it remains far below the
  400 MiB/s target. The pure timing r2 run is consistent (`permute-keyed` about
  9.2 us in JSON vs 11.5 us in the r1 human pass), but these are single-run
  shared-host measurements, not a controlled speed claim.
- Hardened secret cleanup on 2026-12-21 without changing output bytes, KATs,
  differential records, frozen vectors, profiles or round counts. Rust now has
  volatile-store wipe helpers (`rust/src/wipe.rs`) with a compiler fence;
  `Duplex`, `Sponge` and the wasm `PlaneState` wipe owned state on drop; mode
  internals wipe expected tags, derived keys, temporary buffers, stack scratch
  and failed plaintexts; `ByteSink::wipe_written` wipes built-in
  `Vec<u8>`/`SliceSink` output on failed opens (default no-op for custom sinks).
  The N-API addon wipes the freshly allocated ArrayBuffer backing store on
  authentication failure, length panic or typed-array creation error via
  `OutputGuard`. The WebAssembly ABI zero-initializes `xha24_alloc`, wipes in
  `xha24_dealloc`, and wipes the whole output slice on failed calls;
  `src/wasm.js` wipes the used linear-memory scratch region in `finally` on
  success, failure, throw and before reallocation. Pure JavaScript wipes
  permutation scratch arrays, padded/keyed/commitment inputs, expected
  tags/commitments, temporary outputs and failed-open plaintexts in `finally`
  blocks without wiping caller inputs. Added `tests/wipe.test.js`, wasm
  ABI/adapter wipe tests (using the internal `_createBackend` test hook), Rust
  mode/sink/wipe tests and native `OutputGuard` tests; the suite then had 227
  tests (226 pass and 1 skipped without the native addon). The rebuilt
  `wasm/xha24_wasm.wasm` is 104,531 bytes (SHA-256
  `8727570c220417dbfa57279f074c0785eb6a9b4c2cc5ebbe8e6682cbe4327f94`, 15
  exports, no imports) and `native/xha24_native.node` is 259,584 bytes (SHA-256
  `130cc20d30a68003fca6a0a3df67f5b991566e7567834ac0f70e43b8b6e0d11a`). These
  wipes are best-effort source-level cleanup, not exhaustive erasure or a
  constant-time proof: compiler temporaries, registers, allocator copies,
  JavaScript/WebAssembly engine internals and caller-owned inputs remain outside
  scope; see `docs/17-side-channel.md` section 9.
- Extended the side-channel timing evidence on 2026-12-21 with no crypto-core,
  profile, round-count or output change. `rust/src/bin/timing.rs` now covers
  every supported width for the keyed and direct plane paths
  (`permute-keyed*`, `permute-plane*`), the `/256-H` profile and top-level
  `profiles` plus per-result `cols`/`rounds` JSON schema. Recorded runs
  `analysis/timing-r4.txt` and `analysis/timing-r4.json` (20,000 samples,
  pinned to CPU 0, separate human/JSON runs) detected the positive control at
  `abs(t) = 246.38` and `334.54` and reported no class-dependent timing for any
  real workload, with largest real `abs(t) = 2.66`. Added
  `scripts/timing-js.js` (`npm run timing:js`, `npm run timing:js:smoke`) to time
  the `/256` public API (`permuteCT`, `seal`, `ctEqual`) on the native,
  WebAssembly and pure tiers with symmetric input preparation and control
  measurement; `analysis/timing-js-native-r1.*`, `timing-js-wasm-r1.*` and
  `timing-js-pure-r1.*` record 20,000-sample runs (not affinity-pinned) with
  positive controls 127.07 to 411.90 and largest real `abs(t) = 2.47`, all no
  evidence. `docs/17-side-channel.md` and the comparison, readiness, ledger,
  assurance and accelerator documents were updated with the bounded scope: these
  are screening measurements, not constant-time proofs; wider public API modes,
  error paths and cache timing are untested; and AES-NI is assumed
  data-independent.
- Optimised the optional WebAssembly tier with WebAssembly SIMD128 on
  2026-12-20. `rust/src/bitslice_wasm.rs` holds each 32-column chunk's eight
  bitplanes in `v128` registers across the round schedule, caches
  pre-transposed round constants, absorbs the S-box NOT gates into the round
  constants, uses a reduced MixColumns network, fused SIMD transpose and rate
  networks, and keeps a `PlaneState` across blocks in whole-message sponge and
  duplex operations. The `/1024` profile transposes into a row layout
  (`transpose_4x4_planes`) so each `v128` holds one row's 128 columns of a
  plane; ShiftRows becomes a per-row 128-bit rotation fused into the S-box
  output and MixColumns uses streaming XOR steps without lane shuffles. The
  `/512` profile packs rows 0/1 and 2/3 into 64-bit lanes
  (`chunks_to_pairs512`) with a fused shift and streaming mix, while `/256`
  keeps the chunk layout. `.cargo/config.toml` enables
  `target-feature=+simd128` for `wasm32-unknown-unknown`, so `npm run wasm:build`
  enables it automatically; engines without SIMD128 reject the module and fall
  back to pure JavaScript. The module rebuilt at that step was 101,732 bytes
  and still had no imports; the zeroization rebuild recorded above is 104,531
  bytes. Output bytes, the 48 KATs, the 256 differential records, profiles and
  round counts are unchanged. `analysis/bench-js-wasm-r4.json` records 64 KiB
  medians of 51.79 / 30.71 / 15.69 / 27.26 MiB/s hash and 46.92 / 29.20 / 15.10 /
  25.95 MiB/s seal for `/256`, `/512`, `/1024` and `/256-H`; the changed `/512`
  and `/1024` paths improve by about 1.01x to 1.14x over
  `analysis/bench-js-wasm-r3.json`, while the unchanged `/256` and `/256-H`
  paths moved down 3% to 7% with shared-host load. Against the retained SIMD128
  `analysis/bench-js-wasm-r2.json` run that is about 1.2x to 1.7x, about 2.6x to
  4.1x the pre-SIMD128 `analysis/bench-js-wasm-r1.json` baseline, about 5x to
  14x pure JavaScript and 3.4x to 9.4x slower than the native addon; it remains
  far below the 400 MiB/s target. V8's 16 x64 vector registers cannot hold the
  32-vector `/1024` state or the 16-vector `/512` state plus S-box temporaries
  without spills, and SIMD128 has no AES round instruction, so matching the
  native AES-NI tier is not reachable without AES instructions or nonportable
  host imports.
- Extended the AES-NI permutation to every supported profile width on
  2026-12-18: `permute_inner::<32, 8>`, `<64, 16>` and `<128, 32>` serve
  `/256`, `/512` and `/1024` (and `/256-H`) on x86-64 CPUs with `aes`,
  `sse4.1` and `avx`. Without those features, keyed modes now fall back to the
  plane-resident bitsliced path, generalized here to 32, 64 and 128 columns;
  hash/XOF fall back to the table path, and the scalar table-free path remains
  only for unsupported widths. Output bytes, the 48 KATs, the 256
  differential records and the frozen vectors are unchanged. The new record
  `analysis/bench-rust-r4.json` reports keyed permutations of 701.5 / 402.6 /
  119.7 MiB/s and seals of 433.0 / 171.5 / 57.7 MiB/s for `/256`, `/512` and
  `/1024` (and 224.4 / 210.0 MiB/s hash/seal for `/256-H`). This supersedes the
  `/256`-only throughput rows in `analysis/bench-rust-r3.json`; see `docs/09`
  §1.5 and `docs/17`.
- Added an optional WebAssembly accelerator tier under `wasm/`, built from the
  same Rust core and selected by `src/native.js` when the N-API addon is absent
  or disabled, before pure JavaScript. The module has no imports, exposes a
  linear-memory ABI, and returns fresh exact-size JavaScript-owned outputs or
  `null` on authentication failure. WebAssembly has no AES round instruction,
  so it runs the portable bitsliced plane-resident permutation at 32, 64 and 128
  columns (also generalized in `rust/src/bitslice.rs`); `xha24_sponge_hash` uses
  the table-free sponge path too. Controls: `XHA24_NO_WASM=1`/`true` disables
  it, `XHA24_NO_ACCEL=1`/`true` disables both tiers, `XHA24_WASM_PATH` is an
  exclusive override, and an invalid `XHA24_NATIVE_PATH` still skips
  WebAssembly as an exclusive native override. Output bytes, profiles and round
  counts are unchanged. `analysis/bench-js-wasm-r1.json` (pre-SIMD128; see the
  2026-12-20 entry) records medians of
  15.87 / 7.42 / 4.36 / 9.81 MiB/s hash and 15.81 / 7.48 / 4.34 / 9.70 MiB/s
  seal for `/256`, `/512`, `/1024` and `/256-H` on a 64 KiB message, about 1.2x
  to 5x pure JavaScript and 12x to 31x slower than the native addon; it remains
  far below the 400 MiB/s target.
- Added an optional N-API accelerator for the JavaScript API under `native/`,
  wrapping the same Rust AES-NI core and selected from `src/native.js`. It
  loads `native/xha24_native.node` or a platform prebuild, can be disabled with
  `XHA24_NO_NATIVE=1`/`true`, treats `XHA24_NATIVE_PATH` as an exclusive
  override, and dispatches whole-message operations only when the built-in
  permutation is pristine. Outputs are written directly into V8-owned
  `ArrayBuffer`s and authentication failures return `null`. The addon changes
  no profile, round count or output byte; `analysis/bench-js-native-r1.json`
  records 485.9 / 420.8 / 417.6 MiB/s for `/256` hash / seal / open, while
  `/512`, `/1024`, `/256-H`, SIV, commit/SC and pure JavaScript remain below
  the 400 MiB/s target (`analysis/bench-js-pure-r1.json`).
- The pure-JavaScript table-free path is measured at roughly twice the table
  path on 64 KiB inputs (about 4.96 versus 9.26 MiB/s for a `/256` seal), not
  the earlier 7x and 20x figures; the throughput documents were corrected.
- Benchmark protocol standardized in `scripts/bench.js` and
  `scripts/compare-bench.js`: 3 warmup calls, `--runs N` timed samples per case
  (default 3), median reported with best kept in JSON, and `--kib N` message
  size for the slow pure-JS fallback. Both scripts detect and label the active
  JS mode as `JS+native`, `JS+wasm` or `JS pure` from the loader rather than
  assuming it.
- Added a runtime-dispatched AES-NI `/256` permutation (`rust/src/aesni.rs`).
  One XHA round is `AESENC(P'(x ^ rc), 0)`, where `P'` is a constant byte
  pre-shuffle and the round constant folds into the next `AESENC` key. The path
  is selected on `aes`, `sse4.1` and `avx`; the plane-resident path remains the
  fallback, and `unsafe` is confined to the one module. It is byte-identical to
  the scalar permutation at rounds 0 to 4, 8, 12, 24 and 48 and through the 48
  KATs, the 256-record differential corpus and the frozen vectors. The `/256`
  keyed permutation moved from 33.8 to 669.1 MiB/s, hash to 523.9 MiB/s and
  `seal` to 397.9 MiB/s in `analysis/bench-rust-r3.json`, taken from idle on a
  15 W CPU that throttles; see `docs/09` §1.5 and `docs/17`.
- The sponge hash now streams full rate-sized blocks straight from the caller's
  buffer and pads only a stack-sized tail, removing the whole-message allocation
  and copy. Output bytes are unchanged. Measured together with the AES-NI path
  in `analysis/bench-rust-r3.json`.
- The Rust table-free S-box path is now inlined deterministically
  (`sbox_ct`, `gf_inv_ct`). This fixes a codegen split found by the new timing
  harness: the harness measured vectorised code while the throughput benchmark
  measured scalar code. The `/256` table-free permutation moved from 0.358 to
  about 5.1 MiB/s and the `/256` table-free seal from 0.156 to about 2.6 MiB/s.
  Output bytes, KATs and differential records are unchanged. The keyed-mode
  throughput claims in `README.md`, `docs/02`, `docs/05`, `docs/09`, `docs/12`
  and `rust/README.md` were corrected.
- The Rust `/256` keyed path was made plane-resident across all 24 rounds (the
  AES-NI path above supersedes it on CPUs with the extensions and it remains
  the fallback; the plane permutation was later generalized to 64 and 128
  columns as well). The
  state stays in eight `u128` bitplanes, the S-box core uses the Boyar-Peralta
  circuit adapted from BearSSL's MIT-licensed `br_aes_ct_bitslice_Sbox`, GF(2^8)
  squaring is a linear bitplane map, and the 128-byte transpose is a SWAR 8x8
  transpose paid only at the sponge boundary. `/512` and `/1024` used the scalar
  table-free fallback at that point, superseded by the wider plane path above.
  The `/256` keyed permutation moved from 5.09 to
  33.8 MiB/s and `seal` from 2.63 to 16.5 MiB/s, within 1.3x of the table
  permutation. Output bytes, the 48 KATs, the 256-record differential corpus and
  the frozen vectors are unchanged. Recorded in `analysis/bitslice-r2.json` and
  `analysis/bench-rust-r2.json`; discussed in `docs/09` §1.4.
- Trail-bound evidence tightened. The 12-round minimum at `cols = 32` is now
  exact: `f(12) = 90`, by the `2 x f(6)` partition bound plus a verified 90
  trail (`analysis/witness-cols32-r12.json`), down from the previous best of 95.
- The 24-round minimum at `cols = 32` is now exact as well: `f(24) = 180`, by
  the `4 x f(6)` partition bound plus a verified 180 trail
  (`analysis/witness-cols32-r24.json`). The previous best trail was 240. Both
  exact trails sit at 7.5 active S-boxes per round.
- Added `analysis/windows-cols32.json`, the proven small-round window table used
  to guide the `--target 180` run.
- Added exact columns-4 minima for 5 and 6 rounds (`f_4(5) = 26`, `f_4(6) = 30`)
  to `analysis/bounds-cols4.json`, which strengthens the width-direction check
  `f_4 < f_32`.

### Tooling

- Added `scripts/build-native.js` (`npm run native:build`) to build the N-API
  addon and copy the release cdylib to `native/xha24_native.node`, plus
  `native/README.md` documenting the loader contract, exposed operations and
  security limits. `package.json` includes the addon documentation, source and
  built binary in the packed artifact and adds the `native:build` script.
- Added `scripts/build-wasm.js` (`npm run wasm:build`) to build the WebAssembly
  module and copy it to `wasm/xha24_wasm.wasm`, plus `wasm/README.md`
  documenting the loader contract, ABI, build and security limits.
  `package.json` includes the wasm documentation and built module in the packed
  artifact and adds the `wasm:build` script.
- Added `tests/native.test.js`: child-process checks for `XHA24_NO_NATIVE=1`
  and `true`, invalid `XHA24_NATIVE_PATH` override fallback to pure JS, bypass
  for a custom/non-pristine `permuteFn`, pure-JS byte parity across profiles,
  direct-write buffer properties, tamper rejection and override loading.
- Added `tests/wasm.test.js`: child-process checks for `XHA24_NO_NATIVE=1` and
  `true` selecting WebAssembly, `XHA24_NO_WASM`/`XHA24_NO_ACCEL` disabling it,
  exclusive `XHA24_WASM_PATH` override and fallback, non-pristine `permuteFn`
  bypass, pure-JS byte parity across profiles and operations, fresh exact-size
  owned output buffers, empty messages and tamper rejection. The suite totaled
  223 tests at that point.
- Added the `analysis/bench-js-native-r1.json`, `analysis/bench-js-wasm-r1.json`,
  `analysis/bench-js-pure-r1.json` and `analysis/bench-rust-r4.json` throughput
  artifacts.
- `scripts/mutation-smoke.js` disables both accelerators so injected JavaScript
  faults are actually exercised.
- Added `rust/src/bin/aesni-bench.rs` (`xha24-aesni-bench`), a focused
  rounds-sweep benchmark with a `rounds = 0` baseline, an AESENC-only floor
  probe and a `--hash` length fit. Added `--runs N` to `xha24-bench` so a cell
  can report the best of N passes. `xha24-bitslice` also reports the AES-NI
  permutation when the CPU supports it. All are measurement helpers, not gates.
- Added `scripts/check-spec-freeze.js` and `npm run spec:check` to recompute the
  SHA-256 manifest in `docs/18-spec-freeze-candidate.md`. It is a manual check,
  not a per-push gate.
- Added `rust/src/bin/timing.rs` (`xha24-timing`), a dudect-style
  fixed-versus-random timing harness with constant and synthetic-leak controls,
  trimmed Welch t-tests, human and JSON output, a `--batch` sustained mode, and
  a `--self-test` that fails if the positive control is missed or the negative
  control reports a leak. Added `npm run timing` and `npm run timing:smoke`.
  The harness is deliberately not a per-push CI gate.
- Added a bitsliced S-box spike: `rust/src/sbox.rs` gains 128-byte bitplane
  transpose, `a^254` inversion and affine map on eight `u128` planes, with two
  tests covering all 256 input values. `rust/src/bin/bitslice.rs` and
  `npm run bitslice` measure it. Recorded result in
  `analysis/bitslice-r1.json`: 202.1 MiB/s for the plane-resident core against
  134.4 MiB/s scalar table-free (1.50x) and 854.7 MiB/s for the table path. The
  full row with naive transposes is 20.4 MiB/s, so the first spike does not
  justify S-box-only bitslicing. The follow-up run in `analysis/bitslice-r2.json`
  supersedes these numbers with the optimised transpose and Boyar-Peralta
  circuit; see the entry above. No output byte changed.
- Fixed the native C++ active-S-box driver in `analysis/cpls/main.cpp`. A
  MiniSat timeout or `INDET` is now `UNKNOWN`, never UNSAT; the parent process
  enforces a wall-clock deadline because this MiniSat build ignores `-cpu-lim`
  on Windows; CNF/result paths are unique; and the unused global `atLeast`
  encodings were removed to avoid hundreds of thousands of auxiliary variables.
- `analysis/run_bounds.py` now uses CP-SAT for rounds at most 7 and a bounded
  C++ attempt followed by CP-SAT fallback for rounds greater than 7. Results are
  merged without weakening either bound, and re-running a non-optimal row keeps
  a better cached incumbent or lower bound instead of replacing it with a worse
  result.
- Added a bounded three-byte higher-order integral scan
  (`npm run cryptanalysis:3byte`, about 18 minutes). At `cols = 32`, over
  positions 0, 32 and 1, all `2^24` texts and two trials, the balanced frontier
  dies at round 14, one round beyond the two-byte scan. `/256` therefore has 10
  rounds (1.71x) and `/256-H` 34 (3.43x) against the strongest integral tested.
  The result fires the round-count trigger; `/256` stays at 24 in this revision
  to hold the output bytes and frozen vectors. Recorded in
  `analysis/higher-order-3byte-r1.json`, `docs/06` §4c and `docs/14`.
- Updated `docs/14-round-count-decision.md`: `/256` stays at 24 rounds in this
  revision, and the bounded three-byte integral leaves a 1.71x margin. The
  three-byte result fires the trigger that reopened the decision; 26 rounds
  (1.86x) and 28 rounds (the 2x point) are documented but not adopted. The
  appendix keeps the exact code, test, KAT and documentation change list for a
  future revisit.
- Recorded the 12- and 24-round hybrid runs in `analysis/bounds-cols32.json`.
  CP-SAT improved the 12-round incumbent to 95 and the 24-round incumbent to
  190 but did not close either optimisation gap within 300 s. The exact values
  `f(12) = 90` and `f(24) = 180` still rest on the partition bound plus the
  verified 90 and 180 witnesses, not on those incumbents.

### Added

- Added a Merkle-Damgard length-extension positive control and a digest-only
  sponge resumption check to `tests/mode-attacks.test.js`. The positive control
  forges an extended message on a 32-byte-chain toy; the XHA-24 sponge has no
  resumable state in its `cols`-byte digest. This closes the executable-control
  item in `docs/08`; it is not a security proof.
- `docs/17-side-channel.md` and the recorded runs `analysis/timing-r1.txt`,
  `analysis/timing-r1.json` and `analysis/bench-rust-r1.json`. At 20,000 samples
  on an Intel i5-6200U, the Rust table-free permutation and tag comparison
  showed no class-dependent timing, while the synthetic leak was detected at
  `abs(t) > 200`. The post-integration rerun is `analysis/timing-r2.*` and
  `analysis/bench-rust-r2.json`; it reports `permute-keyed` at `abs(t) = 0.46`
  with the positive control at `abs(t) = 229.5`. The AES-NI rerun is
  `analysis/timing-r3.*` and `analysis/bench-rust-r3.json`: `permute-keyed`
  reports `abs(t) = 1.96` and `0.11` in two pinned runs, with the positive
  control above 260. These are one machine and one input model, not a constant-time
  proof, and there is no cache-timing test; the AES-NI path also assumes the
  hardware AES unit is data-independent.
- `docs/18-spec-freeze-candidate.md`, a non-normative hash-pinned snapshot of
  the v0.2 specification, `tests/kat.json` and `rust/tests/vectors.txt`, with
  SHA-256 manifest, frozen and non-frozen scope, reconciliation checks and
  change-control rules. It is a checkpoint, not a standard. Candidate.2
  re-pins the specification after the three-byte result changed its prose;
  candidate.3 re-pinned it after item 8 recorded all-width AES-NI, the optional
  addon and the timing scope; candidate.4 re-pins it after the plane-resident
  fallback was generalized to every width and the optional WebAssembly tier was
  recorded. Both vector hashes are unchanged from candidate.1 in each revision.
- `analysis/python_reference.py`, a third implementation written from
  `docs/03-spec-draft.md` using only the Python standard library. It matches all
  72 frozen vectors. Writing it exposed two spec ambiguities, the hard-coded
  24-round loop and the 16-byte round-constant loop, which are now corrected.
  `analysis/test_python_reference.py` pins the 72 checks and verifies that a
  corrupted vector is reported. This is a cross-check, not independent
  assurance: the same project wrote the specification and the vectors.
- `scripts/check-pack.js` and `npm run pack:check`. The check resolves every
  relative Markdown link in the file list from `npm pack --dry-run`, so a link
  to a repository-only directory cannot ship broken. It found three more such
  links in `docs/README.md` (`research/` and `rust/` in addition to
  `analysis/`).
- `tests/cli.test.js` and CLI key sources `XHA24_KEY`, `--key-file` and
  `--key-hex-file`. Keys are no longer accepted as positional arguments, so they
  do not appear in shell history or the process list.
- CI now has separate Python, C++ and Windows jobs. The Python job runs the
  third implementation and the bounds tests; the C++ job builds the native
  driver and runs a small MiniSat smoke test; Windows runs the JavaScript suite
  and both hygiene checks.
- `npm run mutation:smoke` injects three faults into the permutation paths and
  requires the frozen-vector tests to catch them. It is a smoke check, not a
  mutation score. `npm run coverage` prints Node's built-in coverage report.
- `npm run verify` now includes `bounds:test`, `mutation:smoke`, `python:test`
  and `pack:check`.
- A review disposition document covering the internal review findings, the
  checks added in response and the items deliberately left open. It was
  replaced by the open-issues register in `docs/16-open-issues.md` during the
  documentation cleanup. The review was never treated as independent
  assurance.
- Cross-profile and cross-mode negative tests in `tests/robustness.test.js`:
  `/256` frames under `/512` and the reverse, plain AEAD against SIV,
  commitment against SC, and a trailing byte on a SIV frame.
- A replay and protocol-context section in `docs/11-key-and-nonce-management.md`.
  It records that key identifiers, profile identity, application context and
  replay rejection are deployment responsibilities, and that SIV determinism
  leaks equality.
- `docs/15-assurance-case.md` and `analysis/verify_evidence.js`. The audit
  checks every bounds row, independently verifies every recorded witness,
  recomputes the 12- and 24-round partition floors, and confirms that the
  windows table, the AES 4x4 validation values and the frozen KATs agree with
  the claims they support. Run it with `npm run evidence`.
- `tests/evidence.test.js` and negative controls in `tests/witness.test.js`.
  The witness checker is now tested against corrupted trails, and the evidence
  audit is tested against a witness below a proven bound, a fake optimum and a
  weakened partition floor.
- A native `--window-bounds` test in `analysis/test_run_bounds.py`; the Python
  harness now has 26 tests, including the bounded solver and the window
  constraint path.
- An exhaustive MDS test in `tests/primitives.test.js`: all 69 square minors of
  the MixColumns matrix are nonzero, the implementation matches the matrix on
  every scalar multiple of each basis vector in a column, and all 15
  active-column supports reach branch number 5. This is the structural
  assumption behind the active-S-box model, checked mechanically instead of
  asserted.

### Documentation

- The specification's round loop is now written `0 .. n_r - 1`, and
  `AddRoundConstant` covers `0 .. 4*cols - 1`, matching the code at every width.
  The commitment paragraph separates the output size from the security target.
- `README.md`, `docs/03`, `docs/05`, `docs/09`, `docs/10` and `index.d.ts` use
  `tableFree`, document the deprecated alias, and state that keys must be bytes.
- The CLI examples use `XHA24_KEY`, `--key-file` or `--key-hex-file`; no example
  places a key on argv.
- `analysis/README.md`, `STRUCTURE.md`, `docs/13` and `docs/15` describe the
  Python cross-check, its 72-vector scope and its independence limit.
- Packaged documentation no longer links to repository-only directories.
  `docs/README.md` and the review disposition now name `analysis/`,
  `research/` and `rust/` as plain paths, because `package.json` publishes
  `docs/` but not those directories. `npm run check` does not inspect the
  packed artifact; `npm run pack:check` does.
- `SECURITY.md` no longer points at a nonexistent `package.json` contact. It
  says that no private email channel is currently published and tells reporters
  not to send secrets to a public issue.
- `docs/11-key-and-nonce-management.md` now says never to fall back from
  `commitOpen` or `scOpen` to `open`: a committing frame contains a complete
  AEAD or SIV ciphertext, so a fallback can recover plaintext without checking
  the commitment.
- `npm run evidence` now calls itself a consistency check and labels the solver
  results "model-relative optima". The values are exact in the active-S-box
  model, not proofs about the real permutation.

### Security

- The `tableFree` option replaces `constantTime` as the supported spelling.
  `constantTime` remains a deprecated alias that selects the same path; supplying
  both names with different values is an error. The old name promised a property
  the implementation does not prove, so the documentation and types now say
  "table-free", not "constant-time".
- Key arguments reject strings. A string is still a valid message, AD or KDF
  label, but a passphrase-shaped key would otherwise silently become its UTF-8
  bytes. `open`, `sivOpen`, `commitOpen` and `scOpen` validate the key before
  returning `null` for a short or malformed frame, so a programmer error is not
  hidden by an authentication failure.
- XOF, MAC and KDF output lengths must be non-negative safe integers.
  `Sponge.squeeze` and `randomBytes` enforce the same rule as defense in depth,
  so a negative, fractional, infinite or above-`MAX_SAFE_INTEGER` length raises
  `InvalidArgumentError` before an allocation. This is validation, not a byte
  cap; callers that accept untrusted sizes must still bound them.
- Round-constant schedule replaced. Each round now XORs a full-state block of
  `4 * cols` bytes from splitmix64, a counter-based generator whose integer
  multiplies make it nonlinear over GF(2). The old schedule used 16 bytes in
  row 0 from a 64-bit xorshift, which is linear over GF(2). Coverage moves from
  12.5% / 6.25% / 3.1% to 100% at every width, and the recorded GF(2) rank
  becomes 24/24, 48/48 and 96/96 (previously 64/96 at `/1024`). Every frozen
  vector is regenerated. This is design hygiene: differential, linear and
  integral arguments are unchanged because constants cancel in differences.
- Rust keyed modes (`mac`, `kdf`, `seal`, `open`, `siv`, `commit`, `sc`) now
  default to the table-free permutation, matching the JavaScript keyed path.
  Output bytes are unchanged. Hash and XOF keep the table path. This is
  implementation hardening, not a constant-time guarantee.

### Added

- Tests for width-scaled constants and the per-width prefix-stream property.
- Rotational-XOR scan in `analysis/cryptanalysis.js`. It tests 66
  rotation/delta candidates at 32, 64 and 128 columns, plus the 48-round
  profile, and records the column-rotation constant defect. The exact
  fixed-delta characteristic is absent; the constants-removed control still
  detects the four column rotations with zero input difference.
- Algebraic-degree scan. A 10-bit input subspace and 16 output bits are measured
  by Mobius transform round by round. Max degree reaches 10 at rounds 4, 5 and
  9 for 32, 64 and 128 columns; every sampled bit is at degree 9 or 10 at the
  profile round. This is a lower bound on sampled bits, not a full-state proof.
- Clustering budget. The 180-active witness gives 1080 trail bits; reaching
  2^-256 needs 2^824 same-support trails and reaching 2^-512 needs 2^568.
  Existence is unproven.
- Higher-order integral scan, `npm run cryptanalysis:higher-order`. It varies
  two bytes over `2^16` texts at `cols = 32`, with a one-byte control and two
  position pairs. The control dies at round 12; both two-byte pairs die at
  round 13. The artifact is `analysis/higher-order-r1.json`.
- Even-split boomerang budget in `docs/06-cryptanalysis.md` §7e. A single-trail
  boomerang at `/256` would need 2^824 same-support quartets to reach 2^-256;
  the other profiles need 2^1904, 2^1544 and 2^3344. Asymmetric splits and
  clusters are not covered.
- `docs/13-evidence-ledger.md`, a claim-by-claim status table with proven,
  measured, argued and open labels, and a scope column.

### Findings

- Periodic trails are not cheaper. The period-2 and period-4 restricted optima
  at 24 rounds are both exactly 240 (10 active bytes per round), worse than the
  best open trail at 180. Recorded as a negative result.
- The integral death is tracked by the all-values counter, not by the first zero
  of the balanced counter. The all-values counter reaches zero at 12, 23 and 44
  rounds, matching the frontier model 12, 22.67 and 44 within one round. The
  balanced counter's first zero at `cols = 128` is round 50, after which it
  flickers at the chance rate; it is not a second death. The 2x margin claim is
  now stated against the frontier, with the observed 23-round `/512` death
  giving 2.09x.
- The two-byte integral tightens the narrowest margin. At `cols = 32` the
  strongest tested frontier is 13 rounds, not 12, so `/256` has 11 rounds
  (1.85x) and `/256-H` 35 rounds (3.69x). The 2x rule is a heuristic and is not
  met at `/256` against this scan. The wider widths were not two-byte scanned.

## 0.2.0

### Added

- `XHA-24/256-H`, a high-margin profile: the `/256` state at 48 rounds, with a
  4.00x one-byte integral margin instead of 2.00x.
- 48 frozen KAT vectors, including the high-margin profile at every function.
- Spreadsheet-free cryptanalysis records for the 48-round profile under
  `integral.cols32r48` and `constants.cols32r48`.
- TypeScript declarations in `index.d.ts`.
- Public error classes: `XhaError`, `InvalidProfileError`,
  `InvalidArgumentError`, `InvalidKeyError`, `InvalidNonceError`.
- Deterministic property fuzzing in `tests/fuzz.test.js`.
- `npm run diff`, a randomised JavaScript versus Rust differential check over
  256 records, wired into CI and `npm run verify`.
- `docs/10-production-readiness.md`, a gap analysis with explicit blockers.
- `docs/11-key-and-nonce-management.md`, a key and nonce policy that the library
  does not enforce.
- `docs/12-security-comparison.md`, an axis-by-axis comparison with AES-256,
  SHA-256, SHA-3 and BLAKE3, including where XHA-24 loses.
- `research/`, an isolated area for hash experiments, with the `XHA-24-DS`
  coupled dual-lane sponge prototype, its diffusion tests, and a directions note
  with candidate hash constructions and kill criteria.
- `STRUCTURE.md`, a map of the repository and where new work belongs.
- `npm run verify` for the full local check sequence.

### Changed

- Keyed public modes (`mac`, `kdf`, `seal`, `open`, `sivSeal`, `sivOpen`,
  `commitSeal`, `commitOpen`, `scSeal`, `scOpen`) default to the table-free
  permutation. `{ constantTime: false }` selects the table path for
  benchmarking. Unkeyed `hash` and `xof` keep the table path by default because
  their input is public, and also accept `{ constantTime: true }`.
- Every public mode rejects a `rounds` option that differs from the profile.
  An exact match is a no-op.
- `constantTime` must be a boolean and the option bag must be an object, so a
  truthy non-boolean cannot silently select the table path.
- Numeric array inputs are validated as integers in 0..255 instead of being
  silently reduced modulo 256.
- Failed AEAD, SIV, commit and SC opens wipe the recovered plaintext buffer
  before returning null.
- Benchmark and comparison scripts enumerate `PROFILES`, so new profiles
  cannot be omitted by accident.
- The cryptanalysis script keys multi-schedule results by width and rounds, so
  a second profile at the same width cannot overwrite the first.

## 0.1.0

Initial research release: permutation, hash, XOF, MAC, KDF, AEAD, SIV, commit
and the `XHA-24-SC` frame, with a JavaScript reference, a Rust cross-check and
frozen known-answer vectors.
