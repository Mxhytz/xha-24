# Repository structure

This file maps the repository: what each directory is for, what is generated,
and where new work belongs. The project is a research repository, so the
structure separates the public primitive from experiments, evidence and
accelerators.

## Top level

```
xha-24/
├── src/            public primitive: permutation, sponge, modes, API
├── tests/          tests for the public primitive
├── research/       one isolated dual-lane sponge prototype
├── analysis/       cryptanalysis code, MILP models and result files
├── rust/           second implementation for cross-checking and measurement
├── native/         optional N-API accelerator wrapping the Rust AES-NI core
├── wasm/           optional WebAssembly accelerator wrapping the Rust software core
├── scripts/        generators, benchmarks, hygiene and test runners
├── bin/            command-line interface
├── docs/           design, specification, evidence and operations
├── .cargo/         target config enabling SIMD128 for the wasm build
└── .github/        CI and publish workflows
```

The public API is `src/index.js`. Anything outside `src/` is evidence, tooling,
a second implementation, an accelerator or a prototype. It is not a supported
primitive.

## `src/`: public primitive

| File | Purpose |
|---|---|
| `index.js` | Public API, profiles, option validation, error exports |
| `permutation.js` | Round function, table and table-free paths, wiped scratch |
| `sbox.js` | AES S-box, GF(2^8) arithmetic, table-free S-box |
| `sponge.js` | Padding, sponge, hash, XOF, MAC, KDF |
| `aead.js` | Duplex AEAD |
| `siv.js` | SIV mode |
| `commit.js` | Committing AEAD |
| `sc.js` | `XHA-24-SC` framed profile |
| `util.js` | Byte conversion, hex, constant-time compare, wipe |
| `errors.js` | Public error classes |
| `native.js` | Accelerator loader (N-API addon first, then WebAssembly), env flags, pristine-permutation gate |
| `wasm.js` | WebAssembly loader and linear-memory adapter with scratch wipes, `XHA24_NO_WASM`/`XHA24_WASM_PATH`, internal `_createBackend` test hook |

Do not add a new primitive here without a frozen specification, vectors and
review.

## `tests/`: public primitive tests

The runner is `scripts/run-tests.js`, invoked by `npm test`. It runs every
`tests/*.test.js` file. Generated vectors live in `tests/kat.json`.

| File | Scope |
|---|---|
| `primitives.test.js` | S-box, permutation, padding, hash, XOF, MAC, KDF |
| `modes.test.js` | AEAD, SIV, commit, `XHA-24-SC` |
| `api.test.js` | Profiles, options, errors, version, strict input validation |
| `robustness.test.js` | Malformed verifier input |
| `kat.test.js` | Frozen vectors and single-bit tamper rejection |
| `mode-attacks.test.js` | Executed mode-level attacks |
| `fuzz.test.js` | Seeded property fuzzing |
| `native.test.js` | Addon disable/override loader paths, pure-JS parity, direct-write and tamper checks |
| `wasm.test.js` | WebAssembly loader flags/override/fallback, pure-JS parity, fresh output, tamper, ABI allocation/deallocation/failure wipes and adapter scratch wipes |
| `wipe.test.js` | Pure-JS scratch, temporary and failed-plaintext wipe checks with instrumented child processes |
| `conformance.test.js` | Non-normative conformance runner, KAT/Rust vector schema, manifest tamper and spec bundle determinism checks |
| `helpers.js` | Deterministic generator and profile list |

## `research/`: isolated prototype

`research/` contains one experiment, `XHA-24-DS`, a coupled dual-lane sponge. It
has its own tests (`npm run research`) and does not run in `npm test` or
`npm run verify`. It is not part of the public API and is not a security claim.

| Path | Purpose |
|---|---|
| `README.md` | What the prototype is and how to run it |
| `dual-sponge.md` | Construction, measured results and limits |
| `dual-sponge.js` | Prototype implementation |
| `dual-sponge.test.js` | Consistency and diffusion tests |

## `analysis/`: cryptanalysis and evidence

| Path | Purpose |
|---|---|
| `README.md` | How the analysis works and how to reproduce it |
| `milp_active_sboxes.py` | CP-SAT model for active S-box bounds |
| `run_bounds.py` | Bound runner with CP-SAT/C++ backend selection |
| `test_run_bounds.py` | Floor-rule, merge and native-binary tests |
| `cpls/` | Optional C++ CNF generator and MiniSat driver |
| `verify_trail.js` | Independent check of a solver witness |
| `verify_evidence.js` | Audit of bounds, witnesses, partition floors and frozen vectors |
| `python_reference.py` | Third implementation written from the specification, with a KAT verifier |
| `test_python_reference.py` | Pins the 72 checks and the verifier's failure path |
| `reduce_width.js` | Column-reduction lemma on a witness |
| `cryptanalysis.js` | Symmetry, subspace, integral, higher-order integral, differential, rotational-XOR, algebraic-degree and clustering scans |
| `bounds-*.json`, `witness-*.json` | Generated bound results and trail witnesses |
| `cryptanalysis-r1.json`, `higher-order-*.json` | Generated scan results |
| `bitslice-r*.json` | Bitsliced S-box and plane-permutation benchmark spikes |
| `spec-bundle-0.2.0-candidate.4.json` | deterministic specification/vector bundle (99,264 bytes, SHA-256 `426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`) |
| `timing-r*.txt`, `timing-r*.json` | Rust timing runs |
| `timing-js-*-r1.txt`, `timing-js-*-r1.json`, `timing-js-*-r2.txt`, `timing-js-*-r2.json`, `timing-js-*-r3.txt`, `timing-js-*-r3.json` | JavaScript public-API timing runs for the native, WebAssembly and pure tiers (r1 `/256`; r2 23 workloads; r3 50 workloads) |
| `timing-js-wasm-open-fail-1024-r2.json` | targeted wasm 60,000-sample repeat |
| `cache-timing-r1.txt`, `cache-timing-r1.json` | historical targeted x86-64 Flush+Reload cache-timing runs (one line; run A human, run B JSON, 2026-12-25) |
| `cache-timing-r2.txt`, `cache-timing-r2.json`, `cache-timing-r2-line0.json`, `cache-timing-r2-line1.json`, `cache-timing-r2-line3.json` | targeted x86-64 Flush+Reload cache-timing runs (all four S-box lines, 14 workloads across three widths; run A human line 2, runs B/C/D/E JSON, 2026-12-28) |
| `bench-rust-r*.json`, `bench-js-*-r*.json` | Recorded throughput runs |
| `bench-js-pure-r2.json` | pure-JavaScript throughput after the MixColumns local-load optimisation |

Generated files are evidence. Rerun the script rather than editing them by hand.
The timing, cache, bitslice and benchmark artifacts are raw output from the
binaries in `rust/` or, for `timing-js-*`, from `scripts/timing-js.js`; they
are records, not build inputs.

## `rust/`: second implementation

The Rust crate cross-checks the JavaScript implementation and measures the
design rather than the interpreter. Keyed modes (MAC, KDF, AEAD, SIV, commit and
SC) default to the table-free permutation, matching the JavaScript keyed path.
On x86-64 CPUs with `aes`, `sse4.1` and `avx`, every profile width dispatches
to AES-NI. Without those features, keyed modes fall back to the plane-resident
bitsliced path at every supported width (32, 64 and 128 columns), which the
WebAssembly tier also uses (vectorised with SIMD128). Hash and XOF use the same
all-width AES-NI dispatch and keep the table path as the scalar fallback. The
dispatch is implementation hardening, not a constant-time guarantee.

| Path | Purpose |
|---|---|
| `src/lib.rs` | Profiles and public API |
| `src/aesni.rs` | AES-NI permutation for 32, 64 and 128 columns, with runtime feature check |
| `src/bitslice.rs` | Plane-resident permutation for 32, 64 and 128 columns, keyed/fast dispatch and fallbacks |
| `src/bitslice_wasm.rs` | SIMD128 plane-resident permutation and `PlaneState` for wasm32 |
| `src/sbox_bp.rs` | Boyar-Peralta S-box circuit on bitplanes, with the BearSSL MIT notice |
| `src/wipe.rs` | Volatile-store zeroization helpers and compiler fence |
| `src/sink.rs` | `ByteSink`/`SliceSink` output handling and `wipe_written` failure cleanup |
| `src/bin/kat.rs` | Known-answer and vector harness |
| `src/bin/bench.rs` | Throughput measurement |
| `src/bin/aesni-bench.rs` | Rounds sweep, AESENC-only floor and hash fit |
| `src/bin/timing.rs` | Fixed-versus-random timing harness for all widths and modes with controls |
| `src/bin/cache-timing.rs` | Targeted x86-64 Flush+Reload cache-timing harness for all four S-box lines and 32/64/128-column workloads, with controls |
| `src/bin/bitslice.rs` | S-box and plane-permutation benchmark |
| `tests/vectors.txt` | Generated vectors for the KAT harness |
| `Cargo.toml` | Crate manifest |

## `scripts/`: tooling

| Script | Purpose |
|---|---|
| `run-tests.js` | Run the public test suite |
| `check.js` | Repository hygiene, links, em dashes, version sync |
| `check-pack.js` | Resolve Markdown links against the `npm pack` file list |
| `check-spec-freeze.js` | Verify the SHA-256 manifest in the spec freeze candidate (workspace consistency gate in CI and `npm run verify`) |
| `conformance.js` | Non-normative conformance candidate runner: manifest, schemas, derived constants and 72 vector checks |
| `spec-bundle.js` | Deterministic specification/vector bundle builder and `--check` verifier |
| `mutation-smoke.js`, `mutation-preload.js` | Break one permutation path or constant and require the KAT to fail |
| `timing-js.js` | JavaScript public-API fixed-versus-random timing harness (50 workloads) for the native, WebAssembly and pure tiers |
| `gen-kat.js` | Regenerate `tests/kat.json` |
| `gen-rust-vectors.js` | Regenerate `rust/tests/vectors.txt` |
| `differential-rust.js` | Randomised JavaScript versus Rust check |
| `build-native.js` | Build the optional N-API addon and copy it to `native/xha24_native.node` |
| `build-wasm.js` | Build the optional WebAssembly module and copy it to `wasm/xha24_wasm.wasm` |
| `bench.js` | JavaScript throughput (native addon if loaded, else WebAssembly, else pure JS) |
| `compare-bench.js` | Comparison against baseline primitives with detected JS mode labels |
| `analyse-diffusion.js` | Influence and diffusion table |
| `check-connectivity.js` | Linear-layer connectivity |

Scripts are not imported by the public API.

## `native/`: optional N-API accelerator

`native/` is a thin N-API wrapper around the Rust AES-NI core. It is not the
reference implementation and does not change any profile, round count or output
byte. `native/README.md` records the loader contract, exposed operations and
security limits.

| Path | Purpose |
|---|---|
| `README.md` | Loader contract, exposed operations, build and limits |
| `Cargo.toml`, `Cargo.lock`, `build.rs` | Addon crate manifest, lockfile and Windows N-API import-library lookup |
| `src/lib.rs` | N-API wrappers with direct-write outputs, `OutputGuard` failure wipes and `available()` |
| `xha24_native.node` | Built addon copied by `npm run native:build` (platform-specific) |
| `prebuilds/<platform>-<arch>/` | Optional conventional prebuild location searched by `src/native.js` |
| `target/` | Cargo build output, regenerated and ignored |

## `wasm/`: optional WebAssembly accelerator

`wasm/` is a portable WebAssembly module built from the same Rust core and
wrapped by a small linear-memory ABI in `wasm/src/lib.rs`. `src/native.js` loads
it when the N-API addon is unavailable or disabled, before falling back to pure
JavaScript. It has no AES-NI path and uses the SIMD128-vectorised bitsliced
plane-resident permutation for 32, 64 and 128 columns from
`rust/src/bitslice_wasm.rs`; an engine without SIMD128 falls back to pure
JavaScript. It does not change any profile, round count or output byte.
`wasm/README.md` records the loader contract, ABI, exposed operations and security
limits.

| Path | Purpose |
|---|---|
| `README.md` | Loader contract, ABI, build and limits |
| `Cargo.toml`, `Cargo.lock` | Crate manifest and lockfile, depending on `../rust` |
| `src/lib.rs` | Raw linear-memory ABI wrappers with zeroed allocation, deallocation wipes and failed-output wipes |
| `xha24_wasm.wasm` | Built module copied by `npm run wasm:build` (portable, no imports, requires SIMD128, 104,531 bytes) |
| `target/` | Cargo build output, regenerated and ignored |

The repository `.cargo/config.toml` enables `-C target-feature=+simd128` for
`wasm32-unknown-unknown`; an external `RUSTFLAGS` overrides Cargo config.

## `docs/`: design, evidence and operations

Read `docs/README.md` for the grouped index. The numbering is deliberate:

- `01` to `04`: problem, plan, specification and capacity bound.
- `05` to `09`: implementation, cryptanalysis, mode arguments, attacks and
  comparison.
- `10` to `12`: production readiness, key and nonce policy, and security
  comparison.
- `13`: evidence ledger.
- `14`: the decision to keep `/256` at 24 rounds.
- `15`: internal assurance case and evidence audit.
- `16`: open issues that keep the project experimental.
- `17`: side-channel timing and bounded zeroization/scratch cleanup.
- `18`: non-normative specification freeze candidate.
- `19`: non-normative conformance candidate runner and deterministic spec bundle.

`docs/03-spec-draft.md` is kept in sync with the code. A behaviour change is a
specification change in the same edit.

## `bin/`: command line

`bin/xha24.js` is the CLI. It calls the public API and has no separate crypto.
Keyed commands take the key from `XHA24_KEY`, `--key-file` or `--key-hex-file`;
a key is never accepted as a positional argument.

## Root files

| File | Purpose |
|---|---|
| `README.md` | Entry point, quick start, status |
| `STRUCTURE.md` | This map |
| `CHANGELOG.md` | Release history |
| `CONTRIBUTING.md` | Change requirements |
| `SECURITY.md` | Reporting and scope |
| `LICENSE` | MIT |
| `package.json` | Scripts, exports, version |
| `index.d.ts` | TypeScript declarations |
| `.editorconfig` | Editor defaults |
| `.gitignore` | Ignored build output |

## Generated and ignored files

- `tests/kat.json`
- `rust/tests/vectors.txt`
- `analysis/bounds-*.json`, `analysis/witness-*.json`
- `analysis/cryptanalysis-r1.json`, `analysis/higher-order-*.json`
- `analysis/bench-*.json`, `analysis/timing-js-*-r2.*`, `analysis/timing-js-*-r3.*`
- `analysis/timing-r4.*`, `analysis/cache-timing-r1.*`, `analysis/cache-timing-r2.*`, `analysis/cache-timing-r2-line*.json`
- `analysis/spec-bundle-*.json`
- `rust/target/`, `native/target/`, `wasm/target/`
- `native/xha24_native.node` after `npm run native:build`
- `wasm/xha24_wasm.wasm` after `npm run wasm:build`

Regenerate them with the script named in the relevant README. Do not treat a
generated file as a source of truth.

## Where new work belongs

| Work | Location |
|---|---|
| Bug fix in the public primitive | `src/` plus `tests/` plus `docs/03` |
| New analysis result | `analysis/` plus a note in `docs/06` |
| New mode or profile | Design note first, then `docs/03`, then `src/` |
| New hash experiment | A separate prototype under `research/`, with its own tests |
| Performance measurement | `scripts/` plus `docs/09` |
| JS native accelerator | `native/` plus `src/native.js`, `scripts/build-native.js`, `tests/native.test.js` |
| JS WebAssembly accelerator | `wasm/` plus `rust/src/bitslice_wasm.rs`, `.cargo/config.toml`, `src/wasm.js`, `src/native.js`, `scripts/build-wasm.js`, `tests/wasm.test.js` |
| Side-channel measurement | `rust/src/bin/timing.rs`, `rust/src/bin/cache-timing.rs`, `scripts/timing-js.js` plus `docs/17` |
| Conformance candidate or bundle | `scripts/conformance.js`, `scripts/spec-bundle.js`, `tests/conformance.test.js`, `docs/19`, `analysis/spec-bundle-*.json` |
| Zeroization or scratch cleanup | Rust `wipe`/`sink`, the affected tier, `tests/wipe.test.js` or `tests/wasm.test.js`, and `docs/17` section 9 |
| Operational policy | `docs/10` or `docs/11` |
| Repository change | `STRUCTURE.md` and the affected README |

A new idea does not enter `src/` until it has an argument, vectors and review.
