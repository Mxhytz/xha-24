# Production readiness

Status: **not production ready.** This document records why, what is already in
place, and what would have to change before any deployment claim could be made.

It exists because "production readiness" is a stricter bar than "the tests
pass". For a cryptographic primitive it includes external review, a frozen
specification, a constant-time implementation on the target platform, key and
nonce management, versioning, and an incident process. XHA-24 has some of those
pieces and lacks the rest.

## 1. What production readiness means here

A symmetric primitive is ready for a production system only when all of the
following are true. The list is deliberately conservative.

1. **Independent review.** At least one review by people who did not design it,
   covering the permutation, the modes, the reduction sketches and the code.
2. **Frozen specification.** A normative document with no open choices, plus
   published test vectors that independent implementations reproduce.
3. **Constant-time implementation.** No secret-indexed memory access and no
   secret-dependent branch on every platform the product ships, verified by a
   side-channel review or a tool, not only by reading the source. A timing
   measurement is evidence, not a proof.
4. **Key management.** A stated key lifetime, key derivation and separation
   policy, rotation procedure, and a nonce policy that survives misuse.
5. **Failure behaviour.** Authentication failures return a single opaque
   failure, never partial plaintext or a distinguishing error, and temporary
   secrets are erased as far as the runtime allows.
6. **Versioning and migration.** A stable wire format, a version byte or an
   explicit profile identifier, and a documented way to retire a profile.
7. **Operational evidence.** Reproducible builds, CI on every change, fuzzing,
   differential testing across implementations, and a disclosure process.
8. **No unresolved design blockers.** Every open cryptanalytic question is
   either answered or explicitly accepted with a bound.

## 2. Gap matrix

| Area | Current state | Required for production | Status |
|---|---|---|---|
| External review | None | Independent cryptanalysis and code review | **Blocker** |
| Specification | Draft plus a non-normative hash-pinned candidate (`docs/18`), a conformance runner (`docs/19`) and a deterministic spec/vector bundle; still moving | Frozen normative spec with immutable test vectors | **Partial** |
| Permutation evidence | MILP bounds, one-byte, two-byte and bounded three-byte integral scans, symmetry and subspace scans, fixed-delta rotational-XOR and 10-bit algebraic-degree spot checks, clustering budget | Exact round counts, boomerang and clustering analysis, bit-based integral analysis, four-byte and wider-width higher-order scans, full RX and algebraic degree | **Partial** |
| Constant-time code | Table-free `permuteCT` and `sboxCT`; keyed modes in both implementations default to it; Rust and the optional JS addon dispatch to AES-NI at every width when the CPU supports it; without AES-NI Rust keyed modes use the plane-resident bitsliced path at 32, 64 and 128 columns, which the optional WebAssembly tier also uses (SIMD128-vectorised) for whole-message operations (no AES-NI path) | Constant-time on target platforms, verified | **Blocker** |
| Default path | Table-free for keyed modes in both implementations, with AES-NI dispatch at all widths in Rust and the optional JS addon when the CPU has `aes`/`sse4.1`/`avx`; without those features Rust keyed modes use the plane-resident bitsliced path at every supported width (scalar table-free only for unsupported widths), and the portable WebAssembly tier runs that SIMD128 plane path for whole-message operations including hash and XOF; pure JS uses its table-free path for keyed modes and table path for hash/XOF; table path only on explicit `tableFree: false`; hash and XOF use AES-NI in Rust/addon and keep the table path in pure JS | Safe path is the default everywhere, or the unsafe path is removed | **Partial** |
| Side-channel testing | Fixed-versus-random timing runs on one x86-64 machine for the Rust keyed and direct plane paths at 32, 64 and 128 columns, the `/256-H` profile, the table path and tag comparison, plus 50 JavaScript public-API workloads (2 controls and 48 real) on the native, WebAssembly and pure tiers: controls, `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and short frames at `/256` and `/1024`, and `ctEqual`. All six r3 runs at 20,000 samples found no class-dependent timing in real workloads, with positive controls detected (`abs(t) = 198.15` to `251.18`) and largest real `abs(t) = 4.08`; one wasm human `open-fail-1024` cell in the earlier 23-workload r2 run was borderline (`t = -4.76`) and did not reproduce in the JSON run (`1.25`) or a 60,000-sample repeat (`-1.88`). AES-NI is assumed data-independent, not measured. JavaScript runs were not affinity-pinned; other failure positions, arbitrary malformed inputs, validation errors, other engines and CPUs are untested. Targeted x86-64 Flush+Reload tests cover all four 64-byte S-box cache lines (`SBOX + 0`, `64`, `128`, `192`) with 14 workloads at 32, 64 and 128 columns: across five 20,000-sample runs they observed the expected table-path line access in every one-round table cell (`table-round*` `|t| = 208.569` to `355.319`), with controls behaving and no evidence on those lines for table-free one-round and full scalar/plane permutations (`|t| <= 3.54`), but non-S-box cache lines, a full table-path permutation, the `/256-H` 48-round schedule in this harness, Prime+Probe and other engines/CPUs remain untested | Timing and cache measurements on target platforms, or a hardened implementation | **Partial** |
| Known-answer vectors | 48 vectors, JS and Rust agree | Stable vectors per released version | **Partial** |
| Differential testing | Fixed vectors, seeded property fuzzing, and 256 randomised JS versus Rust records in CI | Continuous randomised cross-implementation testing plus decoder fuzzing | **Partial** |
| Key management | `docs/11` states a policy; the API does not enforce it | Lifetime, rotation, derivation and storage guidance, implemented | **Partial** |
| Nonce policy | `docs/11` distinguishes plain AEAD from SIV and SC; SC includes the nonce in its output | An enforced policy plus a frame that contains the profile identifier and nonce | **Partial** |
| Zeroization | Best-effort source-level wipes across Rust, native addon, WebAssembly ABI/adapter and pure JS: keys/states, built-in sink failure outputs, native output guard, zeroed wasm allocations, deallocation and failed-output wipes, adapter `finally` scratch wipes, pure-JS scratch/temp/failed-plaintext wipes; observed by tests, with explicit non-claims (`docs/17-side-channel.md` section 9) | Platform-specific guarantees, independent zeroization tooling, or an explicit bounded non-claim | **Partial** |
| Wire format | `XHA-24-SC` has a version byte and framed nonce | Stable format with profile identifier | **Partial** |
| API stability | `0.x`, types added, output may change | Semver with a deprecation policy | **Partial** |
| Packaging | CJS entry, CLI, types, CI, conformance runner and deterministic spec bundle | Published artifact with a support matrix | **Partial** |
| Fuzzing | Deterministic property tests | Coverage-guided fuzzing on the parser and modes | **Partial** |
| Incident process | Security policy, no embargo process | Triage, disclosure and patch process | **Partial** |

## 3. What is already in place

These are real, but none of them substitutes for review.

- One permutation behind hash, XOF, MAC, KDF, AEAD, SIV, commit and the
  `XHA-24-SC` frame, so there is one round function to review.
- A second implementation in Rust that reproduces the same frozen vectors.
- 48 known-answer vectors covering every profile and every function, with
  single-bit tamper rejection.
- The keyed modes use the table-free permutation by default, and
  `{ tableFree: false }` selects the table path for benchmarking. Rust
  dispatches at runtime to AES-NI at every supported width when the CPU has
  `aes`, `sse4.1` and `avx`; without those features keyed modes fall back to
  the plane-resident bitsliced path at every supported width (32, 64 and 128
  columns), and the scalar table-free path remains only for unsupported widths.
  The optional N-API addon gives the JavaScript API the same dispatch when it is
  built and loaded; when the addon is unavailable or disabled, the optional
  portable WebAssembly tier runs the same core through the SIMD128
  plane-resident path for whole-message operations, with no AES-NI path. Both
  implementations produce the same bytes at every width. Unkeyed `hash` and
  `xof` use the AES-NI path in Rust and the addon, the SIMD128 plane path in
  the WebAssembly tier, and keep the table path in pure JavaScript and as
  Rust's table fallback.
- Dudect-style fixed-versus-random timing harnesses for the Rust keyed and plane
  paths and for the JavaScript API tiers, with a constant negative control and a
  synthetic leak as the positive control. The Rust all-width runs and the
  expanded 50-workload JavaScript runs on the native, WebAssembly and pure
  tiers at 20,000 samples found no class-dependent timing in any real workload
  in all six r3 runs on one machine, with positive controls from
  `abs(t) = 198.15` to `251.18` and largest real `abs(t) = 4.08`. One wasm human
  `open-fail-1024` cell in the earlier 23-workload r2 run was borderline and did
  not reproduce. A targeted x86-64 Flush+Reload cache harness additionally tests
  all four 64-byte S-box cache lines (`SBOX + 0`, `64`, `128`, `192`) at 32, 64
  and 128 columns: on the same machine, across five 20,000-sample runs, it
  observed the expected secret-indexed table-line access in every one-round
  table cell (`table-round*` `|t| = 208.569` to `355.319`) and no evidence on
  those lines for table-free one-round and full scalar/plane permutations
  (`|t| <= 3.54`), with controls behaving as expected. The cache measurement
  covers one CPU and one table alignment, not key recovery, a full table-path
  cache audit or a constant-time proof. See `docs/17-side-channel.md`.
- A non-normative conformance candidate runner (`npm run conformance`) that
  verifies the frozen manifest, KAT schema, Rust vector mix, splitmix64 round
  constants and all 72 vector checks, plus a deterministic self-contained
  specification/vector bundle verified with `npm run spec:bundle:check`. The
  bundle is shipped in the package. See `docs/19-conformance-candidate.md`;
  neither tool is a standard, independent conformance test or security review.
- Deterministic property fuzzing over random lengths and profiles.
- A randomised JavaScript-versus-Rust differential check over 256 records in
  CI, in addition to the frozen vectors.
- Uniform rejection of a `rounds` option that differs from the profile.
- Best-effort source-level zeroization across Rust, the native addon, the
  WebAssembly ABI/adapter and pure JavaScript: volatile wipes for keys, states,
  derived keys, expected tags, temporary buffers and failed plaintexts in Rust;
  built-in sink wipe-on-failure; a native RAII output guard; zeroed wasm
  allocations, deallocation wipes and whole-output failed-open wipes; adapter
  `finally` scratch wipes; and pure-JS permutation scratch, padded/keyed inputs
  and failed-plaintext wipes. Tests observe these call sites, but this is not an
  exhaustive-erasure guarantee (`docs/17-side-channel.md` section 9).
- A key and nonce policy in `docs/11-key-and-nonce-management.md`, including
  separation, rotation and the difference between plain AEAD and SIV/SC. It is
  guidance; the API does not enforce it.
- Public error classes, TypeScript declarations and an `npm run verify` target
  that includes `spec:check`, the conformance runner and the bundle check.
- CI for the JavaScript tests, conformance and specification consistency gates,
  repository hygiene, packaging checks, mutation smoke, Python reference and
  bounds tests, C++ smoke, Rust unit tests and the Rust KAT and differential
  cross-checks.

## 4. The blockers, in order

1. **No external review.** Everything in `docs/06` and `docs/07` was produced by
   the designer. Positive controls and reproducible scripts make the evidence
   checkable, not independent.
2. **The specification is not normative.** It is kept in sync with the code,
   [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) pins a
   candidate snapshot by hash, and
   [`19-conformance-candidate.md`](19-conformance-candidate.md) adds a runner
   and deterministic bundle, but a production consumer needs a normative
   document and vectors that do not move.
3. **Side-channel validation is partial.** Keyed modes in both implementations
   default to a table-free path with no secret-indexed load in the source, and
   on AES-NI CPUs Rust and the optional JS addon run AES-NI at every supported
   width. Without AES-NI, Rust keyed modes use the plane-resident bitsliced
   path at every supported width, and the optional WebAssembly tier has no
   AES-NI path and uses that SIMD128 plane path for whole-message operations. A
   fixed-versus-random timing test of the Rust paths and 50 JavaScript
   public-API workloads (2 controls and 48 real) across four profiles and the
   failure/malformed-frame screens found no class-dependent timing at 20,000
   samples on one machine in any real workload across all six r3 runs, with
   positive controls detected and largest real `abs(t) = 4.08`
   (`docs/17-side-channel.md`); one wasm human `open-fail-1024` cell in the
   earlier r2 run was borderline and did not reproduce in the JSON run or a
   targeted 60,000-sample repeat. The timing measurements are not a proof:
   JavaScript runs were not
   affinity-pinned, other failure positions, arbitrary malformed inputs,
   validation errors and masked implementations are untimed. Targeted x86-64
   Flush+Reload tests cover all four 64-byte S-box cache lines at 32, 64 and 128
   columns (`docs/17-side-channel.md` section 4.8): across five 20,000-sample
   runs they observed the expected secret-indexed table-line access in every
   one-round table cell (`table-round*` `|t| = 208.569` to `355.319`) and no
   evidence on those lines for table-free one-round and full scalar/plane
   permutations (`|t| <= 3.54`), but non-S-box cache lines, a full table-path
   permutation, the `/256-H` 48-round schedule in this harness, cache attacks
   beyond Flush+Reload, other CPUs and engines, the WebAssembly runtime and JIT
   on other engines remain untested.
   Best-effort source-level zeroization exists across the tiers (see the gap
   matrix and `docs/17-side-channel.md` section 9), but it does not provide an
   exhaustive-erasure guarantee for compiler, register, allocator or engine
   copies.
4. **No enforced key management.** `docs/11` states a policy, but the API takes
   raw keys and nonces and does not implement lifetimes, rotation, derivation or
   storage. A deployment must build that envelope and have it reviewed.
5. **The table path is still selectable.** Keyed modes in both implementations
   default to the table-free path, but a caller can opt back in, and `hash` and
   `xof` still use the table path in pure JavaScript and as Rust's table
   fallback. Production would require either removing the table path or
   documenting exactly where it is allowed.

## 5. What would change the label

A future release could move from "experimental" to "reviewed research" after
items 1 to 3, and to "deployment candidate" only after items 4 to 6. The
minimum sequence is:

1. Keep the table-free path the default for every keyed mode, finish removing
   or isolating the table path, including the hash and XOF paths in pure
   JavaScript and the Rust table fallback.
2. Freeze the specification and publish a versioned vector file.
3. Obtain an independent review and record every finding in
   `docs/08-adversarial.md`, including the ones that are accepted rather than
   fixed.
4. Extend the timing and cache harnesses to a full table-path permutation,
   non-S-box cache lines, the `/256-H` 48-round schedule in the cache harness,
   other failure positions, malformed inputs, cache attacks beyond Flush+Reload
   and multi-platform coverage, and document the platforms on which the
   constant-time claim is and is not supported.
5. Implement the policy in `docs/11` inside the deployment envelope, or keep key
   management entirely outside the library and document the interface.
6. Add coverage-guided fuzzing for every decoder.

Until then, the label in `README.md` and `SECURITY.md` stays: unreviewed, do not
protect real data with this.

## 6. What this document is not

It is not a roadmap promise, a certification path, or evidence that the design
is sound. It is a checklist that makes the gap explicit, so that "production
readiness" cannot be claimed by adding tests or a type declaration.
