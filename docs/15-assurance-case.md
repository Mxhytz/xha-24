# Assurance case

Status: internal assurance case, updated 2026-12-25. It does not claim independent
assurance and it does not change the project label: **experimental, unreviewed,
do not protect real data with this.**

## 1. Scope

This document states the narrow claim that the repository's evidence is
internally consistent and mechanically checkable, and maps each supporting
artifact to a command and each assumption to where it is stated.

It is not a security proof or a substitute for external cryptanalysis, a
standard or deployment history. `docs/13-evidence-ledger.md` is the
claim-by-claim record, and `docs/12-security-comparison.md` records where
XHA-24 loses to established primitives.

## 2. The narrow claim

> The reference implementation, the frozen vectors, the second implementation,
> the active-S-box model and the recorded witnesses agree with each other. The
> evidence files cannot silently drift into a contradiction without a check
> failing. The main structural assumption behind the trail bound, that the
> linear layer has branch number 5, is checked mechanically.

The assurance claim covers internal consistency and reproducibility. It is not a
claim that the permutation is secure, that the modes are sound, or that the
design is ready for use.

## 3. The trust chain

| Step | What is checked | Evidence | Command |
|---|---|---|---|
| 1 | The specification is implemented | `docs/03-spec-draft.md`, `src/` | `npm test` |
| 2 | The implementation is frozen | `tests/kat.json`, `tests/kat.test.js` | `npm test` |
| 3 | A second implementation agrees | `rust/`, `rust/tests/vectors.txt` | `npm run rust:kat`, `npm run diff` |
| 3b | A third implementation written from the specification agrees with every frozen vector | `analysis/python_reference.py` | `npm run python:test` |
| 4 | The trail model reproduces AES | `analysis/bounds-cols4.json` | `npm run evidence` |
| 5 | Solver witnesses are valid | `analysis/witness-cols32-r*.json`, `analysis/verify_trail.js` | `npm run evidence` |
| 6 | The linear layer has branch number 5 | `tests/primitives.test.js` | `npm test` |
| 7 | Bounds, witnesses and KATs agree | `analysis/verify_evidence.js` | `npm run evidence` |
| 8 | The optional JS addon agrees with pure JS and rejects tampered tags | `native/`, `tests/native.test.js` | `npm run native:build`, `npm test` |
| 8b | The optional WebAssembly tier agrees with pure JS and rejects tampered tags | `wasm/`, `tests/wasm.test.js` | `npm run wasm:build`, `npm test` |
| 9 | The frozen candidate manifest, KAT/Rust vector schemas, derived round constants, all 72 vector checks and the deterministic specification bundle agree | `scripts/check-spec-freeze.js`, `scripts/conformance.js`, `scripts/spec-bundle.js`, `analysis/spec-bundle-0.2.0-candidate.4.json`, `docs/19-conformance-candidate.md` | `npm run spec:check`, `npm run conformance`, `npm run spec:bundle:check` |

Each step is independent of the one that produced the result it checks, with one
exception. The witness verifier does not import the solver, the MDS test does not
use the MILP model, and the evidence verifier does not regenerate the bounds it
audits. The Python reference is written from the specification by the same
project, so it checks specification-to-vector consistency, not independence.

## 4. Evidence map

| ID | Claim | Status | Evidence | Residual limit |
|---|---|---|---|---|
| A1 | The permutation is invertible and the public modes round-trip | Tested | `npm test` | Tests, not a proof of security |
| A2 | The reference and Rust implementations agree | Measured | KAT plus randomised differential check | Two implementations can share a specification error |
| A2b | A third implementation written from the specification agrees | Tested | `analysis/python_reference.py`, `npm run python:test` | Same project and same vectors; not independent assurance |
| A3 | The MILP model reproduces the published AES minima 1, 5, 9 and 25 | Tested | `bounds-cols4.json`, `npm run evidence` | The model can still be wrong above 4 rounds |
| A4 | `f(5)=34`, `f(6)=45`, `f(7)=52`, `f(12)=90`, `f(24)=180` at `cols=32` | Proven within the MILP relaxation | Solver lower bounds plus independently verified witnesses | Support pattern, not a realisable differential |
| A5 | The 12- and 24-round values are exact | Proven within the MILP relaxation | Partition floor plus a verified witness that meets it | Depends on the smaller exact values and on CP-SAT |
| A6 | The linear layer has branch number 5 | Proven for the matrix, tested for the implementation | Exhaustive `gmul` test, 69 nonzero minors, basis and additivity tests | The test samples the first column; all columns use the same code |
| A7 | The round constants remove the tested symmetries | Measured | `analysis/cryptanalysis-r1.json` with positive controls | Only the tested transforms and widths |
| A8 | The one-byte, two-byte and bounded three-byte integral frontiers are 12/23/44, 13 and 14 | Measured | `analysis/cryptanalysis-r1.json`, `higher-order-r1.json`, `higher-order-3byte-r1.json` | Empirical scans, not division-property proofs |
| A9 | No fixed-delta rotational-XOR characteristic was found | Measured | `analysis/cryptanalysis-r1.json` with a positive control | 66 candidates, exact constancy only |
| A10 | The sampled algebraic degree reaches the bound | Measured | `analysis/cryptanalysis-r1.json` | 16 output bits, not the full permutation |
| A11 | Clustering and even-split boomerang budgets are large | Arithmetic | `docs/06-cryptanalysis.md` sections 7d and 7e | Existence of the required clusters is unproven |
| A12 | SIV, commitment and `XHA-24-SC` reduce to the stated assumptions | Argued | `docs/07-mode-security.md` | Conditional on an ideal permutation; multi-user cases open |
| A13 | Keyed modes avoid secret-indexed table loads by default, and Rust and the optional JS addon dispatch to AES-NI at every width when the CPU supports it; without AES-NI Rust keyed modes use the plane-resident bitsliced path at every supported width and the optional WebAssembly tier uses that SIMD128-vectorised path for whole-message operations | Tested | JavaScript and Rust tests; `tests/native.test.js`; `tests/wasm.test.js`; scalar table-free remains only for unsupported widths; pure JS uses its table-free path | Not a constant-time guarantee; AES-NI is assumed data-independent; the WebAssembly tier has no AES-NI path, requires SIMD128 or falls back to pure JS, and wipes used linear-memory scratch per adapter call as best-effort cleanup (A13c) |
| A13b | Fixed-versus-random timing tests show no class-dependent timing at 20,000 samples in the Rust keyed permutation at 32, 64 and 128 columns, the direct plane paths at those widths, the tag comparison, or 50 JavaScript API workloads (2 controls and 48 real) on the native, WebAssembly and pure tiers | Measured | `docs/17-side-channel.md`, `analysis/timing-r4.*` (all-width Rust), `analysis/timing-js-native-r3.*`, `analysis/timing-js-wasm-r3.*`, `analysis/timing-js-pure-r3.*` (JavaScript tiers, 50 workloads); historical `analysis/timing-js-*-r2.*` (23 workloads), targeted `analysis/timing-js-wasm-open-fail-1024-r2.json`, `analysis/timing-js-*-r1.*`, `analysis/timing-r3.*` (AES-NI `/256`) and `analysis/timing-r2.*` (plane `/256`) | One CPU and input model; Rust pinned to CPU 0, JavaScript runs not pinned; JavaScript public API covers controls, `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and short frames at `/256` and `/1024`, and `ctEqual`; other failure positions, arbitrary malformed inputs, validation errors and masked implementations are untimed; r4 positive control `abs(t) = 246.38`/`334.54`, largest real `abs(t) = 2.66`; JavaScript r3 positive controls 198.15 to 251.18, negative control at most 2.89, largest real `abs(t)` 3.35 native, 3.02 wasm, 3.59 pure in the JSON runs (human maxima 3.34, 2.54, 4.08), all 48 real workloads `no evidence` in all six runs; earlier r2 wasm human `open-fail-1024` `t = -4.76` was borderline and did not reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat (`-1.88`), and r3 repeated it with no evidence (wasm human `-1.79`, JSON `1.33`); the table path's null result is not safety; separate targeted Flush+Reload tests cover all four Rust table S-box cache lines (A13d) and are not a full cache audit; engine/JIT timing included but not a constant-time guarantee; AES-NI is assumed data-independent |
| A13c | Built-in paths perform best-effort zeroization and scratch cleanup across Rust, native addon, WebAssembly ABI/JS adapter and pure JavaScript | Tested | `docs/17-side-channel.md` section 9; `tests/wipe.test.js`, `tests/wasm.test.js`, Rust unit tests and native `OutputGuard` tests; `npm test` | Source-level volatile/fill wipes observed at tested call sites, not exhaustive erasure or constant-time evidence; compiler temporaries, registers, allocator copies, JS/wasm engine internals, successful outputs and caller-owned inputs remain outside; custom `ByteSink` sinks must wipe/discard unauthenticated output themselves; no formal memory-hardening tool |
| A13d | Targeted x86-64 Flush+Reload tests detect the expected secret-indexed cache-line access in one round of the table S-box path on all four S-box cache lines at 32, 64 and 128 columns, while table-free one-round and full scalar/plane permutation workloads show no evidence on those lines | Measured | `docs/17-side-channel.md` sections 4.7 and 4.8; `rust/src/bin/cache-timing.rs` (`xha24-cache-timing`); r2 `analysis/cache-timing-r2.txt`, `analysis/cache-timing-r2.json`, `analysis/cache-timing-r2-line0.json`, `analysis/cache-timing-r2-line1.json`, `analysis/cache-timing-r2-line3.json` (five separate 20,000-sample runs, 2,000 warm-up, CPU 0, 2026-12-28, 64-byte-aligned `SBOX`), historical r1 `analysis/cache-timing-r1.txt`, `analysis/cache-timing-r1.json`; `npm run timing:cache`, `npm run timing:cache:smoke` | One Intel i5-6200U CPU and one table alignment; r2 targets each of the four 64-byte S-box lines (`SBOX + 0`, `64`, `128`, `192`) with 14 workloads per run: controls, `table-round*`, `ct-round*`, `ct-permute*` and `plane-permute*` at 32/24, 64/48 and 128/96 columns. All 15 `table-round*` cells report `LEAK` (`|t| = 208.569` to `355.319`); `control-leaky` `|t|` 190.081 to 262.416; `control-constant` `|t| <= 2.340`; all 45 table-free cells report `no evidence` (`|t| <= 3.54`). The expected table leaks confirm the documented cache risk on all four S-box lines; not key recovery, not a full table-path cache audit or constant-time proof; non-S-box cache lines, a full table-path permutation, the `/256-H` 48-round schedule in this harness, Prime+Probe, other CPUs/engines, power, fault and speculative attacks remain open |
| A14 | The evidence artifacts do not contradict each other | Tested | `analysis/verify_evidence.js` | Internal consistency only |
| A14b | The packed artifact keeps every relative Markdown link | Tested | `scripts/check-pack.js` | Link integrity only |
| A14c | The non-normative freeze manifest check, conformance runner and deterministic specification bundle agree with the pinned manifest and vectors | Tested | `scripts/check-spec-freeze.js`, `scripts/conformance.js`, `scripts/spec-bundle.js`, `tests/conformance.test.js`, `docs/19-conformance-candidate.md`; `npm run spec:check`, `npm run conformance`, `npm run spec:bundle:check` | Internal consistency and packaging only; all three run in CI and `spec:check` is in `npm run verify`; the same project wrote the specification, vectors and implementations; not a standard, independent conformance test or review |
| A15 | External review, standardisation and deployment history | Open | None | The largest gap |

## 5. Assumptions that are not discharged

- The solver is correct. CP-SAT lower bounds and the partition lemma are
  trusted. A witness is checked independently, but a lower bound is not
  re-proven by a second solver. The native C++ path is a bounded attempt, not
  a replacement proof, and a timeout is `UNKNOWN`.
- The trail relaxation is relevant. Active S-boxes bound the weight of a
  single characteristic. They do not bound the probability of a differential
  after clustering, and they say nothing directly about linear cryptanalysis,
  boomerang or rectangle attacks.
- The mode arguments assume an ideal permutation. The reduction sketches
  in `docs/07-mode-security.md` do not discharge that assumption for this
  permutation.
- The scans are finite. The integral, rotational-XOR and degree results
  cover the stated inputs and samples. They are evidence of absence in a
  tested set, not proofs of absence.
- The MDS test is scoped. The 69-minor proof applies to the AES matrix.
  The implementation is checked on every scalar multiple of each basis vector
  and on random additive pairs, which is strong evidence that it is that
  matrix, but it is still a test.

## 6. Counter-evidence and open items

- The bounded three-byte integral frontier is 14 rounds and `/256` has 24, so
  the margin is 1.71x, not 2x. `docs/14-round-count-decision.md` records the
  decision to keep 24 in this revision, the fired trigger, and the conditions
  that would reopen it.
- No independent cryptanalysis exists. No external reviewer has examined the
  permutation or the modes.
- The specification is non-normative. A hash-pinned candidate exists
  (`docs/18-spec-freeze-candidate.md`), with a non-normative conformance runner
  and deterministic bundle (`docs/19-conformance-candidate.md`), but it is not
  a standard and has not been reviewed; the runner and bundle are internal
  consistency and packaging checks.
- The table-free path is not verified constant-time. A fixed-versus-random
  timing test found no evidence at 20,000 samples on one machine
  (`docs/17-side-channel.md`), covering the Rust keyed and direct plane paths
  at 32, 64 and 128 columns and 50 JavaScript public-API workloads (2 controls
  and 48 real) on the native, WebAssembly and pure tiers: controls, `permuteCT`,
  `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four
  profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and
  short frames at `/256` and `/1024`, and `ctEqual`. All six r3 runs reported
  no evidence for every real workload; the largest real `abs(t)` was 4.08
  (below the 4.5 screening threshold). The screen is not a proof: other failure
  positions, arbitrary malformed inputs, validation errors and masked
  implementations are untimed, the JavaScript runs were not affinity-pinned,
  other CPUs and engines are untested, and no power or fault test has been run.
  Targeted Flush+Reload tests (A13d) observed the expected secret-indexed
  S-box line access on all four cache lines at 32, 64 and 128 columns in every
  one-round table cell (`table-round*` `|t| = 208.569` to `355.319` across five
  runs) and no evidence on those lines for table-free one-round and full
  scalar/plane permutations (`|t| <= 3.54`); they cover one CPU and one table
  alignment, not key recovery or a full table-path cache audit. One wasm human
  `open-fail-1024` cell in the earlier r2 run was
  borderline (`t = -4.76`) and did not reproduce in the JSON run (`1.25`) or a
  targeted 60,000-sample repeat (`-1.88`); r3 repeated it with no evidence. The
  WebAssembly tier runs SIMD128 software code whose engine/JIT timing is part
  of the measurement but not a constant-time guarantee. Built-in paths perform
  best-effort zeroization and scratch cleanup (A13c), including wiping the used
  WebAssembly linear-memory scratch region in a `finally` block, but that is
  not exhaustive erasure.
- Cluster existence, asymmetric boomerang splits and bit-based integral
  analysis are open.
- The C++ backend cannot close the tight cardinality instances in reasonable
  time. The exact 12- and 24-round values still rest on CP-SAT plus the
  verified witnesses.

## 7. What would falsify the internal case

- `npm run evidence` reports a contradiction.
- `npm run spec:check` fails on the frozen manifest, or `npm run conformance`
  or `npm run spec:bundle:check` fails on the vector schema, derived constants,
  vector check or bundle bytes.
- A witness fails `analysis/verify_trail.js`.
- The MDS or branch-number test fails.
- The JavaScript and Rust implementations diverge on a KAT or differential
  record.
- A solver or model error is found that changes a lower bound.
- A timing or cache-timing self-test fails, a later timing run finds a
  class-dependent difference in a table-free workload, or the expected
  `control-leaky`/`table-round` detection disappears.
- A published attack breaks a claim in the evidence ledger.

## 8. What would raise assurance

The sequence is the same as in `docs/12-security-comparison.md` section 7:

1. Freeze a normative specification and publish immutable vectors. A
   non-normative hash-pinned candidate exists in
   [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md), with an
   internal conformance runner and deterministic bundle in
   [`19-conformance-candidate.md`](19-conformance-candidate.md); the normative
   freeze remains open.
2. Obtain independent cryptanalysis of the permutation and the modes.
3. Extend the integral, rotational-XOR, algebraic-degree, clustering and
   boomerang work, including three-byte and wider-width scans.
4. Extend timing measurements to other failure positions, arbitrary malformed
   inputs, validation errors, other CPUs, JavaScript engines and WebAssembly
   runtimes, extend the targeted cache test to a full table-path permutation,
   non-S-box cache lines and other cache attacks, add power and fault tests, and
   close the remaining implementation gaps. The Rust keyed and plane paths at
   all widths and 50 JavaScript public-API workloads (2 controls and 48 real) on
   the native, WebAssembly and pure tiers have fixed-versus-random records, and
   all four S-box cache lines at 32, 64 and 128 columns have targeted
   Flush+Reload records, in `docs/17-side-channel.md`; the rest remains open.
5. Close the multi-user and nonce-misuse arguments for the modes.
6. Publish the results, including the negative ones, and wait for attack.
7. Accumulate time without a break.

None of these is replaced by the checks in this document. They make the current
evidence harder to fool by accident; they do not make it independent.

## 9. Reproduce

```console
npm test
npm run evidence
npm run spec:check
npm run conformance
npm run spec:bundle:check
npm run check
npm run timing:cache:smoke
npm run rust:test
npm run rust:kat
npm run diff
python analysis/test_run_bounds.py
```

`npm run verify` runs the JavaScript tests, the evidence audit, `spec:check`,
the conformance runner, the bundle check, the repository and package checks,
the mutation smoke test, the Python reference tests, the bounds tests, the Rust
tests and KAT, and the randomised differential check. `npm run evidence` is the
fast audit of the recorded bounds, witnesses, partition floors and frozen
vectors. The commands are internal consistency checks, not external review.

## 10. Change control

- Files under `analysis/bounds-*.json` and `analysis/witness-*.json` are
  generated evidence. Regenerate them with `analysis/run_bounds.py`; do not
  hand-edit them to make a check pass.
- Any change to a bound, a witness, a KAT or a profile must leave
  `npm run evidence`, `npm test` and `npm run check` green.
- Any change to a claim must update `docs/13-evidence-ledger.md` and this
  document in the same edit.
- The checks are not a licence to promote the project. The label stays
  experimental until the items in section 8 are done.
- CI runs `npm test`, `npm run evidence`, `npm run spec:check`,
  `npm run conformance`, `npm run spec:bundle:check`, the repository and package
  checks, mutation smoke, the Python reference and bounds tests, the C++ smoke
  build, Rust tests, `npm run rust:kat` and `npm run diff`. The publish workflow
  runs the test, freeze manifest, conformance, bundle, repository and package
  checks before publishing. A green CI run is still internal evidence, not
  external review.
