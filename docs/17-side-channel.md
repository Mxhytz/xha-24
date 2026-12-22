# Side-channel timing: Rust and JavaScript tiers

Status: **experimental, unreviewed, do not protect real data with this.** This
document records timing measurements and best-effort zeroization/scratch
cleanup. Neither is a constant-time certification or an exhaustive-erasure
guarantee.

## 1. Question

Does the table-free keyed path, or the public JavaScript API on any accelerator
tier, show timing that depends on whether the input is fixed or random, under a
dudect-style fixed-versus-random test with a positive control?

The answer recorded here is **no evidence at this sample size**, not "constant
time". A null result is a statement about one test, one machine and one input
model. It says nothing about cache attacks, power analysis, other CPUs,
other WebAssembly engines or failed-authentication paths.

## 2. What is not claimed

- This is not a proof of constant-time execution.
- This is not a cache-timing test. There is no cache eviction, Flush+Reload,
  Prime+Probe or performance-counter measurement. The table path is expected to
  be risky, and this harness cannot see a cache attack against it.
- No claim is made about power, electromagnetic, fault or microarchitectural
  attacks beyond the narrow fixed-versus-random timing test.
- The JavaScript tier measurements include the Node wrapper, dispatch, input
  copying, output allocation and V8 JIT or WebAssembly engine execution. They
  say nothing about constant-time guarantees of the engine, other engines or
  other JIT versions, and they are not a substitute for a review of generated
  machine code.
- The public API measurements in section 4.2 cover `/256` only:
  `permuteCT`, `seal` and `ctEqual`. Wider public API calls, `open`, SIV,
  commit and SC modes, and error paths are not separately timed.
- No claim is made about other CPUs, compilers, operating systems, SMT
  siblings, frequency scaling, interrupts or virtualisation.
- A passing result does not clear the table path and does not make the keyed
  path safe to deploy. The table path is still indexed by secret state.
- AES-NI is assumed to be data-independent. This harness measures the code
  around the AES instructions, not the internal timing of those instructions.
- Error behaviour is not claimed constant-time. Frame checks, invalid-input
  validation and the short-circuit after a failed authentication or commitment
  check are outside the timed successful-call workloads.
- Zeroization and scratch cleanup are best-effort source-level measures
  (section 9), not an exhaustive-erasure guarantee. Registers, compiler
  temporaries, allocator metadata/copies, JavaScript and WebAssembly engine
  internals, and caller-owned inputs can retain secret values.

## 3. Method

Two harnesses are used. Both perform a dudect-style fixed-versus-random test:
for every sample they pick the class with a seeded PRNG, prepare the input,
time the workload, and apply Welch's t-test to the two class distributions
after a 1% trim of each tail.

The thresholds are heuristics, not a hypothesis test with a stated
false-positive rate:

| `abs(t)` | Verdict |
|---:|---|
| `>= 10` | `LEAK` |
| `4.5` to `10` | `suspicious` |
| `< 4.5` | `no evidence` |

### 3.1 Rust harness

The Rust harness is `rust/src/bin/timing.rs` (`xha24-timing`). It uses a seeded
splitmix64 PRNG and `std::time::Instant`. The default run is 2,000 warm-up
samples and 20,000 measured samples per workload. `--batch N` repeats the
workload N times inside one timed sample and reports the per-execution time;
`--json` emits the same data as JSON. `--self-test` runs only the controls and
fails if the synthetic leak is missed or if the constant control reports a
leak.

| Workload | Profile (`cols` / rounds) | Class 0 | Class 1 | Purpose |
|---|---|---|---|---|
| `control-constant` | n/a | fixed work | fixed work | Negative control |
| `control-leaky` | n/a | 20,000 iterations | 40,000 iterations | Positive control |
| `permute-table` | 32 / 24 | fixed 128-byte state | random 128-byte state | Scalar table S-box path |
| `permute-keyed` | 32 / 24 | fixed 128-byte state | random 128-byte state | `/256` keyed dispatch (AES-NI on this CPU) |
| `permute-keyed-512` | 64 / 48 | fixed 256-byte state | random 256-byte state | `/512` keyed dispatch |
| `permute-keyed-1024` | 128 / 96 | fixed 512-byte state | random 512-byte state | `/1024` keyed dispatch |
| `permute-keyed-256h` | 32 / 48 | fixed 128-byte state | random 128-byte state | High-margin `/256-H` keyed dispatch |
| `permute-plane` | 32 / 24 | fixed 128-byte state | random 128-byte state | `/256` plane path called directly |
| `permute-plane-512` | 64 / 48 | fixed 256-byte state | random 256-byte state | `/512` plane path called directly |
| `permute-plane-1024` | 128 / 96 | fixed 512-byte state | random 512-byte state | `/1024` plane path called directly |
| `permute-plane-256h` | 32 / 48 | fixed 128-byte state | random 128-byte state | `/256-H` plane path called directly |
| `ct-eq` | n/a | equal 32-byte tags | tags differing in one bit | Tag comparison, 1,000 comparisons per sample |

The `permute-plane*` workloads call `xha24::bitslice::permute_planes` directly.
That measures the scalar plane fallback at every supported width even when the
host CPU has AES-NI, instead of assuming the host lacks AES-NI. Each
permutation workload copies the selected input into one working buffer and
includes a fixed XOR checksum over the output in the timed region; the buffer
address is the same for both classes.

The run schema for `timing-r4` adds top-level `profiles` and per-result `cols`
and `rounds` fields. The historical `timing-r1`, `timing-r2` and `timing-r3`
artifacts use the older schema with top-level `cols` and `rounds`.

### 3.2 JavaScript public API harness

The JavaScript harness is `scripts/timing-js.js` (`npm run timing:js`). It
selects the tier through the same environment flags as `src/native.js`:

- default: the N-API addon when present (`native` tier);
- `XHA24_NO_NATIVE=1`: the WebAssembly module (`wasm` tier);
- `XHA24_NO_ACCEL=1`: pure JavaScript (`pure` tier).

It uses a seeded mulberry32 PRNG and `process.hrtime.bigint()`. The default run
is 5,000 warm-up samples and 20,000 measured samples per workload, with the
same 1% trimmed Welch t-test and the same thresholds. The tier, Node version
and CPU model are printed in the output and stored in JSON. `--self-test` runs
only the controls and fails if the synthetic leak is missed or the negative
control reports a leak.

| Workload | Class 0 | Class 1 | Timed region |
|---|---|---|---|
| `control-constant` | fixed arithmetic loop | fixed arithmetic loop | Negative control |
| `control-leaky` | 20,000 iterations | 40,000 iterations | Positive control |
| `permute-keyed` | fixed 128-byte state | random 128-byte state | `api.permuteCT(state, 32, 24)` |
| `seal-256` | fixed key, nonce, AD and 64-byte message | random key, nonce, AD and 64-byte message | `api.seal('256', ...)`, including wrapper, dispatch, copying and output allocation |
| `ct-eq` | equal 32-byte tags | tags differing in one bit | `api.ctEqual(a, tag)`, 100 calls per sample |

All JavaScript workloads use the `/256` profile (32 columns, 24 rounds). The
two input classes use the same working buffers: `prepare` touches both input
pools in `permute-keyed` and `seal-256`, copies the selected bytes into one
common buffer, and `ct-eq` copies the same fixed tag and flips one byte for
class 1. The `ct-eq` harness also converts the boolean result with `| 0`
instead of a class-dependent ternary. These details matter: an earlier draft
that selected preallocated input objects or branched on the comparison result
produced small class-correlated differences in the native `seal-256` and pure
`ct-eq` measurements. Those differences were in the harness preparation and
result handling, not in a table lookup; the recorded harness removes them.
The public call itself is still included, so the measurement is a screen of
the API path as shipped, not a codegen proof for any one function.

The JavaScript harness runs in one Node process, so V8 JIT compilation and
garbage collection are part of the measurement.

### 3.3 Machine and build

| Item | Value |
|---|---|
| CPU | Intel Core i5-6200U, 2 cores / 4 threads, 2.3 GHz base |
| OS | Windows 10 Pro 19045 |
| Node | v24.20.0 |
| Rust compiler | rustc 1.100.1 (20ddd0171 2026-11-25) |
| Rust build | release, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` |
| Rust runs | 20,000 samples, 2,000 warm-up, 1% trim, seed `0x9e3779b97f4a7c15` |
| JavaScript runs | 20,000 samples, 5,000 warm-up, 1% trim, seed `0x9e3779b9` |
| Affinity | Rust r4 runs pinned to CPU 0; JavaScript runs not affinity-pinned |
| WebAssembly module | deterministic SIMD128 build, 104,531 bytes, no imports |

The machine was not otherwise idle. The laptop is a dual-core mobile part with
shared thermal and power limits, so run-to-run variation is expected and is
visible in the results. The JavaScript runs and earlier Rust runs share the
same host; the JSON and human artifacts were recorded as separate runs, not as
two views of one run.

## 4. Results

### 4.1 Rust all-width runs, 2026-12-21

Two separate full runs were recorded. Run A is the human output
(`analysis/timing-r4.txt`); run B is the JSON output
(`analysis/timing-r4.json`). Both used 20,000 samples, 2,000 warm-up samples
and were pinned to CPU 0.

| Workload | `cols` / rounds | Run A `t` | Run B mean0 / mean1 (ns) | Run B `t` |
|---|---:|---:|---:|---:|
| `control-constant` | n/a | 0.01 | 58,772.3 / 58,799.1 | -0.17 |
| `control-leaky` | n/a | **-246.38** | 58,824.1 / 118,341.2 | **-334.54** |
| `permute-table` | 32 / 24 | -1.34 | 2,656.9 / 2,659.0 | -0.16 |
| `permute-keyed` | 32 / 24 | 0.92 | 251.7 / 250.9 | 0.75 |
| `permute-keyed-512` | 64 / 48 | 0.17 | 675.9 / 676.1 | -0.10 |
| `permute-keyed-1024` | 128 / 96 | -2.51 | 3,536.7 / 3,510.6 | 1.69 |
| `permute-keyed-256h` | 32 / 48 | 2.27 | 355.3 / 353.6 | 1.06 |
| `permute-plane` | 32 / 24 | 0.85 | 3,404.5 / 3,391.1 | 0.89 |
| `permute-plane-512` | 64 / 48 | -1.02 | 10,477.8 / 10,481.4 | -0.06 |
| `permute-plane-1024` | 128 / 96 | 1.23 | 39,005.7 / 39,550.8 | -2.66 |
| `permute-plane-256h` | 32 / 48 | 0.74 | 7,220.0 / 7,282.2 | -1.86 |
| `ct-eq` | n/a | -1.35 | 4,049.6 / 4,072.2 | -1.05 |

- The positive control is detected in both runs, with `abs(t)` of 246.38 and
  334.54. The negative control stays below `abs(t) = 0.2` in both runs.
- No real workload reaches the `LEAK` or `suspicious` threshold. The largest
  real absolute `t` is 2.66 on `permute-plane-1024` in run B; the largest in
  run A is 2.51 on `permute-keyed-1024`.
- The keyed dispatch is AES-NI on this CPU: about 0.25 us for `/256`, 0.68 us
  for `/512`, 3.5 us for `/1024` and 0.36 us for `/256-H` in run B. The direct
  plane paths are slower (about 3.4 us, 10.5 us, 39.5 us and 7.2 us) and are
  the fallback used when AES-NI is absent and by the WebAssembly tier. These
  means are descriptive; shared-host load moved the absolute means between
  runs.
- The scalar table path reports `t = -1.34` and `-0.16`. That is a null result
  for this whole-permutation test, not a safety argument: the table path
  still indexes memory with secret state, and a cache-eviction or Flush+Reload
  harness is needed to test the attack it is exposed to.
- The tag comparison stays below `abs(t) = 1.4` in both runs.

### 4.2 JavaScript public API runs, 2026-12-21

Each tier has a human artifact and a JSON artifact from separate full runs with
20,000 samples and 5,000 warm-up samples. The native tier used the addon, the
wasm tier used `XHA24_NO_NATIVE=1`, and the pure tier used
`XHA24_NO_ACCEL=1`.

| Tier | Workload | Run A `t` | Run B mean0 / mean1 (ns) | Run B `t` |
|---|---|---:|---:|---:|
| native | `control-constant` | 0.04 | 47,544.7 / 47,071.2 | 1.82 |
| native | `control-leaky` | **-411.90** | 44,146.6 / 90,493.9 | **-127.07** |
| native | `permute-keyed` | -1.12 | 751.3 / 747.7 | 0.87 |
| native | `seal-256` | 1.31 | 5,301.5 / 5,355.1 | -1.45 |
| native | `ct-eq` | -2.24 | 10,794.9 / 10,671.5 | 2.13 |
| wasm | `control-constant` | -0.27 | 48,365.5 / 48,734.4 | -1.05 |
| wasm | `control-leaky` | **-392.87** | 41,453.2 / 85,007.0 | **-147.76** |
| wasm | `permute-keyed` | 0.85 | 2,518.7 / 2,537.7 | -1.65 |
| wasm | `seal-256` | -2.14 | 7,558.3 / 7,607.5 | -1.20 |
| wasm | `ct-eq` | -1.87 | 10,876.4 / 10,912.4 | -0.65 |
| pure | `control-constant` | 2.87 | 48,958.9 / 48,905.8 | 0.17 |
| pure | `control-leaky` | **-185.98** | 42,653.5 / 87,893.1 | **-136.65** |
| pure | `permute-keyed` | -0.34 | 16,419.7 / 16,650.0 | -1.65 |
| pure | `seal-256` | -0.99 | 68,749.4 / 67,336.3 | 2.47 |
| pure | `ct-eq` | -1.30 | 6,572.3 / 6,630.6 | -2.37 |

- The positive control is detected in all six runs; its smallest `abs(t)` is
  127.07 in the native JSON run. The negative control stays below
  `abs(t) = 2.9` in all six runs.
- No real workload in any tier reaches the `LEAK` or `suspicious` threshold.
  The largest real absolute `t` is 2.47 on pure `seal-256` in the JSON run;
  the native and wasm maxima are 2.24 and 2.14 on the human runs.
- The native tier is fastest, the wasm tier is in the same range as the Rust
  plane path, and the pure tier is slowest, as expected. The absolute means
  differ substantially between the human and JSON runs (for example native
  `permute-keyed` is about 0.64 us in the human run and 0.75 us in the JSON
  run), which is shared-host drift rather than a class effect.
- The wasm tier has no AES-NI path: it runs the SIMD128 plane code inside
  Node's WebAssembly engine. The measurement includes engine and JIT timing,
  so the null result is a screen of this engine and this workload, not a
  constant-time claim about WebAssembly.
- The native tier measurement includes N-API argument handling and the addon's
  output allocation. The pure tier measurement includes the complete
  JavaScript table-free path.

### 4.3 Historical AES-NI `/256` runs, 2026-12-17

Two full runs were recorded after the AES-NI `/256` path was integrated. On
this CPU `bitslice::permute_keyed` dispatches to AES-NI, so `permute-keyed`
measures that path. Both runs used the same seed and sample count. Run A
produced the human table (`analysis/timing-r3.txt`); run B produced the JSON
artifact (`analysis/timing-r3.json`). They are separate runs, not two views of
one run.

| Workload | Run A mean0 / mean1 (ns) | Run A t | Run B mean0 / mean1 (ns) | Run B t |
|---|---:|---:|---:|---:|
| `control-constant` | 57,345.2 / 57,496.2 | -1.00 | 58,617.9 / 58,600.4 | 0.12 |
| `control-leaky` | 57,804.1 / 115,590.2 | **-268.67** | 58,268.0 / 117,608.5 | **-274.41** |
| `permute-table` | 2,299.7 / 2,290.3 | 2.72 | 2,289.1 / 2,309.5 | -3.71 |
| `permute-keyed` | 151.1 / 149.7 | 1.96 | 150.8 / 150.7 | 0.11 |
| `ct-eq` | 3,423.9 / 3,443.9 | -1.68 | 3,550.7 / 3,537.8 | 0.81 |

- The positive control is detected in both runs, with `abs(t)` above 260.
- The negative control is clean in both runs.
- No workload reaches the `LEAK` or `suspicious` threshold. The AES-NI keyed
  permutation reports `abs(t) = 1.96` and `0.11`; the tag comparison `1.68` and
  `0.81`; the table path `2.72` and `3.71`.
- The keyed permutation costs about 150 ns per 128-byte state, roughly 15x
  faster than the plane path in section 4.4. A fixed absolute difference is
  therefore a larger fraction of the mean, which makes the null result a
  tighter statement in relative terms, not a weaker one. It is still a null
  result at one sample size, not a proof.
- Run B is a little slower than run A on the tag comparison and the controls.
  That is machine-level drift between runs, not a stable class effect.

### 4.4 Historical plane fallback runs, 2026-12-15

Before the AES-NI path, the `/256` keyed permutation was plane-resident and the
harness measured it directly. Two full runs were recorded on 2026-12-15. They
are kept because they measure the plane path that a CPU without AES-NI still
uses, and because they show the harness on a slower workload. The all-width
runs in section 4.1 now cover the direct plane path at 64 and 128 columns as
well.

| Workload | Run A mean0 / mean1 (ns) | Run A t | Run B mean0 / mean1 (ns) | Run B t |
|---|---:|---:|---:|---:|
| `control-constant` | 59,245.6 / 59,353.7 | -0.62 | 59,514.6 / 59,659.4 | -0.86 |
| `control-leaky` | 59,617.4 / 120,090.8 | **-229.53** | 59,252.8 / 119,870.3 | **-237.89** |
| `permute-table` | 2,508.6 / 2,530.5 | -2.72 | 2,874.4 / 2,911.6 | -3.50 |
| `permute-keyed` | 3,482.0 / 3,475.3 | 0.46 | 3,291.3 / 3,318.4 | -1.68 |
| `ct-eq` | 3,658.0 / 3,704.0 | -3.42 | 4,695.7 / 4,617.3 | 3.05 |

- The positive control is detected in both runs, with `abs(t)` above 200.
- The negative control is clean in both runs.
- No real workload reaches the `LEAK` threshold. The keyed permutation and the
  tag comparison stay below `abs(t) = 3.5` in both runs.
- The table path is at `t = -2.72` in run A and `t = -3.50` in run B. That is
  below the screening threshold and is also the path that the design already
  distrusts; a null result here is not a safety argument.
- Run B is a little slower than run A on the table and tag workloads. That is
  machine-level drift between runs, not a stable class effect.

### 4.5 Batched check

For the plane path, a separate 1,000-sample run with `--batch 1` measured about
4.8 us per keyed permutation. The same run with `--batch 50` measured about
3.1 us per execution. The single-call number includes timer overhead; the
sustained number is lower, so the result is not an artifact of starting the
timer around one call. Both runs reported no evidence of a class difference.

The AES-NI path was checked the same way at 1,000 samples, pinned to CPU 0:
`abs(t) = 0.61` at `--batch 1` and `0.50` at `--batch 50`, both no evidence.

### 4.6 Self-test

`npm run timing:smoke` runs the Rust controls at 5,000 samples and requires the
synthetic leak to be detected. A recorded run reported:

```text
timing self-test: synthetic leak detected (|t| = 97.2)
timing self-test: negative control clean (|t| = 0.44)
timing self-test passed
```

The JavaScript smoke command is `npm run timing:js:smoke`; pass the same
environment flags as the tier under test. Recorded runs in the three tiers
reported synthetic-leak `abs(t)` of 279.1 (native), 326.0 (wasm) and 306.7
(pure), with negative-control `abs(t)` of 1.83, 0.10 and 2.27, and all passed.
The smoke test is a sensitivity check on the harness, not a security result.

## 5. Source-level properties

The paths exercised by these workloads contain no secret-indexed table loads or
secret-dependent branches in the table-free code:

- The Rust and WebAssembly plane paths (`rust/src/bitslice.rs`,
  `rust/src/bitslice_wasm.rs`) loop over public `cols` and `rounds` values and
  use arithmetic S-box, MixColumns and ShiftRows operations.
- Round-constant caches and dispatch (`round_planes`, `row_planes_128`,
  `pair_planes512`, `PlaneState::permute`, the `xha24_permute` table-free flag)
  depend only on public profile parameters.
- Native and JavaScript dispatch and validation branches depend on public
  lengths, profile parameters, tier selection and whether the built-in
  permutation is pristine. Keyed modes call `permute_keyed` or the plane path
  by default.
- The pure-JavaScript table-free path (`permuteCT`, the bitsliced S-box and
  MixColumns code and `shiftRowsPlanes`) uses arithmetic operations and is
  table-free with state-independent control flow.
- The tag comparison scans the full equal-length tag for both classes.

This is an argument about source structure, not a proof about generated code
or hardware. It does not cover cache behaviour, power, electromagnetic effects,
faults, speculative execution, compiler transformations or the WebAssembly
engine.

Remaining untimed or out-of-scope areas are:

- cache-timing attacks against the table path, and any power or fault attack;
- other CPUs, operating systems, Node versions, V8 engines and WebAssembly
  engines, and CPUs without AES-NI;
- public API modes other than `/256` `permuteCT`, `seal` and `ctEqual`, and
  whole-message modes at `/512`, `/1024` and `/256-H` (the underlying Rust
  permutation and direct plane paths at those widths are timed in section 4.1);
- failed-authentication, failed-commitment, invalid-frame and other error
  paths, which can branch or return early on observable error conditions;
- residual secret copies outside the buffers explicitly wiped in section 9
  (compiler temporaries, registers, allocator copies, engine internals and
  caller-owned inputs);
- masked implementations.

## 6. Interpretation

The useful statement is narrow:

> On this machine, with these builds and this input model, fixed-versus-random
> timing tests with positive controls found no class-dependent timing in the
> Rust keyed permutation at 32, 64 and 128 columns, in the direct plane paths at
> 32, 64 and 128 columns, in the tag comparison, or in the `/256` public
> JavaScript API workloads (`permuteCT`, `seal` and `ctEqual`) on the native,
> WebAssembly and pure tiers at 20,000 samples.

That does not establish constant-time execution. Reasons include:

- **The input model is narrow.** Fixed versus random states and inputs is one
  family. The test can miss a difference that needs a particular structure,
  key, nonce or message length.
- **The public API coverage is narrow.** The JavaScript tiers are timed only at
  `/256`, and only for `permuteCT`, `seal` and `ctEqual`. The underlying Rust
  plane code is timed at 64 and 128 columns, but wider whole-message public
  operations and the failure paths are not.
- **The WebAssembly tier runs in another engine.** It has no AES-NI path, uses
  SIMD128 plane-resident code inside Node's WebAssembly engine and JIT, falls
  back to pure JavaScript on engines without SIMD128, and wipes the used
  linear-memory scratch region in a `finally` block. That cleanup is best-effort
  and does not establish engine/JIT constant-time behaviour or exhaustive
  erasure (section 9).
- **The statistic is a screen.** The t-test compares trimmed means. A small
  class-correlated difference can sit below the noise floor at this sample
  size. The AES-NI permutation is fast enough that a few nanoseconds of real
  difference would be a larger relative effect; the test still reports
  nothing, but it cannot resolve arbitrarily small absolute differences.
- **The environment is not controlled.** SMT, interrupts, turbo, thermal
  throttling and other processes remain. The JavaScript runs were not
  affinity-pinned, and the shared host produced large run-to-run shifts in
  absolute means.
- **The table path needs a different instrument.** A cache attack depends on
  eviction sets and access patterns, not only on whether the whole permutation
  is faster for one class. The null result on `permute-table` must not be read
  as "the table path is fine".
- **The compiler and engine are part of the measurement.** Inlining,
  vectorisation and runtime dispatch changed the cost by more than an order of
  magnitude in earlier work. A different compiler version, Node version or CPU
  can produce different machine code and a different result.
- **AES-NI is trusted, not tested.** The AES-NI path is constant-time only if
  the hardware AES unit is data-independent, which this harness cannot check.
  It measures the surrounding code, not the instruction's internal timing.
- **Source inspection is not a proof.** Section 5 does not replace a
  constant-time analysis of generated code on each target.

## 7. Open evidence gaps

- Cache timing against the table path is untested; an eviction or Flush+Reload
  harness with a positive control on the same CPU would be needed.
- There is no memory-safety-style constant-time check on the Rust binary, such
  as ctgrind/Valgrind.
- Results cover one machine and one compiler/engine set per tier. Other
  microarchitectures, CPUs without SMT or AES-NI, other compilers, JavaScript
  engines and WebAssembly runtimes are untested.
- Public API timing covers only `/256` `permuteCT`, `seal` and `ctEqual`; wider
  profiles, `open`, SIV, commit, SC and masked implementations are untimed.
- The thresholds are screening heuristics with no pre-registered sample size,
  stopping rule or stated false-positive rate, and the runs are not paired or
  blocked against shared-host drift and autocorrelation.

## 8. Reproduction

```console
$ npm run timing:smoke
$ npm run timing -- --samples 20000 --warmup 2000 --label "machine description"
$ npm run timing -- --samples 20000 --warmup 2000 --json
$ npm run timing -- --only permute-keyed-512 --samples 20000
$ npm run timing:js:smoke
$ npm run timing:js -- --samples 20000 --warmup 5000 --label native-r1
$ XHA24_NO_NATIVE=1 npm run timing:js -- --samples 20000 --warmup 5000 --label wasm-r1
$ XHA24_NO_ACCEL=1 npm run timing:js -- --samples 20000 --warmup 5000 --label pure-r1
```

On Windows PowerShell 5.1, setting `XHA24_NO_NATIVE=1` or `XHA24_NO_ACCEL=1`
before the command selects the tier; redirecting output with `>` writes
UTF-16LE, so use `cmd /c` or a UTF-8 capture helper when recording artifacts.
Pin the process to one CPU for Rust runs and record the affinity in the notes.

Raw artifacts from the runs above are repository-only:

- `analysis/timing-r4.txt`: Rust human output, all-width run A (2026-12-21).
- `analysis/timing-r4.json`: Rust JSON output, all-width run B (2026-12-21).
- `analysis/timing-js-native-r1.txt`: native-tier human output (2026-12-21).
- `analysis/timing-js-native-r1.json`: native-tier JSON output (2026-12-21).
- `analysis/timing-js-wasm-r1.txt`: WebAssembly-tier human output (2026-12-21).
- `analysis/timing-js-wasm-r1.json`: WebAssembly-tier JSON output (2026-12-21).
- `analysis/timing-js-pure-r1.txt`: pure-JavaScript human output (2026-12-21).
- `analysis/timing-js-pure-r1.json`: pure-JavaScript JSON output (2026-12-21).
- `analysis/timing-r3.txt`: Rust human output, `/256` AES-NI run A (2026-12-17).
- `analysis/timing-r3.json`: Rust JSON output, `/256` AES-NI run B (2026-12-17).
- `analysis/timing-r2.txt`: Rust human output, plane-path run A (2026-12-15).
- `analysis/timing-r2.json`: Rust JSON output, plane-path run B (2026-12-15).
- `analysis/timing-r1.txt`, `analysis/timing-r1.json`: earliest recorded run
  (2026-12-14), kept for history.
- `analysis/bench-rust-r4.json`: the current Rust throughput run (all widths).
- `analysis/bench-js-native-r1.json`: JavaScript API throughput with the addon.
- `analysis/bench-js-wasm-r4.json`: JavaScript API throughput with the
  WebAssembly tier after the row and row-pair layouts for the wide profiles
  (2026-12-20).
- `analysis/bench-js-wasm-r3.json`: earlier JavaScript API throughput with the
  WebAssembly tier after the shuffle ShiftRows and fused unroll (2026-12-20).
- `analysis/bench-js-wasm-r2.json`: earlier JavaScript API throughput with the
  WebAssembly tier after SIMD128 optimisation (2026-12-20).
- `analysis/bench-js-wasm-r1.json`: earlier pre-SIMD128 WebAssembly throughput
  (2026-12-18).
- `analysis/bench-js-pure-r1.json`: pure-JavaScript fallback throughput.
- `analysis/bench-rust-r3.json`: earlier `/256` AES-NI throughput run.
- `analysis/bench-rust-r2.json`: the post-plane-integration Rust throughput run.
- `analysis/bitslice-r2.json`: the S-box and plane-permutation microbenchmark.

The timing harness is not a per-push CI gate. Timing measurements are noisy and
a failing threshold on a shared runner would be a false alarm; run the smoke
test manually or on a dedicated machine when the implementation changes.

## 9. Zeroization and scratch cleanup

Best-effort zeroization and scratch cleanup were added on 2026-12-21 without
changing output bytes, KATs, differential records, frozen vectors, profiles or
round counts. They are source-level measures intended to shorten the residency
of keys, states, scratch and unauthenticated plaintext; they are not a
constant-time result and not an exhaustive-erasure guarantee.

### 9.1 Rust core

- `rust/src/wipe.rs` provides `wipe`, `wipe_u32`, `wipe_u64`, `wipe_u128`, the
  unsafe `wipe_raw` and, for wasm32, `wipe_v128`, using volatile stores plus a
  `compiler_fence(Ordering::SeqCst)`. There is no external dependency.
- `Duplex` wipes key and state on `Drop`, `Sponge` wipes state on `Drop`, and
  the wasm `PlaneState` wipes its planes. Mode internals wipe expected tags,
  derived keys, temporary ciphertext/concatenation/commitment buffers, stack
  scratch and failed plaintext candidates.
- `ByteSink::wipe_written` is a default no-op so custom sinks remain
  source-compatible. Built-in `Vec<u8>` wipes its written bytes and `SliceSink`
  wipes its written prefix. `aead::open_into`, `siv_open_with_into`,
  `commit_open_into` and `sc_open_into` call it on failure, and the high-level
  `open` wrappers also wipe failed `Vec` outputs. A custom sink that stores
  unauthenticated plaintext must override `wipe_written` or discard the output
  itself.

### 9.2 Native addon and WebAssembly ABI

- `native/src/lib.rs` arms an `OutputGuard` on a freshly allocated ArrayBuffer
  backing store. Authentication failure, `SliceSink::finish` length panic or
  `napi_create_typedarray` error drops the guard and wipes the entire buffer
  before the exception leaves the addon; successful hand-off disarms it. Failed
  sink calls also wipe the written prefix.
- `wasm/src/lib.rs` returns zero-initialized memory from `xha24_alloc` as an
  exact-size boxed slice, and `xha24_dealloc` wipes the slice before dropping
  it. `write_result` scopes a `SliceSink` and wipes the whole output slice on
  failure, not only the bytes written so far.

### 9.3 JavaScript adapter and pure JavaScript

- `src/wasm.js` copies inputs into a reusable linear-memory scratch region.
  `withOutput` wipes the used `[base, base + total)` region in a `finally` block
  on success, authentication failure and thrown errors; `permuteInPlace` wipes
  its used region in `finally`. When the scratch region grows, `ensure` wipes
  the old region before calling `xha24_dealloc`. Caller-owned inputs are never
  wiped.
- The pure-JavaScript table and table-free permutation scratch arrays
  (`ROW_SCRATCH`, `WORD_SCRATCH_A`/`WORD_SCRATCH_B`, `PLANE_SCRATCH`/
  `PLANE_SCRATCH_B`) are wiped in `finally` blocks, using the used prefix for the
  word and plane arrays.
- Pure-JavaScript padded buffers, concatenated keyed inputs, commitment inputs,
  expected tags and commitments, temporary ciphertext/output buffers and
  failed-open plaintext buffers are wiped. Caller-owned inputs are not wiped.
  `Duplex.destroy()` and `Sponge.destroy()` zero the key and state they own and
  are called by one-shot paths.

### 9.4 What the tests observe

- `tests/wipe.test.js` runs pure-JavaScript child processes with a
  `%TypedArray%.prototype.fill` spy and injected throws. It checks permutation
  scratch wipes on return and throw for the table path, table-free columns
  32/64/128 and row shifts; it also checks temporary and failed-plaintext wipes
  for hash/XOF helpers, AEAD, SIV, commit and SC while confirming that
  caller-owned inputs are unchanged.
- `tests/wasm.test.js` calls the raw ABI directly to check zeroed
  `xha24_alloc`, wipe-before-free behavior on a fresh top-of-heap allocation,
  and whole-output wipes on failed AEAD, SIV, commit and SC opens. It also uses
  the internal `_createBackend` test hook (exported by `src/wasm.js` for tests,
  not part of the package API) with instrumented exports to check scratch wipes
  on success, failure, thrown seal, scratch growth and `permuteInPlace`
  success/throw.
- Rust unit tests cover the wipe helpers, sink behavior and
  `failed_open_wipes_written_output` for AEAD, SIV, commit and SC. Native Rust
  tests cover `OutputGuard` arming, disarm and empty buffers. `npm test` runs
  227 tests, or 226 pass and 1 skipped when the native addon is unavailable.
- The zeroization rebuild artifacts are `wasm/xha24_wasm.wasm`, 104,531 bytes,
  SHA-256
  `8727570c220417dbfa57279f074c0785eb6a9b4c2cc5ebbe8e6682cbe4327f94`
  (15 exports, no imports), and `native/xha24_native.node`, 259,584 bytes,
  SHA-256
  `130cc20d30a68003fca6a0a3df67f5b991566e7567834ac0f70e43b8b6e0d11a`.

### 9.5 Non-claims

- These tests check specific source-level wipe call sites in controlled runs.
  They do not prove that every copy is erased, that an optimizer could not keep
  another copy, or that cleanup is constant-time.
- Rust compiler temporaries, registers, spills, allocator metadata and freed
  heap contents can retain values outside the explicitly wiped regions. The wasm
  deallocation test covers one fresh top-of-heap chunk; consolidated free chunks
  can contain allocator freelist metadata rather than secret bytes.
- JavaScript engines, JIT tiers and WebAssembly runtimes can retain copies in
  registers, stack frames, string/typed-array internals and garbage-collected
  memory. Successful outputs returned to callers and caller-owned inputs are
  deliberately not wiped.
- There is no formal memory-hardening tool (such as ctgrind/Valgrind) in the
  repository and no verified zeroization policy for deployment storage, swap or
  core dumps. `docs/16-open-issues.md` keeps the broader zeroization policy
  open.
