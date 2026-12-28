# Side-channel timing: Rust and JavaScript tiers

Status: **experimental, unreviewed, do not protect real data with this.** This
document records fixed-versus-random timing measurements, a targeted
Flush+Reload cache-timing screen and best-effort zeroization/scratch cleanup.
None is a constant-time certification and the cleanup is not an
exhaustive-erasure guarantee.

## 1. Question

Does the table-free keyed path, or the public JavaScript API on any accelerator
tier, show timing that depends on whether the input is fixed or random, under a
dudect-style fixed-versus-random test with a positive control? Separately, does
a targeted x86-64 Flush+Reload test observe the expected secret-indexed cache
access in the table S-box, and does it see that access in table-free workloads?

The fixed-versus-random answer recorded here is **no evidence at this sample
size**; the targeted cache answer is that **the expected table-path line access
is observed on all four S-box lines and the tested table-free workloads show no
evidence on those lines**. Neither result is "constant time". A null result is
a statement about one test, one machine, one input model and, for the cache
test, the four S-box cache lines at three width profiles. It says nothing about
power analysis, other cache attacks or lines, other CPUs, other WebAssembly
engines or untested failure paths.

## 2. What is not claimed

- This is not a proof of constant-time execution.
- The Flush+Reload screen is narrow: one x86-64 CPU, the four 64-byte S-box
  cache lines, one table round at each of 32, 64 and 128 columns, and full
  table-free scalar and plane permutations at those widths (14 workloads per
  run). Its `table-round` results observe the expected secret-indexed table
  access on every line; that confirms the documented table-path risk and is not
  key recovery or a new break. It does not cover a full table-path permutation,
  Prime+Probe, speculative execution, other CPUs or engines, or cache lines
  other than the S-box table.
- No claim is made about power, electromagnetic, fault or microarchitectural
  attacks beyond the narrow fixed-versus-random timing tests and the targeted
  Flush+Reload screen.
- The JavaScript tier measurements include the Node wrapper, dispatch, input
  copying, output allocation and V8 JIT or WebAssembly engine execution. They
  say nothing about constant-time guarantees of the engine, other engines or
  other JIT versions, and they are not a substitute for a review of generated
  machine code.
- The public API measurements in section 4.2 cover all four profiles for
  `permuteCT`, `seal`, `open`, SIV, commit and SC seal/open, and
  `open-fail-{256,256h,512,1024}` comparing a tag flipped at the first versus
  last tag byte. Failure screens cover the SIV tag, committing-profile
  commitment and SC commitment at `/256`, and malformed version and short SC
  frames at `/256` and `/1024`. Other tag and commitment positions, arbitrary
  validation errors and other failure paths are not separately timed.
- No claim is made about other CPUs, compilers, operating systems, SMT
  siblings, frequency scaling, interrupts or virtualisation.
- A passing result does not clear the table path and does not make the keyed
  path safe to deploy. The table path is still indexed by secret state.
- AES-NI is assumed to be data-independent. This harness measures the code
  around the AES instructions, not the internal timing of those instructions.
- Error behaviour is not claimed constant-time. The `open-fail-*`, `*-fail-*`
  and `malformed-*` workloads each compare two failing inputs and both classes
  must return `null`; other tag and commitment positions, arbitrary validation
  errors and other error paths are outside the timed workloads.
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
| `permute-keyed`, `permute-keyed-{256h,512,1024}` | fixed state | random state | `api.permuteCT(state, cols, rounds)` at that profile |
| `seal-{256,256h,512,1024}` | fixed key, nonce, 16-byte AD and 64-byte message | random key, nonce, AD and message | `api.seal(profile, ...)`, including wrapper, dispatch, copying and output allocation |
| `open-{256,256h,512,1024}` | fixed valid sealed input | random valid sealed input | `api.open(profile, ...)` on the same public wrapper |
| `open-fail-{256,256h,512,1024}` | valid ciphertext with first tag byte flipped | same ciphertext with last tag byte flipped | `api.open(profile, ...)`, both classes returning `null` |
| `siv-seal-*`, `siv-open-*`, `commit-seal-*`, `commit-open-*`, `sc-seal-*`, `sc-open-*` | fixed inputs | random inputs | the other public keyed modes at each of the four profiles |
| `siv-fail-256`, `commit-fail-256`, `sc-commit-fail-256` | sealed output with first SIV-tag or commitment byte flipped | same output with last SIV-tag or commitment byte flipped | `api.sivOpen`, `api.commitOpen`, `api.scOpen` at `/256`, both classes returning `null` |
| `malformed-version-{256,1024}` | same-length SC frame with version byte `0x00` | random frame with version byte `0xff` | `api.scOpen(profile, ...)`, version rejection, both classes returning `null` |
| `malformed-short-{256,1024}` | fixed bytes at length `4 * cols` | random bytes at the same length | `api.scOpen(profile, ...)`, minimum-length rejection, both classes returning `null` |
| `ct-eq` | equal 32-byte tags | tags differing in one bit | `api.ctEqual(a, tag)`, 100 calls per sample |

The `/256` permutation workload keeps its original `permute-keyed` name; the
other suffixes encode the profile. `open-fail-*` uses one fixed sealed input
with a tag mutation at the first versus the last tag byte, leaving ciphertext
and every other byte identical. `siv-fail-256`, `commit-fail-256` and
`sc-commit-fail-256` flip the first versus the last byte of the SIV tag, the
committing-profile commitment and the SC commitment, respectively.
`malformed-version-*` compares a fixed frame with version byte `0x00` and a
random frame with version byte `0xff` at the same length.
`malformed-short-*` compares fixed and random bytes at length `4 * cols`, one
byte below the `1 + 4 * cols` minimum SC frame length. Every rejection workload
returns `null` in both classes and the constructor checks both before timing.
These workloads screen the public wrapper's rejection paths for
position-dependent timing; they do not cover all error positions or establish
constant-time error handling.

The `r2` JSON schema adds a top-level `profiles` array of
`{"profile", "cols", "rounds"}` objects for `/256` (32 / 24), `/256-H`
(32 / 48), `/512` (64 / 48) and `/1024` (128 / 96), and adds `profile`, `cols`
and `rounds` to every result. The `r1` artifacts use the earlier single-profile
schema with top-level `profile`, `cols` and `rounds`.

All JavaScript workloads copy the selected class input into one common set of
working buffers before the timed call: `prepare` touches both input pools for
both classes and then leaves the chosen bytes in `current`. `permute-keyed`
writes into one common state buffer, `ModeWorkload` copies key, nonce, AD,
message and (for open) sealed bytes into common buffers, and `ct-eq` copies the
same fixed tag and flips one byte for class 1. The `ct-eq` harness converts the
boolean result with `| 0` instead of a class-dependent ternary. These details
matter: an earlier draft that selected preallocated input objects or branched
on the comparison result produced small class-correlated differences in the
native `seal-256` and pure `ct-eq` measurements. Those differences were in the
harness preparation and result handling, not in a table lookup; the recorded
harness removes them. The public call itself is still included, so the
measurement is a screen of the API path as shipped, not a codegen proof for any
one function.

The JavaScript harness runs in one Node process, so V8 JIT compilation and
garbage collection are part of the measurement. Each sample also copies the
selected 16-byte AD and 64-byte message; those fixed input lengths are part of
the input model, not a variable-length timing test.

### 3.3 Cache timing harness

The cache harness is `rust/src/bin/cache-timing.rs` (`xha24-cache-timing`,
`npm run timing:cache`). It is x86-64 only and uses `CLFLUSH`, `MFENCE`,
`LFENCE` and `RDTSC`. For every sample it chooses the class with the seeded
splitmix64 PRNG, prepares the workload input, flushes the target 64-byte line,
runs the workload, and times one volatile reload of the target with
`LFENCE; RDTSC; LFENCE; volatile read; LFENCE; RDTSC; LFENCE`. The Rust `SBOX`
table is 64-byte aligned, so its 256 bytes occupy exactly four cache lines.
`--line N` selects one of them: `0` is `SBOX + 0`, `1` is `SBOX + 64`, `2` is
`SBOX + 128` (the default) and `3` is `SBOX + 192`. The baseline line for the
controls and for the class 0 table state is line 0, except when the target is
line 0, then the baseline is line 2. The metric is reload cycles: on this host
a cache hit is roughly 43 cycles and a miss roughly 230 to 250 cycles. The same
1% trimmed means, Welch t-test and screening thresholds as the other harnesses
are applied.

| Workload | `cols` / rounds | Class 0 | Class 1 | Expected result on target line |
|---|---:|---|---|---|
| `control-constant` | n/a | reads control table baseline line | same | `no evidence` (negative control; target line untouched) |
| `control-leaky` | n/a | reads control table baseline line | reads target line | `LEAK` (positive control; class 1 loads target line) |
| `table-round`, `table-round-512`, `table-round-1024` | 32 / 24, 64 / 48, 128 / 96 | `apply_round` on `rc[0] XOR baseline byte`; every S-box index is the baseline offset | `apply_round` on the fixed state XOR random bytes; its lookups cover the S-box | `LEAK` (expected secret-indexed table-line access) |
| `ct-round`, `ct-round-512`, `ct-round-1024` | 32 / 24, 64 / 48, 128 / 96 | the same two states through table-free `apply_round_ct` | same | `no evidence` on target line |
| `ct-permute`, `ct-permute-512`, `ct-permute-1024` | 32 / 24, 64 / 48, 128 / 96 | full scalar table-free `permute_ct` on a fixed state | the same permutation on a random state | `no evidence` on target line |
| `plane-permute`, `plane-permute-512`, `plane-permute-1024` | 32 / 24, 64 / 48, 128 / 96 | full `bitslice::permute_planes` on a fixed state | the same permutation on a random state | `no evidence` on target line |

Defaults are 20,000 samples and 2,000 warm-up samples. The harness accepts
`--samples`, `--warmup`, `--seed`, `--line N` (0..3, default 2), `--label`,
`--only LIST`, `--json`, `--quick` (2,000 samples / 500 warm-up) and
`--self-test` (the two controls only; defaults to 5,000 samples / 1,000 warm-up
and fails if `control-leaky` has `|t| < 10` or `control-constant` has
`|t| >= 10`). `--only` matches substrings, so `--only table-round` runs all
three widths. JSON records `metric = reload_cycles`, `target_line`,
`target_offset`, `baseline_offset`, `target_line_bytes = 64`, sample counts,
seed, trim fraction and per-result `n0`, `n1`, trimmed means and standard
deviations, `diff_pct`, `t` and verdict.

### 3.4 Machine and build

| Item | Value |
|---|---|
| CPU | Intel Core i5-6200U, 2 cores / 4 threads, 2.3 GHz base |
| OS | Windows 10 Pro 19045 |
| Node | v24.20.0 |
| Rust compiler | rustc 1.100.1 (20ddd0171 2026-11-25) |
| Rust build | release, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` |
| Rust runs | 20,000 samples, 2,000 warm-up, 1% trim, seed `0x9e3779b97f4a7c15` |
| Cache runs | 20,000 samples, 2,000 warm-up, 1% trim, seed `0x9e3779b97f4a7c15`; r2 covers lines 0, 1, 2 and 3 (target offsets 0, 64, 128, 192) and 14 workloads across 32, 64 and 128 columns |
| JavaScript runs | 20,000 samples, 5,000 warm-up, 1% trim, seed `0x9e3779b9`; r3 covers 50 workloads (2 controls and 48 real) across four profiles, SIV/commit/SC at all profiles, failure and malformed-frame screens |
| Affinity | Rust r4 and cache r1 and r2 runs pinned to CPU 0 (cache runs verified affinity mask 1); JavaScript runs not affinity-pinned |
| WebAssembly module | deterministic SIMD128 build, 104,531 bytes, no imports |

The machine was not otherwise idle. The laptop is a dual-core mobile part with
shared thermal and power limits, so run-to-run variation is expected and is
visible in the results. The JavaScript runs and earlier Rust runs share the
same host; the JSON and human artifacts were recorded as separate runs, not as
two views of one run. The r3 JavaScript artifacts are dated 2026-12-23, the r2
artifacts 2026-12-22, the cache r1 artifacts 2026-12-25 and the cache r2
artifacts 2026-12-28.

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
  the fallback used when AES-NI is absent and by the WebAssembly tier. The absolute
  means are descriptive; shared-host load moved them between runs.
- The scalar table path reports `t = -1.34` and `-0.16`. Those values are a null
  result for this whole-permutation test, not a safety argument: the table path
  still indexes memory with secret state, and the targeted Flush+Reload tests
  in sections 4.7 and 4.8 observe that access directly on S-box cache lines.
- The tag comparison stays below `abs(t) = 1.4` in both runs.

### 4.2 JavaScript public API runs, 2026-12-23 (r3)

The r3 harness covers 50 workloads: the two controls, keyed permutation at all
four profiles, seal and open at all four profiles, first-versus-last tag
failure at all four profiles, SIV, commit and SC seal/open at all four
profiles, first-versus-last SIV-tag, commitment and SC-commitment failure at
`/256`, malformed SC version and short-frame rejection at `/256` and `/1024`,
and `ct-eq`. Each tier has a human artifact (`*-r3.txt`) and a JSON artifact
(`*-r3.json`) from separate full runs with 20,000 samples and 5,000 warm-up
samples. The native tier used the addon, the wasm tier used
`XHA24_NO_NATIVE=1`, and the pure tier used `XHA24_NO_ACCEL=1`.

Each cell below is `t` for the human run (A) followed by `t` for the JSON run
(B). Every real workload in all six runs is `no evidence`; the two controls
are included for reference.

| Workload | `cols` / rounds | native A / B | wasm A / B | pure A / B |
|---|---:|---:|---:|---:|
| `control-constant` | n/a | -0.77 / -0.02 | 0.03 / 2.89 | 0.11 / 1.89 |
| `control-leaky` | n/a | **-198.15 / -200.43** | **-235.26 / -221.57** | **-218.03 / -251.18** |
| `permute-keyed` | 32 / 24 | 0.97 / -1.45 | 0.55 / -0.28 | 0.27 / 1.42 |
| `permute-keyed-256h` | 32 / 48 | -1.01 / -0.43 | -0.48 / 2.12 | 1.26 / -1.03 |
| `permute-keyed-512` | 64 / 48 | -0.68 / 0.16 | 0.02 / -0.09 | -0.48 / -0.37 |
| `permute-keyed-1024` | 128 / 96 | -0.12 / -2.40 | -2.08 / 0.25 | -0.24 / -0.63 |
| `seal-256` | 32 / 24 | 0.94 / 0.54 | -0.32 / -1.42 | 0.10 / 0.23 |
| `open-256` | 32 / 24 | 0.48 / -1.72 | 0.61 / -0.83 | -1.74 / 0.74 |
| `seal-256h` | 32 / 48 | 2.54 / -2.27 | -0.22 / -3.02 | -4.08 / -1.48 |
| `open-256h` | 32 / 48 | 0.88 / 1.06 | -0.86 / 1.57 | 0.76 / 1.31 |
| `seal-512` | 64 / 48 | 2.08 / -0.83 | -1.82 / 0.33 | -2.96 / 3.59 |
| `open-512` | 64 / 48 | 0.79 / -1.89 | 0.95 / 1.15 | 3.29 / 1.97 |
| `seal-1024` | 128 / 96 | 0.48 / -0.28 | -1.22 / -0.31 | -1.11 / -1.98 |
| `open-1024` | 128 / 96 | 0.33 / 1.65 | -1.52 / -0.69 | 1.31 / -1.82 |
| `open-fail-256` | 32 / 24 | -1.44 / -1.76 | 1.12 / 0.89 | 1.03 / -0.49 |
| `open-fail-256h` | 32 / 48 | -0.24 / -0.41 | -0.05 / 0.45 | -0.06 / -1.34 |
| `open-fail-512` | 64 / 48 | 0.45 / 1.06 | 1.12 / -2.46 | 1.19 / 1.00 |
| `open-fail-1024` | 128 / 96 | 1.39 / 0.78 | -1.79 / 1.33 | 0.03 / -0.18 |
| `siv-seal-256` | 32 / 24 | 0.83 / -0.35 | -1.14 / -0.28 | -0.33 / 0.61 |
| `siv-open-256` | 32 / 24 | -1.22 / -0.46 | -0.89 / -0.36 | 0.39 / 0.02 |
| `commit-seal-256` | 32 / 24 | 1.44 / 2.71 | -1.39 / -0.46 | -0.67 / -0.31 |
| `commit-open-256` | 32 / 24 | 1.07 / 1.82 | 0.64 / 0.45 | 0.08 / 0.84 |
| `sc-seal-256` | 32 / 24 | 0.11 / -0.98 | -0.36 / -0.49 | 1.43 / -1.07 |
| `sc-open-256` | 32 / 24 | -1.52 / 0.08 | 0.84 / -0.87 | -0.12 / -0.51 |
| `siv-seal-256h` | 32 / 48 | 0.04 / -2.09 | 1.54 / -0.65 | 0.39 / -0.78 |
| `siv-open-256h` | 32 / 48 | -1.16 / -0.30 | 1.09 / 1.46 | -3.51 / -1.26 |
| `commit-seal-256h` | 32 / 48 | -0.46 / 0.40 | 0.61 / -1.00 | 0.35 / 1.28 |
| `commit-open-256h` | 32 / 48 | 0.09 / 0.97 | -1.01 / 0.45 | 2.31 / -1.07 |
| `sc-seal-256h` | 32 / 48 | -0.17 / 0.79 | 0.05 / -0.59 | -0.90 / 1.02 |
| `sc-open-256h` | 32 / 48 | 0.03 / -0.20 | -0.94 / 0.21 | 0.88 / -0.03 |
| `siv-seal-512` | 64 / 48 | 1.18 / -1.04 | 2.54 / 0.74 | 0.26 / -0.76 |
| `siv-open-512` | 64 / 48 | 2.74 / 0.90 | -0.51 / -0.22 | -2.22 / 0.77 |
| `commit-seal-512` | 64 / 48 | 0.15 / -1.68 | 1.64 / 0.55 | -1.23 / -0.64 |
| `commit-open-512` | 64 / 48 | -0.93 / -0.68 | -1.77 / -2.15 | 0.13 / 2.80 |
| `sc-seal-512` | 64 / 48 | 3.34 / 1.05 | -0.56 / -0.77 | -0.96 / -0.49 |
| `sc-open-512` | 64 / 48 | -1.22 / 0.45 | 0.21 / 0.12 | -0.11 / -0.72 |
| `siv-seal-1024` | 128 / 96 | 0.89 / -3.35 | -0.52 / -2.52 | 0.97 / -0.86 |
| `siv-open-1024` | 128 / 96 | 0.67 / 1.04 | -0.29 / -0.00 | -1.22 / -0.78 |
| `commit-seal-1024` | 128 / 96 | 1.30 / 0.47 | 0.15 / -1.20 | -0.32 / -0.79 |
| `commit-open-1024` | 128 / 96 | -0.89 / -0.04 | 1.62 / -1.23 | 1.33 / 0.91 |
| `sc-seal-1024` | 128 / 96 | 2.26 / 0.04 | -0.07 / 2.28 | 0.08 / -0.64 |
| `sc-open-1024` | 128 / 96 | -0.14 / -0.08 | -1.88 / 0.44 | -1.12 / -0.27 |
| `siv-fail-256` | 32 / 24 | -1.50 / -0.56 | 0.48 / -0.52 | 0.80 / -0.64 |
| `commit-fail-256` | 32 / 24 | -0.97 / 1.17 | 1.40 / -2.63 | -1.99 / -0.24 |
| `sc-commit-fail-256` | 32 / 24 | -1.10 / 0.35 | -0.35 / -0.32 | 0.28 / 0.71 |
| `malformed-version-256` | 32 / 24 | -1.81 / -1.05 | -0.75 / -0.63 | -0.04 / 0.28 |
| `malformed-version-1024` | 128 / 96 | -0.97 / -0.57 | 2.37 / -1.07 | -1.16 / 0.35 |
| `malformed-short-256` | 32 / 24 | 1.43 / -1.31 | -1.33 / 0.76 | -0.20 / 0.68 |
| `malformed-short-1024` | 128 / 96 | 1.00 / 1.89 | 1.00 / 0.05 | 1.16 / -0.70 |
| `ct-eq` | n/a | 0.14 / -0.45 | 0.00 / -1.27 | -0.50 / -0.23 |

- The positive control is detected in all six runs; its smallest `abs(t)` is
  198.15 in the native human run. The negative control stays below
  `abs(t) = 2.89` across all six runs.
- No real workload in any run reaches the `LEAK` or `suspicious` threshold.
  The largest real `abs(t)` is 3.35 on native `siv-seal-1024`, 3.02 on wasm
  `seal-256h` and 3.59 on pure `seal-512` in the JSON runs; in the human runs
  the maxima are 3.34 on native `sc-seal-512`, 2.54 on wasm `siv-seal-512`
  and 4.08 on pure `seal-256h`.
- All 48 non-control workloads report no evidence in both runs of every tier.
  Every rejection workload (`open-fail-*`, `*-fail-256` and `malformed-*`)
  returns `null` in both classes; those screens compare two failing inputs and
  do not test success-versus-failure timing. The `open-fail-1024` cell that was
  borderline in the r2 human wasm run (`t = -4.76`) is `-1.79` human and `1.33`
  JSON here.
- The three tiers show the expected ordering in absolute time. In the JSON
  runs native `permute-keyed` is 602.6 ns, `seal-256` 3.11 us and `open-1024`
  17.6 us; wasm `/256` `permute-keyed` is 3.73 us and `/1024` 47.6 us; pure
  `/256` is 9.23 us, `seal-256` 40.6 us and `open-1024` 543 us. Absolute means
  drift between runs with shared-host load; the class comparison within a run
  is the statistic.
- The wasm and native tiers include N-API or WebAssembly engine and JIT timing.
  The pure tier includes the complete JavaScript table-free path, wrapper,
  copying and allocation. The same caveats about engine internals, host load
  and other CPUs and engines remain, and there is no power or fault test. The
  targeted cache tests in sections 4.7 and 4.8 cover the Rust S-box lines (all
  four lines and three widths in r2), not these JavaScript tiers.

### 4.2.1 Historical JavaScript public API runs, 2026-12-22 (r2)

The r2 harness covered 23 workloads: the two controls, keyed permutation
at all four profiles, seal and open at all four profiles, first-versus-last tag
failure at `/256` and `/1024`, SIV, commit and SC seal/open at `/256`, and
`ct-eq`. Each tier has a human artifact (`*-r2.txt`) and a JSON artifact
(`*-r2.json`) from separate full runs with 20,000 samples and 5,000 warm-up
samples. The native tier used the addon, the wasm tier used
`XHA24_NO_NATIVE=1`, and the pure tier used `XHA24_NO_ACCEL=1`.

Each cell below is `t` for the human run (A) followed by `t` for the JSON run
(B). All real workloads are `no evidence` except the marked wasm row.

| Workload | `cols` / rounds | native A / B | wasm A / B | pure A / B |
|---|---:|---:|---:|---:|
| `control-constant` | n/a | 0.70 / 1.17 | -0.49 / 0.65 | -0.14 / 0.25 |
| `control-leaky` | n/a | **-211.80 / -212.35** | **-202.07 / -202.78** | **-239.36 / -197.07** |
| `permute-keyed` | 32 / 24 | 1.17 / 1.78 | -0.57 / -0.18 | 0.30 / -0.88 |
| `permute-keyed-256h` | 32 / 48 | -0.81 / -0.20 | 0.15 / -1.94 | 0.28 / -0.03 |
| `permute-keyed-512` | 64 / 48 | -0.09 / 0.44 | -1.28 / -0.26 | -1.13 / -0.84 |
| `permute-keyed-1024` | 128 / 96 | -1.06 / 1.07 | 0.56 / 0.40 | -0.01 / -1.82 |
| `seal-256` | 32 / 24 | 0.13 / -0.79 | 0.15 / -1.52 | -0.79 / 0.42 |
| `open-256` | 32 / 24 | 0.82 / -2.30 | 1.02 / 0.15 | 0.66 / -1.67 |
| `seal-256h` | 32 / 48 | 2.61 / -1.53 | 0.19 / 0.70 | 0.14 / -0.26 |
| `open-256h` | 32 / 48 | 2.28 / 0.09 | -1.08 / -0.17 | -0.50 / -1.79 |
| `seal-512` | 64 / 48 | -0.52 / 1.27 | -1.53 / -0.01 | 2.95 / -0.01 |
| `open-512` | 64 / 48 | 1.17 / -1.08 | 0.17 / 0.40 | 0.62 / -1.01 |
| `seal-1024` | 128 / 96 | 0.61 / 0.91 | 1.99 / -0.76 | -0.30 / -0.36 |
| `open-1024` | 128 / 96 | 0.45 / 1.85 | 0.53 / 0.97 | -0.73 / -1.92 |
| `open-fail-256` | 32 / 24 | 0.29 / -0.42 | -0.38 / 1.19 | 0.03 / -1.79 |
| `open-fail-1024` | 128 / 96 | 0.19 / -0.42 | **-4.76** / 1.25 | 1.62 / 1.23 |
| `siv-seal-256` | 32 / 24 | -3.35 / 1.53 | -0.71 / 0.23 | 0.18 / -1.41 |
| `siv-open-256` | 32 / 24 | 0.18 / -1.57 | 0.34 / -0.27 | -1.21 / 0.29 |
| `commit-seal-256` | 32 / 24 | -1.05 / -1.20 | -1.85 / 0.96 | -0.21 / -0.50 |
| `commit-open-256` | 32 / 24 | -2.27 / -1.84 | -0.25 / 0.33 | 0.81 / 0.28 |
| `sc-seal-256` | 32 / 24 | 1.67 / -2.73 | -2.27 / 1.63 | -0.54 / 0.85 |
| `sc-open-256` | 32 / 24 | 0.85 / -1.62 | -1.29 / 1.37 | 0.20 / -1.23 |
| `ct-eq` | n/a | 0.12 / -1.47 | 0.46 / -0.72 | -1.38 / 1.09 |

- The positive control is detected in all six runs; its smallest `abs(t)` is
  197.07 in the pure JSON run. The negative control stays below `abs(t) = 1.17`
  across all six.
- The JSON runs report no class-dependent timing in any real workload. The
  largest real `abs(t)` is 2.73 on native `sc-seal-256`, 1.94 on wasm
  `permute-keyed-256h` and 1.92 on pure `open-1024`.
- The wasm human run reports `open-fail-1024` at `t = -4.76`, just past the
  `4.5` screening threshold (`mean0 = 184,272.8` ns, `mean1 = 188,540.6` ns,
  a 2.32% difference). The separate wasm JSON run reports `t = 1.25` for the
  same workload. A targeted follow-up as a third sample
  (`analysis/timing-js-wasm-open-fail-1024-r2.json`, 60,000 samples, 10,000
  warm-up) reports `mean0 = 187,090.5` ns, `mean1 = 188,108.8` ns (0.54%
  difference) and `t = -1.88`, no evidence. The borderline human result did not
  reproduce as a stable class effect; it is recorded rather than discarded, and
  it is a reminder that the threshold is a heuristic on a shared host with 23
  workloads. It is not proof that the path is constant-time.
- All wasm and native `open-fail-*` rows other than that borderline run are
  below `abs(t) = 1.85`, and the pure `open-fail-*` rows are at most `1.79`.
  Both tag positions return `null` in every sample; the test compares failure
  position, not success versus failure.
- In the JSON run the mean times are descriptive of this host only. Native
  `/256` `permute-keyed` is 707.2 / 702.4 ns (fixed / random), `/512` is about
  1.24 us and `/1024` about 4.3 us; native `seal-1024` is 19.3 / 19.2 us and
  `open-1024` 18.2 / 18.0 us. Wasm `/256` `permute-keyed` is about 3.69 us and
  `/1024` about 46.5 us; pure `/256` is about 9.17 us, `seal-256` 40.9 us and
  `seal-1024` 536.8 us. Absolute means drift between runs with host load; the
  class comparison within a run is the statistic.
- The wasm and native tiers include N-API or WebAssembly engine and JIT timing.
  The pure tier includes the complete JavaScript table-free path, wrapper,
  copying and allocation. The same caveats about engine internals, host load
  and other CPUs and engines remain, and there is no power or fault test. The
  targeted cache tests in sections 4.7 and 4.8 cover the Rust S-box lines (all
  four lines and three widths in r2), not these JavaScript tiers.

### 4.2.2 Historical JavaScript public API runs, 2026-12-21 (r1)

The earlier harness covered only `/256` `permuteCT`, `seal` and `ctEqual`. Each
tier has a human artifact and a JSON artifact from separate full runs with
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
- The negative control stays below the threshold in both runs.
- No workload reaches the `LEAK` or `suspicious` threshold. The AES-NI keyed
  permutation reports `abs(t) = 1.96` and `0.11`; the tag comparison `1.68` and
  `0.81`; the table path `2.72` and `3.71`.
- The keyed permutation costs about 150 ns per 128-byte state, roughly 15x
  faster than the plane path in section 4.4. A fixed absolute difference is
  therefore a larger fraction of the mean, which makes the null result a
  tighter statement in relative terms, not a weaker one. It is still a null
  result at one sample size, not a proof.
- Run B is a little slower than run A on the tag comparison and the controls.
  The difference is machine-level drift between runs, not a stable class effect.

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
- The negative control stays below the threshold in both runs.
- No real workload reaches the `LEAK` threshold. The keyed permutation and the
  tag comparison stay below `abs(t) = 3.5` in both runs.
- The table path is at `t = -2.72` in run A and `t = -3.50` in run B. Both
  values are below the screening threshold, and this is also the path that the
  design already distrusts; a null result here is not a safety argument.
- Run B is a little slower than run A on the table and tag workloads. The
  difference is machine-level drift between runs, not a stable class effect.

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

### 4.7 Flush+Reload cache-timing runs, 2026-12-25

Two separate full runs were recorded on 2026-12-25. Run A is the human output
(`analysis/cache-timing-r1.txt`); run B is the JSON output
(`analysis/cache-timing-r1.json`). Both used 20,000 samples, 2,000 warm-up
samples, the default seed and label `flush-reload-r1`, and were pinned to CPU 0
with `cmd /c start /b /wait /affinity 1`; a PowerShell child started the same
way reported affinity mask `1`. Both ran on the machine in section 3.4 (Intel
Core i5-6200U, Windows 10 Pro 19045, rustc 1.100.1).

| Workload | Class 1 touches target line? | Run A mean0 / mean1 (cycles) | Run A `t` | Run B mean0 / mean1 (cycles) | Run B `t` | Verdict |
|---|---|---:|---:|---:|---:|---|
| `control-constant` | no (neither class) | 233.6 / 233.2 | 0.44 | 235.438 / 235.316 | 0.130 | `no evidence` |
| `control-leaky` | yes (synthetic line 2) | 235.5 / 43.1 | **310.50** | 238.444 / 43.471 | **256.913** | **`LEAK`** |
| `table-round` | yes (secret-indexed S-box line) | 233.8 / 43.7 | **348.92** | 233.585 / 43.826 | **343.338** | **`LEAK`** |
| `ct-round` | no (table-free) | 238.1 / 239.8 | -1.92 | 247.499 / 247.615 | -0.103 | `no evidence` |
| `plane-permute` | no (table-free) | 231.7 / 231.0 | 1.47 | 248.957 / 247.636 | 1.178 | `no evidence` |

Class counts were close to balanced (9,940 to 10,060 per class).

- The two controls behave as required. In `control-leaky` class 1 reads line 2
  and then reloads it in about 43.5 cycles, while class 0 reads only line 0 and
  misses the target line in about 238 cycles; the difference is detected at
  `t = 310.50` and `256.913`. In `control-constant` neither class touches the
  target line and both reload in about 233 to 235 cycles with no evidence of a
  class difference (`t = 0.44` and `0.130`).
- `table-round` shows the expected secret-indexed table-line access. Class 0
  supplies `rc[0]` as the state, so after the round-constant XOR every S-box
  lookup uses index 0 and only the line containing `SBOX[0]` is touched. Class 1
  uses `rc[0] XOR random`, so its 128 S-box lookups cover the table and load the
  line containing `SBOX[128]` in essentially every sample. The reload drops from
  about 234 cycles on a miss to about 43.7 cycles on a hit, a difference of about
  81% with `t = 348.92` and `343.338`. This directly observes one cache line's
  state depending on secret-indexed table access in one table round at 32
  columns (24-round schedule).
- `ct-round` runs the same two state classes through the scalar table-free
  `apply_round_ct`, and `plane-permute` runs fixed versus random bytes through
  `bitslice::permute_planes` at 32 columns / 24 rounds. Neither touches the
  S-box table, and neither shows evidence of a class difference in reload cycles
  for this line (`t = -1.92` and `1.47` for `ct-round`; `-0.103` and `1.178` for
  `plane-permute`). Absolute means differ between the runs by up to about 10
  cycles for these workloads, which is shared-host drift; the within-run class
  comparison is the statistic.
- The `table-round` result is an expected confirmation of the documented
  table-path cache risk, not a new break and not a key-recovery demonstration.
  The two classes were deliberately constructed to make the target line unused
  in one class and used almost always in the other, and the test does not recover
  any S-box index, key or output. It shows that the table path's secret-indexed
  access is observable in this cache state on this CPU.
- The null results for `ct-round` and `plane-permute` cover one 64-byte line, one
  round or one 32-column permutation, one CPU and this sample size. They do not
  show that table-free paths avoid every cache line (other S-box lines, stack,
  scratch or round-constant lines were not targeted) and they say nothing about
  other widths, full permutations, branches, speculation, Prime+Probe, other
  cache attacks, other CPUs, engines or power and fault attacks. They are not a
  constant-time proof. The r1 build preceded the 64-byte `SBOX` alignment added
  for r2; r1 remains the historical record for its recorded target address, and
  r2 repeats line 2 on the aligned table and extends to all four lines and all
  three widths.

### 4.8 Flush+Reload cache-timing runs, 2026-12-28 (four lines and three widths)

Five separate full runs were recorded on 2026-12-28 with the Rust `SBOX`
aligned to 64 bytes, so the table occupies exactly four targetable cache lines.
Run A is the human output on default line 2 (`analysis/cache-timing-r2.txt`);
run B is the JSON output on line 2 (`analysis/cache-timing-r2.json`); runs C,
D and E are JSON outputs for line 0, line 1 and line 3
(`analysis/cache-timing-r2-line0.json`, `analysis/cache-timing-r2-line1.json`,
`analysis/cache-timing-r2-line3.json`). All five used 20,000 samples, 2,000
warm-up samples, the default seed, label `flush-reload-r2` (or
`flush-reload-r2-lineN`), and were pinned to CPU 0 with
`cmd /c start /b /wait /affinity 1`; a PowerShell child started the same way
reported affinity mask `1`. Each run measured all 14 workloads on the machine
and build in section 3.4.

| Workload | A line 2 | B line 2 | C line 0 | D line 1 | E line 3 | Verdict |
|---|---:|---:|---:|---:|---:|---|
| `control-constant` | 0.980 | 0.229 | -2.340 | -1.263 | 0.549 | `no evidence` |
| `control-leaky` | **238.050** | **256.809** | **262.416** | **190.081** | **196.631** | **`LEAK`** |
| `table-round` | **352.100** | **274.170** | **254.663** | **285.856** | **278.744** | **`LEAK`** |
| `ct-round` | -1.580 | 1.061 | -0.731 | 0.127 | 0.065 | `no evidence` |
| `ct-permute` | 0.510 | -1.321 | -1.293 | -0.696 | -0.230 | `no evidence` |
| `plane-permute` | -1.090 | -1.277 | -0.671 | 1.140 | -1.017 | `no evidence` |
| `table-round-512` | **351.620** | **338.899** | **349.263** | **345.426** | **287.966** | **`LEAK`** |
| `ct-round-512` | -0.440 | -2.092 | -3.339 | -1.137 | -2.740 | `no evidence` |
| `ct-permute-512` | 1.330 | -0.561 | 0.764 | -1.410 | 0.447 | `no evidence` |
| `plane-permute-512` | -0.420 | 0.661 | -0.197 | 0.122 | -1.223 | `no evidence` |
| `table-round-1024` | **301.670** | **355.319** | **208.569** | **301.141** | **350.436** | **`LEAK`** |
| `ct-round-1024` | 3.540 | 1.784 | 3.226 | 1.678 | 1.628 | `no evidence` |
| `ct-permute-1024` | 0.640 | -2.057 | -0.582 | -0.635 | -0.772 | `no evidence` |
| `plane-permute-1024` | -2.370 | 1.335 | -1.227 | 0.717 | -1.234 | `no evidence` |

- The controls behave as required in all five runs. `control-constant` reports
  `no evidence` in every run with `|t| <= 2.340` and `control-leaky` reports
  `LEAK` in every run with `|t| = 190.081` to `262.416`. Class counts are close
  to balanced within each run.
- All 15 `table-round*` cells (three widths times five runs) report `LEAK`,
  with `|t| = 208.569` to `355.319`. Class 0 leaves every S-box index on the
  baseline line, so the target line stays uncached; class 1 uses a random state
  whose 128, 256 or 512 lookups cover the table, so the target line is loaded
  in essentially every sample. The reload falls from roughly 229 to 256 cycles
  on a miss to roughly 42 to 49 cycles on a hit. This observes the
  secret-indexed table-line access on all four S-box lines at 32, 64 and 128
  columns for one table round per width. The classes were deliberately
  constructed to separate the target line, so this is an expected confirmation
  of the documented table-path risk, not key recovery or a new break.
- All 45 table-free cells (three workload families times three widths times
  five runs) report `no evidence`. The largest `|t|` is 3.54 on `ct-round-1024`
  in run A; the per-family maxima across the five runs are 3.54 for
  `ct-round*`, 2.057 for `ct-permute*` and 2.370 for `plane-permute*`. The
  `ct-permute*` and `plane-permute*` workloads run full 24, 48 and 96 round
  permutations at 32, 64 and 128 columns respectively, and `ct-round*` runs one
  round at each width; none references the S-box table. Absolute means drift
  between runs with shared-host load, so the within-run class comparison is the
  statistic.
- The alignment change makes the Rust `SBOX` table occupy exactly four 64-byte
  cache lines. It changes memory layout only; output bytes, KATs, profiles,
  round counts and frozen vectors are unchanged.
- Limits: one CPU, one aligned table, one input model and this sample size. The
  table-path workloads are one round each at 24, 48 and 96 rounds, not a full
  table-path permutation, and they deliberately choose states that isolate the
  target line. The four target lines are the only cache lines tested; stack,
  scratch, round-constant and code lines, full access traces, the `/256-H`
  32-column 48-round schedule, Prime+Probe and other cache attacks, other CPUs,
  engines and tiers, and power, fault or speculative attacks remain untested.
  The result is not a constant-time proof.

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
- The scalar table round (`apply_round`) indexes `SBOX` with secret state; the
  targeted tests in sections 4.7 and 4.8 observe the expected cache-line access
  for one S-box line and for all four S-box lines at 32, 64 and 128 columns.
  The table-free scalar round (`apply_round_ct`), scalar permutation
  (`permute_ct`) and plane permutation (`permute_planes`) do not reference the
  S-box table.

The argument concerns source structure, not generated code or hardware. It
does not cover every cache line or cache attack, power,
electromagnetic effects, faults, speculative execution, compiler
transformations or the WebAssembly engine.

Remaining untimed or out-of-scope areas are:

- other cache lines (stack, scratch, round-constant and code), a full table-path
  permutation and full S-box access trace, the `/256-H` 32-column 48-round
  schedule in the cache harness, cache attacks beyond Flush+Reload (including
  Prime+Probe), cache behaviour of the JavaScript and WebAssembly tiers, and any
  power or fault attack;
- other CPUs, operating systems, Node versions, V8 engines and WebAssembly
  engines, and CPUs without AES-NI;
- public API modes and inputs beyond those listed in section 3.2
  (`permuteCT`, `seal`, `open`, SIV, commit and SC seal/open at all four
  profiles, `open-fail` at all four profiles, SIV/commit/SC failure screens at
  `/256`, malformed SC version and short frames at `/256` and `/1024`, and
  `ctEqual`);
- other tag and commitment positions, arbitrary validation errors, other error
  paths and failure positions beyond those screens, which can branch or return
  early on observable error conditions;
- residual secret copies outside the buffers explicitly wiped in section 9
  (compiler temporaries, registers, allocator copies, engine internals and
  caller-owned inputs);
- masked implementations.

## 6. Interpretation

The useful statement is narrow:

> On this machine, with these builds and this input model, fixed-versus-random
> timing tests with positive controls found no class-dependent timing in the
> Rust keyed permutation at 32, 64 and 128 columns, in the direct plane paths at
> 32, 64 and 128 columns, in the tag comparison, or in the 50 JavaScript
> public-API workloads on the native, WebAssembly and pure tiers at 20,000
> samples. The JavaScript workloads cover the controls, `permuteCT`, `seal`,
> `open`, SIV, commit and SC seal/open at all four profiles, first-versus-last
> tag failure at all four profiles, first-versus-last SIV-tag, commitment and
> SC-commitment failure at `/256`, malformed SC version and short frames at
> `/256` and `/1024`, and `ctEqual`. The earlier r2 run's one borderline wasm
> human `open-fail-1024` cell (`t = -4.76`) did not reproduce in its JSON run
> (`1.25`) or a 60,000-sample targeted repeat (`-1.88`); r3 repeated
> `open-fail-1024` on all tiers with no evidence.

A second targeted statement is also narrow:

> On the same machine and CPU 0, a Flush+Reload test of the four aligned S-box
> cache lines detected the synthetic leak and observed the expected
> secret-indexed table-line access in `table-round`, `table-round-512` and
> `table-round-1024` across five 20,000-sample runs (`|t| = 208.569` to
> `355.319`), while the table-free `ct-round*`, `ct-permute*` and
> `plane-permute*` workloads showed no evidence on those lines (`|t| <= 3.54`).

That cache result confirms the table path exposes a secret-dependent cache
state on every S-box line at all three widths. It is not key recovery, not a
full cache audit and not a constant-time proof.

That does not establish constant-time execution. Reasons include:

- The input model is narrow. Fixed versus random states and inputs is one
  family, with fixed AD and message lengths. The test can miss a difference
  that needs a particular structure, key, nonce, message length or failure
  position.
- Public API coverage is still partial. The JavaScript tiers are timed
  at all four profiles for `permuteCT`, `seal`, `open`, SIV, commit and SC
  seal/open and `ctEqual`, and for first-versus-last tag failure; failure
  screens cover the SIV tag, commitment and SC commitment at `/256` and
  malformed SC version and short frames at `/256` and `/1024`. Other failure
  positions, arbitrary malformed inputs, validation errors and
  commitment-failure paths are not separately timed. The underlying Rust plane
  code is timed at 64 and 128 columns, but wider whole-message Rust SIV,
  commit and SC operations are not.
- The WebAssembly tier runs in another engine. It has no AES-NI path, uses
  SIMD128 plane-resident code inside Node's WebAssembly engine and JIT, falls
  back to pure JavaScript on engines without SIMD128, and wipes the used
  linear-memory scratch region in a `finally` block. That cleanup is best-effort
  and does not establish engine/JIT constant-time behaviour or exhaustive
  erasure (section 9).
- The statistic is a screen. The t-test compares trimmed means. A small
  class-correlated difference can sit below the noise floor at this sample
  size. The AES-NI permutation is fast enough that a few nanoseconds of real
  difference would be a larger relative effect; the test still reports
  nothing, but it cannot resolve arbitrarily small absolute differences.
- The environment is not controlled. SMT, interrupts, turbo, thermal
  throttling and other processes remain. The JavaScript runs were not
  affinity-pinned, and the shared host produced large run-to-run shifts in
  absolute means. Across the six r3 runs (50 workloads each, 48 real) no real
  workload crossed the 4.5 screening threshold; the largest was pure human
  `seal-256h` at `t = -4.08`. In r2 one of 126 real-workload cells across the
  human and JSON runs crossed the threshold and did not reproduce. With 48
  real workloads per run and no multiplicity adjustment, an occasional
  borderline t-value is expected from noise as well as from a real small
  effect, so neither a single passing run nor a single borderline run is
  conclusive.
- The table path has an observed cache leak on all four S-box lines. A
  cache attack depends on eviction sets and access patterns, not only on
  whether the whole permutation is faster for one class. The section 4.7 and
  section 4.8 tests confirm the expected secret-indexed S-box line access, so
  the null result on `permute-table` must not be read as "the table path is
  fine". The cache test covers four 64-byte lines, one table round per width and
  full table-free permutations at three widths, not a full table-path
  permutation.
- The cache test is a targeted screen. It compares deliberately chosen
  states (baseline S-box index versus random) on each of four 64-byte lines at
  32, 64 and 128 columns, one CPU and 20,000 samples per run. It does not
  measure full access traces, key recovery, non-S-box lines, whole table-path
  permutations, the `/256-H` 48-round schedule, Prime+Probe, branch prediction
  or other microarchitectures.
- The compiler and engine are part of the measurement. Inlining,
  vectorisation and runtime dispatch changed the cost by more than an order of
  magnitude in earlier work. A different compiler version, Node version or CPU
  can produce different machine code and a different result.
- The AES-NI path assumes data-independent hardware. It is constant-time only
  if the hardware AES unit is data-independent, which this harness cannot
  check. It measures the surrounding code, not the instruction's internal
  timing.
- Source inspection is not a proof. Section 5 does not replace a
  constant-time analysis of generated code on each target.

## 7. Open evidence gaps

- The targeted Flush+Reload test covers the four S-box cache lines, one table
  round at 32, 64 and 128 columns and full table-free scalar and plane
  permutations at those widths on one CPU, and does not demonstrate key
  recovery. It does not cover the full table-path permutation, non-S-box cache
  lines, a full access trace, the `/256-H` 32-column 48-round schedule in the
  cache harness, Prime+Probe or eviction-set attacks, other cache levels,
  branch prediction, speculation, other CPUs or the JavaScript/WebAssembly
  tiers. Its table-free null results are for those four lines and this sample
  size, not a proof.
- There is no memory-safety-style constant-time check on the Rust binary, such
  as ctgrind/Valgrind.
- Results cover one machine and one compiler/engine set per tier. Other
  microarchitectures, CPUs without SMT or AES-NI, other compilers, JavaScript
  engines and WebAssembly runtimes are untested.
- Public API timing covers `permuteCT`, `seal`, `open`, SIV, commit and SC
  seal/open at all four profiles, `open-fail-*` at all four profiles,
  SIV/commit/SC failure screens at `/256`, malformed SC version and short
  frames at `/256` and `/1024`, and `ctEqual`; other failure positions,
  arbitrary malformed inputs, validation errors and masked implementations are
  untimed. The largest r3 real-workload `abs(t)` was 4.08 (pure human
  `seal-256h`, below the 4.5 threshold); a larger pre-registered sample or
  repeated interleaved runs would be needed to resolve small effects.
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
$ npm run timing:js -- --samples 20000 --warmup 5000 --label native-r3
$ XHA24_NO_NATIVE=1 npm run timing:js -- --samples 20000 --warmup 5000 --label wasm-r3
$ XHA24_NO_ACCEL=1 npm run timing:js -- --samples 20000 --warmup 5000 --label pure-r3
$ XHA24_NO_NATIVE=1 npm run timing:js -- --samples 60000 --warmup 10000 --only open-fail-1024 --label wasm-open-fail-1024-r2 --json
$ npm run timing:cache:smoke
$ npm run timing:cache -- --samples 20000 --warmup 2000 --label flush-reload-r1
$ npm run timing:cache -- --samples 20000 --warmup 2000 --json --label flush-reload-r1
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --label flush-reload-r1"
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --label flush-reload-r2"
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --json --label flush-reload-r2"
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --line 0 --json --label flush-reload-r2-line0"
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --line 1 --json --label flush-reload-r2-line1"
$ cmd /c "start /b /wait /affinity 1 rust\target\release\xha24-cache-timing.exe --samples 20000 --warmup 2000 --line 3 --json --label flush-reload-r2-line3"
```

The r3 commands were each run once for human output and once with `--json`,
producing the six `r3` artifacts below. The targeted `wasm-open-fail-1024-r2`
repeat was the r2 follow-up. The cache r1 commands were run on 2026-12-25
through the affinity wrapper, once for human output
(`analysis/cache-timing-r1.txt`) and once with `--json`
(`analysis/cache-timing-r1.json`); the recorded artifacts were normalized to LF
UTF-8 without BOM. The cache r2 commands were run on 2026-12-28 through the
affinity wrapper, once for human output on line 2
(`analysis/cache-timing-r2.txt`), once with `--json` on line 2
(`analysis/cache-timing-r2.json`), and once with `--json` on each of lines 0, 1
and 3 (`analysis/cache-timing-r2-line0.json`,
`analysis/cache-timing-r2-line1.json`,
`analysis/cache-timing-r2-line3.json`), also normalized to LF UTF-8 without
BOM.

On Windows PowerShell 5.1, setting `XHA24_NO_NATIVE=1` or `XHA24_NO_ACCEL=1`
before the command selects the tier; redirecting output with `>` writes
UTF-16LE, so use `cmd /c` or a UTF-8 capture helper when recording artifacts.
Pin the process to one CPU for Rust runs and record the affinity in the notes.

Raw artifacts from the runs above are repository-only:

- `analysis/cache-timing-r1.txt`: Flush+Reload cache-timing human output, run A (2026-12-25).
- `analysis/cache-timing-r1.json`: Flush+Reload cache-timing JSON output, run B (2026-12-25).
- `analysis/cache-timing-r2.txt`: Flush+Reload cache-timing human output, line 2 run A (2026-12-28).
- `analysis/cache-timing-r2.json`: Flush+Reload cache-timing JSON output, line 2 run B (2026-12-28).
- `analysis/cache-timing-r2-line0.json`: Flush+Reload cache-timing JSON output, line 0 run C (2026-12-28).
- `analysis/cache-timing-r2-line1.json`: Flush+Reload cache-timing JSON output, line 1 run D (2026-12-28).
- `analysis/cache-timing-r2-line3.json`: Flush+Reload cache-timing JSON output, line 3 run E (2026-12-28).
- `analysis/timing-r4.txt`: Rust human output, all-width run A (2026-12-21).
- `analysis/timing-r4.json`: Rust JSON output, all-width run B (2026-12-21).
- `analysis/timing-js-native-r3.txt`: native-tier human output, 50 workloads (2026-12-23).
- `analysis/timing-js-native-r3.json`: native-tier JSON output, 50 workloads (2026-12-23).
- `analysis/timing-js-wasm-r3.txt`: WebAssembly-tier human output, 50 workloads (2026-12-23).
- `analysis/timing-js-wasm-r3.json`: WebAssembly-tier JSON output, 50 workloads (2026-12-23).
- `analysis/timing-js-pure-r3.txt`: pure-JavaScript human output, 50 workloads (2026-12-23).
- `analysis/timing-js-pure-r3.json`: pure-JavaScript JSON output, 50 workloads (2026-12-23).
- `analysis/timing-js-native-r2.txt`: historical native-tier human output, 23 workloads (2026-12-22).
- `analysis/timing-js-native-r2.json`: historical native-tier JSON output, 23 workloads (2026-12-22).
- `analysis/timing-js-wasm-r2.txt`: historical WebAssembly-tier human output, 23 workloads (2026-12-22).
- `analysis/timing-js-wasm-r2.json`: historical WebAssembly-tier JSON output, 23 workloads (2026-12-22).
- `analysis/timing-js-wasm-open-fail-1024-r2.json`: targeted wasm 60,000-sample repeat of `open-fail-1024` (2026-12-22).
- `analysis/timing-js-pure-r2.txt`: historical pure-JavaScript human output, 23 workloads (2026-12-22).
- `analysis/timing-js-pure-r2.json`: historical pure-JavaScript JSON output, 23 workloads (2026-12-22).
- `analysis/timing-js-native-r1.txt`: historical native-tier human output (2026-12-21).
- `analysis/timing-js-native-r1.json`: historical native-tier JSON output (2026-12-21).
- `analysis/timing-js-wasm-r1.txt`: historical WebAssembly-tier human output (2026-12-21).
- `analysis/timing-js-wasm-r1.json`: historical WebAssembly-tier JSON output (2026-12-21).
- `analysis/timing-js-pure-r1.txt`: historical pure-JavaScript human output (2026-12-21).
- `analysis/timing-js-pure-r1.json`: historical pure-JavaScript JSON output (2026-12-21).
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
- `analysis/bench-js-pure-r2.json`: pure-JavaScript fallback throughput after
  the MixColumns local-load optimisation (2026-12-22).
- `analysis/bench-js-pure-r1.json`: earlier pure-JavaScript fallback throughput.
- `analysis/bench-rust-r3.json`: earlier `/256` AES-NI throughput run.
- `analysis/bench-rust-r2.json`: the post-plane-integration Rust throughput run.
- `analysis/bitslice-r2.json`: the S-box and plane-permutation microbenchmark.

The timing harnesses are not per-push CI gates. Timing and cache measurements
are noisy and a failing threshold on a shared runner would be a false alarm; run
the smoke tests manually or on a dedicated machine when the implementation
changes. CI runs the deterministic consistency checks (`npm run spec:check`,
`npm run conformance`, `npm run spec:bundle:check`), not the timing or cache
harnesses.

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
  239 tests; on a machine without the optional native addon the native parity
  test skips (238 pass, 1 skipped).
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
