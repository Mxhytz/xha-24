# `rust/`: XHA-24 in Rust (measurement port)

⚠ **Experimental, unreviewed. Do not protect real data with this.**

This crate exists for two reasons:

1. **Cross-check the reference implementation.** Two independent
   implementations of the same spec, in different languages, agreeing on every
   frozen KAT, is the cheapest bug detector there is. It already found one real
   defect, see "What this caught" below.
2. **Measure the design instead of the interpreter.** The pure-JavaScript
   reference now runs at about 10.4 MiB/s for the `/256` hash on this machine,
   the repository's optional native addon runs this crate's AES-NI core at
   Rust speed from JavaScript, and the optional portable WebAssembly tier runs
   the same core on a SIMD128 plane-resident software path when the addon is
   absent or disabled. A design claim about "cost per byte" still should not be
   a claim about Node.

It is *not* a production library: no constant-time guarantee, no fuzzing, and
the unkeyed hash fallback uses a table S-box. Zeroization is best-effort
source-level cleanup only (see "Zeroization and cleanup" below). A table-free
S-box and permutation are included for comparison and are checked against the
table byte-for-byte.

## Install cost

| Component | Size | Status here |
|---|---|---|
| rustup bootstrap | ~10 MB | |
| `stable-x86_64-pc-windows-msvc`, minimal profile | ~350–600 MB | installed (rustc 1.100.1) |
| Visual Studio Build Tools C++ toolset | 2–6 GB | **already present**, so no extra cost |

If the MSVC toolset were *not* present, that last row is the expensive one: it
dominates the install. On a machine without it, `rustup` will fail at link time
with "linker not found" and you'd need the "Desktop development with C++"
workload.

## Build and check

```console
cd rust
cargo build --release
cargo test --release

# Regenerate the vectors from the frozen JS KATs, then cross-check.
node ../scripts/gen-rust-vectors.js
./target/release/xha24-kat tests/vectors.txt     # 48 passed, 0 failed
```

`xha24-kat` reads `tests/vectors.txt`, which `scripts/gen-rust-vectors.js`
derives from `tests/kat.json`. So the Rust code is checked against *the same
bytes* as `npm test`, not against a hand-maintained copy.

## Benchmark

```console
./target/release/xha24-bench
```

Reports, per profile:

- **permutation MiB/s**: state bytes processed per second through the table
  S-box. This measures the round function directly.
- **permutation keyed MiB/s**: the same for the keyed path. Every supported
  width (`/256`, `/256-H`, `/512`, `/1024`) dispatches to AES-NI when the CPU
  has `aes`, `sse4.1` and `avx`; without it, keyed modes fall back to the
  plane-resident bitsliced permutation at 32, 64 and 128 columns, with the
  scalar table-free path remaining only for unsupported widths.
- **hash MiB/s**: message bytes per second, comparable to `npm run bench`.
- **seal / open MiB/s**: AEAD message bytes per second with the keyed default.

Measured on this machine (4 logical cores, `opt-level=3`, fat LTO, AES-NI
available, 64 KiB keyed message; recorded in `../analysis/bench-rust-r4.json`
with 0.25 s samples and best of 5 runs per cell):

| Profile | permutation | permutation keyed | hash | seal (keyed) | open |
|---|---|---|---|---|---|
| `/256` | 52.1 MiB/s | 701.5 MiB/s | 498.5 MiB/s | 433.0 MiB/s | 460.8 MiB/s |
| `/512` | 29.7 MiB/s | 402.6 MiB/s | 176.5 MiB/s | 171.5 MiB/s | 170.5 MiB/s |
| `/1024` | 12.5 MiB/s | 119.7 MiB/s | 60.0 MiB/s | 57.7 MiB/s | 58.3 MiB/s |
| `/256-H` | 20.4 MiB/s | 361.5 MiB/s | 224.4 MiB/s | 210.0 MiB/s | 214.0 MiB/s |

Every keyed and hash row uses AES-NI at its profile width; the `permutation`
column is the table path and stays scalar. Without AES-NI, keyed modes fall
back to the plane-resident bitsliced path at every supported width (32, 64 and
128 columns); the `/256` plane fallback measured about 33.8 MiB/s keyed and
16.5 MiB/s seal in an earlier run, within 1.3x of the table permutation. The
scalar table-free path remains only for unsupported widths. An earlier revision
reported the wider keyed paths about 100x slower than the table path; that
build did not inline the table-free S-box. The 2026-12-14 fix adds
`#[inline(always)]` to `sbox_ct` and `gf_inv_ct`, which is why the scalar
fallback is about 10x rather than 100x. On AES-NI CPUs the all-width path
supersedes the fallback for `/512` and `/1024`, and the plane fallback was later
generalized to all widths.

The pure-JavaScript fallback is far slower: about 10.4, 6.03, 3.07 and
4.33 MiB/s for hash on `/256`, `/512`, `/1024` and `/256-H`, and 5.84, 3.15,
1.29 and 1.88 MiB/s for a 64 KiB seal
(`../analysis/bench-js-pure-r1.json`). The optional JavaScript addon wraps
this crate and matches the Rust rows in `../analysis/bench-js-native-r1.json`;
the optional WebAssembly tier wraps the same core with no AES-NI path and
records 38.17/21.75/9.87/17.60 MiB/s hash and 37.29/21.72/9.52/17.51 MiB/s
seal for `/256`, `/512`, `/1024` and `/256-H`
(`../analysis/bench-js-wasm-r2.json`), about 1.6x to 2.9x its pre-SIMD128
baseline (`../analysis/bench-js-wasm-r1.json`), about 3.2x to 9.3x pure
JavaScript and 5.5x to 12.7x slower than the addon.
`../docs/09-comparison.md` §1.5, §1.6 and
§1.6.1 give the full tables and caveats.

`/256-H` is the same state as `/256` at 48 rounds. The benchmark enumerates
`PROFILES`, so it reports the high-margin row too. Doubling the rounds roughly
halves throughput: its hash is 0.45x and its seal 0.48x of `/256` in this run.
The benchmark's round loop and the host's thermal state account for the rest.

The full comparison against AES-256-GCM, SHA-2, SHA-3 and ChaCha20 is in
`../docs/09-comparison.md`, produced by `node ../scripts/compare-bench.js`.

Two things worth noting:

- `/1024` runs at roughly one third of the `/512` hash rate in this run. Its
  state and round count are each twice `/512`, and the wider register working
  set spills; the drop is implementation and width scaling, not a free lunch.
- AES-NI removes the table-latency and constant-time field-inversion
  bottlenecks for every profile on CPUs that have it. Without AES-NI the
  fallbacks still pay them; no fallback path makes the code constant-time in
  the formal sense.

The CPU is a 15 W part and throttles under sustained AES load. `--runs N` takes
the best of N passes per cell. The recorded run was taken from the built
binary on a shared host, and the same binary spans about 486 to 498 MiB/s for
the `/256` hash across the recorded artifacts depending on thermal state and
load; `../analysis/README.md` records the protocol.

The first version of this port ran at 19.6 MiB/s for `/256`. The fix was not
algorithmic: `slice::rotate_left` for a 1–3 byte shift degenerates into
element-by-element swapping, and strided column indexing defeats bounds-check
elimination. An explicit 3-byte temporary plus `copy_within`, and walking the
four rows as disjoint slices in lockstep, doubled it. Same vectors, 48/48.

## Bitsliced S-box and plane permutation

`xha24-bitslice` compares a bitsliced S-box and a full plane-resident
permutation against the scalar paths. 128 bytes is one `/256` state, and the
plane permutation keeps it in eight `u128` bitplanes across all 24 rounds; it
was later generalized to 32, 64 and 128 columns, keeping one such plane per
32-column chunk, and is used by the WebAssembly tier (vectorised with SIMD128)
as well as the no-AES-NI keyed fallback.

```console
$ cargo run --release --bin xha24-bitslice -- 3
$ cargo run --release --bin xha24-bitslice -- --json 3
$ npm run bitslice -- 3    # same, from the repository root
```

Recorded result (`../analysis/bitslice-r2.json`, one x86-64 machine, one release
build, 3 seconds per row):

| Workload | MiB/s |
|---|---:|
| Scalar table-free S-box | 97.7 |
| Table S-box | 600.9 |
| Bitsliced S-box, Boyar-Peralta core | 1088.0 |
| Transpose round-trip | 113.0 |
| Scalar table-free permutation (24 rounds) | 4.13 |
| Table permutation (24 rounds) | 34.8 |
| Plane-resident permutation (24 rounds) | 27.9 |

The first plain-`a^254` spike only reached 1.50x the scalar S-box, so it did not
justify a permutation. The second version adds three changes: GF(2^8) squaring
is linear and costs XORs, the transpose is a SWAR 8x8 bit-matrix transpose, and
the S-box core is the Boyar-Peralta circuit adapted from BearSSL's MIT-licensed
`br_aes_ct_bitslice_Sbox` (notice in `src/sbox_bp.rs`). The core is now 11.1x
the scalar S-box, and the full plane permutation is 6.75x the scalar table-free
permutation and 0.80x the table permutation. That was enough to integrate it for
keyed `/256` and later generalize it to all supported widths; hash and XOF
remain on the table path in Rust because their input is public and the table
path is still faster, while the WebAssembly tier uses the SIMD128 plane path
for them.
The benchmark above is a microbenchmark of one profile, not a suite throughput
claim, and it says nothing about constant-time execution.

## Timing

`xha24-timing` is a dudect-style fixed-versus-random harness for the keyed and
direct plane paths at every supported width (32, 64 and 128 columns, including
`/256-H`), the scalar table path and the tag comparison, with a constant
negative control and a synthetic 2x-work positive control. It reports Welch's
t-test on 1%-trimmed samples, supports `--batch N`, `--only NAME` and JSON
output with top-level `profiles` and per-result `cols`/`rounds`, and fails its
self-test if the synthetic leak is missed or if the negative control reports a
leak.

```console
$ cargo run --release --bin xha24-timing -- --samples 20000 --label "machine"
$ cargo run --release --bin xha24-timing -- --json
$ cargo run --release --bin xha24-timing -- --self-test
$ cargo run --release --bin xha24-timing -- --only permute-keyed-512 --samples 20000
```

On the development machine at 20,000 samples on 2026-12-21, pinned to CPU 0,
two all-width runs (`../analysis/timing-r4.txt` human and
`../analysis/timing-r4.json` JSON) detected the positive control at
`abs(t) = 246.38` and `334.54`, kept the negative control below `0.2`, and
reported no class-dependent timing for any real workload; the largest real
`abs(t)` was `2.66` on `permute-plane-1024`. Earlier `/256` runs remain in
`../analysis/timing-r2.*` (plane fallback) and `../analysis/timing-r3.*`
(AES-NI). The JavaScript public-API harness `../scripts/timing-js.js` measures
50 workloads (2 controls and 48 real) on the native, WebAssembly and pure tiers
(`npm run timing:js`; controls, `permuteCT`, `seal`, `open`, SIV/commit/SC
seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens
at `/256`, malformed SC version and short frames at `/256` and `/1024`, and
`ctEqual`).

That is a measurement, not a constant-time proof: it is one CPU, one compiler
and one input model, the JavaScript runs were not affinity-pinned, other
failure positions, arbitrary malformed inputs and validation errors are
untimed. A separate targeted x86-64 Flush+Reload cache test covers one S-box
line as below. The full method, results and limits are in
`../docs/17-side-channel.md`.

## Cache timing

`xha24-cache-timing` (`src/bin/cache-timing.rs`, `npm run timing:cache`,
`npm run timing:cache:smoke`) is an x86-64 Flush+Reload test of the 64-byte
cache line containing `SBOX[128]` (two lines after the line containing
`SBOX[0]`). Each sample flushes the target line, runs one workload, and times
one volatile reload with `RDTSC`; the 1% trimmed Welch t-test and thresholds
match `xha24-timing`. The five workloads are `control-constant` (negative
control), `control-leaky` (synthetic positive control), `table-round` (one
`apply_round` at 32 columns, where class 0 uses `rc[0]` so every S-box index is
0 and class 1 uses `rc[0] XOR random` so its lookups cover the table),
`ct-round` (the same two states through table-free `apply_round_ct`) and
`plane-permute` (fixed versus random bytes through `bitslice::permute_planes`
at 32 columns / 24 rounds).

```console
$ cargo run --release --bin xha24-cache-timing -- --samples 20000 --warmup 2000 --label "machine"
$ cargo run --release --bin xha24-cache-timing -- --samples 20000 --warmup 2000 --json
$ cargo run --release --bin xha24-cache-timing -- --self-test
```

Two separate runs pinned to CPU 0 on 2026-12-25
(`../analysis/cache-timing-r1.txt` human and `../analysis/cache-timing-r1.json`
JSON) gave: `control-constant` `t = 0.44`/`0.130`; `control-leaky`
`310.50`/`256.913`; `table-round` `348.92`/`343.338` (expected secret-indexed
S-box line access); `ct-round` `-1.92`/`-0.103`; and `plane-permute`
`1.47`/`1.178`. The table result confirms the documented cache risk on one
line. It covers one CPU, one cache line, one table round at 32 columns and one
32-column plane permutation; it is not key recovery, a full cache audit or a
constant-time proof, and does not cover other S-box lines, widths, full
permutations, Prime+Probe, other CPUs/engines, power or fault attacks.

This harness is also what exposed the codegen discrepancy above. Run it on a
quiet machine and do not make it a per-push CI gate; timing noise on a shared
runner would produce false alarms.

## What this caught

The frozen KAT file recorded `cols` and `input`/`output` for the raw
permutation, but **not the round count**. The JavaScript generator had always
used the default 24 rounds, including for `cols = 128`, while the `/1024`
profile uses a longer schedule (48 when the bug was found, 96 now). A consumer
of the KAT file therefore could not reproduce the vector, and the Rust port
failed on exactly that line:

```
MISMATCH line 5: permute 128 48 ...
```

The fix was to make `rounds` an explicit field of every permutation vector
(`scripts/gen-kat.js`, `tests/kat.test.js`). The vectors now describe the
permutation that the profiles actually use, and both implementations agree.

That is the whole argument for having two implementations: a spec that is
under-specified in one place will be under-specified differently in each
language, and the disagreement surfaces immediately.

## Zeroization and cleanup

`src/wipe.rs` provides volatile-store wipes (`wipe`, `wipe_u32`, `wipe_u64`,
`wipe_u128`, wasm-only `wipe_v128`, plus `fence` and unsafe `wipe_raw`) so
source-level cleanup is not folded away by the optimizer. `Duplex`, `Sponge`
and the wasm `PlaneState` wipe owned secret state on drop; mode internals wipe
expected tags, derived keys, temporary buffers, stack scratch and failed
plaintexts. `ByteSink::wipe_written` wipes written output for the built-in
`Vec<u8>` and `SliceSink` on failed opens; the default is a no-op so custom
sinks remain source-compatible and must discard or wipe unauthenticated output
themselves. Tests in `src/wipe.rs`, `src/sink.rs` and the AEAD, SIV, commit and
SC modules (`failed_open_wipes_written_output`) cover the helpers and built-in
failure paths.

This is best-effort source-level cleanup, not an exhaustive-erasure or
constant-time guarantee: compiler temporaries, registers, allocator copies and
other copies outside the explicitly wiped buffers can retain values. See
`../docs/17-side-channel.md` section 9.

## Layout

| file | role |
|---|---|
| `src/sbox.rs` | AES S-box, derived at compile time from the field definition |
| `src/aesni.rs` | AES-NI permutation for 32, 64 and 128 columns, with a runtime feature check |
| `src/bitslice.rs` | plane-resident permutation for 32, 64 and 128 columns, keyed/fast dispatch and fallbacks |
| `src/bitslice_wasm.rs` | SIMD128 plane-resident permutation and `PlaneState` for wasm32 |
| `src/sbox_bp.rs` | Boyar-Peralta S-box circuit on bitplanes |
| `src/permutation.rs` | `π` and `π⁻¹`, round constants, round function |
| `src/sponge.rs` | padding, sponge, hash/XOF/MAC/KDF |
| `src/aead.rs` | duplex AEAD, seal/open |
| `src/siv.rs` | SIV profile |
| `src/commit.rs` | committing AEAD |
| `src/sc.rs` | SIV + commitment + framed nonce |
| `src/lib.rs` | profiles and the public surface |
| `src/wipe.rs` | volatile-store zeroization helpers and compiler fence |
| `src/sink.rs` | `ByteSink`/`SliceSink` output handling and failed-open wipes |
| `src/bin/kat.rs` | cross-check against the JS KATs |
| `src/bin/bench.rs` | throughput measurement |
| `src/bin/aesni-bench.rs` | rounds sweep, AESENC-only floor and hash fit |
| `src/bin/timing.rs` | fixed-versus-random timing harness for all widths and modes, with controls |
| `src/bin/cache-timing.rs` | targeted x86-64 Flush+Reload cache-timing harness for one S-box line, with controls |
| `src/bin/bitslice.rs` | S-box and plane-permutation benchmark |
| `tests/vectors.txt` | generated; do not edit |

## Deliberate non-goals

- **No constant-time default S-box outside AES-NI.** All profile hash, XOF
  and keyed modes use AES-NI when the CPU has it. Without AES-NI, keyed modes
  use the plane-resident bitsliced path at every supported width (32, 64 and
  128 columns), the scalar table-free path remains only for unsupported widths,
  and hash/XOF use the table S-box whose input is public. The optional
  WebAssembly tier has no AES-NI path and runs the plane path for whole-message
  operations, including hash and XOF. All paths are tested for byte-for-byte
  equivalence and there are fixed-versus-random timing measurements covering
  the keyed and direct plane paths at 32, 64 and 128 columns, the `/256-H`
  profile, the table path and the tag comparison, plus 50 JavaScript public-API
  workloads (2 controls and 48 real) on the native, WebAssembly and pure tiers
  (`../docs/17-side-channel.md`). Those measurements are not proofs, cover one
  machine and one input model, and leave other failure positions, arbitrary
  malformed inputs and validation errors untested. A separate targeted x86-64
  Flush+Reload test covers one 64-byte S-box line and observes the expected
  table-path line access while `ct-round` and `plane-permute` show no evidence
  on that line; it is not a full cache audit and leaves other S-box lines,
  widths, full permutations, cache attacks beyond Flush+Reload and other CPUs
  untested.
- **SIMD and `unsafe` are confined to a few modules and the supported widths.**
  `src/aesni.rs` implements `/256`, `/512` and `/1024` on x86-64 behind a
  runtime `aes`/`sse4.1`/`avx` check, so a CPU without those features falls
  back and gets the same bytes. `src/bitslice_wasm.rs` uses `core::arch::wasm32`
  SIMD128 intrinsics for the WebAssembly tier, with `unsafe` limited to
  unaligned vector loads and stores. The public wrapper is safe; the AES-NI
  intrinsics sit in `unsafe` blocks whose invariants are the state length and
  the feature check. The pure-JavaScript implementation uses its own table-free
  and table paths. Numbers for the C-intrinsic path are therefore not
  comparable to the pure-JavaScript rows, and `../docs/09-comparison.md` says
  so.
- **Bounds checks are still in the scalar paths.** The AES-NI path indexes
  fixed-size buffers, so the comparison is not distorted by removed checks
  elsewhere.
