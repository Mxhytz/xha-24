# XHA-24 against AES, SHA-2, SHA-3 and ChaCha20

Status: **experimental, unreviewed, do not protect real data with this.**

This document answers two separate questions:

1. How fast is XHA-24 against the primitives it is usually compared to?
2. In what sense, if any, is it better?

The first question has a measured answer. The second has a design answer and a
large set of non-claims. They are kept separate because they rest on different
kinds of evidence.

## 1. Throughput

Method: one process per implementation, 64-byte AD, Node v24.20.0 on the
development machine (Intel i5-6200U, a 15 W mobile part). The built-in rows
use Node's OpenSSL bindings, so AES-GCM and ChaCha20-Poly1305 get optimised or
hardware-backed code. The XHA-24 JavaScript rows use the optional N-API addon
when it is loaded, labelled `JS+native`; with the addon absent or disabled they
use the optional portable WebAssembly tier, labelled `JS+wasm`; otherwise they
fall back to pure JavaScript, labelled `JS pure`. The table below is one
`node scripts/compare-bench.js 0.3 --runs 3 --markdown` run on 2026-12-18 with
the addon loaded: hash rows use a 1 MiB message and keyed XHA-24 rows use
64 KiB. The pure-JavaScript fallback is re-recorded on 2026-12-22 as
`analysis/bench-js-pure-r2.json`; `analysis/bench-js-pure-r1.json` is retained
as the earlier baseline. The Rust rows are the release build of `rust/`, measured by
`cargo run --bin xha24-bench -- --json`; every profile width uses the AES-NI
permutation described in §1.5 when the CPU has `aes`, `sse4.1` and `avx`.
Without those features Rust keyed modes fall back to the plane-resident
bitsliced path at every supported width, with the scalar table-free path only
for unsupported widths, and hash/XOF fall back to the table path. Dedicated
artifacts are `analysis/bench-js-native-r1.json`,
`analysis/bench-js-wasm-r4.json` (with `bench-js-wasm-r3.json` and
`bench-js-wasm-r2.json` earlier SIMD128 runs and `bench-js-wasm-r1.json` the
pre-SIMD128 baseline), `analysis/bench-js-pure-r2.json` (with
`analysis/bench-js-pure-r1.json` retained) and `analysis/bench-rust-r4.json`.

| Primitive | Throughput | vs AES-256-GCM |
|---|---:|---:|
| SHA-256 | 315.2 MiB/s | 1/2.26x |
| SHA3-256 | 254.1 MiB/s | 1/2.80x |
| SHA3-512 | 137.3 MiB/s | 1/5.18x |
| AES-256-GCM | 711.0 MiB/s | 1.00x |
| ChaCha20-Poly1305 | 579.7 MiB/s | 1/1.23x |
| XHA-24/256 hash (JS+native) | 488.4 MiB/s | 1/1.46x |
| XHA-24/256 seal (JS+native, 64 KiB) | 328.6 MiB/s | 1/2.16x |
| XHA-24/512 hash (JS+native) | 215.8 MiB/s | 1/3.29x |
| XHA-24/512 seal (JS+native, 64 KiB) | 144.7 MiB/s | 1/4.91x |
| XHA-24/1024 hash (JS+native) | 59.6 MiB/s | 1/11.9x |
| XHA-24/1024 seal (JS+native, 64 KiB) | 54.4 MiB/s | 1/13.1x |
| XHA-24/256-H hash (JS+native) | 187.0 MiB/s | 1/3.80x |
| XHA-24/256-H seal (JS+native, 64 KiB) | 156.0 MiB/s | 1/4.56x |
| XHA-24/256 hash (Rust) | 498.3 MiB/s | 1/1.43x |
| XHA-24/256 seal (Rust, keyed, 64 KiB) | 429.2 MiB/s | 1/1.66x |
| XHA-24/512 hash (Rust) | 216.2 MiB/s | 1/3.29x |
| XHA-24/512 seal (Rust, keyed, 64 KiB) | 211.1 MiB/s | 1/3.37x |
| XHA-24/1024 hash (Rust) | 60.9 MiB/s | 1/11.7x |
| XHA-24/1024 seal (Rust, keyed, 64 KiB) | 57.6 MiB/s | 1/12.3x |
| XHA-24/256-H hash (Rust) | 213.2 MiB/s | 1/3.33x |
| XHA-24/256-H seal (Rust, keyed, 64 KiB) | 147.3 MiB/s | 1/4.83x |

The pure-JavaScript fallback, with both accelerators disabled, is in §1.6;
the WebAssembly tier is in §1.6.1. Reproduce with:

```console
$ npm run compare
$ npm run compare -- 1 --runs 5 --markdown
$ npm run bench
$ XHA24_NO_NATIVE=1 npm run bench -- 0.3 --runs 3 --kib 64
$ XHA24_NO_ACCEL=1 npm run bench -- 0.5 --runs 3 --kib 64
$ npm run rust:bench
```

The numbers are machine-specific and move between runs. The 15 W mobile CPU
throttles under sustained AES load, so a run that starts immediately after a
build or another benchmark is measurably slower than one that starts from
idle. Dedicated artifacts and the comparison run differ accordingly: the
`/256` hash sits around 486 to 498 MiB/s across them, while the `/256` seal
spans about 329 to 433 MiB/s depending on when in the run it is measured.
Recorded artifacts use median and best values from repeated timed samples;
the protocol is in `analysis/README.md`. The wider rows are no longer around
1 MiB/s: AES-NI covers every profile, and the remaining drop comes from the
larger state and longer round schedule.

### 1.1 What the gap means

The pure-JavaScript reference is no longer the only JavaScript path. With the
optional N-API addon loaded, the JavaScript API dispatches whole-message
operations to the Rust AES-NI core and reaches the same speed class as the
Rust rows for `/256`: the dedicated addon artifact records 485.9 MiB/s for
hash and 420.8 MiB/s for seal (medians), against 498.5 and 433.0 MiB/s in the
Rust artifact. With the addon unavailable or disabled, the optional WebAssembly
tier runs the same Rust core through its SIMD128 plane-resident software path
and records 51.79 MiB/s for the `/256` hash and 46.92 MiB/s for a 64 KiB seal
(best 51.95 and 47.56); the pre-SIMD128 `r1` baseline recorded 15.87 and
15.81 MiB/s. Pure JavaScript runs at 8.70 MiB/s for the `/256` hash and
6.12 MiB/s for a 64 KiB seal on this machine in the 2026-12-22 r2 bench
(§1.6; the earlier r1 run recorded 10.4 and 5.84 under different host load).

The closeness to AES-256-GCM with the addon is expected and is not evidence
that the design is good. One XHA round is an AES round with a global ShiftRows,
so AES-NI performs almost all of the work; the suite is measuring the hardware
that AES-GCM also uses. The accounting for `/256` is:

- AES-256-GCM does 14 AES rounds per 16-byte block, about 0.88 AES instructions
  per byte, and runs several blocks in parallel.
- `/256` does 24 rounds per 128-byte permutation and absorbs 64 bytes per
  permutation, so it is 192 AES instructions plus 192 byte-blends per 64 bytes:
  about 3 AES instructions per byte, roughly 3.4x the AES work of GCM.
- `/512` and `/1024` use the same round shape over 16 and 32 AES blocks with
  48 and 96 rounds, so their AES work per absorbed byte doubles and quadruples
  again. The measured throughput drops accordingly.

`/256` still ends up within about 1.5x to 1.7x of GCM because the blend and the
sponge bookkeeping overlap with the AES unit, and because the comparison is
against a Node binding rather than a hand-tuned GCM. The measured reading is
that `/256` on AES-NI is in the same speed class as AES-GCM on this machine,
not that it wins: it spends more AES work per byte and has no assurance
argument.

Keyed modes improved for the same reason. Before the AES-NI path the `/256`
keyed permutation ran at 33.8 MiB/s (plane-resident) against 43.7 MiB/s for the
table path; the current run records 701.5 MiB/s for the keyed permutation and
433.0 MiB/s for a 64 KiB `seal`. AES-NI now covers `/512` and `/1024` too:
their keyed permutations run at 402.6 and 119.7 MiB/s instead of the earlier
scalar values, and their seals at 171.5 and 57.7 MiB/s. The plane-resident
bitsliced path is the fallback at every supported width when the CPU lacks
AES-NI, and the scalar table-free path remains only for unsupported widths.

This narrows the security-first default's cost at every width without changing
what the default *is*. The AES-NI path has no secret-indexed table load and no
secret-dependent branch; it is an implementation of the same permutation, not
a different one, and it is tested byte for byte against the scalar reference
at every width. It is not a constant-time guarantee: AES-NI is assumed to be
data-independent, which is a hardware assumption. A caller who accepts the
cache-timing risk can still select the table path with `{ tableFree: false }`;
the benchmark above does not. Targeted Flush+Reload tests confirmed the table
path's secret-indexed S-box line access in one round on all four S-box lines at
32, 64 and 128 columns on one CPU (`docs/17-side-channel.md` section 4.8).

For hash and XOF, whose input is public, the bottleneck used to be the S-box
table. Rust now uses the AES-NI permutation for every profile width, and the
JavaScript addon dispatches to the same core. The optional WebAssembly tier
cannot use AES-NI and runs the vectorised table-free plane-resident path for
whole-message operations including hash and XOF; pure JavaScript keeps both
the table and table-free paths. AVX2 is still a possible future step; none of
this changes the conclusion that XHA-24 has no speed advantage worth the loss
of assurance.

There is also a structural ceiling. Each 64-byte `/256` rate block pays for a
full 24-round permutation of the 128-byte state, so message throughput is
bounded by the per-permutation cost; the measured seal is already a large
fraction of the hash rate, leaving limited room in bookkeeping. Raising the
permutation further has a hard ceiling: 24 rounds of 8 AES instructions is 192
AES instructions per 128-byte state, so a wider SIMD unit or `VAES` would be
needed, and the sponge rate still halves the state cost. Speed remains a loss
against a dedicated AEAD even where the numbers are close.

The round count also scales with width: 24, 48 and 96 rounds. Throughput falls
by roughly the same factor, which the table shows for both languages.
`XHA-24/256-H` is the `/256` state at 48 rounds. In
`analysis/bench-rust-r4.json` it hashed at 224.4 MiB/s against 498.5 MiB/s for
`/256`, about 0.45x, and its keyed seal ran at 210.0 MiB/s against 433.0 MiB/s.
That matches the roughly 0.5x that doubling the rounds predicts. It is a
security-margin variant, not a speed claim, and it does not raise generic
security above the 256-bit capacity ceiling.

### 1.2 The 2026-12-14 codegen correction

The first timing run compared the harness with the throughput benchmark and
found a factor-of-12 difference on the table-free permutation. The cause was
code generation, not measurement: the table-free S-box was inlined and
vectorised in the timing binary and scalar in the benchmark build. Marking
`sbox_ct` and `gf_inv_ct` `#[inline(always)]` unified the two. The `/256`
table-free permutation moved from 0.358 to about 5.1 MiB/s and the seal from
0.156 to about 2.6 MiB/s, with no output change. The KATs, differential records
and unit tests still pass. The timing evidence is in
[`17-side-channel.md`](17-side-channel.md).

### 1.3 What would count as a speed win

A speed win would be one of:

- a bitsliced implementation competitive with portable ChaCha20, not with
  AES-NI;
- a profile with fewer rounds at the same measured security margin;
- a mode that does more useful work per permutation call.

It would not be "we beat AES-GCM in JavaScript", because that comparison says
nothing about the design. It also would not be a microbenchmark with a warm
cache and a zero-length message, and it is not "we reached AES-NI speed by
using AES-NI": the AES-NI path in §1.5 exists to stop a hardware gap from being
mistaken for a design result, not to support a comparison against AES-GCM.
XHA-24 still has no assurance argument, and being fast does not give it one.

### 1.4 The 2026-12-15 bitsliced spikes

The first performance work after the security checkpoint was a bounded
bitsliced S-box, then a full plane-resident `/256` permutation. The first run
used the same `a^254` inversion chain as the scalar table-free path and
bit-by-bit transposes. It reached 202.1 MiB/s for the plane-resident S-box core
and 20.4 MiB/s for the full S-box with both transposes, against 134.4 MiB/s for
the scalar table-free S-box. The core speedup was 1.50x, not enough to justify a
permutation.

The second run removed the avoidable costs:

- squaring in GF(2^8) is linear, so the `a^254` chain now uses XORs instead of
  full polynomial multiplications for its seven squarings;
- the 128-byte transpose is a SWAR 8x8 bit-matrix transpose, not a bit-by-bit
  loop;
- the S-box core uses the Boyar-Peralta circuit, adapted from BearSSL's MIT
  licensed `br_aes_ct_bitslice_Sbox` with the notice in `rust/src/sbox_bp.rs`;
- the permutation keeps the state in planes across all 24 rounds, so the two
  transposes are paid once per permutation, not once per round.

Command:

    npm run bitslice -- 3        # 3 seconds per workload
    npm run bitslice -- --json 3 # one JSON line

Recorded run (`analysis/bitslice-r2.json`, one x86-64 machine, one Rust release
build, three seconds per row):

| Workload | MiB/s | Relative to scalar table-free |
|---|---:|---:|
| Scalar table-free S-box (`sbox_ct`) | 97.7 | 1.00x |
| Table S-box | 600.9 | 6.15x |
| Bitsliced S-box, Boyar-Peralta core | 1088.0 | 11.1x |
| Transpose round-trip | 113.0 | 1.16x |
| Scalar table-free permutation (24 rounds) | 4.13 | 0.042x |
| Table permutation (24 rounds) | 34.8 | 0.356x |
| Plane-resident permutation (24 rounds) | 27.9 | 0.285x |

The direct comparisons that matter:

- The Boyar-Peralta core is 11.1x the scalar table-free S-box and 1.81x the
  table S-box.
- The full plane permutation is 6.75x the scalar table-free permutation.
- It is 0.80x the table permutation. It does not beat the table path, but it is
  close enough that hash/XOF stay on the table path and keyed modes get the
  faster secure path.

At that point the `/256` keyed modes in the Rust port dispatched to the plane
permutation when AES-NI was unavailable, with the scalar table-free path as
the fallback for `/512` and `/1024`; the all-width AES-NI path in §1.5 later
replaced the scalar path on AES-NI CPUs, and the plane path was later
generalized to 32, 64 and 128 columns for the fallback and the WebAssembly tier
(§1.6.1). Output bytes are unchanged: the 48
KATs and the 256-record differential corpus pass. In the 2026-12-15 bench
(`analysis/bench-rust-r2.json`) the `/256` keyed permutation ran at 33.8 MiB/s
against 5.09 MiB/s for the old scalar table-free path, and `seal` ran at
16.5 MiB/s against 2.63 MiB/s. The gains were 6.6x and 6.3x, and the result is
superseded by the AES-NI path in §1.5.

The plane path was also run through the fixed-versus-random timing harness at
20,000 samples: `permute-keyed` reported `|t| = 0.46`, the table path
`|t| = 2.72`, and the synthetic positive control `|t| = 229.5`. That run is
recorded in `analysis/timing-r2.txt` and `analysis/timing-r2.json`. After the
AES-NI path was integrated, the harness was rerun against it at 20,000 samples
on the 128-byte `cols = 32` state: two runs reported `permute-keyed` at
`|t| = 1.96` and `0.11` (mean about 150 ns per permutation), with the positive
control above `|t| = 260`; the record is `analysis/timing-r3.txt` and
`analysis/timing-r3.json`. The all-width run on 2026-12-21 extended the Rust
harness to the keyed and direct plane paths at 32, 64 and 128 columns, the
`/256-H` profile, the table path and the tag comparison: two runs at 20,000
samples reported positive controls at `|t| = 246.38` and `334.54`, the largest
real `|t| = 2.66`, and no workload above the screening threshold
(`analysis/timing-r4.txt`, `analysis/timing-r4.json`). The expanded JavaScript
public-API harness covers 50 workloads (2 controls and 48 real) on the native,
WebAssembly and pure tiers (controls, `permuteCT`, `seal`, `open`, SIV/commit/SC
seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure screens
at `/256`, malformed SC version and short frames at `/256` and `/1024`, and
`ctEqual`): the six r3 runs at 20,000 samples found no class-dependent timing
in any real workload, with positive controls from 198.15 to 251.18, negative
control below 2.89, and largest real `|t|` 3.35 native, 3.02 wasm and 3.59 pure
in the JSON runs (human maxima 3.34, 2.54 and 4.08, all below the 4.5 screening
threshold) (`analysis/timing-js-native-r3.*`, `analysis/timing-js-wasm-r3.*`,
`analysis/timing-js-pure-r3.*`). The earlier r2 harness covered 23 workloads;
one wasm human `open-fail-1024` cell was borderline at `t = -4.76` and did not
reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat
(`analysis/timing-js-wasm-open-fail-1024-r2.json`, `t = -1.88`); r3 repeated
that workload on all tiers with no evidence. The earlier r1 run covered only
the `/256` tiers and recorded positive controls from 127.07 to 411.90 and
largest real `|t| = 2.47` (`analysis/timing-js-*-r1.*`).

A null result is not a constant-time proof. A separate targeted x86-64
Flush+Reload test of all four 64-byte S-box cache lines (`SBOX + 0`, `64`, `128`,
`192`) at 32, 64 and 128 columns observed the expected secret-indexed table-line
access in one table round per width (`table-round*` `|t| = 208.569` to
`355.319` across five runs) and no evidence on those lines for table-free
`ct-round*`, `ct-permute*` and `plane-permute*` (`|t| <= 3.54`; family maxima
3.54, 2.057 and 2.370). That test covers one CPU and one table alignment, not
key recovery or a full table-path cache audit (`analysis/cache-timing-r2.txt`,
`analysis/cache-timing-r2.json`, `analysis/cache-timing-r2-line0.json`,
`analysis/cache-timing-r2-line1.json`, `analysis/cache-timing-r2-line3.json`;
historical one-line r1 in `analysis/cache-timing-r1.txt`,
`analysis/cache-timing-r1.json`). The
JavaScript public API screen covers 50 workloads but other failure positions,
arbitrary malformed inputs, validation errors and masked implementations are
untimed, the JavaScript runs were not affinity-pinned, the WebAssembly
measurement includes Node's engine and JIT but is not a constant-time
guarantee, and the AES-NI path additionally assumes the hardware AES unit is
data-independent. See [`17-side-channel.md`](17-side-channel.md).

### 1.5 The AES-NI path (2026-12-16, all widths 2026-12-18)

An XHA-24 round is the same sequence of AES rounds, so it can run on AES-NI
for every profile width. One XHA round over `cols` columns is

```
AddRoundConstant -> SubBytes -> ShiftRows(global, cols columns) -> MixColumns
```

and `AESENC` computes `SubBytes -> ShiftRows(local, 4 columns) -> MixColumns ->
AddRoundKey`. The two differ only in the width of ShiftRows. A fixed byte
pre-shuffle `P'` turns the local shift into the global one for any number of
4-column blocks, and the round constant folds into the *next* `AESENC` key, so
one round is

```
y[i+1] = AESENC(P'(y[i]), rc[i+1])
```

with `y[0] = x[0] ^ rc[0]` and a final zero-key `AESENC`. `P'` moves the same
six mask bytes in every 16-byte block from the next block, wrapping the last
back to the first, which is one `vpblendvb` with a constant mask. The mask is
width-independent, so the same construction covers 8, 16 and 32 AES blocks for
`/256`, `/512` and `/1024`.

The implementation is `rust/src/aesni.rs`; it requires `aes`, `sse4.1` and
`avx`, checks them at runtime, and exposes a const-generic
`permute_inner::<COLS, BLOCKS>` instantiated for `(32, 8)`, `(64, 16)` and
`(128, 32)`. `bitslice::permute_keyed` and `bitslice::permute_fast` call it for
every supported width. If the CPU lacks any required feature or the width is
not one of those three, `permute_keyed` falls back to the plane-resident
bitsliced path at every supported width (32, 64 and 128 columns) and the scalar
table-free path only for unsupported widths, while `permute_fast` falls back to
the scalar table path. Every path is compared
byte for byte with `permutation::permute`: unit tests cover all three widths,
seeds and round counts including the profile schedules, and the KATs, frozen
vectors and differential corpus are unchanged.

Two implementation details mattered:

- the state is converted from row-major to AES layout with an 8-instruction SSE
  transpose per four blocks, not a byte loop;
- the loop keeps the blocks in a fixed-size array and uses the round constant
  as the `AESENC` memory operand, so `/256` keeps its eight AES blocks in
  registers with no vector copies; wider widths spill as the register file
  requires.

A const-generic 24-round specialisation was tried and rejected: the compiler
fully unrolled it, the function grew to about 14,000 assembly lines, and it was
slower. A two-round manual unroll was also slower, because the extra live
registers spilled. The compact dynamic loop is the fast one.

Measured with `rust/src/bin/aesni-bench.rs` at `/256`:

| Workload | Result |
|---|---:|
| `/256` permutation, 24 rounds | about 700 MiB/s |
| Same loop with the blend removed (AESENC-only floor) | about 880 MiB/s |
| Load/transpose/store and harness baseline (`rounds = 0`) | about 75 ns |

So the round loop itself is at the AES unit's throughput, and the cross-block
blend costs roughly 1.2 ns per round. The remaining gap to the floor is the byte
blend, which cannot be removed: the global ShiftRows is not a column permutation,
so it cannot be commuted past MixColumns, and the moved bytes are not contiguous,
so a single `palignr` or `pshufb` cannot express them.

The hash path also stopped padding the whole message. `sponge_hash` streams
full rate-sized blocks straight from the caller's buffer and pads only a
stack-sized tail, which removed a 1 MiB allocation and copy per hash call. That
change alone moved the 1 MiB hash from about 439 to about 524 MiB/s and is
output-identical.

The current recorded run is `analysis/bench-rust-r4.json` (0.25 s per sample,
best of 5 runs per cell, 64 KiB keyed message, AES-NI active at every width):

| Profile | Permutation | Keyed permutation | Hash | Seal | Open |
|---|---:|---:|---:|---:|---:|
| `/256` | 52.1 | 701.5 | 498.5 | 433.0 | 460.8 |
| `/512` | 29.7 | 402.6 | 176.5 | 171.5 | 170.5 |
| `/1024` | 12.5 | 119.7 | 60.0 | 57.7 | 58.3 |
| `/256-H` | 20.4 | 361.5 | 224.4 | 210.0 | 214.0 |

The `Permutation` column is the table path and remains scalar. The wider keyed
rows are no longer around 1 MiB/s: AES-NI covers them, and the remaining drop
against `/256` comes from the larger state and the longer round schedule. The
CPU is a 15 W part and throughput varies with thermal state and host load; the
protocol and observed range are in `analysis/README.md`. None of this is a
claim about another machine, and none of it changes the assurance position: it
is a faster implementation of the same unreviewed permutation.

### 1.6 The optional JavaScript native addon (2026-12-18)

Pure JavaScript cannot reach the 400 MiB/s target for this permutation. On the
same machine, with both accelerators disabled (`XHA24_NO_ACCEL=1`) and a 64 KiB
message (`analysis/bench-js-pure-r2.json`, 2026-12-22, 0.5 s samples), the
fallback records:

| Profile | Hash | Seal | Open | SIV seal |
|---|---:|---:|---:|---:|
| `/256` | 8.70 | 6.12 | 6.24 | 3.06 |
| `/512` | 5.03 | 3.47 | 3.50 | 1.72 |
| `/1024` | 2.79 | 1.82 | 1.85 | 0.90 |
| `/256-H` | 5.07 | 2.82 | 3.33 | 1.66 |

That is about 5.4x to 9.2x slower than the WebAssembly tier in §1.6.1 and
about 21x to 71x slower than the native path depending on profile and
operation, and it is far below 400 MiB/s. The pure-JavaScript implementation
stays as the reference and final fallback.

The pure keyed paths improved after `mixColumnsPlanes` in `src/permutation.js`
was rewritten on 2026-12-22 to load each 32-column chunk once into locals and
write all eight output planes in one pass, instead of re-reading input planes
for each output plane. Output bytes, profiles, round counts and frozen vectors
are unchanged. Comparing `analysis/bench-js-pure-r2.json` with
`analysis/bench-js-pure-r1.json` (r1 used 0.25 s samples, r2 uses 0.5 s, and
the shared host moved between runs), the keyed medians rose by about 5% to 57%:
`seal-256` 5.84 to 6.12, `seal-512` 3.15 to 3.47, `seal-1024` 1.29 to 1.82,
`seal-256h` 1.88 to 2.82, and `open` and SIV rows similarly. The hash row uses
the table path, whose code did not change, and is a host-load control: it fell
from 10.4 to 8.70 MiB/s. The pure timing r2 run points the same way, with
`permute-keyed` at about 9.2 us in JSON (8.9 us in the human pass) against
11.5 us in the r1 human pass (16.4 us in the noisier r1 JSON run); see
`docs/17-side-channel.md`. The values are single-run measurements on a shared
host, not a controlled speed claim.

The optional addon in `native/` is a thin N-API wrapper around the Rust crate,
so it runs the same AES-NI core and produces the same bytes. `src/native.js`
loads `native/xha24_native.node`, or a platform prebuild, unless
`XHA24_NO_NATIVE=1` or `true` or `XHA24_NO_ACCEL=1` or `true` disables it.
`XHA24_NATIVE_PATH` is an exclusive override, so an invalid override falls back
to pure JavaScript rather than silently loading the bundled binary or trying
the WebAssembly tier. The loader requires the addon's `available()` to report
AES-NI support. Whole-message operations dispatch to it only when the supplied
permutation function has the pristine built-in marker; a custom or
monkeypatched wrapper, such as the spy in `tests/api.test.js`, falls back to
the JavaScript orchestration. Argument validation remains in JavaScript.

Outputs are written once into a V8-owned `ArrayBuffer` of the exact output
size through `ByteSink`/`SliceSink` and returned as a `Uint8Array`. An earlier
zero-copy external-buffer experiment was rejected because deferred finalizers
let synchronous loops grow resident memory without bound; direct-write into a
regular `ArrayBuffer` keeps memory bounded with no extra copy. Authentication
failure returns `null`, matching the JavaScript API. `tests/native.test.js`
checks loader disable/invalid-override behaviour, byte parity against a
pure-JS child process for every profile, direct-write buffer properties and
tamper rejection; without a built addon the parity test skips and CI still
passes.

The dedicated addon artifact `analysis/bench-js-native-r1.json` (1 MiB
message, 3 warmups, 3 samples of 0.3 s; medians, with best in parentheses)
records:

| Profile | Hash | Seal | Open | SIV seal |
|---|---:|---:|---:|---:|
| `/256` | 485.9 (490.9) | 420.8 (424.6) | 417.6 (418.8) | 216.6 (221.4) |
| `/512` | 216.6 (217.9) | 159.7 (181.5) | 198.2 (199.5) | 103.2 (105.6) |
| `/1024` | 59.9 (72.9) | 52.3 (55.4) | 51.1 (58.1) | 26.1 (27.2) |
| `/256-H` | 179.2 (218.7) | 174.2 (192.2) | 186.0 (196.6) | 73.5 (105.9) |

The addon meets the 400 MiB/s target for `/256` hash, seal and open on this
machine, and brings the wider profiles into the same range as their Rust rows.
It does not reach 400 MiB/s for the wider profiles, for `/256-H`, or for SIV,
which derives keys and authenticates before encrypting. Commit and SC are
multi-pass composites and are not separately recorded in this run. Being fast
is not a security upgrade: the addon accelerates the same experimental,
unreviewed construction and has the same warning.

### 1.6.1 The optional WebAssembly tier (2026-12-18; SIMD128 optimisation and wide layouts 2026-12-20)

WebAssembly has no AES round instruction, so this tier cannot use AES-NI. The
`wasm/` crate wraps the same Rust core in a no-import linear-memory ABI; the
module is 104,531 bytes and `src/wasm.js` loads it when the addon is absent or
disabled, unless `XHA24_NO_WASM=1` or `true` or `XHA24_NO_ACCEL=1` or `true`
disables it. `XHA24_WASM_PATH` is an exclusive override for the module path.
Whole-message operations dispatch to it under the same pristine-`permuteFn`
gate as the addon. `rust/src/bitslice_wasm.rs` holds each 32-column chunk's
eight bitplanes in SIMD128 `v128` registers across the round schedule, with
pre-transposed round constants, a reduced MixColumns network, fused SIMD
transpose networks, and a `PlaneState` kept across blocks by whole-message
sponge and duplex operations. The wide profiles convert to layouts that remove
the lane-shuffle MixColumns: `/1024` transposes chunks into rows with
`transpose_4x4_planes`, so each `v128` holds one row's 128 columns of a plane,
ShiftRows becomes a per-row 128-bit rotation fused into the S-box output and
MixColumns uses streaming XOR steps; `/512` packs rows 0/1 and 2/3 into 64-bit
lanes with `chunks_to_pairs512`, a fused shift and streaming mix; `/256` keeps
the chunk layout. The module runs that vectorised table-free path for
whole-message operations including `spongeHash`; it does not use the AES-NI or
scalar table paths. The repository `.cargo/config.toml` enables `+simd128` for
`wasm32-unknown-unknown`; an engine without SIMD128 rejects the module and falls
back to pure JavaScript. Outputs are copied into fresh exact-size V8-owned
`Uint8Array` objects, authentication failure returns `null`, failed-open output
and the used linear-memory scratch region are wiped by the ABI and JS adapter,
and allocations are zeroed and wiped before deallocation. Caller-owned inputs
are not wiped; these are best-effort source-level wipes, not exhaustive erasure
(`wasm/README.md`, `docs/17-side-channel.md` section 9).

The dedicated tier artifact `analysis/bench-js-wasm-r4.json` (64 KiB message,
3 warmups, 3 samples of 0.3 s per case; medians, with best in parentheses)
records:

| Profile | Hash | Seal | Open | SIV seal |
|---|---:|---:|---:|---:|
| `/256` | 51.79 (51.95) | 46.92 (47.56) | 47.76 (48.07) | 24.79 (24.82) |
| `/512` | 30.71 (31.12) | 29.20 (29.57) | 28.37 (28.39) | 14.70 (14.91) |
| `/1024` | 15.69 (15.98) | 15.10 (15.21) | 15.20 (15.36) | 7.63 (7.69) |
| `/256-H` | 27.26 (27.47) | 25.95 (26.09) | 24.98 (25.18) | 13.23 (13.25) |

Compared with the r3 run `analysis/bench-js-wasm-r3.json`, the changed
`/512` and `/1024` paths improved by about 1.01x to 1.14x, while the unchanged
`/256` and `/256-H` paths moved down 3% to 7% with shared-host load. These
medians are about 1.2x to 1.7x the SIMD128 r2 artifact
`analysis/bench-js-wasm-r2.json`, and about 2.6x to 4.1x the pre-SIMD128
baseline `analysis/bench-js-wasm-r1.json` (15.87/7.42/4.36/9.81 MiB/s hash and
15.81/7.48/4.34/9.70 MiB/s seal for `/256`, `/512`, `/1024` and `/256-H`).
Against pure JavaScript the tier is about 5.4x to 9.2x faster depending on
profile and operation, with the largest gains on keyed modes at wider profiles;
hash gains are smaller because pure JavaScript hash uses the table path. It is
still roughly 3.4x to 9.4x slower than the native AES-NI addon on this machine
and far below 400 MiB/s. This gap is structural for portable SIMD128 wasm: the
format has no AES round instruction, V8 on x64 exposes 16 vector registers
against a 32-vector `/1024` state and a 16-vector `/512` state plus S-box
temporaries, and the compiled round loops spill and reload part of the state
and working set; closing it needs AES instructions or nonportable host
imports, which this tier does not use. The WebAssembly tier is portable software,
not a replacement for native acceleration. The public-API timing screen on this
engine found no class-dependent timing in the r3 run at 20,000 samples
(`analysis/timing-js-wasm-r3.*`; earlier r2 `analysis/timing-js-wasm-r2.*`,
`docs/17-side-channel.md`), covering the controls, `permuteCT`, `seal`, `open`,
`open-fail-*` and SIV/commit/SC seal/open at all four profiles, SIV/commit/SC
failure screens at `/256`, malformed SC frames at `/256` and `/1024`, and
`ctEqual`; the one borderline r2 human `open-fail-1024` result did not
reproduce in its JSON run or targeted repeat, and r3 repeated it with no
evidence. The result covers one engine, one input model and fixed input lengths,
not a constant-time guarantee for WebAssembly or its JIT.

## 2. Where XHA-24 is not better

| Dimension | XHA-24 | AES-256-GCM / SHA-2 / SHA-3 |
|---|---|---|
| Speed | With the native addon, `/256` hash and seal are about 1.5x to 2.2x slower than AES-256-GCM; `/512` to `/1024` are about 3x to 13x slower. The WebAssembly tier is about 3.4x to 9.4x slower than the addon, and the pure-JS fallback is about 21x to 71x slower than the addon | Hardware accelerated or highly optimised |
| Maturity | Unreviewed, unstandardised | Standardised, decades of analysis |
| Side channels | Keyed modes in both implementations use a table-free path, and on AES-NI CPUs both use AES-NI at every supported width; without AES-NI Rust uses the plane-resident bitsliced path at every supported width, and the WebAssembly tier uses that SIMD128-vectorised plane path. Fixed-versus-random timing tests at 20,000 samples found no class-dependent timing in the Rust keyed and direct plane paths at 32, 64 and 128 columns, the tag comparison, and 50 JavaScript public-API workloads (2 controls and 48 real) across all four profiles: `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and short frames at `/256` and `/1024`, and `ctEqual`. The largest real `abs(t)` across the six r3 runs was 4.08; an earlier r2 wasm human `open-fail-1024` run was borderline (`t = -4.76`) and did not reproduce in the JSON run (`1.25`) or a 60,000-sample targeted repeat (`-1.88`). Targeted x86-64 Flush+Reload screens detected the expected secret-indexed table-line access on all four 64-byte S-box cache lines at 32, 64 and 128 columns (`table-round*` `|t| = 208.569` to `355.319` across five runs) and found no evidence on those lines for table-free one-round and full scalar/plane permutation workloads (`|t| <= 3.54`), but non-S-box cache lines, a full table-path permutation, the `/256-H` 48-round schedule in this harness, cache attacks beyond Flush+Reload and other CPUs/engines are untested; other failure positions, arbitrary malformed inputs and validation errors are untimed, JavaScript runs were not affinity-pinned, execution is not proven constant-time, and AES-NI is assumed data-independent | AES-NI and SHA extensions are constant-time by construction |
| Adoption and integration | No hardware instructions, no TLS integration, no audits | Everywhere |
| Deployment risk | High | Low |

None of these gaps is closed by adding features. They are the cost of a new
primitive.

## 3. Where it can be better, with the scope attached

The comparison below uses the `/256` profile unless stated. All XHA-24 numbers
are **targets**, not established results. See `07-mode-security.md` for the
conditional bounds and `06-cryptanalysis.md` for the permutation evidence.

| Property | XHA-24/256 | AES-256-GCM | SHA-256 | SHA3-256 | SHA3-512 |
|---|---|---|---|---|---|
| State | 1024-bit permutation | 128-bit block | 256-bit state | 1600-bit state | 1600-bit state |
| Collision | 128-bit | n/a | 128-bit | 128-bit | 256-bit |
| Preimage | 256-bit | 256-bit key, 128-bit classical | 256-bit | 256-bit | 512-bit |
| Tag / integrity | 256-bit | 128-bit | n/a | n/a | n/a |
| Misuse resistance | SIV profile | no | n/a | n/a | n/a |
| Key commitment | commit profile, 256-bit level | no | n/a | n/a | n/a |
| Framed profile | `XHA-24-SC`: MRAE + commitment + nonce in frame | no | n/a | n/a | n/a |
| Length extension | no | n/a | yes | no | no |
| Key schedule | none | yes | n/a | n/a | n/a |
| Constant-time reference | no | yes | yes | yes | yes |
| Standardised | no | yes | yes | yes | yes |
| Reviewed | no | yes | yes | yes | yes |

The comparison is:

- Collision resistance is not better than SHA-256 at `/256`. Both are 128
  bits. `/512` reaches 256-bit collision, which matches SHA3-512, at a much
  larger state and much lower speed.
- Preimage and tag are 256 bits at `/256`. The preimage level matches SHA-256,
  and the tag is larger than AES-GCM's 128 bits. The tag number is only
  meaningful if the duplex argument holds.
- Wide state is a design property, not a measured advantage. A 1024-bit
  state gives a 512-bit capacity and a 512-bit rate. It does not give 1024-bit
  security.
- Misuse resistance and commitment are real feature differences. AES-GCM and
  ChaCha20-Poly1305 are not MRAE and are not key-committing. XHA-24 has profiles
  for both, with the caveats in `07-mode-security.md` §6 and §7.
- No key schedule and no length extension are simplifications, not proofs of
  strength. They remove classes of bugs and attacks; they do not make the
  permutation strong.
- Constant-time is still a loss, not a win. Keyed modes in both the
  JavaScript reference and the Rust port now use a table-free path by default,
  and the table path is opt-in for benchmarking. That removes secret-indexed
  lookups from the source. On AES-NI CPUs, both Rust and the optional JavaScript
  addon run AES-NI at every supported width, which is faster than the table
  path and is an implementation of the same permutation; without AES-NI Rust
  keyed modes fall back to the plane-resident bitsliced path at every supported
  width, and the optional WebAssembly tier has no AES-NI path and uses that
  plane path, vectorised with SIMD128, for whole-message operations. Pure
  JavaScript pays about twice the
  table cost for its table-free path. None of this is a constant-time
  guarantee: AES-NI is assumed data-independent, and WebAssembly engine/JIT
  code generation is not proven constant-time. Fixed-versus-random timing tests
  at 20,000 samples found no class-dependent timing across the Rust keyed and
  direct plane paths at 32, 64 and 128 columns, the `/256-H` profile, the table
  path and tag comparison, and 50 JavaScript public-API workloads (2 controls
  and 48 real): the controls, `permuteCT`, `seal`, `open`, SIV/commit/SC
  seal/open and `open-fail-*` at all four profiles, SIV/commit/SC failure
  screens at `/256`, malformed SC version and short frames at `/256` and
  `/1024`, and `ctEqual` on the native, WebAssembly and pure tiers, with
  working positive controls. Across the six r3 runs the largest real `abs(t)`
  was 4.08 (below the 4.5 screening threshold). One wasm human `open-fail-1024`
  cell in r2 was borderline (`t = -4.76`) and did not reproduce in the JSON
  run (`1.25`) or a targeted 60,000-sample repeat (`-1.88`). Those runs used one
  machine, one input model and fixed AD/message lengths; the JavaScript runs
  were not affinity-pinned, other failure positions, arbitrary malformed
  inputs, validation errors and masked implementations are untimed, and the
  cache tests are targeted x86-64 Flush+Reload screens of the four S-box cache
  lines at 32, 64 and 128 columns (expected `table-round*` leaks with `|t|` from
  208.569 to 355.319, no evidence on those lines for table-free one-round and
  full scalar/plane permutations with `|t| <= 3.54`), not a full table-path
  cache audit. Other platforms, engines and masked implementations remain open
  before any comparison on side-channel grounds is possible.

## 4. What "better" would have to mean

A defensible claim is not "XHA-24 is better than AES or SHA". It is:

> XHA-24 is a wide-state sponge suite that offers 256-bit tags, misuse-resistant
> SIV, key commitment and a single framed profile, with no key schedule
> and no length extension, at a measured cost of about 1.5x AES-256-GCM for
> `/256` hash and about 1.7x to 2.2x for `/256` keyed modes on x86-64 with
> AES-NI and the optional native addon, and about 3.3x to 13x for the wider
> profiles. The portable WebAssembly tier is about 3.4x to 9.4x slower than
> the addon, and pure JavaScript is about 21x to 71x slower than the addon. It
> is experimental and unreviewed.

That claim is narrower, checkable, and true on the current evidence. The larger
claim is not supported by speed, maturity, review, or a proof. The `/256`
numbers being close to AES-GCM is a statement about the AES unit, not about the
design.

## 5. What would falsify the better claim

- A break of the permutation below the claimed margin.
- A mode attack that bypasses SIV or the commitment field.
- A side-channel break that survives a bitsliced implementation.
- A bitsliced result showing the design cannot reach portable-ChaCha20 speed.
- A published cryptanalysis showing the trail bounds are not relevant to
  differentials.

Any of those would move the project from "unfalsified" to "broken", which is
still a result, and a more useful one than another benchmark table.

## 6. Reproduce

```console
$ npm run compare
$ npm run compare -- 1 --runs 5 --markdown
$ npm run rust:bench
$ npm run bench
$ npm run native:build
$ npm run wasm:build
$ XHA24_NO_NATIVE=1 npm run bench -- 0.3 --runs 3 --kib 64 --json
$ XHA24_NO_ACCEL=1 npm run bench -- 0.5 --runs 3 --kib 64 --json
$ npm run bitslice -- 3        # or: npm run bitslice -- --json 3
```

The comparison script prints the main table with the detected `JS+native`,
`JS+wasm` or `JS pure` labels. `npm run bench` writes the native addon
artifact, the WebAssembly artifact or the pure-JS fallback artifact depending
on which tier loads; all support `--json`. The Rust bench writes JSON with
`--json` and `--runs`.
