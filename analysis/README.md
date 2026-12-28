# `analysis/`: trail bounds for XHA-24

Everything here answers one question: **how many S-boxes must be active in an
`R`-round trail?** That number times the S-box's maximum differential
probability (or linear correlation) is the weight of any single differential or
linear characteristic.

These bounds are *truncated-trail* bounds. They are not a security proof; see
`docs/05-implementation-notes.md` §9.4 for the list of things they do not cover.

## Install a solver

```console
python -m pip install ortools      # CP-SAT; the reference backend
```

OR-Tools publishes CP-SAT wheels for CPython 3.9–3.14, so no build step is
needed. (PuLP/CBC was tried as a fallback and dropped: PuLP 4 is a rewrite with
an incompatible API, `LpVariable(cat=...)` and `PULP_CBC_CMD` are gone, and
maintaining a second, unverified model would be worse than having one.)

The optional native backend in `analysis/cpls/` needs a C++17 compiler and a
MiniSat executable. Build instructions are in
[`cpls/README.md`](cpls/README.md). If the binary is absent,
`run_bounds.py` stays on CP-SAT and prints a warning; nothing else breaks.

## The model

For a 4 × `cols` byte state and `R` rounds:

| variable | meaning |
|---|---|
| `x[r][i]` | byte `i` is active at the input of round `r`'s SubBytes |
| `d[r][c]` | column `c` is active in round `r`'s MixColumns |

SubBytes preserves activity, ShiftRows is a permutation of positions, and
MixColumns is MDS with branch number 5, so for every column:

    a_i <= d,  b_i <= d,  sum(a) + sum(b) >= 5 * d

Minimise `sum(x[r][i])` over `r < R`. The MDS inequality is the only relaxation,
and it is the standard one: it is tight for *counting* active S-boxes, and the
branch number is direction-symmetric, so the same bound covers linear trails.

The anchor is the AES geometry (`cols = 4`), where the published wide-trail
values are known: the model returns `1, 5, 9, 25` for 1–4 rounds. Run it before
trusting any number:

```console
python analysis/run_bounds.py --cols 4 --rounds 1-4 --time-limit 300
```

Those values are also the width-independent lower bound for every XHA-24 profile
(see "Column reduction" below).

Two valid symmetry/redundancy reductions are applied. Rotation symmetry holds
because the round function commutes with cyclic column rotation (round
constants cancel in a difference), so any trail can be rotated until column 0
is active. Monotonicity is `f(R) >= f(R-1)`, because the prefix of an `R`-round
trail is a valid `(R-1)`-round trail.

## Validate before you believe it

`cols = 4` is the AES geometry. The model must return the published values:

```console
python analysis/milp_active_sboxes.py --cols 4 --rounds 4
# active S-boxes = 25 (lower bound 25, OPTIMAL, ...)
```

| Rounds | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| model | 1 | 5 | 9 | 25 |
| published AES | 1 | 5 | 9 | 25 |

If that does not match, the model is wrong and nothing else here is meaningful.

## Running a sweep

```console
python analysis/run_bounds.py --cols 32 --rounds 1-7 --time-limit 120
python analysis/run_bounds.py --cols 32 --rounds 8,12,24 --cpp-time-limit 30
```

`--backend auto` is the default. Rounds at most 7 use CP-SAT. Rounds greater
than 7 try the native C++ binary first, then run CP-SAT as a fallback if the
C++ search cannot close the instance; the row keeps the strongest certified
lower bound and the best witness from either attempt and records the backend as
`cpp`, `python` or `cpp+python`. A `+cached` suffix means a better earlier
incumbent or lower bound was preserved when the row was re-run. Use
`--backend cpp` to force the native path or `--backend python` for the old
behaviour. The C++ target query is an upper-bound search, not an equality
proof; see `cpls/README.md`.

Results are written incrementally to `bounds-cols<N>.json`, so a run can be
interrupted and restarted without losing work. The best witness is written to
`witness-cols<N>-r<R>.json`.

**Only certified bounds are reused.** A timed-out run contributes its
`BestObjectiveBound()` (a valid lower bound), never its incumbent. Feeding an
incumbent forward as a floor silently cuts off valid trails and makes the next
"proof" circular: that bug happened here, and
`docs/05-implementation-notes.md` §10 is the post-mortem. Do not "optimise" this
back.

The same applies to direction: monotonicity gives `f(R) ≥ f(L)` for `L < R`
only, so a cached 24-round result is never used as a floor for a 3-round
instance. Both rules live in `floor_for()` and are pinned by

```console
python analysis/test_run_bounds.py       # 26 tests
```

## The window / partition lemma

The direct 24-round instance does not close on 4 cores. The way around it:

> The restriction of an `R`-round trail to any window of `L` consecutive rounds
> is itself a valid `L`-round trail on the same state.

So every window of `L` rounds contains at least `f(L)` active S-boxes, and for
any exact tiling `R = L₁ + … + Lₖ`:

    f(R) >= Σ f(Lⱼ)

`run_bounds.py` builds this table automatically from instances it proved
OPTIMAL, and passes the result to larger instances as (a) a lower bound and
(b) redundant per-window constraints, pure pruning; it cannot change the
optimum. `--no-windows` turns it off, which is the control experiment.

**The table is per width.** Windows are taken from the same `bounds-cols<N>.json`
as the instance, because a `cols = 32` trail does not embed into a `cols = 64`
state: ShiftRows wraps modulo `cols`, so relabelling 32 columns as the first 32
of 64 places active bytes in different columns. The `/256` bound therefore says
nothing about `/512`, and each profile needs its own sweep.

## Column reduction: a bound that works at every width

A per-width sweep is expensive (`cols = 64` closes rounds 1–3 and then stalls at
round 4: 20 minutes versus 0.47 s at `cols = 32`). There is a cheaper and more
general route:

> For `d | cols`, `d ≥ 4`, map byte `row·cols + col` to `row·d + (col mod d)`.
> The image of a valid `cols`-wide trail is a valid `d`-wide trail, and it has no
> more active S-boxes.

Reducing modulo `d` commutes with ShiftRows (`c ↦ (c + off) mod cols`, `off < d`)
and merging columns can only add activity. So

    f_d(R) <= f_cols(R)   for every d | cols, d >= 4

and `4` divides all three widths, so `cols = 4` (the AES geometry, where the
model is validated against published values) lower-bounds every profile.

```console
node analysis/reduce_width.js analysis/witness-cols32-r12.json
# ok: cols=32 (90 active) -> cols=4 (90 active), every branch constraint holds

node analysis/reduce_width.js analysis/witness-cols32-r24.json
# ok: cols=32 (180 active) -> cols=4 (180 active), every branch constraint holds
```

This check covers one trail, not a proof of the lemma, but it is the kind of
check that would have caught the reduction being wrong in the ShiftRows wrap.

Because the lemma gives a *lower* bound cheaply, the remaining question is
usually only "is it attained?". Testing it is a feasibility problem:

```console
python analysis/milp_active_sboxes.py --cols 32 --rounds 24 --target 180 \
    --window-bounds analysis/windows-cols32.json --time-limit 600 \
    --witness analysis/witness-cols32-r24.json
```

A witness at the bound turns `f(24) >= 180` into `f(24) = 180`, and that is what
happened: the best trail recorded is **180**, equal to the `4 x f(6)` lower
bound. In `--target` mode "OPTIMAL" is trivial because the objective is
pinned; the information is that a trail of that size exists. The JSON says so
explicitly, `optimal` is `false`, `lower_bound` is `null` and `target_pinned` is
`true`, so a witness can never be read back as a proof by `proven_lower()` or
`floor_for()`. The lower bound 180 comes from the certified `f(6) = 45`, not
from the pinned run.

### Periodic trails

`--period P` restricts the search to trails whose activity repeats every `P`
rounds (`P` must divide `--rounds`). This only *shrinks* the feasible set, so
anything it finds is a genuine trail, an upper bound. It is the cheap way to
look for a repeating engine that can be concatenated.

Sanity check on the AES geometry:

```console
python analysis/milp_active_sboxes.py --cols 4 --rounds 4 --period 4   # 25
python analysis/milp_active_sboxes.py --cols 4 --rounds 8 --period 4   # 50 = 2 x 25
```

The cycle costs exactly the plain 4-round minimum, and doubling the rounds
exactly doubles the count, so the concatenation composes as intended.

The result at `cols = 32`, 24 rounds, is negative. The period-2 and period-4
restricted optima are both exactly **240** (the solver proves both), that is,
10 active bytes per round, which is *worse* than the best open trail (180). A
period-12 run did not close, but its best incumbent was also 240. A periodic
engine is a strong constraint and here it costs more than it saves, so
periodicity is not the route to a cheaper 24-round trail. The negative result is
recorded in `docs/06-cryptanalysis.md`.

## Verifying a witness independently

Never trust the solver's own word. `verify_trail.js` re-implements the branch
constraints in JavaScript, with a different data layout:

```console
node analysis/verify_trail.js analysis/witness-cols32-r7.json
# valid: cols=32 rounds=7 active S-boxes=52 (per-round: 7,8,7,8,7,8,7)
```

It checks index range, non-empty input, every per-column branch constraint, and
that the declared count equals the actual count. Note what it *cannot* check: a
witness only ever proves an upper bound. The 216-bound episode in
`docs/05-implementation-notes.md` §10 was invisible to this tool.

`npm run evidence` goes one level up. It loads every `bounds-cols*.json`,
verifies every recorded trail, recomputes the partition floors, checks that the
12- and 24-round exact values are backed by a witness that meets the floor, and
confirms that the windows table, the AES 4x4 validation values and the frozen
KATs agree with their claims. It is an internal consistency check, not a second
cryptanalysis; `docs/15-assurance-case.md` states the scope.

## Files

| file | role |
|---|---|
| `milp_active_sboxes.py` | CP-SAT model, single instance |
| `run_bounds.py` | sweep over round counts, hybrid CP-SAT/C++ backend, window lemma |
| `test_run_bounds.py` | floor, merge and native-binary tests (solver tests skip if absent) |
| `cpls/` | optional native CNF generator and MiniSat driver |
| `verify_trail.js` | independent witness checker |
| `verify_evidence.js` | audits bounds, witnesses, partition floors and frozen vectors |
| `python_reference.py` | third implementation written from the specification, plus KAT verifier |
| `test_python_reference.py` | pins the 72 frozen-vector checks and the verifier's failure path |
| `reduce_width.js` | checks the column-reduction lemma on a witness |
| `bounds-cols<N>.json` | recorded results (committed, so numbers are auditable) |
| `windows-cols32.json` | proven small-round window table, for guided `--target` runs |
| `witness-cols<N>-r<R>.json` | best trail found for that instance |
| `bitslice-r1.json` | first bitsliced S-box spike (2026-12-15) |
| `bitslice-r2.json` | optimised S-box and plane-permutation benchmark (2026-12-15) |
| `bench-rust-r1.json` | Rust throughput after the table-free codegen fix |
| `bench-rust-r2.json` | Rust throughput after the `/256` plane integration |
| `bench-rust-r3.json` | Rust throughput after the `/256` AES-NI path and streaming hash (2026-12-16) |
| `bench-rust-r4.json` | Rust throughput with AES-NI at every profile width (2026-12-18) |
| `bench-js-native-r1.json` | JavaScript API throughput with the optional N-API addon loaded (2026-12-18) |
| `bench-js-wasm-r1.json` | JavaScript API throughput with the optional WebAssembly tier loaded, pre-SIMD128 baseline (2026-12-18) |
| `bench-js-wasm-r2.json` | JavaScript API throughput with the optional WebAssembly tier after SIMD128 optimisation (2026-12-20) |
| `bench-js-wasm-r3.json` | JavaScript API throughput with the optional WebAssembly tier after shuffle ShiftRows and the fused per-plane unroll (2026-12-20) |
| `bench-js-wasm-r4.json` | JavaScript API throughput with the optional WebAssembly tier after the row and row-pair layouts for the wide profiles (2026-12-20) |
| `bench-js-pure-r1.json` | Pure-JavaScript fallback throughput with accelerators disabled (2026-12-18) |
| `bench-js-pure-r2.json` | Pure-JavaScript fallback throughput after the MixColumns local-load optimisation (2026-12-22) |
| `timing-r1.txt`, `timing-r1.json` | first fixed-versus-random timing runs |
| `timing-r2.txt`, `timing-r2.json` | post-integration fixed-versus-random timing runs, plane path |
| `timing-r3.txt`, `timing-r3.json` | fixed-versus-random timing runs, AES-NI keyed path (2026-12-17) |
| `timing-r4.txt`, `timing-r4.json` | all-width Rust timing runs: keyed, plane, table, `/256-H` and tag comparison (2026-12-21) |
| `timing-js-native-r1.txt`, `timing-js-native-r1.json` | JavaScript public-API `/256` timing runs, native N-API tier (2026-12-21) |
| `timing-js-wasm-r1.txt`, `timing-js-wasm-r1.json` | JavaScript public-API `/256` timing runs, WebAssembly tier (2026-12-21) |
| `timing-js-pure-r1.txt`, `timing-js-pure-r1.json` | JavaScript public-API `/256` timing runs, pure-JavaScript tier (2026-12-21) |
| `timing-js-native-r2.txt`, `timing-js-native-r2.json` | JavaScript public-API timing runs, 23 workloads, native N-API tier (2026-12-22) |
| `timing-js-wasm-r2.txt`, `timing-js-wasm-r2.json` | JavaScript public-API timing runs, 23 workloads, WebAssembly tier (2026-12-22) |
| `timing-js-pure-r2.txt`, `timing-js-pure-r2.json` | JavaScript public-API timing runs, 23 workloads, pure-JavaScript tier (2026-12-22) |
| `timing-js-wasm-open-fail-1024-r2.json` | targeted 60,000-sample wasm repeat of `open-fail-1024` (2026-12-22) |
| `timing-js-native-r3.txt`, `timing-js-native-r3.json` | JavaScript public-API timing runs, 50 workloads, native N-API tier (2026-12-23) |
| `timing-js-wasm-r3.txt`, `timing-js-wasm-r3.json` | JavaScript public-API timing runs, 50 workloads, WebAssembly tier (2026-12-23) |
| `timing-js-pure-r3.txt`, `timing-js-pure-r3.json` | JavaScript public-API timing runs, 50 workloads, pure-JavaScript tier (2026-12-23) |
| `cache-timing-r1.txt`, `cache-timing-r1.json` | historical targeted x86-64 Flush+Reload cache-timing runs (one line; run A human, run B JSON, 2026-12-25) |
| `cache-timing-r2.txt`, `cache-timing-r2.json`, `cache-timing-r2-line0.json`, `cache-timing-r2-line1.json`, `cache-timing-r2-line3.json` | targeted x86-64 Flush+Reload cache-timing runs (all four S-box lines, 14 workloads across three widths; run A human line 2, runs B/C/D/E JSON, 2026-12-28) |
| `spec-bundle-0.2.0-candidate.4.json` | deterministic specification/vector bundle (99,264 bytes, SHA-256 `426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`) |

### Benchmark protocol

The development machine is a 15 W mobile part that throttles under sustained
AES load, and shared host load only depresses throughput. The current scripts
follow one protocol so rows stay comparable:

- warm up 3 calls per case, then take repeated timed samples of `seconds` each
  (`--runs N`, default 3). The JavaScript benches report the median and keep the
  best sample in JSON; `xha24-bench --runs N` records the best of N passes per
  cell. `xha24-aesni-bench` takes the best of three runs per row with a short
  pause between;
- record measurements from an idle machine. `cargo run` compiles before it
  benchmarks, and a fat-LTO build heats the CPU for tens of seconds, so take
  recorded runs from an already-built binary or let the machine settle;
- use `--kib 64` for the pure-JavaScript fallback (and keyed rows in the
  comparison script) because its keyed modes are far below 400 MiB/s; a 1 MiB
  hash is still comparable per byte.

The dedicated artifacts use the same protocol with these settings:
`bench-rust-r4.json` uses 0.25 s samples, 5 runs and 64 KiB keyed messages;
`bench-js-native-r1.json` uses 1 MiB messages, 0.3 s samples and 3 runs;
`bench-js-wasm-r4.json` and the retained `bench-js-wasm-r3.json` and
`bench-js-wasm-r2.json` use 64 KiB messages, 0.3 s samples and 3 runs;
`bench-js-wasm-r1.json` is the retained pre-SIMD128 baseline with the same
settings; `bench-js-pure-r1.json` uses 64 KiB messages, 0.25 s samples and 3
runs, and `bench-js-pure-r2.json` uses 64 KiB messages, 0.5 s samples and 3
runs. On this 15 W CPU the `/256` hash records 485.9 to 498.5 MiB/s across the
native JS and Rust artifacts, and a `/256` seal 420.8 to 433.0 MiB/s; the
current WebAssembly tier records 51.79 MiB/s hash and 46.92 MiB/s seal (best
51.95 and 47.56), about 1.2x to 1.7x the earlier SIMD128 r2 run and 2.6x to 4.1x
the pre-SIMD128 r1 baseline. The pure-JS r2 fallback records 8.70 MiB/s hash
and 6.12 MiB/s seal; r1 recorded 10.4 and 5.84 with shorter samples and
different shared-host load, and the unchanged hash table path falling from 10.4
to 8.70 is a host-load control for the r2 run's keyed-mode gains. The
WebAssembly tier is about 5.4x to 9.2x faster than pure JavaScript across
profiles and operations, and about 3.4x to 9.4x slower than the native addon.
The changed `/512` and `/1024` rows are 1.01x to 1.14x their r3 medians; the
unchanged `/256` and `/256-H` rows moved down 3% to 7% with shared-host load.
The rates are single-machine, single-input-model numbers and are not a claim
about any other CPU.

### Timing runs

The fixed-versus-random timing artifacts are separate from the throughput
protocol. `timing-r4.txt` and `timing-r4.json` are two separate 20,000-sample runs
of `xha24-timing` (2,000 warm-up, 1% trimmed Welch t-test) pinned to CPU 0: run A
is human output, run B is JSON from the newer schema with top-level `profiles`
and per-result `cols`/`rounds`. The positive control reported `abs(t) = 246.38`
and `334.54`, and the largest real-workload `abs(t)` was `2.66`; every real
workload was below the `4.5` screening threshold. The `timing-js-*-r3.*`
artifacts come from `scripts/timing-js.js` at 20,000 samples and 5,000 warm-up
on 50 public-API workloads (2 controls and 48 real) across the native,
WebAssembly and pure tiers; separate human and JSON runs per tier detected
positive controls from `abs(t) = 198.15` to `251.18`, kept the negative control
at or below `2.89`, and reported `no evidence` for every real workload in all
six runs. The largest real `abs(t)` was 4.08 (pure human `seal-256h`); the
largest real JSON `abs(t)` was 3.35 native, 3.02 wasm and 3.59 pure. Workloads
cover `permuteCT`, `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at
all four profiles, SIV/commit/SC failure screens at `/256`, malformed SC
version and short frames at `/256` and `/1024`, and `ctEqual`. The earlier
`timing-js-*-r2.*` artifacts used 23 workloads: all JSON real cells were
`no evidence`, with positive controls from 197.07 to 411.90 (negative control
below 1.17) and largest real JSON `abs(t)` 2.73 native, 1.94 wasm and 1.92
pure; the wasm human `open-fail-1024` cell was borderline at `t = -4.76` and
did not reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat
(`analysis/timing-js-wasm-open-fail-1024-r2.json`, `t = -1.88`). r3 repeated
`open-fail-1024` on all tiers with no evidence (wasm human `t = -1.79`, JSON
`1.33`). The earlier `timing-js-*-r1.*` artifacts covered only the `/256`
public API (`permuteCT`, `seal`, `ctEqual`) for the three tiers; separate human
and JSON runs all reported no class-dependent timing, with positive controls
from 127.07 to 411.90 and largest real `abs(t) = 2.47`. The JavaScript runs
were not affinity-pinned. The timing runs are screening measurements, not proofs
of constant time; a separate targeted cache test covers S-box cache lines as
below. See `../docs/17-side-channel.md` for the full scope, limits and the
earlier `timing-r1` through `timing-r3` history.

The cache r1 artifacts `cache-timing-r1.txt` (run A, human) and
`cache-timing-r1.json` (run B, JSON) are separate 20,000-sample runs of
`xha24-cache-timing` (2,000 warm-up, 1% trimmed Welch t-test) pinned to CPU 0
on 2026-12-25. They target the 64-byte line containing `SBOX[128]`:
`control-constant` reports `t = 0.44`/`0.130`, `control-leaky` detects the
synthetic line access at `310.50`/`256.913`, `table-round` observes the
expected secret-indexed S-box line access at `348.92`/`343.338`, and table-free
`ct-round` and `plane-permute` report no evidence on that line
(`-1.92`/`1.47` and `-0.103`/`1.178`). The r1 test covers one CPU, one cache
line, one table round at 32 columns and one 32-column plane permutation; it is
not key recovery, a full cache audit or a constant-time proof.

The cache r2 artifacts are five separate 20,000-sample runs pinned to CPU 0 on
2026-12-28 with the Rust `SBOX` aligned to 64 bytes: `cache-timing-r2.txt`
(human, line 2), `cache-timing-r2.json` (JSON, line 2) and
`cache-timing-r2-line0.json`, `cache-timing-r2-line1.json` and
`cache-timing-r2-line3.json` (JSON, lines 0, 1 and 3). Each run covers 14
workloads at 32, 64 and 128 columns: two controls, one-round table and
table-free rounds at each width, and full table-free scalar and plane
permutations at each width. All 15 `table-round*` cells report `LEAK`
(`|t| = 208.569` to `355.319`), the controls behave (`control-leaky`
`190.081` to `262.416`, `control-constant` at most `2.340`), and all 45
table-free cells report `no evidence` (`|t| <= 3.54`). The r2 test still covers
one CPU and is not key recovery, a full table-path cache audit, a test of
non-S-box cache lines or a constant-time proof; see
`../docs/17-side-channel.md` section 4.8.

Every number quoted in `docs/` should be reproducible from a file in this
directory: a bound from `bounds-cols<N>.json`, an upper bound from a
`witness-*.json` that `verify_trail.js` accepts. If a claim has no file behind
it, treat it as unverified: that is how the missing 24-round witness was
noticed.

Two entries need reading together with a witness:

- the 12-round row in `bounds-cols32.json` records the certified lower bound 90
  (the 6 + 6 partition, `2 x f(6)`); the **90** trail that attains it lives in
  `witness-cols32-r12.json`, so `f(12) = 90` exactly. The `active_sboxes` field
  of the row is the solver's incumbent (95 after the last run) and is superseded
  by the witness;
- the 24-round row records the derived lower bound 180 (four 6-round windows);
  the **180** trail lives in `witness-cols32-r24.json` (a `--target 180` result,
  found with the 6-round window bounds in `windows-cols32.json`). The row's
  `active_sboxes` is the solver's incumbent (190 after the last run), not the
  exact value; the witness meets the lower bound, so `f(24) = 180` exactly. The
  last CP-SAT run did not close the optimisation gap within 300 s, which is why
  the witness and partition bound are the evidence, not the incumbent.

## Third implementation

`python_reference.py` follows `docs/03-spec-draft.md` and uses only the Python
standard library. It is a cross-check of the specification against the frozen
vectors, not independent assurance: the same project wrote the specification,
the JavaScript and Rust code, and the vectors. It is not constant-time, does not
wipe secrets, and is not a production implementation.

```console
python analysis/python_reference.py --kat tests/kat.json   # all 72 checks
python analysis/test_python_reference.py                   # unittest wrapper
```

The test also corrupts one digest and confirms that the verifier reports it, so
a silent skip cannot pass as success.

## Cryptanalysis (a different question)

`cryptanalysis.js` does not search trails. It re-implements the permutation from
scratch and attacks the structure: rotational/column symmetry, p-periodic
invariant subspaces, the 256-text integral property, two-byte and bounded
three-byte higher-order integrals, concrete single-byte differentials, the
constant schedule, fixed-delta rotational-XOR, algebraic degree on a restricted
subspace, and a clustering budget. Every structural test includes a positive
control (constants removed, or the embedded 4-column AES-shaped permutation),
because a failed distinguisher only means something if the test could have
succeeded.

Results, reproduction and open problems: `docs/06-cryptanalysis.md`. The
recorded output of the first round is `cryptanalysis-r1.json`.

The one-byte integral frontier advances about 3 columns per round regardless of
width. The all-values counter reaches zero at 12, 23 and 44 rounds, matching the
model `4 + (cols - 8)/3` (12 / 22.67 / 44) within one round. The width profiles
use `rounds = 3*cols/4` (24 / 48 / 96), which leaves 12.0 / 25.33 / 52.0 rounds
of one-byte margin, or 2.00x / 2.12x / 2.18x the frontier death (2.09x at
`cols = 64` using the observed 23). The balanced counter is not monotone after
the frontier dies; its first zero can be later by chance.

The two-byte higher-order scan at `cols = 32` moves the frontier to 13 rounds,
and the bounded three-byte scan below moves it to 14. `/256` then has 10 rounds
(1.71x) and `/256-H` has 34 (3.43x) against the strongest integral tested. The
2x rule is a heuristic and is not met at `/256` against these scans. The high-margin profile uses 48 rounds at `cols = 32`; it is
recorded under `integral.cols32r48` and `constants.cols32r48`. Trail weight
cannot see any of this.

A bounded three-byte scan is `npm run cryptanalysis:3byte`. It varies positions
0, 32 and 1 over all `2^24` texts, takes two base trials, and stops at 16 rounds.
The cost estimate and result are in `docs/06-cryptanalysis.md` sections 8b and
4c; the artifact is `higher-order-3byte-r1.json`. A partial `--pilot` run is a
timing measurement only and must not be quoted as an integral result.

The new scans are negative searches, not proofs: 0/66 fixed-delta RX candidates
at each width, max algebraic degree 10 by round 4/5/9 at 32/64/128 columns, and
a 2^824 / 2^568 same-support trail budget for 2^-256 / 2^-512. See sections 4b,
7b, 7c and 7d of `docs/06-cryptanalysis.md`; the even-split boomerang budget is
in §7e.

| file | role |
|---|---|
| `cryptanalysis.js` | symmetry, subspace, integral, higher-order integral, differential, constant, RX, algebraic-degree and clustering scans |
| `cryptanalysis-r1.json` | recorded output of round 1 (auditable) |
| `higher-order-r1.json` | two-byte integral artifact, produced by `npm run cryptanalysis:higher-order` |
| `higher-order-3byte-r1.json` | bounded three-byte integral artifact, produced by `npm run cryptanalysis:3byte` |
