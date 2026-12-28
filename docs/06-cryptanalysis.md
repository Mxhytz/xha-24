# XHA-24 cryptanalysis, round 1

Status: **experimental, unreviewed, do not protect real data with this.**
Everything below is reproducible with one command and one recorded artifact.

    node analysis/cryptanalysis.js --json analysis/cryptanalysis-r1.json

The harness is not a test suite. It runs attacks that either find structure or
fail to. A failed attack only means something if the experiment could have
succeeded, so every structural test is paired with a **positive control**: the
same experiment on a variant where the structure is known to exist (usually the
permutation with the round constants removed, or the embedded `cols = 4`
permutation, which is AES-shaped and whose integral behaviour is known).

It re-implements the permutation from scratch. The S-box is *derived* from
GF(2^8) inversion plus the affine map, and MixColumns is an explicit matrix over
`MUL2`/`MUL3` tables, so a bug in `src/permutation.js` cannot hide behind the
same code path.

The round-1 scans cover symmetry, invariant subspaces, the 256-text integral, a
higher-order two-byte integral, a bounded three-byte integral, concrete
differentials, the constant schedule, rotational-XOR, algebraic degree on a
restricted subspace, and a clustering budget. The last four are spot checks with
explicit limits, not complete analyses.

---

## 1. Self-check

The independent permutation agrees with `src/permutation.js` on 40 random states
for each profile (24 rounds at `cols = 32`, 48 at 64, 96 at 128), and its round
constants match `tests/kat.json`.

## 2. Rotational and other symmetries

Does pi commute with a transform sigma, meaning `pi(sigma(x)) = sigma(pi(x))`?
Eighteen candidate transforms were tested (column rotations `k = 1..4, cols/2,
cols-1`, row rotations, byte rotations, column/row/byte reflection, complement,
`xor 0x80`), at 1, 2, 4 and the profile round count, at `cols = 32, 64, 128`.

| Constants | Transforms commuting with pi (out of 18) |
|---|---|
| on | **0** at every round count and width |
| off | **6**: every tested column rotation (`k = 1,2,3,4,cols/2,cols-1`) |

The constant-free column rotations are the positive control: the scan *can*
detect symmetry, and what it detects is that the round function is
column-translation invariant. Translation invariance means every `k` should
commute; the scan confirms it on the six values tested and rejects all twelve
non-translation transforms. The constants remove that invariance completely.

The elimination is not an accident of the specific constants: for every
`k != 0` at every width, the full-state constant block is **not** invariant under a
column rotation, so there is no nonzero rotation for the schedule to agree with. A
rotationally invariant constant schedule would preserve the symmetry and the
cipher would collapse.

## 3. Invariant subspaces

Does the `p`-periodic subspace (state determined by `4p` bytes, repeated every
`p` columns) survive pi? Tested for `p = 4, 8, 16` at `cols = 32, 64, 128` (and
`p = 32` at 64/128).

| Constants | `p`-periodic subspace invariant? |
|---|---|
| off | **yes**, for every `p`, and the action *equals* the `p`-column permutation |
| on | **no**, at 1, 2, 3 and 4 rounds, for every `p`, every width |

Without constants, `XHA-24/256` is not a 1024-bit permutation at all: a 16-byte
(128-bit) input determines the entire state forever, and the 24-round
permutation is exactly the AES-shaped 4-column permutation of §5. The wide state
exists because of the round constants, and nothing else. The constant schedule
is a single point of failure and belongs in any write-up.

How fast do the constants break the pattern? Starting from a `p`-periodic state
and counting bytes that violate the pattern:

| Width | `p` | round 1 | round 2 | round 3 | round 4 | max |
|---|---|---|---|---|---|---|
| 32 | 4 | 112 | 110 | 110 | 111 | 112 |
| 32 | 8 | 95 | 95 | 95 | 94 | 96 |
| 32 | 16 | 63 | 63 | 63 | 62 | 64 |
| 64 | 4 | 237 | 237 | 237 | 237 | 240 |
| 64 | 8 | 221 | 222 | 222 | 222 | 224 |
| 64 | 16 | 191 | 190 | 190 | 189 | 192 |
| 128 | 4 | 493 | 491 | 492 | 490 | 496 |
| 128 | 8 | 476 | 476 | 477 | 475 | 480 |
| 128 | 16 | 443 | 444 | 445 | 444 | 448 |

(minimum over 8 trials; the shortfall from the maximum is accidental byte
equality, probability 1/256 per position). One round is enough: the full-state
constant block breaks every `p`-periodic relation immediately.

## 4. The integral (Square) property

256 texts that differ in exactly one byte. A byte is **balanced** if the XOR of
its 256 values is zero. Balance is an algebraic identity, not a statistic: an
XOR of bijections of the varying byte is always balanced, and so is any linear
combination of them. It therefore survives as long as no column holds two or
more varying bytes at the S-box input. Constants do not affect it (a fixed
constant XORed over 256 texts cancels), so this is a property of pi itself.

The scan records two counters per round:

- `allValues`: bytes that take every value 0..255. This tracks the frontier
  directly. A byte still takes every value only while the varying byte has not
  merged with another varying byte.
- `balanced`: bytes whose 256 values XOR to zero. The balanced condition is the
  integral property.
  It is a minimum over three base/position trials, so after the frontier dies it
  can flicker above zero by accident (probability 1/256 per byte).

Measured, minimum over 3 base/position trials (positions in rows 0, 1, 2):

| `cols` | rounds | balanced bytes per round | all-values zero | first balanced zero | flicker after | frontier death |
|---|---|---|---|---|---|---|
| 4 (AES-shaped) | 5 | 16,16,16,16,0,0 | 3 | 4 | 0 | 4 (control) |
| 32 | 24 | 128,128,128,128,96,84,72,60,48,36,24,12,0,... | 12 | 12 | 0 | 12 |
| 64 | 48 | 256,256,256,256,224,212,200,188,176,164,152,140,128,116,104,92,80,68,57,44,32,20,9,0,... | 23 | 23 | 6 | 22.67 |
| 128 | 96 | 512,512,512,512,480,468,456,444,432,420,408,396,384,372,360,348,336,324,313,300,288,276,264,253,241,228,217,206,192,181,169,157,144,132,120,108,98,85,72,63,48,37,24,13,1,1,1,1,1,2,0,... | 44 | 50 | 25 | 44 |

The `cols = 4` row is the embedded AES-shaped permutation. It is the
literature-anchored control: the all-values counter dies at round 3, but the
balanced property survives through round 3 and dies at round 4, as in the
AES 3-round integral.

At `cols = 32, 64, 128` the all-values counter reaches zero at 12, 23 and 44.
The frontier model below predicts 12, 22.67 and 44. At 64 the integer step falls
one round later; at 128 the model and the counter agree. The first balanced zero
is 12, 23 and 50. The 50 at `cols = 128` is not a second death: the balanced
count is already 1 at round 44 and flickers between 0 and 3 afterwards, which is
the chance rate for 512 bytes (expected 2 per round). The frontier death is the
structural marker; the first zero of a minimum-over-trials statistic is not.

The counts follow a closed form to within 0, 1 and 3 bytes at the three widths:

    B(R) = 4*cols                      for R <= 3
    B(R) = 4*(cols - D(R)),  D(R) = min(cols, 8 + 3*(R - 4))   for R >= 4

The 3-byte error at `cols = 128` appears at rounds 27, 36 and 39, where the
count is above the model, and in the chance tail after round 44. The model is an
empirical frontier model, not a theorem; the scan is the evidence, and the
all-values counter is the independent check on where the frontier ends.

The property dies completely at the frontier death

    R_death = 4 + (cols - 8)/3

that is, roughly `cols/3` rounds, for `cols >= 8`. The 4-column control dies at
round 4, which is what AES does; the formula is not applied to it. A random
permutation would leave `4*cols/256` balanced bytes by chance (0.5, 1, 2 for the
three widths), which is the flicker level seen after the frontier.

**Round count rule.** The frontier advances about 3 columns per round regardless
of width, so the round count has to scale with the width to keep a constant
margin. The profiles use `rounds = 3*cols/4`:

| Profile | `cols` | rounds | last round with >= 16 balanced | one-byte frontier death | one-byte margin | ratio |
|---|---|---|---|---|---|---|
| `/256` | 32 | 24 | 10 | 12.0 | 12.0 | 2.00x |
| `/256-H` | 32 | 48 | 10 | 12.0 | 36.0 | 4.00x |
| `/512` | 64 | 48 | 21 | 22.67 (observed 23) | 25.33 (25.0 observed) | 2.12x (2.09x observed) |
| `/1024` | 128 | 96 | 42 | 44.0 | 52.0 | 2.18x |

The "last round with >= 16 balanced" column is a statistical distinguisher
statement: at that round the scan still sees at least 16 balanced bytes, far
above the chance expectation. The margin column is measured to the frontier
death, not to that last distinguisher, so the ratio is the conservative one.

The higher-order scans in §4b and §4c give a stronger frontier at `cols = 32`:
14 rounds. Against that frontier `/256` has 10 rounds (1.71x) and `/256-H` has
34 (3.43x). The table's 2.00x and 4.00x figures are one-byte margins. The
three-byte margins are the conservative ones at the narrowest width; the wider
profiles were not higher-order scanned.

`/256-H` is the high-margin variant: the same 1024-bit state and 256-bit generic
security as `/256`, with 48 rounds instead of 24. It raises the integral margin
from 1.71x to 3.43x against the three-byte frontier, or from 2.00x to 4.00x
against the one-byte frontier, at roughly double the per-byte cost. It is a
safety margin against round-limited attacks, not an increase in the generic
security ceiling, which stays at `c/2 = 256` bits.

The full scan records this profile under `integral.cols32r48` in
`analysis/cryptanalysis-r1.json`: the all-values counter reaches zero at round
12, the first balanced zero is also 12, the balanced counter flickers in 3 later
rounds by chance, and the one-byte margin is 36 rounds (4.00x). The two-byte
margin is 35 rounds (3.69x) from `analysis/higher-order-r1.json`; the
three-byte margin is 34 rounds (3.43x) from
`analysis/higher-order-3byte-r1.json`. The 48-round
round-constant schedule is recorded under `constants.cols32r48`: 48 of 48
constants distinct, weight 478 to 550, GF(2) rank 48.

The earlier draft used 24 rounds for `/512` and 48 for `/1024`. At those counts
the 256-text integral reached round 21 of 24 in `/512` (3 rounds of margin) and
round 42 of 48 in `/1024` (6 rounds), which is a genuine distinguisher for the
permutation. Raising the round count fixes it. A linear layer whose frontier
advances faster than 3 columns per round would allow fewer rounds, but that is a
redesign of the diffusion layer, not a parameter change.

This finding is not in the MILP bound and cannot be: trail weight is about
differentials, and the integral property is a different attack class.

## 4b. Higher-order integral (two varying bytes)

The 256-text scan varies one byte. A higher-order integral varies two bytes over
all `2^16` values and asks whether the XOR over that larger subspace is zero.
The scan uses the same independent permutation and records the balanced and
all-values counters. It was run at `cols = 32`, 24 rounds, two trials per
position pair, with two pairs: rows 0 and 1 of column 0, and row 0 of columns 0
and 1.

| Scan | texts | first balanced zero | all-values zero |
|---|---|---|---|
| one-byte control, position 0 | 256 | 12 | 12 |
| two bytes, same column | 65536 | 13 | never (saturated at 128 from round 12) |
| two bytes, different columns | 65536 | 13 | never (saturated at 128 from round 12) |

The one-byte control reproduces the 12-round frontier, which validates the code
path. Both two-byte pairs keep 4 or 5 balanced bytes at round 12, against a
chance expectation of 0.5, and lose all of them at round 13. The two-byte
integral therefore extends the balanced frontier by one round. The bounded
three-byte scan in §4c extends it once more, to round 14, so the current
`/256` margin is 10 rounds (1.71x), not 11.

**Effect on the round rule.** The `3*cols/4` rule was chosen against the
one-byte integral, where `/256` has 12 rounds (2.00x) and `/256-H` has 36
(4.00x). Against the two-byte integral the margins are 11 rounds (1.85x) and 35
rounds (3.69x). Against the stronger three-byte scan they are 10 rounds (1.71x)
and 34 rounds (3.43x). The 2x figure is a heuristic, not a bound, and it is not
met at `/256` against the strongest integral tested here. A strict 2x rule would
need 28 rounds at `cols = 32` against the 14-round frontier; the previously
considered 26 rounds would give 12 rounds (1.86x), not 2x. Neither is adopted in
this round. The trade-offs and the exact change list are in
[`14-round-count-decision.md`](14-round-count-decision.md). The wider profiles
were not two-byte or three-byte scanned; their margins are one-byte margins.

Limits: one width, two position pairs, two trials, 24 rounds, balanced counter.
It is not a bit-based division-property proof and it does not cover more than
three varying bytes; the three-byte extension is §4c. It is enough to show that
the one-byte frontier is not the strongest integral distinguisher at
`cols = 32`. The command is
`npm run cryptanalysis:higher-order`, and the artifact is
`analysis/higher-order-r1.json`.

## 4c. Three-byte integral (bounded, 2026-12-14)

The three-byte scan varies positions 0, 32 and 1, covering one byte in row 0
column 0, row 1 column 0 and row 0 column 1. It enumerates all `2^24` values,
takes the minimum over two base trials, and records only the balanced counter
over a 16-round window. The one-byte and two-byte scans are rerun as controls.

| Scan | texts | first balanced zero | balanced bytes at the last live round |
|---|---:|---:|---:|
| one-byte control | 256 | 12 | 12 at round 11 |
| two-byte control | 65,536 | 13 | 5 at round 12 |
| three-byte | 16,777,216 | **14** | 9 at round 12; 1 at round 13 |

The three-byte scan extends the two-byte frontier by one round. At `/256` the
margin is 10 rounds, `24 / 14 = 1.71x`; at `/256-H` it is 34 rounds
`48 / 14 = 3.43x`. The three-byte scan is a stronger distinguisher than the two-byte
scan and it fires the round-count trigger in
[`14-round-count-decision.md`](14-round-count-decision.md). It does not change
the profile or any output byte in this round.

The cost was estimated before the run in §8b. The full run took 1,097.6 s
(18.3 minutes) on the development machine, below the 24-minute estimate. The
artifact is `analysis/higher-order-3byte-r1.json`; the command is
`npm run cryptanalysis:3byte`.

Limits: one width, one position triple, two base trials, balance-only, 16
rounds. The all-values counter is not recorded, so the zero at round 14 is the
minimum of a balance statistic, not a separate structural death marker. The
result says nothing about other position triples, four or more varying bytes,
or the wider profiles. It is an empirical scan, not a division-property proof.

## 5. Concrete differentials

A trail weight is a property of *supports*. To check that the MILP model is not
below reality, propagate real pairs. All `4*cols*255` pairs with a single active
input byte were enumerated (two random bases at `cols = 32`):

| Rounds | per-round active bytes | total active S-boxes | MILP minimum |
|---|---|---|---|
| 1 | 1 | 1 | 1 |
| 2 | 4 | 5 | 5 |
| 3 | 16 | 21 | 9 |
| 4 | 25-28 | 46-49 | 25 |
| 5 | 37-40 | 83-89 | 34 |
| 6 | 48-52 | 131-141 | 45 |

Same numbers at `cols = 64` and 128 for the rounds tested. No concrete value is
below the model, as it must not be. The model's minima (9 active S-boxes at 3
rounds) are not reachable from a single-byte difference; they need sparse
multi-byte inputs, which is why the single-byte column is far above the bound.
The comparison is a consistency check, not a proof of the bound.

## 6. Round constants

| Width | state | bytes touched | coverage | distinct | weight | GF(2) rank |
|---|---|---|---|---|---|---|
| 32 | 128 B | 128 | 100% | 24/24 | 478-531 | 24/24 |
| 64 | 256 B | 256 | 100% | 48/48 | 980-1067 | 48/48 |
| 128 | 512 B | 512 | 100% | 96/96 | 1981-2129 | 96/96 |

Each round XORs a full-state block of `4*cols` bytes from splitmix64. The
generator is a 64-bit counter with the golden gamma and two
xor-shift-multiply finalisers. Integer multiplication is nonlinear over GF(2),
so a long schedule is not confined to a 64-dimensional subspace; the recorded
rank equals the round count at every profiled width. The 48-round schedule at
`cols = 32` is also full rank (48/48, weight 478 to 550).

This replaces the earlier 16-byte row-0 injection fed by a 64-bit xorshift,
which touched only 12.5% / 6.25% / 3.1% of the state and saturated at rank 64
for the 96-round schedule. The change is design hygiene, not a proof of
security: differential and linear trails are unaffected, because constants
cancel in differences, and the integral property is unaffected for the same
reason. What it does remove is the structural argument that the wide state's
asymmetry rests on a small block and a low-rank stream.

Two consequences the spec should state:

1. Every state byte now sees constant material, so the single-point-of-failure
   reading of the earlier schedule no longer applies.
2. The schedule is width-specific: a wider state consumes more words per round.
   Sets for different widths are distinct streams, and the frozen vectors are
   regenerated when the schedule changes.

## 7. What a witness certifies

The MILP witnesses are support patterns. Their per-round weights:

| Witness | active | per round |
|---|---|---|
| r7 | 52 | 7,8,7,8,7,8,7 |
| r12 | 90 | 7,8,7,8,7,8,7,8,8,7,8,7 |
| r24 | 180 | 8,7,8,7,8,7,8,7,8,7,8,7,8,7,8,7,8,7,8,7,8,7,8,7 |

All three values are exact. The 12-round minimum is `2 x f(6) = 90` from below
and the 90 trail from above; the 24-round minimum is `4 x f(6) = 180` from below
and the 180 trail from above. So `f(12) = 90` and `f(24) = 180`, both at exactly
7.5 active S-boxes per round.

The branch-number-5 assumption behind this model is now checked mechanically:
all 69 square minors of the MixColumns matrix are nonzero, the implementation
matches that matrix on every scalar multiple of each basis vector, and all 15
active-column supports reach weight 5 (`tests/primitives.test.js`). That closes
the structural assumption, not the gap between a support pattern and a real
differential.

These values come from CP-SAT. The native C++ backend added in
`analysis/cpls/` is a bounded first attempt for rounds greater than 7; it cannot
close the tight cardinality instances in reasonable time, so `run_bounds.py`
falls back to CP-SAT and merges the certified bounds. Its CNF is validated
against the known 34-active 5-round trail, but a timeout is `UNKNOWN`, never
UNSAT. None of the values above depend on the native path.

With the AES DDT (maximum entry 4), any trail with that support has probability
at most `(4/256)^active = 2^(-6*active)`: 2^-312, 2^-540 and 2^-1080.

The steady state is 7.5 active bytes per round, in an 8/7 alternation. The rate is
*below* the naive 8-bytes-per-round wide-trail figure, and the reason is
instructive: the trail is open, so its two ends are free. A closed cycle cannot
do this. The period-2 and period-4 restricted optima at 24 rounds are both
exactly **240** (10 per round), so 7.5 is not a repeatable engine, it is a
property of a trail with unconstrained boundaries. The boundary effect is why
the exact value is 180 and not 240.

A witness is a bookkeeping object: it proves that the support pattern is
consistent with the MDS constraints, not that a differential with that support
exists. Realisability requires S-box-compatible differences round by round, and
that is the gap between "trail" and "differential" noted in the spec.

## 7b. Rotational-XOR

A rotational-XOR (RX) characteristic fixes a rotation `r` and an input difference
`delta`, and asks whether

    pi(rot(x) ^ delta) = rot(pi(x)) ^ delta'

holds with the same output difference `delta'` for every `x`. The scan tests 66
combinations at each width: seven bit rotations (`1, 8, 16, 32, 64, n/2, n-8`),
four column rotations (`1, 2, 3, cols/2`), and six input deltas (zero, four single
bits, and `0x01` in every byte). It samples eight random states per combination
and counts distinct output differences. A hit requires one distinct value, not a
low-weight tendency.

| Width | Rounds | Fixed-delta hits | Best case (distinct outputs / samples) | Column-rotation constant defects |
|---|---|---|---|---|
| 32 | 24 | 0/66 | 8/8 | 24 distinct, one per round |
| 32 | 48 | 0/66 | 8/8 | 48 distinct |
| 64 | 48 | 0/66 | 8/8 | 48 distinct |
| 128 | 96 | 0/66 | 8/8 | 96 distinct |

The `constant defect` is `rc_i ^ colRot(rc_i)`. For a column rotation, the
S-box, ShiftRows and MixColumns commute with the rotation, so a fixed defect
would be a real fixed-delta RX characteristic. The defect is different at every
round, so no such characteristic exists for the tested rotations. For a bit
rotation the defect is only a schedule diagnostic: the S-box is not invariant
under an arbitrary bit rotation, so the scan does not claim a full RX
characteristic there. The positive control is the same scan with constants
removed: the four column rotations with `delta = 0` are hits (4/66), which is the
exact symmetry from section 2.

This rules out the simple fixed-delta characteristic for the tested rotations
and deltas. It does not rule out probabilistic RX characteristics, rotations or
deltas outside the list, or related-key RX attacks. Those remain open.

## 7c. Algebraic degree

The scan restricts the permutation to a 10-bit input subspace (the first 10 bits
of the state) and computes the algebraic degree of 16 sampled output bits by a
Mobius transform, round by round. The degree of a Boolean function on 10
variables is at most 10, so a maximum of 10 is saturation, not a weakness. The
first four output bits are the varying input bits themselves; this is the
positive control: after one round their degree should be at most 7, the AES
S-box degree.

| Width | Rounds | Max degree per round (first six) | Max reaches 10 | Final min/max |
|---|---|---|---|---|
| 4 (AES-shaped) | 5 | 1,7,7,9,10,10 | round 4 | 9/10 |
| 32 | 24 | 1,7,7,9,10,10,... | round 4 | 9/10 |
| 64 | 48 | 1,7,7,9,9,10,... | round 5 | 9/10 |
| 128 | 96 | 1,7,7,9,9,9,... | round 9 | 9/10 |
| 32 | 48 | 1,7,7,9,10,10,... | round 4 | 9/10 |

The maximum is not monotone: at `cols = 64` it dips from 10 to 9 at round 10 and
returns to 10 at round 11. The dip is cancellation in the specific restriction,
not a low-degree structure at the profile round. At every profile round, no sampled
bit is below degree 9 and at least one is at degree 10.

The measurement is a lower bound on the degree of the sampled restrictions. It
does not prove the degree of the full permutation or of every output bit, and a
10-bit subspace is small. It does rule out a low-degree (at most 8) restriction for
these samples. Larger
subspaces, all output bits and an exact degree profile remain open.

## 7d. Clustering budget

The 180-active-S-box witness bounds one 24-round trail by 2^-1080. A
differential is a sum over trails, so the relevant question is how large a
cluster can be. Each active S-box contributes at most 6 bits of trail weight
(AES DDT maximum 4, so 4/256 = 2^-6), and a cluster of N same-support trails is
bounded by N * 2^-1080.

| Active S-boxes | Trail bits | Target | Extra bits | Trails needed |
|---|---|---|---|---|
| 180 | 1080 | 2^-256 | 824 | 2^824 |
| 180 | 1080 | 2^-512 | 568 | 2^568 |
| 300 | 1800 | 2^-512 | 1288 | 2^1288 |

The 180-active witness is the 24-round `/256` support; the 300-active figure is
the 48-round width-independent floor used by `/512`. The table is arithmetic on
one support pattern. It does not prove that a cluster of that size exists, and a
real differential can collect trails with other supports. At 24 rounds, a
512-bit differential would need 2^568 same-support trails; at 48 rounds the
300-active floor raises that to 2^1288. The `/256` profile targets 256 bits, so
its relevant row is 2^824. Clustering remains open.

## 7e. Boomerang budget

A boomerang or rectangle distinguisher splits the cipher into two halves and
uses a short differential trail in each half. For the natural even split, each
half is itself a trail of the stated length, so the exact or proven minimum
active-S-box count applies to each half. Under the standard boomerang heuristic,
the quartet probability for one pair of trails is the product of the two
differential probabilities times the switch probability, and the switch
probability is at most 1. The product is therefore at most
`2^(-6*(active1+active2))`. The calculation is arithmetic on the heuristic, not
a theorem about the real cipher.

| Profile | `cols` | rounds | split | minimum active per half | total | trail bits | quartets for 2^-256 | for 2^-512 |
|---|---|---|---|---|---|---|---|---|
| `/256` | 32 | 24 | 12+12 | 90+90 (exact) | 180 | 1080 | 2^824 | 2^568 |
| `/256-H` | 32 | 48 | 24+24 | 180+180 (exact) | 360 | 2160 | 2^1904 | 2^1648 |
| `/512` | 64 | 48 | 24+24 | 150+150 (floor) | 300 | 1800 | 2^1544 | 2^1288 |
| `/1024` | 128 | 96 | 48+48 | 300+300 (floor) | 600 | 3600 | 2^3344 | 2^3088 |

This is arithmetic on one support pattern per half, not an existence proof. It
does not cover asymmetric splits, clusters of trails in either half, or the
boomerang switch itself. Those remain open. What it does show is that the
natural even split is not cheap: even at `/256` a single-trail boomerang needs
`2^824` same-support quartets to reach a `2^-256` probability.

## 8. What this changes in the claims

* Differential bounds (§2.7 of the spec) are unaffected: constants do not enter
  differential trails, and the concrete pairs never beat the model.
* The round counts now follow `3*cols/4`. `/256` keeps 24 rounds, `/512` uses 48
  (was 24), `/1024` uses 96 (was 48). Against the one-byte integral the margins
  are 12.0, 25.33 and 52.0 rounds, which is 2.00x, 2.12x and 2.18x the frontier
  death. At `cols = 64` the observed all-values death is 23, giving 25.0 rounds
  and 2.09x.
* The two-byte scan at `cols = 32` moves the frontier from 12 to 13 rounds. The
  bounded three-byte scan extends it again to 14. That gives `/256` 10 rounds
  (1.71x) and `/256-H` 34 rounds (3.43x) against the strongest integral tested.
  The 2x rule is a heuristic, and it is not met at `/256` against either scan.
  The wider widths were not two-byte or three-byte scanned.
* Capacity is still the binding constraint on security level: `c/2` gives 256,
  512 and 1024 bits. The permutation's integral margin is 10 rounds at the
  narrowest profile against the strongest tested integral. The margin covers one
  attack class, not a security proof. The frontier model is
  empirical, not a theorem.
* "Better than AES" remains false. AES-128 dies at round 4 of 10 (6 rounds of
  margin). The XHA-24 profiles clear the one-byte integral test with more rounds
  and the three-byte scan with 10 rounds at `/256`, but that says nothing about
  differential, linear, boomerang or mode-level security, and none of those has
  been established here.

## 8b. Costed pre-run: three-byte integral (2026-12-14)

The scan is a bounded three-byte higher-order integral at `cols = 32`. It
varies positions 0, 32 and 1, uses all `2^24` texts, takes the minimum over two
base trials, and runs 16 rounds. The window is 16 rather than 24 because the
two-byte frontier is 13; a three-byte scan that had not died by 16 would have
been reported as a bounded negative rather than extended silently.

The cost was estimated before the full run from a `2^20`-text pilot. The pilot
took 44.6 s for one trial over 16 rounds, including the one-byte and two-byte
controls. Linear scaling to `2^24` gives about 713 s per trial; two trials plus
the controls is about 24 minutes. The full run took 1,097.6 s (18.3 minutes),
below the estimate. The pilot is a timing measurement only. Its partial subspace
says nothing about the frontier; the result in §4c comes from the full run.

Command:

    npm run cryptanalysis:3byte

The artifact is `analysis/higher-order-3byte-r1.json`. The scan is still
empirical, not a division-property proof. One position triple and one width
are covered, and a failure to extend the frontier is not a proof that no
higher-order integral exists.

## 9. Still open

Boomerang, rectangle and impossible-differential attacks remain open. §7e gives
the budget for the natural even split: 2^824 same-support quartets at `/256`,
2^1904 at `/256-H`, 2^1544 at `/512` and 2^3344 at `/1024` to reach a 2^-256
probability. Asymmetric splits, clusters in either half, the switch itself and
impossible differentials are not covered. The 8-bytes-per-round steady state is
exactly the regime where boomerangs can bite.

The byte-based MILP is a relaxation; a bit-based division-property model could
find integral distinguishers longer than §4, §4b or §4c (in particular for the
large profiles) or prove the frontier is optimal.

Higher-order integrals are only partly scanned. §4b scans two varying bytes at
`cols = 32` and §4c scans one three-byte position triple. The frontier moves
from 12 to 13 to 14 rounds. Other three-byte triples, four or more varying
bytes and the wider widths are not covered. A bit-based division-property model
is still the right tool for a bound.

§7b rules out the fixed-delta rotational-XOR characteristic for 66
rotation/delta candidates. Probabilistic RX characteristics, other rotations
and deltas, and related-key RX attacks are not covered.

Algebraic degree and interpolation are measured only for a 10-bit restriction
and 16 output bits (§7c). Larger subspaces, all output bits and an exact degree
profile are open. The AES S-box has degree 7 and the wide state may hide a
low-degree structure that the byte model does not see.

§7d gives the differential-clustering budget: 2^568 same-support trails would be
needed to reach 2^-512 from the 180-active witness, and 2^824 to reach 2^-256.
Whether such a cluster exists is open, and trails with other supports are not
counted.

Nothing here touches the sponge/duplex/SIV security case (IND-CCA, INT-CTXT,
MRAE), which is still open in `docs/02-plan.md`.

§6 records constant-schedule full-state coverage and full GF(2) rank at every
profiled round count. The check is hygiene: it removes the earlier
small-block and low-rank objection but proves nothing about the remaining
attack classes. §7b adds that the column-rotation defect differs at every
round, so a fixed-delta RX characteristic cannot use the schedule. A bit-based
argument for the schedule, and external review, are still open.

## 10. Reproducing

    node analysis/cryptanalysis.js                     # human-readable
    node analysis/cryptanalysis.js --json out.json     # record the numbers
    node analysis/cryptanalysis.js --quick             # cols=32 only, 1 trial
    node analysis/cryptanalysis.js --higher-order --json out.json
    node analysis/cryptanalysis.js --higher-order-3 --json out.json

The full scan takes about 16 s on four cores; the recorded artifact is
`analysis/cryptanalysis-r1.json`. The two-byte scan takes about 40 s and writes
`analysis/higher-order-r1.json`; the bounded three-byte scan takes about 18
minutes and writes `analysis/higher-order-3byte-r1.json`. Sections 4b, 4c, 7b,
7c, 7d and 7e are the two-byte integral, three-byte integral, rotational-XOR,
algebraic-degree, clustering and boomerang budget additions; sections 8 and 9
state their limits.
