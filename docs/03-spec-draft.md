# XHA-24: Specification v0.2 (NON-NORMATIVE, UNREVIEWED)

> **Status: pre-alpha design draft, now backed by a reference implementation.**
> Do not implement for production. Do not protect real data.
>
> v0.2 is the version that `src/` actually implements. Where v0.1 and the code
> disagreed, the code won and this document was changed, see
> `05-implementation-notes.md` for the reasoning, including one design error
> that would have destroyed the security of the sponge.
>
> A hash-pinned snapshot of this version and its vectors is in
> [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md). It remains
> non-normative; the candidate records exactly what is pinned and what is not.

---

## 1. Naming and parameters

**XHA-24** = *Xtended Hashing Algorithm*, a width-parameterised sponge family
with a round count that scales with the state width.

The single design parameter is `cols`, the number of columns in the 4-row
state. Everything else is derived:

| Quantity | Value | Unit |
|---|---|---|
| state width `b` | `4 · cols` | bytes |
| rate `r` | `2 · cols` | bytes |
| capacity `c` | `2 · cols` | bytes |
| key `K` | `cols` | bytes |
| nonce `N` | `cols` | bytes |
| tag `T` | `cols` | bytes |
| rounds `n_r` | `3 · cols / 4` (width profiles) | - |

Four profiles are defined. The first three are the width family; the fourth is a
high-margin variant at the narrowest width:

| Profile | `cols` | State | Rate | Capacity | Key | Nonce | Tag | Rounds | Generic security |
|---|---|---|---|---|---|---|---|---|---|
| `XHA-24/256` | 32 | 1024 bit | 512 bit | 512 bit | 256 bit | 256 bit | 256 bit | 24 | 256 bit |
| `XHA-24/256-H` | 32 | 1024 bit | 512 bit | 512 bit | 256 bit | 256 bit | 256 bit | 48 | 256 bit |
| `XHA-24/512` | 64 | 2048 bit | 1024 bit | 1024 bit | 512 bit | 512 bit | 512 bit | 48 | 512 bit |
| `XHA-24/1024` ⚠ | 128 | 4096 bit | 2048 bit | 2048 bit | 1024 bit | 1024 bit | 1024 bit | 96 | 1024 bit |

The round rule `3 · cols / 4` keeps the one-byte integral margin at 2.00× to
2.18× the frontier death at every width (§2.7). The frontier death is an
empirical model, not a theorem: the scan's all-values counter reaches zero at
12, 23 and 44 rounds for the three widths. A two-byte higher-order scan at
`cols = 32` moves the frontier to 13 rounds. A bounded three-byte scan over one
position triple and two trials moves it again, to 14 rounds, so the narrowest
profile keeps 10 rounds (1.71×) against the strongest integral tested. The 2×
figure is a design heuristic, not a bound, and it is not met at `/256` against
that scan. The 24-versus-26 decision is recorded in
[`14-round-count-decision.md`](14-round-count-decision.md); 24 is kept in this
revision, 26 is the documented near-term alternative, and 28 would be the strict
2× point against the 14-round frontier. The three-byte result fires the
round-count trigger, but the output contract and frozen vectors are held.
`/1024` is marked experimental and needs 96 rounds; the diffusion measurement in
§2.6 is what forces the scaling.

`/256-H` does not follow that rule. It keeps the `/256` state and security level
and doubles the round count to 48, which moves the integral margin from 1.71× to
3.43× the 14-round three-byte frontier, or from 2.00× to 4.00× the 12-round
one-byte frontier. The extra rounds buy margin against the integral property and
other round-limited attacks; they do not raise generic security, which the
512-bit capacity caps at 256 bits. Per-byte cost is roughly double that of
`/256`. A profile object may select a known round count for its width, including
48 at `cols = 32`, but it may not invent a weaker one.

### 1.1 Why not 1024-bit security at 1024-bit state

A sponge with `b`-bit state and `c`-bit capacity cannot exceed `c/2` bits of
generic security. For `b = 1024`, `c ≤ 512`, so the ceiling is 256 bits. The
`/512` profile reaches 512-bit generic security only because its state is
2048 bits, and `/1024` only because its state is 4096 bits.
`04-scaling-the-bound.md` has the full argument and the cost model.

The `XHA-24/128` profile from v0.1 (768-bit rate, 256-bit capacity) is dropped:
it offers 128-bit security at the same cost per byte as `/256`, so there is no
reason to ship it.

---

## 2. The permutation `π`

### 2.1 State layout

`4 · cols` bytes, row-major:

```
S[r][c] = state[r · cols + c]        r ∈ {0,1,2,3},  c ∈ {0 .. cols−1}
```

The rate is the first `2 · cols` bytes, i.e. rows 0 and 1. The capacity is rows
2 and 3. Because `MixColumns` mixes all four rows of every column, rate and
capacity are fully mixed after one round.

### 2.2 Round function

For `i = 0 .. n_r − 1`, where `n_r` is the profile round count (`3 · cols / 4`, or 48 for `/256-H`):

```
1. AddRoundConstant   state[j] ^= RC[i][j]        for j = 0 .. 4·cols − 1
2. SubBytes           state[j] ← SB(state[j])     for all 4·cols bytes
3. ShiftRows          S[r][c] ← S[r][(c + r) mod cols]   for r = 1,2,3
4. MixColumns         (S[0][c], S[1][c], S[2][c], S[3][c]) ←
                        M · (S[0][c], S[1][c], S[2][c], S[3][c])   for all c
```

with

```
M = [ 02 03 01 01 ]
    [ 01 02 03 01 ]
    [ 01 01 02 03 ]
    [ 03 01 01 02 ]
```

over GF(2⁸) mod `x⁸ + x⁴ + x³ + x + 1` (0x11B). `M` is MDS with branch number 5.

**ShiftRows offsets are `(0, 1, 2, 3)`.** They must not be `(0, cols/4, cols/2,
3·cols/4)`: all such offsets are multiples of `cols/4`, which splits the state
into `cols/4` independent blocks and reduces the sponge to a product of small
sponges. See `05-implementation-notes.md` §1.

### 2.3 S-box

The AES S-box (FIPS 197):

- differential uniformity `δ = 4` → 6 bits of trail weight per active S-box
- linearity `λ = 32` → 6 bits of trail weight per active S-box
- algebraic degree 7
- no fixed points

A custom S-box would have to beat the AES S-box on gate count *and* pass the
same analysis; nothing in the research phase suggested that is achievable.

### 2.4 Why not χ

Keccak's 5-bit `χ` and Xoodoo's 3-bit `χ` are invertible only on odd-length
circles. 1024 is even and not divisible by 3 or 5, so neither fits a
1024-bit state, and full-width `χ` on an even-length circle is not invertible.
XHA-24 is therefore an SPN, not a Keccak variant. This is a hard geometric
constraint, not a preference.

### 2.5 Round constants

`4 * cols` bytes per round, a full-state block, from splitmix64:

```
state ← 0
for each round:
    for each 64-bit word in the 4*cols-byte block:
        state += 0x9E3779B97F4A7C15              (mod 2⁶⁴)
        z  = state
        z ^= z >> 30;  z *= 0xBF58476D1CE4E5B9   (mod 2⁶⁴)
        z ^= z >> 27;  z *= 0x94D049BB133111EB   (mod 2⁶⁴)
        z ^= z >> 31
        emit z little-endian as 8 bytes
```

The generator is published in `src/permutation.js` (`makeRoundConstants`) and
the resulting table is frozen in `tests/kat.json`. All profiled schedules have
distinct constants, and `analysis/cryptanalysis-r1.json` records GF(2) rank
equal to the round count for each.

The block covers the whole state. An earlier draft injected 16 bytes into row 0
and used a 64-bit xorshift stream; that stream is linear over GF(2), so the
whole schedule stayed in a 64-dimensional subspace at 96 rounds. Full-state
injection and a nonlinear generator remove both properties. Constants cancel in
a difference, so the differential and integral arguments in 2.6 and 2.7 are
unchanged.

### 2.6 Diffusion

Measured influence (byte positions that can depend on one input byte), from
`npm run analyse`:

| Round | 0 | 1 | 2 | 3 | 4 | 8 | 12 | 16 | 20 | 24 | 44 | 48 | 96 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cols=32 | 1 | 4 | 16 | 28 | 40 | 88 | 128 | 128 | 128 | 128 | 128 | 128 | 128 |
| cols=64 | 1 | 4 | 16 | 28 | 40 | 88 | 136 | 184 | 232 | 256 | 256 | 256 | 256 |
| cols=128 | 1 | 4 | 16 | 28 | 40 | 88 | 136 | 184 | 232 | 280 | 512 | 512 | 512 |

Full influence at round 12 (`cols=32`), 22 (`cols=64`) and 44 (`cols=128`). This
is a diffusion measurement, **not** a trail-weight bound: it says which
positions *can* differ, not how few must. The width profiles use 24/48/96
rounds and the high-margin profile uses 48 at `cols = 32`; the integral margin
in §2.7, not diffusion alone, sets the count.

### 2.7 Trail bounds (measured with a MILP model)

`analysis/milp_active_sboxes.py` models the truncated-differential activity of
the permutation and minimises the number of active S-boxes over `R` rounds:

- `x[r][i] ∈ {0,1}`, byte `i` is active at the input of round `r`'s SubBytes;
- `d[r][c] ∈ {0,1}`, column `c` is active in round `r`'s MixColumns;
- per column: `a_i ≤ d`, `b_i ≤ d`, `Σa + Σb ≥ 5·d` (branch number 5, MDS).

SubBytes preserves activity and ShiftRows is a permutation of positions, so
those two constraints are exact. The MDS inequality is the only relaxation: it
is tight for the *number* of active S-boxes, and it is the same for differential
and linear trails because the branch number is direction-symmetric.

**Model validation.** On the AES geometry (`cols = 4`, ShiftRows `(0,1,2,3)`)
the model returns `1, 5, 9, 25` for 1–4 rounds, matching the published AES
wide-trail values exactly. That is the correctness anchor for every number
below; the same model is then run on the XHA-24 states.

**Every bound is per width.** Unless a row says otherwise, the numbers below are
computed at `cols = 32` (the `/256` profile). They cannot simply be quoted for
`cols = 64` or `cols = 128`: ShiftRows wraps modulo `cols`, so a trail drawn on
32 columns does not embed into a 64- or 128-column state. What *does* carry
across widths is the reduction argument further down, and that is what the
`/512` and `/1024` claims use.

**Exact minima** (solver status OPTIMAL, i.e. both a witness trail and a matching
lower bound):

| Rounds | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| `cols = 4` (AES) | 1 | 5 | 9 | 25 | 26 | 30 | - |
| `cols = 32` | 1 | 5 | 9 | 25 | 34 | 45 | 52 |

Note that `cols = 32` does **not** inherit the AES values as its own: at 5 rounds
it needs 34 active S-boxes against 26 at `cols = 4`, and at 6 rounds 45 against
30. Extra columns let a trail spread instead of folding back. That is consistent
with the reduction lemma below (`f_4 ≤ f_32`), and it means the AES values act as
a floor rather than a substitute.

**Beyond the exact range: the window/partition lemma.** The restriction of an
`R`-round trail to any window of `L` consecutive rounds is itself a valid
`L`-round trail on the same state. Therefore every window of `L` rounds
contains at least `f(L)` active S-boxes, and any exact tiling of `R` rounds by
window lengths `L₁, …, Lₖ` gives

    f(R) ≥ Σ f(Lⱼ).

Using only values that were themselves proved OPTIMAL, at `cols = 32`:

| Rounds | Bound | Tiling |
|---|---|---|
| 12 | **= 90** | 6 + 6 (2 × 45), attained |
| 24 | **= 180** | 6 + 6 + 6 + 6 (4 × 45), attained |
| 48 | **≥ 360** | 8 × 6 (8 × 45) |

The 12- and 24-round rows are exact: verified trails attain 90 and 180
(`analysis/witness-cols32-r12.json`, `analysis/witness-cols32-r24.json`). The
48-round bound is the same construction and is not known to be attained.

**A width-independent floor.** The `cols = 32` numbers are the tightest ones we
have, but they are specific to that state size. There is a separate argument
that gives a weaker bound valid at *every* width, which is what the `/512` and
`/1024` rows of §4 actually rely on.

> **Column reduction.** Let `d | cols`, `d ≥ 4`, and map byte `i = row·cols + col`
> of a `cols`-wide trail to `row·d + (col mod d)`. The image is a valid `d`-wide
> trail and has no more active S-boxes than the original.

ShiftRows is `c ↦ (c + offset) mod cols`, and reducing modulo `d` commutes with
it because `offset < d` and `d | cols`. MixColumns is per column; merging
columns can only add activity, so a merged active column has weight at least
that of any single constituent (hence ≥ 5), and its entries still fit under one
dummy. Therefore

    f_d(R) ≤ f_cols(R)   for every d | cols, d ≥ 4.

Since `4 | 32, 64, 128`, the `cols = 4` minima are lower bounds for all three
profiles. `f_4(4) = 25` is exact (the AES wide-trail value, reproduced by the
same model), so the window lemma gives `f_4(24) ≥ 6 × 25 = 150` and
`f_4(48) ≥ 12 × 25 = 300`, at every width.

`analysis/reduce_width.js` checks the reduction on a concrete witness: the
90-active `cols = 32`, 12-round trail reduces to a valid `cols = 4` trail with
90 active S-boxes and every branch constraint intact.

**Verified exact minima** (an explicit trail, checked independently by
`analysis/verify_trail.js`, which re-implements the branch constraints in a
different language):

| Rounds | Active S-boxes | Lower bound | Status |
|---|---|---|---|
| 12 | 90 | `2 × 45` | exact |
| 24 | 180 | `4 × 45` | exact |

So `f(12) = 90` and `f(24) = 180` at `cols = 32`, both at exactly 7.5 active
S-boxes per round. At any width the 24-round floor is still `150 ≤ f(24)` from
`f_4(4) = 25`.

⚠ **Method note.** An earlier version of this section claimed `f(24) ≥ 216` via
`2 × f(12) = 2 × 108`. That 108 was wrong: a timed-out run's *incumbent* (an
upper bound) was fed back into the next instance as a *lower-bound floor*, which
made the 12-round "proof" circular. `docs/05-implementation-notes.md` §10 has the
full post-mortem. The numbers above are from the corrected runs, which only ever
reuse bounds the solver actually certified.

**Trail weight.** With the AES S-box (differential uniformity 4, linearity 8):

| Rounds | Active S-boxes | Differential weight | Linear weight |
|---|---|---|---|
| 4 | 25 (exact, any width) | 150 bit | 75 bit |
| 12, `cols = 32` | 90 (exact) | 540 bit | 270 bit |
| 24, `cols = 32` | 180 (exact) | 1080 bit | 540 bit |
| 24, any width | ≥ 150 | ≥ 900 bit | ≥ 450 bit |
| 48, `cols = 32` | ≥ 360 | ≥ 2160 bit | ≥ 1080 bit |
| 48, any width | ≥ 300 | ≥ 1800 bit | ≥ 900 bit |
| 96, any width | ≥ 600 | ≥ 3600 bit | ≥ 1800 bit |

**What this does and does not establish.** It bounds the number of active
S-boxes in a *truncated* trail, hence the weight of any single differential or
linear characteristic. It does **not** bound differentials (clusters of
characteristics), rotational or invariant-subspace attacks, algebraic attacks,
or anything about the sponge mode. Partial scans for rotational-XOR and
algebraic degree are in `docs/06-cryptanalysis.md` §7b and §7c, but they are
negative searches, not bounds. The even-split boomerang budget in §7e is
arithmetic on single-trail pairs, not a bound on boomerang clusters. Those
classes remain open, and the claims in §4 stay provisional.

**Integral margin is a separate axis.** `docs/06-cryptanalysis.md` shows that the
256-text Square property follows the frontier model `4 + (cols − 8)/3` rounds:
12 at `cols = 32`, 22.67 at 64, 44 at 128. The scan's all-values counter reaches
zero at 12, 23 and 44, matching the model within one round. The balanced
counter's first zero can be later by chance (50 at `cols = 128`) and is not the
structural marker; after the frontier dies it flickers at the chance rate. The
width profiles use `3 · cols / 4` rounds, so the one-byte margins are 12.0, 25.33
and 52.0 rounds (2.00×, 2.12× and 2.18× the model death). If the observed
23-round death at `cols = 64` is used, the margin is 25.0 rounds (2.09×).

A two-byte higher-order scan at `cols = 32` (`2^16` texts, two trials) keeps 4
or 5 balanced bytes at round 12 and loses them at round 13. A bounded three-byte
scan (`2^24` texts, one position triple, two trials) keeps 9 balanced bytes at
round 12 and 1 at round 13, then loses them at round 14. The strongest tested
frontier at the narrowest width is therefore 14, not 12. `/256` has 10 rounds
(1.71×) and `/256-H` has 34 rounds (3.43×) against that frontier. The 2× rule is
a heuristic, not a bound, and it is not met at `/256` against this scan. The
wider widths were not two-byte or three-byte scanned; their margins are one-byte
margins. Trail weight says nothing about this, which is why the round count is
set by the integral scans and not by the MILP bound. The frontier model is
empirical; it is not a proof of the integral death.

**Consequence for the 512-bit claim:** the placeholder bound of
`12 × 5 = 60` active S-boxes is superseded. At `/512` (48 rounds) the relevant
number is the width-independent floor of 300 active S-boxes, i.e. at least
1800 bits of differential trail weight, above the 512-bit target with a
comfortable margin. The `cols = 64` sweep would only tighten this; it is not
needed for the claim, because the reduction argument already covers every
width. The binding constraint on the security claim remains the `c/2` capacity
argument, not trail weight.

Reproduce:

    python analysis/run_bounds.py --cols 4 --rounds 1-6 --time-limit 300
    python analysis/run_bounds.py --cols 32 --rounds 1-7 --time-limit 120
    node analysis/verify_trail.js analysis/witness-cols32-r7.json

    python analysis/milp_active_sboxes.py --cols 32 --rounds 12 --time-limit 300
    node analysis/verify_trail.js analysis/witness-cols32-r12.json
    node analysis/reduce_width.js analysis/witness-cols32-r12.json

    python analysis/milp_active_sboxes.py --cols 32 --rounds 24 --target 180 \
        --window-bounds analysis/windows-cols32.json --time-limit 600 \
        --witness analysis/witness-cols32-r24.json
    node analysis/verify_trail.js analysis/witness-cols32-r24.json
    node analysis/reduce_width.js analysis/witness-cols32-r24.json

The 12-round trail is the best found by the unconstrained 12-round run; the
solver proves a lower bound of only 42 by itself, but the certified partition
bound `2 x f(6) = 90` from the 6-round value is the real lower bound, so the
run's 90 is exact. The 24-round run pins the objective at 180 and uses the proven
6-round windows as pruning; the lower bound `4 x f(6) = 180` is what makes the
witness exact.

---

## 3. Modes

### 3.1 Padding

pad10\*1 with a domain byte:

```
blocks = floor((len + 1) / r) + 1
out[len]                = domain
out[out.length − 1]     = 0x80
```

`domain ≠ 0x00` is mandatory: a zero domain byte is indistinguishable from
padding and breaks injectivity. The implementation rejects it.

### 3.2 Hash `XHA-24-H`

```
state ← 0^b
for each padded r-byte block B:  state[0..r) ^= B;  state ← π(state)
squeeze: output state[0..|T|)
```

Domain `0x01`. Digest length `cols` bytes.

### 3.3 XOF `XHA-24-X`

Same as hash with domain `0x02`; squeeze `r` bytes at a time, applying `π`
between output blocks. Output of length `n` is a prefix of output of length
`m > n`.

### 3.4 MAC / PRF `XHA-24-M`

Keyed sponge with a fixed-length key prefix:

```
absorb pad(K ‖ M, r, 0x03)
squeeze |T| bytes
```

`|K| = cols` is enforced. Since `|K|` is fixed, `K ‖ M` is injective.

### 3.5 KDF `XHA-24-K`

```
absorb pad(K ‖ len64(label) ‖ label, r, 0x06)
squeeze n bytes
```

The 64-bit big-endian label length prevents `("A", "BC")` from colliding with
`("AB", "C")`.

### 3.6 AEAD `XHA-24-A`

Double-keyed duplex (key present in both rate and capacity).

```
Init:
    rate      = K ‖ N                       (exactly r bytes)
    capacity  = K ‖ 0x11 ‖ 0^(cols−1)
    state ← π(state)

AD:
    for each padded r-byte block A:  state[0..r) ^= A;  state ← π(state)
    (pad domain 0x12; empty AD still produces one block)

Encrypt, per chunk of length n ≤ r:
    C_i = P_i ⊕ state[0..n)
    state[0..n) = C_i
    state[n..r) = 0                         (only when n < r)
    state ← π(state)

Finalise:
    state[0..cols)     ^= K
    state[r..r+cols)   ^= K
    state[r−1]         ^= 0x13
    state ← π(state)
    T = state[0..cols)

Output: C ‖ T
```

Decryption mirrors the encryption step exactly, so the state evolves
identically. Plaintext is buffered and released only after `T` verifies
(constant-time comparison). `open` returns `null` on failure.

### 3.7 SIV `XHA-24-S`

```
K1 ‖ K2 = KDF(K, "XHA-24-SIV", 2·cols)
T       = MAC(K1, N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
C       = raw-duplex-encrypt(K2, nonce = T, AD, M)     (no trailing tag)
Output  = T ‖ C
```

Decryption recomputes `T` from the recovered plaintext and compares before
releasing it.

Properties:

- same `(K, N)`, different `M` → different `T` → different keystream, so no
  two-time pad;
- same `(K, N, M)` → identical output, leaking only "same message again";
- two passes over the data (documented cost).

The length prefixes are required: without them `(AD = "ab", M = "c")` and
`(AD = "a", M = "bc")` share a tag input.

### 3.8 Committing AEAD `XHA-24-C`

Implemented in `src/commit.js`. The transform is encrypt-then-commit: the AEAD
output is followed by a key-binding value computed under the commit domain.

```
C    = XHA-24-A.Seal(K, N, AD, M)                  (ct ‖ tag)
Kcom = H(0x07, K ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
out  = C ‖ Kcom
```

`commitOpen` verifies the AEAD tag first, recovers `M`, recomputes `Kcom` over
the recovered `M`, and compares in constant time. It returns `null` unless both
checks pass.

Properties (argued in `07-mode-security.md` §7):

- **CMT-1.** Equal output under `K ≠ K'` requires equal `Kcom`. The commitment
  input begins with the fixed-width key, so this is a collision in `H` on
  distinct inputs. `Adv_CMT1 ≤ Adv_coll(H)`.
- **CMT-4.** Equal output for two distinct tuples also requires equal `Kcom`;
  the length-prefixed encoding is injective, so it is again a collision in `H`.
  `Adv_CMT4 ≤ Adv_coll(H)`.
- **Level.** `H` outputs `2·cols` bytes, one full rate block: 64, 128 and 256
  bytes for `/256`, `/512` and `/1024`, which is 512, 1024 and 2048 bits. That
  is twice the security target in bits, not the target itself. The collision
  bound is `min(2^{c/2}, 2^{(2·cols·8)/2})`; with `c = 2·cols·8`, both terms are
  `2^{8·cols}`, so the commitment target is 256, 512 and 1024 bits. The output
  is 512, 1024 and 2048 bits.
- **Cost.** One extra hash pass over the message and `2n` extra output bits, which
  is one full rate block.

The SIV tag alone does not give this: it binds `(N, AD, M)` but not `K`, so
CMT-1 has no reduction without the extra field. The commitment is public and
binding, not hiding, and the multi-user game is not analyzed.

The verifier must use `commitOpen`. Accepting both `XHA-24-A` and `XHA-24-C`
formats for the same value would allow a downgrade by stripping the commitment
field, so the two formats need separate protocol context or a version byte.

### 3.9 Combined profile `XHA-24-SC`

Implemented in `src/sc.js`. One call that combines the properties an
AEAD is reviewed on, so a caller cannot ship only some of them. It is SIV for
misuse resistance, plus a key-commitment field, plus a self-contained frame.

```
v      = 0x01
N      = nonce, |N| = cols
T ‖ C  = SIV(K, N, AD, M)                        label "XHA-24-SC"
Kcom   = H(0x08, K ‖ v ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)   |Kcom| = 2·cols
out    = v ‖ N ‖ T ‖ C ‖ Kcom
```

Properties:

- **Misuse resistance.** Same argument as §3.7, with the label `XHA-24-SC`.
- **Key commitment.** CMT-1 / CMT-4 reduce to `Adv_coll(H)` exactly as in §3.8,
  now over the `0x08` commitment domain, at the `2^n` level.
- **Self-contained frame.** The nonce is in the output, so decryption needs only
  `(K, AD)`. A caller cannot reuse a nonce by forgetting to transmit it.
- **Domain separation.** The SIV label and the commitment domain are both
  distinct from the `S` and `C` profiles, so an `SC` output is not accepted by
  `sivOpen` or `commitOpen`, and vice versa. This is tested.
- **Version byte.** `0x01` is the only accepted value; a future revision can
  reject old frames instead of silently misparsing them.

The convenience API `scSeal(spec, key, ad, message, options)` generates the
nonce from a secure random source unless `options.nonce` is supplied. The
deterministic core `sc.seal(cols, key, nonce, ad, message)` exists for KATs
and tests.

This profile does not close the assumptions in §3.8 or `07-mode-security.md`
§0. It makes the mode layer answer the framing, misuse and commitment questions
in one place; the permutation is still unproven.

### 3.10 Domain separation

| Function | Domain byte |
|---|---|
| Hash | `0x01` |
| XOF | `0x02` |
| MAC | `0x03` |
| AEAD (capacity init marker) | `0x11` |
| AD absorption marker | `0x12` |
| AEAD finalisation marker | `0x13` |
| KDF | `0x06` |
| Commit | `0x07` |
| Commit (XHA-24-SC profile) | `0x08` |

SIV does not add a padding domain of its own. It derives its two keys with the
KDF under the label `XHA-24-SIV` and computes the tag under the MAC domain.
`0x00` is never used. Internal AEAD markers (`0x11`, `0x12`, `0x13`) are
distinct from all public domain bytes, so no two functions can feed the same
`π` input for the same byte string.

---

## 4. Security claims (target, not yet earned)

| Function | Claim | Evidence status |
|---|---|---|
| Hash | collision 2¹²⁸ (`/256`), 2²⁵⁶ (`/512`), 2⁵¹² (`/1024`) | sponge bound; digest is `n` bits, so collision is `n/2` |
| Hash | preimage 2²⁵⁶ (`/256`), 2⁵¹² (`/512`), 2¹⁰²⁴ (`/1024`) | sponge bound |
| XOF | indifferentiable to ~2²⁵⁶ (`/256`) | sponge bound |
| MAC | PRF advantage ≤ q·2^(-c/2) | keyed-sponge bound, `07-mode-security.md` §3 |
| AEAD | 256-bit IND-CCA + INT-CTXT (`/256`) | reduction sketch, `07-mode-security.md` §4 |
| SIV | MRAE | reduction sketch; key split closed by a PRF hybrid, `07-mode-security.md` §6 |
| Commit | CMT-1/CMT-4 at 2²⁵⁶/2⁵¹²/2¹⁰²⁴ | reduction to hash collision at the `2^n` level, `07-mode-security.md` §7 |
| `XHA-24-SC` | MRAE + CMT at 2²⁵⁶/2⁵¹²/2¹⁰²⁴, framed nonce | combines §6 and §7; same permutation assumption |
| `/256` | 256-bit generic security, integral margin | 24 rounds at `cols = 32`; 10-round margin (1.71×) over the 14-round three-byte frontier, or 12 (2.00×) over the 12-round one-byte frontier; no claim above the `c/2` ceiling |
| `/512` | 512-bit generic security | capacity allows it; 48-round trail weight ≥ 1800 bits at any width (§2.7), one-byte integral margin 25.33 rounds over a 22.67-round frontier model (25.0 over the observed 23; `docs/06`). Two-byte and three-byte scans not run at this width |
| `/256-H` | same 256-bit generic security, larger integral margin | 48 rounds at `cols = 32`; 34-round margin over the 14-round three-byte frontier (3.43×), or 36 (4.00×) over the one-byte frontier; no claim above the `c/2` ceiling |
| `/1024` | 1024-bit generic security | capacity allows it; **experimental**, 96 rounds, 96-round trail weight ≥ 3600 bits at any width (§2.7) |
| Quantum | 128-bit vs Grover (256-bit key) | standard |

Every row is a *target*. None of them is a result yet. The trail bounds in §2.7
are the only rows with machine-checked evidence, and they bound *characteristics*,
not differentials. The mode rows have a reduction sketch in `07-mode-security.md`,
which is an argument, not evidence.

---

## 5. Open questions

1. **Exact 24-round minimum is now closed.** `f(24) = 180` at `cols = 32`: the
   lower bound is four 6-round windows (`4 x 45`), the upper bound is a verified
   180 trail, and they meet. Along with `f(12) = 90`, the exact growth is 7.5
   active S-boxes per round, in an 8/7 alternation. This does not close the
   harder questions: differential clustering, boomerang/rectangle, probabilistic
   rotational-XOR, higher-order integrals beyond the tested three-byte triple,
   and full algebraic analysis are all still open, and the mode-level reductions
   are still sketches. The scans in `docs/06-cryptanalysis.md` §4b, §4c and §7b
   to §7d are spot checks with stated limits.
   Periodicity does not help the remaining questions: the period-2 and period-4
   optima are both 240, so a repeating engine is more expensive than the open
   trail.
2. **`cols = 64` and `cols = 128` windows.** The `cols = 64` sweep closes rounds 1–3
   (1, 5, 9) and then stalls: round 4 did not close in 20 minutes on 4 cores,
   against 0.5 s at `cols = 32`. So making the 24/48/96-round chain local is a
   compute question, not a design question, and it is no longer needed for the
   claim, because the column-reduction argument (§2.7) gives a valid bound at
   any width. Tighter, width-specific numbers remain open.
3. **Duplex reduction:** write the IND-CCA / INT-CTXT game hop, including the
   `state[n..r) = 0` convention and the double-keyed finalisation.
4. **Commitment game formulations.** §7 of `07-mode-security.md` argues CMT-1 and
   CMT-4 in the matching-ciphertext formulation. Equivalence to the other
   published definitions, and the multi-user game, are open.
5. **SIV reduction:** the key split is closed by the PRF hybrid in
   `07-mode-security.md` §6. The remaining open item is instantiating the cited
   SIV theorem with XHA-24's MAC and AEAD rather than citing it verbatim.
6. **Key derivation for `/512`:** `KDF(K, …, 2·cols)` doubles a 512-bit key into
   1024 bits; check that this does not create related-key structure.
7. **Tag truncation:** allow shorter tags with a documented forgery bound, but
   never for commitment claims.
8. **Constant-time implementation:** no implementation is proven constant-time.
   A table-free S-box and permutation path exists (`sboxCT`, `permuteCT`), is
   available to every public mode through `{ tableFree: true }`, and is tested
   for byte equivalence. The old name `constantTime` is a deprecated alias; it
   describes the memory-access pattern, not a proven execution-time property.
   Keyed modes in both the JavaScript reference and the Rust port use the
   table-free path by default, with `{ tableFree: false }` selecting the table
   path for benchmarking; hash and XOF keep the table path in pure JavaScript
   and as Rust's scalar fallback. On x86-64 CPUs with `aes`, `sse4.1` and `avx`,
   Rust and the optional JavaScript N-API addon dispatch to AES-NI at every
   profile width; without those features Rust keyed modes fall back to the
   plane-resident bitsliced path for 32, 64 and 128 columns at every supported
   width. The optional portable WebAssembly tier has no AES-NI path and uses
   that plane-resident path for whole-message operations, including hash and
   XOF. The Rust table-free permutation and tag comparison have a first
   fixed-versus-random timing measurement (`17-side-channel.md`): at 20,000
   samples it found no class-dependent timing and detected the synthetic
   positive control. That covers only the `cols = 32` state on one machine and
   one input model, not a proof; wider widths, the JavaScript/JIT path, the
   N-API addon dispatch and the WebAssembly dispatch are untimed, and no
   cache-timing test exists. A bitsliced C version (v2) should avoid
   secret-dependent table lookups and secret-dependent branches.
9. **Round rule vs faster diffusion.** The profiles now use `3 · cols / 4` rounds,
   which clears the one-byte integral frontier model by 2.00× to 2.18× (2.09× at
   `cols = 64` if the observed 23-round death is used). The bounded three-byte
   scan at `cols = 32` leaves 1.71× at `/256`, so a strict 2× rule is not met
   there; 28 rounds would meet it against the 14-round frontier. The model is
   empirical, not a proof. A linear layer whose frontier advances more than 3
   columns per round would allow fewer rounds at the same margin, at the cost of
   a different diffusion layer. Whether that trade is worth it is open.

---

## 6. What this document is not

- It is not proven secure.
- It has not been cryptanalysed beyond the trail bounds in §2.7.
- It is not a standard.
- It may be wrong in ways nobody has found yet.

What it *is*: a precise description of code that runs, passes more than 200
tests, and produces frozen regression vectors, so that the security argument in
Steps 2-5 has something concrete to attack. The mode-level part of that argument is
`07-mode-security.md`.
