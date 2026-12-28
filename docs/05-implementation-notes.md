# Implementation notes: what building XHA-24 changed

> Status: working notes for v0.2.0 of the reference implementation.
> This file records design changes that came out of *writing the code*, with
> the evidence that forced each change, including bugs found before release.

---

## 1. ShiftRows: the draft's offsets split the state

### What the draft said

`docs/03-spec-draft.md` v0.1 specified, for the 4×32 state:

```
σ = (0, 8, 16, 24)
```

The row offset is `r · 32/4 = 8r`. The pattern is an "evenly spread"
generalisation of AES's `(0,1,2,3)` diagonal, and it looks natural.

### Why it is wrong

`MixColumns` mixes the four rows *within a column*. `ShiftRows` then moves row
`r` by `8r` columns. So the bytes that land in column `c` after ShiftRows come
from columns

```
c, c − 8, c − 16, c − 24   (mod 32)
```

which is exactly the residue class of `c` modulo 8. Columns in different
residue classes never meet.

The permutation therefore decomposes as the **direct product of 8 independent
4×4 AES-like permutations**, each on 128 bits:

```
1024-bit state  ≅  (128-bit permutation)⁸
```

This breaks the sponge, not just its diffusion. With `rate = 512` bits and
`capacity = 512` bits, each 128-bit block holds 64 rate bits and 64 capacity
bits. The sponge becomes **eight parallel sponges with 64-bit capacity**, so
generic security collapses from 256 bits to about **32 bits**.

The influence analysis makes it visible in one line: with `σ = (0,8,16,24)`, a
single input byte influences only **16 of the 128 state bytes**, exactly one
128-bit block, forever. With `σ = (0,1,2,3)` it reaches all 128 by round 12.
(Measured: `influence after 24 rounds = 16/128` vs `128/128`.)

### The fix

Use

```
σ = (0, 1, 2, 3)
```

for both profiles. The sequence is the direct generalisation of AES's own
ShiftRows: small consecutive offsets, no common divisor with `cols`, dependency
graph connected.

`npm run analyse` now reports (influence = byte positions that can depend on
one input byte):

| round | cols=32 influence | cols=64 influence |
|---|---|---|
| 0 | 1 | 1 |
| 1 | 4 | 4 |
| 2 | 16 | 16 |
| 3 | 28 | 28 |
| 4 | 40 | 40 |
| 8 | 88 | 88 |
| 12 | **128 (full)** | 136 |
| 16 | 128 | 184 |
| 20 | 128 | 232 |
| 24 | 128 | **256 (full)** |

Growth is `+12` byte positions per round after round 2. Full influence is
reached at round 12 of 24 for `cols=32`, and round 22 of 24 for `cols=64`.

### General rule

For an AES-like state with 4 rows and `C` columns, ShiftRows offsets that are
all multiples of `C/4` decompose the state into `C/4` independent blocks. The
"obvious" wide-AES generalisation is wrong for every `C > 4`. Any offset set
must contain a step coprime to `C` (here: 1).

### Diffusion margin

`cols=64` reaches full influence only at round 22 of 24. The diffusion margin
is thin. It does **not** by itself bound the trail weight (active
S-boxes accumulate every round regardless of support).

---

## 2. Padding: `0x00` as a domain byte breaks injectivity

The draft's domain table did not say "never use 0x00", and it is easy to reach
for it as "no domain". With pad10\*1 the rule

```
out[len] = domain
out[out.length-1] = 0x80
```

is only injective if `domain ≠ 0x00`: a zero domain byte is indistinguishable
from the zero padding that follows it, so `("a", 0x00)` and `("a\x00", 0x00)`
can collide after padding.

The implementation therefore **rejects `domain === 0x00`** (`src/sponge.js`),
and `tests/primitives.test.js` checks injectivity exhaustively over all lengths
`0 .. 3·rate+2`, all six public domain bytes and the three AEAD markers.

### Block count

```
blocks = floor((len + 1) / rate) + 1
```

This is the *minimal* count that keeps the `0x80` terminator in a block after
the domain byte, including the awkward case `len ≡ rate − 1 (mod rate)` where
the domain byte would otherwise land on the last byte of a block. The test
asserts the closed form

```
blocks = floor(len / rate) + (len mod rate === rate − 1 ? 2 : 1)
```

for every length in `0 .. 4·rate − 1`.

---

## 3. Geometry: one parameter, not three

The draft had a confusing profile table (`/256` with 512-bit rate, `/128`,
`/512` with 256-bit rate). The implementation collapses it to one parameter:

| Quantity | Value |
|---|---|
| state | `4 · cols` bytes |
| rate | `2 · cols` bytes |
| capacity | `2 · cols` bytes |
| key | `cols` bytes |
| nonce | `cols` bytes |
| tag | `cols` bytes |

| Profile | `cols` | State | Rate | Capacity | Key | Nonce | Tag |
|---|---|---|---|---|---|---|---|
| `/256` | 32 | 1024 bit | 512 bit | 512 bit | 256 bit | 256 bit | 256 bit |
| `/512` | 64 | 2048 bit | 1024 bit | 1024 bit | 512 bit | 512 bit | 512 bit |
| `/1024` | 128 | 4096 bit | 2048 bit | 2048 bit | 1024 bit | 1024 bit | 1024 bit |

So "rate = capacity = half the state" and "key = nonce = tag = cols" hold
exactly. The `/128` profile is dropped: with a 1024-bit permutation, 256-bit
capacity would give 128-bit security, but there is no reason to ship it when
`/256` is the same speed per byte and strictly better.

---

## 4. AEAD: explicit double-keyed init/final

The draft's pseudo-code (`state ← π(0^r ‖ K ‖ N ‖ 0x04)`) did not actually put
the key in the capacity, despite calling itself "double-keyed", and it left the
duplex step ambiguous.

The implementation fixes both:

```
Init:
    rate      = key ‖ nonce                 (exactly fills the rate)
    capacity  = key ‖ 0x11 ‖ 0^(cols−1)
    π(state)

AD:
    absorb pad(AD, rate, 0x12), one π per block

Encrypt, per rate-sized chunk of length n:
    C_i       = P_i ⊕ rate(state)[0..n)
    rate(state)[0..n) = C_i
    rate(state)[n..rate) = 0                 (only for a short final chunk)
    π(state)

Finalise:
    rate[0..cols)      ⊕= key
    capacity[0..cols)  ⊕= key
    rate[rate−1]       ⊕= 0x13
    π(state)
    T = rate(state)[0..cols)
```

Decryption mirrors the encryption step exactly, so the state evolves
identically; plaintext is buffered and released only after the tag comparison
succeeds. `open()` returns `null` on any failure, including a truncated tag.

Why the zeroing on a short final chunk: it makes the state transition a
function of `(ciphertext bytes, ciphertext length)` only, with no dependence on
stale rate bytes from the previous permutation. Without it, encryption and
decryption would still agree (both see the same stale bytes), but the
construction would be harder to reason about and harder to reimplement
bit-exactly.

### Not established

There is **no reduction** yet for IND-CCA or INT-CTXT. The construction is
"standard duplex with key in rate and capacity"; writing the game hop is Step 3
of the plan, and until then the AEAD claim is a target.

---

## 5. SIV: length prefixes are not optional

```
K1 ‖ K2 = KDF(K, "XHA-24-SIV", 2·cols)
T       = MAC(K1, N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)      |T| = cols
C       = raw-duplex-encrypt(K2, nonce = T, AD, M)
output  = T ‖ C
```

The draft wrote `MAC(K1, N ‖ AD ‖ M)` without lengths. The input encoding is ambiguous:
`(AD = "ab", M = "c")` and `(AD = "a", M = "bc")` produce the same byte string
and therefore the same tag. Since the tag is the synthetic IV, this is a real
collision in the SIV input encoding. The implementation prefixes AD and M with
their 64-bit big-endian lengths (`src/siv.js`).

`T` has length `cols`, which is exactly the nonce length the duplex expects, so
`T` can be fed straight back in as a nonce with no truncation or padding.

`sivSeal` uses the **raw** duplex (no trailing tag): the synthetic IV *is* the
authentication tag. `encryptOnly`/`decryptOnly` are exported for this purpose
and should not be used directly by applications.

### Not established

MRAE security is a theorem about SIV given a secure MAC and a secure
nonce-based AEAD. Neither of those is established for XHA-24 yet, so the MRAE
claim is inherited-conditional. The key split `K1 ‖ K2` is reduced to independent
keys by a PRF hybrid in `07-mode-security.md` §6. SIV is **not** automatically
key-committing (CMT-4), so `XHA-24-C` adds a separate key-binding field. CMT-1 and
CMT-4 are reduced to hash collision resistance in `07-mode-security.md` §7. The
field is `2n` bits, one full rate block, so the level is `2^n`, not `2^{n/2}`.

---

## 6. What the tests cover

`tests/primitives.test.js`, `tests/modes.test.js` and `tests/api.test.js` (136
tests together), `tests/robustness.test.js` (15 tests), `tests/kat.test.js` (12
tests), `tests/mode-attacks.test.js` (16 tests) and `tests/fuzz.test.js` (5
seeded property tests):

- S-box is a permutation; `INV_SBOX` inverts it; `gmul` matches the bitwise
  definition for all 65 536 input pairs. The table-free `sboxCT` and `invSboxCT`
  match the table for all 256 inputs, and `permuteCT`/`invertCT` match the table
  path byte-for-byte at 32, 64 and 128 columns.
- `ShiftRows`/`invShiftRows` and `MixColumns`/`invMixColumns` round-trip.
- `MixColumns` reproduces the FIPS-197 example column `db 13 53 45 → 8e 4d a1 bc`.
- `π` then `π⁻¹` is the identity on random states at 32 and 64 columns.
- Round constants: full-state blocks (`4*cols` bytes), reproducible, distinct,
  with GF(2) rank equal to the round count at every profiled width.
- Padding: injective across 9 domains × 195 lengths (6 public domains plus the
  AEAD markers `0x11`, `0x12`, `0x13`); domain byte never clobbered; block count
  minimal; `0x00` rejected.
- Hash: length, determinism, avalanche over all 296 input bits of a 37-byte
  message.
- XOF: prefix consistency (`xof(n)` is a prefix of `xof(m)` for `n < m`).
- MAC/KDF: key and label separation; key length enforcement.
- AEAD: round-trip at `0, 1, rate−2, rate−1, rate, rate+1, 2·rate, 2·rate+7`;
  empty AD/message; rejection of every single-bit flip in ciphertext and tag,
  wrong AD, wrong nonce, wrong key, truncated tag.
- SIV: round-trip, determinism, nonce-reuse-changes-tag, tampering rejection.
- Committing AEAD: round-trip, determinism, rejection of tampering in the AEAD
  and commitment regions, binding to key, nonce, AD and length, commitment
  length equal to one rate block, rejection of a commitment truncated to `n` bits.
- XHA-24-SC profile: frame layout, fresh nonce by default, version rejection,
  tampering in every byte, nonce-reuse safety, commitment binding, and
  non-interchangeability with the `S` and `C` profiles in all four directions.
- KATs: frozen permutation, hash, XOF, MAC, AEAD, SIV, commit and SC
  vectors at every profile including `/256-H`; every sealed vector rejects
  every single-bit flip.
- Mode attacks: nonce reuse on the plain AEAD leaks the first rate block and is
  recovered exactly; the leak stops after one block; SIV changes tag and
  keystream; commitment stripping is rejected by `commitOpen`; a broken padding
  collides across domains while the real padding does not.
- Robustness: malformed and truncated verifier input returns null rather than
  throwing; a valid frame rejects truncation at frame boundaries, a trailing
  byte and wrong version bytes.
- API: profile lookup by name, width or object; the round count is derived from
  the profile and an option override is rejected, while a profile object may
  select a known round count for its width, including the 48-round high-margin
  variant. MAC output length is validated. `VERSION` matches `package.json`,
  numeric array inputs are validated rather than reduced modulo 256, and the
  public error classes are distinct and have their own names. A test intercepts
  the permutation module and confirms that keyed modes call the table-free path
  by default while `hash` calls the table path. `tableFree` (and its deprecated
  alias `constantTime`) must be a boolean, and `options` must be an object, so a
  truthy non-boolean cannot silently select the table path. Supplying both names
  with different values is an error. Key arguments reject strings: a string is
  valid as a message or label, but not as a key, because it would silently
  become its UTF-8 bytes.
- Seeded property fuzzing: AEAD, SIV, commit and SC round-trips and single-bit
  tamper rejection, hash/XOF/KDF output lengths, and table versus table-free
  agreement over random lengths and profiles. Every case is derived from a
  fixed seed, so a failure is reproducible.
- Randomised differential check: `scripts/differential-rust.js` generates 256
  records across all four profiles and every function, then asks the Rust port
  to recompute each one. The corpus is deterministic and the run fails on any
  divergence.
- Third implementation: `analysis/python_reference.py` was written from
  `docs/03-spec-draft.md` rather than ported, and `npm run python:test` checks
  it against all 72 frozen vectors. Writing it exposed two specification
  ambiguities, a hard-coded 24-round loop and a 16-byte round-constant loop,
  which were corrected in the spec. The Python check is a cross-check of the
  prose against the vectors, not independent assurance; the same project
  produced everything and the check does not cover the design's security.
- CLI key handling: `tests/cli.test.js` round-trips through `XHA24_KEY`, a raw
  key file and a hex key file, and confirms that a positional key is rejected
  rather than parsed. API tests reject strings in every key argument.
- Mutation smoke: `npm run mutation:smoke` flips the table permutation output,
  the table-free output, or the first round constant in a preload, then runs the
  hash and AEAD KATs with both accelerators disabled and requires them to fail.
  It is three targeted faults, not a mutation score, and it does not measure
  coverage. `npm run coverage` prints Node's built-in coverage report for the
  full suite.
- Accelerator tiers: `tests/native.test.js` and `tests/wasm.test.js` check the
  disable flags (`XHA24_NO_NATIVE`, `XHA24_NO_WASM`, `XHA24_NO_ACCEL`), the
  exclusive path overrides (`XHA24_NATIVE_PATH`, `XHA24_WASM_PATH`), bypass
  when `permuteFn` is not pristine, byte parity with pure JavaScript across
  profiles and operations, fresh exact-size owned output buffers, empty
  messages, tamper rejection and (for wasm) ABI allocation/deallocation and
  failed-output wipes plus adapter scratch wipes. `tests/wipe.test.js` checks
  pure-JavaScript scratch and temporary/failed-plaintext wipes with `fill` spies
  in child processes. `tests/conformance.test.js` adds nine non-normative
  runner and specification-bundle tests (`docs/19-conformance-candidate.md`).
  The suite totals 239 tests (238 pass and 1 skipped when the N-API addon is
  unavailable).
- Parsing and zeroization: `hexToBytes` rejects trailing non-hex characters;
  non-positive and fractional round counts are rejected. Best-effort
  zeroization spans the tiers: Rust volatile wipes with a compiler fence, drop
  wipes for `Duplex`/`Sponge`/wasm `PlaneState`, sink wipe-on-failure, the
  native `OutputGuard`, zeroed wasm allocations and deallocation/failure wipes,
  wasm adapter `finally` scratch wipes, and pure-JS scratch/temp/failed-plaintext
  wipes. Tests cover these call sites, but compiler/register/allocator copies
  and JS/wasm engine internals remain outside; see `docs/17-side-channel.md`
  section 9.

### What the tests do **not** cover

- Any cryptanalytic property. Passing tests means the code is consistent, not
  that the design is secure.
- Timing side channels. Keyed public modes use a table-free path, and Rust and
  the optional JS addon dispatch to AES-NI at every width on supporting CPUs.
  Without AES-NI, Rust keyed modes fall back to the plane-resident bitsliced
  path at every supported width, and the optional WebAssembly tier has no
  AES-NI path and runs a SIMD128-vectorised plane path for whole-message
  operations. Fixed-versus-random timing harnesses cover the Rust keyed and
  direct plane paths at 32, 64 and 128 columns, the `/256-H` profile, the table
  path and tag comparison, plus 50 JavaScript public-API workloads (2 controls
  and 48 real) on the native, WebAssembly and pure tiers: controls, `permuteCT`,
  `seal`, `open`, SIV/commit/SC seal/open and `open-fail-*` at all four
  profiles, SIV/commit/SC failure screens at `/256`, malformed SC version and
  short frames at `/256` and `/1024`, and `ctEqual`
  (`docs/17-side-channel.md`). Across the six r3 runs (human and JSON per tier)
  no real workload crossed the screening threshold and positive controls were
  detected; the largest real `abs(t)` was 4.08 on pure human `seal-256h`. One
  wasm human `open-fail-1024` cell in r2 was borderline (`t = -4.76`) and did
  not reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat
  (`-1.88`). Those measurements are not a constant-time proof, other failure
  positions, arbitrary malformed inputs, validation errors and masked
  implementations are untimed, the JavaScript runs were not affinity-pinned,
  and AES-NI is assumed data-independent. Targeted x86-64 Flush+Reload tests
  of all four 64-byte S-box cache lines (`SBOX + 0`, `64`, `128`, `192`) at 32,
  64 and 128 columns observed the expected secret-indexed table-path access in
  every one-round table cell (`table-round*` `|t| = 208.569` to `355.319` across
  five runs) and no evidence on those lines for table-free one-round and full
  scalar/plane permutations (`|t| <= 3.54`); they cover one CPU and one table
  alignment, not key recovery or a full table-path cache audit. Constant-time
  execution is not guaranteed.
- Memory safety / fault attacks. The reference implementation is JavaScript.

---

## 7. Reproducing the numbers

```console
$ npm test            # 239 tests, 0 failures (238 pass and 1 skipped when the native addon is disabled)
$ npm run analyse     # influence + differential diffusion table
$ npm run connectivity  # proves the linear layer is connected
$ npm run bench       # reference throughput
$ npm run kat         # regenerate tests/kat.json
$ npm run diff        # randomised JS versus Rust differential check

$ python -m pip install ortools
$ python analysis/run_bounds.py --cols 32 --rounds 1-12 --time-limit 120
$ node analysis/verify_trail.js analysis/witness-cols32-r12.json
```

The bench is a property of the reference implementation (table S-box, byte
loops), not of the design. Treat it as a floor, not a ceiling.

---

## 8. The wider profile experiment (`/1024`)

The question was simple: does the design still work when the state doubles
again? Answer: the *round function* does, the *round count* does not.

### 8.1 What happened

Adding `cols = 128` (4096-bit state) to the parameterised code was mechanical:
`cols` already threaded through `Sponge`, `Duplex`, `siv.js` and `index.js`, and
the round constants come from a prefix stream so the first 24 constants are
unchanged. All KATs regenerated, all tests passed except one:

```
AssertionError: weak avalanche at bit 15: 248 bits
```

248 of 1024 bits changed after flipping one input bit. The avalanche test was
right and the profile was wrong: 24 rounds is not enough for a 128-column state.

### 8.2 Why

AES's ShiftRows offsets are `(0,1,2,3)`, so one round moves influence at most 3
columns sideways, and MixColumns spreads it across the 4 rows of a column. The
number of rounds needed to reach every byte therefore grows with `cols`. The
influence analysis (exact, position-only) gives:

| `cols` | state | first round with full influence | rounds used |
|---|---|---|---|
| 32 | 1024 bit | 12 | 24 |
| 64 | 2048 bit | 22 | 48 |
| 128 | 4096 bit | 44 | 96 |

At `cols = 128`, 24 rounds reaches 280 of 512 bytes, barely half. The profile
now uses 96 rounds, which reaches all 512 and passes avalanche. The shortfall at
24 rounds is a width-dependent property of a diagonal ShiftRows; the "spread the offsets
evenly" fix (offsets `(0,32,64,96)`) is not available, because it decomposes the
state into 32 independent blocks (see §1).

### 8.3 Cost

Cost per byte is `2 · rounds` round-function calls per byte of rate, so:

| Profile | rounds | relative cost per byte |
|---|---|---|
| `/256` | 24 | 1.0× |
| `/512` | 24 | 1.0× |
| `/1024` | 48 | 2.0× |

So the experiment costs exactly what the missing diffusion says it should: 2×
the work per byte for 2× the state. There is no free lunch, and no cliff either:
the family degrades gracefully rather than breaking.

### 8.4 What the experiment showed

Two things worth keeping:

1. **A parameterised design needs a parameterised round count.** "24 rounds" is
   not a constant of nature; it was tuned for a 1024-bit state. Hard-coding it
   would have silently shipped a broken `/1024`.
2. **The avalanche test earned its keep.** Diffusion analysis, the connectivity
   check and the avalanche test each caught a different real defect in this
   project (decomposing ShiftRows, block splitting, and now insufficient
   rounds). Cheap structural tests are worth more than they look.

`/1024` stays experimental and unreviewed. Nothing in the security case for
`/256` or `/512` depends on it.

---

## 9. The MILP bounds, and why the model needed a lemma

### 9.1 Validating the model

The model is small, one binary per byte per round plus one per column per
round, but "the solver said 216" is not evidence unless the model is known to
be right. The anchor: run it on the AES geometry (`cols = 4`).

| Rounds | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| MILP output | 1 | 5 | 9 | 25 |
| published AES | 1 | 5 | 9 | 25 |

Exact agreement, including the non-obvious 25 at four rounds. The match is what
makes the wider-state numbers credible.

### 9.2 Where the solver stops

Exact minima for `cols = 32` (status OPTIMAL):

| Rounds | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| Active S-boxes | 1 | 5 | 9 | 25 | 34 | 45 | 52 |

Round 8 onwards does not close in 400 s on 4 cores, and round 24 is hopeless
directly: the search space is 25 rounds × 128 bytes of binary activity with a
global objective. The native MiniSat backend does not change that: it cannot
close the tight cardinality instances in reasonable time, even though its CNF
is correct (a known 34-active 5-round trail makes it return SAT immediately).
`run_bounds.py` gives it a bounded first attempt and falls back to CP-SAT. For
the rounds that did not close, what we get is a bracketed interval rather than
a number:

| Rounds | certified lower bound | best trail found |
|---|---|---|
| 8 | 53 | 60 |
| 9 | 59 | 67 |
| 10 | 70 | 85 |
| 11 | 79 | 82 |
| 12 | 90 | 90 (exact) |
| 24 | 180 | 180 (exact) |

The 12- and 24-round values are both closed now. The partition bounds
`2 x f(6) = 90` and `4 x f(6) = 180` are proofs from below, and verified trails
attain each, so `f(12) = 90` and `f(24) = 180` exactly. The 180 trail is a
`--target 180` result and supersedes the earlier 240 trail; both exact trails sit
at 7.5 active S-boxes per round, in an 8/7 alternation.

The incumbent is **not** monotone in the round count (10 rounds gave 85, 11
rounds gave 82): a longer time limit, not a longer trail, is what improves it.
The non-monotonicity is why incumbents must never be fed forward as floors,
see §10.

The `cols = 32` minima are 25, 34, 45, 52 for 4–7 rounds, so the growth is not a
fixed multiple of the round count (increments 9, 11, 7). More columns give a
trail more room to spread before it can fold back, which is why the wider state
cannot be assumed weaker than AES.

### 9.3 The window/partition lemma

Take any `R`-round trail and cut out a window of `L` consecutive rounds. What is
left is a valid `L`-round trail on the same state (drop the rounds outside the
window; every remaining MixColumns constraint is untouched). So every window of
`L` rounds holds at least `f(L)` active S-boxes, where `f(L)` is the exact
`L`-round minimum.

Chaining windows that tile the `R` rounds gives a lower bound:

    f(R) ≥ Σ f(Lⱼ)   for any exact tiling R = L₁ + … + Lₖ

Only the *proven* small values may be used. With `f(6) = 45` exactly:

| Rounds | Bound | Tiling |
|---|---|---|
| 12 | = 90 | 2 × 6, attained |
| 24 | = 180 | 4 × 6, attained |
| 48 | ≥ 360 | 8 × 6 |

Both the 12- and 24-round bounds are attained by verified witnesses
(`analysis/witness-cols32-r12.json`, `analysis/witness-cols32-r24.json`), so
`f(12) = 90` and `f(24) = 180` exactly. The 48-round bound is the same
construction and is not known to be attained (no 48-round `cols = 32` profile is
deployed; the `/512` profile is 48 rounds at `cols = 64`).

The argument is not circular: the window values are exact minima of *smaller*
instances, computed and certified before being used. Adding them to a larger
model as redundant constraints is pure pruning: it cannot change the optimum,
only help the solver find it.

Tiling with `f(7) = 52` gives `3 × 52 + 9 = 165` and `f(5) = 34` gives
`4 × 34 + 25 = 161`, so 6-round windows are the best available tiling. The
moment any longer window closes exactly, this bound improves for free.

### 9.3a Turning a lower bound into an exact value

The lemma gives a cheap lower bound but says nothing about whether it is
attained. Two ways to attack the upper side:

- `--target N`, ask the solver for a trail of exactly `N` active S-boxes. If it
  returns one, `f(R) ≤ N`; combined with a proven `f(R) ≥ N` the value is exact.
  A target run is much cheaper than optimisation, because the objective is
  pinned. The solver still calls the result "OPTIMAL", so the JSON deliberately
  records
  `optimal: false`, `lower_bound: null`, `target_pinned: true`, otherwise a
  target-pinned trail would look like a proof that the minimum is that value.
- `--period P`, restrict to trails whose activity pattern repeats every `P`
  rounds. This only shrinks the feasible set, so anything found is a real trail.
  It is how you look for a repeating "engine" that can be concatenated.

The CP-SAT model uses equality (`sum == target`). The native C++ backend uses
`atMost(target)` instead: its `--target` is a bounded witness search, not an
equality proof, and a result becomes exact only when the witness count equals a
caller-supplied proven lower bound. The native driver does not encode
`--min-active` as a global cardinality constraint at all; it starts the search
from that proven floor. See `analysis/cpls/README.md`.

Validated on the AES geometry: a period-4 cycle costs exactly 25 (the plain
4-round minimum), and 8 rounds at period 4 gives exactly 50 = 2 × 25. So the
concatenation really does compose.

### 9.4 What the bound does not say

It bounds active S-boxes in a truncated trail, hence the weight of a single
differential or linear characteristic. It says nothing about:

- differentials (clusters of characteristics). The even-split boomerang budget
  in `docs/06-cryptanalysis.md` §7e is a first step; asymmetric splits, clusters
  and the switch are still open;
- rotational, slide or invariant-subspace attacks, which the round constants and
  the non-uniform round structure are supposed to prevent but which nobody has
  checked here;
- algebraic attacks and Gröbner-basis complexity;
- the sponge mode itself: IND-CCA and INT-CTXT still need reductions.

The status is: **the permutation has a measured trail bound; the construction
has no security proof.**

### 9.5 The bound does not need to be recomputed per width

The obvious next step after §9.3 is to run the same sweep at `cols = 64` and
`cols = 128` so that the `/512` and `/1024` claims are backed by their own
geometry. That sweep was started and abandoned, and the reason is worth
recording.

At `cols = 64`, rounds 1–3 close as fast as at `cols = 32` and give the same
values (1, 5, 9). Round 4 did not close in 20 minutes, against **0.47 s** at
`cols = 32`. The model is only twice as large; the difficulty is symmetry, with
more columns there are many more ways to place a sparse pattern, and the single
"column 0 is active" break no longer prunes enough. So a local bound is a
compute problem with no guarantee of finishing, not a modelling problem.

It is also unnecessary, because a trail can be folded down:

> **Column reduction.** Let `d | cols`, `d ≥ 4`. Map byte `i = row·cols + col` of
> a `cols`-wide trail to `row·d + (col mod d)`. The image is a valid `d`-wide
> trail with no more active S-boxes.

The only position-dependent part of the round function is ShiftRows,
`c ↦ (c + offset) mod cols`; reducing modulo `d` commutes with it because
`offset < d` and `d | cols`. MixColumns is per column, and merging columns can
only add activity: a merged active column contains some active constituent
column of weight ≥ 5, and its entries still fit under the merged dummy. So

    f_d(R) ≤ f_cols(R)   for every d | cols, d ≥ 4

and since `4 | 32, 64, 128`, the `cols = 4` values bound every profile.

`analysis/reduce_width.js` checks this on real output rather than trusting the
paragraph. Both verified witnesses fold cleanly:

| witness | at `cols` | after reduction to `cols = 4` |
|---|---|---|
| 12-round, 90 active | 32 | 90 active, all constraints hold |
| 24-round, 180 active | 32 | 180 active, all constraints hold |

The second row bounds the AES-width problem: `f_4(24) ≤ 180`, so the
`cols = 4` instance is at most 180 and the width-independent floor is 150. Here
the reduction happens to lose nothing (180 → 180, and 90 → 90 at 12 rounds),
which is the direction the lemma allows, never the reverse.

Two consequences follow:

The width-independent claims are weaker. The `cols = 32` numbers (exact 180 at
24 rounds) are the tightest available, but they are statements about one width.
The width-independent floor from `f_4(4) = 25` is 150 at 24 rounds and 300 at
48 rounds. The floor is still 900 / 1800 bits of differential trail weight,
still above the 512- and 1024-bit targets.

The direction matters. It is `f_4 ≤ f_32`, not the reverse. Quoting the
`cols = 32` bound for `/512` would have been the easy mistake, and it is the
same class of error as §10: a number that is convenient and therefore goes
unexamined. Here the data refutes the convenient direction immediately
(`f_32(5) = 34 > f_4(5) = 26`), which is how the issue was caught.

---

## 10. Two bugs in the floor merge

The failure mode is subtle because the result looked better than the true bound.

### What happened

`run_bounds.py` runs instances in increasing round count and passes the best
result so far to the next instance as a lower-bound floor (monotonicity:
`f(R) ≥ f(R−1)`). The code was:

```python
prev = max(prev, res["active_sboxes"])     # wrong
```

`active_sboxes` is the *incumbent*, the best solution found. For a run that
terminated OPTIMAL, incumbent = optimum and this is fine. For a run that hit
the time limit, the incumbent is an **upper** bound. Feeding it back as a floor
adds the constraint `sum ≥ incumbent` to the next instance.

The chain went like this:

| rounds | status | incumbent | what the floor for the next round became |
|---|---|---|---|
| 11 | FEASIBLE (timeout) | 108 | **108** ← upper bound used as a floor |
| 12 | constrained `sum ≥ 108` | 108 | "OPTIMAL 108" |

So the 12-round "proof" of 108 was a proof that the minimum is 108 *given that
it is at least 108*. Then the window lemma chained two of those into
`f(24) ≥ 216`, and that number went into the spec draft, this document, and the
README's claims table.

A plain, unconstrained 12-round run later returned a valid trail with **95**
active S-boxes, below the "proven" 108. The 95-active trail exposed it.

### The fix

Only proven lower bounds may be reused:

```python
def proven_lower(res):
    if res.get("optimal") and res.get("active_sboxes") is not None:
        return res["active_sboxes"]          # exact
    return res.get("lower_bound") or 0       # solver's certified bound
```

`BestObjectiveBound()` is a genuine lower bound even on timeout, so a timed-out
run still contributes, just not with its incumbent.

### The rule

Three things, in order of how much they'd have cost if missed:

1. **A bound that is convenient deserves more scrutiny than one that is
   inconvenient.** 216 was exactly the number the `/512` argument wanted.
2. **Upper and lower bounds look identical when you store them in the same
   field.** The variable was called `active_sboxes` and was used both ways.
   Naming it `incumbent` vs `proven_lower` would have made the bug visible.
3. **Independent verification caught nothing here, because the witness was
   valid.** The 240-round trail really was a valid 240 trail; `verify_trail.js`
   passed it. The error was in the *lower* bound, and a witness checker cannot
   see a lower bound. Structural checks and numeric checks cover different
   failure modes; you need both.

Everything downstream of the bad floor was re-derived. The `bounds-cols32.json`
in the repo has the corrected values, and `run_bounds.py` now only ever feeds
certified bounds forward.

### A second bug in the same file, pointing the other way

Reviewing the fix turned up a latent one in the same two lines. The floor was
computed once, before the round loop, as the maximum over *all* cached results:

```python
for r in results:
    prev = max(prev, proven_lower(r))        # wrong: ignores direction
```

Monotonicity is one-directional: `f(R) ≥ f(L)` for `L < R`. It says nothing
about smaller instances. With `f(24) = 180` cached, a later
`--rounds 1-7` invocation would have asked the 1-round instance for at least 180
active S-boxes, infeasible, and the solver would have reported it as such
rather than as the mistake it was. It only stayed invisible because sweeps
were always run ascending from a fresh file.

Both rules are now one function, and it is tested directly rather than by
running a solver:

```python
def floor_for(results, table, rounds):
    prev = max([0] + [proven_lower(r) for r in results if r["rounds"] < rounds])
    return max(prev, best_partition_bound(table, rounds))
```

```console
$ python analysis/test_run_bounds.py
26 tests, OK
```

The tests turn the two post-mortems into assertions: an incumbent must
never be a floor, and a larger round count must never constrain a smaller one.
They also pin the backend merge and the native-binary result semantics.

---

## 11. A second implementation, and what it caught

`rust/` is a port of the permutation and sponge, written to answer two questions:
does the spec survive being read by someone who is not the person who wrote the
JavaScript, and what does the design actually cost when the interpreter is not
the bottleneck?

### 11.1 The KAT file was under-specified

The port failed on exactly one of eighteen vectors:

```
MISMATCH line 5: permute 128 48 ...
```

`tests/kat.json` stored `{cols, input, output}` for the raw permutation. It did
not store `rounds`. The JavaScript generator had always called
`permute(input, cols)`, default 24 rounds, including for `cols = 128`, while
the `/1024` profile uses a longer schedule (48 when the bug was found, 96 now).
So the frozen vector described a permutation that no profile uses, and no
independent implementation could have guessed the round count.

`rounds` is now a field of every permutation vector, and `kat.test.js` asserts
on it. The Rust and JavaScript implementations now agree on all 48 vectors,
including the 96-round one, the 48-round high-margin one and the AEAD, SIV and
commit vectors added later.

The same failure mode appears in §1 and §8, in a different disguise: the spec
was incomplete in one place, and each language filled the gap differently. A
single implementation cannot notice that.

### 11.2 The cost, measured

The latest recorded runs are `analysis/bench-rust-r4.json`,
`analysis/bench-js-native-r1.json`, `analysis/bench-js-wasm-r4.json` and
`analysis/bench-js-pure-r2.json` (2026-12-22; wasm r4 2026-12-20; the earlier
pure run `analysis/bench-js-pure-r1.json` is retained). Pure JavaScript, with
both accelerators disabled, is the reference; the optional WebAssembly tier
runs the same Rust core on its SIMD128 plane-resident software path; Rust and
the optional JS addon both dispatch to AES-NI at every profile width when the
CPU has `aes`, `sse4.1` and `avx`:

| Profile | Pure JS hash | JS+native hash | JS+wasm hash | Rust hash | Pure JS seal | JS+native seal | JS+wasm seal | Rust seal |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `/256` | 8.70 | 485.9 | 51.79 | 498.5 | 6.12 | 420.8 | 46.92 | 433.0 |
| `/512` | 5.03 | 216.6 | 30.71 | 176.5 | 3.47 | 159.7 | 29.20 | 171.5 |
| `/1024` | 2.79 | 59.9 | 15.69 | 60.0 | 1.82 | 52.3 | 15.10 | 57.7 |
| `/256-H` | 5.07 | 179.2 | 27.26 | 224.4 | 2.82 | 174.2 | 25.95 | 210.0 |

All values are MiB/s. Pure-JS and JS+wasm rows use 64 KiB messages and medians.
Pure-JS values are the 2026-12-22 r2 medians (0.5 s samples); the earlier r1 run
(0.25 s samples) recorded 10.4/6.03/3.07/4.33 hash and 5.84/3.15/1.29/1.88 seal
under different shared-host load, and the unchanged hash table-path control
fell from 10.4 to 8.70 while keyed modes rose about 5% to 57%. The earlier
SIMD128 wasm runs `analysis/bench-js-wasm-r3.json` and
`analysis/bench-js-wasm-r2.json` record the pre-layout iteration, and the
pre-SIMD128 baseline `analysis/bench-js-wasm-r1.json` recorded
15.87/7.42/4.36/9.81 hash and 15.81/7.48/4.34/9.70 seal. JS+native rows are
1 MiB-message medians; Rust hash rows use 1 MiB and keyed rows 64 KiB (best of
5). The profile scaling shows in both implementations:
`/512` and `/1024` double and quadruple the state and round count, and run at
roughly one third and one twelfth of `/256` in Rust. `/256-H` is the `/256`
state at 48 rounds and runs at about 0.45x the `/256` hash rate.

The `/256` row is mostly hardware: on x86-64 with AES-NI, one XHA round is an
`AESENC` with a constant byte pre-shuffle, so the `/256` permutation runs 24 AES
rounds per 128-byte state. The wider profiles use the same construction over 16
and 32 AES blocks with 48 and 96 rounds (`docs/09` §1.5). The scalar table
permutation is still about 52 / 30 / 12 MiB/s of state for the three widths.

Keyed modes default to a table-free permutation at every width. Without AES-NI,
Rust keyed modes fall back to the plane-resident bitsliced path at every
supported width (32, 64 and 128 columns) rather than the scalar path; the
`/256` plane fallback measured about 33.8 MiB/s keyed and 16.5 MiB/s seal in the
2026-12-15 run. The optional portable WebAssembly tier (`wasm/`) has no AES-NI
path and runs that plane path, vectorised with SIMD128 and keeping
`PlaneState` across blocks, for whole-message operations, including hash and
XOF. Its 64 KiB medians are now about 5.4x to 9.2x faster than pure JavaScript
and about 3.4x to 9.4x slower than the native addon (about 1.2x to 1.7x its own
SIMD128 r2 run and 2.6x to 4.1x the pre-SIMD128 r1 baseline), still far below
400 MiB/s.
The row and row-pair layouts for `/1024` and `/512` improve those changed
paths by about 1.01x to 1.14x over r3. The tier depends on portable SIMD128
only; with no AES round instruction and V8's 16 x64 vector registers against a
32-vector `/1024` state and a 16-vector `/512` state plus S-box temporaries,
closing the gap to AES-NI would need AES instructions or nonportable host
imports. The scalar
table-free path remains only for unsupported widths. In pure JavaScript the
table-free path costs roughly twice the table path (about 4.96 versus 9.26 MiB/s
for a 64 KiB seal); earlier 7x and 20x figures predate the optimised table-free
JavaScript path. The optional N-API addon (`native/`) wraps the same Rust core
for the JavaScript API, loads unless disabled or incompatible, falls back to
WebAssembly when present, and otherwise falls back to pure JavaScript. The
optimisation changes speed only: no output byte, profile or round count moved.

The `/256` numbers in the dedicated artifacts are single-machine times from a
15 W CPU that throttles under sustained AES load; `analysis/README.md` records
the protocol. An earlier revision reported 0.156 / 0.076 / 0.039 MiB/s for the
Rust seal because the table-free S-box was not inlined in the benchmark build.
Forcing the inline and then adding the plane, AES-NI and all-width paths moved
the numbers without changing output bytes; the KATs, differential checks and
unit tests still pass.

Three caveats apply.

The speedup is hardware-dependent, not general. Pure JavaScript cannot reach
400 MiB/s for this permutation, and the native addon is a platform-specific
binary that requires AES-NI, so a host without the addon or the CPU features
uses the portable WebAssembly tier or pure JavaScript, both far below
400 MiB/s. Even with the addon, `/512`, `/1024`, `/256-H` and SIV stay below
400 MiB/s on this machine. The WebAssembly tier is about 3.4x to 9.4x slower
than the addon.

Neither path is constant-time. Keyed modes in both implementations default to
the table-free path, and on AES-NI CPUs they dispatch to AES-NI; without AES-NI
Rust uses the plane-resident path at every supported width, while the
WebAssembly tier has no AES-NI path and uses that SIMD128 plane path for
whole-message operations. Hash and XOF use the same AES-NI path in Rust and
the addon, and the table-free plane path in the WebAssembly tier. That removes
secret-indexed table loads from the source, but there is no masked arithmetic,
no proof and only a narrow one-line cache screen. Fixed-versus-random timing
measurements cover the Rust keyed and direct plane paths at 32, 64 and 128
columns, the `/256-H` profile, the table path and tag comparison, and 50
JavaScript public-API workloads (2 controls and 48 real) on the native,
WebAssembly and pure tiers (controls, `permuteCT`, `seal`, `open`,
SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC
failure screens at `/256`, malformed SC version and short frames at `/256`
and `/1024`, and `ctEqual`; `docs/17-side-channel.md`); other failure
positions, arbitrary malformed inputs and validation errors are untimed, the
JavaScript runs were not affinity-pinned, and AES-NI is assumed
data-independent rather than proven so. Targeted x86-64 Flush+Reload tests of
all four 64-byte S-box cache lines at 32, 64 and 128 columns observed the
expected table-path line access in every one-round table cell (`table-round*`
`|t| = 208.569` to `355.319` across five runs) and no evidence on those lines
for table-free one-round and full scalar/plane permutations (`|t| <= 3.54`);
they cover one CPU and one table alignment, and are not key recovery or a full
table-path cache audit. Built-in paths wipe selected secret buffers, failed-open outputs
and the used WebAssembly linear-memory scratch region, but these are
best-effort source-level wipes, not exhaustive erasure; see
`docs/17-side-channel.md` section 9.

The table path is still selectable. `{ tableFree: false }` restores it
for benchmarking or for a caller who accepts the cache-timing risk. It is not
a safe default and the documentation does not present it as one.

### 11.3 What a faster implementation does and does not mean

It does **not** strengthen any security claim: the security argument is about
the permutation's structure, not about how fast anyone can evaluate it. It does
make the cost model a measurement, "constant cost per byte, 2x for the 4096-bit
instance", rather than an extrapolation from a slow interpreter.

## 12. Cryptanalysis, round 1

`analysis/cryptanalysis.js` re-implements the permutation independently and
attacks it: symmetry, periodic invariant subspaces, the 256-text integral
property, a two-byte higher-order integral, concrete single-byte differentials,
the constant schedule, rotational-XOR characteristics, algebraic degree on a
restricted subspace, and a clustering budget. `docs/06-cryptanalysis.md` has the
results and the positive controls.

Four results changed the picture:

1. **The constants are essential.** Without them, every p-periodic subspace
   is invariant, so `XHA-24/256` would be a 16-byte (128-bit) permutation
   wearing a 1024-bit costume. With them, no tested symmetry survives and one
   round is enough to leave the periodic subspace.
2. **The integral frontier advances about 3 columns per round, independent of
   width.** The one-byte scan's all-values counter reaches zero at 12, 23 and 44
   rounds, matching the frontier model `4 + (cols - 8)/3` (12, 22.67, 44) within
   one round. The width profiles use `rounds = 3*cols/4` (24, 48, 96), which
   gives one-byte margins of 12.0, 25.33 and 52.0 rounds, or 2.00x, 2.12x and
   2.18x the model death. The balanced counter's first zero at `cols = 128` is
   round 50; after round 44 it is a chance statistic, not a second death.
   `/512` and `/1024` were raised from 24 and 48 rounds for this reason.
   `/256-H` keeps the `/256` state and doubles the rounds to 48, which is 4.00x
   the 12-round one-byte frontier.
3. **Higher-order integrals move the frontier at the narrowest width.** The
   two-byte scan keeps 4 or 5 balanced bytes at round 12 and loses them at
   round 13. The bounded three-byte scan keeps 9 at round 12 and 1 at round 13,
   then loses them at round 14. Against that 14-round frontier `/256` has 10
   rounds (1.71x) and `/256-H` has 34 (3.43x), so the 2x rule is not met at
   `/256` against the strongest integral tested. The one-byte frontier is not
   the strongest distinguisher. Wider widths and four or more varying bytes
   were not scanned.
4. **The new scans found no fixed-delta RX characteristic and no low-degree
   restriction in the tested samples.** Across 66 rotation/delta candidates at
   each width, no fixed input delta produced a constant output difference; the
   column-rotation constant defect differs at every round. A 10-bit input
   subspace reaches algebraic degree 10 by round 4 at `cols = 32`, round 5 at 64
   and round 9 at 128, with every sampled bit at degree 9 or 10 at the profile
   round. The scans are negative results, not proofs; sections 4b, 7b and 7c of
   `docs/06` state the limits.

The differential bounds are unaffected: constants cancel in differences, and
the exhaustive single-byte pairs never beat the MILP model. A witness certifies
support weight, not a realisable differential -- the DDT gives the matching
2^(-6 * active) bound (2^-312 / 2^-540 / 2^-1080 for the 52/90/180 trails).

---

## 13. Side-channel exposure: a table-free path

The table path indexes a 256-byte S-box with secret data. That secret-indexed
lookup is the main implementation-level leak in the reference: cache timing can,
in principle, recover S-box indices. Targeted Flush+Reload tests in
`docs/17-side-channel.md` sections 4.7 and 4.8 observe the expected
secret-indexed cache-line access in one table round per width on the four S-box
cache lines at 32, 64 and 128 columns on one CPU, while table-free one-round
and full scalar/plane permutations do not touch those tested lines; they are
not key recovery or a full table-path cache audit. Two changes reduce the table
exposure without changing the permutation.

First, `xtime`, `gmul` and the forward `MixColumns` are branchless. The previous
forward `MixColumns` branched on the high bit of each secret byte.

Second, `sboxCT`, `invSboxCT`, `permuteCT` and `invertCT` in JavaScript, and
`sbox_ct`, `inv_sbox_ct`, `permute_ct` and `invert_ct` in Rust, compute the
S-box by inversion in GF(2^8) as `a^254` followed by the affine map. No table
lookup is indexed by secret data and no branch depends on a secret byte.

The table-free path is checked exhaustively against the table for all 256 inputs
and byte-for-byte against the table permutation at 32, 64 and 128 columns. Every
keyed public mode uses it by default; the table path is selected explicitly with
`{ tableFree: false }` and remains the default for `hash` and `xof`, whose input
is public. Measured in pure JavaScript, the table-free path is roughly twice the
table path on 64 KiB inputs (about 4.96 versus 9.26 MiB/s for a `/256` seal);
older documentation quoted 7x and 20x before the optimised table-free path. In
Rust every profile width dispatches to AES-NI when the CPU has `aes`, `sse4.1`
and `avx`. Without those features keyed modes fall back to the plane-resident
bitsliced path for 32, 64 and 128 columns, keeping the state in bitplanes across
all rounds; the scalar table-free path remains only for unsupported widths. The
`/256` plane fallback measured about 33.8 MiB/s keyed and 16.5 MiB/s seal in the
2026-12-15 run. The optional portable WebAssembly tier (`wasm/`) has no AES-NI
path and runs the SIMD128 plane-resident path for whole-message operations,
including hash and XOF. Its 64 KiB medians are about 5.4x to 9.2x faster than
pure JavaScript and about 3.4x to 9.4x slower than the native addon, still far
below 400 MiB/s (about 1.2x to 1.7x its own SIMD128 r2 run and 2.6x to 4.1x its
pre-SIMD128 r1 baseline). The optional
native addon gives the JavaScript API the same AES-NI dispatch, falls back to
WebAssembly when present, and otherwise falls back to pure JavaScript. The
WebAssembly adapter wipes the used linear-memory scratch region in a `finally`
block on success, failure and thrown errors, the module zeroes allocations and
wipes before deallocation, and failed opens wipe output; these are best-effort
source-level wipes, not exhaustive erasure (see `wasm/README.md` and
`docs/17-side-channel.md` section 9). (An earlier
revision reported 100 to 150 times in Rust; the table-free S-box was not inlined
in that build, so the benchmark measured scalar code. Forcing the inline lets
the compiler vectorise the byte-wise arithmetic. Output bytes are unchanged.)

It is also not a constant-time guarantee. The JavaScript engine, the JIT, the
WebAssembly engine and the host CPU are outside the implementation's control,
and the AES-NI path assumes the AES unit is data-independent. What the
table-free paths provide is a path with no secret-indexed memory access and no
secret-dependent branch in the permutation. Rust fixed-versus-random timing
harnesses at 20,000 samples cover the keyed and direct plane paths at 32, 64 and
128 columns, the `/256-H` profile, the table path and tag comparison, and a
separate JavaScript harness covers 50 public-API workloads (2 controls and 48
real) on the native, WebAssembly and pure tiers: controls, `permuteCT`, `seal`,
`open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles,
SIV/commit/SC failure screens at `/256`, malformed SC version and short frames
at `/256` and `/1024`, and `ctEqual`. Both detected their synthetic-leak
positive controls and all real workloads in all six r3 runs reported no
class-dependent timing on the test machine (largest real `abs(t) = 4.08`,
below the 4.5 screening threshold); the earlier r2 wasm human `open-fail-1024`
cell (`t = -4.76`) was borderline and did not reproduce in the JSON run (`1.25`)
or a targeted 60,000-sample repeat (`-1.88`). They are not a cache-timing test;
separate targeted Flush+Reload tests cover the four S-box cache lines as noted
above.
Other failure positions, arbitrary malformed inputs, validation errors and
masked implementations are untimed, the JavaScript runs were not
affinity-pinned, the WebAssembly measurement includes the engine and JIT
without guaranteeing their constant-time behaviour, and other CPUs and engines
remain untested. See [`17-side-channel.md`](17-side-channel.md).

The high-level modes select the table-free path with `{ tableFree: true }`,
which is the default for keyed modes. The old `constantTime` spelling is a
deprecated alias and produces the same bytes. `hash`, `xof`, `mac`, `kdf`, `seal`,
`open`, `sivSeal`, `sivOpen`, `commitSeal`, `commitOpen`, `scSeal` and `scOpen`
all take the option and produce the same bytes either way; the tests check that
each pair of paths cross-opens the other's output at the `/256` profile.

The option changes implementation cost, not the construction. It also does not
turn `SC` into a different frame or weaken the round-count rule: every public
mode rejects a `rounds` option that differs from the profile, and an exact match
is a no-op.

Best-effort zeroization and scratch cleanup are separate from the permutation
choice. `Duplex` and `Sponge` expose `destroy()`, and the one-shot sponge and
AEAD paths call it after use; SIV wipes the derived key halves. Pure-JavaScript
permutation scratch (`ROW_SCRATCH`, `WORD_SCRATCH_A`/`B`, `PLANE_SCRATCH`/`B`)
is wiped in `finally` blocks, and padded inputs, keyed concatenations,
commitment inputs, expected tags/commitments, temporary outputs and failed-open
plaintexts are wiped without touching caller-owned inputs. Rust uses
volatile-store wipes with a compiler fence (`rust/src/wipe.rs`); `Duplex`,
`Sponge` and the wasm `PlaneState` wipe on drop, mode internals wipe expected
tags, derived keys, temporary buffers and failed plaintexts, and
`ByteSink::wipe_written` wipes built-in sink outputs on failure (the default
no-op keeps custom sinks source-compatible; custom sinks holding unauthenticated
plaintext must discard or wipe it). The native addon's `OutputGuard` wipes the
entire freshly allocated ArrayBuffer backing store on authentication failure,
length panic or typed-array creation error. The wasm ABI zeroes `xha24_alloc`,
wipes in `xha24_dealloc`, and wipes the whole output slice on failed calls; the
JS adapter wipes the used scratch region in `finally` on success, failure, throw
and before reallocation. Tests in `tests/wipe.test.js`, `tests/wasm.test.js`,
the Rust unit tests and native guard tests observe these call sites. The cleanup
is best-effort, not an exhaustive-erasure guarantee: compiler temporaries,
registers, allocator metadata/copies, JavaScript/WebAssembly engine internals,
caller-owned inputs and successful outputs handed to callers remain outside it.
See `docs/17-side-channel.md` section 9.
