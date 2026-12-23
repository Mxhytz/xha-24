# XHA-24: Design plan

> Companion to `01-research.md` and `03-spec-draft.md`.
> Each step ends with an exit gate. A failed gate means redesign, not deferral.

---

## Status (v0.2, updated after the MILP trail search and the `/1024` experiment)

| Step | State | Note |
|---|---|---|
| 1. Contract freeze | Partial | Claims table exists in `03-spec-draft.md` §4. Commitment is defined in §3.8 and argued in `07-mode-security.md` §7. |
| 2. Permutation core | Partial | MILP model built and validated against AES (1/5/9/25); exact minima for 1-7 rounds on `cols=32`; exact 12- and 24-round values `f(12) = 90` and `f(24) = 180` (partition bound plus verified witnesses, 7.5 active S-boxes per round); floored at 150 active S-boxes *at any width* by the column-reduction lemma. Spot checks added: no fixed-delta rotational-XOR characteristic in 66 candidates, algebraic degree 10 by round 4/5/9 on a 10-bit restriction, a two-byte integral that moves the `cols = 32` frontier from 12 to 13 rounds, and a bounded three-byte integral that moves it to 14. Still missing: boomerang/rectangle, probabilistic RX, full algebraic degree, four-byte and wider-width higher-order integrals, and clustering analysis. |
| 3. Mode layer | Partial | Duplex, SIV, committing AEAD and padding are implemented. IND-CPA / INT-CTXT / IND-CCA, SIV MRAE and CMT-1/CMT-4 have a reduction sketch in `07-mode-security.md`, conditional on an ideal `π`. |
| 4. Reference impl. | Done early | `src/` + 239 tests + frozen KATs, four profiles. A second implementation in Rust (`rust/`) cross-checks the same KATs and a randomised 256-record differential corpus. Built before Step 2's gate on purpose: it is a design oracle and an attack surface, not evidence of security. |
| 5. Adversarial evaluation | Started | Mode-level attacks in `08-adversarial.md`; measured comparison against AES, SHA-2, SHA-3 and ChaCha20 in `09-comparison.md`. Partitioning oracle, multi-user, length extension and external review remain open. |

Building Step 4 early does **not** satisfy its gate, and it does not satisfy
Step 2's gate either. The gates are unchanged. What the implementation bought
us is a concrete object to attack and two design bugs caught before they
shipped (`05-implementation-notes.md` §1: the draft's ShiftRows decomposed the
state into eight independent 128-bit permutations; §8: a fixed 24 rounds is not
enough for a 4096-bit state).

---

## Why these five steps

Most homebrew ciphers fail in one of four places, in roughly this order of frequency:

1. **The claim was never defined** → you cannot tell if you succeeded.
2. **The permutation is weak** → high-probability trails, invariant subspaces, rotational symmetry.
3. **The mode leaks** → domain confusion, nonce handling, tag truncation, missing commitment.
4. **The implementation leaks** → cache timing, branch on secret, key material in registers.
5. **Nobody attacked it** → the design stays unfalsified.

The five steps map onto those failure points, and each step ends with a **gate** that can
fail. A failed gate is a finding, not a setback.

```
Step 1  Contract freeze        ──▶ gate: claims are testable & falsifiable
   │
Step 2  Permutation core       ──▶ gate: 24-round trail bound ≥ 2^256
   │
Step 3  Mode layer             ──▶ gate: proofs + attack-game walkthroughs pass
   │
Step 4  Reference impl.        ──▶ gate: KATs, constant-time, 3 platforms agree
   │
Step 5  Adversarial evaluation ──▶ gate: published, external review, no break
```

---

## Step 1: Freeze the contract

**Goal:** turn "better than AES-GCM" into a table of numbers an adversary can be measured against.

### 1.1 Define the security claims (the "claim sheet")

Every primitive gets an explicit claim in the style of Keccak/Ascon:

| Function | Claim |
|---|---|
| `XHA-24-H` (hash) | Collision 2^(n/2), preimage 2^n, where n is the digest: 2¹²⁸/2²⁵⁶/2⁵¹² collision and 2²⁵⁶/2⁵¹²/2¹⁰²⁴ preimage for `/256`/`/512`/`/1024`; indifferentiable from RO up to ~2^(c/2) permutation calls |
| `XHA-24-X` (XOF) | As above, arbitrary output |
| `XHA-24-M` (MAC/PRF) | PRF advantage ≤ 2⁻²⁵⁶ · q |
| `XHA-24-A` (AEAD) | 256-bit confidentiality & integrity in the nonce-respecting model, up to 2⁶⁴ blocks/query, 2¹²⁸ queries |
| `XHA-24-S` (SIV) | As `-A`, **plus** nonce-misuse resistance (only message equality leaks) |
| `XHA-24-C` (committing) | CMT-1/CMT-4 with 2²⁵⁶ (`/256`), 2⁵¹² (`/512`), 2¹⁰²⁴ (`/1024`) work factor |
| `XHA-24-SC` (combined) | MRAE and CMT-1/CMT-4 together in one framed call; the `S` and `C` bounds apply unchanged |
| Key sizes | 256, 512 and 1024-bit keys (128, 256 and 512-bit against Grover) |

**Non-claims (equally important):** not a password hash; not side-channel-hardened without masking;
not a KEM; not faster than AES-NI; not proven secure, *claimed* secure with evidence.

### 1.2 Fix the parameter sets

The implemented profiles are the source of truth in `src/index.js` and
`docs/03-spec-draft.md` §1. The plan keeps the same table so a later change can
be judged against it.

| Profile | State | Rate `r` | Capacity `c` | Rounds | Security | Use |
|---|---|---|---|---|---|---|
| `XHA-24/256` | 1024 | 512 | 512 | 24 | 256-bit | default, long-lived data |
| `XHA-24/256-H` | 1024 | 512 | 512 | 48 | 256-bit | high-margin at the narrow width |
| `XHA-24/512` | 2048 | 1024 | 1024 | 48 | 512-bit | high security, lower throughput |
| `XHA-24/1024` | 4096 | 2048 | 2048 | 96 | 1024-bit | experimental; not recommended |

Nonce and key lengths follow the profile: 32, 32, 64 and 128 bytes. The tag is
one key length in every profile. `/1024` is an experiment, not a deployment
target. The high-margin profile doubles the round count at the `/256` width; it
does not raise the generic security ceiling of `c/2`.

### 1.3 Write the threat model

- Adversary: classical PPT + bounded quantum (Grover only, no Shor on symmetric).
- Nonce-respecting **and** nonce-misusing adversaries (two separate games).
- Multi-user setting (many keys), because that is where real bounds differ.
- Side-channel: timing + cache (constant-time target); power/EM explicitly out of scope v1.
- Fault injection: out of scope v1, noted as future work.

### 1.4 Set the design invariants

These are checked at every later gate:

- `c ≥ 512` for the 256-bit profile.
- Tag length ≥ 256 bits for commitment claims.
- No secret-dependent memory addressing, ever.
- Domain separation byte per function; no two functions share a padding suffix.
- Permutation has **no** key schedule.
- Every published bound is either *proved* or *measured*, labelled as such.

### Gate 1
- [ ] Claim sheet exists, every claim is a number.
- [ ] Parameter table frozen.
- [ ] Threat model names the games (IND-CPA, IND-CCA, INT-CTXT, MRAE, CMT-1/4).
- [ ] Non-claims written down.
- [ ] A red-team reviewer can read the sheet and say "here is how I would falsify claim #3."

---

## Step 2: Design and break the permutation core

**Goal:** a 1024-bit, 24-round permutation `π` with *provable* differential/linear lower bounds
that survive to 24 rounds, and no structural distinguisher at 12.

This is where the research finding bites: **χ is impossible on 1024 bits** (invertible only on
odd circles; 1024 is even, not divisible by 3 or 5). So the core is an **SPN**, not Keccak-like.

### 2.1 Two candidate geometries (decision gate inside Step 2)

**Candidate A: 4×32 byte matrix (implemented)**
- State: 128 bytes as 4 rows × 32 columns.
- Round: `AddRoundConstant` → `SubBytes` (8-bit S-box) → `ShiftRows` (σ = 0,1,2,3)
  → `MixColumns` (4×4 MDS over GF(2⁸), branch 5).
- 24 rounds.
- **Correction (v0.1.0):** the original σ = 0,8,16,24 decomposes the state into
  8 independent 128-bit permutations, because every offset is a multiple of 8.
  `npm run connectivity` measures the reach as 16/128 bytes forever. σ = 0,1,2,3
  is connected (reach 128/128). See `05-implementation-notes.md` §1.
- Trail argument: 2 rounds ≥ 5 active S-boxes; 4 rounds ≥ 25; 24 rounds ≥ 150 active S-boxes
  → ≥ 900 bits of trail weight. Margin is enormous **if** the 4-round bound holds for
  32 columns, that is exactly what the MILP search must check.
- Pros: textbook wide-trail, easy to prove, easy to bitslice, AES-adjacent so analysis transfers.
- Cons: ShiftRows with only 4 rows diffuses 3 columns per round; full influence only at
  round 12 (cols=32) / round 22 (cols=64).

**Candidate B: 8×16 byte matrix**
- Same round shape but 8 rows × 16 columns, 8×8 MDS (branch 9), σ = 0,2,…,14.
- Trail argument: 2 rounds ≥ 9; 4 rounds ≥ 81 → ≥ 486 bits over 4 rounds.
- Pros: better per-round diffusion, faster convergence, nicer shift pattern.
- Cons: 8×8 MDS costs more; more complex to prove branch number.

**Candidate C: ARX fallback** (only if A and B both fail)
- 16×64-bit words, ChaCha-style quarter-round over a 4×4 grid, 24 rounds.
- Pros: trivially constant-time, fast, no S-box.
- Cons: no provable wide-trail bound; we would have to claim empirical bounds only, which
  weakens the entire value proposition. Held in reserve, not the plan of record.

### 2.2 Fix the S-box

Requirements: 8-bit permutation, differential uniformity δ = 4, linearity λ = 32 (i.e. 6 bits
of trail weight per active S-box), algebraic degree 7, bitsliceable circuit ≤ ~150 gates,
no fixed points / no obvious structural weakness.

Options: AES S-box (known-good, δ=4, λ=32, Boyar–Peralta circuit 113 gates), or a new S-box
optimised for gate count. **Default: reuse the AES S-box**. It is the most analysed 8-bit
S-box on earth, and reusing it means all existing S-box cryptanalysis applies directly.

### 2.3 Round constants

Generated by a published, verifiable rule (LFSR or a documented constant stream), *not* by
hashing the design. Requirements: no symmetry, no slide, no fixed point, distinct per round.
Document the generator so anyone can regenerate the table.

### 2.4 The cryptanalysis battery

Run, and record results for **every** round count 1…24:

| Attack | Tool / method | Pass criterion |
|---|---|---|
| Differential trails | MILP / SAT / exhaustive up to weight W | min weight at 24 rounds ≥ 256; at 12 rounds ≥ 128 |
| Linear trails | same | same |
| Differential clustering | trail enumeration + clustering estimate | clustering does not reduce effective weight below 256 |
| Truncated / impossible differentials | MILP | no useful truncated distinguisher past 8 rounds |
| Integral / division property | bit-based division property (MILP) | no integral distinguisher within 8 rounds of the profile round. Current: one-byte death 12/23/44, two-byte 13 at `cols = 32`; the bit-based model is still open |
| Algebraic degree | symbolic / cube testing | degree saturates by round 5; no cube attack |
| Invariant subspaces | linear algebra over the round function | none (this killed several AES candidates) |
| Rotational / rotational-XOR | symmetry check | rotation constants break all symmetries |
| Slide attacks | constant schedule check | distinct constants ⇒ no slide |
| Boomerang / rectangle | trail search plus budget | even-split single-trail budget in `docs/06` §7e; asymmetric splits and clusters open |
| Related-key | N/A (no key schedule), but verify key injection is not weak | state the advantage explicitly |
| Zero-sum / higher-order | division property | a two-byte `2^16` integral dies at 13 rounds and a bounded three-byte `2^24` integral dies at 14 at `cols = 32`; four-byte and wider-width scans are open |
| Algebraic attacks (Gröbner) | degree + system size estimate | system far too large |

### 2.5 Diffusion and avalanche measurement

Empirically confirm the theory: full diffusion (every output bit depends on every input bit)
within 3–4 rounds; avalanche ~50% by round 4; bit independence.

### Gate 2
- [ ] One geometry chosen, the other documented as rejected with reasons.
- [ ] S-box and constants frozen and published.
- [ ] **24-round differential trail lower bound ≥ 2⁻²⁵⁶** (ideally ≥ 2⁻⁵⁰⁰).
- [ ] **24-round linear trail lower bound ≥ 2⁻²⁵⁶.**
- [ ] 12-round bounds still ≥ 2⁻¹²⁸ (the "survives halving" margin).
- [ ] No integral/invariant-subspace/rotational distinguisher inside the design margin. Current: 10 rounds at `/256` against the bounded three-byte integral; wider profiles are one-byte only.
- [ ] All search scripts committed so results are reproducible.
- [ ] **Kill criterion:** if 24-round bound < 2⁻²⁵⁶, add rounds or change geometry. Do not ship.

---

## Step 3: Build the mode layer

**Goal:** wrap `π` into hash / XOF / MAC / AEAD / SIV / committing AEAD, with domain separation
and provable reductions to the permutation.

### 3.1 Sponge (hash + XOF)

- Absorb `r`-bit blocks, permute, squeeze.
- Padding: `pad10*1` with a domain byte (SHA-3 style `0x06`/`0x1F` analogues).
- Indifferentiability: cite the standard sponge bound `N²/2^(c+1)` and check it against the claim.

### 3.2 Keyed duplex (AEAD)

- **Double-keyed init:** `state ← π(0 ‖ K ‖ N ‖ domain)` with K injected into the capacity as
  well as the rate. (Ascon lesson: state recovery must not imply key recovery.)
- AD absorption → plaintext duplex → **double-keyed finalisation** → squeeze tag.
- Define the exact duplex step (who XORs, who extracts) unambiguously; this is where most
  homebrew AEADs get the "release of unverified plaintext" bug.
- Decryption must not release plaintext before tag verification (or must document RUP behaviour).

### 3.3 SIV profile (misuse resistance)

- `K₁, K₂ ← KDF(K, "XHA-24-SIV")`
- `T ← XHA-24-H(K₁, N ‖ AD ‖ M)` (256 or 512 bits)
- `C ← XHA-24-A(K₂, T-as-nonce, AD, M)` or a dedicated CTR-duplex
- Output `T ‖ C`.
- Prove: nonce reuse leaks only message equality. Two-pass cost documented.

### 3.4 Committing profile

- Tag must bind `(K, N, AD, M)` such that finding two tuples with the same ciphertext costs
  ≥ 2¹²⁸ (256-bit tag) or ≥ 2²⁵⁶ (512-bit tag).
- Walk through the CMT-1 / CMT-4 games explicitly and write the reduction.
- Check: does the SIV tag already give commitment, or do we need an extra binding step?
  (Research says SIV is *not* automatically CMT-4, verify, don't assume.)

Result: `src/commit.js` appends `Kcom = H(0x07, K ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)`
to the AEAD output. CMT-1 and CMT-4 both reduce to `Adv_coll(H)`. The field was
first `n` bits (`2^{n/2}` level); it is now `2n` bits, one full rate block, so the
level is `2^n` = 256/512/1024 bits and matches the nameplate. The SIV tag alone was
not enough because it does not bind `K`. Full argument: `07-mode-security.md` §7.

`XHA-24-SC` (`src/sc.js`) is the combination: SIV for misuse resistance, the
`0x08` commitment field for binding, and a frame that carries the version byte and
the nonce. It keeps the `S` and `C` bounds and is separated from both by label and
domain byte. It is the profile to use when the mode layer, not raw speed, is the
requirement; it is also the slowest, because it runs all three passes.

### 3.5 Domain separation table

| Function | Domain byte / marker | Keyed? | Output |
|---|---|---|---|
| Hash | `0x01` | no | 512 |
| XOF | `0x02` | no | any |
| MAC | `0x03` | yes | 256 |
| AEAD | `0x11` / `0x12` / `0x13` | yes | 256 |
| KDF | `0x06` | yes | any |
| Commit | `0x07` | yes | 256/512 |
| Commit (XHA-24-SC profile) | `0x08` | yes | 256/512 |

The AEAD markers are internal to the duplex (capacity init, AD, finalisation) and
never appear as padding suffixes. SIV has no suffix of its own: it uses KDF
(`0x06`) under a label and MAC (`0x03`) for the tag. Rule: **no two rows may
ever produce the same input to `π`.** Verify by construction.

### 3.6 Attack-game walkthroughs

Write out, by hand, the adversary's view in each game: IND-CPA, IND-CCA, INT-CTXT, MRAE,
CMT-1, CMT-4, multi-user. For each, state the reduction and the concrete bound. Any game where
the argument is hand-wavy becomes a Step 5 target.

Result: `07-mode-security.md`. Commitment is reduced to hash collision in §7;
multi-user remains hand-wavy and is a Step 5 target.

### Gate 3
- [x] Sponge bound matches the claim sheet. (Collision was corrected from `2^n`
      to `2^{n/2}`; see `07-mode-security.md` §1.)
- [x] Duplex mode has a written security argument (not a full proof, a reduction
      sketch with explicit assumptions). `07-mode-security.md` §4.
- [x] SIV misuse-resistance argument written. Key split closed by a PRF hybrid in §6.
- [x] Commitment reduction written; no "probably fine." §7, CMT-1 and CMT-4 to
      `Adv_coll(H)` at the `2^n` level with a `2n`-bit field.
- [x] Domain separation verified by construction and by test.
- [x] RUP behaviour explicitly decided and documented. No RUP in the public API.

---

## Step 4: Reference implementation

**Goal:** a correct, constant-time, portable reference that three independent implementations agree on.

### 4.1 Reference implementation (readability first)

- Pure, dependency-free, ~500 lines, written to the spec, not optimised.
- Bit-exact spec compliance; every step traceable to a spec line.
- This is the **normative** implementation for test vectors.

### 4.2 Optimised implementations

| Target | Technique | Purpose |
|---|---|---|
| Portable C (bitsliced) | 64-bit words, 8/16-way slicing | baseline speed, constant-time |
| x86-64 AVX2 | vectorised bitslicing | desktop throughput |
| ARM64 | NEON / scalar | mobile, Apple silicon |
| Optional: RISC-V | scalar | embedded |

### 4.3 Test vectors (KATs)

- Full KAT file: every function × every profile × edge cases
  (empty input, 1 byte, block boundary ±1, max length, all-zero key, all-ones key).
- Known-answer format compatible with NIST CAVP-style JSON where possible.
- Cross-check: reference vs. optimised vs. independent reimplementation must match bit-for-bit.

### 4.4 Constant-time verification

- **dudect** / statistical timing tests on every implementation.
- **valgrind/ctgrind**-style secret-marking where available.
- Manual audit: no secret-dependent branches, no secret-dependent array indices, no
  secret-dependent loop bounds.
- Verify the bitsliced S-box really has no table lookups in the compiled binary (disassembly check).

### 4.5 Property-based testing

- Encrypt→decrypt roundtrip for random lengths/keys/nonces (millions of cases).
- Tag tamper: flip every bit of the tag, verify rejection.
- Ciphertext tamper: flip every bit, verify rejection.
- Truncation/extensions: verify padding and length handling.
- Fuzzing with libFuzzer/AFL on the decryption path (the attacker-controlled one).

### 4.6 Packaging

- Language bindings (at minimum C ABI; optionally Rust/Python).
- No global state, no `malloc` in hot path, no hidden RNG.
- Explicit error codes; no silent fallbacks.

### Gate 4
- [ ] Reference + ≥2 optimised implementations agree on all KATs.
- [ ] Constant-time tests pass (no measurable timing dependency on secrets).
- [ ] Disassembly confirms no S-box tables.
- [ ] Fuzzing clean for ≥ 10⁹ executions on the decrypt path.
- [ ] Test vector file published and versioned.
- [ ] Benchmarks recorded (cycles/byte, all platforms, all message sizes).

---

## Step 5: Adversarial evaluation and release

**Goal:** try to break it, publish the attempt, and let others try. This is the step that
converts "unfalsified" into "evidence."

### 5.1 Self-cryptanalysis (red team)

- Re-run the Step 2 battery against the **full mode**, not just the permutation.
- Target the mode specifically: nonce reuse, tag truncation, domain confusion, length extension,
  multi-user, key commitment, RUP, misuse.
- Implement the known attacks on the incumbents (Joux, partitioning oracle, length extension)
  and confirm they **fail** against XHA-24, and document *why* they fail.
- Attempt to construct a partitioning oracle: how many keys can we multi-collide? Target: 1.

### 5.2 External review

- Publish spec + reference code + test vectors + all search scripts.
- Post to IACR ePrint; submit to a venue (ToSC / FSE / CRYPTO).
- Solicit specific cryptanalysts (trail search, algebraic, side-channel) by name.
- Run a public cryptanalysis challenge with a small bounty if feasible.

### 5.3 Benchmarking

- Compare against AES-256-GCM (AES-NI and portable), SHA-256, SHA3-256/512, ChaCha20-Poly1305,
  Ascon, on identical hardware, identical message distributions.
- Report cycles/byte, throughput, latency for short messages, code size, RAM.
- **Publish the losses too.** If AES-NI is 20× faster, say so.

Result: `scripts/compare-bench.js` and `09-comparison.md`. With the optional
N-API addon loaded (`JS+native`), `/256` hash is about 1.5x slower than
AES-256-GCM on this machine and `/256` keyed seal about 2.2x; `/512` to `/1024`
are about 3x to 13x slower, because every profile width runs the AES-NI
permutation and pays the larger state and longer round schedule. The portable
WebAssembly tier (`JS+wasm`) sits between the native addon and pure JavaScript:
about 3.4x to 9.4x slower than the addon, and still far below 400 MiB/s. Pure
JavaScript is about 82x to 391x slower than AES-256-GCM (about 21x to 71x
slower than the optional native addon) and cannot reach the 400 MiB/s target.
The numbers are single-machine measurements with optional accelerators, not a
general speedup, and both AES-GCM and the `/256` XHA path use the AES unit.
Short-message latency, code size, RAM and Ascon are still missing.

### 5.4 Documentation set

- Specification (normative, versioned).
- Design rationale (why each choice, what was rejected).
- Security claims + evidence table (proved / measured / assumed).
- Implementation guide (constant-time, masking, key management, nonce strategy).
- Known limitations and non-claims.

### 5.5 Versioning and governance

- Spec versioning with change control; any change to `π` is a new algorithm (`XHA-24a`, etc.).
- A "sunset" note: this is v1, expect v2 after cryptanalysis.

### Gate 5
- [ ] All incumbent attacks implemented and shown to fail, with explanations.
- [ ] Partitioning-oracle attempt documented (target: infeasible).
- [ ] Independent review received (at least one external cryptanalyst).
- [ ] Benchmarks published including losses.
- [ ] Claims table updated from "claimed" to "supported by X / open".
- [ ] **Release criterion:** 2+ years without a break *after* publication. Until then, the
      label is **"experimental, do not protect life-safety or high-value data with this."**

---

## Resolved design parameters

The questions that shaped the first draft have answers. They are recorded here
so later changes can be judged against them.

| Parameter | Decision |
|---|---|
| Target platform | Reference implementation for correctness; Rust port for measurement, with runtime-dispatched AES-NI at every width and plane-resident bitsliced fallbacks for 32, 64 and 128 columns; optional N-API addon and portable WebAssembly tier (SIMD128 plane path) for the JavaScript API. Further SIMD work is deferred. |
| Security level | Three width profiles, 256, 512 and 1024-bit generic security, plus a high-margin `/256-H` at 256-bit security with double the rounds. `/1024` is an experiment, not a recommendation. |
| Purpose | Research artifact and attack target, not deployment. |
| Comparison baseline | AES-128 in the original brief; the implementation compares against AES-256-GCM. |
| Languages | JavaScript reference, Rust cross-check. |
