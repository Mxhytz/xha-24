# XHA-24 mode-level security argument

Status: **experimental, unreviewed, do not protect real data with this.**

This is the Step 3 deliverable from `02-plan.md`. It is a reduction sketch, not
a proof. Every bound is conditional on the permutation `π` behaving as an ideal
permutation up to the stated query bound. The permutation's own evidence is
separate and lives in `06-cryptanalysis.md` and `03-spec-draft.md` §2.7.

The document exists because a mode can be broken while the permutation is fine,
and because several numeric claims in the draft were wrong. §1 corrects one of
them: the collision bound is half the nameplate value.

## 0. The one assumption

Everything below is stated in the **ideal permutation model**. `π` is a
uniformly random permutation on `4·cols` bytes, its inverse is available to the
adversary (decryption needs it), and the cost of the game is the number of calls
to `π`.

Under this model the sponge and duplex results of Bertoni, Daemen, Peeters and
Van Assche apply. The bounds quoted here instantiate their theorems with XHA-24's
geometry; the general theorems are not re-proved. Constants such as `2^{c+1}` are
the literature's, not re-derived here.

The gap between this model and reality is the whole of `06-cryptanalysis.md`.
Nothing in this document closes it.

## 1. Geometry and the nameplate

All quantities in bits. `n` is the digest length, which equals the tag length
and the key length.

| Profile | state `b` | rate `r` | capacity `c` | digest `n` | key | tag | `c/2` |
|---|---|---|---|---|---|---|---|
| `/256` | 1024 | 512 | 512 | 256 | 256 | 256 | 256 |
| `/512` | 2048 | 1024 | 1024 | 512 | 512 | 512 | 512 |
| `/1024` | 4096 | 2048 | 2048 | 1024 | 1024 | 1024 | 1024 |

`/256-H` shares the `/256` row exactly: same state, rate, capacity, key, nonce
and tag, and therefore the same `c/2` bound. It differs only in round count (48
instead of 24), which changes the permutation margin, not any mode bound in this
document.

The construction sets `c = 2n` at every width. That choice has two consequences
the claim sheet must state separately:

- Preimage, key, MAC, AEAD confidentiality and integrity are limited by `c/2`,
  which equals `n`. The nameplate number is 256, 512, 1024.
- Collision resistance is limited by the digest birthday bound `n/2`, which is
  **128, 256, 512**, half the nameplate.

Earlier text claimed "collision ≤ 2²⁵⁶" for `/256`. The claim is false for a
256-bit digest, and no permutation fixes it. A 256-bit collision claim needs a
512-bit digest. If collision resistance at the nameplate level is required, the digest
length must double; that is a parameter decision, not a bug in the mode.

The rest of this document uses the corrected split.

## 2. Sponge hash and XOF

Hash absorbs `pad(M, r, 0x01)` one rate block at a time and squeezes `n` bits.
XOF is the same with domain `0x02` and a multi-block squeeze.

**Collision.** In the ideal permutation model an adversary making `q` calls to
`π` has advantage at most `q²/2^{c+1}` from the capacity side. Independently, the
`n`-bit output has birthday collisions at `2^{n/2}`. The effective level is the
smaller:

    collision = min(2^{c/2}, 2^{n/2}) = 2^{n/2}    because c = 2n
              = 128 / 256 / 512 bits

**Preimage.** Advantage is at most `q/2^{c/2}` from the capacity side and `2^{-n}`
from the output side. The effective level is:

    preimage = min(2^{c/2}, 2^n) = 2^n
             = 256 / 512 / 1024 bits

**Indifferentiability (XOF).** The sponge is indifferentiable from a random
oracle with advantage `O(q²/2^c)` in the number of queries, so multi-block
outputs compose. The prefix property of §3.3 follows from the construction, not
from a separate assumption.

The padding injectivity that these bounds rely on is proved in §8 and tested
exhaustively over lengths and domains.

## 3. Keyed sponge: MAC and KDF

**MAC.** `mac(K, M) = sponge(0x03, K ‖ M)` with `|K| = cols` bytes enforced. The
key is a fixed-length prefix, so `K ‖ M` is injective for a fixed profile. The
keyed-sponge PRF bound gives advantage `O(q²/2^{c+1})` for `q` permutation calls,
so security is `2^{c/2}`. That equals `2^{|K|}` at every profile, so the key is
not the weaker side.

**KDF.** `kdf(K, label, n) = sponge(0x06, K ‖ len64(label) ‖ label)`. The 64-bit
length prefix makes the label encoding injective, so `("A","BC")` and `("AB","C")`
cannot share an input. The same PRF bound applies. The SIV key split (§6) uses
this function and inherits its open question.

## 4. Duplex AEAD

### 4.1 The state machine

    init:        rate = K ‖ N ;  capacity = K ‖ 0x11 ‖ 0^{cols-1} ;  π
    absorb AD:   per padded block: rate ^= block ; π      (domain 0x12)
    encrypt:     C = P ^ rate[0..n) ; rate[0..n) = C ; rate[n..r) = 0 ; π
    decrypt:     P = C ^ rate[0..n) ; rate[0..n) = C ; rate[n..r) = 0 ; π
    finalise:    rate[0..cols) ^= K ; capacity[0..cols) ^= K ;
                 rate[r-1] ^= 0x13 ; π ; T = rate[0..cols)

Decryption evolves the state identically to encryption, which is what lets the
receiver recompute the tag.

### 4.2 IND-CPA

The keystream for a block is `π(state)[0..r)`, and `state` depends on `(K, N)`
and on the ciphertext emitted so far, which is public. In the ideal permutation
model each fresh block input is a new point unless two queries collide in the
capacity or in the permutation input. A collision in `c` capacity bits has
probability at most `q²/2^{c+1}` over `q` calls, so:

    Adv_CPA ≤ q² / 2^{c+1}

and the confidentiality level is `2^{c/2}` = 256 / 512 / 1024 bits. The bound is
the standard duplex one and assumes nonces are distinct across queries; the
misuse case is §6.

### 4.3 INT-CTXT

A forgery is a tuple `(N, AD, C, T)` that verifies though no encryption query
produced it. Two ways to succeed:

1. The final state was never queried, so `T` is a fresh `π` output and the
   forgery probability is `2^{-tag}` per attempt, `q_d · 2^{-tag}` over `q_d`
   decryption queries.
2. A state collision makes the final rate equal to one already seen. That has
   probability at most `q²/2^{c+1}`.

Since `tag = c/2` at every profile:

    Adv_CTXT ≤ q_d · 2^{-c/2} + q² / 2^{c+1}

So the integrity level is `2^{c/2}` = 256 / 512 / 1024 bits. Tag truncation
would lower the first term and is not allowed for the nameplate claim.

### 4.4 IND-CCA

IND-CPA plus INT-CTXT implies IND-CCA by the standard composition: a CCA
adversary either never submits a valid forgery (then it is a CPA adversary) or
does, which is an INT-CTXT break. The bound is the sum of §4.2 and §4.3.

### 4.5 Why `rate[n..r) = 0`

After a partial block the rate holds ciphertext in `[0, n)` and stale state in
`[n, r)`. If the stale bytes were left in place, the input to the next `π` would
depend on the previous block's unused rate, so two different message histories
could produce the same permutation input. Zeroing the tail makes the rate a
function of the current ciphertext only. It never touches the capacity, so it
cannot leak or destroy key material. The finalisation marker `0x13` sits at
`rate[r-1]`, inside the region that can be zeroed, which is safe because
finalisation runs after the last block.

### 4.6 Why double-keyed init and finalisation

The rate is exposed: it becomes the ciphertext. The capacity is never output. If
`K` were injected only into the rate, an attacker who recovers the rate after a
few blocks would recover `K` without touching the capacity. Injecting `K` into
both halves means state recovery requires the capacity, which is the secret
half. Finalisation XORs `K` into both halves again before the last `π`, so the
tag is a function of `K` in a position the attacker cannot cancel. The Ascon
lesson is why the design has an explicit capacity init marker rather than a
single key XOR.

### 4.7 Release of unverified plaintext

`open` buffers decryption and returns `null` unless the constant-time tag
comparison succeeds. It never returns partial plaintext. There is no RUP variant
in the public API.

`encryptOnly` / `decryptOnly` in `src/aead.js` are raw duplex calls with no tag.
They are used only by SIV, which recomputes and checks the tag before returning.
They are not exported from `src/index.js`.

## 5. Domain separation

The padding encoding is `out[len] = domain`, `out[out.length-1] = 0x80`, with

    blocks = floor((len + 1) / r) + 1

For a fixed byte string `X`, changing the domain changes exactly one byte, at
position `len(X)`, so two functions can never feed the same padded input to `π`.
`domain = 0x00` is rejected because a zero byte would be indistinguishable from
padding. The internal AEAD markers are `0x11` (capacity init), `0x12` (AD
padding, at the padding position like a public domain byte), and `0x13`
(finalisation rate). All three values are distinct from every public domain
byte, so no two functions share an input encoding.

The encoding is checked by construction and by test: `tests/primitives.test.js`
pads every length in `[0, 3r+2]` for every public domain and for the three
internal markers `0x11`, `0x12`, `0x13`, and asserts the outputs are pairwise
distinct. A test is
not a proof, but the argument above is three lines and the test catches an
implementation that drifts from it.

## 6. SIV (misuse-resistant AEAD)

    K1 ‖ K2 = KDF(K, "XHA-24-SIV", 2·cols)
    T       = MAC(K1, N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
    C       = raw-duplex(K2, nonce = T, AD, M)
    output  = T ‖ C

**What the construction gives.** The standard SIV result (Rogaway and Shrimpton,
2006) is: if the MAC is a PRF on `(N, AD, M)` and the encryption is IND-CPA when
keyed independently with the tag as its nonce, then the composition is
misuse-resistant AE (MRAE). Concretely:

- Reusing `(K, N)` with different messages produces different `T`, hence a
  different keystream. No two-time pad, only message equality leaks.
- Reusing `(K, N, M)` reproduces the same output by design.
- The length prefixes make `N ‖ AD ‖ M` injective, so `(AD="ab", M="c")` and
  `(AD="a", M="bc")` cannot collide.

The advantage is bounded by

    Adv_MRAE ≤ Adv_PRF(KDF) + Adv_PRF(MAC) + Adv_CPA(raw duplex) + collision terms

**Key separation is a PRF hybrid, not an assumption.** `K1` and `K2` are not
independent keys; they are two halves of one `2·cols`-byte KDF output. The SIV
theorem assumes independent keys, so make the substitution explicit. Hybrid 0 is
the real scheme. Hybrid 1 is identical except that the game samples `K1` and `K2`
uniformly and independently instead of deriving them. The two hybrids differ only
in the output of one keyed-sponge call, so

    |Pr[Hybrid 0] - Pr[Hybrid 1]| ≤ Adv_PRF(KDF)

Under Hybrid 1 the SIV theorem applies as stated, giving

    Adv_MRAE(Hybrid 1) ≤ Adv_PRF(MAC) + Adv_CPA(raw duplex) + collision terms

and adding the two lines gives the bound above. The KDF output is exactly one
full rate block (`2·cols = rate`), so the sponge does not squeeze a second block:
§3's PRF bound applies with no multi-block term,

    Adv_PRF(KDF) ≤ O(q_k² / 2^{c+1})

over `q_k` distinct keys. The MAC and CPA terms are the same order (§3, §4.2), so
the total is `O(q²/2^{c+1})` as before, now as a hybrid rather than an assumption.
The substitution is not free: it costs one PRF term per distinct key, which is
the term §3 already includes.

**What is not established.**

1. **Tag as nonce.** The encryption's nonce is the tag, which the adversary can
   influence. The SIV theorem covers this because the tag is pseudorandom under
   `K1`, and the reduction keeps that PRF advantage as the
   `Adv_PRF(MAC)` term.
2. **Multi-user.** Not analyzed here. Cross-user tag collisions are a separate
   game.
3. **The SIV theorem is cited, not reproved.** The hybrid reduces XHA-24-S to the
   published result; it does not re-establish that result. Both PRF terms are
   themselves conditional on §0.

The key-independence gap is closed by the hybrid above. The remaining gap is that
the SIV theorem and the sponge PRF bounds are cited, and §0 is unproven.

## 7. Commitment

The committing profile `XHA-24-C` is implemented in `src/commit.js` and exposed
as `commitSeal` / `commitOpen`. It is encrypt-then-commit: the AEAD output is
followed by a separate, key-binding commitment field.

    C    = AEAD.Seal(K, N, AD, M)                     // ct ‖ tag
    Kcom = H(0x07, K ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
    out  = C ‖ Kcom

Opening verifies the AEAD tag first, recovers `M`, recomputes `Kcom` over the
recovered `M`, and compares in constant time. No plaintext is returned before
both checks pass. The domain byte `0x07` is distinct from every other public
domain and from the internal AEAD markers.

The extra cost is one hash pass over the message and `2n` extra output bits,
which is one full rate block.
The commitment field is public; it is a binding value, not a secret and not a
hiding commitment.

### 7.1 CMT-1 game

The adversary outputs two tuples `(K, N, AD, M)` and `(K', N', AD', M')` with
`K ≠ K'`, such that both decrypt and the two full ciphertext strings are equal.
A win requires both AEAD tags to verify under different keys and
`Kcom = Kcom'`.

The commitment input starts with the fixed-width key, so `K ≠ K'` means the two
hash inputs already differ in their first `n` bits. The encoding
`K ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M` is injective: `K` and `N` are fixed
length, and the two 64-bit prefixes make the `(AD, M)` split unambiguous.
Therefore a win exhibits a collision in `H` on two distinct inputs:

    Adv_CMT1 ≤ Adv_coll(H)

### 7.2 CMT-4 game

The adversary outputs two distinct tuples `(K, N, AD, M) ≠ (K', N', AD', M')`
and wins if the full ciphertext strings are equal and both decrypt. Equal full
output means equal `Kcom`. Distinct tuples, by the same injectivity argument,
mean distinct `H` inputs. So again

    Adv_CMT4 ≤ Adv_coll(H)

The AEAD tag check only makes the win harder, so it does not weaken the
reduction. The case `K = K'` with `(N, AD, M) ≠ (N', AD', M')` is also covered:
the `H` inputs differ even though the keys do not.

### 7.3 Why the SIV tag alone is not enough

The SIV tag is the MAC over `N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M`. It binds the
nonce, AD and message, but not the key. Two keys can produce the same tag and
the same ciphertext only by breaking the raw duplex, but that is a different
and unproven statement. The commitment field makes the key part of the binding
value, so CMT-1 follows from hash collision resistance rather than from an
assumption about the duplex.

### 7.4 Concrete bound

`H` outputs `2n` bits, exactly one full rate block because `rate = 2·cols = 2n`.
In the ideal permutation model the sponge collision advantage is at most
`q²/2^{c+1}`, and the output-side birthday bound is `2^{(2n)/2} = 2^n`. With
`c = 2n` the two terms coincide:

    Adv_coll(H) ≤ min(2^{c/2}, 2^{2n/2}) = min(2^n, 2^n) = 2^n
                = 256 / 512 / 1024 bits

The commitment level is therefore **256 / 512 / 1024 bits**, the full nameplate
value. The capacity term and the output term meet at one rate block: a wider
output would not help, because `2^{c/2}` would still cap the level at `2^n`. A
shorter output, the previous `n`-bit field, was capped at `2^{n/2}` by the
birthday bound on the field itself.

### 7.6 Combining both: `XHA-24-SC`

The `S` and `C` profiles answer the two questions separately. `XHA-24-SC` answers
them in one frame, which is what an AEAD is usually asked to do:

```
v ‖ N ‖ SIV.Seal(K, N, AD, M) ‖ H(0x08, K ‖ v ‖ N ‖ len64(AD) ‖ AD ‖ len64(M) ‖ M)
```

with `v = 0x01` and `|Kcom| = 2n`. The properties compose rather than interfere:

- MRAE comes from §6, applied with the label `XHA-24-SC`. The KDF hybrid and
  the `Adv_PRF(KDF) + Adv_PRF(MAC) + Adv_CPA` bound apply unchanged.
- Commitment comes from §7, applied over the `0x08` domain. CMT-1 and CMT-4
  still reduce to `Adv_coll(H)` at `2^n`.
- The commitment field does not weaken MRAE. `Kcom` is a deterministic keyed
  hash of `(K, N, AD, M)`; to anyone without `K` it is pseudorandom under the
  same sponge assumption, and verification happens after the SIV check. It does
  not add a plaintext-dependent branch before authentication and leaks nothing
  that the SIV tag does not already bind.
- The frame removes a usage error. The nonce is in the output, so the caller
  cannot decrypt with the wrong one, and a single version byte rejects frames
  from a future or different profile. The commitment input includes `v`, so a
  version edit also breaks the binding value.

Two separate domains keep the profiles apart: the SIV label `XHA-24-SC` versus
`XHA-24-SIV`, and the commitment domain `0x08` versus `0x07`. An `SC` output is
therefore not accepted by `sivOpen` or `commitOpen`, and the reverse direction
fails too. The rejection is tested, not just commented: `tests/modes.test.js`
asserts all four directions reject.

The cost is real. `M` runs the SIV KDF and MAC, the duplex, and the commitment
hash, so it is the slowest profile. It is the right default when misuse
resistance and commitment are required, not when throughput is the goal.

### 7.7 What is not claimed

- The game statement above is the "matching ciphertext strings" formulation.
  Formal treatments (Albertini et al., Bellare and Hoang, Chan and Rogaway)
  differ in what the adversary is given and what counts as a break. This
  document walks through one formulation and does not claim equivalence to all
  of them.
- The verifier must call `commitOpen`, not `open`. A protocol that accepts both
  formats for the same ciphertext allows a downgrade: the attacker strips the
  commitment field and submits the inner AEAD output as a plain `XHA-24-A`
  ciphertext. The two formats are not interchangeable and must be separated by
  protocol context or by a version byte. The downgrade is executable in
  `tests/mode-attacks.test.js` and recorded in `08-adversarial.md` §2.
- Multi-user commitment is not analyzed. A cross-user collision is a separate
  game and would need its own bound.
- The reduction is computational and conditional on the ideal permutation model
  for `H`. If `H` is broken, both the hash and the commitment fail.
- The commitment is not hiding: anyone who holds `K` and guesses a tuple can
  check the guess by recomputing `Kcom`. The field is a binding value, not a
  zero-knowledge proof.
- "Probably fine" is not a result. The reduction above is the result; the
  residual gaps are listed here rather than papered over.

## 8. Padding injectivity

Claim: for fixed `r` and `domain ≠ 0`, `pad(·, r, domain)` is injective.

Proof. Write the output as `M ‖ d ‖ 0^z ‖ 0x80`, where `d` is the domain byte,
`z ≥ 0` fills the block, and `0x80` is the last byte. Given the output, the last
byte is `0x80`; scanning backwards past the run of zeros immediately before it
reaches `d` at position `len` (the byte is nonzero by assumption). Everything to
its left is `M`, and `len` is the input length. The domain byte is never
overwritten because it is written at `len` and the terminator is at the last
position, which is `> len` by the block formula. So the input is recoverable and
the map is injective. Data bytes that happen to equal `d` are harmless: the
decoder reads the first nonzero byte to the left of the final terminator, and
the padding guarantees that byte is the real domain byte.

The test in `tests/primitives.test.js` instantiates this over every length in
`[0, 3r+2]` for every public domain and for the internal markers `0x11`, `0x12`
and `0x13`, and checks that all padded outputs are distinct.

## 9. Concrete levels

All in bits. "Security" is the exponent of the work factor, not a probability.

| Property | `/256` | `/512` | `/1024` |
|---|---|---|---|
| Collision | 128 | 256 | 512 |
| Preimage | 256 | 512 | 1024 |
| MAC / PRF | 256 | 512 | 1024 |
| AEAD IND-CPA | 256 | 512 | 1024 |
| AEAD INT-CTXT | 256 | 512 | 1024 |
| AEAD IND-CCA | 256 | 512 | 1024 |
| SIV MRAE | 256 (conditional) | 512 (conditional) | 1024 (conditional) |
| Commitment (CMT-1 / CMT-4) | 256 | 512 | 1024 |
| `XHA-24-SC` (MRAE + CMT) | 256 | 512 | 1024 |

The commitment row is the collision level of `H` at its `2n`-bit output. It is a
computational reduction (§7), not a statistical one, and it now matches the
capacity term because the commitment field is one full rate block.

The `/1024` column is computational fantasy in the same sense as the profile
itself: it is what the geometry allows, not what any implementation needs.

`/256-H` has the same column as `/256`. Doubling the rounds does not change a
single entry: every bound here is set by the capacity, the rate or the tag
length, and `/256-H` keeps all three.

## 10. What this document does not do

- It does not prove `π` is ideal. The ideal-permutation assumption is the open problem in `06-cryptanalysis.md`.
- It does not reprove the SIV theorem. §6 reduces the key split to independent
  keys with a PRF hybrid and then applies the published result.
- It does not establish the commitment result in every game formulation; §7.7
  lists the version argued and the versions left open.
- It does not treat `XHA-24-SC` as a new primitive. §7.6 composes the §6 and §7
  arguments; a fresh proof of the composition is not attempted.
- It does not analyze multi-user or related-key security.
- It does not analyze side channels. The JavaScript keyed modes default to a
  table-free permutation, and Rust and the optional JS addon dispatch to AES-NI
  at every width on CPUs that have it; without AES-NI Rust keyed modes use the
  plane-resident bitsliced path at every supported width, and the optional
  WebAssembly tier has no AES-NI path and uses that SIMD128-vectorised plane
  path for whole-message operations. Constant-time execution is not proven;
  fixed-versus-random timing screens exist for the Rust paths and the `/256`
  JavaScript tiers ([`17-side-channel.md`](17-side-channel.md)), and separate
  targeted x86-64 Flush+Reload screens cover all four 64-byte S-box cache lines
  at 32, 64 and 128 columns (`table-round*` `|t| = 208.569` to `355.319`;
  table-free `ct-round*`, `ct-permute*` and `plane-permute*` `|t| <= 3.54`).
  None is a proof or a full table-path cache audit. A verified
  constant-time implementation is a v2 requirement.
- It does not replace external review.

## 11. Gate 3 check

| Gate item | State |
|---|---|
| Sponge bound matches the claim sheet | Yes, §2, with collision correction |
| Duplex has a written security argument | Yes, §4, reduction sketch |
| SIV misuse-resistance argument written | Yes, §6, key split closed by a PRF hybrid |
| Commitment reduction written | Yes, §7, CMT-1 and CMT-4 reduce to `Adv_coll(H)` at `2^n` |
| The XHA-24-SC profile combines SIV and commitment with a framed nonce | Yes, §7.6, both bounds still apply and all cross-profile opens reject |
| Domain separation verified by construction and test | Yes, §5, §8 |
| RUP behaviour decided and documented | Yes, §4.7, no RUP in the public API |

Gate 3 is met for the stated scope. The commitment result is a reduction to hash
collision resistance at the `2^n` level, with §7.7 naming the game formulations
that are not covered. Step 4's "security proof" is still a sketch, not a proof,
because §0's ideal-permutation assumption is unproven.
