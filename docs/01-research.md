# XHA-24: Phase 0 Research

> **XHA-24** = *Xtended Hashing Algorithm, 1024-bit base state, rounds scaled with width (24/48/96).*
> This document is the evidence base for the design. Nothing here is implemented yet.
>
> Historical research phase: measured results for the current implementation are in
> `docs/09-comparison.md`; speed estimates below are pre-implementation projections.

---

## 0. Scope and limits

A cipher is not "better" because it is newer, bigger, or has more rounds. It is better only
relative to a **named property**, measured against a **named adversary**, under a **named
assumption**.

AES-GCM is not weak. It is *extremely* well analysed, hardware-accelerated on every CPU made
since ~2010, and has survived 25 years of attack. SHA-3 survived a 5-year open competition with
51 submissions. ChaCha20 survived 18 years including the eSTREAM and CAESAR meat grinders.

XHA-24, on day one, has:

- **0** years of third-party cryptanalysis
- **0** published differential/linear trails (until we compute them)
- **0** independent implementations
- **0** security proofs (until we write them)

So "better than AES-GCM" can only ever mean **"better at these specific failure modes, with a
worse maturity profile."** Claims beyond that scope are not supported.
The plan in `02-plan.md` treats credibility as something to earn incrementally rather than assert.

---

## 1. What "better" is allowed to mean

There are four independent axes. You cannot max all four; the design must pick a position.

| Axis | What it means | Can XHA-24 win? |
|---|---|---|
| **A. Security level** | Bits of security vs. classical + quantum adversaries | **Yes**: 256-bit native, 128-bit post-Grover |
| **B. Failure modes** | What happens when the operator screws up (nonce reuse, short tags, key confusion) | **Yes**: this is the big one |
| **C. Unification** | One primitive for hash/AEAD/MAC/KDF/XOF, small code, no key schedule | **Yes**: one 1024-bit permutation |
| **D. Raw speed** | Cycles/byte vs. AES-NI | **No**: AES-NI is ~0.5 c/B; we will be ~10–20 c/B |

The resulting scope is:

> **XHA-24 is not faster than AES-GCM. It is a 256-bit-security, nonce-misuse-resistant,
> key-committing, single-permutation suite with no secret-dependent memory access, for
> long-lived data, hostile nonce environments, and systems that cannot afford two primitives.**

That is a real, useful, defensible niche. It is also *not* "AES-GCM but better at everything."

---

## 2. Failure modes of the incumbents

Each subsection lists **what the primitive is**, **how it fails**, and **what XHA-24
must therefore do differently**. All failure modes below are published, peer-reviewed results,
not speculation.

### 2.1 AES-256-GCM (NIST SP 800-38D)

**Construction.** AES-256 in counter mode + GHASH, a polynomial MAC over GF(2¹²⁸).
Encrypt-then-MAC. 128-bit block, 96-bit nonce recommended, 128-bit tag.

**Failure modes (all real, all exploited in the wild):**

1. **Nonce reuse is catastrophic, not graceful.** Two messages under the same (K, N) give the
   XOR of plaintexts *and* leak the GHASH key `H = AES_K(0¹²⁸)`. With `H` the attacker forges
   arbitrary messages under that key, a **universal forgery**, not just a two-time pad.
   Joux's "forbidden attack"; demonstrated at internet scale on TLS (Böck et al., WOOT 2016:
   184 HTTPS servers repeating nonces, 70,000+ using random nonces unsafely).

2. **Random 96-bit nonces silently cap the key.** With random nonces the forgery advantage is
   ~`q²/2⁹⁷`. NIST SP 800-38D requires collision probability < 2⁻³², which limits a key to
   **~2³² messages**. At 50k msg/s that is ~24 hours per key. This is the single biggest
   operational landmine in deployed cryptography.

3. **No key commitment.** A ciphertext can be crafted to decrypt validly under *multiple keys*.
   Len–Grubbs–Ristenpart (USENIX Sec 2021) build **partitioning oracles**: AES-GCM key
   multi-collisions in `O(k²)`, **4000 keys in under 30 seconds**, recovering passwords from
   Shadowsocks, breaking OPAQUE deployments. ChaCha20-Poly1305 and AES-GCM-SIV are also
   affected (harder, but affected).

4. **128-bit block ⇒ 2⁶⁴-block birthday ceiling**, and GHASH collision structure is not ideal.
   Collision-based analyses (ePrint 2024/1111) show random-IV GCM security dropping **below
   97 bits**, and as low as **64 bits** in adversarial IV-generation models.

5. **Short tags degrade linearly**: forgery probability ≈ `n/2^t` for `n` blocks. 32-bit tags
   (IoT, cellular) are effectively broken.

**→ XHA-24 must:** use a 256-bit nonce, offer a misuse-resistant mode, commit to the key,
and avoid a 128-bit state.

---

### 2.2 AES-SIV (RFC 5297) and AES-GCM-SIV (RFC 8452)

**What they fix.** The SIV construction computes `IV = PRF(K₁, N ‖ AD ‖ M)`, then `C = SE(K₂, M; IV)`.
It makes nonce reuse **non-catastrophic**: reusing `(K, N)` with a different `M` yields a different
IV, so the keystream never repeats. Leaks only "same message, same nonce."

**What they cost / still fail:**

1. **Two passes over the data.** SIV is inherently two-pass; ~2/3 the speed of GCM on encryption.
2. **Still a 128-bit block.** AES-SIV's distinguishing advantage is bounded by `B²/2¹²⁸`
   (Rogaway–Shrimpton), i.e. ~2⁴⁸ blocks for a 2⁻³² advantage.
3. **GCM-SIV's original proof was wrong.** Iwata–Seurin (ToSC 2017) showed the ePrint 2017/168
   analysis was incorrect and the bounds overly optimistic. The scheme is fine; the *claim* was
   not. Lesson: mode proofs are load-bearing and get audited.
4. **Key commitment is partial at best.** SIV gives *some* commitment because the tag binds the
   message, but it is not full CMT-4 commitment and has been attacked in RAE form (AEZ, Adiantum,
   HCTR2 all have key-committing attacks).

**→ XHA-24 must:** adopt SIV as a *profile*, not as the only mode; make the tag long enough
(256/512 bits) that cross-key collisions cost 2¹²⁸–2²⁵⁶; and document the two-pass cost.

---

### 2.3 SHA-256

**Construction.** Merkle–Damgård over a 256-bit chaining value, 64 rounds, Davies–Meyer
compression.

**Failure modes:**

1. **Length extension.** `H(M ‖ pad ‖ X)` is computable from `H(M)` without knowing `M`. This
   has broken real systems (Flickr API signatures, `secret-prefix` MACs). SHA-3 is immune.
2. **Collision resistance is 128 bits** (birthday), not 256.
3. **No XOF, no domain separation, no native MAC.** HMAC exists precisely to patch this.
4. **Merkle–Damgård has no indifferentiability proof**; multicollisions and herding attacks are
   structurally cheaper than for sponges.

**→ XHA-24 must:** be sponge-based (no length extension, native XOF, indifferentiable up to
`2^(c/2)`), with explicit domain-separation suffixes.

---

### 2.4 SHA-3 / Keccak / SHAKE (FIPS 202)

**Construction.** Sponge over `Keccak-f[1600]`, a 5×5 array of 64-bit lanes, 24 rounds of
θ, ρ, π, χ, ι. Capacity `c` sets security at `c/2`. Indifferentiability bound `N²/2^(c+1)`.

**Why it is the right *shape*:** no key schedule, no length extension, arbitrary output,
one permutation for hash/XOF/MAC/AEAD (duplex), simple security claim, provable trail bounds.

**Where it leaves room:**

1. **SHA3-256 only gives 128-bit collision security** (`c = 512`). To get 256-bit collision you
   must use SHA3-512 (`c = 1024`, rate only 576 bits), **slow**: ~11–15 cycles/byte.
2. **1600-bit state is awkward on small/embedded targets** (25 lanes of 64 bits).
3. **24 rounds is conservative**: TurboSHAKE/KangarooTwelve (RFC 9861) use the *same*
   permutation with **12 rounds** and no practical weakness, at ~2× the speed. This proves the
   round count is not sacred, and that the community accepts round-reduction with a clear
   rationale.
4. **χ is only invertible on odd-length circles.** This is a hard structural constraint that
   directly affects any 1024-bit design (see §4).

**→ XHA-24 must:** keep the sponge/duplex shape, but choose a state geometry that gives 256-bit
security at a *better rate*, and be explicit about the round-count rationale.

---

### 2.5 ChaCha20-Poly1305 / XChaCha20 (RFC 8439)

**Construction.** ARX stream cipher (512-bit state, 20 rounds) + Poly1305 one-time MAC keyed from
keystream block 0. 96-bit nonce, 32-bit block counter.

**Failure modes:**

1. **Nonce reuse repeats both the keystream and the Poly1305 key** → plaintext XOR *and* forgery
   under that nonce. (RFC 8439 calls nonce uniqueness "the most important security consideration.")
2. **No key commitment**: partitioning oracles apply (GLR 2020).
3. **96-bit nonce**: same birthday ceiling as GCM unless you use XChaCha20's 192-bit nonce
   (HChaCha20 subkey derivation), which is a *workaround*, not a design property.
4. **Authenticity is "compartmentalised"** (Degabriele et al., 2017): a nonce reuse breaks only
   that nonce, not the whole key. This is genuinely better than GCM and worth preserving.
5. **ARX diffusion bounds are hard to prove.** ChaCha has no wide-trail theorem; trail bounds are
   empirical. This is the main reason ARX designs age worse under analysis.

**→ XHA-24 must:** keep ChaCha's *constant-time-by-construction* spirit (no tables), but prefer a
structure with **provable** trail bounds. And it must beat 192-bit nonces, not match them.

---

### 2.6 Ascon and Xoodyak: the permutation-based baseline

**Ascon** (NIST SP 800-232, Aug 2025): 320-bit permutation, 12/8/6 rounds, sponge + MonkeyDuplex
with *double-keyed* init/final. 128-bit security. Chosen for lightweight AEAD + hash.

**Xoodyak** (NIST LWC finalist): 384-bit Xoodoo permutation, 12 rounds, Cyclist duplex.

**Lessons that directly shape XHA-24:**

1. **Double-keyed init/final is cheap robustness.** Ascon XORs the key in both at initialisation
   *and* finalisation. Consequence: even if an attacker recovers the internal state (side channel,
   massive nonce reuse, RUP), they do **not** get the key or trivial forgeries. XHA-24 must copy this.
2. **Duplex claims get audited and sometimes break.** Gilbert et al. broke Xoodyak's *claimed*
   duplex bound (2¹⁴⁸ data), the scheme survived, the claim did not. Any bound we publish must be
   derived, not asserted.
3. **Round reduction is acceptable with rationale.** Xoodoo uses 12 rounds; TurboSHAKE uses 12 of
   Keccak's 24. "24 rounds" must be justified by trail bounds, not vibes.

---

### 2.7 Post-quantum reality check

- Shor breaks RSA/ECC. **It does not break symmetric crypto.**
- Grover gives a quadratic speedup on key search: a 256-bit key → **~128-bit quantum security**.
- NIST/BSI/CCN/ITU all converge on: **use 256-bit symmetric keys and ≥256-bit hashes** for
  long-lived data. Doubling is the entire mitigation.
- Grover parallelises badly (Zalka 1999), so real-world advantage is *less* than 2×.
- **Practical consequence:** a 1024-bit permutation with `c = 512` gives 256-bit classical /
  128-bit quantum security, exactly the target profile, and it is *cheap* to get there.

---

## 3. Comparison matrix

| Property | AES-256-GCM | AES-SIV / GCM-SIV | SHA-256 | SHA3-256 | SHA3-512 | ChaCha20-Poly1305 | **XHA-24 (target)** |
|---|---|---|---|---|---|---|---|
| State / block | 128 | 128 | 256 | 1600 | 1600 | 512 | **1024** |
| Native security | 128 | 128 | 128 coll. | 128 coll. | 256 coll. | 128 | **256** |
| Quantum (Grover) | 128 | 128 | 128 coll. | 128 | 256 | 128 | **128+** |
| Nonce size | 96 | 96/128 | n/a | n/a | n/a | 96 (192 XChaCha) | **256** |
| Random-nonce msg limit | 2³² | 2⁵⁰ | n/a | n/a | n/a | 2³² | **2¹²⁸** |
| Nonce-reuse behaviour | catastrophic | resistant | n/a | n/a | n/a | catastrophic | **resistant (SIV profile)** |
| Key commitment | ✗ | partial | n/a | n/a | n/a | ✗ | **✓ (256/512-bit tag)** |
| Length extension | n/a | n/a | **✓ vulnerable** | ✗ | ✗ | n/a | **✗** |
| Native XOF | ✗ | ✗ | ✗ | ✓ | ✓ | ✗ | **✓** |
| Primitives needed | AES + GHASH | AES + POLYVAL | SHA-256 | Keccak | Keccak | ChaCha + Poly1305 | **1 permutation** |
| Secret-dependent tables | yes (T-tables) | yes | no | no | no | no | **no** |
| Provable trail bounds | yes (wide trail) | yes | partial | yes | yes | **weak** | **yes (goal)** |
| Speed (c/B, x86) | ~0.5 (AES-NI) | ~0.7 | ~7 | ~10 | ~15 | ~3 | **~10–20 (est.)** |
| Maturity (years) | 25 | 15 | 30 | 10 | 10 | 18 | **0** |

The last row is the one that matters most and is the one we cannot fix by design, only by time.

---

## 4. Design implications: the constraints XHA-24 must satisfy

These fall out of the research directly. They are the requirements the plan is built against.

1. **1024-bit state** → gives `c = 512` → 256-bit preimage security (128-bit
   collision, since the digest is 256 bits), and a 512-bit rate (vs 576
   for SHA3-512, so comparable throughput with a 1024-bit permutation instead of 1600-bit).
2. **Sponge + duplex**, not a block-cipher mode → no length extension, native XOF, one primitive,
   no key schedule to attack, no inverse permutation needed.
3. **No χ on the full 1024 bits.** χ is invertible only on *odd-length* circles. 1024 is even and
   not divisible by 3 or 5, so Keccak-style χ and Xoodoo-style 3-bit χ are both structurally
   impossible here. **This forces an SPN or ARX core.** (This is the single most important
   geometric finding of the research phase.)
4. **Prefer SPN over ARX** because wide-trail gives *provable* lower bounds on trail weight, and
   ARX gives empirical ones. Provable bounds are the only currency we have on day one.
5. **8-bit S-box minimum** for a 256-bit claim. A 4-bit S-box has differential uniformity 4 →
   only 2 bits of trail weight per active S-box; 24 rounds with branch 5 yields only ~120 bits.
   An 8-bit S-box with δ = 4 gives 6 bits per active S-box → ~900 bits over 24 rounds. Huge margin.
6. **Bitsliced, table-free** implementation of the S-box → removes
   secret-indexed table loads from the reference and avoids an AES-NI
   dependency. Runtime-dispatched AES-NI paths were later added for every
   profile width in Rust and exposed to JavaScript through an optional N-API
   addon; without AES-NI, keyed modes fall back to a plane-resident bitsliced
   path at every supported width, and an optional portable WebAssembly tier
   runs the same Rust core on a SIMD128-vectorised plane path with no AES-NI
   path. The reference and
   the table-free fallbacks still run without AES-NI. This is a design choice,
   not a constant-time proof.
7. **Double-keyed init/final** (Ascon lesson) → state recovery ≠ key recovery.
8. **Domain separation everywhere** → distinct padding suffixes per function (hash / XOF / MAC /
   AEAD / SIV / KDF). Non-negotiable; this is where cross-protocol breaks come from.
9. **256-bit nonce** → random nonces safe to 2¹²⁸ messages. Removes the 2³² landmine entirely.
10. **SIV profile for misuse resistance + long tag for commitment** → covers the two failure modes
    that actually bite in production.
11. **24 rounds justified by trail bounds**, with a stated "survives halving" margin (the Keccak
    test: if 12 rounds is still safe, the design has a real safety margin).
12. **Explicit non-claims**: not constant-time against power analysis without masking, not a
    password hash, not a replacement for a KEM, not side-channel-hardened out of the box.

---

## 5. Prior art we build on (and must credit)

XHA-24 is a *composition* of well-understood ideas, not a new branch of mathematics:

- Sponge and duplex: Bertoni–Daemen–Peeters–Van Assche (2007–2011).
- Wide-trail strategy: Daemen–Rijmen (AES, 2001).
- MonkeyDuplex / double-keyed init-final: Ascon (2014–2021).
- SIV: Rogaway–Shrimpton (2006); AES-GCM-SIV: Gueron–Langley–Lindell (RFC 8452).
- Committing AEAD: Bellare–Hoang; Albertini et al. (USENIX 2022); Len–Grubbs–Ristenpart (2021).
- Nonce-misuse resilience: Degabriele et al. (2017).
- Trail-bound search tooling: Mella et al. (ToSC 2017), XooTools, SAT/MILP-based search.
- Round-reduction precedent: TurboSHAKE / KangarooTwelve (RFC 9861).

**What is genuinely new in XHA-24:** the 1024-bit geometry (4×32 or 8×16 byte state), the
SPN-in-sponge parameterisation, and the specific mode composition (SIV + commitment + duplex in
one suite). Everything underneath is borrowed and cited.

---

## 6. References

- NIST SP 800-38D, GCM. https://csrc.nist.gov/pubs/sp/800/38/d/final
- Böck et al., *Nonce-Disrespecting Adversaries*, WOOT 2016. https://www.usenix.org/system/files/conference/woot16/woot16-paper-bock.pdf
- Len, Grubbs, Ristenpart, *Partitioning Oracle Attacks*, USENIX Sec 2021. https://eprint.iacr.org/2020/1491
- Albertini et al., *How to Abuse and Fix AE Without Key Commitment*, USENIX Sec 2022. https://eprint.iacr.org/2020/1456
- RFC 5297, AES-SIV. https://www.rfc-editor.org/rfc/rfc5297
- RFC 8452, AES-GCM-SIV. https://www.rfc-editor.org/rfc/rfc8452
- Iwata, Seurin, *Reconsidering the Security Bound of AES-GCM-SIV*, ToSC 2017. https://tosc.iacr.org/index.php/ToSC/article/view/810
- FIPS 202, SHA-3 / SHAKE. https://csrc.nist.gov/pubs/fips/202/final
- Keccak reference 3.0 (trail bounds). https://keccak.team/files/Keccak-reference-3.0.pdf
- RFC 9861, TurboSHAKE / KangarooTwelve. https://www.rfc-editor.org/rfc/rfc9861
- RFC 8439, ChaCha20-Poly1305. https://www.rfc-editor.org/rfc/rfc8439
- Degabriele et al., *Boosting AE Robustness with Minimal Modifications*, 2017. https://eprint.iacr.org/2017/239
- NIST SP 800-232, Ascon. https://csrc.nist.gov/pubs/sp/800/232/final
- NIST IR 8454, LWC final round report (Xoodyak). https://nvlpubs.nist.gov/nistpubs/ir/2023/NIST.IR.8454.pdf
- Xoodoo cookbook / design of Xoodoo and Xoofff, ToSC 2018. https://eprint.iacr.org/2018/767
- Daemen, Rijmen, *The Wide Trail Design Strategy*, 2001. https://cs.ru.nl/~joan/papers/JDA_VRI_Wide_2001.pdf
- Bernstein, *Cryptographic Competitions*, J. Cryptology 2024. https://cr.yp.to/papers/competitions-20230701.pdf
- NIST SP 800-131A r3 (transition, Grover). https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf
