# XHA-24: Can we pass the 512-bit ceiling?

> Answer up front: **not with one 1024-bit permutation: the `c/2` bound is tight, not a convention.**
> But you *can* pass it, and the correct move is exactly your instinct: **scale the state**.
> This document works out the math, the four legitimate routes, and the cost of each.

---

## 1. The barrier, stated precisely

For a sponge over a `b`-bit permutation with rate `r` and capacity `c = b − r`:

```
security  ≤  c/2  ≤  b/2
```

Two independent results pin this down:

1. **Indifferentiability bound.** Bertoni–Daemen–Peeters–Van Assche (Eurocrypt 2008):
   the sponge is indifferentiable from a random oracle with advantage

   ```
   Adv  ≤  N² / 2^(c+1)
   ```

   So security holds only while `N ≪ 2^(c/2)`. The bound is a *proof*, not a heuristic.

2. **Tightness.** Lefevre–Mennink (ToSC 2024) state it flatly: the sponge is
   *"tightly indifferentiable from a random oracle up to around 2^(c/2) queries… it cannot
   provide generic security better than half of the underlying permutation size."*

And for the *single-permutation* case specifically, Chen–Lambooij–Mennink (CRYPTO 2019) prove:

> *"a pseudorandom function based on a single permutation call cannot be secure beyond the
> 2^(n/2) birthday bound, where n is the state size of the function."*

The 2026 VFB result (ToSC 2026) closes the loop: it *achieves* `b/2` with a single permutation
invocation, so `b/2` is **achievable and optimal**. There is no gap left to exploit.

### Why it is tight (the attack)

The adversary does not need to break your permutation. It just plays birthday:

- Make `~2^(c/2)` queries to the construction.
- By the birthday paradox, two of them collide in the **`c`-bit capacity** with constant
  probability.
- An internal capacity collision is an output collision (for collision resistance) or a
  distinguisher (for indifferentiability).

The permutation being perfect does not help. The attack never looks inside it. **You are
fighting the pigeonhole principle on `c` bits, and `c ≤ b`.**

### Corollary

There is no algebraic trick, no clever mode, no "XOR more things together" that beats this with
a single `b`-bit permutation. Any claim to the contrary is either (a) using more than one
permutation call, (b) using more state, or (c) wrong.

---

## 2. The four legitimate routes past the bound

| Route | Mechanism | Ceiling | Cost |
|---|---|---|---|
| **A. Wider state** | `b` ↑ | `b/2` ↑ linearly | area/registers ↑, **throughput unchanged** |
| **B. Multiple permutations** | XOR / mix `s` independent permutations | `s/(s+1)·b` | `s` permutation calls |
| **C. Double-block-length** | 2 permutations, mixed, DBL paradigm | `2c/3` | 2× calls, mixing layer |
| **D. Both** | wide **and** multi-permutation | approaches `b` | most expensive |

### Route A: wider state

If you double the state and keep the same *fraction* as capacity, security doubles. Crucially,
**rate doubles too**, so cycles/byte stays flat:

```
state S,  c = S/2,  r = S/2,  security = S/4
```

| State `S` | `c` | `r` | Security | Rate | Rounds/byte | Work/byte |
|---|---|---|---|---|---|---|
| 1024 | 512 | 512 | **256** | 512 | 0.375 | 1.0× |
| 2048 | 1024 | 1024 | **512** | 1024 | 0.1875 | 1.0× |
| 4096 | 2048 | 2048 | **1024** | 2048 | 0.094 | 1.0× |

The "rounds/byte" halves, but each round is twice as wide, so **work per byte is constant**.
The only thing that grows is **state in registers / area on chip**:

- 1024 bits = 16 × 64-bit words
- 2048 bits = 32 words
- 4096 bits = 64 words

On a 64-bit CPU, 64 words is nothing. On a microcontroller, it is a lot. State size is the entire
trade.

Doubling the state is nearly free in throughput and doubles security exactly,
which makes "512×2" the right instinct.

### Route B: sum of permutations

XOR `s` independent permutations (Lucks 2000, Chen et al. 2019):

```
F(x) = π₁(x) ⊕ π₂(x) ⊕ … ⊕ πₛ(x)
security → s/(s+1) · n
```

| `s` | Security | Calls |
|---|---|---|
| 2 | `2n/3` | 2 |
| 3 | `3n/4` | 3 |
| 4 | `4n/5` | 4 |

Asymptotically approaches `n`, never exceeds it. **Tight**: matching attacks exist, and they
break if the permutations or keys are identical. So you need independent permutations
(different round constants at minimum, ideally different constants *and* domain separation).

For `b = 1024`: `s = 2` → `682` bits. That already beats 512. But see Route A: a plain 2048-bit
sponge gives 512 at **higher rate** and with a **simpler proof**. Route B only wins if you are
hardware-locked to a 1024-bit datapath.

### Route C: double sponge

Lefevre–Mennink (ToSC 2024): two `b`-bit permutations, state `2b`, mixed by a 2×2 MDS over
`GF(2^b)`:

```
security  ≈  2^(2c/3)
```

- First mode to beat the birthday bound **in the capacity**.
- If `c > 3b/4`, it even beats the birthday bound **in the primitive size**: the first
  permutation-based mode to do so.

But compare fairly: a plain sponge on a `2b`-bit permutation with capacity `2c` gives `c`
security. Double sponge gives `2c/3 < c`. **It is worse than just building the bigger
permutation**, its value is that it needs only *small* permutations (cheaper silicon), not
that it is more secure per bit of state.

### Route D: both

Wide state **and** multi-permutation. Ceiling approaches `b` but never exceeds it. The combined
route is the "cost is no object" corner and is almost never worth it.

---

## 3. So what is the actual maximum?

| Goal | Minimum state (Route A) | Notes |
|---|---|---|
| 256-bit | 1024 | base XHA-24 |
| 512-bit | 2048 | "512×2", same cycles/byte |
| 1024-bit | 4096 | 4× registers, same cycles/byte, **pointless** |
| >1024-bit | impossible in practice | no threat model needs it |

**Hard ceiling for any construction on a `b`-bit primitive: `b` bits.** You cannot have more
security than the primitive's entropy. With one call you get at most `b/2`; with many calls you
approach `b` but never pass it.

So "1024-bit security" is reachable: it just costs a **4096-bit state**. The full state is
64 × 64-bit words, or 512 bytes. Totally implementable. Completely unnecessary.

---

## 4. "512 × 2": three readings, one winner

Your phrase can mean three different things. They are not equivalent.

| Reading | What it is | Security | Rate | Verdict |
|---|---|---|---|---|
| **2a. Two 1024-bit permutations, double-sponge mixed** | `2c/3` with `c=512` | **341 bits** | 512 | Better than 256, but leaves 171 bits on the table |
| **2b. Two 1024-bit permutations, plain 2048-bit sponge** | product perm + mixing, `c=1024` | **512 bits** | 1024 | Needs a genuine 2048-bit permutation, so just build that |
| **2c. One 2048-bit permutation, `c=1024`** | 2048-bit SPN, 48 rounds | **512 bits** | 1024 | **Winner: simplest, fastest, provable** |

**2c is the answer.** A 2048-bit SPN with the same round structure gives:

- 512-bit preimage and keyed security, 256-bit collision with the 512-bit digest
- 1024-bit rate (same cycles/byte as the 1024-bit version)
- wide-trail bound still applies (the argument is per-column, independent of state width)
- no two-permutation proof needed, no mixing matrix, no independence assumptions

The 2048-bit permutation is just the 1024-bit one with **twice as many columns**:

```
1024-bit:  4 rows × 32 columns
2048-bit:  4 rows × 64 columns     (or 8 rows × 32 columns)
```

Same `SubBytes → ShiftRows → MixColumns` round. Same S-box. The ShiftRows
offsets stay `(0,1,2,3)` at every width; a width-scaled offset set such as
`(0,16,32,48)` splits the state into independent residue classes. Because the
offsets do not scale, the integral frontier advances 3 columns per round, and
the round count scales instead: 24/48/96.

---

## 5. Cost model (why this is nearly free)

Let `S` = state bits, `R` = rounds = 24 / 48 / 96.

```
permutation calls per byte  =  1 / (r/8)  =  8/(S/2)  =  16/S
work per byte               =  16/S · R · (cost per round ∝ S)
                            =  16 · R · k          ← independent of S
```

Concretely, for the same round function:

| State | Calls/byte | Round-cost | Work/byte | Registers (64-bit) |
|---|---|---|---|---|
| 1024 | 1/64 | 1× | 1× | 16 |
| 2048 | 1/128 | 2× | **1×** | 32 |
| 4096 | 1/256 | 4× | **1×** | 64 |

So doubling the state doubles security, keeps throughput identical and doubles
register pressure.

Register pressure is the whole trade. There is no performance penalty for going to 2048. Flat
throughput is the single most important fact in this document.

(Real-world caveat: larger state means fewer parallel instances fit in cache/registers, so
multi-buffer hashing and SIMD batching get harder. But single-stream throughput is flat.)

---

## 6. What this does to the design

### Recommended family

| Instance | State | `c` | `r` | Security | Use |
|---|---|---|---|---|---|
| **XHA-24/256** | 1024 | 512 | 512 | 256-bit | default; embedded-friendly |
| **XHA-24/256-H** | 1024 | 512 | 512 | 256-bit | same state at 48 rounds; 3.43× three-byte or 4.0× one-byte integral margin, 2× cost |
| **XHA-24/512** | 2048 | 1024 | 1024 | 512-bit | "max" profile; same speed |
| XHA-24/1024 | 4096 | 2048 | 2048 | 1024-bit | exists on paper; 4× registers, **96 rounds** |

Naming: keep **XHA-24** as the family (the "1024" is the base instance), with the state width
as the parameter. Or rename the big one **XHA-24×2** if you prefer the `512×2` framing. It
reads well in a paper.

**Post-hoc correction (measured, not assumed).** Point 3 below says "keep the round count
identical". That turned out to be false for the wider instances: with ShiftRows offsets
`(0,1,2,3)`, full influence needs round 12 at `cols=32`, 22 at `cols=64` and 44 at
`cols=128`, and the 256-text integral frontier advances 3 columns per round at every
width. At 24 rounds the `/1024` instance fails avalanche (248/1024 bits change for a
one-bit flip). The profiles therefore use `3*cols/4` rounds: 24/48/96, which costs
2× per byte at each width step. The family still scales, but the round count does not:
it is a width-dependent parameter. See `05-implementation-notes.md` §8 and
`06-cryptanalysis.md`.

### What changes in the spec

1. **Parameterise the state width.** The round function is width-agnostic; only the column
   count and ShiftRows offsets change.
2. **Re-run the trail search per width.** The width-scaled bound grows with the number of
   columns, so the 2048-bit instance should have a *stronger* bound, not a weaker one, but this
   must be verified, not assumed.
3. **Keep the S-box, constants, and round function identical.** One round function, three
   widths, that is the "Matryoshka" property Keccak uses, and it lets analysis of the small
   instance transfer to the large one. (Measured exception: the round *count* had to go
   24 → 48 → 96 for the wider instances; see the correction above. The round *function* is
   still identical.)
4. **Drop the "1024-bit security" claim** unless you actually ship the 4096-bit instance. And
   even then: 1024-bit security has no threat model. 256-bit classical / 128-bit quantum is
   already past any plausible adversary; 512-bit / 256-bit-quantum is the sensible maximum.

### What does *not* change

- The `χ`-impossibility argument (still an SPN, not a Keccak variant).
- Wide-trail bounds (branch number is per-column).
- No key schedule, no tables, no inverse.
- Sponge/duplex modes, SIV profile, commitment profile.

---

## 7. Summary

**You cannot beat `c/2` with one permutation. The bound is a theorem, and it is tight.**

But the theorem is about the *ratio*, not the absolute number. Scale the state and the absolute
number scales with it, at **zero throughput cost**:

- 1024-bit state → 256-bit security
- 2048-bit state → 512-bit security ← "512×2", and it is the right call
- 4096-bit state → 1024-bit security

So the answer to "how do we pass 512?" is: **use 2048 bits of state.** Not a clever mode, not
an algebraic trick, just a wider permutation, which costs registers and nothing else.

And the answer to "should we?" is: **512 is the practical ceiling; 1024 adds cost without a useful security gain.** 512-bit
classical = 256-bit post-Grover, which is ~2^256 times harder than anything an adversary can
do. Going to 1024 buys nothing but 2× the register pressure and a much harder proof obligation.

---

## 8. References

- Bertoni, Daemen, Peeters, Van Assche, *On the Indifferentiability of the Sponge Construction*, Eurocrypt 2008. https://keccak.team/files/SpongeIndifferentiability.pdf
- Lefevre, Mennink, *Permutation-Based Hashing Beyond the Birthday Bound*, ToSC 2024. https://eprint.iacr.org/2024/407
- Chen, Lambooij, Mennink, *How to Build PRFs From Public Random Permutations*, CRYPTO 2019. https://eprint.iacr.org/2019/554
- Li, Li, Hu, Liu, *Indifferentiability of the Sponge Hash Family: New Attacks and the Optimal Construction* (VFB), ToSC 2026. https://tosc.iacr.org/index.php/ToSC/article/view/12778
- Luo, Shen, Yan, Wang, Gu, *Alternating Sponge: Low-Memory Hash with BBB Security*, 2026. https://eprint.iacr.asia/2026/707.pdf
- Lucks, *The Sum of PRPs is a Secure PRF*, Eurocrypt 2000.
- Hirose, *How to Construct Double-Block-Length Hash Functions*, 2006. https://csrc.nist.rip/groups/ST/hash/documents/HIROSE_article.pdf
- Dinur, *Combining Outputs of a Random Permutation*, 2024. https://eprint.iacr.org/2024/929
