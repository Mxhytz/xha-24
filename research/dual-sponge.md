# XHA-24-DS: a coupled dual-lane sponge

Status: **hypothesis and prototype.** Not reviewed, not part of the public API,
and not claimed to be secure.

## 1. Question

The single-lane sponge has one state and one permutation call per absorbed
block. Its generic security is capped by the capacity at `c/2`. Coupling two
states is a cheap way to ask whether multi-block diffusion can be improved
without changing the permutation, and whether a second lane provides any
hedge against single-lane state recovery.

This note records the first experiment. It does not claim a security gain. A
different construction with a known 2c/3 target is discussed in
`docs/04-scaling-the-bound.md`; that is not this prototype.

## 2. Construction

Two states `A` and `B`, each `4*cols` bytes. Rate `r = 2*cols` bytes.

```
A[rate] = 0xE1            lane tag
B[rate] = 0xE2

for each message block M:
    A[0..r) ^= M
    B[0..r) ^= M
    pi(A)
    pi(B)
    (A, B) <- crossMix(A, B, r)

finalise:
    xor len64(message) into the capacity of both lanes, at different offsets
    pi(A); pi(B)
    crossMix(A, B, r)
    output block = A[0..r) XOR B[0..r)
```

`crossMix` is a bijective Feistel-like map on the two rate halves:

```
for i in 0..r):
    x = A[i]
    y = B[(i + 1) mod r]
    A[i] = y
    B[i] = x XOR rotl8(y, 1)
```

It is linear over GF(2). The permutation supplies the nonlinearity. The one-byte
offset prevents the lanes from staying byte-aligned, and the lane tags prevent
the two states from starting equal.

## 3. What was measured

`npm run research` runs five deterministic tests:

| Check | Result |
|---|---|
| Output length and determinism at `cols = 32, 64, 128` | Pass |
| Different messages and lengths diverge | Pass |
| `crossMix` is bijective on random states | Pass |
| Single-bit input flips change about half the output bits | Average ratio 0.502 over 8 flips at `cols = 32` |
| Multi-block messages are handled and differ from the single sponge | Pass |

The diffusion ratio is a property of this prototype on one input size. It is not
a differential bound and does not imply avalanche for all inputs.

## 4. What was not measured

- No differential or linear trail bound.
- No collision, preimage or second-preimage attack.
- No integral, rotational, boomerang or algebraic analysis.
- No multi-user or related-key analysis.
- No timing or cache measurement.
- No independent review.

The prototype has two lanes, but that does **not** mean twice the security. Each
lane still has its own capacity, and the coupling is a linear map between them.
A security argument would have to show that the coupling does not create a
new invariant or a cheaper state-recovery path. That argument does not exist.

## 5. Cost

Two permutation calls per absorbed block plus two at finalisation, compared with
one per block for the single-lane sponge. The expected asymptotic cost is about
2x per byte. The prototype is written for clarity, so wall-clock numbers from it
are not a benchmark.

## 6. Why it is not in `src/`

The public API is a single permutation and a single sponge. Adding a second
primitive without an argument, vectors and review would make the security story
harder to read, not stronger.
