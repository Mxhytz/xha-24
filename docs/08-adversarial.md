# XHA-24 adversarial evaluation, round 1: mode level

Status: **experimental, unreviewed, do not protect real data with this.**

This is the first Step 5 artifact. It attacks the mode, not the permutation.
The permutation battery is in `06-cryptanalysis.md`; the mode reductions are in
`07-mode-security.md`. This document records what was executed, what happened,
and what the result does and does not mean.

Every check has a positive control. A test that only shows "the attack failed"
is not evidence, because the test could be wrong. The nonce-reuse check breaks
the plain AEAD first, then shows the SIV profile does not have that failure. The
domain-separation check shows a deliberately broken padding collides before
showing the real padding does not.

The executable form is `tests/mode-attacks.test.js` (16 tests). Run it with the
rest of the suite:

```console
$ npm test
```

## 1. Nonce reuse

### 1.1 The plain AEAD

`XHA-24-A` is nonce-respecting. Reusing `(K, N)` for two different messages
reuses the first rate block of keystream. For two messages `M1`, `M2` of at most
one rate block:

```
C1 ⊕ C2 = M1 ⊕ M2
```

The test asserts this exactly at `/256`, `/512` and `/1024`, and recovers `M1`
from `M2` and the ciphertexts. This is a real break of confidentiality under
nonce reuse, as expected for a nonce-based AEAD.

For messages longer than one rate block, the leak stops after the first block.
The duplex absorbs the ciphertext into the rate after each block, so once `C1`
and `C2` differ, the states diverge and the keystreams diverge. The test checks
both halves of that statement:

- the first rate block is still a two-time pad;
- the remaining blocks are not.

That distinction matters. It would be wrong to say "nonce reuse leaks the whole
message" for this construction, and equally wrong to say the leak is harmless.
The first block alone is enough to recover plaintext when one message is known
or has redundancy.

### 1.2 The SIV profile

`XHA-24-S` derives `T = MAC(K1, N ‖ AD ‖ M)` and uses `T` as the nonce of the
raw duplex. Different messages produce different tags, so the keystream differs
from the first block. The test asserts:

- the tags differ;
- the ciphertext XOR is not the plaintext XOR.

Reusing `(K, N, M)` reproduces the same output by design. That leaks message
equality, which is the documented MRAE behaviour, not a break.

## 2. Commitment field stripping

`XHA-24-C` outputs `C ‖ Kcom`, where `C` is a complete `XHA-24-A` ciphertext.
Removing the last `2n` bits leaves `C`, and `xha.open` accepts it:

```js
const committed = xha.commitSeal(p, K, N, AD, M);
const stripped  = committed.subarray(0, committed.length - 2 * tagBytes);
xha.open(p, K, N, AD, stripped);       // returns M
xha.commitOpen(p, K, N, AD, stripped); // returns null
```

This is not a break of the CMT reduction in `07-mode-security.md` §7. The
reduction says that a verifier who checks `Kcom` cannot be fooled into accepting
two different tuples. It does not say the commitment field is self-authenticating
or that a protocol cannot be downgraded.

It is a usage constraint, and a sharp one:

- the verifier must call `commitOpen`, not `open`;
- a protocol must not accept both `XHA-24-A` and `XHA-24-C` for the same value;
- the format needs separate protocol context or a version byte.

The test also checks the other direction: a plain AEAD ciphertext is rejected by
`commitOpen`, because the last `2n` bits are parsed as the commitment and the
remaining body no longer verifies as AEAD.

The `XHA-24-SC` profile removes the downgrade surface rather than
documenting it: the frame starts with a version byte and carries the nonce, and
the commitment uses a separate domain. `scOpen` rejects `S` and `C` outputs,
and `sivOpen` / `commitOpen` reject `SC` outputs. All four directions are tested
in `tests/modes.test.js`.

## 3. Domain separation

The real padding places the domain byte at the end of the data and the `0x80`
terminator at the end of the block, so changing the domain changes exactly one
byte. The test uses a deliberately broken `brokenPad` that ignores the domain
argument and always writes `0x01`. That function collides across domains, which
shows the check can detect the failure. The real `pad` does not collide for the
same input, including across a public domain and the internal AEAD marker
`0x11`.

The exhaustive version of this check is already in `tests/primitives.test.js`, which
covers every length in `[0, 3r+2]` for every public domain and the internal
markers `0x11`, `0x12`, `0x13`.

## 4. What this round does not cover

- **Partitioning oracle.** No crafted multi-key ciphertext was constructed. The
  commitment field makes the matching condition a collision in `H`, but the
  generic multi-key search itself is not implemented.
- **Multi-user security.** Not analyzed or tested.
- **Length extension.** The sponge argument says the capacity is hidden, so the
  classic Merkle-Damgard extension does not apply. A positive control on a toy
  MD construction now executes the attack, and a digest-only sponge attempt
  fails. That is a check on state exposure, not a proof that no extension attack
  exists. See §5.
- **Tag truncation forgery cost.** The API rejects truncated tags. The
  combinatorial forgery bound is documented in `07-mode-security.md` §4.3, but
  no truncated-tag variant is exposed for measurement.
- **Side channels.** Fixed-versus-random timing tests at 20,000 samples found
  no class-dependent timing on one machine for the Rust keyed and direct plane
  paths at 32, 64 and 128 columns, the `/256-H` profile, the table path and tag
  comparison, and 50 JavaScript public-API workloads (2 controls and 48 real)
  on the native, WebAssembly and pure tiers: controls, `permuteCT`, `seal`,
  `open`, SIV/commit/SC seal/open and `open-fail-*` at all four profiles,
  SIV/commit/SC failure screens at `/256`, malformed SC version and short
  frames at `/256` and `/1024`, and `ctEqual` (`docs/17-side-channel.md`). The
  largest real `abs(t)` across the six r3 runs was 4.08 (pure human
  `seal-256h`), below the 4.5 screening threshold; an earlier r2 wasm human
  `open-fail-1024` cell was borderline (`t = -4.76`) and did not reproduce in
  the JSON run (`1.25`) or a targeted 60,000-sample repeat (`-1.88`). They are
  not a proof: other failure positions, arbitrary malformed inputs, validation
  errors and masked implementations are untimed, the JavaScript runs were not
  affinity-pinned, other CPUs and engines are untested, AES-NI is assumed
  data-independent rather than tested, and the pure-JS `hash`/`xof` paths still
  default to the table path. The table path's cache risk is not hypothetical: a
  targeted x86-64 Flush+Reload test of the 64-byte S-box line at `SBOX + 128`
  observed the expected secret-indexed table-line access in one table round at
  32 columns (`table-round` `t = 348.92` and `343.338`) and no evidence on that
  line for table-free `ct-round` and `plane-permute` (`|t| <= 1.92`). That
  covers one CPU, one line and one round; it is not key recovery, a full cache
  audit or a constant-time proof. Best-effort zeroization and scratch cleanup
  exist across tiers but are not an exhaustive-erasure guarantee
  (`docs/17-side-channel.md` section 9).
- **External review.** None.

## 5. Test inventory

`tests/mode-attacks.test.js`:

| Check | Count |
|---|---|
| Plain AEAD nonce reuse, first-block recovery | 3 profiles |
| Plain AEAD nonce reuse, leak stops after one block | 3 profiles |
| SIV nonce reuse, tag and keystream change | 3 profiles |
| Commitment stripping and parser rejection | 6 (2 per profile) |
| Domain separation with broken positive control | 1 |
| Length-extension positive control and sponge state check | 1 |

Total: 17 tests. The suite total is now 239, including seven optional
WebAssembly tier tests in `tests/wasm.test.js`, two pure-JavaScript wipe tests
in `tests/wipe.test.js` and nine non-normative conformance runner and
specification-bundle tests in `tests/conformance.test.js`.
