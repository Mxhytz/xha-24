# Security comparison with AES, SHA-2, SHA-3 and BLAKE3

Status: **not a claim of superiority.** This document separates four questions
that are often collapsed into the word "security": bit-level targets,
assurance, mode properties, and implementation resistance. XHA-24 can compete on
some of them and loses badly on others.

## 1. What "compete in security" can mean

| Question | XHA-24 answer |
|---|---|
| Does it aim at a larger bit-level target? | Yes, at `/512` and `/1024`, conditional on the permutation |
| Does it have more assurance? | No. Far less. |
| Does it have stronger mode properties? | It has misuse resistance and commitment as first-class profiles |
| Is it more resistant to side channels? | No. It is weaker, especially in Rust. |
| Is it faster? | No. With the optional native addon, `/256` is about 1.5x to 2.2x slower than AES-256-GCM and the wider profiles 3x to 13x slower; the portable WebAssembly tier is about 3.4x to 9.4x slower than the addon, and pure JavaScript is about 82x to 391x slower than AES-256-GCM (about 21x to 71x slower than the addon). |
| Is it standardised or deployed? | No. |

A claim such as "XHA-24 is more secure than AES-256" is therefore not meaningful
without naming the axis. The defensible statement is narrower: XHA-24 targets a
larger generic security level at its wider profiles and offers mode properties
that AES-GCM and ChaCha20-Poly1305 do not, but it has no comparable assurance.

## 2. Bit-level targets

These are targets under the sponge assumption, not proven properties of the
permutation. Collision is `min(n/2, c/2)`, preimage is `min(n, c/2)`.

| Primitive | Digest or tag | Collision target | Preimage target |
|---|---|---|---|
| AES-256-GCM | 128-bit tag | 128-bit integrity | 256-bit key |
| SHA-256 | 256-bit | 128-bit | 256-bit |
| SHA3-256 | 256-bit | 128-bit | 256-bit |
| BLAKE3 | 256-bit | 128-bit | 256-bit |
| XHA-24/256 | 256-bit | 128-bit | 256-bit |
| XHA-24/512 | 512-bit | 256-bit | 512-bit |
| XHA-24/1024 | 1024-bit | 512-bit | 1024-bit |

`/512` and `/1024` target collision and preimage levels above AES-256 and
SHA-256. Those targets follow from the design's arithmetic and say nothing about
assurance. No adversary has been shown to need more generic work against
any of these primitives, and no independent cryptanalysis of XHA-24 exists.

## 3. Assurance

Assurance is the part that cannot be bought with a larger state.

| Factor | AES-256-GCM | SHA-256 | SHA3-256 | BLAKE3 | XHA-24 |
|---|---|---|---|---|---|
| Standard | FIPS 197, SP 800-38D | FIPS 180-4 | FIPS 202 | No FIPS, broad deployment | None |
| Public analysis | Decades | Decades | Since 2007, SHA-3 competition | Since 2020, younger | None outside this repository |
| External review | Extensive | Extensive | Extensive | Substantial for its age | None |
| Deployment | Everywhere | Everywhere | Broad | Growing | None |
| Failure history | Well catalogued | Well catalogued | Well catalogued | Short but studied | Unknown |
| Assurance level | High | High | High | Moderate to high | Low |

XHA-24 is a single designer's construction with reproducible evidence. The
evidence makes the claims checkable. It does not make them independent.
Independent review is the largest gap, and testing does not close it.

## 4. Mode properties

This is the one axis where XHA-24 has a real design difference.

| Property | AES-256-GCM | ChaCha20-Poly1305 | XHA-24-SC |
|---|---|---|---|
| Nonce misuse resistance | No | No | SIV-based, leaks equality only |
| Key commitment | No | No | CMT-1 and CMT-4, reduced to hash collision |
| Includes the nonce in the frame | No | No | Yes, with a version byte |
| Separate hash, MAC, KDF and AEAD | Separate designs | Separate designs | One permutation, domain separated |
| Tag length | 128-bit typical | 128-bit | 256 to 1024-bit |

These are construction properties, conditional on the permutation and the mode
arguments in `docs/07-mode-security.md`. They do not make XHA-24 more secure in
the assurance sense. They make it answer different questions.

AES-GCM's nonce-reuse failure is catastrophic and well known. XHA-24's plain
AEAD has a similar first-block leak, which is executed and documented in
`docs/08-adversarial.md`. The SIV and `XHA-24-SC` profiles are the response.

## 5. Implementation resistance

- AES-256-GCM usually runs on AES-NI, which is constant-time by construction for
  the round function. SHA-256 and SHA-3 have hardware or highly optimised
  constant-time implementations.
- BLAKE3 is designed for software and has no S-box table, so it avoids the
  classic cache-timing risk.
- XHA-24 keyed modes default to a table-free permutation in both the
  JavaScript reference and the Rust port. On x86-64 CPUs with `aes`, `sse4.1`
  and `avx`, Rust dispatches to AES-NI at every profile width; without those
  features Rust keyed modes fall back to the plane-resident bitsliced
  permutation at every supported width (32, 64 and 128 columns), with the
  scalar table-free path only for unsupported widths. The optional N-API addon
  gives the JavaScript API the same AES-NI dispatch; when the addon is absent
  or disabled, the optional portable WebAssembly tier runs the same Rust core
  through a SIMD128-vectorised plane-resident path for whole-message
  operations with no AES-NI path, and otherwise pure JavaScript is the
  fallback. An engine without SIMD128 falls back to pure JavaScript. No XHA-24
  path is a verified constant-time implementation: there is no masked arithmetic,
  no proof and only a narrow cache screen. Fixed-versus-random timing tests at
  20,000 samples cover the Rust keyed and direct plane paths at 32, 64 and 128
  columns, the `/256-H` profile, the table path and tag comparison, and 50
  JavaScript public-API workloads (2 controls and 48 real) on the native,
  WebAssembly and pure tiers (controls, `permuteCT`, `seal`, `open`,
  SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC
  failure screens at `/256`, malformed SC version and short frames at `/256`
  and `/1024`, and `ctEqual`; `docs/17-side-channel.md`). Across the six r3
  runs every real workload stayed below the screening threshold, positive controls
  were detected, and the largest real `abs(t)` was 4.08. In the earlier r2 run
  one wasm human `open-fail-1024` cell was borderline (`t = -4.76`) and did not
  reproduce in the JSON run (`1.25`) or a targeted 60,000-sample repeat
  (`-1.88`). The JavaScript runs were not affinity-pinned, other failure
  positions, arbitrary malformed inputs, validation errors and masked
  implementations are untimed, other engines and CPUs are untested, and the
  AES-NI path trusts the hardware AES unit to be data-independent. Separate
  targeted x86-64 Flush+Reload tests directly observed the expected
  secret-indexed S-box cache-line access in the table path on all four 64-byte
  S-box cache lines at 32, 64 and 128 columns (`table-round*` `|t| = 208.569` to
  `355.319` across five runs), while table-free one-round and full scalar/plane
  permutation workloads showed no evidence on those lines (`|t| <= 3.54`).
  They cover one CPU and one table alignment, are not key recovery, a full
  table-path cache audit or a constant-time proof, and leave non-S-box cache
  lines, a full table-path permutation, the `/256-H` 48-round schedule in this
  harness, Prime+Probe and other CPUs and engines untested.
  Hash and XOF use the AES-NI path in Rust and the addon, the SIMD128 plane
  path in the WebAssembly tier, and keep the table path in pure JavaScript and
  as Rust's table fallback because their input is public.
- XHA-24's AES-NI path is x86-64-specific and the JavaScript addon is an
  optional, platform-specific binary. Hosts without those features fall back to
  the portable WebAssembly tier, which is about 3.4x to 9.4x slower than the
  addon, or to pure JavaScript; neither reaches 400 MiB/s on this permutation.
  Built-in tiers also perform best-effort source-level zeroization of selected
  secret buffers, failed-open outputs and the WebAssembly linear-memory scratch
  region (`docs/17-side-channel.md` section 9); these wipes are not an
  exhaustive-erasure guarantee and do not change the implementation-resistance
  comparison above.

On side channels, XHA-24 loses to all four baselines.

## 6. Performance

The measured comparison is in `docs/09-comparison.md`. The summary:

- On this machine, with the optional JS addon or Rust, the `/256` hash runs at
  about 486 to 498 MiB/s and the keyed seal at 421 to 433 MiB/s against
  711 MiB/s for AES-256-GCM, so about 1.5x to 1.7x slower. The wider profiles
  are about 3x to 13x slower (`docs/09-comparison.md`). The speed comes from the
  AES unit, which GCM also uses, not from a design advantage. The portable
  WebAssembly tier records 51.79 MiB/s hash and 46.92 MiB/s seal at `/256`
  (medians on a 64 KiB message), far below 400 MiB/s; pure JavaScript runs at
  8.70 and 6.12 MiB/s in the 2026-12-22 r2 run and across profiles and
  operations is about 82x to 391x slower than AES-256-GCM (about 21x to 71x
  slower than the addon).
- The keyed default costs about twice the table path in pure JavaScript. In
  Rust, AES-NI CPUs run faster than the table permutation at every width;
  without AES-NI keyed modes use the plane-resident bitsliced path at every
  supported width, with the scalar table-free path only for unsupported widths.
  The WebAssembly tier has no AES-NI path and runs the SIMD128 plane path,
  about 5.4x to 9.2x faster than pure JavaScript and 3.4x to 9.4x slower
  than the addon. The cost comes from removing secret-indexed table loads from
  the source.
  Fixed-versus-random timing tests of the Rust keyed and direct plane paths at
  20,000 samples found no class-dependent timing across 32, 64 and 128 columns,
  the `/256-H` profile, the table path and the tag comparison; 50 JavaScript
  public-API workloads (2 controls and 48 real) on the native, WebAssembly and
  pure tiers also found no evidence in all six r3 runs. One wasm human
  `open-fail-1024` screen in the earlier r2 run was borderline (`t = -4.76`)
  and did not reproduce in the JSON run (`1.25`) or a targeted 60,000-sample
  repeat (`-1.88`). They are not a constant-time proof, cover one machine and
  one input model, test cache timing at 20,000 samples only on the four S-box
  cache lines in separate targeted Flush+Reload tests (one table round per width
  and full table-free permutations, not a full table-path permutation), do not
  cover other failure positions or arbitrary malformed inputs, leave the
  JavaScript runs unpinned, and trust AES-NI rather than measuring it
  (`docs/17-side-channel.md`).
- BLAKE3 is faster still, and parallel.

XHA-24 has no assurance argument to set against those numbers, and the wider
profiles do not win on speed either. A larger state and more rounds are the
cost of its bit-level targets.

## 7. What would be required to compete on assurance

There is no shortcut. The minimum credible sequence is:

1. Freeze a normative specification and publish immutable vectors. A
   non-normative hash-pinned candidate exists in
   [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md), but the
   normative freeze remains open.
2. Obtain independent cryptanalysis of the permutation and the modes.
3. Close the exact trail bounds, then add boomerang, clustering and bit-based
   integral analysis. The one-byte, two-byte and bounded three-byte integral
   scans, the fixed-delta rotational-XOR scan and the 10-bit algebraic-degree
   spot check in `docs/06-cryptanalysis.md` are a start, not a closure. The
   three-byte scan moves the `/256` frontier from 12 to 14 rounds, so the 2x
   margin is not met there.
4. Measure the implementation with dudect or an equivalent tool, and close the
   gaps. The Rust keyed and plane paths at all widths and 50 JavaScript
   public-API workloads (2 controls and 48 real) on the native, WebAssembly and
   pure tiers have a first measurement (`docs/17-side-channel.md`), but other
   failure positions, arbitrary malformed inputs, validation errors, other
   platforms and engines, a masked implementation, broader cache coverage
   beyond the one-line Flush+Reload screen, and a measurement of the AES unit's
   data independence are still missing.
5. Add multi-user and nonce-misuse arguments for the modes.
6. Publish the results, including negative ones, and wait for others to attack
   them.
7. Accumulate years without a break after publication.

Until items 1 to 4 are complete, the label is experimental research, not
a competitor to AES, SHA or BLAKE3 in assurance. `docs/13-evidence-ledger.md`
records the status of each claim and the scope of each scan.

## 8. What XHA-24 can legitimately claim now

- A single permutation behind hash, XOF, MAC, KDF, AEAD, SIV, commit and the
  `XHA-24-SC` frame, with domain separation and frozen vectors.
- Bit-level targets of 256, 512 and 1024 bits at the three widths, plus a
  high-margin 48-round profile at 256 bits.
- Misuse-resistant and committing modes as first-class profiles.
- Reproducible analysis scripts and a second implementation that agrees on
  vectors and randomised differential records.
- Exact active-S-box witnesses at 5, 6, 7, 12 and 24 rounds, plus negative
  rotational-XOR, algebraic-degree and clustering-budget scans, two-byte and
  bounded three-byte integral scans and an even-split boomerang budget with
  stated limits. The three-byte scan tightens the `/256` integral margin to 10
  rounds (1.71x).
- A documented list of what is not established, including a claim-by-claim
  evidence ledger.

## 9. Current claim

XHA-24 can compete on defined bit-level targets and mode features. It cannot
compete on assurance, standardisation, side-channel resistance or speed. Saying
otherwise would be false, and the tests in this repository would not make it
true.
