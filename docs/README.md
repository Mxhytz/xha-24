# Documentation

XHA-24 is an experimental research design. The documents are grouped by what
they do: design, implementation and analysis, evidence, and operations. They can
be read in order, or by following the index below.

The short label still applies everywhere: **experimental, unreviewed, do not
protect real data with this.**

## Design and specification

| Document | Contents |
|---|---|
| [`01-research.md`](01-research.md) | Survey of AES-GCM, AES-SIV, SHA-2, SHA-3 and ChaCha20-Poly1305 and the design constraints derived from them. |
| [`02-plan.md`](02-plan.md) | The five-step design plan, gates and resolved parameters. |
| [`03-spec-draft.md`](03-spec-draft.md) | Draft specification: state, permutation, padding, domain separation, modes and `XHA-24-SC`. Kept in sync with the code. Non-normative. |
| [`04-scaling-the-bound.md`](04-scaling-the-bound.md) | Why a sponge cannot exceed `c/2` security and why the design stops at 2048 bits. |
| [`14-round-count-decision.md`](14-round-count-decision.md) | Why `/256` stays at 24 rounds, why 26 was rejected, and what would reopen the decision. |
| [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) | Non-normative hash-pinned snapshot of the v0.2 specification and both vector files. |
| [`19-conformance-candidate.md`](19-conformance-candidate.md) | Non-normative conformance runner and deterministic specification/vector bundle; internal consistency only. |

## Implementation and analysis

| Document | Contents |
|---|---|
| [`05-implementation-notes.md`](05-implementation-notes.md) | What building the implementation changed, including the ShiftRows design error and its correction. |
| [`06-cryptanalysis.md`](06-cryptanalysis.md) | Symmetries, invariant subspaces, integrals, differential trails, rotational-XOR, algebraic degree and clustering budget, with positive controls. |
| [`07-mode-security.md`](07-mode-security.md) | Reduction sketches for the sponge, duplex, SIV, commitment and `XHA-24-SC`, with explicit assumptions. |
| [`08-adversarial.md`](08-adversarial.md) | Executed mode-level attacks, results and limits. |
| [`09-comparison.md`](09-comparison.md) | Measured throughput and feature comparison against AES-GCM, SHA-2, SHA-3 and ChaCha20-Poly1305, including where XHA-24 loses. |

## Evidence and assurance

| Document | Contents |
|---|---|
| [`13-evidence-ledger.md`](13-evidence-ledger.md) | Claim-by-claim status (proven, measured, argued or open), evidence and scope, plus open gaps and what would improve the evidence. |
| [`15-assurance-case.md`](15-assurance-case.md) | The internal consistency claim, trust chain, evidence map, assumptions not discharged and falsification conditions. |
| [`16-open-issues.md`](16-open-issues.md) | The gaps that keep the project experimental, on one page. |

## Operations and side channels

| Document | Contents |
|---|---|
| [`10-production-readiness.md`](10-production-readiness.md) | Why the project is not production ready, the gap matrix, and what would change the label. |
| [`11-key-and-nonce-management.md`](11-key-and-nonce-management.md) | Conservative key generation, separation, rotation and nonce policy. Guidance only; the API does not enforce it. |
| [`12-security-comparison.md`](12-security-comparison.md) | What competing in security would mean against AES-256, SHA-256, SHA-3 and BLAKE3, and where XHA-24 loses. |
| [`17-side-channel.md`](17-side-channel.md) | Fixed-versus-random timing measurements for the Rust and JavaScript tiers, plus bounded zeroization and scratch cleanup. Timing screens are not a constant-time proof; wipes are not an exhaustive-erasure guarantee. |

## How to read the evidence

Three kinds of statement appear throughout, and they are not interchangeable:

| Kind | Meaning |
|---|---|
| Tested | A property is checked by `npm test` or a script in `scripts/`. Reproducible on any machine with Node 20 or later. |
| Measured | A bound or throughput number comes from a recorded run. The inputs and command are named so the result can be reproduced. |
| Argued | A security statement is a reduction sketch or a citation. It is conditional on an ideal permutation, and the condition is stated where it is used. |

The permutation is not proven. No claim in these documents is evidence that
XHA-24 is safe to deploy. See [`../SECURITY.md`](../SECURITY.md).

## Related material

- [`../STRUCTURE.md`](../STRUCTURE.md): full repository map.
- `analysis/README.md` (repository-only): MILP bounds, trail witnesses and
  cryptanalysis scripts.
- `research/README.md` (repository-only): one isolated dual-lane sponge
  prototype.
- `rust/README.md` (repository-only): the second implementation for
  cross-checking and measurement.
