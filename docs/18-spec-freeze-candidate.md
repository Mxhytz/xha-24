# Specification freeze candidate: 0.2.0-candidate.4

Status: **candidate, non-normative, unreviewed.** This document does not freeze
XHA-24 as a standard and does not change the project label: experimental,
unreviewed, do not protect real data with this.

## 1. Purpose

This is a hash-pinned snapshot of the current specification and its vectors. It
exists so that a later change can be detected, not so that the current design
can be called stable. The base document is
[`03-spec-draft.md`](03-spec-draft.md); this file records what is pinned, what
is deliberately not pinned, and how to check the pin.

The candidate identifier is **XHA-24 spec 0.2.0-candidate.4**, dated
2026-12-18. It corresponds to package version 0.2.0. Candidate.4 changes only
specification prose: item 8 of `docs/03-spec-draft.md` now records the
plane-resident bitsliced fallback at every supported width and the optional
portable WebAssembly tier, plus the wider scope of untimed dispatch. No output
byte or frozen vector changed.

## 2. What is frozen in this candidate

| Item | Frozen value |
|---|---|
| State layout | 4 rows of `cols` bytes, row-major |
| Rate / capacity | `2 * cols` bytes each |
| Key / nonce / tag | `cols` bytes each |
| Profiles | `/256` = 32 cols, 24 rounds; `/256-H` = 32 cols, 48 rounds; `/512` = 64 cols, 48 rounds; `/1024` = 128 cols, 96 rounds |
| Round function | Add round constant, AES S-box, ShiftRows offsets `(0, 1, 2, 3)`, AES MixColumns `[2,3,1,1]` |
| Round constants | splitmix64 stream, full-state block per round, as specified in §2.5 |
| Padding | `pad10*1` with the domain byte immediately after the message |
| Domain bytes | Hash `0x01`, XOF `0x02`, MAC `0x03`, AEAD markers `0x11`/`0x12`/`0x13`, KDF `0x06`, commit `0x07`, SC commit `0x08` |
| Mode framing | The byte layouts in §3 of the specification, including the `XHA-24-SC` version byte `0x01` |
| Vectors | Every entry in `tests/kat.json` and every record in `rust/tests/vectors.txt` |

If any of these changes, the candidate is superseded. It is not edited in
place.

## 3. Manifest

SHA-256, lowercase hexadecimal:

| File | SHA-256 | Role |
|---|---|---|
| `docs/03-spec-draft.md` | `fe2c8a93786c31365094ef5eceb55a8a45b2ed7bd2bea4afd00016c295d70f72` | Specification text, v0.2 |
| `tests/kat.json` | `a1468234212434557a8f986207e8f8b2da79d8529ca8a5f9bdfee52877209dab` | Primary vectors: 24 round-constant blocks and 48 operation records |
| `rust/tests/vectors.txt` | `f16b2a1b699dcebb6238cc9bd5ae20612e4893034fcd78bc601f08542f5e5887` | Second implementation's expected values, 48 records |

Candidate.4 re-pins only `docs/03-spec-draft.md`. The two vector files are
byte-identical to candidate.3 (and candidate.2 and candidate.1), so their hashes
did not change.

The hashes pin the artifacts as bytes. The prose in `03-spec-draft.md` is not
normative, and a wording correction that does not change behaviour still
requires a new candidate identifier so the manifest stays accurate.

### 3.1 Recomputing the manifest

PowerShell:

```console
$ Get-FileHash -Algorithm SHA256 docs/03-spec-draft.md
$ Get-FileHash -Algorithm SHA256 tests/kat.json
$ Get-FileHash -Algorithm SHA256 rust/tests/vectors.txt
```

POSIX:

```console
$ sha256sum docs/03-spec-draft.md tests/kat.json rust/tests/vectors.txt
```

Regenerating the vectors must reproduce the same hashes:

```console
$ npm run kat
$ npm run rust:kat
$ npm run spec:check
```

If a regenerated file differs, stop: the candidate no longer describes the
code, and the difference is a design or implementation change that needs its
own record. `npm run spec:check` recomputes the manifest; it is a manual check,
not a per-push gate.

## 4. What was reconciled

The candidate is not a new proof. It records the consistency checks that tie
the specification to the implementation on 2026-12-14:

- The profile table in §1 matches `src/index.js` and `rust/src/lib.rs`.
- The state, rate and capacity arithmetic `4 * cols` / `2 * cols` / `2 * cols`
  matches both implementations.
- The S-box, ShiftRows offsets, MixColumns matrix and round-constant schedule
  in §2 match `src/permutation.js`, `rust/src/permutation.rs` and the frozen
  round-constant vectors.
- The domain table in §3.10 matches `src/sponge.js`.
- Padding and the mode frames in §3 match the JavaScript modules and the KATs.
- The second implementation reproduces all 48 operation vectors, and the
  Python implementation written from the specification reproduces all 72
  entries.
- `npm run evidence` audits the recorded vectors against the claim set.

These checks were performed by the same project. They establish internal
consistency, not independence.

## 5. What is not frozen

- **Security.** No claim in §4 of the specification is earned by this
  candidate. The permutation remains a conjecture and the mode arguments
  remain conditional on an ideal permutation.
- **Cryptanalytic conclusions.** The integral, differential, rotational-XOR,
  degree and clustering results can be extended or revised without changing
  the byte contract.
- **The 24-round decision.** The profile round counts are frozen for this
  candidate. [`14-round-count-decision.md`](14-round-count-decision.md) records
  the triggers that would reopen the decision; reopening produces a new
  candidate.
- **Implementation details.** Language, code generation, API shape, CLI,
  error messages, zeroization strategy and performance are not part of the
  byte contract.
- **Key management.** [`11-key-and-nonce-management.md`](11-key-and-nonce-management.md)
  is guidance, not an enforced protocol.
- **Performance.** Throughput numbers in [`09-comparison.md`](09-comparison.md)
  are measurements, not part of the specification.
- **Review status.** There is no external review, no standardisation and no
  deployment history.

## 6. Change control

1. Any change to a frozen item increments the candidate identifier, for
   example `0.2.0-candidate.4`.
2. Any change to output bytes is a new algorithm name, not a revision of this
   one. `docs/02-plan.md` §5.5 already states that rule.
3. Regenerate both vector files and update the manifest in the same change.
4. Do not edit `tests/kat.json` or `rust/tests/vectors.txt` by hand. They are
   generated.
5. Record the reason for the change in `CHANGELOG.md` and, if it affects a
   security claim, in the evidence ledger.

## 7. What would make it normative

At minimum:

1. independent review of the permutation, the modes and the code;
2. resolution or explicit acceptance of every open question in
   [`03-spec-draft.md`](03-spec-draft.md) §5;
3. an explicit decision that the byte contract will not move;
4. at least one independent implementation reproducing the vectors;
5. a published, versioned package of the specification and vectors.

This candidate is none of those things. It is a checkpoint that makes the next
change visible.

## 8. Non-claims

- This is not a standard and is not normative.
- It is not evidence that XHA-24 is secure.
- It does not claim assurance superior to AES, SHA-2, SHA-3, ChaCha20 or
  BLAKE3.
- It does not make the project production-ready.
- It can be withdrawn or superseded without notice.
