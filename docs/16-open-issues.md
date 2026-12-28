# Open issues

Status: **experimental, unreviewed, do not protect real data with this.** This
is a register of the gaps that keep XHA-24 experimental. It is not a security
claim or an assurance case. The claim-by-claim evidence is in
[`13-evidence-ledger.md`](13-evidence-ledger.md), the internal consistency
argument is in [`15-assurance-case.md`](15-assurance-case.md), and the
production gap analysis is in
[`10-production-readiness.md`](10-production-readiness.md).

## 1. Assurance

- No external cryptanalysis and no independent review. This gap is the largest.
- The specification is non-normative. [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md)
  pins a candidate and its vectors by hash, and [`19-conformance-candidate.md`](19-conformance-candidate.md)
  adds a manifest check, conformance runner and deterministic bundle, but they
  are internal consistency and packaging checks; there is no standard and no
  review.
- No deployment history, failure history or standardisation record.
- No prior-art review.

## 2. Cryptanalysis

- The permutation is a conjecture. The active-S-box bounds are relative to the
  MILP model and certify support patterns, not realisable differentials.
  Clustering, boomerang and rectangle attacks, bit-based integral analysis and
  higher-order scans at the wider widths remain open.
- The rotational-XOR and algebraic-degree results are finite negative searches,
  not proofs.
- The mode arguments are reduction sketches conditional on an ideal
  permutation. Multi-user and nonce-misuse cases are not closed.

## 3. Implementation and side channels

- No verified constant-time implementation. Fixed-versus-random timing screens
  cover one machine, one input model, 50 JavaScript workloads (2 controls and
  48 real) and the Rust keyed and plane paths at all widths. Targeted x86-64
  Flush+Reload screens of all four 64-byte S-box cache lines (`SBOX + 0`, `64`,
  `128`, `192`) at 32, 64 and 128 columns observed the expected secret-indexed
  table-line access in one table round per width (`table-round*` `|t| = 208.569`
  to `355.319` across five runs) and no evidence on those lines for table-free
  `ct-round*`, `ct-permute*` and `plane-permute*` (`|t| <= 3.54`); they cover
  one CPU and one table alignment, not key recovery, a full table-path cache
  audit or a constant-time proof. Non-S-box cache lines, a full table-path
  permutation, the `/256-H` 48-round schedule in the cache harness, other cache
  attacks, power, fault, other CPUs and engines, other failure positions,
  arbitrary malformed inputs, validation errors and masked implementations are
  untested. One wasm human `open-fail-1024` screen in the earlier r2 run was
  borderline and did not reproduce.
- Zeroization is best-effort source-level cleanup. There is no exhaustive
  erasure guarantee, no formal memory-hardening tool, and no policy for
  deployment key storage, swap or core dumps.
- The API rejects non-safe integer output lengths but doesn't impose an
  arbitrary byte cap. Callers that accept untrusted sizes must bound message,
  associated-data and output lengths themselves.

## 4. Protocol

- The AEAD, SIV and committing frames do not include a profile identifier, key
  identifier or application context. Replay protection and context binding are
  deployment responsibilities.
- SIV is deterministic. It leaks message equality under nonce reuse even when
  the plaintext is not revealed.
- `XHA-24-SC` includes a version byte and a nonce, but no profile identifier or
  downgrade policy.

## 5. Decided or closed

- `/256` stays at 24 rounds. The 26-round option was rejected and the triggers
  for reopening are recorded in
  [`14-round-count-decision.md`](14-round-count-decision.md).
- The exhaustive 69-minor MDS test, cross-profile and cross-mode rejection
  tests, mechanical evidence audit, zeroization tests, accelerator parity
  and tamper tests, and the non-normative freeze manifest check, conformance
  runner and deterministic specification bundle are implemented. The three
  consistency checks run in CI, and `spec:check` is included in
  `npm run verify`. See [`13-evidence-ledger.md`](13-evidence-ledger.md) rows
  6, 14b, 15 to 15e, 18 and 18b, and
  [`19-conformance-candidate.md`](19-conformance-candidate.md).

## 6. What would change the label

The sequence is the same as in
[`12-security-comparison.md`](12-security-comparison.md) section 7: freeze a
normative specification, obtain independent cryptanalysis, close the open
analysis and mode cases, measure constant-time behaviour on representative
platforms, and accumulate deployment time without a break. Internal checks make
the current evidence easier to reproduce. They do not add a reviewer.
