# Round-count decision: `/256` stays at 24 rounds

Status: **reopened by trigger 1**, 2026-12-14. Non-normative. `/256` still uses
24 rounds in this revision. The bounded three-byte integral moved the frontier
from 13 to 14 rounds, so the margin is 10 rounds, `24 / 14 = 1.71x`, not 1.85x.

## Decision

Keep 24 rounds for `/256` in this revision. Keep the uniform width rule
`rounds = 3*cols/4` (24, 48, 96) and the existing frozen vectors. State the
1.71x margin wherever the profile is compared, and do not describe it as
clearing 2x.

The three-byte result fires trigger 1 below. Reopening the profile in this
sprint would change every `/256` output and both frozen vector files, so the
round count is held at 24 while the trigger remains active. A future revision
must choose between accepting 24 with a recorded 1.71x margin and paying for
more rounds.

Users who want a larger margin at the narrow width should use `/256-H`
(48 rounds, 3.43x over the 14-round frontier, roughly double the permutation
cost). A move of the default profile to 26 rounds is rejected for this revision:
against a 14-round frontier it gives 12 rounds, still only 1.86x. The strict 2x
alternative is 28 rounds, which is also not adopted here.

## Why this is a decision and not a deferral

The choice was previously recorded as open. It is now closed with the following
reasoning:

- The 2x figure was a design heuristic, not a theorem, an attack bound, or an
  external acceptance criterion.
- The measured facts are: the strongest tested frontier is 14 rounds (one
  three-byte position triple, two trials), the profile is 24 rounds, and the
  exact 24-round active-S-box minimum is `f(24) = 180`. None of those facts
  change by rewriting the ratio.
- Adding rounds would add real margin, but it would also invalidate every
  `/256` digest, tag and sealed vector, break the uniform width rule, and
  require new trail bounds and fresh benchmarks. The cost is real for a
  heuristic, and it should be paid only if a trigger below fires.
- Keeping 24 while claiming 2x would be inaccurate. Keeping 24 and
  saying 1.71x is the decision taken here.

## Facts that do not depend on the choice

- Generic security is set by capacity: `c/2 = 256` bits. Neither 24 nor 26
  changes that ceiling.
- The integral margin covers one attack class. It says nothing about
  differential clustering, linear cryptanalysis, boomerang/rectangle, or the
  modes.
- `f(24) = 180` at `cols = 32` is exact in the active-S-box model: four 6-round
  windows give the lower bound, and a verified 180-active trail gives the upper
  bound. The evidence is model-relative, not a differential-probability proof.
- A 26-round trail bound has not been computed. The window table gives a floor
  of `f(7) + f(7) + f(6) + f(6) = 52 + 52 + 45 + 45 = 194`; an upper-bound
  witness would still be needed. A 28-round bound would need a longer window
  chain.
- The 24-round KATs are frozen in `tests/kat.json` and `rust/tests/vectors.txt`.
- Two extra rounds cost `2/24 = 8.3%` more permutation work. The AEAD
  throughput change has not been measured and must not be quoted as 8.3%
  without a new benchmark.
- Against the 14-round frontier, 26 rounds give 12 rounds, `26 / 14 = 1.86x`.
  The strict 2x point is 28 rounds, `28 / 14 = 2.00x`. Neither profile is
  adopted in this revision.

## Rejected option: move `/256` to 26 rounds

26 rounds would give 12 rounds of margin, `26 / 14 = 1.86x`, against the
strongest tested frontier. It is no longer the exact 2x option; that would be
28 rounds. It remains rejected because:

- It breaks the uniform `3*cols/4` width rule for one profile, or forces the
  rule to be restated for every width.
- It invalidates every `/256` KAT and both implementations' cross-check vectors
  for a heuristic, without a new cryptanalytic result.
- A 26-round trail witness and bound would have to be produced before the
  profile evidence could be described as complete.
- The 2x gate was self-imposed. Satisfying it after the fact can look like
  treating a heuristic as a security proof.
- `/256-H` already gives a conservative option at the narrow width.

26 remains documented as a rejected option and as a possible intermediate point
if a future review prefers a smaller change. It is not the default and it no
longer clears 2x.

## When to reopen this decision

Reopen if at least one of these happens:

1. Trigger 1 fired on 2026-12-14. A two-byte or stronger
   integral/division-property result reaches round 14 or beyond at `cols = 32`,
   shrinking the absolute margin. The bounded three-byte scan in `docs/06` §4c
   dies at round 14, so the margin is 10 rounds (1.71x). The trigger is active;
   the profile remains at 24 only because this revision holds the output bytes
   and vectors frozen.
2. An external reviewer, deployment standard or certification target makes 2x a
   hard acceptance gate.
3. A 26-round trail bound and witness show that the extra rounds close a
   concrete gap at an acceptable cost. Against the 14-round frontier, 26 rounds
   give 1.86x; 28 rounds are needed for 2x.
4. The uniform width rule is abandoned for an unrelated reason, so the
   compatibility cost of a special case disappears.

## Appendix: what a move to 26 would require

This is kept for a future revisit, not as pending work.

### Source

- `src/index.js`: change `PROFILES['256'].rounds` from `24` to `26`.
- `rust/src/lib.rs`: change `P256.rounds` from `24` to `26`; update the `P256H`
  comment, which currently says "double the rounds".
- The profile table passes `p.rounds`, so the permutation modules do not need a
  profile change. Changing the raw default `ROUNDS` is a separate compatibility
  decision because it also changes the round-constant table length.

### Tests and vectors

- `tests/api.test.js`: update the hard-coded `{ rounds: 24 }` expectation and
  the `3*cols/4` assertion.
- `tests/kat.json`: regenerate with `node scripts/gen-kat.js`.
- `rust/tests/vectors.txt`: regenerate with
  `node scripts/gen-rust-vectors.js`.

`/256` records that change (12): permutation (1), hash (3), xof (1), mac (1),
aead (3), siv (1), commit (1), sc (1). `roundConstants` does not change if the
raw default stays 24. `/512`, `/1024` and `/256-H` vectors do not change.

### Assurance artifacts

- Add a 26-round row to `analysis/bounds-cols32.json`, at minimum the window
  floor 194. To claim exactness, find and verify a 26-round witness with at
  most 194 active S-boxes, or close the gap with the solver.
- Add `analysis/witness-cols32-r26.json` if a witness is found and verify it
  with `node analysis/verify_trail.js`.
- Recompute the clustering budget in `docs/06-cryptanalysis.md` §7d and the
  boomerang budget in §7e at 26 rounds.
- Re-run the throughput benchmark before quoting a cost in
  `docs/09-comparison.md`.

### Documentation

Update the profile table and margin wording in `docs/03-spec-draft.md`,
`docs/04-scaling-the-bound.md`, `docs/05-implementation-notes.md`,
`docs/06-cryptanalysis.md`, `docs/09-comparison.md`,
`docs/12-security-comparison.md`, `docs/13-evidence-ledger.md`, `README.md`,
`analysis/README.md`, `rust/README.md` and `CHANGELOG.md`.
