# Non-normative conformance candidate and specification bundle

Status: **candidate, non-normative, unreviewed.** This document does not make
XHA-24 a standard and does not change the project label: experimental,
unreviewed, do not protect real data with this.

## 1. Purpose

[`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) pins a candidate
specification and its two vector files by SHA-256. This document records the
next packaging step: a runner that checks those pins and reproduces every
frozen vector, and a deterministic self-contained JSON bundle that packages the
specification text and vectors together.

Both are internal consistency tools. They make a future change visible and give
another implementation a concrete file set and command to test against. They do
not provide independent verification, a normative specification, a security
proof or a standardisation record.

## 2. Conformance candidate runner

`../scripts/conformance.js` (`npm run conformance`) checks:

1. the three SHA-256 rows in
   [`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) match
   `docs/03-spec-draft.md`, `tests/kat.json` and `rust/tests/vectors.txt`;
2. the schema of `tests/kat.json`: exactly 24 round-constant blocks, 4
   permutation records and the expected operation-record counts (12 hash, 4
   XOF, 4 MAC, 12 AEAD, 4 SIV, 4 commit, 4 SC), with every profile covered and
   all field lengths checked;
3. the record mix of `rust/tests/vectors.txt`: 48 records of the same
   operation groups plus 4 permutation records;
4. the 24 round-constant blocks are re-derived independently from the
   splitmix64 rule in the specification and match `tests/kat.json`;
5. all 48 operation vectors are reproduced by the implementation, including
   open round-trips for AEAD, SIV, commit and SC.

The runner performs 72 vector checks: 24 derived round constants, 4 permutation
records and 44 operation records (the open round-trip is part of each
sealed-record check, not a separate count). The runner prints a human summary by default, emits JSON
with `--json`, and accepts `--impl PATH` to load another CommonJS module that
exposes `permute`, `hash`, `xof`, `mac`, `seal`, `open`, `sivSeal`, `sivOpen`,
`commitSeal`, `commitOpen`, `scSeal` and `scOpen`. Missing methods, malformed
schemas or any wrong vector fail with a nonzero exit status.

The default implementation is the reference `src/index.js`. The Rust and Python
implementations are not CommonJS modules; their own test and KAT commands remain
`npm run rust:kat` and `npm run python:test`. `tests/conformance.test.js` pins
the passing counts, rejects a wrong hash output and a missing operation, and
checks manifest and record-count failure paths.

## 3. Deterministic specification bundle

`../scripts/spec-bundle.js` (`npm run spec:bundle`,
`npm run spec:bundle:check`) builds a single JSON document, format
`xha-24-spec-bundle/1`. The bundle contains:

- the candidate identifier and the fixed warning/status labels;
- the package name and version;
- a manifest with each frozen file's path, SHA-256, byte length and role;
- the full UTF-8 text of `docs/03-spec-draft.md`;
- the parsed JSON object from `tests/kat.json`;
- the full UTF-8 text of `rust/tests/vectors.txt`.

It omits timestamps, absolute paths, host names and other environment-dependent
fields, so two builds from the same working tree are byte-identical. The
committed artifact for this candidate is
[`../analysis/spec-bundle-0.2.0-candidate.4.json`](../analysis/spec-bundle-0.2.0-candidate.4.json),
99,264 bytes, SHA-256
`426c71e43a3fbe2a1dbfbd12cd38c8aa2b62738f189debd1ec3c9d7279541ba5`. It is
included in the npm package so a consumer can verify the pinned inputs without
regenerating them.

Commands:

```console
$ npm run spec:bundle          # write analysis/spec-bundle-<candidate>.json
$ npm run spec:bundle:check    # compare the artifact with a fresh build
$ node scripts/spec-bundle.js --out path/to/bundle.json
$ node scripts/spec-bundle.js --stdout
```

`spec:bundle:check` fails if the artifact is missing or differs by any byte.
Building fails if any frozen file does not match the manifest in
`18-spec-freeze-candidate.md`, so the bundle cannot silently capture an
unpinned specification or vector set.

## 4. Relationship to the freeze candidate

The bundle and runner implement and exercise the existing non-normative
candidate; they do not edit it. `docs/18-spec-freeze-candidate.md`,
`docs/03-spec-draft.md`, `tests/kat.json` and `rust/tests/vectors.txt` keep
their recorded hashes and bytes. If any frozen item changes, a new candidate
identifier is required, the manifest in `docs/18` changes in the same edit, and
the bundle artifact is regenerated under its new candidate name.

The bundle is a snapshot for reproducibility and testing, not a standards
publication. Its manifest is computed from the same files it embeds, so it can
detect accidental drift but cannot establish that the files are correct.

## 5. What this does not establish

- It is not a normative specification or a standard.
- It is not external review, independent implementation, cryptanalysis or a
  security proof.
- It does not establish constant-time execution; the conformance runner is not
  a timing test.
- It does not close the production blockers in
  [`10-production-readiness.md`](10-production-readiness.md) or the open issues
  in [`16-open-issues.md`](16-open-issues.md).
- Passing the runner means the implementation, schema, derived round constants
  and frozen vectors agree internally on this tree. The same project produced
  all of them.

## 6. Reproduction

```console
$ npm run spec:check
$ npm run conformance
$ npm run conformance -- --json
$ npm run spec:bundle:check
$ node --test tests/conformance.test.js
```

`npm run verify` runs `spec:check`, the conformance runner and the bundle check
alongside the unit tests, evidence audit, hygiene, packaging, mutation smoke
test, Python reference, bounds tests, Rust tests, Rust KAT and differential
check. The JavaScript CI job, Windows CI job and publish workflow also run
`spec:check`, `conformance` and `spec:bundle:check` as consistency gates. The
frozen candidate record in
[`18-spec-freeze-candidate.md`](18-spec-freeze-candidate.md) still describes
`spec:check` as a manual check; that describes the record's original status.
Running it in CI and `verify` now makes drift visible as an internal
consistency gate, without changing the candidate or making it normative,
independently reviewed or a standard.
