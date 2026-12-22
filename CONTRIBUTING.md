# Contributing

XHA-24 is a research repository. Changes are judged on whether they make a claim
more precise or the evidence easier to reproduce, not on whether they add
features.

## Before you start

Read [`docs/README.md`](docs/README.md), then the document that covers the area
you want to change. The specification in `docs/03-spec-draft.md` is kept in sync
with the code; a change to behaviour is a change to the spec in the same pull
request.

## Requirements

- Node.js 20 or later for the reference implementation and tests.
- Rust stable for the second implementation and its KAT harness.
- Python 3.9 or later with `ortools` only if you are changing the MILP bounds.

## What a change must include

- **Tests.** New behaviour needs a test that fails before the change. Bug fixes
  need a regression test. Prefer a deterministic generator over randomness, so a
  failure can be reproduced from the seed.
- **Vector updates, deliberately.** If a change alters output, regenerate the
  KATs with `npm run kat` and the Rust vectors with `npm run rust:kat`, and say
  in the pull request that the frozen values changed and why.
- **Documentation.** If the change affects a claim, update the claim table in
  `README.md` and the relevant document. If it affects a bound or a measurement,
  give the command that reproduces it.
- **Both implementations.** The Rust port exists to cross-check the reference.
  A change to the permutation, sponge or a mode should be reflected there, or
  the pull request should say why it is not.

## Style

- The reference implementation favours being obviously correct over being fast.
  Do not add an optimisation without a measurement and a test.
- Comments explain why, not what. A comment that restates the next line should
  be removed.
- Markdown uses plain hyphens and colons. Do not use em dashes.
- Keep the experimental label. It is not a formality.

## Checks

Run these before opening a pull request:

```console
npm test
npm run check
cargo test --release --manifest-path rust/Cargo.toml --lib
npm run rust:kat
```

`npm run check` verifies repository hygiene: no em dashes, every referenced
document exists, and the generated files are present.

## Claims and language

Do not describe XHA-24 as secure, audited, standardised or faster than the
primitives it is compared with. The comparison documents include the cases where
XHA-24 loses, and contributions should keep it that way. A security statement
belongs in `docs/07-mode-security.md` with its assumption stated, or it does not
belong in the repository.
