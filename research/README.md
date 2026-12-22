# Research prototype

This directory holds one isolated experiment: `XHA-24-DS`, a coupled dual-lane
sponge built on the same permutation as the public primitive. It is not part of
the public API, it does not run in `npm test` or `npm run verify`, and it is not
a security claim.

| File | Purpose |
|---|---|
| `dual-sponge.md` | Construction, measured results and limits |
| `dual-sponge.js` | Prototype implementation |
| `dual-sponge.test.js` | Deterministic consistency and diffusion tests |

Run the prototype tests with:

```console
$ npm run research
```

There is no roadmap here. The prototype records one question and what was
measured. It has not graduated to `src/`, and it should not be treated as a
candidate primitive without a security argument, frozen vectors and independent
review.
