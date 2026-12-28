# Security policy

## Scope

XHA-24 is an experimental, unreviewed cryptographic design. It is not suitable
for protecting real data, and no security guarantee is offered for any use.

The code in this repository is published so that the design can be read,
tested and attacked. Treat every output of `src/`, `rust/`, `native/` or
`wasm/` as a research artifact.

## Reporting a problem

If you find a flaw in the design, the reference implementation, or the security
argument, open a private security advisory on the repository host if one is
available. No private email contact is currently published in `package.json`;
do not send secret material to a public issue. If no private channel exists,
report only the fact that a problem exists and ask for a channel.

A useful report includes:

- the profile (`/256`, `/512` or `/1024`) and the function (hash, XOF, MAC,
  KDF, AEAD, SIV, commit or the `XHA-24-SC` profile);
- a minimal input that reproduces the behaviour;
- whether the issue is in the specification, the implementation, or the
  reduction sketch;
- for cryptanalytic results, the distinguisher or trail and the number of
  rounds it covers.

## What counts as a vulnerability

- A break of a stated claim at the claimed complexity, for example a
  differential trail below the published bound or a forgery against the AEAD.
- A correctness bug: seal/open disagreement, a padding collision, a
  non-injective encoding, or a domain-separation failure between profiles.
- A side-channel leak in the reference implementation that the documentation
  says is absent.
- A mismatch between the JavaScript and Rust implementations.

The reference implementation does not guarantee constant time. Keyed modes
use a table-free permutation by default. On x86-64 CPUs with `aes`, `sse4.1`
and `avx`, Rust and the optional `native/` addon dispatch to AES-NI at every
profile width; without those features Rust falls back to the plane-resident
bitsliced path at every supported width, and the JavaScript API uses the
optional portable WebAssembly module when it is loaded (it runs the same
table-free plane path and has no AES-NI), then pure JavaScript. The engine, JIT
and CPU are outside that argument, AES-NI is assumed to be data-independent
rather than proven, `hash`/`xof` still use the table path in pure JavaScript and
as Rust's table fallback (the WebAssembly module uses the table-free plane path
for them), and cache-timing behaviour is documented in
[`docs/05-implementation-notes.md`](docs/05-implementation-notes.md) and is not
a new finding unless it enables a break beyond the stated model. Fixed-versus-
random timing screens exist for the Rust keyed and direct plane paths at 32, 64
and 128 columns, the `/256-H` profile, the table path and tag comparison, and
50 JavaScript public-API workloads (2 controls and 48 real) on the native,
WebAssembly and pure tiers, and targeted x86-64 Flush+Reload tests of all four
64-byte S-box cache lines at 32, 64 and 128 columns observed the expected
secret-indexed table-line access in every one-round table cell (`table-round*`
`|t| = 208.569` to `355.319` across five runs) with no evidence on those lines
for table-free one-round and full scalar/plane permutations (`|t| <= 3.54`)
([`docs/17-side-channel.md`](docs/17-side-channel.md)).
The JavaScript screens cover controls, `permuteCT`, `seal`, `open`,
SIV/commit/SC seal/open and `open-fail-*` at all four profiles, SIV/commit/SC
failure screens at `/256`, malformed SC version and short frames at `/256` and
`/1024`, and `ctEqual`. They are one-machine screening evidence, not a
constant-time proof; the cache tests cover one CPU and one table alignment, not
a full table-path cache audit or key recovery; non-S-box cache lines, a full
table-path permutation, the `/256-H` 48-round schedule in this harness,
Prime+Probe, other failure positions, arbitrary malformed inputs, validation
errors and masked implementations are untested, and the JavaScript runs were
not affinity-pinned. Built-in paths perform
best-effort source-level wipes of selected key/state/scratch buffers and
failed-open outputs ([`docs/17-side-channel.md`](docs/17-side-channel.md)
section 9). These reduce residency windows but are not an exhaustive-erasure
guarantee: compiler/register/allocator copies and JavaScript/WebAssembly engine
internals can retain values, and caller-owned inputs are not wiped; see
`wasm/README.md`.

## Disclosure

There is no embargo process yet because the project has no deployment. Reports
will be acknowledged, reproduced against the frozen vectors, and recorded in
[`docs/08-adversarial.md`](docs/08-adversarial.md) if they affect a claim.
