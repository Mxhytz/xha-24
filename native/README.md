# `native/`: optional N-API accelerator for JavaScript

> **EXPERIMENTAL AND UNREVIEWED. DO NOT PROTECT REAL DATA WITH THIS.**
> The addon accelerates the same experimental construction; it does not make
> it reviewed, standardized or production-ready.

This directory holds a thin N-API wrapper around the Rust implementation's
AES-NI core. `src/native.js` loads it when present. The pure-JavaScript
implementation in `src/` remains the reference and the fallback, and both
produce identical bytes for every profile and operation.

## Loading contract

`src/native.js` tries candidates in this order:

1. `XHA24_NATIVE_PATH`, if set. The override is exclusive: if that path is
   missing, incompatible or not an addon, the loader stays on pure JavaScript
   rather than trying the bundled paths.
2. `native/xha24_native.node` (the file produced by `npm run native:build`).
3. `native/prebuilds/<platform>-<arch>/xha24_native.node`.

Set `XHA24_NO_NATIVE=1` (or `true`) to disable the addon entirely. A missing
addon, a failed load or a CPU without AES-NI silently falls back to pure
JavaScript. Supplying a custom or monkeypatched permutation function also
bypasses whole-message native dispatch, so wrapper-based instrumentation still
observes calls.

## Exposed operations

The addon exports `available()` plus:

- `permuteInPlace(state, cols, rounds, tableFree)`
- `spongeHash(cols, domain, data, outLen, rounds)`
- `seal`, `open`, `encryptOnly`, `decryptOnly`
- `sivSeal`, `sivOpen`
- `commitSeal`, `commitOpen`
- `scSeal`, `scOpen`

Outputs are written directly through the Rust `ByteSink`/`SliceSink` path into
a V8-owned `ArrayBuffer` of the exact output size and returned as a
`Uint8Array`; authentication failures return `null`. The JavaScript layer
validates arguments before dispatching. The addon arms an `OutputGuard` on that
freshly allocated backing store and wipes the whole buffer if authentication
fails, `SliceSink::finish` hits a length panic or `napi_create_typedarray`
errors; a successful hand-off disarms it. Built-in sink failure paths also wipe
written bytes. These wipes are best-effort source-level cleanup, not an
exhaustive-erasure guarantee: caller-owned inputs are not wiped and compiler,
register or engine copies may remain (`docs/17-side-channel.md` section 9).
Native Rust unit tests cover the guard; `npm test` covers parity and tamper
behaviour.

AES-NI covers every supported width (`cols` 32, 64 and 128) when the CPU
reports `aes`, `sse4.1` and `avx`. Without those features the loader treats the
addon as unavailable and pure JavaScript runs, including the optimized
table-free fallback for keyed modes.

## Building

```console
npm run native:build
```

The script runs `cargo build --release --manifest-path native/Cargo.toml` and
copies the release cdylib (`xha24_native.dll`, `libxha24_native.so` or
`libxha24_native.dylib`) to `native/xha24_native.node`. On Windows,
`native/build.rs` needs an N-API import library; it searches the local
node-gyp cache and can be pointed at one with `XHA24_NODE_LIB`.

The result is specific to the host operating system, architecture and ABI. The
npm package includes the built binary as an optional accelerator, not a
guarantee that every consumer has a compatible build. Rebuild from source on
another platform.

## Security notes and limits

- The addon does not change profiles, round counts, padding, modes or output
  bytes. The KATs, differential corpus and JS/Rust parity checks cover it.
- Best-effort output cleanup on failure, length panic or N-API error is
  implemented with `OutputGuard`; it does not erase copies in compiler
  temporaries, registers, allocator metadata or the JavaScript engine, and
  caller-owned inputs are not wiped (`docs/17-side-channel.md` section 9).
- AES-NI is data-independent by design, but that is an assumption about the
  hardware, not a proof of constant-time execution. The addon itself is not
  cache-tested; targeted x86-64 Flush+Reload screens of the four Rust S-box
  cache lines (`table-round*` `|t| = 208.569` to `355.319`, table-free
  `ct-round*`, `ct-permute*` and `plane-permute*` `|t| <= 3.54` across five
  runs) do not cover the addon, non-S-box cache lines or other CPUs, and there
  is no guarantee about other CPUs or the JIT path. Fixed-versus-random timing screens of 50 JavaScript public-API
  workloads now cover the native tier along with the WebAssembly and pure tiers
  (`docs/17-side-channel.md`); the earlier `/256` screen
  (`analysis/timing-js-native-r1.*`) also found no class-dependent timing. These
  runs were not affinity-pinned and cover one machine and one input model, not
  other error paths or other CPUs.
- Native acceleration is a performance choice, not a security upgrade. XHA-24
  remains a research design and is not a replacement for AES-GCM,
  ChaCha20-Poly1305, SHA-2, SHA-3 or BLAKE3.
