# `wasm/`: optional WebAssembly accelerator for JavaScript

> **EXPERIMENTAL AND UNREVIEWED. DO NOT PROTECT REAL DATA WITH THIS.**
> The module accelerates the same experimental construction; it does not make
> it reviewed, standardized or production-ready.

This directory holds a portable WebAssembly build of the Rust core, exposed
through a small linear-memory ABI and loaded by `src/wasm.js`. `src/native.js`
selects it when the N-API addon is unavailable or disabled. The pure-JavaScript
implementation in `src/` remains the reference and the final fallback, and all
three produce identical bytes for every profile and operation.

## Loading contract

`src/native.js` chooses one accelerator tier in this order:

1. the N-API addon in `native/`, unless disabled or unavailable;
2. this WebAssembly module, unless the N-API tier was explicitly overridden
   with `XHA24_NATIVE_PATH` or the module is disabled or unavailable;
3. pure JavaScript.

The module loader in `src/wasm.js` tries `XHA24_WASM_PATH` if set, otherwise
`wasm/xha24_wasm.wasm`. `XHA24_WASM_PATH` is an exclusive override for the
WebAssembly tier: a missing, malformed or incompatible module at that path
falls back to pure JavaScript rather than trying the bundled module.

Environment controls:

- `XHA24_NO_NATIVE=1` or `true` disables the N-API addon, so the WebAssembly
  tier becomes eligible.
- `XHA24_NO_WASM=1` or `true` disables the WebAssembly tier.
- `XHA24_NO_ACCEL=1` or `true` disables both accelerators.
- `XHA24_NATIVE_PATH` is the exclusive override for the N-API tier. When it is
  set and invalid, the loader stays on pure JavaScript and does not try
  WebAssembly.
- `XHA24_WASM_PATH` overrides the module path. Disable flags win over both path
  overrides.

A missing module, invalid bytes, a module that fails SIMD128 validation on the
current engine, or a module lacking a required export falls back to pure
JavaScript. A custom or monkeypatched permutation function also bypasses
whole-message WebAssembly dispatch, so wrapper-based instrumentation still
observes calls.

## Exposed operations

The module has no imports and exports linear `memory` plus these raw functions:

- `xha24_alloc(len) -> ptr` and `xha24_dealloc(ptr, len)`
- `xha24_permute(state, len, cols, rounds, tableFree) -> status`
- `xha24_sponge_hash(...)`
- `xha24_seal(...)`, `xha24_open(...)`
- `xha24_encrypt_only(...)`, `xha24_decrypt_only(...)`
- `xha24_siv_seal(...)`, `xha24_siv_open(...)`
- `xha24_commit_seal(...)`, `xha24_commit_open(...)`
- `xha24_sc_seal(...)`, `xha24_sc_open(...)`

`src/wasm.js` adapts those exports to the same backend interface as the N-API
addon: `available()`, `permuteInPlace`, `spongeHash`, `seal`, `open`,
`encryptOnly`, `decryptOnly`, `sivSeal`, `sivOpen`, `commitSeal`, `commitOpen`,
`scSeal` and `scOpen`. Argument validation stays in JavaScript. `src/wasm.js`
also exports `_createBackend` as an internal test hook for wrapper tests; it is
not part of the public package API.

Inputs are copied into a reusable scratch region allocated from the module's
linear memory. Outputs are copied into a fresh JavaScript-owned `Uint8Array` of
the exact output size, with byte offset 0 and an exact-size `ArrayBuffer`.
Authentication failures return `null`. `xha24_alloc` returns zero-initialized
memory and `xha24_dealloc` wipes the allocation before freeing it; the adapter's
`withOutput` and `permuteInPlace` paths wipe the used scratch region in `finally`
blocks on success, authentication failure and thrown errors, and scratch growth
wipes the old region before calling `xha24_dealloc`. The maximum combined input
and output size is `0x7fff0000` bytes, beyond which the adapter raises a
`RangeError`. Caller-owned inputs are not wiped, and these wipes are best-effort
source-level cleanup rather than an exhaustive-erasure guarantee.

## Implementation and performance

`wasm/Cargo.toml` builds the same Rust crate as the native addon for the
`wasm32-unknown-unknown` target with `opt-level = 3`, fat LTO, `panic = "abort"`
and stripped symbols. The result is a single module of 104,531 bytes with no
imports.

WebAssembly has no AES round instruction, so this tier cannot use AES-NI. The
module instead runs a SIMD128 software path for whole-message operations:
`rust/src/bitslice_wasm.rs` holds each 32-column chunk's eight bitplanes in
`v128` registers across the round schedule, with pre-transposed round constants
cached per `(cols, rounds)`, a vectorised Boyar-Peralta S-box whose final NOT
gates are absorbed into the round constants, a reduced `mix_columns` network,
and fused SIMD transpose/untranspose networks. For `/1024` it converts the
chunk layout into a row layout (`transpose_4x4_planes`) so each `v128` holds
one row's 128 columns of a plane; ShiftRows becomes a per-row 128-bit rotation
fused into the S-box output and MixColumns uses streaming XOR steps without
lane shuffles. For `/512` it packs rows 0/1 and 2/3 into 64-bit lanes
(`chunks_to_pairs512`) with a fused shift and streaming mix; `/256` keeps the
chunk layout with `i32x4_shuffle` ShiftRows and bitplane MixColumns.
Whole-message sponge and duplex operations keep a `PlaneState` across rate
blocks, so conversion is paid only at the state boundaries, and the module
runs that table-free plane path for whole-message operations including unkeyed
`spongeHash`; outputs match pure JavaScript and the native addon byte for byte.

The module requires WebAssembly SIMD128 at runtime. The repository
`.cargo/config.toml` sets `rustflags = ["-C", "target-feature=+simd128"]` for
`wasm32-unknown-unknown`, so `npm run wasm:build` enables it automatically.
An engine without WebAssembly SIMD128 rejects the module during validation and
`src/wasm.js` falls back to pure JavaScript. One explicit `xha24_permute` call
with `tableFree = 0` still selects the scalar table permutation; whole-message
operations always use the plane path.

The dedicated artifact `analysis/bench-js-wasm-r4.json` (64 KiB message, 3
warmups, 3 samples of 0.3 s per case, medians in MiB/s) records:

| Profile | Hash | Seal | Open | SIV seal |
|---|---:|---:|---:|---:|
| `/256` | 51.79 | 46.92 | 47.76 | 24.79 |
| `/512` | 30.71 | 29.20 | 28.37 | 14.70 |
| `/1024` | 15.69 | 15.10 | 15.20 | 7.63 |
| `/256-H` | 27.26 | 25.95 | 24.98 | 13.23 |

Against the pure-JavaScript artifact `analysis/bench-js-pure-r1.json`, that is
about 5x to 14x faster depending on profile and operation, with the largest
gains on keyed modes at wider profiles; hash gains are smaller because pure JS
hash uses the table path. It is still roughly 3.4x to 9.4x slower than the
native AES-NI addon on this machine and far below the 400 MiB/s target.
Compared with `analysis/bench-js-wasm-r3.json`, the changed `/512` and `/1024`
paths improved by about 1.01x to 1.14x, while the unchanged `/256` and
`/256-H` paths moved down 3% to 7% with shared-host load. The r4 medians are
about 1.2x to 1.7x the r2 artifact `analysis/bench-js-wasm-r2.json` and about
2.6x to 4.1x the pre-SIMD128 baseline `analysis/bench-js-wasm-r1.json`
(15.87/7.42/4.36/9.81 MiB/s hash and 15.81/7.48/4.34/9.70 MiB/s seal for
`/256`, `/512`, `/1024` and `/256-H`). Host load and thermal state move
individual samples; these single-machine numbers are not a security claim. A
WebAssembly build is a portable software tier, not a replacement for native
acceleration.

The remaining gap to the native addon is structural for a portable module. V8
on x64 exposes 16 `xmm` registers, while the `/1024` state holds 32 vectors and
the `/512` state holds 16 vectors plus S-box temporaries, so the compiled round
loop spills and reloads part of the state and working set, and WebAssembly
SIMD128 has no AES round or S-box instruction to replace the bitsliced circuit.
Closing that gap needs AES instructions or nonportable host imports, both of
which are outside this tier's design.

## Building

```console
rustup target add wasm32-unknown-unknown
npm run wasm:build
```

The script runs `cargo build --release --target wasm32-unknown-unknown
--manifest-path wasm/Cargo.toml` from the repository root and copies the
release module to `wasm/xha24_wasm.wasm`. Rebuild it after a change to the Rust
core. The build needs a Rust toolchain with WebAssembly SIMD128 support; the
repository `.cargo/config.toml` supplies `-C target-feature=+simd128` for the
target. An external `RUSTFLAGS` overrides Cargo config, so include that flag
if you set one. The npm package includes the built module as an optional
accelerator; rebuild from source for a different architecture or toolchain.
`wasm/target/` is build output and is ignored like `native/target/`.

## Security notes and limits

- The module does not change profiles, round counts, padding, modes or output
  bytes. The KATs, differential corpus and frozen vectors are unchanged;
  `tests/wasm.test.js` checks parity across profiles, all operations, empty
  messages and tampered frames, plus fresh-buffer ownership, loader flags, ABI
  allocation/deallocation and failed-output wipes, and adapter scratch wipes.
- There is no constant-time proof. Without AES-NI the tier runs SIMD128
  software code whose timing depends on the WebAssembly engine, JIT and host
  CPU. The table-free path has no secret-indexed lookup in the source and uses
  fixed-width vector operations, but cache-timing behaviour and JIT code
  generation are not verified. Targeted x86-64 Flush+Reload cache tests cover the four Rust
  S-box cache lines at 32, 64 and 128 columns in the Rust harness, not this
  WebAssembly tier or its engine (`docs/17-side-channel.md` section 4.8). Fixed-versus-random timing
  screens cover 50 JavaScript public-API workloads (2 controls and 48 real) in
  the r3 runs on this tier, with no evidence for any real workload and controls
  detected; the earlier `/256` screen (`analysis/timing-js-wasm-r1.*`) also
  found no class-dependent timing. These runs were not affinity-pinned and
  cover one engine, one input model and one machine; they are not a
  constant-time guarantee for WebAssembly or other engines. An engine without
  SIMD128 falls back to pure JavaScript rather than running this module.
- The scratch region in linear memory holds copies of keys, nonces, associated
  data and plaintexts for the duration of a call. The adapter wipes the used
  scratch region in `finally` on success, failure and thrown errors, the ABI
  zeroes allocations, `xha24_dealloc` wipes before freeing, and failed mode calls
  wipe the whole output slice. These wipes are best-effort cleanup, not exhaustive
  erasure: WebAssembly engine/JIT internals, registers, allocator metadata and
  copies outside the wiped regions can retain values, and caller-owned inputs
  are not wiped. The module instance also lives for the process lifetime once
  loaded.
- The loader checks the module's structure and exports, not its provenance.
  Like `XHA24_NATIVE_PATH`, an override path trusts the chosen file.
- Acceleration is a performance choice, not a security upgrade. XHA-24 remains
  a research design and is not a replacement for AES-GCM,
  ChaCha20-Poly1305, SHA-2, SHA-3 or BLAKE3.
