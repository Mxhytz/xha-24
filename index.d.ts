/**
 * Type declarations for the XHA-24 reference implementation.
 *
 * These types describe the current JavaScript API. They are not a stability
 * promise: the design is experimental and the API may change between 0.x
 * releases. See docs/10-production-readiness.md.
 *
 * When the optional native addon in `native/` is loaded, whole-message
 * operations dispatch to the same Rust AES-NI core and return the same bytes.
 * Otherwise the optional portable WebAssembly tier in `wasm/` runs the Rust
 * core on its table-free plane-resident software path; pure JavaScript remains
 * the reference and final fallback.
 */

declare namespace xha {
  type Bytes = Uint8Array | string | ArrayBuffer | number[];
  /** Keys must be explicit bytes. Strings are rejected at runtime. */
  type KeyBytes = Uint8Array | ArrayBuffer | number[];
  type ProfileName = '256' | '512' | '1024' | '256h';
  type ProfileSpec = ProfileName | 32 | 64 | 128 | { cols: number; rounds?: number };

  interface Profile {
    readonly name: string;
    readonly cols: number;
    readonly rounds: number;
    readonly stateBits: number;
    readonly rateBits: number;
    readonly capacityBits: number;
    readonly securityBits: number;
    readonly keyBytes: number;
    readonly nonceBytes: number;
    readonly tagBytes: number;
    readonly experimental?: boolean;
    readonly highMargin?: boolean;
  }

  interface Options {
    /**
     * Select the permutation. Keyed modes default to the table-free path;
     * unkeyed hash and xof default to the table path. `false` selects the
     * table path for benchmarking. When the optional native addon is loaded,
     * whole-message operations use its AES-NI core; otherwise the optional
     * WebAssembly tier uses the plane-resident Rust software path; outputs
     * are identical. This is not a constant-time guarantee.
     */
    tableFree?: boolean;
    /**
     * Deprecated alias for `tableFree`. It describes the memory-access pattern,
     * not a proven constant-time execution. Supplying both with different
     * values is an error.
     */
    constantTime?: boolean;
    /** Must equal the profile round count when supplied. */
    rounds?: number;
    /** Deterministic nonce for scSeal. Omit to generate one. */
    nonce?: Bytes;
  }

  class XhaError extends Error {}
  class InvalidProfileError extends XhaError {}
  class InvalidArgumentError extends XhaError {}
  class InvalidKeyError extends XhaError {}
  class InvalidNonceError extends XhaError {}

  interface Xha {
    readonly VERSION: string;
    readonly PROFILES: Readonly<Record<ProfileName, Profile>>;
    readonly ROUNDS: number;
    readonly DOMAIN: Readonly<Record<string, number>>;
    readonly SC_VERSION: number;

    profile(spec: ProfileSpec): Profile;

    hash(spec: ProfileSpec, data: Bytes, options?: Options): Uint8Array;
    xof(spec: ProfileSpec, data: Bytes, outLen: number, options?: Options): Uint8Array;
    mac(spec: ProfileSpec, key: KeyBytes, message: Bytes, outLen?: number, options?: Options): Uint8Array;
    kdf(spec: ProfileSpec, key: KeyBytes, label: Bytes, outLen: number, options?: Options): Uint8Array;

    seal(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, plaintext: Bytes, options?: Options): Uint8Array;
    open(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, sealed: Bytes, options?: Options): Uint8Array | null;

    sivSeal(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, plaintext: Bytes, options?: Options): Uint8Array;
    sivOpen(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, sealed: Bytes, options?: Options): Uint8Array | null;

    commitSeal(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, plaintext: Bytes, options?: Options): Uint8Array;
    commitOpen(spec: ProfileSpec, key: KeyBytes, nonce: Bytes, ad: Bytes, sealed: Bytes, options?: Options): Uint8Array | null;

    scSeal(spec: ProfileSpec, key: KeyBytes, ad: Bytes, plaintext: Bytes, options?: Options): Uint8Array;
    scOpen(spec: ProfileSpec, key: KeyBytes, ad: Bytes, sealed: Bytes, options?: Options): Uint8Array | null;

    permute(state: Uint8Array, cols: number, rounds?: number): Uint8Array;
    permuteCT(state: Uint8Array, cols: number, rounds?: number): Uint8Array;
    invert(state: Uint8Array, cols: number, rounds?: number): Uint8Array;
    invertCT(state: Uint8Array, cols: number, rounds?: number): Uint8Array;

    toBytes(value: Bytes): Uint8Array;
    toKeyBytes(value: KeyBytes): Uint8Array;
    concat(...parts: Bytes[]): Uint8Array;
    ctEqual(a: Bytes, b: Bytes): boolean;
    bytesToHex(bytes: Bytes): string;
    hexToBytes(hex: string): Uint8Array;
  }
}

declare const xha: xha.Xha;
export = xha;
