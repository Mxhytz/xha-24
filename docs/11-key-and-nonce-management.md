# Key and nonce management

Status: **guidance, not enforcement.** The library takes raw keys and nonces and
does not manage their lifetime. This document states a conservative policy that
a deployment would have to implement around the API. It is not a substitute for
a reviewed key-management system, and it does not make XHA-24 production ready.

The warning in `README.md` still applies: XHA-24 is experimental and unreviewed.
Do not protect real data with it.

## 1. Sizes

Every profile uses the same length for the key, the nonce and the tag.

| Profile | Key | Nonce | Tag | Rounds |
|---|---|---|---|---|
| `XHA-24/256` | 32 bytes | 32 bytes | 32 bytes | 24 |
| `XHA-24/256-H` | 32 bytes | 32 bytes | 32 bytes | 48 |
| `XHA-24/512` | 64 bytes | 64 bytes | 64 bytes | 48 |
| `XHA-24/1024` | 128 bytes | 128 bytes | 128 bytes | 96 |

The API rejects a key or nonce of the wrong length rather than padding it. Do not
truncate a longer key to fit: derive with `kdf` instead.

Keys must be explicit byte arrays. A string is accepted as a message, AD or KDF
label, but it is rejected as a key, because the API would otherwise silently use
the string's UTF-8 bytes as key material. Derive key bytes with `kdf` or a
password hash rather than passing a passphrase directly.

The CLI never accepts a key as a positional argument. Use exactly one of:

- `XHA24_KEY`, a hex key in the environment;
- `--key-file PATH`, raw key bytes;
- `--key-hex-file PATH`, hex text.

The environment is less exposed than argv, but it is still visible to the same
user's processes in some environments. A key file with restrictive permissions
is preferable for interactive use.

## 2. Key generation and storage

- Generate keys from a cryptographically secure random source. `xha` does not
  ship a key generator; use the platform CSPRNG.
- Do not derive a key from a password with `kdf` alone. A password needs a
  memory-hard password hash, which this project does not provide.
- Keep key bytes out of logs, error messages, crash dumps and test fixtures.
- Use one key for one purpose. Do not reuse a key across profiles, across
  applications, or between a MAC and an AEAD without a derivation step.

## 3. Key separation

If one root secret must serve several purposes, derive subkeys with `kdf` and a
distinct, fixed label per purpose:

```js
const macKey = xha.kdf('256', root, 'example/mac/v1', 32);
const aeadKey = xha.kdf('256', root, 'example/aead/v1', 32);
```

The label is part of the input. Two labels produce unrelated outputs under the
sponge assumption. Changing a label is a new key domain, so version it and keep
the old label only while old data is still decrypted. Do not use the same label
for two purposes even if the lengths differ.

`XHA-24-SC` already binds the key, nonce, associated data and message into its
commitment field. That binding does not remove the need for key separation
between different applications.

## 4. Nonce policy

The mode determines how strict the nonce rule is.

| Mode | Nonce rule |
|---|---|
| `seal` / `open` | Unique per key. Reuse leaks the first rate block of the XOR keystream and breaks confidentiality for that block. |
| `sivSeal` / `sivOpen` | Reuse is tolerated: it leaks message equality, not plaintext. Still prefer a fresh nonce. |
| `commitSeal` / `commitOpen` | SIV-style, so reuse leaks equality; the commitment still binds the tuple. |
| `scSeal` / `scOpen` | Generates a fresh nonce and carries it in the frame. Supply `options.nonce` only for tests and known-answer vectors. |

For the plain AEAD, a 256-bit random nonce has a negligible collision
probability at any realistic message count, but a counter is simpler to audit if
the deployment can keep state. Never derive the nonce from the message or the
key without a reviewed construction.

`scSeal` is the profile to prefer when nonce handling is the risk. It removes the
out-of-band nonce from the caller's responsibility. It does not make the
permutation stronger.

## 5. Rotation

There is no universal cryptoperiod. A deployment should state one and include at
least:

- rotate on a schedule shorter than the expected lifetime of the protected data;
- rotate immediately on suspected key compromise or implementation change;
- rotate when moving to a new profile or round count;
- keep the old key only to decrypt old data, never to protect new data;
- bind the key identifier into associated data or an outer envelope if several
  keys are live at once.

The API has no key identifier and no versioned key schedule. That is deliberate:
it keeps the primitive small. The envelope is the caller's job.

## 6. Data limits

The sponge bound in `docs/07-mode-security.md` is stated in permutation calls,
not in bytes. This guide does not add a proven per-key data cap. A deployment
must derive one from that bound, keep a safety margin, and record the result.

Do not treat the nameplate security level as a per-key byte budget. A long-lived
key that processes an unbounded number of messages is outside every bound in
this repository.

## 7. Protocol context and replay

The API does not provide replay protection, a key identifier, a profile
identifier or an application context in the AEAD, SIV or committing frames.
`XHA-24-SC` carries a version byte and the nonce, but not the profile or an
application identifier.

A deployment must bind the key identifier, profile, application context and a
message counter or unique message identifier into associated data or an outer
envelope, and reject replays at that layer. SIV is deterministic: identical
key, nonce, associated data and message produce an identical frame, so equality
and replay are observable even when the plaintext is not.

This is a protocol responsibility, not a property of the permutation or the
modes. It is also why the API does not claim to be a complete secure channel.

## 8. Failure handling

- Verification failure returns `null`; it does not throw and does not return
  partial plaintext.
- Failed AEAD, SIV, commit and SC opens wipe the recovered plaintext buffer
  before returning. This is best-effort in JavaScript.
- Do not branch on the reason for a failure in a way that is visible to an
  attacker. The API returns one opaque result.
- Do not retry a failed open with a modified nonce or tag. Treat it as an
  integrity event and log it without secret material.
- Never fall back from `commitOpen` or `scOpen` to `open` after a failure. A
  committing frame contains a complete AEAD or SIV ciphertext, so a fallback
  path can recover plaintext without checking the commitment. That reintroduces
  the stripping attack the committing profile is meant to prevent.

## 9. What this document does not cover

- HSM, TPM, FIPS 140 or smart-card key storage.
- Multi-user bounds and key-collision accounting.
- Side-channel hardened key handling.
- Quantum key distribution or post-quantum key establishment.
- A certified random number generator.

Those are deployment concerns, and each needs its own review. This document
exists so the gap is stated rather than hidden behind the API.
