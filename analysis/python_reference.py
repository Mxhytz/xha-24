#!/usr/bin/env python3
"""Third implementation of XHA-24, written from docs/03-spec-draft.md.

This module is a cross-check, not a production implementation. It is not
constant-time, it does not wipe secrets, and it has not been reviewed. It uses
only the Python standard library.

Run the known-answer check:

    python analysis/python_reference.py --kat tests/kat.json

The point is independence of expression. The JavaScript and Rust code share a
project history; this file follows the prose specification and is checked
against the frozen vectors. A mismatch means either this file or the vectors are
wrong, and both cases are useful findings.
"""

from __future__ import annotations

import argparse
import json
import sys
from functools import lru_cache
from pathlib import Path

MASK64 = (1 << 64) - 1
GOLDEN_GAMMA = 0x9E3779B97F4A7C15
MIX1 = 0xBF58476D1CE4E5B9
MIX2 = 0x94D049BB133111EB

DOMAIN = {
    "hash": 0x01,
    "xof": 0x02,
    "mac": 0x03,
    "kdf": 0x06,
    "commit": 0x07,
    "commit_sc": 0x08,
}

PROFILES = {
    "256": (32, 24),
    "256h": (32, 48),
    "512": (64, 48),
    "1024": (128, 96),
}

SIV_LABEL = b"XHA-24-SIV"
SC_LABEL = b"XHA-24-SC"
SC_VERSION = 0x01


# ---------------------------------------------------------------- GF(2^8)

def gmul(a: int, b: int) -> int:
    """Multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B)."""
    a &= 0xFF
    b &= 0xFF
    out = 0
    for _ in range(8):
        if b & 1:
            out ^= a
        high = a & 0x80
        a = (a << 1) & 0xFF
        if high:
            a ^= 0x1B
        b >>= 1
    return out


def _gf_pow(a: int, n: int) -> int:
    out = 1
    base = a
    while n:
        if n & 1:
            out = gmul(out, base)
        base = gmul(base, base)
        n >>= 1
    return out


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _make_sbox() -> list[int]:
    box = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else _gf_pow(x, 254)
        s = inv
        for n in (1, 2, 3, 4):
            s ^= _rotl8(inv, n)
        box[x] = s ^ 0x63
    return box


SBOX = _make_sbox()
MUL2 = [gmul(2, x) for x in range(256)]
MUL3 = [gmul(3, x) for x in range(256)]


# ---------------------------------------------------------- round constants

def _splitmix64_next(state: int) -> tuple[int, int]:
    state = (state + GOLDEN_GAMMA) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * MIX1) & MASK64
    z = ((z ^ (z >> 27)) * MIX2) & MASK64
    z ^= z >> 31
    return state, z & MASK64


@lru_cache(maxsize=None)
def round_constants(cols: int, rounds: int) -> tuple[bytes, ...]:
    """Full-state SplitMix64 blocks, one per round, little-endian words."""
    block = 4 * cols
    words = (block + 7) // 8
    state = 0
    out: list[bytes] = []
    for _ in range(rounds):
        rc = bytearray(block)
        for w in range(words):
            state, z = _splitmix64_next(state)
            for j in range(8):
                i = w * 8 + j
                if i < block:
                    rc[i] = (z >> (8 * j)) & 0xFF
        out.append(bytes(rc))
    return tuple(out)


# ------------------------------------------------------------- permutation

def shift_rows(state: bytes, cols: int) -> bytes:
    out = bytearray(len(state))
    for r in range(4):
        base = r * cols
        for c in range(cols):
            out[base + c] = state[base + ((c + r) % cols)]
    return bytes(out)


def mix_columns(state: bytes, cols: int) -> bytes:
    out = bytearray(state)
    for c in range(cols):
        a0 = state[c]
        a1 = state[cols + c]
        a2 = state[2 * cols + c]
        a3 = state[3 * cols + c]
        out[c] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        out[cols + c] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        out[2 * cols + c] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        out[3 * cols + c] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
    return bytes(out)


def permute(state: bytes, cols: int, rounds: int) -> bytes:
    if len(state) != 4 * cols:
        raise ValueError(f"state must be {4 * cols} bytes, got {len(state)}")
    if rounds < 1:
        raise ValueError("rounds must be positive")
    state = bytearray(state)
    rcs = round_constants(cols, rounds)
    for r in range(rounds):
        rc = rcs[r]
        for i in range(len(state)):
            state[i] ^= rc[i]
        for i in range(len(state)):
            state[i] = SBOX[state[i]]
        state = bytearray(shift_rows(state, cols))
        state = bytearray(mix_columns(state, cols))
    return bytes(state)


# ------------------------------------------------------------------ sponge

def pad(data: bytes, rate: int, domain: int) -> bytes:
    if domain == 0 or domain > 0xFF:
        raise ValueError("domain byte must be in 1..255")
    blocks = (len(data) + 1) // rate + 1
    out = bytearray(blocks * rate)
    out[: len(data)] = data
    out[len(data)] = domain
    out[-1] = 0x80
    return bytes(out)


def sponge(cols: int, domain: int, data: bytes, out_len: int, rounds: int) -> bytes:
    rate = 2 * cols
    state = bytearray(4 * cols)
    padded = pad(data, rate, domain)
    for off in range(0, len(padded), rate):
        for i, b in enumerate(padded[off : off + rate]):
            state[i] ^= b
        state = bytearray(permute(state, cols, rounds))
    out = bytearray(out_len)
    off = 0
    while off < out_len:
        n = min(rate, out_len - off)
        out[off : off + n] = state[:n]
        off += n
        if off < out_len:
            state = bytearray(permute(state, cols, rounds))
    return bytes(out)


def xha_hash(cols: int, data: bytes, rounds: int) -> bytes:
    return sponge(cols, DOMAIN["hash"], data, cols, rounds)


def xha_xof(cols: int, data: bytes, out_len: int, rounds: int) -> bytes:
    return sponge(cols, DOMAIN["xof"], data, out_len, rounds)


def xha_mac(cols: int, key: bytes, message: bytes, out_len: int, rounds: int) -> bytes:
    if len(key) != cols:
        raise ValueError(f"key must be {cols} bytes")
    return sponge(cols, DOMAIN["mac"], key + message, out_len, rounds)


def u64be(n: int) -> bytes:
    if n < 0 or n >= 1 << 64:
        raise ValueError("length out of range")
    return n.to_bytes(8, "big")


def xha_kdf(cols: int, key: bytes, label: bytes, out_len: int, rounds: int) -> bytes:
    if len(key) != cols:
        raise ValueError(f"key must be {cols} bytes")
    return sponge(cols, DOMAIN["kdf"], key + u64be(len(label)) + label, out_len, rounds)


# ------------------------------------------------------------------ duplex

class Duplex:
    def __init__(self, cols: int, key: bytes, nonce: bytes, rounds: int):
        if len(key) != cols:
            raise ValueError(f"key must be {cols} bytes")
        if len(nonce) != cols:
            raise ValueError(f"nonce must be {cols} bytes")
        self.cols = cols
        self.rate = 2 * cols
        self.rounds = rounds
        state = bytearray(4 * cols)
        state[: 2 * cols] = key + nonce
        state[2 * cols : 3 * cols] = key
        state[3 * cols] = 0x11
        self.state = bytearray(permute(state, cols, rounds))

    def absorb_ad(self, ad: bytes) -> None:
        padded = pad(ad, self.rate, 0x12)
        for off in range(0, len(padded), self.rate):
            for i, b in enumerate(padded[off : off + self.rate]):
                self.state[i] ^= b
            self.state = bytearray(permute(self.state, self.cols, self.rounds))

    def encrypt(self, plaintext: bytes) -> bytes:
        out = bytearray()
        for off in range(0, len(plaintext), self.rate):
            chunk = plaintext[off : off + self.rate]
            n = len(chunk)
            for i in range(n):
                c = chunk[i] ^ self.state[i]
                out.append(c)
                self.state[i] = c
            if n < self.rate:
                self.state[n : self.rate] = b"\x00" * (self.rate - n)
            self.state = bytearray(permute(self.state, self.cols, self.rounds))
        return bytes(out)

    def decrypt(self, ciphertext: bytes) -> bytes:
        out = bytearray()
        for off in range(0, len(ciphertext), self.rate):
            chunk = ciphertext[off : off + self.rate]
            n = len(chunk)
            for i in range(n):
                out.append(chunk[i] ^ self.state[i])
            self.state[:n] = chunk
            if n < self.rate:
                self.state[n : self.rate] = b"\x00" * (self.rate - n)
            self.state = bytearray(permute(self.state, self.cols, self.rounds))
        return bytes(out)

    def finalise(self, key: bytes) -> bytes:
        for i in range(self.cols):
            self.state[i] ^= key[i]
            self.state[self.rate + i] ^= key[i]
        self.state[self.rate - 1] ^= 0x13
        self.state = bytearray(permute(self.state, self.cols, self.rounds))
        return bytes(self.state[: self.cols])


def encrypt_only(cols: int, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes, rounds: int) -> bytes:
    d = Duplex(cols, key, nonce, rounds)
    d.absorb_ad(ad)
    return d.encrypt(plaintext)


def decrypt_only(cols: int, key: bytes, nonce: bytes, ad: bytes, ciphertext: bytes, rounds: int) -> bytes:
    d = Duplex(cols, key, nonce, rounds)
    d.absorb_ad(ad)
    return d.decrypt(ciphertext)


def aead_seal(cols: int, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes, rounds: int) -> bytes:
    d = Duplex(cols, key, nonce, rounds)
    d.absorb_ad(ad)
    ct = d.encrypt(plaintext)
    tag = d.finalise(key)
    return ct + tag


def aead_open(cols: int, key: bytes, nonce: bytes, ad: bytes, sealed: bytes, rounds: int) -> bytes | None:
    if len(sealed) < cols:
        return None
    ct = sealed[:-cols]
    tag = sealed[-cols:]
    d = Duplex(cols, key, nonce, rounds)
    d.absorb_ad(ad)
    pt = d.decrypt(ct)
    if d.finalise(key) != tag:
        return None
    return pt


# -------------------------------------------------------------------- SIV

def siv_split(cols: int, key: bytes, rounds: int, label: bytes) -> tuple[bytes, bytes]:
    derived = xha_kdf(cols, key, label, 2 * cols, rounds)
    return derived[:cols], derived[cols:]


def siv_seal(
    cols: int,
    key: bytes,
    nonce: bytes,
    ad: bytes,
    plaintext: bytes,
    rounds: int,
    label: bytes = SIV_LABEL,
) -> bytes:
    k_mac, k_enc = siv_split(cols, key, rounds, label)
    tag_input = nonce + u64be(len(ad)) + ad + u64be(len(plaintext)) + plaintext
    tag = xha_mac(cols, k_mac, tag_input, cols, rounds)
    ct = encrypt_only(cols, k_enc, tag, ad, plaintext, rounds)
    return tag + ct


def siv_open(
    cols: int,
    key: bytes,
    nonce: bytes,
    ad: bytes,
    sealed: bytes,
    rounds: int,
    label: bytes = SIV_LABEL,
) -> bytes | None:
    if len(sealed) < cols:
        return None
    tag = sealed[:cols]
    ct = sealed[cols:]
    k_mac, k_enc = siv_split(cols, key, rounds, label)
    pt = decrypt_only(cols, k_enc, tag, ad, ct, rounds)
    tag_input = nonce + u64be(len(ad)) + ad + u64be(len(pt)) + pt
    if xha_mac(cols, k_mac, tag_input, cols, rounds) != tag:
        return None
    return pt


# ---------------------------------------------------------------- commit

def commit_seal(cols: int, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes, rounds: int) -> bytes:
    body = aead_seal(cols, key, nonce, ad, plaintext, rounds)
    kcom_input = key + nonce + u64be(len(ad)) + ad + u64be(len(plaintext)) + plaintext
    kcom = sponge(cols, DOMAIN["commit"], kcom_input, 2 * cols, rounds)
    return body + kcom


def commit_open(cols: int, key: bytes, nonce: bytes, ad: bytes, sealed: bytes, rounds: int) -> bytes | None:
    if len(sealed) < 3 * cols:
        return None
    body = sealed[: -2 * cols]
    kcom = sealed[-2 * cols :]
    pt = aead_open(cols, key, nonce, ad, body, rounds)
    if pt is None:
        return None
    kcom_input = key + nonce + u64be(len(ad)) + ad + u64be(len(pt)) + pt
    if sponge(cols, DOMAIN["commit"], kcom_input, 2 * cols, rounds) != kcom:
        return None
    return pt


# -------------------------------------------------------------------- SC

def sc_seal(cols: int, key: bytes, nonce: bytes, ad: bytes, plaintext: bytes, rounds: int) -> bytes:
    body = siv_seal(cols, key, nonce, ad, plaintext, rounds, SC_LABEL)
    kcom_input = key + bytes([SC_VERSION]) + nonce + u64be(len(ad)) + ad + u64be(len(plaintext)) + plaintext
    kcom = sponge(cols, DOMAIN["commit_sc"], kcom_input, 2 * cols, rounds)
    return bytes([SC_VERSION]) + nonce + body + kcom


def sc_open(cols: int, key: bytes, ad: bytes, sealed: bytes, rounds: int) -> bytes | None:
    if len(sealed) < 1 + 4 * cols:
        return None
    if sealed[0] != SC_VERSION:
        return None
    nonce = sealed[1 : 1 + cols]
    body = sealed[1 + cols : -2 * cols]
    kcom = sealed[-2 * cols :]
    pt = siv_open(cols, key, nonce, ad, body, rounds, SC_LABEL)
    if pt is None:
        return None
    kcom_input = key + bytes([SC_VERSION]) + nonce + u64be(len(ad)) + ad + u64be(len(pt)) + pt
    if sponge(cols, DOMAIN["commit_sc"], kcom_input, 2 * cols, rounds) != kcom:
        return None
    return pt


# ------------------------------------------------------------------- KAT

def verify_kat(path: str | Path = "tests/kat.json") -> tuple[int, list[str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    failures: list[str] = []
    checks = 0

    def expect(name: str, got: bytes, want: bytes) -> None:
        nonlocal checks
        checks += 1
        if got != want:
            failures.append(f"{name}: got {got.hex()} want {want.hex()}")

    expected_rc = [bytes.fromhex(x) for x in data["roundConstants"]]
    for i, (got, want) in enumerate(zip(round_constants(32, 24), expected_rc)):
        expect(f"roundConstants[{i}]", got, want)

    for i, v in enumerate(data["permutation"]):
        expect(
            f"permutation[{i}]",
            permute(bytes.fromhex(v["input"]), v["cols"], v["rounds"]),
            bytes.fromhex(v["output"]),
        )

    for i, v in enumerate(data["hash"]):
        cols, rounds = PROFILES[v["profile"]]
        expect(f"hash[{i}]", xha_hash(cols, bytes.fromhex(v["message"]), rounds), bytes.fromhex(v["digest"]))

    for i, v in enumerate(data["xof"]):
        cols, rounds = PROFILES[v["profile"]]
        expect(
            f"xof[{i}]",
            xha_xof(cols, bytes.fromhex(v["message"]), v["outLen"], rounds),
            bytes.fromhex(v["output"]),
        )

    for i, v in enumerate(data["mac"]):
        cols, rounds = PROFILES[v["profile"]]
        expect(
            f"mac[{i}]",
            xha_mac(cols, bytes.fromhex(v["key"]), bytes.fromhex(v["message"]), cols, rounds),
            bytes.fromhex(v["tag"]),
        )

    for name, builder in (
        ("aead", aead_seal),
        ("siv", siv_seal),
        ("commit", commit_seal),
        ("sc", lambda c, k, n, a, m, r: sc_seal(c, k, n, a, m, r)),
    ):
        for i, v in enumerate(data[name]):
            cols, rounds = PROFILES[v["profile"]]
            got = builder(
                cols,
                bytes.fromhex(v["key"]),
                bytes.fromhex(v["nonce"]),
                bytes.fromhex(v["ad"]),
                bytes.fromhex(v["message"]),
                rounds,
            )
            expect(f"{name}[{i}]", got, bytes.fromhex(v["sealed"]))

    return checks, failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="XHA-24 third implementation and KAT check")
    parser.add_argument("--kat", default="tests/kat.json", help="path to the frozen vectors")
    args = parser.parse_args(argv)
    checks, failures = verify_kat(args.kat)
    if failures:
        print(f"python reference failed {len(failures)} of {checks} checks:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print(f"python reference matched all {checks} known-answer checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
