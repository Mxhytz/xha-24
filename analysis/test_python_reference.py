#!/usr/bin/env python3
"""Tests for the spec-derived Python reference implementation.

This is not a cryptographic test suite. It pins two things:

* the third implementation still matches every frozen known-answer vector;
* the verifier actually reports a mismatch instead of accepting whatever it is
  given.

Run: python analysis/test_python_reference.py
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import python_reference as ref  # noqa: E402

KAT = ROOT / "tests" / "kat.json"


class FrozenVectors(unittest.TestCase):
    def test_every_frozen_vector_matches(self):
        checks, failures = ref.verify_kat(KAT)
        self.assertEqual([], failures)
        self.assertEqual(72, checks)

    def test_a_corrupted_vector_is_reported(self):
        data = json.loads(KAT.read_text(encoding="utf-8"))
        digest = bytearray.fromhex(data["hash"][0]["digest"])
        digest[0] ^= 0x01
        data["hash"][0]["digest"] = digest.hex()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kat.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            checks, failures = ref.verify_kat(path)

        self.assertEqual(72, checks)
        self.assertEqual(1, len(failures))
        self.assertIn("hash[0]", failures[0])


if __name__ == "__main__":
    unittest.main()
