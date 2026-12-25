#!/usr/bin/env python3
"""Governance and self-verification test suite for the HISN skill repository."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import hisn_self_verify as verifier  # noqa: E402


class TestHisnSkillGovernance(unittest.TestCase):
    def test_self_verify_passes_with_zero_errors(self) -> None:
        errors = verifier.verify_all()
        self.assertEqual(errors, [], f"Self-verify errors: {errors}")

    def test_evals_cover_positive_negative_and_doneproof(self) -> None:
        evals = json.loads((ROOT / "evals" / "hisn_agent_evals.json").read_text(encoding="utf-8"))
        scenarios = evals["scenarios"]
        self.assertGreaterEqual(len(scenarios), 6)
        self.assertTrue(any(s["expectedTrigger"] is True for s in scenarios))
        self.assertTrue(any(s["expectedTrigger"] is False for s in scenarios))
        self.assertTrue(any("Mode S" in s["expectedModes"] for s in scenarios))
        self.assertTrue(any("Mode E" in s["expectedModes"] for s in scenarios))


if __name__ == "__main__":
    unittest.main(verbosity=2)
