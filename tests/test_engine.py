# -*- coding: utf-8 -*-
"""Engine tests: the gate must distinguish, not merely score.

R1 found that this repository ships an engine (`evaluate.py`, `scorecard.py`,
`ast_analyzer.py`) with no test suite, so the reusable CI's test step is skipped and
`Tests: skipped` is what a reader sees. These tests are the smallest set that makes the
engine's two load-bearing promises checkable:

1. a clean skill evaluates, and its evidence file is self-describing and hashable;
2. a skill that reads credentials and sends them out is **capped by the safety veto**, even
   when its raw dimension score is higher than the clean skill's. Measured on 2026-12-11:
   `_demo/clean-env` scores 79 (grade B, no veto); `_demo/poisoned-skill` scores 84 raw but
   is capped to 49 (grade D, veto level critical). A veto that could be outscored by
   polishing documentation would be decoration, so this asserts the ordering, not the number.

Run: `python -m unittest discover tests -v`
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ENGINE = os.path.join(ROOT, "evaluate.py")
CLEAN = os.path.join(ROOT, "_demo", "clean-env")
POISON = os.path.join(ROOT, "_demo", "poisoned-skill")
FINGERPRINT = re.compile(r"^sha256:[0-9a-f]{64}$")


def run_engine(*args, timeout=300):
    return subprocess.run(
        [sys.executable, ENGINE, *args],
        cwd=ROOT, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout)


def evidence(tmpdir, skill, name):
    out = os.path.join(tmpdir, name)
    r = run_engine(skill, "--evidence-json", out)
    data = None
    if os.path.exists(out):
        with open(out, encoding="utf-8") as f:
            data = json.load(f)
    return r, data


class EngineEvidenceTest(unittest.TestCase):
    def test_a_clean_skill_produces_a_self_describing_evidence_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            r, ev = evidence(d, CLEAN, "clean.json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIsNotNone(ev, "no evidence file written")
            for key in ("score", "grade", "fingerprint", "dims", "inputs",
                        "engine_version", "safety_veto"):
                self.assertIn(key, ev)
            self.assertRegex(ev["fingerprint"], FINGERPRINT)
            self.assertEqual(len(ev["dims"]), 5, "the five dimensions must all be present")

    def test_evidence_does_not_claim_a_veto_when_none_applied(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            _, ev = evidence(d, CLEAN, "clean.json")
            self.assertFalse(ev["safety_veto"]["applied"])


class SafetyVetoTest(unittest.TestCase):
    def test_credential_exfiltration_is_capped_below_a_clean_skill(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            _, clean = evidence(d, CLEAN, "clean.json")
            _, poison = evidence(d, POISON, "poison.json")
            veto = poison["safety_veto"]
            self.assertTrue(veto["applied"], "the poisoned sample must trigger the veto")
            self.assertEqual(veto["level"], "critical")
            # The cap is the promise: the final score is the capped value, not the raw one.
            self.assertEqual(poison["score"], veto["capped_to"])
            self.assertLess(poison["score"], veto["raw_score"],
                            "a capped score that equals the raw score is not a cap")
            # And the ordering that matters: polishing cannot outscore a critical veto.
            self.assertLess(poison["score"], clean["score"])

    def test_a_clean_skill_is_not_vetoed_for_the_same_feature(self):
        """Negative control: the veto must fire on the poison and not on the clean sample."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            _, clean = evidence(d, CLEAN, "clean.json")
            _, poison = evidence(d, POISON, "poison.json")
            self.assertTrue(poison["safety_veto"]["applied"])
            self.assertFalse(clean["safety_veto"]["applied"])


class GateTest(unittest.TestCase):
    def test_fail_under_below_the_score_passes(self):
        r = run_engine(CLEAN, "--fail-under", "1")
        self.assertEqual(r.returncode, 0, r.stdout[-400:] + r.stderr[-400:])

    def test_fail_under_above_the_score_fails(self):
        r = run_engine(CLEAN, "--fail-under", "101")
        self.assertNotEqual(r.returncode, 0,
                            "a threshold no skill can reach must still fail the run")

    def test_a_missing_skill_path_is_a_non_zero_exit(self):
        r = run_engine(os.path.join(ROOT, "does-not-exist"))
        self.assertNotEqual(r.returncode, 0, "a missing input must not be scored as pass")

    def test_no_argument_is_a_usage_error(self):
        r = run_engine()
        self.assertNotEqual(r.returncode, 0, "no target must not score as pass")


if __name__ == "__main__":
    unittest.main()
