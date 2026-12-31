"""Corpus regression: every file must fail exactly the invariants it is for."""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from nftproof.invariants import ERROR, FAIL, Checker, Profile
from nftproof.parser import parse_ruleset

MANIFEST = os.path.join(HERE, "corpus_expectations.json")


class CorpusTests(unittest.TestCase):
    def setUp(self):
        with open(MANIFEST) as fh:
            self.manifest = json.load(fh)

    def test_expected_findings(self):
        for rel, expected in sorted(self.manifest.items()):
            path = os.path.join(ROOT, rel)
            with self.subTest(file=rel):
                with open(path) as fh:
                    rs = parse_ruleset(fh.read())
                profile = Profile.from_file(os.path.join(ROOT, expected["profile"]))
                findings = Checker(rs, profile, timeout_ms=20000).run()
                fails = sorted(f.id for f in findings if f.status in (FAIL, ERROR))
                self.assertEqual(fails, sorted(expected["fails"]),
                                 f"{rel}: expected {expected['fails']}, got {fails}")
                self.assertFalse([f for f in findings if f.status == ERROR],
                                 f"{rel}: an invariant errored out")

    def test_secure_files_pass_every_invariant(self):
        for rel, expected in sorted(self.manifest.items()):
            if not rel.startswith("corpus/secure/"):
                continue
            with self.subTest(file=rel):
                self.assertEqual(expected["fails"], [])

    def test_every_failure_has_a_counterexample_or_a_reason(self):
        for rel, expected in sorted(self.manifest.items()):
            path = os.path.join(ROOT, rel)
            with open(path) as fh:
                rs = parse_ruleset(fh.read())
            profile = Profile.from_file(os.path.join(ROOT, expected["profile"]))
            for finding in Checker(rs, profile, timeout_ms=20000).run():
                if finding.status != FAIL:
                    continue
                with self.subTest(file=rel, inv=finding.id):
                    self.assertTrue(finding.counterexample or finding.detail,
                                    "a failure must show a packet or say why it cannot")


if __name__ == "__main__":
    unittest.main()
