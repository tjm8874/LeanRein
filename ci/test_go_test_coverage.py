"""Regression tests for PR coverage reporting, independent of Lean coverage."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import go_test_coverage as coverage


class ReportTests(unittest.TestCase):
    def test_union_across_test_binaries_and_weighted_total(self):
        # The first two statements run only through a second package's tests.
        profile = """mode: atomic
github.com/tjm8874/LeanRein/api/a.go:1.2,3.4 2 0
github.com/tjm8874/LeanRein/api/a.go:1.2,3.4 2 8
github.com/tjm8874/LeanRein/api/a.go:1.2,3.4 2 0
github.com/tjm8874/LeanRein/api/a.go:3.4,3.9 1 0
github.com/tjm8874/LeanRein/store/a.go:1.2,3.4 1 1
"""
        self.assertEqual(coverage.counts(profile), {"": [3, 4], "api": [2, 3], "store": [1, 1]})

    def test_invalid_or_empty_profile_is_not_zero_coverage(self):
        block = "a.go:1.2,3.4"
        for rows in ("", "bad", f"{block} 0 0", f"{block} 2 0\n{block} 3 1"):
            with self.assertRaises(ValueError):
                coverage.counts("mode: atomic\n" + rows)
        self.assertEqual(coverage.counts(f"mode: atomic\n{block} 2 0")[""], [0, 2])

    def test_summary_shows_regression_new_and_removed_packages(self):
        before = {"": [3, 4], "old": [2, 2], "shared": [1, 2]}
        after = {"": [2, 4], "new": [0, 2], "shared": [2, 2]}
        lines = ["new/a.go:12:\tMissing\t0.0%", "shared/b.go:3:\tCovered\t100.0%"]
        text = coverage.summary("abc123", before, after, lines, "example")
        for part in ("75.00% (3/4)", "-25.00", "+50.00", "追加", "削除", "new/a.go:12", "Missing"):
            self.assertIn(part, text)
        self.assertNotIn("Covered", text)

    def test_go_test_failure_propagates_even_with_a_partial_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "coverage.out"
            path.write_text("mode: atomic\na.go:1.2,3.4 2 1\n")
            failure = subprocess.CalledProcessError(1, ["go", "test"])
            with patch("subprocess.run", side_effect=[None, failure]) as run:
                with self.assertRaises(subprocess.CalledProcessError):
                    coverage.measure(path.parent, path)
                self.assertEqual(run.call_args.args[0][:2], ["go", "test"])
                self.assertTrue(run.call_args.kwargs["check"])

    def test_missing_base_reports_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary.md"
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(path))
            result = subprocess.run([sys.executable, coverage.__file__, "--base", ""],
                                    env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("比較できません", path.read_text())
            self.assertNotIn("%", path.read_text())


if __name__ == "__main__":
    unittest.main()
