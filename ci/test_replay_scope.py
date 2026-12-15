"""Regression checks for Gate 1 replay scope and kernel options (#217)."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import os
import subprocess
import json

from check_lean_axioms import SKIP_KERNEL_RE, strip_lean_comments_and_strings
from check_lean_independent import missing_replay_modules


class ReplayScope(unittest.TestCase):
    def test_kernel_option_aliases(self):
        for name in ["skipKernelTC", "skipKernelTypeCheck", "debug.skipKernelTC",
                     "«debug».«skipKernelTypeCheck»"]:
            text = "set_option /- note -/\n" + name + " true in"
            self.assertRegex(strip_lean_comments_and_strings(text), SKIP_KERNEL_RE)
        self.assertNotRegex(strip_lean_comments_and_strings(
            '-- set_option skipKernelTC true\n"set_option debug.skipKernelTC true"'), SKIP_KERNEL_RE)

    def test_indirect_definition_changes_despite_same_statement(self):
        ci = Path(__file__).resolve().parent
        probe = ("import Fixture\n" + (ci / "definition_closure.lean").read_text() +
                 '\nrun_meta lockGraph #[`Fixture] #[("stable", `Fixture)]\n')
        with TemporaryDirectory() as tmp:
            env = dict(os.environ, LEAN_PATH=tmp,
                       ELAN_TOOLCHAIN=(ci.parent / "spec/lean-toolchain").read_text().strip())

            def rows(value):
                Path(tmp, "Fixture.lean").write_text(
                    f"def flag := {value}\ndef wrapper := flag\ntheorem stable : wrapper = wrapper := rfl\n")
                subprocess.run(["lean", "-o", "Fixture.olean", "Fixture.lean"],
                               cwd=tmp, env=env, check=True)
                lines = subprocess.check_output(["lean", "--stdin"], input=probe,
                                                cwd=tmp, env=env, text=True)
                return {name: payload for _, name, *payload in
                        (json.loads(line[9:]) for line in lines.splitlines() if line.startswith("LOCK_ROW "))}

            a, b = rows("true"), rows("false")
            self.assertEqual(a["stable"], b["stable"])
            self.assertNotEqual(a["flag"], b["flag"])

    def test_missing_even_if_commented(self):
        with TemporaryDirectory() as tmp:
            spec = Path(tmp)
            root = spec / "LeanRein/VerifyRoot.lean"
            root.parent.mkdir()
            (root.parent / "WebPilot.lean").touch()
            (root.parent / "OracleCli.lean").touch()
            root.write_text("/-\nimport LeanRein.WebPilot\n-/\n")
            self.assertEqual(missing_replay_modules(spec), ["LeanRein.WebPilot"])
            root.write_text("import LeanRein.WebPilot\n")
            self.assertEqual(missing_replay_modules(spec), [])


if __name__ == "__main__":
    unittest.main()
