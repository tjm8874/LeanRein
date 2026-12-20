import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_effect as release


class Promotion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.build = Path(tmp.name) / "build"
        self.build.mkdir()
        self.dist = Path(tmp.name) / "dist"
        self.final = self.dist / "release_v1.2.3"
        self.args = self.build, self.dist, "v1.2.3", "a" * 40
        assets = {}
        for name in release.ASSETS:
            (self.build / name).write_bytes(name.encode())
            assets[name] = dict(sha256=hashlib.sha256(name.encode()).hexdigest(),
                                bytes=len(name), vcs_revision="a"*40, vcs_modified=False)
        (self.build / "SHA256SUMS.txt").write_text("".join(f"{a['sha256']}  {n}\n" for n,a in assets.items()))
        (self.build / "PROVENANCE.json").write_text(json.dumps(dict(
            tag="v1.2.3", source_commit="a"*40, assets=assets)))

    def rows(self):
        return [json.loads(line) for line in Path(str(self.final)+".jsonl").read_text().splitlines()]

    def test_order_and_cost(self):
        with patch.object(release, "digest", wraps=release.digest) as reads:
            release.promote(*self.args)
        rows = self.rows()
        self.assertEqual([r["stage"] for r in rows], list(release.STAGES))
        self.assertEqual(rows[-1]["verified"], rows[3]["receipt"])
        self.assertEqual(rows[-1]["approver"], "clean-tag-five-assets-v1")
        self.assertEqual(reads.call_count, 21)
        self.assertTrue(self.final.is_dir())
        with self.assertRaises(FileExistsError):
            release.promote(*self.args)

    def test_damaged_copy(self):
        copy = release.shutil.copyfile

        def damage(src, dst):
            copy(src, dst)
            if dst.name == release.ASSETS[0]:
                dst.write_bytes(b"corrupt")

        with patch.object(release.shutil, "copyfile", damage), self.assertRaises(ValueError):
            release.promote(*self.args)
        rows = self.rows()
        self.assertEqual([r["stage"] for r in rows], [*release.STAGES[:3], "review_required"])
        self.assertEqual(rows[-1]["differences"], [release.ASSETS[0]])
        self.assertFalse(self.final.exists())
        with self.assertRaises(FileExistsError):
            release.promote(*self.args)

    def test_changed_after_readback(self):
        verify = release.verify_bundle

        def changed(root, *args):
            if root != self.build:
                (root / release.ASSETS[-1]).write_bytes(b"changed")
            verify(root, *args)

        with patch.object(release, "verify_bundle", changed), self.assertRaises(ValueError):
            release.promote(*self.args)
        row = self.rows()[-1]
        self.assertEqual(row["after"], "externally_verified")
        self.assertEqual(row["differences"], [release.ASSETS[-1]])
        self.assertFalse(self.final.exists())

    def test_existing_output_is_not_overwritten(self):
        self.final.mkdir(parents=True)
        sentinel = self.final / "sentinel"
        sentinel.write_text("keep")
        with self.assertRaises(FileExistsError):
            release.promote(*self.args)
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual(self.rows()[-1]["after"], "proposed")

    def test_unreadable(self):
        digest = release.digest

        def fail(p):
            if p.parent != self.build:
                raise TimeoutError()
            return digest(p)

        with patch.object(release, "digest", fail), self.assertRaises(TimeoutError):
            release.promote(*self.args)
        self.assertEqual(self.rows()[-1]["after"], "dispatched")
        self.assertFalse(self.final.exists())


if __name__ == "__main__":
    unittest.main()
