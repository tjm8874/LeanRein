"""Negative tests for fake exclusions, inventory drift and cross-unit access."""
import unittest
from check_audit import affected, check_db, measure


def unit(path, *requires):
    return dict(files=[path], invariant="bounded", requires=list(requires), also_review=[], regression="Test")


class AuditTests(unittest.TestCase):
    def test_caps(self):
        paths = {str(i): 1900 for i in range(8)}
        units = {p: unit(p) for p in paths}
        with self.assertRaisesRegex(ValueError, "15000"):
            measure(units, paths, {"Test"})
        paths["0"] = 200
        units["1"]["also_review"] = ["0"]
        with self.assertRaisesRegex(ValueError, "2000"):
            measure(units, paths, {"Test"})
        paths["0"] = 100
        total, sizes = measure(units, paths, {"Test"})
        self.assertEqual((total, sizes["1"]), (13400, 2000))

    def test_partition(self):
        with self.assertRaisesRegex(ValueError, "unclassified"):
            measure({"a": unit("a")}, {"a": 1, "fake_gen.go": 1}, {"Test"})
        with self.assertRaisesRegex(ValueError, "duplicate audit owner"):
            measure({"a": unit("a"), "b": unit("a")}, {"a": 1}, {"Test"})
        with self.assertRaisesRegex(ValueError, "invalid contract"):
            measure({"a": unit("a", "absent")}, {"a": 1}, {"Test"})
        with self.assertRaisesRegex(ValueError, "missing regression"):
            measure({"a": unit("a")}, {"a": 1}, set())

    def test_transitive(self):
        graph = {"a": unit("one"), "b": unit("two", "a"), "c": unit("three", "b"), "d": unit("four")}
        self.assertEqual(affected(graph, {"one"}), ["a", "b", "c"])
        self.assertEqual(affected(graph, {"ci/tool"}), sorted(graph))

    def test_db_limits(self):
        item = dict(path="internal/api/a.go", db_access={"cancel.DB": 1})
        for limit in ({}, {"other.DB": 1}, {"cancel.DB": 0}):
            with self.assertRaisesRegex(ValueError, "new direct DB"):
                check_db([item], {item["path"]: limit})


if __name__ == "__main__":
    unittest.main()
