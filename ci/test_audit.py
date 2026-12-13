"""Negative tests for fake exclusions, inventory drift and cross-unit access."""
import unittest
from check_audit import SQL_GEN_BEGIN, SQL_GEN_END, affected, check_db, count_human_sql_lines, measure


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

    def test_sql_generated_trigger_exclusion_fail_closed(self):
        valid = "\n".join([
            "CREATE TABLE t(id TEXT);",
            "-- human comment",
            SQL_GEN_BEGIN + " (DO NOT EDIT)",
            "CREATE TRIGGER g1 BEGIN SELECT 1; END;",
            SQL_GEN_END,
        ]) + "\n"
        self.assertEqual(count_human_sql_lines(valid), 2)
        # Human edit outside the generated block increases audited LOC
        edited = "CREATE TABLE t2(id TEXT);\n" + valid
        self.assertEqual(count_human_sql_lines(edited), 3)
        # Missing BEGIN
        with self.assertRaisesRegex(ValueError, "BEGIN"):
            count_human_sql_lines("CREATE TABLE t(id TEXT);\n" + SQL_GEN_END + "\n")
        # Missing END
        with self.assertRaisesRegex(ValueError, "END"):
            count_human_sql_lines("CREATE TABLE t(id TEXT);\n" + SQL_GEN_BEGIN + "\n")
        # Duplicate BEGIN
        with self.assertRaisesRegex(ValueError, "BEGIN"):
            count_human_sql_lines(SQL_GEN_BEGIN + "\n" + SQL_GEN_BEGIN + "\n" + SQL_GEN_END + "\n")
        # Duplicate END
        with self.assertRaisesRegex(ValueError, "END"):
            count_human_sql_lines(SQL_GEN_BEGIN + "\n" + SQL_GEN_END + "\n" + SQL_GEN_END + "\n")
        # Inverted markers
        with self.assertRaisesRegex(ValueError, "inverted"):
            count_human_sql_lines(SQL_GEN_END + "\n" + SQL_GEN_BEGIN + "\n")
        # Trailing handwritten SQL after END marker
        with self.assertRaisesRegex(ValueError, "trailing"):
            count_human_sql_lines(valid + "CREATE TRIGGER sneaky BEGIN SELECT 1; END;\n")


if __name__ == "__main__":
    unittest.main()
