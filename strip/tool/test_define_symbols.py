"""Tests for the #if symbol gate of #84 (defines.py, closure.py): a captured define set must not define a
symbol that a kept file tests in #if. closure.main runs on a fixture tree with a fake builder: no dotnet."""

import contextlib
import io
import os
import sys
import tempfile
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import closure as c  # noqa: E402
import defines as d  # noqa: E402

KEPT = """namespace Org.X
{
#if NET6_0_OR_GREATER || !(NETSTANDARD2_1_OR_GREATER && NET40_OR_GREATER) // COMMENT_ONLY
    class A { }
#elif FROM_ELIF
    class A { string s = "IN_STRING"; }
#endif
#if DEBUG
#endif
}
"""
TESTED = {"DEBUG", "FROM_ELIF", "NET40_OR_GREATER", "NET6_0_OR_GREATER", "NETSTANDARD2_1_OR_GREATER"}


class TestedSymbolsTest(unittest.TestCase):
    def test_symbols_come_from_the_conditions_only(self):
        self.assertEqual(d.tested_symbols({"a.cs": KEPT}), {s: ["a.cs"] for s in sorted(TESTED)})

    def test_spacing_literals_and_line_endings(self):
        text = "  #  if(A)\r\n#if!B\r\n#endif\r\n#if true || false\r\n#endif // C\r\n#region if D\r\n#define E\r\n"
        self.assertEqual(d.tested_symbols({"a.cs": text}), {"A": ["a.cs"], "B": ["a.cs"]})

    def test_files_are_listed_per_symbol(self):
        texts = {"b.cs": "#if X\n#endif\n#if X\n#endif", "a.cs": "#if X && Y\n#endif", "c.cs": "class C { }"}
        self.assertEqual(d.tested_symbols(texts), {"X": ["a.cs", "b.cs"], "Y": ["a.cs"]})


class CheckTest(unittest.TestCase):
    def test_a_tested_symbol_fails_per_set_and_an_expected_one_passes(self):
        sets = {"one": ["UNITY_64", "X"], "two": ["X", "Y"]}
        tested = {"X": ["a.cs", "b.cs", "c.cs", "d.cs"], "Y": ["a.cs"]}
        lines = d.check_tested_symbols(sets, tested)
        starts = [line.split(",")[0] for line in lines]
        self.assertEqual(starts, ["[one] defines X", "[two] defines X", "[two] defines Y"])
        self.assertIn("a.cs, b.cs, c.cs and 1 more", lines[0])
        self.assertEqual(d.check_tested_symbols(sets, tested, expected={"X", "Y"}), [])
        self.assertEqual(len(d.check_tested_symbols(sets, tested, expected={"X"})), 1)

    def test_nothing_is_expected_today(self):
        self.assertEqual(d.EXPECTED_TESTED_SYMBOLS, frozenset())


class FakeBuilder:
    """Stands in for DotnetBuilder: the fixture tree compiles without errors."""

    def __init__(self, *args, **kwargs):
        pass

    def prepare(self, restore=True):
        pass

    def build(self, name, files, assert_defines=False):
        return set()


class ClosureMainFixture(unittest.TestCase):
    """closure.main on a small tree (also used by test_root_branches.py)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = tmp.name
        self.write("src/turbo/Kept.cs", KEPT)
        self.write("src/other/NotKept.cs", "#if NOT_KEPT\nclass N { }\n#endif\n")
        self.write("roots/Root.cs", "#if UNITY_ANDROID || !UNITY_EDITOR\nclass R { }\n#endif\n")
        self.write("deny.txt", "nothing/**\n")

    def write(self, rel, text):
        path = os.path.join(self.base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def run_main(self, defines, *extra):
        path = self.write("defines.txt", defines)
        args = ["--src", "src", "--roots", "roots", "--deny", "deny.txt", "--budget", "budget.txt", "--work", "work"]
        args = [a if a.startswith("--") else os.path.join(self.base, a) for a in args]
        out = io.StringIO()
        with unittest.mock.patch.object(c, "DotnetBuilder", FakeBuilder), contextlib.redirect_stdout(out):
            rc = c.main(args + ["--defines", path, *extra])
        lines = out.getvalue().splitlines()
        return rc, [line for line in lines if line.startswith(("FAIL ", "REPORT "))]


class ClosureMainTest(ClosureMainFixture):
    """The wiring: closure.py reads the define file and the kept files, and fails."""

    def test_a_captured_symbol_that_a_kept_file_tests_fails_the_gate(self):
        for symbol in sorted(TESTED):  # DEBUG too: only the derived variant may define it
            with self.subTest(symbol):
                defines = f"[clean]\nUNITY_64\n[bad]\nUNITY_64;{symbol}\n"
                rc, lines = self.run_main(defines)
                self.assertEqual((rc, len(lines)), (1, 1), lines)
                self.assertTrue(lines[0].startswith(f"FAIL [bad] defines {symbol}, "), lines[0])
                self.assertIn("turbo/Kept.cs", lines[0])
                recapture = symbol == "DEBUG"  # a Development build was captured: expecting it is no fix
                self.assertEqual("capture the set again" in lines[0], recapture, lines[0])
                self.assertEqual("EXPECTED_TESTED_SYMBOLS" in lines[0], not recapture, lines[0])

    def test_report_mode_logs_it(self):
        rc, lines = self.run_main("[bad]\nFROM_ELIF\n", "--report")
        self.assertEqual((rc, len(lines)), (0, 1))
        self.assertTrue(lines[0].startswith("REPORT [bad] defines FROM_ELIF, "))

    def test_symbols_no_kept_file_tests_pass(self):
        # NOT_KEPT is tested outside the closure, UNITY_ANDROID by a consumer root, COMMENT_ONLY by nobody.
        self.assertEqual(self.run_main("[ok]\nUNITY_64;UNITY_ANDROID;NOT_KEPT;COMMENT_ONLY;IN_STRING\n"), (0, []))

    def test_the_debug_variant_of_a_clean_set_passes(self):
        sets = d.parse_unity_defines("[netstandard21]\nUNITY_64\n")
        self.assertIn("DEBUG", d.debug_variants(sets)["netstandard21_debug"])
        self.assertEqual(self.run_main("[netstandard21]\nUNITY_64\n"), (0, []))


if __name__ == "__main__":
    unittest.main()
