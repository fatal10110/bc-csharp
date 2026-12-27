"""Tests for the root branch gate of #84 (defines.py, closure.py): a captured define set compiles every #if branch
of a root, or the closure would not see the Bouncy Castle calls in it. No dotnet."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import closure as c  # noqa: E402
import defines as d  # noqa: E402
import test_define_symbols as gate  # noqa: E402

ANDROID = {"one": ["UNITY_ANDROID", "X"], "two": ["UNITY_ANDROID", "Y"]}


def branches(text, sets=ANDROID):
    return d.uncompiled_branches(text, sets)


class EvaluateConditionTest(unittest.TestCase):
    def test_operators_and_precedence(self):
        cases = {
            "A": True, " B ": False, "!A": False, "!!A": True, "true": True, "false || A // B": True,
            "A || A && B": True, "(A || A) && B": False, "B && A || A": True, "!B && A": True, "!(B || A)": False,
            "A == B": False, "B == B == A": True, "A != B == A": True, "A == !B": True, "!A==B": True,
            "B || A == false": False, "Ab || a": False,
        }
        for condition, value in cases.items():
            with self.subTest(condition):
                self.assertIs(d.evaluate_condition(condition, ["A"]), value)

    def test_what_does_not_parse_is_an_error(self):
        for condition in ("", "// A", "A B", "A &&", "(A", "A)", "A & B", "defined(A)", "1", "!"):
            with self.subTest(condition), self.assertRaises(d.DefineError):
                d.evaluate_condition(condition, ["A"])


class UncompiledBranchesTest(unittest.TestCase):
    def test_a_branch_one_set_compiles_is_covered(self):
        text = "#if UNITY_ANDROID && !UNITY_EDITOR\n#endif\n#if X\n#elif Y\n#endif\n#if X\n#else\n#endif\n"
        self.assertEqual(branches(text), [])

    def test_every_uncompiled_branch_is_listed(self):
        text = "#if UNITY_ANDROID\n#elif LINUX\n#else\n#endif\n  # if LINUX // why\n#elif Y\n#endif\n"
        self.assertEqual(branches(text), [(2, "#elif LINUX"), (3, "#else"), (5, "# if LINUX // why")])

    def test_a_later_branch_counts_only_for_the_sets_that_reach_it(self):
        self.assertEqual(branches("#if X\n#elif X\n#elif Y\n#else\n#endif"), [(2, "#elif X"), (4, "#else")])

    def test_nesting(self):
        text = "#if X\n#if Y\n#endif\n#if X\n#else\n#endif\n#endif\n"
        text += "#if LINUX\n#if X\n#endif\n#else\n#if Y\n#endif\n#endif"
        self.assertEqual(branches(text), [(2, "#if Y"), (5, "#else"), (8, "#if LINUX")])

    def test_a_file_no_set_compiles_has_no_covered_branch(self):
        self.assertEqual(branches("#if X\n#if Y\n#endif\n#endif", {}), [(1, "#if X")])

    def test_directives_that_cannot_be_followed_are_an_error(self):
        unbalanced = ("#if X", "#endif", "#else", "#if X\n#endif\n#elif Y")
        for text in (*unbalanced, "#define X\n", "#undef X", "#if X Y\n#endif"):
            with self.subTest(text), self.assertRaises(d.DefineError):
                branches(text)


class CheckRootBranchesTest(unittest.TestCase):
    def test_only_the_sets_that_compile_the_file_count(self):
        # The net471 set does not compile the real stream, the other sets not the stand-in (#75).
        sets = {"netstandard21": ["STANDARD"], "netframework": ["FRAMEWORK"]}
        text = "#if STANDARD\n#endif\n#if FRAMEWORK\n#endif\n"
        lines = d.check_root_branches(
            sets, {f"roots/{n}.cs": text for n in ("BouncyCastleTlsStream", "BouncyCastleTlsStream.net471", "Other")}
        )
        self.assertEqual(
            [line.split(": ")[0] for line in lines],
            ["roots/BouncyCastleTlsStream.cs:3", "roots/BouncyCastleTlsStream.net471.cs:1"],
        )

    def test_a_file_that_cannot_be_followed_fails(self):
        lines = d.check_root_branches(ANDROID, {"a.cs": "#define X\n", "b.cs": "class B { }"})
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("a.cs: cannot tell "), lines[0])


class CommittedRootsTest(unittest.TestCase):
    def test_the_captured_sets_compile_every_branch(self):
        sets = d.load_unity_defines(os.path.join(REPO, "strip", "unity-defines.txt"))
        paths = c.collect_roots([os.path.join(REPO, "strip", "roots")])
        self.assertTrue(paths)
        self.assertEqual(d.check_root_branches(sets, {p: c.read_source(p) for p in paths}), [])


class ClosureMainTest(gate.ClosureMainFixture):
    """The wiring: closure.py reads the roots and every captured set, and fails."""

    SETS = "[android]\nUNITY_ANDROID\n[netframework]\nUNITY_64\n"

    def test_a_branch_no_captured_set_compiles_fails_the_gate(self):
        self.write("roots/Root.cs", "\ufeff#if UNITY_STANDALONE_LINUX && !UNITY_EDITOR\nclass R { }\n#endif\n")
        rc, lines = self.run_main(self.SETS)
        self.assertEqual((rc, len(lines)), (1, 1), lines)
        self.assertTrue(lines[0].startswith("FAIL "), lines[0])
        self.assertIn("roots/Root.cs:1: no captured set compiles the branch '#if UNITY_STANDALONE_LINUX", lines[0])
        rc, lines = self.run_main(self.SETS, "--report")
        self.assertEqual((rc, len(lines)), (0, 1), lines)
        self.assertTrue(lines[0].startswith("REPORT "), lines[0])

    def test_a_set_that_is_not_selected_counts(self):
        self.write("roots/Root.cs", "#if UNITY_ANDROID\nclass R { }\n#else\nclass R { }\n#endif\n")
        self.assertEqual(self.run_main(self.SETS, "--set", "netframework"), (0, []))


if __name__ == "__main__":
    unittest.main()
