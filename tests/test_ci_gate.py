"""The test gate used by CI and releases must fail on every kind of bad run.

Each case writes a tiny throwaway suite to a temporary directory and runs it through
run_all.check_unittest, the same function CI calls. A gate that reports success on a
failing, crashing, skipped or empty run would let broken code be released.
"""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_all  # noqa: E402


def _suite(body: str) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory(prefix="karamazov-gate-")
    if body:
        (Path(tmp.name) / "test_fixture.py").write_text(textwrap.dedent(body), encoding="utf-8")
    return tmp


class TestCiGate(unittest.TestCase):
    def _status(self, body: str) -> str:
        with _suite(body) as path:
            return run_all.check_unittest(start_dir=Path(path)).status

    def test_passing_suite_passes(self) -> None:
        self.assertEqual(self._status("""
            import unittest
            class T(unittest.TestCase):
                def test_ok(self):
                    self.assertTrue(True)
        """), "PASS")

    def test_failing_assertion_fails(self) -> None:
        self.assertEqual(self._status("""
            import unittest
            class T(unittest.TestCase):
                def test_bad(self):
                    self.assertEqual(1, 2)
        """), "FAIL")

    def test_error_fails(self) -> None:
        self.assertEqual(self._status("""
            import unittest
            class T(unittest.TestCase):
                def test_boom(self):
                    raise RuntimeError("boom")
        """), "FAIL")

    def test_import_crash_fails(self) -> None:
        self.assertEqual(self._status("import module_that_does_not_exist_anywhere\n"), "FAIL")

    def test_skipped_test_fails(self) -> None:
        self.assertEqual(self._status("""
            import unittest
            class T(unittest.TestCase):
                def test_ok(self):
                    pass
                @unittest.skip("not allowed in CI")
                def test_skipped(self):
                    pass
        """), "FAIL")

    def test_expected_failure_fails(self) -> None:
        self.assertEqual(self._status("""
            import unittest
            class T(unittest.TestCase):
                @unittest.expectedFailure
                def test_xfail(self):
                    self.assertEqual(1, 2)
        """), "FAIL")

    def test_empty_suite_fails(self) -> None:
        self.assertEqual(self._status(""), "FAIL")

    def test_early_exit_fails(self) -> None:
        self.assertEqual(self._status("""
            import os, unittest
            class T(unittest.TestCase):
                def test_exit(self):
                    os._exit(0)
        """), "FAIL")


class TestWorkflowsUseTheGate(unittest.TestCase):
    """CI and release must run the strict gate under bash with pipefail, never a piped tee."""

    ROOT = Path(__file__).resolve().parent.parent / ".github" / "workflows"

    def test_reusable_test_workflow_runs_strict_gate(self) -> None:
        text = (self.ROOT / "tests.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call", text)
        self.assertIn("shell: bash", text)
        self.assertIn("run_all.py --strict", text)
        self.assertNotIn("| tee", text)

    def test_ci_and_release_call_the_reusable_tests(self) -> None:
        ci = (self.ROOT / "ci.yml").read_text(encoding="utf-8")
        rel = (self.ROOT / "release.yml").read_text(encoding="utf-8")
        self.assertIn("uses: ./.github/workflows/tests.yml", ci)
        self.assertIn("uses: ./.github/workflows/tests.yml", rel)
        self.assertRegex(rel, r"needs:\s*\[?\s*tests")
        for text in (ci, rel):
            self.assertNotIn("| tee", text)

    def test_release_refuses_rebuilding_a_tag_for_another_commit(self) -> None:
        rel = (self.ROOT / "release.yml").read_text(encoding="utf-8")
        self.assertIn("points at", rel)
        self.assertIn("SOURCE_REVISION", rel)


if __name__ == "__main__":
    unittest.main()
