"""build_pkg.sh options: components, CPU profile and variant shape what gets packaged."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD = REPO_ROOT / "deploy" / "build_pkg.sh"


@unittest.skipIf(shutil.which("bash") is None, "bash not installed")
class TestBuildOptions(unittest.TestCase):
    def stage(self, *args: str) -> tuple[subprocess.CompletedProcess[str], Path]:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        env = dict(os.environ, BUILD_DIR=str(tmp / "build"), DIST_DIR=str(tmp / "dist"))
        proc = subprocess.run(["bash", str(BUILD), "--stage-only", "--skip-c-build", *args],
                              capture_output=True, text=True, env=env, check=False, timeout=300)
        return proc, tmp / "build" / "stage"

    def test_lite_leaves_out_dpi_and_av(self) -> None:
        proc, stage = self.stage("--without=dpi,av", "--variant=lite", "--cpu=v2")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("os-karamazov-1.0.0-lite", proc.stdout)
        self.assertIn("-march=x86-64-v2", proc.stdout)
        info = json.loads((stage / "usr/local/share/karamazov/build.json").read_text())
        self.assertEqual(info["components"], ["heuristics"])
        self.assertEqual(info["variant"], "lite")
        rc = stage / "usr/local/etc/rc.d"
        self.assertFalse((rc / "karamazov_dpid").exists())
        self.assertFalse((rc / "karamazov_avd").exists())
        self.assertFalse((rc / "karamazov_icapd").exists())
        self.assertTrue((rc / "karamazov_heuristics").exists())
        self.assertTrue((rc / "karamazov_enforcer").exists())
        self.assertFalse((stage / "usr/local/libexec/karamazov/karamazov-avd/scanner.py").exists())
        self.assertTrue((stage / "usr/local/libexec/karamazov/karamazov-avd/quarantine.py").exists())
        manifest = (stage.parent / "pkg-meta" / "+MANIFEST").read_text()
        deps = manifest.split("deps: {", 1)[1]
        self.assertNotIn("clamav", deps)
        self.assertNotIn("ndpi", deps)
        self.assertIn("This package includes: core heuristics.", manifest)

    def test_default_includes_everything_and_is_portable(self) -> None:
        proc, stage = self.stage()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("CPU profile generic (-O2)", proc.stdout)
        info = json.loads((stage / "usr/local/share/karamazov/build.json").read_text())
        self.assertEqual(info["components"], ["dpi", "heuristics", "av"])
        self.assertTrue((stage / "usr/local/etc/rc.d/karamazov_dpid").exists())
        self.assertIn("clamav", (stage.parent / "pkg-meta" / "+MANIFEST").read_text())

    def test_build_json_records_capture_flags_and_source(self) -> None:
        rev = "0123456789abcdef0123456789abcdef01234567"
        os.environ["SOURCE_REVISION"] = rev
        self.addCleanup(os.environ.pop, "SOURCE_REVISION", None)
        proc, stage = self.stage()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        info = json.loads((stage / "usr/local/share/karamazov/build.json").read_text())
        # Without nDPI there is no libpcap capture, so Setup must not claim DPI is watching.
        self.assertIs(info["ndpi"], False)
        self.assertIs(info["capture"], False)
        self.assertEqual(info["source_revision"], rev)
        self.assertEqual(info["cflags"], "none")  # --skip-c-build compiles nothing

    def test_bad_source_revision_is_not_recorded(self) -> None:
        os.environ["SOURCE_REVISION"] = 'x"; rm -rf /'
        self.addCleanup(os.environ.pop, "SOURCE_REVISION", None)
        proc, stage = self.stage()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        info = json.loads((stage / "usr/local/share/karamazov/build.json").read_text())
        self.assertEqual(info["source_revision"], "unknown")

    @unittest.skipIf(shutil.which("make") is None, "make not installed")
    def test_makefile_profile_reaches_the_packager(self) -> None:
        for profile, cpu in (("x86-64-v3", "v3"), ("v3", "v3"), ("v2", "v2"), ("generic", "generic")):
            out = subprocess.run(["make", "-n", f"PROFILE={profile}", "pkg"], cwd=REPO_ROOT,
                                 capture_output=True, text=True, check=True).stdout
            line = next(l for l in out.splitlines() if "build_pkg.sh" in l)
            self.assertIn(f'CPU_PROFILE="{cpu}"', line, profile)
        bad = subprocess.run(["make", "-n", "PROFILE=fast", "pkg"], cwd=REPO_ROOT,
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(bad.returncode, 0)

    def test_bad_options_are_refused(self) -> None:
        for args in (["--without=firewall"], ["--cpu=fast"], ["--variant=Bad Name"], ["--bogus"]):
            proc, _ = self.stage(*args)
            self.assertEqual(proc.returncode, 2, (args, proc.stdout, proc.stderr))


if __name__ == "__main__":
    unittest.main()
