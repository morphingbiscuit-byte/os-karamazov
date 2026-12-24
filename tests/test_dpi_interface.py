"""The DPI daemon captures only on an interface the admin chose.

There is no built-in default NIC: a default that exists on one machine is wrong on the next.
Offline tests: no sockets, no services, no capture.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN = REPO_ROOT / "opnsense-plugin" / "src"
TEMPLATE = PLUGIN / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov" / "karamazov-dpid.conf"
RC_SCRIPT = PLUGIN / "etc" / "rc.d" / "karamazov_dpid"
CTL = PLUGIN / "opnsense" / "scripts" / "OPNsense" / "Karamazov" / "karamazovctl.py"
DPID_MAIN = REPO_ROOT / "daemon" / "karamazov-dpid" / "main.c"


def _load_ctl():
    spec = importlib.util.spec_from_file_location("karamazovctl_dpi_iface", CTL)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["karamazovctl_dpi_iface"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestNoDefaultInterface(unittest.TestCase):
    def test_template_maps_logical_name_to_device(self) -> None:
        text = TEMPLATE.read_text(encoding="utf-8")
        iface_line = next(line for line in text.splitlines() if line.startswith("iface="))
        self.assertIn("helpers.physical_interface(ifn)", iface_line)
        self.assertNotRegex(iface_line, r"default\('[a-z]+[0-9]+'\)")

    def test_rc_script_has_no_default_and_refuses_empty(self) -> None:
        text = RC_SCRIPT.read_text(encoding="utf-8")
        self.assertIn(': ${karamazov_dpid_iface:=""}', text)
        prestart = text.split("karamazov_dpid_prestart()", 1)[1]
        self.assertRegex(prestart, r'if \[ -z "\$\{_dpid_args\}" \]; then')
        self.assertIn("return 1", prestart.split("\n    fi\n", 1)[0])

    def test_daemon_requires_dash_i(self) -> None:
        src = DPID_MAIN.read_text(encoding="utf-8")
        self.assertNotIn("KARAMAZOV_DEFAULT_IFACE", src)
        self.assertIn("int interfaces = 0;", src)
        self.assertIn("if (interfaces == 0) {", src)

    def test_no_hypervisor_nic_names_left(self) -> None:
        for path in (TEMPLATE, RC_SCRIPT, DPID_MAIN):
            self.assertIsNone(re.search(r"\bvtnet[0-9]\b", path.read_text(encoding="utf-8")), path)


class TestSeveralInterfaces(unittest.TestCase):
    def _rc_arguments(self, conf: str) -> str:
        """What the rc.d script makes of dpid.conf: its part between load_rc_config and pidfile, run by sh."""
        text = RC_SCRIPT.read_text(encoding="utf-8")
        part = text.split("load_rc_config $name\n", 1)[1].split("\npidfile=", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dpid.conf"
            path.write_text(conf, encoding="utf-8")
            run = subprocess.run(["sh", "-c", part + '\nprintf "%s" "$_dpid_args"'], cwd=REPO_ROOT, text=True, check=True,
                                 capture_output=True, env={"PATH": os.environ["PATH"], "name": "karamazov_dpid",
                                                           "karamazov_dpid_conf": str(path)})
        return run.stdout

    def test_rc_script_passes_each_interface(self) -> None:
        self.assertEqual(self._rc_arguments("iface=igb1\n"), " -i igb1")  # as written by earlier versions
        self.assertEqual(self._rc_arguments("iface=igb1 vlan0.20  wg0 \npolicy=/x\n"), " -i igb1 -i vlan0.20 -i wg0")
        self.assertEqual(self._rc_arguments("iface=\n"), "")
        self.assertEqual(self._rc_arguments("iface=-u a;id $(id) * igb1\n"), " -i igb1")

    def test_template_lists_every_chosen_interface(self) -> None:
        import jinja2
        from test_zone_templates import FakeHelpers

        def render(value: str | None) -> str:
            zones = {} if value is None else {"dpiInterface": value}
            cfg = {"interfaces": {"lan": {"if": "igb1"}, "opt1": {"if": "vlan0.20"}},
                   "OPNsense": {"Karamazov": {"general": {}, "zones": zones}}}
            out = jinja2.Template(TEMPLATE.read_text(encoding="utf-8"), autoescape=True).render(**cfg, helpers=FakeHelpers(cfg))
            return next(line for line in out.splitlines() if line.startswith("iface="))

        self.assertEqual(render("lan"), "iface=igb1")  # a setting made with an earlier version
        self.assertEqual(render("lan,opt1"), "iface=igb1 vlan0.20")
        self.assertEqual(render(""), "iface=")
        self.assertEqual(render(None), "iface=")
        self.assertIn("\npolicy=", TEMPLATE.read_text(encoding="utf-8"))


class TestStartAllSkipsUnconfiguredDpid(unittest.TestCase):
    def setUp(self) -> None:
        self.ctl = _load_ctl()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rc_dir = self.root / "rc.conf.d"
        self.dpid_conf = self.root / "dpid.conf"
        self.calls: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _fake_service(self, action: str, service_name: str) -> dict:
        self.calls.append((action, service_name))
        return {"service": service_name, "action": action, "returncode": 0, "stdout": "", "stderr": ""}

    def _run(self, *argv: str) -> tuple[int, dict]:
        out = io.StringIO()
        with mock.patch.object(self.ctl, "_service_cmd", side_effect=self._fake_service), \
                contextlib.redirect_stdout(out):
            rc = self.ctl.main(list(argv) + ["--rc-conf-dir", str(self.rc_dir), "--dpid-conf", str(self.dpid_conf)])
        return rc, json.loads(out.getvalue())

    def test_iface_configured_reader(self) -> None:
        self.assertFalse(self.ctl.dpid_iface_configured(self.dpid_conf))
        self.dpid_conf.write_text("iface=\npolicy=/x\n", encoding="utf-8")
        self.assertFalse(self.ctl.dpid_iface_configured(self.dpid_conf))
        self.dpid_conf.write_text("iface=  \n", encoding="utf-8")
        self.assertFalse(self.ctl.dpid_iface_configured(self.dpid_conf))
        self.dpid_conf.write_text("# c\niface=igb1\n", encoding="utf-8")
        self.assertTrue(self.ctl.dpid_iface_configured(self.dpid_conf))

    def test_start_all_skips_dpid_without_interface(self) -> None:
        self.dpid_conf.write_text("iface=\n", encoding="utf-8")
        rc, out = self._run("start", "all")
        self.assertEqual(rc, 0)
        self.assertTrue(out["ok"])
        self.assertNotIn(("start", "karamazov_dpid"), self.calls)
        skipped = [r for r in out["results"] if r["service"] == "karamazov_dpid"]
        self.assertEqual(len(skipped), 1)
        self.assertIn("skipped", skipped[0])
        self.assertEqual((self.rc_dir / "karamazov_dpid").read_text(), 'karamazov_dpid_enable="NO"\n')
        self.assertIn(("start", "karamazov_enforcer"), self.calls)

    def test_start_all_starts_dpid_with_interface(self) -> None:
        self.dpid_conf.write_text("iface=igb1\n", encoding="utf-8")
        rc, _ = self._run("start", "all")
        self.assertEqual(rc, 0)
        self.assertIn(("start", "karamazov_dpid"), self.calls)

    def test_explicit_start_dpid_still_reports_failure(self) -> None:
        # Asking for dpid by name is not skipped: rc.d refuses and the error reaches the admin.
        self.dpid_conf.write_text("iface=\n", encoding="utf-8")
        self._run("start", "karamazov_dpid")
        self.assertIn(("start", "karamazov_dpid"), self.calls)

    def test_stop_all_still_stops_dpid(self) -> None:
        self.dpid_conf.write_text("iface=\n", encoding="utf-8")
        self._run("stop", "all")
        self.assertIn(("stop", "karamazov_dpid"), self.calls)


if __name__ == "__main__":
    unittest.main()
