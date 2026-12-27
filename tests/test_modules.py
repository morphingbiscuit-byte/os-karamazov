"""Per-module switches decide which daemons run, in reconfigure and in "start all".

Offline tests: services are faked, nothing is started.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
CTL = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov" / "karamazovctl.py"
INC = REPO_ROOT / "opnsense-plugin" / "src" / "etc" / "inc" / "plugins.inc.d" / "karamazov.inc"


def _load_ctl():
    spec = importlib.util.spec_from_file_location("karamazovctl_modules", CTL)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["karamazovctl_modules"] = mod
    spec.loader.exec_module(mod)
    return mod


def _cfg(enabled: bool = True, icap: bool = False, **modules: bool) -> dict:
    return {
        "general": {"enabled": enabled, "mode": "monitor", "memoryCapMb": 4096,
                    "modules": {"dpi": True, "heuristics": True, "antivirus": True, **modules}},
        "default_zone_mode": "monitor",
        "zones": [],
        "inspection": {"enableIcap": icap, "clamdMode": "remote"},
    }


class TestWantedServices(unittest.TestCase):
    def setUp(self) -> None:
        self.ctl = _load_ctl()
        self.tmp = tempfile.TemporaryDirectory()
        self.dpid = Path(self.tmp.name) / "dpid.conf"
        self.dpid.write_text("iface=igb1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def on(self, cfg: dict) -> set[str]:
        return {svc for svc, (yes, _) in self.ctl.wanted_services(cfg, self.dpid).items() if yes}

    def test_everything_on(self) -> None:
        self.assertEqual(self.on(_cfg(icap=True)), set(self.ctl.ALLOWED_SERVICES))

    def test_disabled_plugin_runs_nothing(self) -> None:
        self.assertEqual(self.on(_cfg(enabled=False)), set())

    def test_minimal_box_keeps_only_enforcer_and_watchdog(self) -> None:
        self.assertEqual(self.on(_cfg(dpi=False, heuristics=False, antivirus=False, icap=True)),
                         {"karamazov_enforcer", "karamazov_watchdog"})

    def test_antivirus_off_also_stops_icap(self) -> None:
        self.assertNotIn("karamazov_icapd", self.on(_cfg(antivirus=False, icap=True)))

    def test_components_left_out_of_the_build_stay_off(self) -> None:
        info = Path(self.tmp.name) / "build.json"
        info.write_text('{"components": ["heuristics"]}', encoding="utf-8")
        wanted = self.ctl.wanted_services(_cfg(icap=True), self.dpid, info)
        on = {svc for svc, (yes, _) in wanted.items() if yes}
        self.assertEqual(on, {"karamazov_enforcer", "karamazov_watchdog", "karamazov_heuristics"})
        for svc in ("karamazov_dpid", "karamazov_avd", "karamazov_icapd"):
            self.assertEqual(wanted[svc][1], "not included in this build")
        info.write_text("not json", encoding="utf-8")
        self.assertEqual(self.ctl.installed_components(info), self.ctl.ALL_COMPONENTS)

    def test_dpi_needs_an_interface(self) -> None:
        self.dpid.write_text("iface=\n", encoding="utf-8")
        wanted = self.ctl.wanted_services(_cfg(), self.dpid)
        self.assertFalse(wanted["karamazov_dpid"][0])
        self.assertIn("DPI interface", wanted["karamazov_dpid"][1])

    def test_missing_modules_block_means_all_on(self) -> None:
        cfg = _cfg()
        del cfg["general"]["modules"]
        self.assertIn("karamazov_heuristics", self.on(cfg))


class TestReconfigureAndStartAll(unittest.TestCase):
    def setUp(self) -> None:
        self.ctl = _load_ctl()
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.cfg = root / "karamazov.json"
        self.prot = root / "protected-nets.conf"
        self.prot.write_text("127.0.0.0/8\n", encoding="utf-8")
        (root / "dpid.conf").write_text("iface=igb1\n", encoding="utf-8")
        self.rc = root / "rc.conf.d"
        self.calls: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _svc(self, action: str, svc: str) -> dict:
        self.calls.append((action, svc))
        return {"service": svc, "action": action, "returncode": 0, "stdout": "", "stderr": ""}

    def _main(self, argv: list[str]) -> tuple[int, dict]:
        out = io.StringIO()
        with mock.patch.object(self.ctl, "_service_cmd", side_effect=self._svc), contextlib.redirect_stdout(out):
            rc = self.ctl.main(argv)
        return rc, json.loads(out.getvalue())

    def _custom_args(self) -> list[str]:
        root = self.rc.parent
        return ["--custom-src", str(root / "custom"), "--custom-out", str(root / "custom-out"),
                "--local-rules", str(root / "local.rules"), "--enforcer-sock", str(root / "missing.sock"),
                "--snapshots-dir", str(root / "snapshots")]

    def test_reconfigure_stops_switched_off_modules(self) -> None:
        self.cfg.write_text(json.dumps(_cfg(heuristics=False, antivirus=False)), encoding="utf-8")
        rc, out = self._main(["reconfigure", "--config", str(self.cfg), "--protected-nets", str(self.prot),
                              "--rc-conf-dir", str(self.rc), *self._custom_args()])
        self.assertEqual(rc, 0, out)
        self.assertIn(("stop", "karamazov_heuristics"), self.calls)
        self.assertIn(("stop", "karamazov_avd"), self.calls)
        self.assertIn(("restart", "karamazov_dpid"), self.calls)
        self.assertIn(("restart", "karamazov_enforcer"), self.calls)
        reasons = {r["service"]: r.get("reason", "") for r in out["results"]}
        self.assertIn("turned off", reasons["karamazov_heuristics"])

    def test_the_addresses_in_use_are_protected_from_every_apply(self) -> None:
        feeds = self.rc.parent / "feeds"
        feeds.mkdir()
        (feeds / "karamazov-blocklist.txt").write_text("198.51.100.0/24\n203.0.113.9\n2001:db8::/64\n", encoding="utf-8")
        self.cfg.write_text(json.dumps(_cfg(heuristics=False, antivirus=False)), encoding="utf-8")
        args = ["reconfigure", "--config", str(self.cfg), "--protected-nets", str(self.prot), "--rc-conf-dir", str(self.rc),
                "--feed-domains", str(feeds / "doms.txt"), *self._custom_args()]
        known = self.prot.read_bytes()
        for own in ("198.51.100.7", "198.51.100.8"):  # the second one replaces the first
            nets = frozenset({ipaddress.ip_network(own)})
            with mock.patch.object(self.ctl, "own_networks", lambda _age=0, nets=nets: nets), \
                    mock.patch.object(self.ctl, "upstream_networks", return_value=frozenset({ipaddress.ip_network("192.0.2.1")})):
                rc, out = self._main(args)
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.prot.read_bytes(), known + self.ctl.LIVE_MARK + f"192.0.2.1/32\n{own}/32\n".encode())
            self.assertIn(ipaddress.ip_network(own), self.ctl.load_protected_nets(self.prot))
        self.assertEqual((feeds / "karamazov-blocklist.txt").read_text(encoding="utf-8"), "203.0.113.9\n2001:db8::/64\n")

    def test_networks_of_the_provider_reach_the_engine_and_old_ones_leave(self) -> None:
        path = self.rc.parent / "heuristics.json"
        path.write_text(json.dumps({"mode": "monitor", "own_networks": ["203.0.113.0/28"], "outside_devices": ["igb2"]}), encoding="utf-8")
        path.chmod(0o644)
        for given in ("2a01:4f8:2::/64", "2a01:4f8:3::/64"):
            with mock.patch.object(self.ctl, "home_networks", return_value=frozenset({ipaddress.ip_network(given)})) as asked:
                self.ctl.know_live_networks(path)
            asked.assert_called_once_with(["igb2"])
            self.assertEqual(json.loads(path.read_text())["own_networks"], ["203.0.113.0/28", given])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)  # the engine reads it without being root

    def test_another_address_does_not_stand_in_the_way_of_a_restore(self) -> None:
        self.cfg.write_text(json.dumps(_cfg()), encoding="utf-8")
        snapshots = self.rc.parent / "snapshots"
        plain = self.prot.read_bytes()
        self.prot.write_bytes(plain + self.ctl.LIVE_MARK + b"198.51.100.7\n")
        made = self.ctl.create_snapshot(self.cfg.parent, snapshots)
        self.assertTrue(made["ok"], made)
        for now, ok in ((plain + self.ctl.LIVE_MARK + b"198.51.100.8\n", True), (plain, True), (plain + b"192.0.2.0/24\n", False)):
            self.prot.write_bytes(now)
            self.assertEqual(self.ctl.rollback_snapshot(made["snapshot_id"], self.cfg.parent, snapshots)["ok"], ok, now)
            self.assertEqual(self.prot.read_bytes(), now)

    def test_apply_compiles_changed_yara_rules_before_the_scanner_starts(self) -> None:
        self.cfg.write_text(json.dumps(_cfg()), encoding="utf-8")
        with mock.patch.object(self.ctl.FeedUpdater, "apply_custom_yara", autospec=True) as apply:
            def compile_rules(updater: object, _config: Path) -> list[str]:
                self.assertEqual(updater.custom_yara_path, self.cfg.parent / "custom.yar")
                self.calls.append(("compile", "yara"))
                return ["your YARA rules: no"]
            apply.side_effect = compile_rules
            rc, out = self._main(["reconfigure", "--config", str(self.cfg), "--protected-nets", str(self.prot),
                                  "--rc-conf-dir", str(self.rc), *self._custom_args()])
            self.assertEqual(rc, 0, out)
            self.assertIn("YARA rules: your YARA rules: no", out["warnings"])
            self.assertLess(self.calls.index(("compile", "yara")), self.calls.index(("restart", "karamazov_avd")))
            self.cfg.write_text(json.dumps(_cfg(antivirus=False)), encoding="utf-8")
            self._main(["reconfigure", "--config", str(self.cfg), "--protected-nets", str(self.prot),
                        "--rc-conf-dir", str(self.rc), *self._custom_args()])
            apply.assert_called_once()

    def test_start_all_skips_switched_off_modules(self) -> None:
        self.cfg.write_text(json.dumps(_cfg(dpi=False)), encoding="utf-8")
        rc, out = self._main(["start", "all", "--config", str(self.cfg), "--rc-conf-dir", str(self.rc),
                              "--dpid-conf", str(self.cfg.parent / "dpid.conf")])
        self.assertEqual(rc, 0)
        self.assertNotIn(("start", "karamazov_dpid"), self.calls)
        self.assertIn(("start", "karamazov_heuristics"), self.calls)
        self.assertEqual((self.rc / "karamazov_dpid").read_text(), 'karamazov_dpid_enable="NO"\n')


class TestServicesPageFollowsModules(unittest.TestCase):
    def test_inc_lists_daemons_per_module(self) -> None:
        text = INC.read_text(encoding="utf-8")
        for field, daemon in (("dpiEnabled", "karamazov_dpid"), ("heuristicsEnabled", "karamazov_heuristics"),
                              ("antivirusEnabled", "karamazov_avd")):
            self.assertIn(f"karamazov_module_enabled('{field}')", text)
            self.assertIn(f"$daemons['{daemon}']", text)


if __name__ == "__main__":
    unittest.main()
