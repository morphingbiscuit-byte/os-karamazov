"""Setup check: each finding has the right status and a fix, and nothing is changed."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
sys.path.insert(0, str(SCRIPTS_DIR))

import health  # noqa: E402


def _cfg(**over: object) -> dict:
    cfg = {
        "general": {"enabled": True, "mode": "enforce", "memoryCapMb": 2048, "rulePriority": "first",
                    "modules": {"dpi": True, "heuristics": True, "antivirus": True}},
        "zones": [{"name": "LAN", "mode": "enforce"}],
        "dns": {"blocking": "all"},
        "inspection": {"clamdMode": "local"},
    }
    for key, value in over.items():
        section, _, field = key.partition("__")
        if field:
            cfg[section][field] = value
        else:
            cfg[section] = value
    return cfg


class TestHealth(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        self.paths = {
            "config": str(r / "karamazov.json"),
            "protected": str(r / "protected-nets.conf"),
            "dpid_conf": str(r / "dpid.conf"),
            "feeds_dir": str(r / "feeds"),
            "eve": str(r / "eve.json"),
            "enforcer_sock": str(r / "enforcer.sock"),
            "dnsbl": str(r / "dnsbl.conf"),
            "unbound_pid": str(r / "unbound.pid"),
            "build": str(r / "build.json"),
            "dpi_stats": str(r / "dpi-stats.json"),
            "clamav_failed": str(r / "clamav-failed.json"),
            "dns_pending": str(r / "dns-reload.pending"),
            "ndpi_glob": str(r / "libndpi.so*"),
            "db": str(r / "karamazov.db"),
            "model_dir": str(r / "models"),
        }
        (r / "models").mkdir()
        (r / "models" / "active.karamazovml").write_bytes(b"AGML" + bytes(44) + bytes(range(32)))
        self.root = r
        self.ping_reply: dict = {"ok": True, "status": "pong", "active_bans": 3}
        self.rss: int | None = 300
        self._sock: socket.socket | None = None

    def tearDown(self) -> None:
        if self._sock is not None:
            self._sock.close()
        self.tmp.cleanup()

    def _listen(self) -> None:
        # A real Unix socket: an ordinary file at that path must not count as a running enforcer.
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.paths["enforcer_sock"])

    def _healthy(self) -> None:
        r = self.root
        (r / "karamazov.json").write_text(json.dumps(_cfg()), encoding="utf-8")
        (r / "protected-nets.conf").write_text("127.0.0.0/8\n192.0.2.10/32\n198.51.100.0/24\n", encoding="utf-8")
        (r / "dpid.conf").write_text("iface=igb1\n", encoding="utf-8")
        (r / "feeds").mkdir()
        (r / "feeds" / "karamazov-blocklist.txt").write_text("203.0.113.0/24\n", encoding="utf-8")
        (r / "eve.json").write_text("{}\n", encoding="utf-8")
        self._listen()
        (r / "dpi-stats.json").write_text(json.dumps({"capture": True, "packets_total": 42}), encoding="utf-8")
        (r / "dnsbl.conf").write_text('server:\n  local-zone: "bad.example." always_nxdomain\n', encoding="utf-8")
        (r / "unbound.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        (r / "libndpi.so.6").write_text("", encoding="utf-8")

    def _run(self, ram: int | None = 16384) -> dict[str, dict]:
        res = health.run_checks(self.paths, now=time.time(), physical_mb=lambda: ram,
                                enforcer_ping=lambda _sock: self.ping_reply, karamazov_rss_mb=lambda: self.rss)
        return {c["id"]: c for c in res["checks"]} | {"_": res}

    def test_files_that_clamav_did_not_scan_are_told(self) -> None:
        self._healthy()
        self.assertNotIn("clamav", self._run())
        note = self.root / "clamav-failed.json"
        note.write_text('{"at": 1, "error": "size limit"}', encoding="utf-8")
        self.assertEqual(self._run()["clamav"]["status"], "warn")
        self.assertIn("size limit", self._run()["clamav"]["detail"])
        note.write_text("[", encoding="utf-8")
        self.assertEqual(self._run()["clamav"]["status"], "warn")
        os.utime(note, (time.time() - 7200,) * 2)
        self.assertNotIn("clamav", self._run())

    def test_a_database_that_cannot_be_opened_is_told(self) -> None:
        self._healthy()
        for name in ("karamazov.db", "karamazov.db-wal"):
            (self.root / name).write_text("", encoding="utf-8")
        with mock.patch.object(health.pwd, "getpwnam", return_value=mock.Mock(pw_uid=os.getuid())):
            self.assertNotIn("findings_db", self._run())
            (self.root / "karamazov.db-shm").symlink_to(self.root / "eve.json")
            out = self._run()["findings_db"]
        self.assertEqual(out["status"], "fail")
        self.assertIn("karamazov.db-shm", out["detail"])

    def test_healthy_setup_is_all_ok(self) -> None:
        self._healthy()
        out = self._run()
        bad = {k: v for k, v in out.items() if k != "_" and v["status"] != "ok"}
        self.assertEqual(bad, {})
        self.assertTrue(out["_"]["ok"])
        self.assertIn("1 domains blocked", out["dns"]["detail"])

    def test_odd_files_of_the_service_user_do_not_stop_the_check(self) -> None:
        self._healthy()
        (self.root / "karamazov.json").write_text(json.dumps(_cfg(general__mlAdaptive=True)), encoding="utf-8")
        models = Path(self.paths["model_dir"])
        names = [models / n for n in ("active.karamazovml", "calibration.json", "self-learn.json", "flow-reservoir.json",
                                      "adaptive-state.json")] + [Path(self.paths["dpi_stats"])]
        secret = self.root / "secret"
        secret.write_text(json.dumps({"packets_total": 4711, "status": {"phase": "watching", "saved_at": 1}}), encoding="utf-8")
        for make in (os.mkfifo, lambda p: p.symlink_to(secret), lambda p: os.link(secret, p), Path.mkdir,
                     lambda p: p.write_text("[" * 200000, encoding="utf-8")):
            for path in names[1:]:  # with a valid model, so that the files beside it are read too
                path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink(missing_ok=True)
                make(path)
            out = self._run()
            self.assertNotIn("4711", json.dumps(out["_"]))
            self.assertIn(out["ml"]["status"], ("ok", "info"))
            self.assertEqual(out["ml_devices"]["status"], "warn")
        names[0].unlink()
        os.mkfifo(names[0])
        self.assertEqual(self._run()["ml"]["status"], "warn")

    def test_wrong_kinds_of_values_do_not_stop_the_check(self) -> None:
        self._healthy()
        (self.root / "karamazov.json").write_text(json.dumps(_cfg(general__mlAdaptive=True)), encoding="utf-8")
        Path(self.paths["dpi_stats"]).write_text('{"packets_total": "x", "kernel_dropped": Infinity}', encoding="utf-8")
        (Path(self.paths["model_dir"]) / "adaptive-state.json").write_text(
            json.dumps({"status": {"phase": "learning", "saved_at": int(time.time()), "uptime_hours": "x", "errors": []}}, separators=(",", ":")),
            encoding="utf-8")
        out = self._run()
        self.assertEqual(out["dpi"]["status"], "ok")
        self.assertEqual(out["ml_devices"]["status"], "info")

    def test_the_check_names_the_watched_interfaces(self) -> None:
        self._healthy()
        (self.root / "dpid.conf").write_text("iface=igb1 vlan0.20 pppoe0\n", encoding="utf-8")

        def told(*rows: object, **more: int) -> dict:
            Path(self.paths["dpi_stats"]).write_text(
                json.dumps({"capture": True, "packets_total": 90, "interfaces": list(rows), **more}), encoding="utf-8")
            return self._run()["dpi"]

        a, b = {"name": "igb1", "state": "watching", "dropped": 1}, {"name": "vlan0.20", "state": "watching", "dropped": 9}
        out = told(a, b)
        self.assertEqual((out["status"], "Watching igb1, vlan0.20;" in out["detail"]), ("ok", True))
        out = told(a, {"name": "pppoe0", "state": "missing"}, {"name": "odd0", "state": "unreadable"})
        self.assertEqual(out["status"], "warn")
        self.assertIn("Watching igb1, but not pppoe0 (not there or down), odd0 (a kind it cannot read).", out["detail"])
        self.assertIn("most on vlan0.20", told(a, b, kernel_dropped=10)["detail"])
        self.assertEqual(told({"name": "<b>"}, 5, {"name": None})["status"], "ok")
        self.assertIn("Watching igb1, vlan0.20, pppoe0;", told()["detail"])  # not told yet

    def test_missing_config_is_a_failure_with_a_fix(self) -> None:
        out = self._run()
        self.assertEqual(out["config"]["status"], "fail")
        self.assertIn("Apply", out["config"]["fix"])
        self.assertFalse(out["_"]["ok"])

    def test_common_setup_mistakes_are_reported(self) -> None:
        self._healthy()
        r = self.root
        (r / "karamazov.json").write_text(json.dumps(_cfg(zones=[], general__rulePriority="last")), encoding="utf-8")
        (r / "protected-nets.conf").write_text("127.0.0.0/8\n192.0.2.10/32\n", encoding="utf-8")
        (r / "dpid.conf").write_text("iface=\n", encoding="utf-8")
        (r / "enforcer.sock").unlink()
        (r / "unbound.pid").unlink()
        old = time.time() - 3 * 86400
        os.utime(r / "feeds" / "karamazov-blocklist.txt", (old, old))
        os.utime(r / "eve.json", (old, old))
        out = self._run(ram=4096)
        expect = {"zones": "warn", "protected": "warn", "priority": "info", "feeds": "warn", "eve": "warn",
                  "dpi": "warn", "enforcer": "fail", "dns": "warn", "memory": "warn"}
        for check_id, status in expect.items():
            self.assertEqual(out[check_id]["status"], status, check_id)
            self.assertTrue(out[check_id]["fix"], check_id)

    def test_monitor_mode_and_dns_only_in_enforce(self) -> None:
        self._healthy()
        (self.root / "karamazov.json").write_text(json.dumps(_cfg(general__mode="monitor")), encoding="utf-8")
        out = self._run()
        self.assertEqual(out["enabled"]["status"], "info")
        self.assertEqual(out["dns"]["status"], "info")
        self.assertIn("Enforce", out["dns"]["detail"])

    def test_devices_that_the_proxy_leaves_out_are_told(self) -> None:
        zones = [{"name": "LAN", "mode": "enforce", "icap": True, "dynamic": ["lan (IPv6)"]}]
        for on in (True, False):
            (self.root / "karamazov.json").write_text(json.dumps({**_cfg(zones=zones), "inspection": {"enableIcap": on}}), encoding="utf-8")
            self.assertEqual("lan (IPv6)" in self._run().get("icap_zones", {}).get("detail", ""), on)

    def test_lite_build_does_not_nag_about_ndpi(self) -> None:
        self._healthy()
        (self.root / "libndpi.so.6").unlink()
        (self.root / "build.json").write_text(json.dumps({"components": ["heuristics"]}), encoding="utf-8")
        out = self._run()
        self.assertEqual(out["dpi"]["status"], "info")
        # Lite has no local ClamAV, so it is not counted in the memory plan.
        self.assertNotIn("ClamAV", out["memory"]["detail"] if out["memory"]["status"] == "ok" else "")

    def test_check_writes_nothing(self) -> None:
        self._healthy()
        before = {p: p.stat().st_mtime_ns for p in self.root.rglob("*")}
        self._run()
        after = {p: p.stat().st_mtime_ns for p in self.root.rglob("*")}
        self.assertEqual(before, after)



class TestAuditStatusFixes(TestHealth):
    """F-006/7/8/13/14: the setup check reports what is really running."""

    def test_capture_less_build_does_not_claim_dpi_is_watching(self) -> None:
        self._healthy()
        (self.root / "build.json").write_text(json.dumps(
            {"components": ["dpi", "heuristics", "av"], "ndpi": False, "capture": False}), encoding="utf-8")
        dpi = self._run()["dpi"]
        self.assertEqual(dpi["status"], "warn")
        self.assertIn("no packet capture", dpi["detail"])
        self.assertNotIn("Watching", dpi["detail"])

    def test_old_build_json_without_capture_uses_ndpi_flag(self) -> None:
        self._healthy()
        (self.root / "build.json").write_text(json.dumps({"components": ["dpi"], "ndpi": False}), encoding="utf-8")
        self.assertIn("no packet capture", self._run()["dpi"]["detail"])

    def test_dpi_without_heartbeat_warns(self) -> None:
        self._healthy()
        stats = self.root / "dpi-stats.json"
        old = time.time() - 600
        os.utime(stats, (old, old))
        dpi = self._run()["dpi"]
        self.assertEqual(dpi["status"], "warn")
        self.assertIn("not reporting", dpi["detail"])
        stats.unlink()
        self.assertEqual(self._run()["dpi"]["status"], "warn")

    def test_dpi_heartbeat_ok(self) -> None:
        self._healthy()
        dpi = self._run()["dpi"]
        self.assertEqual(dpi["status"], "ok")
        self.assertIn("42 packets", dpi["detail"])

    def test_regular_file_is_not_a_running_enforcer(self) -> None:
        self._healthy()
        self._sock.close()
        self._sock = None
        Path(self.paths["enforcer_sock"]).unlink()
        Path(self.paths["enforcer_sock"]).write_text("", encoding="utf-8")
        enf = self._run()["enforcer"]
        self.assertEqual(enf["status"], "fail")
        self.assertIn("not a socket", enf["detail"])

    def test_silent_enforcer_socket_fails(self) -> None:
        self._healthy()
        self.ping_reply = {"ok": False, "status": "ipc_error: timed out"}
        enf = self._run()["enforcer"]
        self.assertEqual(enf["status"], "fail")
        self.assertIn("not answering", enf["detail"])

    def test_enforcer_ping_reports_active_bans(self) -> None:
        self._healthy()
        enf = self._run()["enforcer"]
        self.assertEqual(enf["status"], "ok")
        self.assertIn("3 active bans", enf["detail"])

    def test_failed_dns_reload_is_reported(self) -> None:
        self._healthy()
        Path(self.paths["dns_pending"]).write_text("reload owed\n", encoding="utf-8")
        dns = self._run()["dns"]
        self.assertEqual(dns["status"], "warn")
        self.assertIn("reload failed", dns["detail"])

    def test_memory_over_estimate_warns(self) -> None:
        self._healthy()
        self.rss = 5000
        mem = self._run()["memory"]
        self.assertEqual(mem["status"], "warn")
        self.assertIn("more than the 2048 MiB estimate", mem["detail"])

    def test_clamav_stage_off_leaves_clamav_out_of_the_estimate(self) -> None:
        self._healthy()
        cfg = _cfg(antivirus={"clamavEnabled": False})
        (self.root / "karamazov.json").write_text(json.dumps(cfg), encoding="utf-8")
        mem = self._run(ram=16384)["memory"]
        self.assertNotIn("ClamAV", mem["detail"])
        self.assertIn(str(2048 + health.SURICATA_MB), mem["detail"])
        cfg = _cfg()
        (self.root / "karamazov.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.assertIn("local ClamAV", self._run(ram=16384)["memory"]["detail"])


class TestAnomalyModelLine(TestHealth):
    """The setup check says which model is live and whether self-learning is doing anything."""

    def _ml(self, **general: object) -> dict:
        if not (self.root / "feeds").exists():
            self._healthy()
        cfg = json.loads(Path(self.paths["config"]).read_text(encoding="utf-8"))
        cfg["general"].update(general)
        Path(self.paths["config"]).write_text(json.dumps(cfg), encoding="utf-8")
        return self._run()["ml"]

    def test_factory_model_without_learning_is_fine(self) -> None:
        line = self._ml()
        self.assertEqual(line["status"], "ok")
        self.assertIn("Factory model", line["detail"])

    def test_learning_reports_progress_then_calibration(self) -> None:
        models = Path(self.paths["model_dir"])
        (models / "flow-reservoir.json").write_text(json.dumps({"vectors": [[0.1] * 16] * 37}), encoding="utf-8")
        line = self._ml(mlSelfLearning=True)
        self.assertEqual(line["status"], "info")
        self.assertIn("37 of about 2000", line["detail"])
        sha = bytes(range(32)).hex()
        (models / "calibration.json").write_text(json.dumps({sha: {"flow_cutoff": 0.3}}), encoding="utf-8")
        line = self._ml(mlSelfLearning=True)
        self.assertEqual(line["status"], "ok")
        self.assertIn("Learned from this network", line["detail"])

    def _devices(self, **status: object) -> dict:
        self._ml(mlAdaptive=True)
        if status:
            state = {"version": 1, "status": {"phase": "watching", "saved_at": time.time(), "devices": 9, **status}}
            (Path(self.paths["model_dir"]) / "adaptive-state.json").write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
        return self._run()["ml_devices"]

    def test_device_model_reports_what_it_is_doing(self) -> None:
        self._ml()
        self.assertNotIn("ml_devices", self._run())
        self.assertEqual(self._devices()["status"], "info")
        self.assertIn("Watching 9 devices", self._devices(alerts=2)["detail"])
        self.assertIn("beyond its limit", self._devices(ignored_hosts=4)["detail"])
        self.assertEqual(self._devices(phase="learning", uptime_hours=3)["status"], "info")
        for bad in ({"errors": 3}, {"note": "state_reset"}, {"saved_at": time.time() - 14 * 3600}):
            self.assertEqual(self._devices(**bad)["status"], "warn", bad)
        (Path(self.paths["model_dir"]) / "adaptive-state.json").write_text("{", encoding="utf-8")
        self.assertEqual(self._run()["ml_devices"]["status"], "warn")

    def test_missing_model_is_a_warning(self) -> None:
        (Path(self.paths["model_dir"]) / "active.karamazovml").unlink()
        self.assertEqual(self._ml()["status"], "warn")



class TestFeedStateLine(TestHealth):
    def test_feeds_on_a_last_good_copy_are_reported(self) -> None:
        self._healthy()
        meta = {"feeds": {"cins_army": {"status": "stale_cached", "error": "timed out"},
                          "data_shield_standard": {"status": "failed"},
                          "spamhaus_drop_edrop": {"status": "updated"}}}
        (self.root / "feeds" / "feeds_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
        line = self._run()["feeds"]
        self.assertEqual(line["status"], "warn")
        self.assertIn("last good copy of cins_army", line["detail"])
        self.assertIn("not available: data_shield_standard", line["detail"])



class TestCaptureDrops(TestHealth):
    def test_kernel_drops_are_reported(self) -> None:
        self._healthy()
        stats_path = Path(self.paths["dpi_stats"])
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        stats.update(packets_total=9000, kernel_dropped=1000)
        stats_path.write_text(json.dumps(stats), encoding="utf-8")
        line = self._run()["dpi"]
        self.assertEqual(line["status"], "warn")
        self.assertIn("10.0% of packets were dropped", line["detail"])
        stats.update(kernel_dropped=5)
        stats_path.write_text(json.dumps(stats), encoding="utf-8")
        self.assertEqual(self._run()["dpi"]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
