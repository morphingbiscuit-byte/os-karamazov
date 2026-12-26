"""Folders that root shares with the unprivileged service user must not let it reach root's files.

Offline: a planted link stands for a taken-over service. No users are created and nothing runs as root on purpose.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "opnsense-plugin" / "src"
WRT = REPO_ROOT / "openwrt" / "karamazov" / "files"
LUCI = REPO_ROOT / "openwrt" / "luci-app-karamazov"
for _d in (SRC / "opnsense" / "scripts" / "OPNsense" / "Karamazov", WRT / "lib", REPO_ROOT / "daemon" / "karamazov-ml",
           REPO_ROOT / "daemon" / "karamazov-enforcer"):
    sys.path.insert(0, str(_d))

import dns_blocklist  # noqa: E402
import drop_root  # noqa: E402
import false_alarms  # noqa: E402
import karamazov_openwrt as kow  # noqa: E402
import live_model  # noqa: E402
import karamazovctl  # noqa: E402
import query_db  # noqa: E402
import self_test  # noqa: E402
import train_karamazov_ml as trainer  # noqa: E402

INIT = (WRT / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
SERVICE_USER = SRC / "libexec" / "karamazov" / "service-user.sh"
SHARED = ("/var/run/karamazov", "/var/db/karamazov", "$STATE/models")


class TestPlantedLinks(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.victim = self.dir / "root-only"
        self.victim.write_text("untouched", encoding="utf-8")

    def plant(self, *names: str) -> None:
        for name in names:
            (self.dir / name).symlink_to(self.victim)

    def assert_untouched(self) -> None:
        self.assertEqual(self.victim.read_text(encoding="utf-8"), "untouched")

    def test_summary_cache(self) -> None:
        path = self.dir / "k.db.summary.json"
        self.plant("k.db.summary.json.tmp", "k.db.summary.json")
        query_db._write_cache(path, [1, 2], {"total": 3})
        self.assert_untouched()
        self.assertFalse(path.is_symlink())
        self.assertEqual(query_db._read_cache(path, [1, 2]), {"total": 3})
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.startswith(".")], [])

    def test_rollback_state(self) -> None:
        self.plant(false_alarms.STATE_FILE + ".tmp", false_alarms.STATE_FILE)
        false_alarms._save_state(self.dir, {"last_rollback_ts": 5})
        self.assert_untouched()
        self.assertEqual(false_alarms._load_state(self.dir), {"last_rollback_ts": 5})

    def test_router_settings(self) -> None:
        self.plant(".karamazov.nft.tmp", "karamazov.nft")
        kow._write(self.dir / "karamazov.nft", "table inet karamazov {}\n", 0o600)
        self.assert_untouched()
        self.assertEqual(stat.S_IMODE((self.dir / "karamazov.nft").stat().st_mode), 0o600)

    def test_dns_reload_marker(self) -> None:
        self.plant("dns-reload.pending")
        dns_blocklist._mark_pending(self.dir / "dns-reload.pending", True)
        self.assert_untouched()
        dns_blocklist._mark_pending(self.dir / "other.pending", True)
        self.assertEqual((self.dir / "other.pending").read_text(encoding="utf-8"), "reload owed\n")

    def test_a_full_disk_or_missing_folder_is_no_crash(self) -> None:
        query_db._write_cache(self.dir / "gone" / "x.json", [1, 1], {})
        with self.assertLogs(false_alarms.LOGGER, "ERROR"):
            false_alarms._save_state(self.dir / "gone", {})


class TestModelsStayReadableForTheEngine(unittest.TestCase):
    def test_files_that_root_writes_are_readable_for_the_folder_group_only(self) -> None:
        """Only root may give a file to a foreign group, so the group change itself is recorded and not performed."""
        with tempfile.TemporaryDirectory() as tmp:
            other = os.stat(tmp).st_gid + 1
            real = os.stat

            def folder_of_another_group(path, *args, **kwargs):  # type: ignore[no-untyped-def]
                st = real(path, *args, **kwargs)
                if str(path) != tmp:
                    return st
                return os.stat_result((*st[:5], other, *st[6:10]))

            model, text = Path(tmp) / "active.karamazovml", Path(tmp) / "calibration.json"
            for path, write in ((model, lambda: trainer._atomic_write_bytes(model, b"x")),
                                (text, lambda: live_model._atomic_write_text(text, "{}"))):
                with self.subTest(file=path.name), mock.patch.object(os, "stat", folder_of_another_group), \
                        mock.patch.object(os, "fchown") as fchown:
                    write()
                    self.assertEqual([c.args[1:] for c in fchown.call_args_list], [(-1, other)])
                self.assertEqual(stat.S_IMODE(real(path).st_mode), 0o640, path.name)

    def test_in_a_folder_of_its_own_group_a_file_stays_private(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chown(tmp, -1, os.getegid())
            path = Path(tmp) / "flow-reservoir.json"
            live_model._atomic_write_text(path, "{}")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


class TestServiceScripts(unittest.TestCase):
    def test_what_would_keep_the_database_closed_is_set_aside(self) -> None:
        own = SERVICE_USER.read_text(encoding="utf-8")
        for name, text, call in (("OPNsense", own[own.index("karamazov_database()"):own.index("# karamazov_service_user <")], "karamazov_database"),
                                 ("OpenWrt", INIT[INIT.index("set_aside_database() {"):INIT.index("prepare_dirs() {")], 'set_aside_database "$karamazov_db"')):
            for uid, left in ((os.getuid(), {"karamazov.db", "karamazov.db-wal"}), (os.getuid() + 1, set())):
                with self.subTest(name, uid=uid), tempfile.TemporaryDirectory() as tmp:
                    folder = Path(tmp)
                    (folder / "secret").write_text("untouched", encoding="utf-8")
                    for file in ("karamazov.db", "karamazov.db-wal"):
                        (folder / file).write_text(file, encoding="utf-8")
                    (folder / "karamazov.db-shm").symlink_to(folder / "secret")
                    script = f'karamazov_db="{tmp}"; log() {{ :; }}; logger() {{ :; }}; id() {{ echo {uid}; }}\n{text}\n{call}\n'
                    subprocess.run(["sh", "-c", script], check=True, timeout=20)
                    self.assertEqual({p.name for p in folder.glob("karamazov.db*")}, left)
                    self.assertEqual(len(list(folder.glob(".karamazov.db*"))), 3 - len(left))
                    self.assertEqual((folder / "secret").read_text(encoding="utf-8"), "untouched")
        self.assertIn("\tset_aside_database /var/db/karamazov\n", INIT)
        self.assertIn("&& karamazov_database &&", (SRC / "etc" / "rc.d" / "karamazov_heuristics").read_text(encoding="utf-8"))

    def test_ownership_changes_never_follow_links(self) -> None:
        files = [p for p in (*WRT.rglob("*"), *(SRC / "etc" / "rc.d").iterdir(), SERVICE_USER, REPO_ROOT / "deploy" / "install.sh")
                 if p.is_file() and p.suffix != ".py"]
        self.assertGreater(len(files), 8)
        for path in files:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.match(r"\s*chown\s", line):
                    with self.subTest(file=path.name, line=line.strip()):
                        self.assertRegex(line, r"chown -hR? ")

    def test_openwrt_shared_folders_are_sticky_and_settings_read_only(self) -> None:
        shared = " ".join(f'"{d}"' if "$" in d else d for d in SHARED)
        self.assertIn(f'chown -h "root:$SVC_USER" {shared}', INIT)
        self.assertIn(f"chmod 1770 {shared}", INIT)
        # The nftables table that root loads and the bans it restores are in folders the engine cannot write to.
        block = INIT[INIT.index("chown -hR"):INIT.index("save_state() {")]
        for folder in ('"$RUN_ETC"', "/var/db/karamazov/feeds", "/var/db/karamazov/custom", "/var/db/karamazov/staging",
                       "/var/db/karamazov/enforcer"):
            self.assertEqual(block.count(folder), 2, folder)
        self.assertIn("chmod 0750", block)

    def test_openwrt_uses_no_predictable_name_in_tmp(self) -> None:
        self.assertNotRegex(INIT, r"> *\"?/tmp/")
        for makefile in (REPO_ROOT / "openwrt").glob("*/Makefile"):
            self.assertNotRegex(makefile.read_text(encoding="utf-8"), r"> */tmp/", makefile.parent.name)
        rpcd = (LUCI / "root" / "usr" / "libexec" / "rpcd" / "luci.karamazov").read_text(encoding="utf-8")
        self.assertRegex(rpcd, r"FEEDS_PID=/var/run/karamazov-[\w-]+\.pid")

    def test_opnsense_services_agree_on_the_shared_folders(self) -> None:
        scripts = sorted((SRC / "etc" / "rc.d").glob("karamazov_*"))
        self.assertEqual(len(scripts), 6)
        for path in scripts:
            text = path.read_text(encoding="utf-8")
            with self.subTest(service=path.name):
                self.assertIn("install -d -m 1770 /var/run/karamazov /var/db/karamazov\n", text)
                self.assertIn("chown -h root:_karamazov /var/run/karamazov /var/db/karamazov\n", text)
                self.assertNotRegex(text, r"chown -h _karamazov:_karamazov /var/(run|db)/karamazov( |\n)")
                self.assertIn('    karamazov_pidfile "${pidfile}" || return 1\n', text)
                self.assertIn("    . /usr/local/libexec/karamazov/service-user.sh\n" if path.name == "karamazov_dpid"
                              else "\n. /usr/local/libexec/karamazov/service-user.sh\n", text)
                self.assertEqual(subprocess.run(["sh", "-n", str(path)], check=False).returncode, 0)

    def test_a_pidfile_is_never_made_through_a_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target, link, hard = (Path(tmp) / n for n in ("target", "link", "hard"))
            target.write_text("kept", encoding="utf-8")
            link.symlink_to(target)
            os.link(target, hard)
            for path in (link, hard):
                run = subprocess.run(["sh", "-c", '(set -C; : > "$1") || exit 1', "sh", str(path)],
                                     check=False, capture_output=True)
                self.assertNotEqual(run.returncode, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), "kept")

    def test_a_folder_in_place_of_a_pidfile_does_not_stop_a_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target, pid = Path(tmp) / "target", Path(tmp) / "run" / "karamazov_enforcer.pid"
            target.write_text("kept", encoding="utf-8")
            for prepare in ("", 'mkdir "$2"', 'mkdir "$2"; : >"$2/x"', 'ln -s "$3" "$2"', 'echo 1 >"$2"'):
                pid.parent.mkdir(exist_ok=True)
                run = subprocess.run(["sh", "-c", f'. "$1"; {prepare}\nkaramazov_pidfile "$2"', "sh", str(SERVICE_USER), str(pid),
                                      str(target)], check=False, capture_output=True, text=True)
                self.assertEqual((run.returncode, run.stderr), (0, ""), prepare)
                self.assertTrue(pid.is_file() and not pid.is_symlink() and pid.stat().st_size == 0, prepare)
                pid.unlink()
            self.assertEqual(target.read_text(encoding="utf-8"), "kept")

    def test_opnsense_parsers_do_not_run_as_root(self) -> None:
        for name in ("karamazov_heuristics", "karamazov_avd", "karamazov_icapd", "karamazov_watchdog"):
            text = (SRC / "etc" / "rc.d" / name).read_text(encoding="utf-8")
            with self.subTest(service=name):
                self.assertIn(f': ${{{name}_runas:="_karamazov"}}', text)
                self.assertIn(f'command_args="-f -p ${{pidfile}} -u ${{{name}_runas}} ', text)
                self.assertNotIn(f"{name}_user", text)  # rc.subr would start daemon(8) as that user
                self.assertRegex(text, r"karamazov_service_user \$\{(name|_service)\} (&& |\|\| return 1)")
        self.assertEqual(subprocess.run(["sh", "-n", str(SERVICE_USER)], check=False).returncode, 0)

    def test_the_service_user_cannot_write_where_suricata_writes_as_root(self) -> None:
        text = SERVICE_USER.read_text(encoding="utf-8")
        body = text[text.index("karamazov_filestore()"):text.index("karamazov_suricata_log()")]
        self.assertNotIn("-o _karamazov", body)
        self.assertEqual(body.count("install -d -m 0750 -o root -g _karamazov "), 3)
        self.assertLess(body.index("${_dirs}\n"), body.index("find "))  # take the folders first, then clean them

    def test_nothing_is_handed_over_recursively_or_by_a_hard_link(self) -> None:
        text = SERVICE_USER.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"ch(own|mod) -h?R")
        finds = re.findall(r"^\s*find .*$", text, flags=re.M)
        clean = [f for f in finds if f.endswith("-delete")]
        self.assertEqual((len(finds), len(clean)), (5, 1))
        for line in set(finds) - set(clean):
            self.assertIn("-type f -links 1", line)


class TestJobsGiveUpRoot(unittest.TestCase):
    """The jobs that configd starts as root, on files that belong to the service user."""

    def setUp(self) -> None:
        self.calls: list[tuple] = []
        ids = [1001, 1001]
        entry = mock.Mock(pw_uid=1001, pw_gid=1001)
        for name, value in (
            ("os.geteuid", mock.Mock(side_effect=lambda: ids[0] if self.calls else 0)),
            ("os.getuid", mock.Mock(return_value=1001)), ("os.getegid", mock.Mock(return_value=1001)),
            ("os.getgid", mock.Mock(return_value=1001)), ("os.umask", mock.Mock()),
            ("os.initgroups", lambda *a: self.calls.append(("groups", *a))),
            ("os.setgid", lambda *a: self.calls.append(("gid", *a))),
            ("os.setuid", lambda *a: self.calls.append(("uid", *a))),
            ("pwd.getpwnam", mock.Mock(return_value=entry)),
        ):
            patch = mock.patch(name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.entry = entry

    def test_groups_first_and_the_user_last(self) -> None:
        self.assertTrue(drop_root.drop_root())
        self.assertEqual(self.calls, [("groups", "_karamazov", 1001), ("gid", 1001), ("uid", 1001)])

    def test_a_failure_stops_the_job(self) -> None:
        with mock.patch("os.setuid", side_effect=PermissionError), self.assertRaises(PermissionError):
            drop_root.drop_root()
        self.calls.clear()
        with mock.patch("os.getuid", return_value=0), self.assertRaises(PermissionError):
            drop_root.drop_root()
        self.entry.pw_uid = 0
        self.calls.clear()
        with self.assertRaises(PermissionError):
            drop_root.drop_root()
        self.assertEqual(self.calls, [])

    def test_nothing_happens_without_root_or_without_the_user(self) -> None:
        with mock.patch("os.geteuid", return_value=1001):
            self.assertFalse(drop_root.drop_root())
        with mock.patch("pwd.getpwnam", side_effect=KeyError):
            self.assertFalse(drop_root.drop_root())
        self.assertEqual(self.calls, [])

    def test_every_job_on_these_files_does_it_first(self) -> None:
        stop = mock.Mock(side_effect=PermissionError("stop here"))
        jobs = {"false-alarm": ["--id=1"], "confirm-attack": ["--id=1"], "silenced": [], "unsilence": ["--id=x"], "ml-rollback": [],
                "quarantine-list": [], "quarantine-delete": ["--sha256=" + "a" * 64], "quarantine-purge": [],
                "training": ["--action=preview"]}
        self.assertEqual(set(jobs), karamazovctl.SERVICE_USER_COMMANDS)
        with mock.patch.object(karamazovctl, "drop_root", stop), \
                mock.patch.object(karamazovctl, "ModelManager") as models, \
                mock.patch.object(karamazovctl, "QuarantineVault") as vault, \
                mock.patch("sqlite3.connect") as marks:
            for name, args in jobs.items():
                with self.subTest(job=name), self.assertRaises(PermissionError):
                    karamazovctl.main([name, *args])
            self.assertEqual((models.mock_calls, vault.mock_calls, marks.mock_calls), ([], [], []))
        with mock.patch("drop_root.drop_root", stop), mock.patch("sqlite3.connect") as connect:
            for args in (["summary"], ["events"], ["stream"]):
                with self.subTest(job=args[0]), self.assertRaises(PermissionError):
                    query_db.main(args)
        with mock.patch.object(self_test, "drop_root", stop), mock.patch("sqlite3.connect") as connect2:
            for args in (["--json"], ["--watch"]):
                with self.subTest(job="self-test " + args[0]), self.assertRaises(PermissionError):
                    self_test.main(args)
        self.assertFalse(connect.called or connect2.called)

    def test_the_watchdog_stops_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code = ("import sys; sys.path.insert(0, sys.argv.pop(1)); import self_test; "
                    "self_test.drop_root = lambda: False; self_test.run_watchdog_once = lambda **_k: "
                    "print('cycle', flush=True) or {'consecutive_failures': 0}; self_test.main(['--watch'])")
            scripts = SRC / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
            with subprocess.Popen([sys.executable, "-c", code, str(scripts)], cwd=tmp, stdout=subprocess.PIPE) as proc:
                try:
                    self.assertEqual(proc.stdout.readline(), b"cycle\n")
                    proc.terminate()
                    self.assertEqual(proc.wait(timeout=10), 0)
                finally:
                    proc.kill()

    def test_a_service_that_hangs_is_reported(self) -> None:
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("service", 30)):
            res = karamazovctl._service_cmd("restart", "karamazov_watchdog")
        self.assertEqual(res["returncode"], 124)
        self.assertIn("karamazov_watchdog", res["stderr"])

    def test_a_file_the_watchdog_may_not_read_is_skipped_not_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "suricata.yaml"
            conf.write_text("x", encoding="utf-8")
            with mock.patch.object(Path, "open", side_effect=PermissionError):
                self.assertTrue(self_test._unreadable(conf))
            self.assertFalse(self_test._unreadable(conf))
            self.assertFalse(self_test._unreadable(Path(tmp) / "missing"))


class TestWebPageText(unittest.TestCase):
    def test_values_from_the_network_become_text_not_markup(self) -> None:
        """LuCI's E() writes a bare string as markup; inside a list it becomes a text node."""
        page = (LUCI / "htdocs" / "luci-static" / "resources" / "view" / "karamazov" / "overview.js").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"E\('\w+', \{[^{}]*\}, (?:dst|String\([^)]*\)|fmtTime\([^)]*\)|[rb]\.\w+)\)", page), [])
        for value in ("CHECKS[r.detector] || r.detector", "withName(r.src_ip, names)", "dst", "b.target",
                      "/^manual_/.test(b.reason) ? _('Blocked by hand') : b.reason"):
            self.assertRegex(page, r"E\('td', \{ 'class': 'td'[^{}]* \}, \[ " + re.escape(value) + r" \]\)")


class TestDeviceLimit(unittest.TestCase):
    def limit(self, kb: str, **opts: str) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "meminfo"
            path.write_text(kb, encoding="ascii")
            return kow.device_limit(opts, path)

    def test_by_memory(self) -> None:
        for mb, want in ((240, 64), (490, 128), (990, 256), (1990, 512), (3900, 1024), (16000, 1024)):
            with self.subTest(mb=mb):
                self.assertEqual(self.limit(f"MemTotal:  {mb * 1024} kB\nMemFree: 5 kB\n"), want)

    def test_setting_wins_and_nonsense_is_safe(self) -> None:
        self.assertEqual(self.limit("MemTotal: 999999 kB\n", max_devices="300"), 300)
        self.assertEqual(self.limit("MemTotal: 999999 kB\n", max_devices="3"), 16)
        self.assertEqual(self.limit("MemTotal: 999999 kB\n", max_devices="99999"), 1024)
        for text in ("", "MemTotal:\n", "MemTotal: x kB\n"):
            self.assertEqual(self.limit(text), 64, text)
        self.assertEqual(kow.device_limit({}, Path("/nonexistent")), 64)


if __name__ == "__main__":
    unittest.main()
