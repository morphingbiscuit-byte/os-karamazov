"""The enforcer without root: its helper runs the enforcer's own firewall commands and nothing else."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
ENFORCER = REPO_ROOT / "daemon" / "karamazov-enforcer"
sys.path.insert(0, str(ENFORCER))

import karamazov_enforcer as ke  # noqa: E402
import own_addresses  # noqa: E402
import root_helper  # noqa: E402

SITE = frozenset({ipaddress.ip_network("192.0.2.0/30")})


class TestPermittedCommands(unittest.TestCase):
    def permitted(self, *argv: str) -> bool:
        return ke.permitted_command(list(argv), ke.PfBackend(), SITE)

    def test_every_command_of_the_enforcer(self) -> None:
        seen: list[list[str]] = []

        def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, "all tcp 192.0.2.77:5000 -> 203.0.113.9:443\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            conf, feed = Path(tmp) / "protected", Path(tmp) / "feed"
            conf.write_text("192.0.2.0/30\n")
            feed.write_text("203.0.113.9\n")
            enf = ke.KaramazovEnforcer(protected_nets_path=conf, cmd_runner=runner)
            for target in ("203.0.113.7", "203.0.113.0/24", "2001:db8::7", "2001:db8::/64", "10.1.2.3"):
                self.assertTrue(enf.ban(target, reason="x-1", allow_internal=True, crowdsec_sync=True)["ok"])
                enf.kill_state(target)
                enf.unban(target)
            with mock.patch.object(ke, "FEED_BLOCKLIST_PATH", str(feed)), mock.patch.object(ke, "CUSTOM_BLOCKLIST_PATH", str(feed)):
                enf.reload_feed_table()
                enf.reload_custom_table()
                self.assertGreater(len(seen), 25)
                for argv in seen:
                    self.assertTrue(self.permitted(*argv), argv)

    def test_nothing_else(self) -> None:
        ban = ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add"]
        crowdsec = ["cscli", "decisions", "add", "--ip", "203.0.113.7", "--duration", "900s", "--type", "ban", "--reason", "x"]
        self.assertTrue(self.permitted(*ban, "203.0.113.7/32"))
        self.assertTrue(self.permitted(*crowdsec))
        for argv in (
            [], [""], ["sh", "-c", "id"], ["pfctl", "-d"], ["pfctl", "-F", "all"], ["pfctl", "-f", "/tmp/x"], ["203.0.113.7"],
            ["/tmp/pfctl", *ban[1:], "203.0.113.7/32"], [*ban, "192.0.2.1/32"], [*ban, "127.0.0.1/32"], [*ban, "8.8.8.8/32"],
            [*ban, "0.0.0.0/0"], [*ban, "203.0.113.7/24"], [*ban, "203.0.113.7/32", "203.0.113.8/32"], [*ban, "-f/etc/passwd"],
            ["pfctl", "-t", "bogons", "-T", "add", "203.0.113.7/32"], ["pfctl", "-k", "192.0.2.1"],
            ["pfctl", "-a", "karamazov", "-t", "karamazov_feed_ban", "-T", "replace", "-f", "/tmp/x"],
            [*crowdsec[:4], "192.0.2.1", *crowdsec[5:]], [*crowdsec[:10], "--all"], [*crowdsec[:6], "9999999s", *crowdsec[7:]],
            [*crowdsec[:8], "captcha", *crowdsec[9:]], [*crowdsec[:6], "\u0661\u0662\u0663s", *crowdsec[7:]],
        ):
            self.assertFalse(self.permitted(*argv), argv)

    def test_the_own_address_can_be_unbanned_but_not_banned(self) -> None:
        table = ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T"]
        with mock.patch.object(own_addresses, "_last", (float("inf"), frozenset({ipaddress.ip_network("203.0.113.7")}))):
            for target in ("203.0.113.7/32", "203.0.113.0/24"):
                self.assertFalse(self.permitted(*table, "add", target))
                self.assertTrue(self.permitted(*table, "delete", target))
            self.assertTrue(self.permitted(*table, "add", "203.0.114.8/32"))


class TestPipe(unittest.TestCase):
    def pipe(self, works: dict) -> root_helper.Pipe:
        pairs = [socket.socketpair(), socket.socketpair()]
        for _, theirs in pairs:
            threading.Thread(target=root_helper.serve, args=(theirs, works), daemon=True).start()
        for ours, _ in pairs:
            self.addCleanup(ours.close)
        return root_helper.Pipe(pairs[0][0], pairs[1][0])

    def test_output_errors_and_time_limit(self) -> None:
        def shell(payload: bytes, send) -> tuple[int, str]:
            return root_helper.run_streamed(["sh", "-c", payload.decode()], 0.5, send)

        def fail(_payload: bytes, _send) -> tuple[int, str]:
            raise ValueError("bad")
        pipe = self.pipe({b"c": (100, shell), b"x": (0, fail)})
        self.assertEqual(pipe.ask(b"c", b"head -c 300000 /dev/zero"), (0, bytes(300000), ""))
        self.assertEqual(pipe.ask(b"c", b"echo out; echo no >&2; exit 3"), (3, b"out\n", "no\n"))
        self.assertEqual(pipe.ask(b"x", b""), (1, b"", "bad"))
        began = time.monotonic()
        self.assertEqual(pipe.ask(b"c", b"exec sleep 20")[0], 1)
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual(pipe.ask(b"c", b"echo still there"), (0, b"still there\n", ""))

    def test_a_long_command_does_not_hold_up_a_ban(self) -> None:
        go = threading.Event()
        works = {b"l": (0, lambda _p, _s: (0 if go.wait(10) else 1, "")), b"b": (0, lambda _p, _s: (0, ""))}
        pipe, done = self.pipe(works), []
        long = threading.Thread(target=lambda: done.append(pipe.ask(b"l", b"", slow=True)[0]))
        long.start()
        self.assertEqual(pipe.ask(b"b", b"")[0], 0)
        self.assertEqual(done, [])
        go.set()
        long.join()
        self.assertEqual(done, [0])

    def test_an_impossible_request_ends_the_connection(self) -> None:
        for kind, payload in ((b"?", b""), (b"c", bytes(11))):
            pipe = self.pipe({b"c": (10, lambda _p, _s: (0, ""))})
            with mock.patch.object(root_helper.Pipe, "lost") as lost, self.assertLogs("karamazov-enforcer"):
                self.assertRaises(ConnectionError, pipe.ask, kind, payload)
            lost.assert_called_once()

    def test_the_helper_checks_a_list_of_bans_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            works = ke.root_works(ke.PfBackend(), SITE, Path(tmp) / "bans.json")
            for bad in (b"203.0.113.7\n192.0.2.1", b"203.0.113.7\n/etc/passwd", b"0.0.0.0/0"):
                try:
                    code = works[b"b"][1](bad, lambda _part: None)[0]
                except ValueError:
                    code = 1
                self.assertNotEqual(code, 0, bad)
            self.assertEqual(os.listdir(tmp), [])

    def test_an_own_address_does_not_cost_the_other_bans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lists: list[str] = []

            def run(argv: list[str], *_args: object) -> tuple[int, str]:
                lists.append(Path(argv[argv.index("-f") + 1]).read_text(encoding="utf-8"))
                return 0, ""

            with mock.patch.object(own_addresses, "_last", (float("inf"), frozenset({ipaddress.ip_network("203.0.113.7")}))), \
                    mock.patch.object(root_helper, "run_streamed", run):
                works = ke.root_works(ke.PfBackend(), SITE, Path(tmp) / "bans.json")
                self.assertEqual(works[b"b"][1](b"203.0.113.7/32\n203.0.113.0/24\n198.51.100.8/32", lambda _part: None)[0], 0)
            self.assertEqual([text.split() for text in lists], [["198.51.100.8/32"]])

    def test_the_ban_table_has_an_end(self) -> None:
        """pf counts the entries of all tables together, so the firewall's own tables would no longer load."""
        add = ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add"]
        delete = [*add[:-1], "delete"]
        lists = []

        def run(argv: list[str], _timeout: float, _send: object) -> tuple[int, str]:
            if "-f" in argv:
                lists.append(Path(argv[-1]).read_text().split())
            return 0, ""

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(root_helper, "run_streamed", run), \
                mock.patch.multiple(ke, MAX_ACTIVE_BANS=3, BANS_BEFORE_EVICTION=1):
            works = ke.root_works(ke.PfBackend(), SITE, Path(tmp) / "bans.json")

            def command(argv: list[str], n: int) -> int:
                return works[b"c"][1]("\0".join([*argv, f"203.0.113.{n}/32"]).encode(), lambda _part: None)[0]

            self.assertEqual(works[b"b"][1](b"203.0.113.1 203.0.113.9/24", lambda _part: None)[0], 0)
            self.assertEqual(sorted(lists[0]), ["203.0.113.0/24", "203.0.113.1/32"])  # as checked, not as sent
            self.assertEqual([command(add, n) for n in (1, 2, 3, 4)], [0, 0, 0, root_helper.REFUSED])
            self.assertEqual([command(delete, 2), command(add, 4), command(add, 5)], [0, 0, root_helper.REFUSED])
            works[b"b"][1](b"", lambda _part: None)
            self.assertEqual(command(add, 5), 0)


class TestWhatAnIntruderLeavesBehind(unittest.TestCase):
    """Saved bans and the socket's folder outlive the process, so nothing there may keep the next one from starting."""

    def test_saved_bans_of_any_content(self) -> None:
        huge = "9" * 400
        ban = '{"target":"203.0.113.%d","expires_at":%s,"banned_at":%s,"repeat":%s}'
        bans = ",".join([ban % (1, huge, 1, 0), ban % (2, 1500, huge, 0), ban % (3, 1500, "NaN", huge), ban % (4, 1500, 1, "-1"),
                         ban % (5, "Infinity", 1, 0), "[]", "null", '{"target":[]}'])
        offenders = ",".join(['"203.0.113.6":{"level":%s,"last_end":1}' % huge, '"203.0.113.7":{"level":1,"last_end":%s}' % huge,
                              '"203.0.113.8":{"level":NaN,"last_end":NaN}', '"x":1', '"203.0.113.9":[]'])
        whole = '{"schema":%s,"bans":[%s],"offenders":{%s}}' % (json.dumps(ke.STATE_SCHEMA), bans, offenders)
        for text in (whole, "[" * 200_000, '{"schema":%s,"bans":%s}' % (json.dumps(ke.STATE_SCHEMA), "[" * 200_000), huge * 20, "\0", "\xff"):
            with self.subTest(text[:20]), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp) / "bans.json"
                state.write_bytes(text.encode("latin-1"))
                enf = ke.KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", state_path=state, time_fn=lambda: 1000.0,
                                           cmd_runner=lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))
                self.assertTrue(enf.restore()["ok"])
                self.assertTrue(json.loads(state.read_text())["schema"])
                if text is whole:
                    self.assertEqual([(b["target"], b["repeat"]) for b in enf.list_bans()],
                                     [("203.0.113.3/32", ke.MAX_ESCALATION_STEPS), ("203.0.113.4/32", 0)])

    def test_state_that_is_no_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bans.json"
            os.mkfifo(path)
            self.assertEqual(ke.read_state_file(path), b"")
            path.unlink()
            (Path(tmp) / "secret").write_text("secret")
            path.symlink_to(Path(tmp) / "secret")
            with self.assertLogs("karamazov-enforcer"):
                self.assertEqual(ke.read_state_file(path), b"")

    def test_whatever_has_the_name_of_the_socket(self) -> None:
        for squat in (lambda p: p.symlink_to("/nonexistent"), lambda p: (p / "x").mkdir(parents=True), lambda p: p.write_text("")):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "e.sock"
                squat(path)
                ke.bind_socket(path).close()
                self.assertTrue(path.is_socket())

    def test_only_the_group_of_the_services_may_connect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e.sock"
            for group, mode in ((os.getgid(), 0o660), (None, 0o600)):
                before = os.umask(0)
                try:
                    with mock.patch.object(ke, "shared_group", return_value=group):
                        ke.bind_socket(path).close()
                finally:
                    os.umask(before)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
                self.assertEqual(os.umask(before), before)


class TestWithoutRoot(unittest.TestCase):
    """The real program with the account `nobody` and a pfctl that writes down who ran it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        shutil.chown(self.dir, "nobody")
        (self.dir / "bin").mkdir()
        fake = self.dir / "bin" / "pfctl"
        fake.write_text(f'#!/bin/sh\necho "$(id -u) $*" >>{self.dir}/log\ncase "$*" in\n*replace*) cat "$8" >>{self.dir}/lists ;;\n'
                        '-ss) echo "all tcp 192.0.2.77:5000 -> 203.0.113.9:443" ;;\nesac\n')
        fake.chmod(0o755)
        self.run_dir = self.dir / "run"
        self.run_dir.mkdir(mode=0o755)
        (self.dir / "db").mkdir(mode=0o750)
        (self.dir / "protected").write_text("192.0.2.0/30\n")
        self.state, self.sock = self.dir / "db" / "bans.json", self.run_dir / "enforcer.sock"

    def start(self) -> subprocess.Popen[bytes]:
        main = (f"import sys; sys.path.insert(0, {str(ENFORCER)!r}); import root_helper, karamazov_enforcer as ke; "
                "root_helper.USER = 'nobody'; root_helper.account.__defaults__ = ('nobody',); "
                f"ke.FILESTORE_DIR = {str(self.dir / 'store')!r}; "
                f"ke.main(['--backend', 'pf', '--protected-nets', {str(self.dir / 'protected')!r}, '--zones', '/nonexistent', "
                f"'--state', {str(self.state)!r}, '--socket', {str(self.sock)!r}])")
        env = {**os.environ, "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "KARAMAZOV_GROUP": "daemon"}
        with (self.dir / "err").open("ab") as err:
            proc = subprocess.Popen([sys.executable, "-B", "-c", main], env=env, stderr=err)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        for _ in range(100):
            try:
                if self.ask(action="ping")["ok"]:
                    return proc
            except OSError:
                time.sleep(0.05)
        self.fail((self.dir / "err").read_text())

    def ask(self, **cmd) -> dict:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(str(self.sock))
            s.sendall(json.dumps(cmd).encode() + b"\n")
            return json.loads(s.makefile().readline())

    @staticmethod
    def field(pid: int, name: str) -> list[str]:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(name + ":"):
                return line.split()[1:]
        return []

    def test_it_works_without_root(self) -> None:
        proc = self.start()
        children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
        self.assertEqual(len(children), 1)
        self.assertNotIn("0", self.field(proc.pid, "Uid") + self.field(proc.pid, "Gid") + self.field(proc.pid, "Groups"))
        self.assertEqual(int(self.field(proc.pid, "CapEff")[0], 16), 0)
        self.assertEqual(self.field(int(children[0]), "Uid")[0], "0")

        self.assertEqual(self.ask(action="ban", ip="203.0.113.7", escalate=True)["status"], "banned")
        self.assertEqual(self.ask(action="ban", ip="192.0.2.1", allow_internal=True)["status"], "blocked_protected")
        self.assertEqual(self.ask(action="ban", ip="198.51.100.4")["status"], "banned")
        self.assertEqual(self.ask(action="unban", ip="198.51.100.4")["status"], "unbanned")
        log = (self.dir / "log").read_text().splitlines()
        self.assertIn("0 -a karamazov -t karamazov_ban -T add 203.0.113.7/32", log)
        self.assertIn("0 -k 0.0.0.0/0 -k 203.0.113.7", log)
        self.assertNotIn("192.0.2.1", (self.dir / "log").read_text())

        sha = "ab" * 32
        (self.dir / "store" / "ab").mkdir(parents=True)
        for name in (sha, sha + ".1.2.json", "kept"):
            (self.dir / "store" / "ab" / name).write_text("x")
        self.assertEqual(self.ask(action="drop_stored", sha256=sha, names=["", ".1.2.json"]),
                         {"ok": True, "status": "dropped", "count": 2})
        self.assertEqual(self.ask(action="drop_stored", sha256=sha, names=["/../kept"])["status"], "invalid_name")
        self.assertEqual(os.listdir(self.dir / "store" / "ab"), ["kept"])
        self.assertEqual(self.ask(action="drop_unfinished")["status"], "store_error")

        for _ in range(140):  # saved at most every five seconds
            if self.state.exists() and "203.0.113.7" in self.state.read_text():
                break
            time.sleep(0.05)
        self.assertEqual((self.state.stat().st_uid, self.state.stat().st_mode & 0o777), (0, 0o600))

        self.assertEqual(self.ask(action="ban", ip="203.0.113.8")["status"], "banned")
        proc.send_signal(signal.SIGTERM)  # what changed since the last save is saved now
        self.assertEqual(proc.wait(10), 0)
        self.assertIn("203.0.113.8", self.state.read_text())
        for _ in range(100):
            if not Path(f"/proc/{children[0]}").exists() or self.field(int(children[0]), "State")[:1] == ["Z"]:
                break
            time.sleep(0.05)
        else:
            self.fail("the helper outlived the enforcer")

        (self.dir / "lists").write_text("")
        self.start()
        self.assertEqual([b["target"] for b in self.ask(action="list")["bans"]], ["203.0.113.7/32", "203.0.113.8/32"])
        self.assertEqual(sorted((self.dir / "lists").read_text().split()), ["203.0.113.7/32", "203.0.113.8/32"])
        self.assertEqual(sorted(os.listdir(self.dir / "db")), ["bans.json"])

    def test_it_ends_when_its_helper_is_gone(self) -> None:
        proc = self.start()
        child = int(Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text())
        os.kill(child, signal.SIGKILL)
        self.assertIn(self.try_ban(), ("no answer", "command_failed"))
        self.assertEqual(proc.wait(10), 1)

    def try_ban(self) -> str:
        try:
            return self.ask(action="ban", ip="203.0.113.7")["status"]
        except (OSError, ValueError):
            return "no answer"


class TestWithoutRootThroughSudo(unittest.TestCase):
    """The class above needs root to start with. Another user runs it through sudo."""

    def test_it(self) -> None:
        if sys.platform != "linux" or shutil.which("sudo") is None or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode:
            self.skipTest("needs Linux and root, or sudo without a password")
        run = subprocess.run(["sudo", "-n", sys.executable, "-B", "-m", "unittest", "test_root_helper.TestWithoutRoot"],
                             cwd=Path(__file__).parent, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertRegex(run.stderr, r"Ran [1-9]\d* tests? in [\s\S]*\nOK\n")


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    unused = TestWithoutRootThroughSudo if sys.platform == "linux" and os.geteuid() == 0 else TestWithoutRoot
    return unittest.TestSuite(t for group in tests for t in group if not isinstance(t, unused))


if __name__ == "__main__":
    unittest.main()
