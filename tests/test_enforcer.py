import errno
import json
import time
import ipaddress
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
KARAMAZOV_ENFORCER_DIR = REPO_ROOT / "daemon" / "karamazov-enforcer"
if str(KARAMAZOV_ENFORCER_DIR) not in sys.path:
    sys.path.insert(0, str(KARAMAZOV_ENFORCER_DIR))

import karamazov_enforcer  # noqa: E402
from karamazov_enforcer import (  # noqa: E402
    IMMUTABLE_BASE_PROTECTED_NETS,
    MAX_ACTIVE_BANS,
    MAX_TTL_SEC,
    MIN_TTL_SEC,
    KaramazovEnforcer,
    is_protected_target,
    load_protected_nets,
    sanitize_reason,
    validate_target_network,
)


class FakeCmdResult:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FailingListener:
    """accept() fails this way once for each error, then the service is told to stop."""

    def __init__(self, stop: threading.Event, *errors: int) -> None:
        self.stop, self.errors, self.calls = stop, list(errors), 0

    def accept(self) -> tuple:
        self.calls += 1
        if self.errors:
            raise OSError(self.errors.pop(0), "test")
        self.stop.set()
        raise TimeoutError

    def listen(self, _n: int) -> None: ...

    def settimeout(self, _t: float) -> None: ...

    def close(self) -> None: ...


class TestKaramazovEnforcer(unittest.TestCase):
    def test_a_caller_that_is_gone_does_not_end_the_service(self) -> None:
        sock, stop = Path(self.tmp_dir.name) / "none.sock", threading.Event()
        listener = FailingListener(stop, errno.ECONNABORTED, errno.EMFILE)
        self.enforcer.serve_unix_socket(sock, stop, listener)
        self.assertEqual(listener.calls, 3)
        with self.assertRaises(OSError):  # a socket that is broken for good is started again by the system
            self.enforcer.serve_unix_socket(sock, threading.Event(), FailingListener(stop, errno.EBADF))

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.protected_conf = Path(self.tmp_dir.name) / "protected-nets.conf"
        # RFC 5737 test CIDRs only.
        self.protected_conf.write_text(
            "# Site-specific protected infrastructure CIDRs (RFC 5737)\n"
            "192.0.2.0/30        # ADMIN_NET\n"
            "198.51.100.53       # DNS_RESOLVER_IP\n"
            "198.51.100.10       # SYSLOG_SERVER_IP\n"
            "192.0.2.158         # HYPERVISOR_HOST\n"
            "198.51.100.1        # VLAN_GATEWAY\n",
            encoding="utf-8",
        )
        self.invoked: list[list[str]] = []
        self.now = 1000.0

        def fake_runner(argv: list[str]) -> FakeCmdResult:
            self.assertIsInstance(argv, list)
            self.invoked.append(list(argv))
            return FakeCmdResult(returncode=0)

        self.enforcer = KaramazovEnforcer(
            protected_nets_path=self.protected_conf,
            cmd_runner=fake_runner,
            time_fn=lambda: self.now,
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_a_service_may_ban_but_not_undo_or_reach_inside(self) -> None:
        self.assertTrue(self.enforcer.handle_command({"action": "ban", "ip": "203.0.113.9", "ttl": 60}, root=False)["ok"])
        for action in ("unban", "expire", "list", "reload_feed_table", "reload_custom_table"):
            res = self.enforcer.handle_command({"action": action, "ip": "203.0.113.9"}, root=False)
            self.assertEqual(res["status"], "not_permitted", action)
        self.assertTrue(self.enforcer.handle_command({"action": "unban", "ip": "203.0.113.9"})["ok"])

        zones = Path(self.tmp_dir.name) / "heuristics.json"
        enforcer = KaramazovEnforcer(self.protected_conf, cmd_runner=lambda _a: FakeCmdResult(returncode=0), zones_path=zones)
        inside = {"action": "ban", "ip": "10.9.9.9", "ttl": 60, "allow_internal": True}
        for setting, allowed in ((None, False), ("[]", False), ('{"allow_internal_ban": 1}', False),
                                 ('{"allow_internal_ban": false}', False), ('{"allow_internal_ban": true}', True)):
            if setting is not None:
                zones.write_text(setting, encoding="utf-8")
            self.assertEqual(enforcer.handle_command(dict(inside), root=False)["ok"], allowed, setting)
        zones.unlink()
        self.assertTrue(enforcer.handle_command(dict(inside))["ok"])  # by hand, as root

    def test_a_service_cannot_push_out_a_ban_of_root(self) -> None:
        state = Path(self.tmp_dir.name) / "bans.json"

        def start() -> KaramazovEnforcer:
            return KaramazovEnforcer(self.protected_conf, cmd_runner=lambda _a: FakeCmdResult(returncode=0), max_active_bans=3, state_path=state)

        def ban(n: int, root: bool, ttl: int = 9000) -> str:
            return enforcer.handle_command({"action": "ban", "ip": f"203.0.113.{n}", "ttl": ttl}, root=root)["status"]

        def banned() -> set[int]:
            return {int(b["target"].split(".")[3][:-3]) for b in enforcer.list_bans()}
        enforcer = start()
        ban(1, True, 600)
        self.assertEqual([ban(n, False) for n in (1, 2, 3, 4)], ["banned"] * 4)  # the first one stays root's
        enforcer.flush_state(force=True)
        enforcer = start()
        enforcer.restore()
        self.assertEqual(ban(5, False), "banned")
        self.assertIn(1, banned())
        self.assertEqual([ban(n, True, 9000 + n) for n in (6, 7, 8)], ["banned"] * 3)  # root may push out any
        self.assertEqual((ban(9, False), banned()), ("ban_table_full", {6, 7, 8}))
        # Up to 2.7.0 the file did not say who made a ban.
        old = json.loads(state.read_text(encoding="utf-8"))
        old["bans"] = [{k: v for k, v in b.items() if k != "by_root"} | {"reason": r} for b, r in zip(old["bans"], ("manual_ui", "scan"))]
        state.write_text(json.dumps(old), encoding="utf-8")
        enforcer = start()
        enforcer.restore()
        self.assertEqual({b["reason"]: b["by_root"] for b in enforcer.list_bans()}, {"manual_ui": True, "scan": False})

    def test_monitor_closes_no_connection_of_a_listed_address(self) -> None:
        folder, runs = Path(self.tmp_dir.name), []

        def run(argv: list[str]) -> FakeCmdResult:
            runs.append(argv)
            return FakeCmdResult(returncode=0, stdout="src=192.168.1.5 dst=45.10.10.1 all tcp 192.168.1.5:50 -> 45.10.10.1:443\n")
        (folder / "list").write_text("45.10.10.1\n", encoding="utf-8")
        for backend in (karamazov_enforcer.PfBackend(), karamazov_enforcer.NftBackend()):
            enforcer = KaramazovEnforcer(self.protected_conf, cmd_runner=run, backend=backend, zones_path=folder / "heuristics.json")
            with mock.patch.object(karamazov_enforcer, "FEED_BLOCKLIST_PATH", str(folder / "list")):
                for text, cut in (("", 0), ('{"mode": "monitor"}', 0), ('{"mode": "enforce"}', 1)):  # read anew each time
                    (folder / "heuristics.json").write_text(text, encoding="utf-8")
                    self.assertEqual(enforcer.reload_feed_table()["connections_cut"], cut, (backend.name, text))
            (folder / "heuristics.json").write_text('{"mode": "monitor"}', encoding="utf-8")
            runs.clear()
            enforcer.ban("45.10.10.1")
            self.assertTrue([a for a in runs if "-k" in a or "-D" in a])  # a ban by hand still does

    def test_services_cannot_take_every_place_from_root(self) -> None:
        sock, stop = Path(self.tmp_dir.name) / "s", threading.Event()
        root = False

        def ask(line: bytes) -> bytes:
            with socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(4)
                try:
                    conn.connect(str(sock))
                    conn.sendall(line)
                    return conn.recv(4096)
                except OSError:
                    return b""

        with mock.patch.object(karamazov_enforcer, "peer_is_root", lambda _c: root):
            server = threading.Thread(target=self.enforcer.serve_unix_socket, args=(sock, stop))
            server.start()
            idle = []
            try:
                while not ask(b'{"action":"ping"}\n'):  # the file is there before anybody listens
                    time.sleep(0.01)
                for _ in range(karamazov_enforcer.MAX_IPC_WORKERS):
                    idle.append(socket.socket(socket.AF_UNIX))
                    idle[-1].connect(str(sock))
                time.sleep(0.3)
                self.assertEqual(ask(b'{"action":"ping"}\n'), b"")
                root = True
                self.assertIn(b"pong", ask(b'{"action":"ping"}\n'))
            finally:
                stop.set()
                for conn in idle:
                    conn.close()
                server.join(10)

    def test_a_network_and_an_address_in_it_with_nftables(self) -> None:
        kernel: set[str] = set()

        def nft(argv: list[str]) -> FakeCmdResult:
            """An interval set: no two elements may overlap, except that the same one can be added again."""
            if argv[0] != "nft":
                return FakeCmdResult(returncode=0)
            before = set(kernel)
            for step in argv[1].split(";"):
                target = ipaddress.ip_network(step.split("{")[1].strip(" }"))
                if step.strip().startswith("delete"):
                    kernel.discard(str(target))
                elif any(target.overlaps(ipaddress.ip_network(k)) for k in kernel - {str(target)}):
                    kernel.clear()
                    kernel.update(before)
                    return FakeCmdResult(returncode=1, stderr="interval overlaps with an existing one")
                else:
                    kernel.add(str(target))
            return FakeCmdResult(returncode=0)

        now = 1000.0
        enforcer = KaramazovEnforcer(self.protected_conf, cmd_runner=nft, time_fn=lambda: now, backend=karamazov_enforcer.NftBackend(),
                                     max_active_bans=4)
        ban = lambda ip, ttl: enforcer.handle_command({"action": "ban", "ip": ip, "ttl": ttl})["ok"]  # noqa: E731
        self.assertTrue(ban("203.0.113.9", 600))
        self.assertTrue(ban("203.0.113.0/28", 300))
        self.assertTrue(ban("203.0.113.0/24", 100))  # over both
        self.assertTrue(ban("203.0.113.200", 60))  # inside
        self.assertEqual((kernel, len(enforcer.list_bans())), ({"203.0.113.0/24"}, 4))
        self.assertTrue(ban("203.0.113.0/24", 100))  # once more, with the others still inside
        self.assertEqual(kernel, {"203.0.113.0/24"})
        now += 61
        self.assertEqual(enforcer.expire_bans(), ["203.0.113.200/32"])
        self.assertEqual(kernel, {"203.0.113.0/24"})
        now += 40
        enforcer.expire_bans()
        self.assertEqual(kernel, {"203.0.113.0/28"})
        now += 200
        enforcer.expire_bans()
        self.assertEqual(kernel, {"203.0.113.9/32"})
        self.assertTrue(ban("203.0.113.0/24", 100))
        self.assertEqual(enforcer.handle_command({"action": "unban", "ip": "203.0.113.9"}),
                         {"ok": True, "status": "unbanned", "target": "203.0.113.9/32", "still_blocked_by": "203.0.113.0/24"})
        self.assertEqual(kernel, {"203.0.113.0/24"})
        for i in range(4):  # the table is full: the wider ban goes, the new address inside stays blocked
            self.assertTrue(ban(f"203.0.113.{i + 1}", 500))
        self.assertEqual(kernel, {f"203.0.113.{i + 1}/32" for i in range(4)})
        self.assertEqual([str(n) for n in karamazov_enforcer.widest(map(ipaddress.ip_network, (
            "203.0.113.9/32", "2001:db8::/64", "203.0.113.0/24", "2001:db8::1/128", "198.51.100.1/32")))],
            ["198.51.100.1/32", "203.0.113.0/24", "2001:db8::/64"])

    def test_the_kernel_says_who_asks(self) -> None:
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with ours, theirs:
            self.assertEqual(karamazov_enforcer.peer_is_root(ours), os.geteuid() == 0)
        for uid in (0, 1001):
            linux, bsd = mock.Mock(), mock.Mock(spec=["getsockopt"])
            linux.getsockopt.return_value = struct.pack("3i", 77, uid, uid)
            with mock.patch.object(karamazov_enforcer.socket, "SO_PEERCRED", 17, create=True):
                self.assertEqual(karamazov_enforcer.peer_is_root(linux), uid == 0)
            bsd.getsockopt.return_value = struct.pack("2Ih16I", 0, uid, 1, *[uid] * 16)
            with mock.patch.object(karamazov_enforcer, "socket", mock.Mock(spec=[])):
                self.assertEqual(karamazov_enforcer.peer_is_root(bsd), uid == 0)

    def test_reload_feed_table_uses_fixed_path_and_ignores_payload(self) -> None:
        # persist-file tables are only read at ruleset load; the feed sync asks the
        # enforcer (the only pfctl caller) to refresh <karamazov_feed_ban> after a swap.
        res = self.enforcer.handle_command(
            {"action": "reload_feed_table", "path": "/etc/master.passwd", "table": "x; rm -rf /"}
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(
            self.invoked[-1],
            ["pfctl", "-a", "karamazov", "-t", "karamazov_feed_ban", "-T", "replace", "-f",
             "/var/db/karamazov/feeds/karamazov-blocklist.txt"],
        )

    def test_immutable_base_protected_nets_rejected(self) -> None:
        self.assertGreaterEqual(len(IMMUTABLE_BASE_PROTECTED_NETS), 9)
        base_targets = [
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "127.0.0.0/24",
            "169.254.10.0/24",
        ]
        for target in base_targets:
            for allow_internal in (False, True):
                res = self.enforcer.handle_command(
                    {
                        "action": "ban",
                        "ip": target,
                        "ttl": 900,
                        "reason": "spoofed_base",
                        "allow_internal": allow_internal,
                    }
                )
                self.assertFalse(res["ok"], f"Expected reject for {target} allow_internal={allow_internal}")
                self.assertEqual(res["status"], "blocked_protected")

            kill_res = self.enforcer.handle_command({"action": "kill_state", "ip": target})
            self.assertFalse(kill_res["ok"], f"Expected kill_state reject for {target}")
            self.assertEqual(kill_res["status"], "blocked_protected")

        self.assertEqual(self.invoked, [])

    def test_dynamic_site_protected_nets_rejected_even_with_allow_internal(self) -> None:
        loaded = load_protected_nets(self.protected_conf)
        self.assertEqual(len(loaded), 5)

        site_targets = [
            "192.0.2.1",
            "192.0.2.2",
            "198.51.100.53",
            "198.51.100.10",
            "192.0.2.158",
            "198.51.100.1",
            "192.0.2.0/24",  # Overlaps 192.0.2.0/30 and 192.0.2.158
        ]
        for target in site_targets:
            for allow_internal in (False, True):
                res = self.enforcer.handle_command(
                    {
                        "action": "ban",
                        "ip": target,
                        "ttl": 900,
                        "reason": "spoofed_site",
                        "allow_internal": allow_internal,
                    }
                )
                self.assertFalse(res["ok"], f"Expected reject for site target {target}")
                self.assertEqual(res["status"], "blocked_protected")

            kill_res = self.enforcer.handle_command({"action": "kill_state", "ip": target})
            self.assertFalse(kill_res["ok"], f"Expected kill_state reject for {target}")
            self.assertEqual(kill_res["status"], "blocked_protected")

        self.assertEqual(self.invoked, [])

    def test_rfc1918_and_cgnat_blocked_by_default_and_allowed_on_manual_opt_in(self) -> None:
        for internal_ip in ("172.16.50.10", "10.99.99.5", "192.168.50.10", "100.64.0.1"):
            res = self.enforcer.handle_command(
                {"action": "ban", "ip": internal_ip, "ttl": 300, "reason": "lateral_scan"}
            )
            self.assertFalse(res["ok"], f"Expected default internal block for {internal_ip}")
            self.assertEqual(res["status"], "blocked_internal_default")
        self.assertEqual(self.invoked, [])

        # Manual isolation with allow_internal=True works for non-protected RFC1918 and CGNAT hosts.
        isolated = self.enforcer.handle_command(
            {
                "action": "ban",
                "ip": "172.16.50.10",
                "ttl": 300,
                "reason": "manual_isolate",
                "allow_internal": True,
            }
        )
        self.assertTrue(isolated["ok"])
        self.assertEqual(isolated["status"], "banned")

        cgnat_isolated = self.enforcer.handle_command(
            {
                "action": "ban",
                "ip": "100.64.0.1",
                "ttl": 300,
                "reason": "manual_cgnat",
                "allow_internal": True,
            }
        )
        self.assertTrue(cgnat_isolated["ok"])
        self.assertEqual(cgnat_isolated["status"], "banned")
        self.assertEqual(
            self.invoked,
            [
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "172.16.50.10/32"],
                ["pfctl", "-k", "172.16.50.10"],
                ["pfctl", "-k", "0.0.0.0/0", "-k", "172.16.50.10"],
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "100.64.0.1/32"],
                ["pfctl", "-k", "100.64.0.1"],
                ["pfctl", "-k", "0.0.0.0/0", "-k", "100.64.0.1"],
            ],
        )

    def test_rejects_broad_prefixes_and_malformed_or_injection_payloads(self) -> None:
        bad_targets = [
            "203.0.113.0/8",
            "203.0.113.0/16",
            "203.0.113.0/23",
            "0.0.0.0/0",
            "2001:db8::/32",
            "2001:db8::/63",
            "203.0.113.4;rm -rf /",
            "$(id)",
            "`id`",
            "203.0.113.4|nc",
            "203.0.113.4\n",
            "not-an-ip",
            "",
            12345,
            None,
        ]
        for target in bad_targets:
            with self.assertRaises(ValueError):
                validate_target_network(target)  # type: ignore[arg-type]

            res = self.enforcer.handle_command({"action": "ban", "ip": target, "ttl": 900})
            self.assertFalse(res["ok"], f"Expected rejection for {target!r}")
            self.assertEqual(res["status"], "invalid_target")

            unban_res = self.enforcer.handle_command({"action": "unban", "ip": target})
            self.assertFalse(unban_res["ok"])
            self.assertEqual(unban_res["status"], "invalid_target")

        # IPv4-mapped IPv6 loopback and site-protected targets must be rejected even with allow_internal=True.
        for mapped_target in ("::ffff:127.0.0.1", "::ffff:192.0.2.1"):
            for allow_internal in (False, True):
                mapped_res = self.enforcer.handle_command(
                    {"action": "ban", "ip": mapped_target, "allow_internal": allow_internal}
                )
                self.assertFalse(mapped_res["ok"], f"Expected reject for {mapped_target}")
                self.assertEqual(mapped_res["status"], "blocked_protected")

        self.assertEqual(self.invoked, [])

    def test_valid_external_ban_ttl_clamping_sanitization_and_crowdsec(self) -> None:
        self.assertEqual(sanitize_reason("evil;id"), "evil_id")
        self.assertEqual(sanitize_reason("--flag"), "flag")
        self.assertEqual(sanitize_reason("--help"), "help")
        self.assertEqual(sanitize_reason("---"), "unspecified")
        self.assertEqual(len(sanitize_reason("a" * 120)), 64)

        res_low = self.enforcer.handle_command(
            {
                "action": "ban",
                "ip": "203.0.113.44",
                "ttl": 30,
                "reason": "evil;id",
                "crowdsec_sync": True,
            }
        )
        self.assertTrue(res_low["ok"])
        self.assertEqual(res_low["status"], "banned")
        self.assertEqual(res_low["ttl"], MIN_TTL_SEC)
        self.assertEqual(res_low["reason"], "evil_id")
        self.assertEqual(
            self.invoked,
            [
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "203.0.113.44/32"],
                ["pfctl", "-k", "203.0.113.44"],
                ["pfctl", "-k", "0.0.0.0/0", "-k", "203.0.113.44"],
                [
                    "cscli",
                    "decisions",
                    "add",
                    "--ip",
                    "203.0.113.44",
                    "--duration",
                    "60s",
                    "--type",
                    "ban",
                    "--reason",
                    "evil_id",
                ],
            ],
        )

        self.invoked.clear()
        res_high = self.enforcer.handle_command(
            {
                "action": "ban",
                "ip": "203.0.113.0/24",
                "ttl": 99999999,
                "reason": "c2_subnet",
                "crowdsec_sync": True,
            }
        )
        self.assertTrue(res_high["ok"])
        self.assertEqual(res_high["ttl"], MAX_TTL_SEC)
        self.assertEqual(
            self.invoked,
            [
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "203.0.113.0/24"],
                ["pfctl", "-k", "203.0.113.0/24"],
                ["pfctl", "-k", "0.0.0.0/0", "-k", "203.0.113.0/24"],
                [
                    "cscli",
                    "decisions",
                    "add",
                    "--range",
                    "203.0.113.0/24",
                    "--duration",
                    "2592000s",
                    "--type",
                    "ban",
                    "--reason",
                    "c2_subnet",
                ],
            ],
        )

    def test_ttl_expiry_unban_and_kill_state(self) -> None:
        t0 = self.now
        res = self.enforcer.handle_command(
            {"action": "ban", "ip": "203.0.113.44", "ttl": 30, "reason": "beacon"}
        )
        self.assertTrue(res["ok"])
        self.invoked.clear()

        # Not expired at t0 + 59.
        expired_early = self.enforcer.expire_bans(now=t0 + 59.0)
        self.assertEqual(expired_early, [])
        self.assertEqual(self.invoked, [])

        # Expired at t0 + 61 -> runs pfctl -a karamazov -t karamazov_ban -T delete.
        expired = self.enforcer.expire_bans(now=t0 + 61.0)
        self.assertEqual(expired, ["203.0.113.44/32"])
        self.assertEqual(
            self.invoked,
            [["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "delete", "203.0.113.44/32"]],
        )

        # Unban and kill_state on external IP.
        self.invoked.clear()
        kill_res = self.enforcer.handle_command({"action": "kill_state", "ip": "203.0.113.99"})
        self.assertTrue(kill_res["ok"])
        self.assertEqual(self.invoked, [["pfctl", "-k", "203.0.113.99"], ["pfctl", "-k", "0.0.0.0/0", "-k", "203.0.113.99"]])

        self.invoked.clear()
        unban_res = self.enforcer.handle_command({"action": "unban", "ip": "203.0.113.99"})
        self.assertTrue(unban_res["ok"])
        self.assertEqual(
            self.invoked,
            [["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "delete", "203.0.113.99/32"]],
        )

    def test_bounded_active_bans_and_ipc_line_guards(self) -> None:
        self.assertEqual(MAX_ACTIVE_BANS, 65536)
        bounded = KaramazovEnforcer(
            protected_nets_path=self.protected_conf,
            cmd_runner=lambda argv: FakeCmdResult(0),
            time_fn=lambda: self.now,
            max_active_bans=2,
        )
        bounded.handle_command({"action": "ban", "ip": "203.0.113.10", "ttl": 100})
        bounded.handle_command({"action": "ban", "ip": "203.0.113.11", "ttl": 300})
        bounded.handle_command({"action": "ban", "ip": "203.0.113.12", "ttl": 200})

        listed = bounded.handle_command({"action": "list"})
        self.assertTrue(listed["ok"])
        targets = [entry["target"] for entry in listed["bans"]]
        self.assertEqual(len(targets), 2)
        self.assertNotIn("203.0.113.10/32", targets)
        self.assertIn("203.0.113.11/32", targets)
        self.assertIn("203.0.113.12/32", targets)

        # Reject oversized IPC line (> 4096 bytes), unknown action, and delete-protected attempts.
        too_long = b"{" + b"a" * 4100 + b"}"
        res_long = self.enforcer.handle_line(too_long)
        self.assertFalse(res_long["ok"])
        self.assertEqual(res_long["status"], "payload_too_large")

        res_bad_json = self.enforcer.handle_line(b"{bad json")
        self.assertFalse(res_bad_json["ok"])
        self.assertEqual(res_bad_json["status"], "invalid_json")

        res_bad_utf8 = self.enforcer.handle_line(b"\xff\xfe")
        self.assertFalse(res_bad_utf8["ok"])
        self.assertEqual(res_bad_utf8["status"], "invalid_encoding")

        for forbidden_action in ("delete_protected", "flush", "exec"):
            res_act = self.enforcer.handle_line(
                json.dumps({"action": forbidden_action, "ip": "192.0.2.1"}).encode("utf-8")
            )
            self.assertFalse(res_act["ok"])
            self.assertEqual(res_act["status"], "unsupported_action")

        # Direct helper check + IPv6 external ban + optional Unix socket round-trip.
        self.assertTrue(is_protected_target(validate_target_network("127.0.0.1")))
        self.assertFalse(self.enforcer.is_protected_target(validate_target_network("2001:db8:dead::44")))
        v6_res = self.enforcer.handle_command(
            {"action": "ban", "ip": "2001:db8:dead::44", "ttl": 120, "reason": "v6_c2"}
        )
        self.assertTrue(v6_res["ok"])
        self.assertIn(
            ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "2001:db8:dead::44/128"],
            self.invoked,
        )
        self.assertIn(["pfctl", "-k", "2001:db8:dead::44"], self.invoked)
        # States the banned address did not start (inbound to it) are cut too.
        self.assertIn(["pfctl", "-k", "::/0", "-k", "2001:db8:dead::44"], self.invoked)

        if hasattr(socket, "AF_UNIX"):
            sock_path = Path(self.tmp_dir.name) / "enforcer.sock"
            stop = threading.Event()
            t = threading.Thread(
                target=self.enforcer.serve_unix_socket,
                args=(sock_path, stop),
                daemon=True,
            )
            t.start()
            try:
                slow_cli = None
                for _ in range(80):
                    if sock_path.exists():
                        cand = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        try:
                            cand.connect(str(sock_path))
                            slow_cli = cand
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            cand.close()
                    threading.Event().wait(0.025)
                self.assertIsNotNone(slow_cli, "enforcer Unix socket did not start listening")
                if slow_cli is not None:
                    # Slow/idle client 1 must not block concurrent client 2, and oversized line (>4096B) closes cleanly.
                    slow_cli.sendall(b'{"action":')  # incomplete line held open

                    try:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as fast_cli:
                            fast_cli.settimeout(2.0)
                            fast_cli.connect(str(sock_path))
                            fast_cli.sendall(b'{"action":"ban","ip":"127.0.0.1"}\n')
                            resp = json.loads(fast_cli.recv(4096).decode("utf-8"))
                            self.assertFalse(resp["ok"])
                            self.assertEqual(resp["status"], "blocked_protected")

                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as big_cli:
                            big_cli.settimeout(2.0)
                            big_cli.connect(str(sock_path))
                            big_cli.sendall(b"{" + b"x" * 4096)  # 4097 bytes without newline
                            over_resp = json.loads(big_cli.recv(4096).decode("utf-8"))
                            self.assertFalse(over_resp["ok"])
                            self.assertEqual(over_resp["status"], "payload_too_large")
                            # Server must close connection immediately after payload_too_large.
                            self.assertEqual(big_cli.recv(1024), b"")
                    finally:
                        slow_cli.close()
            finally:
                stop.set()
                t.join(timeout=2.0)

    def test_partial_failure_rollback_and_ban_table_full_guard(self) -> None:
        # 1) pfctl -k failure after pfctl -T add succeeds must roll back pfctl -T delete.
        calls_kill_fail: list[list[str]] = []

        def runner_kill_fails(argv: list[str]) -> FakeCmdResult:
            calls_kill_fail.append(list(argv))
            if argv[:2] == ["pfctl", "-k"]:
                return FakeCmdResult(returncode=1, stderr="kill failed")
            return FakeCmdResult(returncode=0)

        enf_kill = KaramazovEnforcer(
            protected_nets_path=self.protected_conf,
            cmd_runner=runner_kill_fails,
            time_fn=lambda: self.now,
        )
        res_kill = enf_kill.handle_command({"action": "ban", "ip": "203.0.113.77", "ttl": 120})
        self.assertFalse(res_kill["ok"])
        self.assertEqual(res_kill["status"], "command_failed")
        self.assertEqual(enf_kill.list_bans(), [])
        self.assertEqual(
            calls_kill_fail,
            [
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "203.0.113.77/32"],
                ["pfctl", "-k", "203.0.113.77"],
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "delete", "203.0.113.77/32"],
            ],
        )

        # 2) The ban holds when CrowdSec cannot be told about it.
        calls_cs_fail: list[list[str]] = []

        def runner_cscli_fails(argv: list[str]) -> FakeCmdResult:
            calls_cs_fail.append(list(argv))
            if argv[0] == "cscli":
                return FakeCmdResult(returncode=1, stderr="lapi down")
            return FakeCmdResult(returncode=0)

        enf_cs = KaramazovEnforcer(
            protected_nets_path=self.protected_conf,
            cmd_runner=runner_cscli_fails,
            time_fn=lambda: self.now,
        )
        res_cs = enf_cs.handle_command(
            {"action": "ban", "ip": "203.0.113.78", "ttl": 120, "crowdsec_sync": True}
        )
        self.assertEqual((res_cs["ok"], res_cs["crowdsec"]), (True, "failed"))
        self.assertEqual([b["target"] for b in enf_cs.list_bans()], ["203.0.113.78/32"])
        self.assertEqual(
            calls_cs_fail,
            [
                ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "203.0.113.78/32"],
                ["pfctl", "-k", "203.0.113.78"],
                ["pfctl", "-k", "0.0.0.0/0", "-k", "203.0.113.78"],
                [
                    "cscli",
                    "decisions",
                    "add",
                    "--ip",
                    "203.0.113.78",
                    "--duration",
                    "120s",
                    "--type",
                    "ban",
                    "--reason",
                    "unspecified",
                ],
            ],
        )

        # 3) Failed eviction delete keeps existing ban and rolls back new target with ban_table_full.
        fail_delete = False
        calls_full: list[list[str]] = []

        def runner_evict_fails(argv: list[str]) -> FakeCmdResult:
            calls_full.append(list(argv))
            if fail_delete and argv[:7] == ["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "delete"] and argv[7] == "203.0.113.10/32":
                return FakeCmdResult(returncode=1, stderr="pf busy")
            return FakeCmdResult(returncode=0)

        enf_full = KaramazovEnforcer(
            protected_nets_path=self.protected_conf,
            cmd_runner=runner_evict_fails,
            time_fn=lambda: self.now,
            max_active_bans=1,
        )
        self.assertTrue(enf_full.handle_command({"action": "ban", "ip": "203.0.113.10", "ttl": 100})["ok"])
        fail_delete = True
        calls_full.clear()
        res_full = enf_full.handle_command({"action": "ban", "ip": "203.0.113.11", "ttl": 100})
        self.assertFalse(res_full["ok"])
        self.assertEqual(res_full["status"], "ban_table_full")
        targets = [b["target"] for b in enf_full.list_bans()]
        self.assertEqual(targets, ["203.0.113.10/32"])
        self.assertIn(["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "delete", "203.0.113.11/32"], calls_full)


if __name__ == "__main__":
    unittest.main()
