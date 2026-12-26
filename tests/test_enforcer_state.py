"""Enforcer bans survive restarts, the pf table is reconciled, and repeat offenders get longer bans."""

from __future__ import annotations

import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-enforcer"))

import karamazov_enforcer as ke  # noqa: E402
import own_addresses  # noqa: E402

# RFC 5737 documentation addresses only.
ATTACKER = "203.0.113.7"
OTHER = "198.51.100.77"


def level(enforcer: ke.KaramazovEnforcer, now: float) -> int:
    """How often the attacker came back; -1 when the address is not known."""
    target = ATTACKER + "/32"
    return enforcer._level_locked(target, now) if target in enforcer._offenders else -1


class Harness:
    def __init__(self, tmp: Path, protected: str = "192.0.2.0/30\n") -> None:
        self.tmp = tmp
        self.protected = tmp / "protected-nets.conf"
        self.protected.write_text(protected, encoding="utf-8")
        self.state = tmp / "enforcer" / "bans.json"
        self.calls: list[list[str]] = []
        self.replaced: list[list[str]] = []
        self.now = 1_000_000.0

    def runner(self, argv: list[str]) -> SimpleNamespace:
        self.calls.append(list(argv))
        if "replace" in argv:
            path = Path(argv[argv.index("-f") + 1])
            self.replaced.append(path.read_text(encoding="utf-8").split())
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def enforcer(self) -> ke.KaramazovEnforcer:
        return ke.KaramazovEnforcer(
            protected_nets_path=self.protected,
            cmd_runner=self.runner,
            time_fn=lambda: self.now,
            state_path=self.state,
        )


class TestEscalation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.h = Harness(Path(self._tmp.name))
        self.enf = self.h.enforcer()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ban(self, escalate: bool = True) -> dict:
        return self.enf.handle_command({"action": "ban", "ip": ATTACKER, "ttl": 900, "reason": "test",
                                        "escalate": escalate})

    def test_ban_grows_by_four_each_time_the_address_comes_back(self) -> None:
        ttls = []
        for _ in range(4):
            res = self._ban()
            self.assertTrue(res["ok"], res)
            ttls.append(res["ttl"])
            self.h.now = res["expires_at"] + 1  # ban expired, address returns
            self.enf.expire_bans()
        self.assertEqual(ttls, [900, 3600, 14400, 57600])
        self.assertEqual(level(self.enf, self.h.now), 3)

    def test_escalation_is_capped_at_the_maximum_ban(self) -> None:
        ttls = []
        for _ in range(12):
            res = self._ban()
            ttls.append(res["ttl"])
            self.h.now = res["expires_at"] + 1
            self.enf.expire_bans()
        # Stays at the cap once reached, even though each capped ban lasts the whole window.
        self.assertEqual(ttls[6:], [ke.MAX_TTL_SEC] * 6)

    def test_repeat_requests_while_banned_are_not_new_offences(self) -> None:
        first = self._ban()
        self.h.now += 10
        second = self._ban()
        self.assertEqual(level(self.enf, self.h.now), 0)
        # Never shortens an existing ban.
        self.assertGreaterEqual(second["expires_at"], first["expires_at"])

    def test_old_offences_fall_out_of_the_window(self) -> None:
        res = self._ban()
        self.h.now = res["expires_at"] + ke.OFFENCE_WINDOW_SEC + 1
        self.enf.expire_bans()
        self.assertEqual(self._ban()["ttl"], 900)

    def test_manual_bans_do_not_escalate_and_unban_forgets_history(self) -> None:
        res = self._ban()
        self.h.now = res["expires_at"] + 1
        self.enf.expire_bans()
        self.assertEqual(self._ban(escalate=False)["ttl"], 900)
        self.enf.handle_command({"action": "unban", "ip": ATTACKER})
        self.assertEqual(level(self.enf, self.h.now), -1)
        self.assertEqual(self._ban()["ttl"], 900)

    def test_escalate_must_be_a_real_boolean(self) -> None:
        res = self._ban()
        self.h.now = res["expires_at"] + 1
        self.enf.expire_bans()
        res = self.enf.handle_command({"action": "ban", "ip": ATTACKER, "ttl": 900, "escalate": "yes"})
        self.assertEqual(res["ttl"], 900)


class TestPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.h = Harness(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_bans_survive_a_restart_and_the_table_is_replaced_exactly(self) -> None:
        enf = self.h.enforcer()
        enf.ban(ATTACKER, ttl=3600, reason="c2", escalate=True)
        enf.ban(OTHER, ttl=120, reason="scan")
        self.assertTrue(enf.flush_state(force=True))
        self.assertEqual(self.h.state.stat().st_mode & 0o777, 0o600)

        self.h.now += 600  # OTHER expired while the enforcer was down
        restarted = self.h.enforcer()
        res = restarted.restore()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["bans"], 1)
        self.assertEqual(self.h.replaced[-1], [ATTACKER + "/32"])
        self.assertEqual([b["target"] for b in restarted.list_bans()], [ATTACKER + "/32"])
        # Offence history came back too, so the next ban still escalates.
        self.assertEqual(level(restarted, self.h.now), 0)
        self.h.now = restarted.list_bans()[0]["expires_at"] + 1
        restarted.expire_bans()
        self.assertEqual(restarted.ban(ATTACKER, ttl=900, escalate=True)["ttl"], 3600)

    def test_a_ban_keeps_its_length_when_the_clock_is_set(self) -> None:
        old = self.h.enforcer()
        old.ban("203.0.113.5", ttl=3600)
        old.flush_state(force=True)
        enf = self.h.enforcer()
        enf.restore()
        enf.follow_clock(monotonic=0.0)
        enf.ban("203.0.113.6", ttl=600, escalate=True)
        ends = lambda: {b["target"]: b["expires_at"] - self.h.now for b in enf.list_bans()}  # noqa: E731
        self.h.now += 1000  # the router started with an old time and learned the present one
        enf.follow_clock(monotonic=1.0)
        self.assertEqual(ends(), {"203.0.113.5/32": 2600, "203.0.113.6/32": 599})
        for jump in (-86400 * 365, 86400 * 365):
            self.h.now += jump
            enf.follow_clock(monotonic=1.0)
            self.assertEqual(ends(), {"203.0.113.5/32": 2600, "203.0.113.6/32": 599})
        self.h.now += 30
        enf.follow_clock(monotonic=1.0)  # small corrections are nothing
        self.assertEqual(ends()["203.0.113.6/32"], 569)

    def test_a_new_ban_of_an_old_offender_outlasts_the_setting_of_the_clock(self) -> None:
        old = self.h.enforcer()
        old.ban(ATTACKER, ttl=900, escalate=True)
        old.ban(OTHER, ttl=20000)
        self.h.now += 1000
        old.expire_bans()
        old.flush_state(force=True)
        enf = self.h.enforcer()
        enf.restore()
        enf.follow_clock(monotonic=0.0)
        self.assertEqual(enf.ban(ATTACKER, ttl=900, escalate=True)["ttl"], 3600)
        enf.ban(OTHER, ttl=900)  # changes nothing: its saved end is later
        self.h.now += 10000
        enf.follow_clock(monotonic=0.0)
        self.assertEqual(enf.expire_bans(), [])
        self.assertEqual({b["target"]: b["expires_at"] - self.h.now for b in enf.list_bans()}, {ATTACKER + "/32": 3600, OTHER + "/32": 9000})

    def test_restore_with_no_state_empties_the_table(self) -> None:
        res = self.h.enforcer().restore()
        self.assertTrue(res["ok"])
        self.assertEqual(self.h.replaced[-1], [])

    def test_saved_ban_on_a_now_protected_address_is_dropped(self) -> None:
        enf = self.h.enforcer()
        enf.ban(ATTACKER, ttl=3600)
        enf.flush_state(force=True)
        self.h.protected.write_text("192.0.2.0/30\n203.0.113.0/24\n", encoding="utf-8")
        res = self.h.enforcer().restore()
        self.assertEqual((res["bans"], res["dropped_protected"]), (0, 1))
        self.assertEqual(self.h.replaced[-1], [])

    def test_tampered_or_foreign_state_is_ignored(self) -> None:
        self.h.state.parent.mkdir(parents=True)
        bad = {
            "schema": ke.STATE_SCHEMA,
            "bans": [
                {"target": "not-an-ip", "expires_at": self.h.now + 60},
                {"target": "127.0.0.1", "expires_at": self.h.now + 60},
                {"target": ATTACKER, "expires_at": "soon"},
                {"target": OTHER, "expires_at": self.h.now + 10 * ke.MAX_TTL_SEC},
                {"target": OTHER, "expires_at": float("nan")},
            ],
            "offenders": {"bogus": {"level": 1, "last_end": self.h.now},
                          OTHER: {"level": "x", "last_end": self.h.now},
                          ATTACKER: {"level": 99, "last_end": self.h.now}},
        }
        self.h.state.write_text(json.dumps(bad), encoding="utf-8")
        res = self.h.enforcer().restore()
        self.assertTrue(res["ok"])
        self.assertEqual((res["bans"], res["offenders"]), (0, 0))

        self.h.state.write_text(json.dumps({"schema": "other", "bans": [{"target": ATTACKER}]}), encoding="utf-8")
        self.assertEqual(self.h.enforcer().restore()["bans"], 0)

        self.h.state.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.h.enforcer().restore()["bans"], 0)

    def test_symlinked_state_file_is_not_read(self) -> None:
        target = Path(self._tmp.name) / "elsewhere.json"
        target.write_text(json.dumps({"schema": ke.STATE_SCHEMA,
                                      "bans": [{"target": ATTACKER, "expires_at": self.h.now + 60}]}),
                          encoding="utf-8")
        self.h.state.parent.mkdir(parents=True)
        self.h.state.symlink_to(target)
        self.assertEqual(self.h.enforcer().restore()["bans"], 0)

    def test_state_is_saved_at_most_every_few_seconds_unless_forced(self) -> None:
        enf = self.h.enforcer()
        enf.ban(ATTACKER, ttl=600)
        self.assertTrue(enf.flush_state())
        enf.ban(OTHER, ttl=600)
        self.assertFalse(enf.flush_state())
        self.h.now += ke.STATE_SAVE_INTERVAL_SEC
        self.assertTrue(enf.flush_state())
        saved = json.loads(self.h.state.read_text(encoding="utf-8"))
        self.assertEqual(len(saved["bans"]), 2)

    def test_without_state_path_nothing_is_written(self) -> None:
        enf = ke.KaramazovEnforcer(protected_nets_path=self.h.protected, cmd_runner=self.h.runner,
                                   time_fn=lambda: self.h.now)
        enf.ban(ATTACKER, ttl=600)
        self.assertFalse(enf.flush_state(force=True))
        self.assertEqual(enf.restore()["status"], "persistence_off")
        self.assertFalse(self.h.state.exists())



class TestOwnAddress(unittest.TestCase):
    """An address that the provider gives to this machine must not stay banned, or its connections stop."""

    def own(self, *texts: str):
        nets = frozenset(map(ipaddress.ip_network, texts))
        return mock.patch.object(own_addresses, "_last", (float("inf"), nets))

    def test_refused_when_asked_and_after_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = Harness(Path(tmp))
            enf = h.enforcer()
            with self.own():
                self.assertTrue(enf.ban("203.0.113.9", ttl=900)["ok"])
                self.assertTrue(enf.ban("198.51.100.9", ttl=900)["ok"])
                enf.flush_state(force=True)
            with self.own("203.0.113.9", "2001:db8::9"):
                calls = len(h.calls)
                for target in ("203.0.113.9", "203.0.113.0/24", "2001:db8::9", "2001:db8::/64"):
                    self.assertEqual(enf.ban(target, allow_internal=True)["status"], "blocked_protected", target)
                self.assertFalse(enf.kill_state("203.0.113.9")["ok"])
                self.assertEqual(len(h.calls), calls)
                h.enforcer().restore()
                self.assertEqual(h.replaced[-1], ["198.51.100.9/32"])

    def test_an_earlier_ban_ends_by_itself(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = Harness(Path(tmp))
            enf = h.enforcer()
            with self.own():
                for target in ("203.0.113.9", "203.0.113.0/24", "198.51.100.9", "2001:db8::/64"):
                    self.assertTrue(enf.ban(target, ttl=900)["ok"])
                self.assertEqual(enf.lift_own(), [])
            with self.own("203.0.113.9", "2001:db8::9"):
                self.assertEqual(enf.lift_own(), [])  # looked a moment ago
                enf._next_own_check = 0.0
                self.assertEqual(sorted(enf.lift_own()), ["2001:db8::/64", "203.0.113.0/24", "203.0.113.9/32"])
            self.assertEqual(enf.handle_command({"action": "ping"})["active_bans"], 1)


class TestPing(unittest.TestCase):
    """F-008: a read-only ping proves the enforcer is serving requests."""

    def test_ping_answers_and_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = Harness(Path(tmp))
            enf = h.enforcer()
            self.assertEqual(enf.handle_command({"action": "ping"}),
                             {"ok": True, "status": "pong", "active_bans": 0})
            enf.handle_command({"action": "ban", "ip": ATTACKER, "ttl": 900, "reason": "test"})
            calls = len(h.calls)
            self.assertEqual(enf.handle_line(b'{"action":"ping"}\n')["active_bans"], 1)
            self.assertEqual(len(h.calls), calls, "ping must not run pfctl")

if __name__ == "__main__":
    unittest.main()
