#!/usr/bin/env python3
"""Connections from the internet to remote administration here: password guessing, and honest work that looks like it.

    python3 tests/inbound_sim.py SEED CASES

Prints for each kind how many of its cases the rule would block. Sizes and pace of the guessing follow capture 44 of the
public CTU-13 recordings; those of the honest kinds are assumed. Everything is simulated.
"""
from __future__ import annotations

import collections
import math
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "daemon" / "karamazov-heuristics"))

from flow_rules import Capped  # noqa: E402
from login_rules import OUTSIDE_LOGINS, TRIES, LoginRules  # noqa: E402

HOUR, DAY = 3600.0, 86400.0
WHO = "203.0.113.66"
PACKET = {22: 300, 3389: 300}  # bytes per answer: a refused login at OpenSSH 9.6 had 307, at vsftpd 3.0.5 it had 64


class Inbound:
    """One outside address over some hours, as (time, local address, port, bytes sent, bytes received, packets back)."""

    def __init__(self, seed: str) -> None:
        self.r = random.Random(seed)
        self.host = f"10.9.0.{self.r.randrange(2, 250)}"

    def log(self, low: float, high: float) -> float:
        return math.exp(self.r.uniform(math.log(low), math.log(high)))

    def calls(self, n: int, every: float, port: int, low: float, high: float, hosts: list[str] | None = None, start: float = 0.0):
        t = start
        for _ in range(n):
            t += self.r.expovariate(1 / every)
            size = self.r.uniform(low, high)
            yield t, self.r.choice(hosts or [self.host]), port, size * .45, size * .55, max(3, int(size * .55 / PACKET.get(port, 64)))

    # Attacks
    def guess_ssh(self):
        return self.calls(self.r.randrange(60, 2000), self.log(1, 14), 22, 2600, 7600)

    def guess_many_hosts(self):
        hosts = [f"10.9.0.{i}" for i in self.r.sample(range(2, 250), self.r.randrange(6, 40))]
        return self.calls(self.r.randrange(60, 2000), self.log(5, 180), 22, 2600, 7600, hosts)

    def guess_rdp(self):
        size = self.log(2e3, 1.4e5)
        return self.calls(self.r.randrange(60, 2000), self.log(2, 14), 3389, size * .9, size * 1.1)

    def guess_ftp(self):
        return self.calls(self.r.randrange(60, 700), self.log(1, 14), 21, 900, 1700)

    def guess_vnc(self):
        return self.calls(self.r.randrange(50, 700), self.log(2, 14), 5900, 850, 1300)

    def guess_telnet(self):
        return self.calls(self.r.randrange(50, 700), self.log(1, 14), 23, 800, 2500)

    def guess_slowly(self):
        """Below the limits for fast guessing on purpose."""
        return self.calls(300, self.log(40, 600), 22, 2600, 7600)

    def guess_very_slowly(self):
        """Fewer than 40 tries a day: it stays unseen."""
        return self.calls(100, self.log(3600, 14400), 22, 2600, 7600)

    def shared_guessing(self):
        """Many computers, each with a few tries: too few of any one of them."""
        return self.from_many(self.r.randrange(30, 200), self.r.randrange(3, 12), 2, 2600, 7600)

    def shared_once(self):
        """Each computer tries once or twice a day, like the search engines for devices."""
        return self.from_many(200, self.r.randrange(1, 3), 2, 2600, 7600)

    def from_many(self, computers: int, tries: int, days: int, low: float, high: float):
        size = self.log(low, high / 1.1)  # one program with one name and list of keys
        port = 3389 if self.r.random() < .3 else 22
        t = [(self.r.uniform(0, days * DAY), f"2001:db8:{i:x}::{self.r.randrange(1, 255):x}") for i in range(computers) for _ in range(tries * days)]
        for at, who in sorted(t):
            both = size * self.r.uniform(.98, 1.1)
            yield at, self.host, port, both * .5, both * .5, max(3, int(both * .5 / 300)), who

    # Honest use
    def customers(self):
        """A service with many users from outside: each looks often whether there is something new and gets it now and then."""
        for *visit, who in self.from_many(self.r.randrange(25, 100), self.r.randrange(6, 30), 4, 5000, 9900):
            up, down, n = visit[3:]
            yield (*visit[:3], up, down * 300, n * 200, who) if self.r.random() < .15 else (*visit, who)

    def index_from_many(self):
        """Search engines for devices ask every service for its keys, each address once or twice a day."""
        return self.from_many(self.r.randrange(5, 28), self.r.randrange(1, 3), 4, 2600, 4500)

    def remote_worker(self):
        return self.calls(self.r.randrange(2, 20), 1200, 22, 2e4, 3e7)

    def many_pulls(self):
        """A session with data, then a script with many short connections."""
        yield from self.calls(1, 60, 22, 6e4, 4e6)
        yield from self.calls(self.r.randrange(40, 300), self.log(1, 10), 22, 6500, 9900, start=600)

    def watched_service(self):
        """A monitoring service looks whether the ports of several servers answer."""
        hosts = [f"10.9.0.{i}" for i in self.r.sample(range(2, 250), self.r.randrange(1, 20))]
        return self.calls(1000, self.log(3, 60), self.r.choice((21, 22, 3389)), 280, 650, hosts)

    def index_of_devices(self):
        hosts = [f"10.9.0.{i}" for i in range(2, 200)]
        return self.calls(200, self.log(1, 60), self.r.choice((22, 23, 5900)), 280, 690, hosts)

    def forgot_password(self):
        return self.calls(self.r.randrange(3, 20), self.log(5, 40), self.r.choice((22, 3389, 5900)), 2600, 7600)

    def file_client(self):
        """FTP: short control connections, files over connections of their own."""
        for t, ip, port, up, down, n in self.calls(self.r.randrange(20, 200), self.log(2, 10), 21, 900, 2500):
            yield t, ip, port, up, down, n
            yield t + 1, ip, self.r.randrange(30000, 60000), 3e3, 200, 5

    def nightly_copy(self):
        for night in range(5):
            yield from self.calls(1, 60, 22, 1e6, 5e8, start=night * DAY)
            yield from self.calls(self.r.randrange(10, 80), 5, 22, 6500, 9900, start=night * DAY + 600)

    def polling_builds(self):
        return self.calls(600, 60, 22, 6500, 9900)

    def restless_desktop(self):
        return self.calls(self.r.randrange(5, 60), self.log(20, 200), 3389, 2e5, 5e7)

    def constant_script(self):
        """A script that does the same small thing at a slow pace, from an address that never had more. It is listed without a notice."""
        size = self.log(5000, 7000)
        return self.calls(300, self.log(60, 280), 22, size * .98, size * 1.03)

    def script_from_new_place(self):
        """The same script from an address that never had a session with data here. It is taken for guessing."""
        return self.calls(self.r.randrange(60, 200), self.log(1, 8), 22, 6500, 9900)


ATTACKS = ("guess_ssh", "guess_many_hosts", "guess_rdp", "guess_ftp", "guess_vnc", "guess_telnet")
SLOW_ATTACKS = ("guess_slowly", "shared_guessing")  # reported, never blocked
HONEST = ("remote_worker", "many_pulls", "watched_service", "index_of_devices", "forgot_password", "file_client", "nightly_copy",
          "polling_builds", "restless_desktop", "customers", "index_from_many")
KNOWN_LIMITS = ("guess_very_slowly", "shared_once", "script_from_new_place", "constant_script")


def told(kind: str, seed: str, kernel: bool) -> str:
    """The first behaviour that can block, or the last one reported with a "?", or "". kernel: the records come from the
    connection table of the kernel and not from Suricata."""
    rules, only_told = LoginRules(Capped), ""
    for t, ip, port, up, down, n, *who in getattr(Inbound(f"{kind}{seed}"), kind)():
        found = rules.observe({"src_ip": who[0] if who else WHO, "dst_ip": ip, "dst_port": port, "proto": "TCP", "app_proto": "", "ts": 1e6 + t,
                               "bytes_out": int(up), "bytes_in": int(down), "pkts_in": n, "kernel": kernel}, False)
        if found:
            if found[0] in OUTSIDE_LOGINS and "unconfirmed" not in found[1] and found[1].get("connections", TRIES) >= TRIES:
                return found[0]
            only_told = found[0] + "?"
    return only_told


if __name__ == "__main__":
    seed, cases = sys.argv[1], int(sys.argv[2])
    for source, kernel in (("Suricata", False), ("kernel", True)):
        for title, kinds in (("password guessing", ATTACKS), ("slow guessing", SLOW_ATTACKS), ("honest use", HONEST), ("known limits", KNOWN_LIMITS)):
            got = {k: collections.Counter(told(k, f"-{seed}-{i}", kernel) for i in range(cases)) for k in kinds}
            seen, block = (sum(c[x] for c in got.values() for x in c if x and not (sure and x.endswith("?"))) for sure in (False, True))
            print(f"{source}, {title}: {seen} of {cases * len(kinds)} reported, {block} blockable", {k: dict(c) for k, c in got.items()})
