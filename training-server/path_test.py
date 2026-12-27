#!/usr/bin/env python3
"""The whole path once: invented routers collect, send to the real server program, and the result is sorted and trained on.

  python3 path_test.py       needs Go, numpy and scikit-learn; nothing leaves this computer
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable
import unittest
from unittest import mock
import urllib.error
import urllib.request

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "daemon" / "karamazov-ml")]
import prepare  # noqa: E402
import tidy  # noqa: E402
import train  # noqa: E402
import training_share as ts  # noqa: E402

BEGIN = 1_798_761_600.0  # 2027-01-01, where the clock of TestHarness starts
KINDS = ("beacon", "port_scan", "upload")


class Server:
    def __init__(self, folder: Path) -> None:
        self.folder, self.hours = folder, 0
        binary = folder / "server.test"
        subprocess.run(["go", "test", "-c", "-o", str(binary), "."], cwd=HERE, check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.url = f"http://127.0.0.1:{s.getsockname()[1]}"
        self.data = folder / "data"
        self.data.mkdir()
        self.process = subprocess.Popen([str(binary), "-test.run", "TestHarness", "-test.timeout", "0"], stdout=subprocess.DEVNULL, env={
            **os.environ, "KARAMAZOV_TRAINING_HARNESS": str(self.data), "KARAMAZOV_TRAINING_LISTEN": self.url[7:]})
        for _ in range(100):
            try:
                self.get("/hours?n=0")
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the server did not start")

    def get(self, path: str) -> str:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(self.url + path, timeout=30) as r:
            return r.read().decode()

    def wait(self, hours: int) -> None:
        self.hours += hours
        self.get(f"/hours?n={hours}")

    @property
    def now(self) -> float:
        return BEGIN + self.hours * 3600

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait()


class _Model:
    """What the collector asks of the device model."""

    def __init__(self) -> None:
        self.t, self.hosts, self.on_window = 10 * ts.DAY, range(9), None

    def _id(self, text: str) -> str:
        return text


class Router:
    def __init__(self, server: Server, folder: Path, number: int, group: int, invited: bool) -> None:
        self.server, self.folder, self.number, self.model = server, folder, number, _Model()
        folder.mkdir()
        self.share = ts.Collector(folder, self.model, random.Random(number))
        self.confirmed: set[tuple[str, ...]] = set()
        with mock.patch("time.time", lambda: server.now):
            me = ts._identity(folder)
            ts._write(folder / ts.IDENTITY_FILE, {**me, "group": group, "next": 0})
            if invited:
                assert ts.join(folder, server.get("/invite"), server.url + "/v1", self.post)["ok"]

    def post(self, url: str, data: bytes) -> int:
        request = urllib.request.Request(url, data=data, method="POST", headers={"X-Forwarded-For": f"10.{self.number}.0.1"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as r:
                return int(r.status)
        except urllib.error.HTTPError as exc:
            exc.close()
            return int(exc.code)

    def day(self, rows: Iterable[tuple[str, int, Any, Any, float, str]], confirm: bool) -> str:
        """rows: device, long window, as measured, against its past, score, kind of attack that a rule noticed"""
        begin, rows = self.model.t, list(rows)
        for i, (device, long, x, z, score, kind) in enumerate(rows):
            self.model.t = start = begin + i / len(rows) * (ts.DAY - 600)
            self.share.window(device, start, start + 600, bool(long), x, z, score)
            if kind:
                self.share.finding(device, "c2_beacon", kind, (device, kind, str(begin)), True, False)
                if confirm:
                    self.confirmed.add((device, kind, str(begin)))
        self.model.t = begin + ts.DAY
        self.share.tick((), self.confirmed, ())
        with mock.patch("time.time", lambda: self.server.now):
            me = ts._read(self.folder / ts.IDENTITY_FILE)
            ts._write(self.folder / ts.IDENTITY_FILE, {**me, "next": 0})
            return str(ts.send(self.folder, self.server.url + "/v1", self.post, self.server.now)["status"])


def invented(rng: np.random.Generator, count: int, attack: str = "") -> list[tuple[str, int, Any, Any, float, str]]:
    """Rows whose sums agree. An attack raises some numbers against the device's own past."""
    out = []
    for i in range(count):
        n = int(rng.integers(5, 400))
        outside, failed, busy = int(n * rng.uniform(0.5, 1)), int(n * rng.uniform(0, 0.2)), int(rng.integers(1, 5))
        up, down = rng.uniform(1, 9, 2)
        x = np.zeros(25)
        x[:10] = [*np.log2(1 + np.array([n, outside, n - outside, n // 9, 3, failed])), 4 * failed / (n + 4), up, down, np.log2(1 + busy)]
        x[15] = max(0.0, up - down)
        z = rng.normal(0, 1, 25)
        bad = bool(attack) and i % 8 == 0
        if bad:
            z[KINDS.index(attack) * 4:][:4] += rng.uniform(4, 8, 4)
        out.append((f"d{i}", i % 5 == 0, x, z, float(z.max()), attack if bad else ""))
    return out


def sent(number: int, day: int, known: int, counter: int, x: list[int], rules: Iterable[tuple[int, ...]] = ()) -> bytes:
    """A record of the archive with 30 rows that differ in their second half only."""
    rules = list(rules)
    rows = b"".join(ts.ROW.pack(0, 0, 0, 1, bytes(x), bytes([number, day % 256, i, *[9] * 22])) for i in range(30))
    body = ts.HEAD.pack(ts.FORMAT, bytes(3), 1, 1, 1, 1, 5, 30, len(rules)) + rows + b"".join(ts.COUNT.pack(*r) for r in rules)
    return prepare.RECORD.pack(prepare.RECORD.size - 4 + len(body), ts.REPORT, day, bytes([number]) * 16, known, counter) + body


class TestSorting(unittest.TestCase):
    def sort(self, records: Iterable[bytes]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as name:
            (Path(name) / "2027-01-01").write_bytes(b"".join(records))
            return prepare.main(Path(name), Path(name) / "out")

    def test_a_number_at_its_limit_hides_no_contradiction(self) -> None:
        impossible = [0] * 25
        impossible[5] = 160  # a million failed connections and no connection
        fine = [255, 255, 0, 0, 0, 0, 0, 255, 0, 0, *[0] * 5, 255, *[0] * 9]  # so many that all of it was cut off
        cases = {1: impossible, 2: [*impossible[:24], 255], 3: fine}
        told = self.sort(sent(n, day, 0, day, x) for n, x in cases.items() for day in (100, 140))
        self.assertEqual({int(k[:2], 16) for k in told["held_back"]}, {1, 2})

    def test_one_router_does_not_decide_which_rule_is_bad(self) -> None:
        zero = [0] * 25
        loud = [sent(9, day, 0, day, zero, [(1, 1, 65535, 65535, 65535, 0, 0)] * 64) for day in range(100, 140)]
        calm = [sent(n, day, 1, day, zero, [(2, 2, 3, 3, 1, 0, 0)]) for n in (1, 2) for day in (100, 139)]
        rules = self.sort(loud + calm)["rules_in_networks"]
        self.assertEqual([(r["behaviour"], r["false"], r["false_at_known"]) for r in rules], [(ts.BEHAVIOURS[2], 2, 2), ("beacon", 1, 0)])


class TestPath(unittest.TestCase):
    def test_from_the_router_to_the_models(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            server = Server(folder)
            self.addCleanup(server.stop)
            rng = np.random.default_rng(1)
            routers = [Router(server, folder / f"r{i}", i, i % 10, i < 12) for i in range(34)]
            for day in range(36):
                late = Router(server, folder / "late", 200, 5, False) if day == 20 else None
                routers += [late] if late else []
                said = {r.day(invented(rng, 140, KINDS[day % 3] if day % 2 else ""), r.number < 12) for r in routers}
                self.assertLessEqual(said, {"sent", "nothing_to_send"}, day)
                server.wait(24)
                server.get("/nightly")
            # One of them changes its mind.
            with mock.patch("time.time", lambda: server.now):
                self.assertEqual(ts.delete(routers[33].folder, server.url + "/v1", routers[33].post)["status"], "deleted")
            server.get("/nightly")
            archive = server.data / "archive"
            self.assertEqual(tidy.main(archive), 0, "the server left something of the deleted router")
            told = prepare.main(archive, folder / "out")
            self.assertEqual(told["routers"], {"known": 12, "open": 21, "held_back": 1})
            self.assertEqual({(r["rule"], r["behaviour"]) for r in told["rules_in_networks"]} - {("c2_beacon", k) for k in (*KINDS, "")}, set())
            result = train.main(folder / "out")
            print(json.dumps(result, indent=1))
            self.assertEqual(result["problems"], [])
            self.assertTrue(result["ship"])


if __name__ == "__main__":
    unittest.main()
