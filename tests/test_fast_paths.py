"""The shortcuts for ordinary events must give the same answers as the full code, and memory must stay small."""

from __future__ import annotations

import json
from pathlib import Path
import random
import statistics
import struct
import subprocess
import sys
import unittest
from array import array
from collections import deque
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DAEMON = REPO_ROOT / "daemon"
sys.path.insert(0, str(DAEMON / "karamazov-ml"))
sys.path.insert(0, str(DAEMON / "karamazov-heuristics"))

import adaptive_model  # noqa: E402
import attack_memory  # noqa: E402
import detectors  # noqa: E402
import engine  # noqa: E402
import flow_rules  # noqa: E402
import sources  # noqa: E402


class NeverMatches:
    def fullmatch(self, _: str) -> None:
        return None


class SanitizerTests(unittest.TestCase):
    PARTS = ["a", "B9", " ", ":", "/", "=", "on", "onload=", "javascript", "JavaScript", " :", "<", ">", "'", '"', "\\", "\n",
             "\x00", "\x7f", "\x85", "\u2028", "\u202e", "\ud800", "\u00e9", "&", ";", "~", "[", "]"]

    def test_harmless_text_is_treated_as_the_full_code_would(self) -> None:
        rng = random.Random(1)
        texts = ["".join(rng.choices(self.PARTS, k=rng.randrange(8))) for _ in range(20000)] + [chr(c) for c in range(0x3000)]
        fast = [detectors.sanitize_telemetry_text(t, 9) for t in texts]
        with mock.patch.object(detectors, "_HARMLESS_RE", NeverMatches()):
            self.assertEqual(fast, [detectors.sanitize_telemetry_text(t, 9) for t in texts])


    def test_remembered_text_is_cleaned_the_same(self) -> None:
        rng = random.Random(8)
        for value in ["".join(rng.choices(self.PARTS, k=rng.randrange(40))) for _ in range(3000)] + [None, 5, 1.0, True, ["x"], "a" * 65]:
            for length in (4, 64):
                self.assertEqual(detectors._clean_short(value, length), detectors.sanitize_telemetry_text(value, length))


class PlainEventTests(unittest.TestCase):
    def test_start_of_a_connection(self) -> None:
        late = detectors.time.time() + 1e6  # what is not a time counts as now
        for raw, ts, expected in ((1000.5, 2000.0, 1000.5), (2000.5, 2000.0, 1990.0), (0.0, 2000.0, 1990.0), (None, 2000.0, 1990.0),
                                  (float("nan"), 2000.0, 1990.0), (float("inf"), 2000.0, 1990.0), ("no time", 2000.0, 1990.0),
                                  ("1970-01-01T00:20:00+00:00", 2000.0, 1200.0)):
            self.assertEqual(detectors._started(raw, ts, 10), expected, raw)
        self.assertGreater(detectors._started(-1e16, late, 10), 1e9)

    def test_skipped_detectors_find_nothing_without_details(self) -> None:
        found = {"plain": [], "full": []}
        for name, keys in (("plain", detectors._DETAIL_KEYS), ("full", detectors._DETAIL_KEYS | {"event_type"})):
            rng = random.Random(2)
            with mock.patch.object(detectors, "_DETAIL_KEYS", keys):
                rules = detectors.HeuristicDetectors()
                for i in range(4000):
                    event = {
                        "event_type": rng.choice(["flow", "flow", "tls", "http", "dns", "alert"]), "timestamp": 1_700_000_000 + i,
                        "src_ip": f"192.168.1.{rng.randrange(2, 9)}", "dest_ip": f"203.0.113.{rng.randrange(1, 60)}",
                        "src_port": rng.randrange(1024, 65536), "dest_port": rng.choice([22, 53, 80, 443, 445, 853, 4444, 8443]),
                        "proto": rng.choice(["TCP", "UDP", "ICMP"]), "app_proto": rng.choice(["", "failed", "http", "tls", "ssh"]),
                        "flow": {"bytes_toserver": rng.randrange(10**6), "bytes_toclient": rng.randrange(10**6),
                                 "pkts_toserver": rng.randrange(99), "pkts_toclient": rng.randrange(99), "age": rng.randrange(999)}}
                    found[name].append([(f.detector, f.summary, f.score) for f in rules.process_event(event)])
        self.assertTrue(any(found["full"]))
        self.assertEqual(found["plain"], found["full"])


class TableTests(unittest.TestCase):
    def test_small_table_forgets_in_the_same_order(self) -> None:
        rng, small, large = random.Random(3), flow_rules.SmallCapped(5), flow_rules.Capped(5)
        for i in range(5000):
            key = rng.randrange(9)
            small.put(key, i)
            large.put(key, i)
            self.assertEqual(list(small.items()), list(large.items()))

    def test_median_and_early_answer_of_spread(self) -> None:
        rng = random.Random(4)
        for _ in range(3000):
            values = sorted(rng.choice([rng.random() * 99, 60.0, 61.5]) for _ in range(rng.randrange(1, 30)))
            mid, limit = attack_memory.median(values), rng.choice([0.5, 3.0, 40.0])
            self.assertEqual(mid, statistics.median(values))
            exact, quick = statistics.median([abs(v - mid) for v in values]), flow_rules.spread(values, mid, limit)
            self.assertEqual(quick <= limit, exact <= limit)
            self.assertIn(quick, (exact, float("inf")))

    def test_state_is_written_in_parts_but_reads_the_same(self) -> None:
        for devices in ([], [["a", 1, []]], [["a", 1, []], ["b\"]", 2, [["x", 443, 5]]]]):
            text = attack_memory.with_devices({"version": 1, "t": 2.5}, iter(devices))
            self.assertEqual(text, json.dumps({"version": 1, "t": 2.5, "devices": devices}, separators=(",", ":")))


class CompactRecordTests(unittest.TestCase):
    def test_account_of_the_last_hour(self) -> None:
        """Compared with adding up all connections again, also when their records come late."""
        rng = random.Random(9)
        for _ in range(50):
            device, slots, ts = flow_rules._Device(0.0, 8), {}, 1_700_000_000.0
            for _ in range(200):
                ts += rng.choice([0, 1, 40, 400, 5000])
                at = ts - rng.choice([0, 0, 0, 700])
                up, down = rng.randrange(10**9), rng.randrange(10**9)
                now = int(at // 300)
                slots.setdefault(max([now, *slots]), []).append((up, down, 1))
                slots = {s: rows for s, rows in slots.items() if s >= now - 12}
                got = flow_rules.FlowRules._sent(device, "x", at, up, down)
                self.assertEqual(got, tuple(map(sum, zip(*(row for rows in slots.values() for row in rows)))))
                self.assertEqual({type(x) for x in got}, {int})
                self.assertEqual(len(device.sent["x"]), 3 + 4 * len(slots))

    def test_destination_records_keep_their_form_in_the_state_file(self) -> None:
        row = [12.3, 4, -1, 123456789012, 99.9, 60.0, 0.5, 7, True, 30.0, 0.2]
        text = json.dumps(row)
        self.assertEqual(json.dumps(adaptive_model._record_row(array("d", row))), text)
        self.assertEqual(json.dumps(adaptive_model._record_row(array("d", json.loads(text)))), text)


class ReaderTests(unittest.TestCase):
    PIECES = [b"\n", b"\n\n", b"{}", b'{"a":1}\n', b'{"a"', b":1}", b"[1]\n", b"\xff", b"\xef\xbb\xbf{}\n", b"x" * 30, b"[" * 5000 + b"\n"]

    @staticmethod
    def expected(data: bytes, limit: int) -> list[dict]:
        out = []
        for line in data.split(b"\n")[:-1]:
            try:
                value = json.loads(line.decode("utf-8", "replace")) if len(line) <= limit else None
            except (ValueError, RecursionError):
                continue
            out += [value] if isinstance(value, dict) else []
        return out

    def test_lines_in_any_pieces_give_the_same_events(self) -> None:
        rng = random.Random(5)
        for _ in range(3000):
            chunks = [b"".join(rng.choices(self.PIECES, k=3)) for _ in range(4)]
            limit, buf, skipping, got = rng.choice([5, 20, 9000]), bytearray(), False, deque()
            for chunk in chunks:
                buf.extend(chunk)
                skipping = engine._consume_buffer_lines(buf, skipping, got, limit)
                self.assertNotIn(b"\n", buf)
                self.assertLessEqual(len(buf), limit)
            self.assertEqual(list(got), self.expected(b"".join(chunks), limit))


def attribute(kind: int, data: bytes) -> bytes:
    return struct.pack("=HH", len(data) + 4, kind) + data + b"\0" * (-len(data) % 4)


class ConnectionMessageTests(unittest.TestCase):
    def message(self, rng: random.Random) -> bytes:
        size, first = rng.choice([(4, 1), (16, 3)])
        parts = [attribute(first, rng.randbytes(size)), attribute(first + 1, rng.randbytes(size))]
        ports = [attribute(1, bytes([rng.choice([6, 17, 1, 132])])), attribute(2, rng.randbytes(2)), attribute(3, rng.randbytes(2))]
        for group in (parts, ports):
            if rng.random() < 0.2:
                rng.shuffle(group)
        pair = [attribute(kind, attribute(1, struct.pack(">Q", rng.getrandbits(30))) + attribute(2, struct.pack(">Q", rng.getrandbits(40))))
                for kind in (0x8009, 0x800A, 0x8014)]
        body = struct.pack("=BBH", 2, 0, 0) + attribute(0x8001, attribute(0x8001, b"".join(parts)) + attribute(0x8002, b"".join(ports)))
        body += b"".join(pair)
        data = bytearray(struct.pack("=IHHII", len(body) + 16, 258, 0, 0, 0) + body)
        for _ in range(rng.choice([0, 0, 1, 3])):
            data[rng.randrange(16, len(data))] = rng.choice([0, 1, 4, 8, 12, 255])
        return bytes(data)

    def test_usual_layout_is_read_as_attribute_by_attribute(self) -> None:
        rng = random.Random(6)
        messages = [self.message(rng) for _ in range(20000)]

        def read() -> list[str]:
            return [repr(sources.parse_conntrack_message(m, now=lambda: 9.0)) for m in messages]
        fast = read()
        never = (-1,) * 7
        with mock.patch.object(sources, "_USUAL", {n: (s, never) for n, (s, _) in sources._USUAL.items()}), \
                mock.patch.object(sources, "_PAIR_HEADS", never):
            self.assertEqual(fast, read())
        self.assertGreater(sum(text != "[]" for text in fast), 5000)


class MemoryTests(unittest.TestCase):
    def test_engine_loads_without_the_decimal_package(self) -> None:
        """OpenWrt ships decimal, fractions and what needs them separately; the package does not ask for them."""
        code = ("import sys; sys.path[:0] = sys.argv[1:]\n"
                "import engine, sources; engine._import_live_model()\n"
                "print(sorted({'decimal', '_decimal', 'fractions', 'statistics'} & set(sys.modules)))")
        out = subprocess.run([sys.executable, "-c", code, str(DAEMON / "karamazov-heuristics"), str(DAEMON / "karamazov-ml")],
                             capture_output=True, text=True, check=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "[]")


if __name__ == "__main__":
    unittest.main()
