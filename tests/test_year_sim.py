"""The thirteen-month company simulator: calendar, order of events, repeatability."""

from __future__ import annotations

import datetime
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from year_sim import DAYS, YearSim, easter, holidays, last_sunday  # noqa: E402


class TestYearSim(unittest.TestCase):
    def test_calendar(self) -> None:
        self.assertEqual([easter(y) for y in (2024, 2026, 2027)],
                         [datetime.date(2024, 3, 31), datetime.date(2026, 4, 5), datetime.date(2027, 3, 28)])
        self.assertIn(datetime.date(2026, 4, 6), holidays(2026))
        self.assertEqual(last_sunday(2026, 3), datetime.date(2026, 3, 29))
        self.assertEqual(DAYS, 396)

    def test_events_are_in_order_and_repeatable(self) -> None:
        def days(seed: int) -> list:
            sim, last, out = YearSim(seed, 30), 0.0, []
            for _ in range(3):
                for event, label in sim.day():
                    self.assertGreaterEqual(event["timestamp"], last)
                    last = event["timestamp"]
                    out.append((last, event["src_ip"], event.get("dest_ip"), label))
            return out

        first = days(5)
        self.assertGreater(len(first), 1000)
        self.assertEqual(first, days(5))
        self.assertNotEqual(first, days(6))

    def test_every_attack_has_its_own_working_day(self) -> None:
        sim = YearSim(7, 30)
        self.assertEqual(len(set(sim.plan.values())), len(sim.plan))
        self.assertGreaterEqual(len(sim.plan), 15)
        self.assertFalse([d for d in sim.plan if sim._is_off(d)])


if __name__ == "__main__":
    unittest.main()
