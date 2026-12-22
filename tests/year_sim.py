#!/usr/bin/env python3
"""Thirteen months of synthetic traffic of a company network, on top of office_sim.py.

Thirteen and not twelve, because a yearly habit can only be recognised, or wrongly reported again, when it
comes back: the run starts on 1 December and ends on 31 December of the next year, so the Christmas closure,
the turn of the year and the start of winter are all seen twice.

What a run of a few days cannot show and this adds: public holidays, vacations, sick days, home office days, summer
time, month-end closing, monthly software updates, weekly and quarterly full backups, people who join and
leave, replaced PCs, an office move, cloud services that move, a new chat service, a new internet provider,
internet outages, monthly scans by the own security team and a two-day test by hired testers.

Deterministic for a given seed. The clock of the events is UTC, people live by local time.
"""
import datetime
import heapq
import math

from flow_sim import _flow, _poisson, _rare_ip
from office_sim import ATTACKS, DAY, PREFIX, ZONES, OfficeSim

START = datetime.date(2025, 12, 1)  # a Monday
END = datetime.date(2027, 1, 1)
DAYS = (END - START).days
PEOPLE = ("staff", "admin", "mobile")
OWN_SCANS = ("own scan", "hired testers")


def easter(year):
    a, b, c = year % 19, year // 100, year % 100
    d = (19 * a + b - b // 4 - (b - (b + 8) // 25 + 1) // 3 + 15) % 30
    e = (32 + 2 * (b % 4) + 2 * (c // 4) - d - c % 4) % 7
    n = d + e - 7 * ((a + 11 * d + 22 * e) // 451) + 114
    return datetime.date(year, n // 31, n % 31 + 1)


def holidays(year):
    return {datetime.date(year, m, d) for m, d in ((1, 1), (5, 1), (12, 25), (12, 26))} | {
        easter(year) + datetime.timedelta(n) for n in (-2, 1, 39, 50)}


def last_sunday(year, month):
    day = datetime.date(year, month, 31)
    return day - datetime.timedelta((day.weekday() + 1) % 7)


class YearSim(OfficeSim):
    """day() yields (event, label) of the next day; label is "benign", one of OWN_SCANS or an attack."""

    def __init__(self, seed=1, hosts=200, attacks=ATTACKS):
        self.date, self.tags, self.outage, self.offset, self.closed = START, {}, None, 0.0, False
        super().__init__(seed, hosts, datetime.datetime(START.year, START.month, START.day, tzinfo=datetime.timezone.utc).timestamp())
        r, self.per_hour = self.rng, 30.0 * hosts
        self.finance = {h["ip"] for h in r.sample(self.by_role["staff"], max(2, len(self.by_role["staff"]) // 10))}
        for h in self.hosts:
            self._habits(h)
        days = {name: START + datetime.timedelta(n) for name, n in (
            ("cloud service replaced", r.randrange(50, 80)), ("provider change", r.randrange(100, 130)),
            ("office move", r.randrange(140, 170)), ("chat service replaced", r.randrange(180, 210)),
            ("new application", r.randrange(225, 250)), ("PC protection moved", r.randrange(290, 320)))}
        self.once = {self._workday(d): name for name, d in days.items()}
        self.outages = {START + datetime.timedelta(r.randrange(20, DAYS)): r.uniform(.3, 6) for _ in range(4)}
        test = self._workday(datetime.date(2026, 11, r.randrange(2, 20)))
        self.testers = {test, self._workday(test + datetime.timedelta(1))}
        self.plan, order = {}, list(attacks)  # date -> attack; the first two weeks are left alone
        r.shuffle(order)
        for i, name in enumerate(order):
            self.plan[self._workday(START + datetime.timedelta(14 + int((i + r.random()) * (DAYS - 16) / len(order))))] = name

    # People and calendar ------------------------------------------------------------------------

    def _is_off(self, d):
        return d.weekday() >= 5 or d in holidays(d.year) or (d.month, d.day) in ((12, 24), (12, 27), (12, 28), (12, 29), (12, 30), (12, 31))

    def _workday(self, d):
        while self._is_off(d) or d in getattr(self, "plan", ()):
            d += datetime.timedelta(1)
        return d

    def _habits(self, h):
        """Home office days, and vacation: two or three weeks in summer for most, and single weeks."""
        if h["role"] not in PEOPLE:
            return
        r = self.rng
        h["home"] = set(r.sample(range(5), r.choice((0, 0, 1, 2, 2, 3)))) if h["role"] == "staff" else set()
        h["away"] = away = set()
        for first, last, weeks in ((180, 275, r.choice((0, 2, 2, 3))), (60, 170, 1), (300, 380, r.choice((0, 1)))):
            begin = r.randrange(first, last)
            away.update(range(begin, begin + 7 * weeks))

    def _join(self, role, zone):
        """The lowest free address, so that the address of a removed device is used again."""
        h = super()._join(role, zone)
        used = {int(x["ip"].rsplit(":", 1)[1]) for x in self.hosts[:-1] if x["zone"] == zone}
        h["ip"] = f"{PREFIX}{ZONES[zone]}::{next(n for n in range(10, 65000) if n not in used)}"
        self._habits(h)
        return h

    def _leave(self, h):
        self.hosts.remove(h)
        self.by_role[h["role"]].remove(h)

    def _new_day(self):
        r, d, n = self.rng, self.date, (self.date - START).days
        self.closed = off = self._is_off(d)
        tags = {name for name, on in (("holidays", off and d.weekday() < 5), ("weekend", d.weekday() >= 5)) if on}
        self.offset = 3600.0 * (last_sunday(d.year, 3) <= d < last_sunday(d.year, 10))
        self.mood = r.lognormvariate(0, .15) * (1 + .1 * n / 365)
        near = [d + datetime.timedelta(i) for i in range(-4, 4)]
        self.closing = not off and any(x.day == 1 for x in near)
        first = d.replace(day=1)
        patch = first + datetime.timedelta((1 - first.weekday()) % 7 + 7)  # the second Tuesday
        self.patching = 0 <= (d - patch).days < 3
        self.full_backup = d.weekday() == 6
        self.archive = d.weekday() == 5 and d.month % 3 == 1 and d.day <= 7
        for name in ("closing", "patching", "full_backup", "archive"):
            if getattr(self, name):
                tags.add(name.replace("_", " "))
        for h in self.hosts:
            if h["role"] in PEOPLE:
                h["here"] = (not off or h["role"] == "admin" and r.random() < .2) and n not in h["away"] \
                    and d.weekday() not in h["home"] and r.random() > .03
        if not off:
            staff = self.by_role["staff"]
            for _ in range(_poisson(r, len(staff) * .24 / 250)):  # people who leave, people who start, new PCs
                self._leave(r.choice(staff))
            for _ in range(_poisson(r, len(staff) * .32 / 250) + (d.month == 9 and d.day <= 3 and self._is_off(d - datetime.timedelta(1))) * 4):
                self._join("staff", "OFFICE")["here"] = True
                tags.add("new people")
            if r.random() < len(staff) * .25 / 250:
                old = r.choice(staff)
                self._leave(old)
                self._join("staff", "OFFICE").update(here=True, away=old["away"], home=old["home"])
                tags.add("new people")
        for name, (prefix, size) in list(self.pools.items()):  # addresses of large services wander
            if r.random() < .006:
                self.pools[name] = (f"2001:db8:{r.randrange(0x1000, 0xffff):x}:{r.randrange(1, 999):x}::", size)
        if d in self.once:
            tags.add(self.once[d])
            self._happen(self.once[d])
        self.outage = None
        if d in self.outages:
            begin = self.t + r.uniform(6, 16) * 3600
            self.outage = begin, begin + self.outages[d] * 3600
            tags.add("outage")
        if d in self.testers:
            tags.add("hired testers")
        if d == self._workday(first + datetime.timedelta(4)):
            tags.add("own scan")
        self.tags[d] = tags

    def _happen(self, what):
        r, staff = self.rng, self.by_role["staff"]
        saas = self.services["saas"]

        def new_service():
            svc = self._service("saas", 100 + len(saas))
            self.pools[svc[0]] = (f"2001:db8:{r.randrange(0x1000, 0xffff):x}:{r.randrange(1, 999):x}::", r.choice((4, 16, 64)))
            return svc

        if what == "cloud service replaced":
            saas[r.randrange(2, 12)] = new_service()
        elif what == "chat service replaced":
            saas[1] = new_service()
        elif what == "PC protection moved":
            saas[0] = new_service()
        elif what == "new application":
            self.drift("new_app")
        elif what == "provider change":
            self.drift("isp_change")
        elif what == "office move":  # a floor moves to other desks and gets new addresses
            for h in r.sample(staff, len(staff) // 4):
                self._leave(h)
                self._join("staff", "OFFICE").update(here=True, away=h["away"], home=h["home"])

    # Changes to the traffic ---------------------------------------------------------------------

    def _present(self, h, ts):
        local = ts + self.offset
        hour = local % DAY / 3600
        if h["role"] == "guest" and (self.closed or h.get("day") != int(ts // DAY)):
            return False
        if h["role"] != "guest" and not h.get("here"):
            return False
        return 8 + h["shift"] <= hour < 17.5 + h["shift"]

    def _level(self, h, ts):
        hour, role = (ts + self.offset) % DAY / 3600, h["role"]
        mood = self.mood
        if role in ("staff", "admin", "mobile", "guest"):
            if not self._present(h, ts):
                return .02 if role in ("staff", "admin") else 0
            return mood * 2.6 * (.55 if 12 <= hour < 13 else 1) * (1.25 if 9 <= hour < 11 else 1)
        if role in ("webserver", "mailserver"):  # customers: more before Christmas, fewer in summer
            season = 1.5 if self.date.month in (11, 12) else .8 if self.date.month in (7, 8) else 1
            return mood * season * (.5 if self.closed else .6 + .8 * math.exp(-((hour - 14) / 5) ** 2))
        if role == "tv":
            return 0 if self.closed or not 8 <= hour < 18 else 2.4
        return 1.3 if not self.closed and 7 <= hour < 19 else .7

    def _emit(self, ev):
        if self.outage and self.outage[0] <= ev["timestamp"] < self.outage[1] and ev["event_type"] == "flow" \
                and self._inside(ev["src_ip"]) != self._inside(ev["dest_ip"]) and ev["dest_ip"] != "192.0.2.1":
            if not self._inside(ev["src_ip"]):
                return  # nothing comes in
            ev = {**ev, "app_proto": "", "flow": {**ev["flow"], "bytes_toserver": 180, "bytes_toclient": 0,
                                                  "pkts_toserver": 3, "pkts_toclient": 0, "age": 20}}
            super()._emit(ev)
            again = ev["timestamp"] + self.rng.uniform(20, 60)  # programs try again
            ev = {**ev, "timestamp": again, "src_port": self.rng.randrange(32768, 61000)}
        super()._emit(ev)

    def _fill(self, start, end, per_hour):
        super()._fill(start, end, per_hour)
        r, span = self.rng, end - start
        hour = (start + self.offset) % DAY / 3600
        if self.closing and 9 <= hour < 17:
            for h in self.by_role["staff"]:
                if h["ip"] in self.finance and h["here"]:
                    for app, per in (("fileshare", 8), ("saas", 10), ("handover", .4), ("printjob", 3)):
                        for _ in range(_poisson(r, per * span / 3600)):
                            self._action(start + r.random() * span, h, app)
        if self.patching:
            for h in self.hosts:
                if h["role"] in ("staff", "admin") and self._present(h, start) or h["zone"] == "SERVERS" and 2 <= hour < 4:
                    for app, per in (("update", 1.5), ("peerupdate", .8 if h["role"] == "staff" else 0)):
                        for _ in range(_poisson(r, per * span / 3600)):
                            self._action(start + r.random() * span, h, app)
        backup = self.by_role["backupserver"][0]
        if self.full_backup and hour < 6:
            for _ in range(_poisson(r, span / 60)):
                self._service_flow(start + r.random() * span, backup, "nightly")
        if self.archive and 8 <= hour < 12:  # each quarter a copy goes to a store that is used for nothing else
            for _ in range(_poisson(r, span / 600)):
                up = r.lognormvariate(21, .5)
                self._conn(start + r.random() * span, backup, "2001:db8:a5c:1::7", 443, "TCP", "tls", up, up / 500, up / 2e7)

    # Days ---------------------------------------------------------------------------------------

    def _scan(self, src, begin, targets, ports, gap, rng):
        t = begin
        for d in targets:
            for port in rng.sample(ports, len(ports)):
                on = rng.random() < .12
                yield _flow(t, src, rng.randrange(32768, 61000), d, port, "TCP", "", 400 if on else 60, 500 if on else 54, 1, pu=5 if on else 1,
                            pd=4 if on else 1)
                t += rng.expovariate(1 / gap)

    def day(self):
        """The next day; the attack that runs on it is in self.attack as (name, begin, end)."""
        self._new_day()
        begin, tags, streams = self.t, self.tags[self.date], []
        servers = [h["ip"] for h in self.hosts if h["zone"] == "SERVERS"]
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 5985, 8080, 8443, 9200]
        if "own scan" in tags:
            rng = self._attack_rng("own scan")
            streams.append(((e, "own scan") for e in self._scan(
                self.by_role["monitor"][0]["ip"], begin + 20 * 3600, servers + [p["ip"] for p in self.by_role["printer"]], ports, .4, rng)))
        if "hired testers" in tags:
            rng, src = self._attack_rng("hired testers"), f"{PREFIX}{ZONES['OFFICE']}::250"
            for name in ("host_sweep", "port_scan", "brute_force"):
                streams.append(((e, "hired testers") for e in self._attack(name, begin + 9 * 3600, begin + 15 * 3600, rng, src)))
        self.attack = None
        if self.date in self.plan:
            name = self.plan[self.date]
            rng = self._attack_rng(name)
            first = begin + rng.uniform(7, 11) * 3600
            roles = {"iot_botnet": ("camera", "sensor", "tv"), "lateral": ("camera", "printer", "staff")}.get(name, ("staff", "appserver", "admin"))
            on = [h["ip"] for h in self.hosts if h["role"] in roles and h.get("here", True)]
            self.attack = name, first, first + 6 * 3600
            streams.append(((e, name) for e in self._attack(name, *self.attack[1:], rng, rng.choice(on))))
        yield from heapq.merge(self.benign(24, flows_per_hour=self.per_hour), *streams, key=lambda x: x[0]["timestamp"])
        self.date += datetime.timedelta(1)


if __name__ == "__main__":
    import collections
    import sys
    import time

    sim, began = YearSim(1, int(sys.argv[1]) if len(sys.argv) > 1 else 60), time.perf_counter()
    last, weeks = 0.0, collections.Counter()
    for n in range(int(sys.argv[2]) if len(sys.argv) > 2 else DAYS):
        for event, _ in sim.day():
            assert event["timestamp"] >= last
            last = event["timestamp"]
            weeks[n // 7] += 1
    print(len(sim.hosts), "devices,", sum(weeks.values()), "events,", round(time.perf_counter() - began), "s")
    print("events per week:", [weeks[w] for w in sorted(weeks)])
    print(collections.Counter(t for v in sim.tags.values() for t in v))
    print({str(d): n for d, n in sorted(sim.plan.items())})
