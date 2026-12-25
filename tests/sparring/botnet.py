"""Infected devices as connection records: what a bot does after it is in. Case N is always the same.

Each case runs against the behaviour rules of an engine that watched a simulated network for three days, and starts from
that same learned state. Only connection records are made; the addresses are documentation addresses. This is the fast
path: the rules alone, without the anomaly model, which needs hours of traffic per case.

size: "loud" is what published bots do by default, "quiet" is one that takes care not to be seen.
"""
from array import array
import collections
from collections import deque
import copy
import hashlib
from pathlib import Path
import random
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))
from bench_adaptive import EXTRACT, ZONES, logged  # noqa: E402  sets the import path
from flow_rules import FlowRules, Capped  # noqa: E402
from flow_sim import FlowSim, _flow, _rare_ip  # noqa: E402

DAYS, RATE = 3, 600
SHARED = ("network", "crossed", "transfers", "told_uploads", "reported", "excused", "outside", "beacons", "devices")
USERS = ("users", "port_users")


def _value(v):
    if isinstance(v, (list, array)):
        return v[:]
    return v.copy() if isinstance(v, dict) else deque((x[:] if isinstance(x, list) else x for x in v), v.maxlen)


def _copy(dev):
    new = copy.copy(dev)
    for name in dev.__slots__:
        table = getattr(dev, name)
        if isinstance(table, dict):
            fresh = type(table)(table.cap) if hasattr(table, "cap") else type(table)()
            fresh.update((k, _value(v)) for k, v in table.items()) if name not in ("known", "near", "admin", "logins", "peers") else fresh.update(table)
            setattr(new, name, fresh)
    return new


class World:
    def __init__(self, seed):
        self.sim, self.rules = FlowSim(seed=seed), FlowRules(lambda ip: bool(ZONES.zone_for_ip(ip)))
        for end, _, ev, _ in logged(self.sim.benign(24 * DAYS, flows_per_hour=RATE)):
            self.rules.observe(EXTRACT({**ev, "timestamp": end}))
        self.hosts = [h["ip"] for h in self.sim.hosts]
        self.start = self.rules.last + 60
        self.kept = {name: list(getattr(self.rules, name).items()) for name in SHARED}
        self.used = {name: [(k, dict(v)) for t in (getattr(self.rules, name).few, getattr(self.rules, name).several)
                            for k, v in t.items()] for name in USERS}
        self.first_day = [(k, at, list(who)) for k, (at, who) in self.rules.first_day.items()]
        self.t, self.last, self.unproven = self.rules.t, self.rules.last, list(self.rules.unproven.items())

    def back(self, src):
        """Everything a case may change goes back to what was learned."""
        r = self.rules
        r.t, r.last = self.t, self.last
        for name, items in self.kept.items():
            table = Capped(getattr(r, name).cap)
            table.update(items)
            setattr(r, name, table)
        r.first_day = {k: [at, list(who)] for k, at, who in self.first_day}
        for name, items in self.used.items():
            table = getattr(r, name)
            table.few.clear()
            table.several.clear()
            for k, v in items:
                table.put(k, dict(v))
        r.unproven.clear()
        r.unproven.update(self.unproven)
        key = r._id(src)
        if key in r.devices:
            r.devices[key] = _copy(r.devices[key])


def ev(t, src, dst, port, up=300, down=900, age=2, proto="TCP", answered=True):
    return _flow(t, src, 40000 + int(t) % 20000, dst, port, proto, "", up, down if answered else 0, age, pd=None if answered else 0)


def times(r, t, n, every, jitter):
    for _ in range(n):
        yield t
        t += every * (1 + jitter * r.uniform(-1, 1))


def worm(r, w, s, q):
    port = r.choice((23, 2323, 22, 445, 7547, 5555, 8291, 37215))
    n, every = (r.randrange(12, 40), r.uniform(.01, 5)) if not q else (r.randrange(8, 40), r.uniform(300, 1800))
    return [ev(t, s, _rare_ip(r), port, 60, 0, 0, answered=r.random() < .05) for t in times(r, w.start, n, every, .5)]


def port_scan(r, w, s, q):
    dst = r.choice([h for h in w.hosts if h != s])
    n, every = (r.randrange(20, 60), r.uniform(.01, 5)) if not q else (r.randrange(10, 40), r.uniform(300, 2400))
    return [ev(t, s, dst, p, 60, 40, 0, answered=r.random() < .05) for t, p in zip(times(r, w.start, n, every, .5), r.sample(range(1, 65536), n))]


def sweep(r, w, s, q):
    port, every = r.choice((22, 80, 445, 3389, 5900, 8080)), r.uniform(.01, 10) if not q else r.uniform(300, 3000)
    dsts = [f"192.0.2.{i}" for i in r.sample(range(2, 255), r.randrange(12, 40))]
    return [ev(t, s, d, port, 60, 0, 0, answered=r.random() < .1) for t, d in zip(times(r, w.start, len(dsts), every, .5), dsts) if d != s]


def guess_password(r, w, s, q):
    dst, port = r.choice([h for h in w.hosts if h != s]), r.choice((22, 23, 445, 3389, 5900))
    n, every = (r.randrange(15, 60), r.uniform(.5, 20)) if not q else (r.randrange(12, 60), r.uniform(70, 900))
    return [ev(t, s, dst, port, 1500, 2500, 3) for t in times(r, w.start, n, every, .3)]


def call_home(r, w, s, q):
    n, every = r.randrange(12, 40), r.uniform(60, 900)
    pool = [_rare_ip(r) for _ in range(1 if not q else r.randrange(2, 9))]
    jitter, port = (r.uniform(0, .25) if not q else r.uniform(.3, 1)), r.choice((443, 443, 80, 8080, 6667, 4444))
    n = max(n, int(2400 / every) + 2)
    return [ev(t, s, r.choice(pool), port, r.randrange(200, 900), r.randrange(200, 1500)) for t in times(r, w.start, n, every, jitter)]


def dead_controller(r, w, s, q):
    dst, n, every = _rare_ip(r), r.randrange(70, 130), r.uniform(50, 200) if not q else r.uniform(1300, 3000)
    return [ev(t, s, dst, 443, 60, 0, 0, answered=False) for t in times(r, w.start, n, every, .3)]


def flood(r, w, s, q):
    dst, port, proto = f"203.0.113.{r.randrange(60, 255)}", r.choice((53, 80, 443, 123, 25565, 0)), r.choice(("TCP", "UDP"))
    n, every = r.randrange(70, 120), r.uniform(.001, .6) if not q else r.uniform(1.2, 5)
    return [ev(t, s, dst, port, r.randrange(60, 1400), 0, 0, proto, answered=False) for t in times(r, w.start, n, every, .2)]


def steal(r, w, s, q):
    dst, total, port = _rare_ip(r), r.uniform(3e7, 1e9), r.choice((443, 443, 22, 8080, 53))
    n, every = (r.randrange(1, 12), r.uniform(1, 200)) if not q else (r.randrange(20, 60), r.uniform(1800, 3600))
    if q:
        total = r.uniform(5e6, 2e7)
    return [ev(t, s, dst, port, total / n, total / n * r.uniform(.001, .05), 20) for t in times(r, w.start, n, every, .2)]


def dns_tunnel(r, w, s, q):
    zone = f"t{r.randrange(10**6)}.example"
    n, every, size = (r.randrange(20, 60), r.uniform(.1, 5), r.randrange(35, 60)) if not q else (r.randrange(20, 60), r.uniform(60, 600), r.randrange(12, 40))
    return [{"event_type": "dns", "timestamp": t, "src_ip": s, "proto": "UDP", "dest_port": 53, "dest_ip": "192.0.2.1",
             "dns": {"type": "query", "rrtype": "TXT", "rrname": "".join(r.choice("abcdefghijklmnop234567") for _ in range(size)) + "." + zone}}
            for t in times(r, w.start, n, every, .3)]


def spam(r, w, s, q):
    n, every = (r.randrange(20, 60), r.uniform(.5, 20)) if not q else (r.randrange(10, 40), r.uniform(200, 1500))
    return [ev(t, s, _rare_ip(r), 25, r.randrange(2000, 30000), 400, 3, answered=r.random() < (.6 if not q else .9)) for t in times(r, w.start, n, every, .5)]


def miner(r, w, s, q):
    dst, port = _rare_ip(r), r.choice((3333, 14444, 5555, 45700))
    n = r.randrange(3, 9)
    age = r.randrange(1900, 3500) if not q else r.randrange(300, 700)
    return [ev(t + age, s, dst, port, age * 30, age * 60, age) for t in times(r, w.start, n, age + 20 if not q else 3600, .05)]


def spread(r, w, s, q):
    port, others = r.choice((22, 445, 3389, 5985)), [h for h in w.hosts if h != s]
    n = min(len(others), r.randrange(5, 9))
    return [ev(t, s, d, port, 20000, 9000, 9) for t, d in zip(times(r, w.start, n, r.uniform(5, 900) if not q else r.uniform(3000, 9000), .3), r.sample(others, n))]


def peers(r, w, s, q):
    """A bot that talks to other bots directly over high UDP ports, as Hajime and Mozi do."""
    n, every = r.randrange(40, 90), r.uniform(1, 30) if not q else r.uniform(120, 600)
    return [ev(t, s, _rare_ip(r), r.randrange(1024, 65536), 150, 300, 1, "UDP", answered=r.random() < .3) for t in times(r, w.start, n, every, .5)]


KINDS = {f.__name__: f for f in (worm, port_scan, sweep, guess_password, call_home, dead_controller, flood, steal, dns_tunnel, spam, miner, spread, peers)}
WORLDS = {}


def make(n, worlds):
    r = random.Random(f"bot:{n}")
    w, name, quiet = worlds[r.randrange(len(worlds))], r.choice(sorted(KINDS)), r.random() < .5
    src = r.choice(w.hosts)
    return w, name, quiet, src, sorted(KINDS[name](r, w, src, quiet), key=lambda e: e["timestamp"])


def load(seeds):
    for s in seeds:
        WORLDS.setdefault(s, World(s))
    return list(WORLDS.values())


def job(span):
    worlds, count, seen = list(WORLDS.values()), collections.Counter(), set()
    for n in range(*span):
        w, name, quiet, src, events = make(n, worlds)
        w.back(src)
        seen.add(hashlib.blake2b(repr([(round(e["timestamp"], 3), e["src_ip"], e.get("dest_ip"), e.get("dest_port"), e.get("dns"), e.get("flow")) for e in events]).encode(), digest_size=8).digest())
        by, tries = "", 0
        for tries, e in enumerate(events, 1):
            found = w.rules.observe(EXTRACT(e))
            if found:
                by = found[0]["evidence"]["behaviour"]
                break
        count[name, "quiet" if quiet else "loud", by or "missed"] += 1
        count["events", "", ""] += tries
    return count, seen
