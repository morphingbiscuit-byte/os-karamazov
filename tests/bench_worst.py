#!/usr/bin/env python3
"""Hostile traffic against the behaviour engine: python3 tests/bench_worst.py [EVENTS] [DEVICES] [SCENARIO ...]

Each scenario runs in its own process on an engine that has learned two ordinary days. It reports the time per
event (mean, 99th percentile, slowest), the memory it added and what it stored. The goal of an attacker here is not
to go unseen but to make the engine slow, large or blind. RESULTS ARE FOR ONE COMPUTER: compare versions on the same one.
"""
import gc
import json
import multiprocessing as mp
from pathlib import Path
import random
import sys
import tempfile
import time

from bench_adaptive import NOW, logged  # first: it sets the import path
from bench_office import real
from bench_year import Engine, rss_mb
from findings_db import count_findings
from year_sim import YearSim

SEED = 41


def flow(src, dst, port, up=600, down=900, pkts_in=4, proto="TCP", **more):
    return {"event_type": "flow", "src_ip": src, "dest_ip": dst, "dest_port": port, "proto": proto,
            "flow": {"bytes_toserver": up, "bytes_toclient": down, "pkts_toclient": pkts_in, "age": 1}, **more}


def outside(r):
    return f"45.{r.randrange(1, 250)}.{r.randrange(256)}.{r.randrange(1, 255)}"


def made_up_sources(r, pc):
    """One infected device invents a new local source address for every packet."""
    while True:
        yield flow(f"10.20.{r.randrange(10, 60)}.{r.randrange(1, 255)}", outside(r), r.randrange(1, 65536), 60, 0, 0)


def made_up_sources_v6(r, pc):
    while True:
        yield flow(f"fd00:20::{r.getrandbits(64):x}", outside(r), 443, 60, 0, 0)


def answered_everywhere(r, pc):
    """Every connection is answered and goes somewhere new: all tables of known addresses fill up."""
    while True:
        yield flow(pc, outside(r), r.randrange(1, 65536))


def port_scan(r, pc):
    n = 0
    while True:
        n += 1
        yield flow(pc, "10.20.40.13", n % 65536, 60, 40, 1)


def outside_flood(r, pc):
    """An attacker on the internet scans from ever new addresses."""
    while True:
        yield flow(outside(r), "10.20.40.13", r.randrange(1, 65536), 60, 0, 0)


def one_connection(r, pc):
    while True:
        yield flow(pc, "45.9.9.9", 4444, 1200, 100)


def long_names(r, pc):
    while True:
        name = ".".join("".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(60)) for _ in range(3))
        yield {"event_type": "dns", "src_ip": pc, "dest_ip": "10.20.40.10", "dest_port": 53, "proto": "UDP",
               "dns": {"type": "query", "rrname": f"{name}.d{r.randrange(50)}.example", "rrtype": "TXT", "rcode": "NXDOMAIN"}}


def dots(r, pc):
    """Names and fields made of separators, the usual way to make a parser take quadratic time."""
    text = "." * 60000
    while True:
        yield {"event_type": "http", "src_ip": pc, "dest_ip": outside(r), "dest_port": 80, "proto": "TCP",
               "dns_query": text, "http": {"hostname": text, "url": "/" + "%2e" * 20000, "status": 404,
                                           "http_user_agent": "(" * 60000}, "tls": {"sni": text, "subject": "=," * 30000}}


def alerts(r, pc):
    while True:
        yield {**flow(outside(r), pc, 443), "event_type": "alert",
               "alert": {"severity": 1, "signature_id": r.randrange(10**6), "signature": "x" * 4000, "category": "y" * 4000}}


def odd_types(r, pc):
    values = [None, [], {}, "", -1, 10**400, 1e308, float("nan"), True, "\0" * 100, "\ud800", [[]] * 50, {"a": {"b": {}}}]
    keys = ("src_ip", "dest_ip", "dest_port", "proto", "flow", "dns", "tls", "http", "alert", "event_type", "app_proto",
            "vlan_zone", "in_iface", "ndpi_risk_score", "dpi", "av")
    while True:
        ev = flow(pc, outside(r), 443)
        for key in r.sample(keys, 3):
            ev[key] = r.choice(values)
        yield ev


def clock_jumps(r, pc):
    while True:
        yield {**flow(pc, outside(r), 443), "jump": r.choice((-1e6, -7200, 0, 0, 0, 3600, 1e6))}


SCENARIOS = {fn.__name__: fn for fn in (
    made_up_sources, made_up_sources_v6, answered_everywhere, port_scan, outside_flood, one_connection, long_names, dots,
    alerts, odd_types, clock_jumps)}


def run(job):
    name, events, devices = job
    sim = YearSim(SEED, devices)
    NOW[0] = sim.t
    with tempfile.TemporaryDirectory() as tmp:
        engine = Engine(Path(tmp), 512)
        for _ in range(2):
            for end, _, ev, _ in logged(sim.day()):
                NOW[0] = max(NOW[0], end)
                ev["timestamp"] = NOW[0]
                for key in ("src_ip", "dest_ip"):
                    ev[key] = real(ev.get(key) or "")
                engine.event(ev)
        gc.collect()
        known = dict(engine.det.flow_rules.devices)
        before, times, told, r = rss_mb(), [], 0, random.Random(7)
        stored = count_findings(engine.db)
        pc = next(ip for ip in (real(h["ip"]) for h in sim.hosts) if ip.startswith("10.20.10."))
        source = SCENARIOS[name](r, pc)
        for _ in range(events):
            ev = next(source)
            NOW[0] += 0.002
            ev["timestamp"] = NOW[0] + ev.pop("jump", 0.0)
            began = time.thread_time()
            found = engine.event(ev)
            times.append(time.thread_time() - began)
            told += sum(v.news in ("incident", "escalation") for _, v in found)
        times.sort()
        rules = engine.det.flow_rules
        return {"scenario": name, "mean_us": round(sum(times) / events * 1e6), "p99_us": round(times[events * 99 // 100] * 1e6),
                "slowest_ms": round(times[-1] * 1e3, 1), "added_mb": round(rss_mb() - before), "notices": told,
                "stored": count_findings(engine.db) - stored,
                "devices_forgotten": len(known.keys() - rules.devices.keys()), "learned_devices": len(rules.devices)}


def main():
    events = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    devices = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    names = sys.argv[3:] or list(SCENARIOS)
    with mp.Pool(min(3, len(names))) as pool:
        for result in pool.imap_unordered(run, [(n, events, devices) for n in names], chunksize=1):
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
