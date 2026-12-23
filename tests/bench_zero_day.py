#!/usr/bin/env python3
"""Measure what is noticed of attacks nobody has a signature for: python3 tests/bench_zero_day.py [options]

For every simulated network: learn four days of ordinary traffic, then run each case of zero_day_sim.py
separately from that state, mixed with what its device ordinarily does. No case carries a listed address, a
signature or an antivirus verdict. A case counts as noticed when one of its own records makes the engine
send a notice (a new incident, or a new kind of behaviour in one). "before" leaves out the findings of
stealth_rules.py; both are judged in the same run, on the same events.

The traffic is simulated. The numbers compare versions and show blind spots; they do not predict a
detection rate on a real network. Needs fork (Linux).
"""
import argparse
import collections
import gc
import heapq
import json
import math
import multiprocessing as mp
import sys
import time

from bench_adaptive import NOW, logged  # first: it sets the import path
from adaptive_model import AdaptiveModel
from bench_rules_and_model import ZONES, real
from detectors import HeuristicDetectors
from flow_sim import GATEWAY, FlowSim
from incidents import Incidents
import quiet_sim
import zero_day_sim
from zero_day_sim import Case

LEARN_HOURS = 96
FLOWS_PER_HOUR = 600


def feed(stream):
    """The notices as (seconds since the start, label, before, now, behaviour, could block)."""
    start, found = NOW[0], []
    for end, _, ev, label in logged(stream):
        NOW[0] = max(NOW[0], end)
        ev = {**ev, "timestamp": NOW[0], "src_ip": real(ev.get("src_ip") or ""), "dest_ip": real(ev.get("dest_ip") or "")}
        for f in DET.process_event(ev):
            outside = not ZONES.zone_for_ip(f.src_ip)
            new = f.evidence.get("watched") == "days"
            now = INC.judge(f, outside=outside)
            before = None if new else OLD.judge(f, outside=outside)
            told = [v is not None and v.news in ("incident", "escalation") for v in (before, now)]
            blocks = not now.hold and f.score >= 70
            if any(told) or blocks:
                found.append((NOW[0] - start, label, *told, f.evidence.get("behaviour") or f.detector, blocks))
    return found


def job(task):
    family, number = task
    case = Case(SIM, family, number)
    own = case.events()
    ordinary = ORDINARY.get(case.src, [])
    stream = heapq.merge(((e, "benign") for e in ordinary if e["timestamp"] < case.end), ((e, "case") for e in own),
                         key=lambda x: x[0]["timestamp"])
    found = feed(stream)
    mine = [x for x in found if x[1] == "case"]
    first = [next((x for x in mine if x[i]), None) for i in (2, 3)]
    begun = own[0]["timestamp"] - SIM.t if own else 0.0
    return {
        "family": family, "number": number, "role": case.host["role"], "events": len(own),
        "id": json.dumps([SIM.seed, case.src, case.sizes, case.start, case.params], sort_keys=True),
        "before": bool(first[0]), "now": bool(first[1]), "blocks": any(x[5] for x in mine),
        "delay_h": round((first[1][0] - begun) / 3600, 2) if first[1] else None,
        "by": first[1][4] if first[1] else "",
        "params": {k: round(v, 3) if isinstance(v, float) else v for k, v in case.params.items()},
    }


def quiet(ip):
    """Notices about a device that nothing happened to, over the longest case."""
    found = feed((e, "benign") for e in ORDINARY[ip])
    return sum(x[2] for x in found), sum(x[3] for x in found), [x[4] for x in found if x[3] and not x[2]]


def compact(report):
    """One line per family; the full report is JSON."""
    for key, value in report.items():
        if key == "families":
            for name, row in value.items():
                print(f"  {name:24}", *(f"{x!s:>6}" for x in row[:4]), row[4])
        else:
            print(key, value)


def interval(k, n, z=1.96):
    """Wilson's 95 % interval, in percent."""
    if not n:
        return (0.0, 0.0)
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * (mid - half), 1), round(100 * (mid + half), 1)


def main():
    global SIM, DET, INC, OLD, ORDINARY, Case
    ap = argparse.ArgumentParser()
    ap.add_argument("--networks", default="1", help="seeds, such as 1,2 or 101-110")
    ap.add_argument("--attacks", type=int, default=140, help="attack cases per network")
    ap.add_argument("--lookalikes", type=int, default=40, help="ordinary changes per network")
    ap.add_argument("--held-out", action="store_true", help="include the families that were not used for choosing limits")
    ap.add_argument("--only", default="", help="families, comma separated")
    ap.add_argument("--text", action="store_true", help="print a table instead of JSON")
    ap.add_argument("--out", help="write one JSON line per case to this file")
    ap.add_argument("--quiet", action="store_true", help="the bots of quiet_sim.py instead")
    args = ap.parse_args()
    sim = quiet_sim if args.quiet else zero_day_sim
    if args.quiet:
        Case = quiet_sim.QuietCase
    a, _, b = args.networks.partition("-")
    seeds = list(range(int(a), int(b) + 1)) if b else [int(s) for s in args.networks.split(",")]
    attacks, alike = (sim.ATTACKS, sim.LOOKALIKES) if args.held_out else (sim.TUNED, sim.TUNED_LOOKALIKES)
    if args.only:
        attacks, alike = ([f for f in args.only.split(",") if f in table] for table in (
            sim.ATTACKS | getattr(sim, "LATER_ATTACKS", {}), sim.LOOKALIKES | getattr(sim, "LATER_LOOKALIKES", {})))
    rows, ordinary, began = [], [], time.time()
    for seed in seeds:
        SIM = FlowSim(seed=seed)
        NOW[0] = SIM.t
        model = AdaptiveModel(is_local=lambda ip: bool(ZONES.zone_for_ip(ip)), clock=lambda: NOW[0], wall=lambda: NOW[0])
        DET = HeuristicDetectors(zone_map=ZONES, configured_dns_ips={real(GATEWAY)}, adaptive=model)
        INC, OLD = (Incidents(lambda ip: ip == real(GATEWAY), DET.flow_rules.known_destination) for _ in range(2))
        feed(SIM.benign(LEARN_HOURS, flows_per_hour=FLOWS_PER_HOUR))
        began_at = SIM.t
        ORDINARY = collections.defaultdict(list)
        for ev, _ in SIM.benign(sim.MAX_HOURS, flows_per_hour=FLOWS_PER_HOUR):
            ORDINARY[ev["src_ip"]].append(ev)
        SIM.t = began_at
        tasks = [(f, i) for table, count in ((attacks, args.attacks), (alike, args.lookalikes)) if table
                 for n, f in enumerate(table) for i in range(count // len(table) + (n < count % len(table)))]
        gc.collect()
        gc.freeze()
        with mp.get_context("fork").Pool(maxtasksperchild=1) as pool:
            rows += pool.map(job, tasks, chunksize=1)
            ordinary += pool.map(quiet, [h["ip"] for h in SIM.hosts], chunksize=1)
        gc.unfreeze()
        print(f"network {seed}: {len(rows)} cases, {time.time() - began:.0f} s", file=sys.stderr, flush=True)
    if args.out:
        with open(args.out, "w") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in rows)
    assert len({r["id"] for r in rows}) == len(rows), "two cases are alike"
    days = len(ordinary) * sim.MAX_HOURS / 24
    report = {"cases": len(rows), "ordinary_device_days": days,
              "ordinary_notices_per_device_day": [round(sum(x[i] for x in ordinary) / days, 4) for i in (0, 1)],
              "new_notices_on_ordinary_traffic": collections.Counter(b for x in ordinary for b in x[2]),
              "could_block": sum(r["blocks"] for r in rows)}
    for name, table in (("attacks", sim.TUNED), ("held_out_attacks", sim.HELD_OUT), ("lookalikes", sim.TUNED_LOOKALIKES),
                        ("held_out_lookalikes", sim.HELD_OUT_LOOKALIKES)):
        part = [r for r in rows if r["family"] in table]
        if part:
            k = [sum(r[w] for r in part) for w in ("before", "now")]
            report[name] = {"cases": len(part), "before": k[0], "now": k[1],
                            "percent": [round(100 * x / len(part), 1) for x in k], "interval_95": [interval(x, len(part)) for x in k]}
    report["families"] = {}
    for f in {r["family"]: 0 for r in rows}:
        part = [r for r in rows if r["family"] == f]
        delays = sorted(r["delay_h"] for r in part if r["delay_h"] is not None)
        report["families"][f] = [len(part), *(round(100 * sum(r[w] for r in part) / len(part)) for w in ("before", "now")),
                                 delays[len(delays) // 2] if delays else None,
                                 dict(collections.Counter(r["by"] for r in part if r["now"]).most_common(3))]
    compact(report) if args.text else print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
