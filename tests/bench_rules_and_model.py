#!/usr/bin/env python3
"""Measure the whole engine, rules and model together: python3 tests/bench_rules_and_model.py SEED

Learns 48 h of ordinary traffic, then runs every attack and every ordinary change separately from that
state. Prints one JSON line: attacks reported, notices per day (new incidents and new kinds of behaviour
in one), findings that could block, and CPU time per event. The traffic is simulated (flow_sim.py), so the
numbers compare versions; they do not predict anything about a real network. Needs fork (Linux).
"""
import itertools
import json
import multiprocessing as mp
import sys
import time

from bench_adaptive import NOW, logged  # first: it sets the import path
from adaptive_model import AdaptiveModel
from detectors import HeuristicDetectors
from flow_sim import ATTACKS, DRIFTS, GATEWAY, FlowSim
from incidents import Incidents
from zones import ZoneMap

ZONES = ZoneMap.from_config({"zones": [{"name": "LAN", "mode": "enforce", "networks": ["192.168.7.0/24"]}]})
# The rules rightly do not take documentation addresses for a local network, so the simulator's are
# replaced here. Nothing is ever sent to them.
REAL = (("192.0.2.", "192.168.7."), ("198.51.100.", "45.10.10."), ("203.0.113.", "91.20.20."),
        ("2001:db8:", "2600:db8:"))


def real(ip):
    return next((new + ip[len(old):] for old, new in REAL if ip.startswith(old)), ip)


def feed(stream):
    found, start, n = [], NOW[0], 0
    for end, _, ev, label in logged(stream):
        NOW[0] = max(NOW[0], end)
        n += 1
        ev["timestamp"] = NOW[0]
        for key in ("src_ip", "dest_ip"):
            ev[key] = real(ev.get(key) or "")
        for f in DET.process_event(ev):
            v = INC.judge(f, outside=not ZONES.zone_for_ip(f.src_ip))
            if v.news != "repeat":
                found.append((NOW[0] - start, label, v.news in ("incident", "escalation"), not v.hold and f.score >= 70))
    return found, n


def job(task):
    kind, name = task
    if kind == "attack":
        return task, feed(itertools.chain(SIM.mix(6, [name]), SIM.benign(2)))[0]
    if name:
        SIM.drift(name)
    return task, feed(SIM.benign(24))[0]


if __name__ == "__main__":
    seed = int(sys.argv[1])
    SIM = FlowSim(seed=seed)
    MODEL = AdaptiveModel(is_local=lambda ip: bool(ZONES.zone_for_ip(ip)), clock=lambda: NOW[0], wall=lambda: NOW[0])
    DET = HeuristicDetectors(zone_map=ZONES, configured_dns_ips={real(GATEWAY)}, adaptive=MODEL)
    INC = Incidents(lambda ip: ip == real(GATEWAY), DET.flow_rules.known_destination)
    cpu = time.process_time()
    learned, events = feed(SIM.benign(48))
    cpu = (time.process_time() - cpu) / events
    tasks = [("attack", a) for a in ATTACKS] + [("change", d) for d in ("", *DRIFTS)]
    with mp.get_context("fork").Pool(maxtasksperchild=1) as pool:
        results = pool.map(job, tasks, chunksize=1)
    reported = {name: any(told and label != "benign" for _, label, told, _ in found)
                for (kind, name), found in results if kind == "attack"}
    print(json.dumps({
        "seed": seed, "attacks_reported": f"{sum(reported.values())}/{len(reported)}",
        "missed": [name for name, ok in reported.items() if not ok],
        "notices_first_day": sum(told for t, _, told, _ in learned if t < 86400),
        "notices_per_day": {name or "ordinary": sum(told for _, _, told, _ in found)
                            for (kind, name), found in results if kind == "change"},
        "could_block_ordinary_traffic": sum(
            block for found in [learned, *(f for _, f in results)] for _, label, _, block in found if label == "benign"),
        "cpu_us_per_event": round(cpu * 1e6),
    }))
