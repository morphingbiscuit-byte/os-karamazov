#!/usr/bin/env python3
"""Measure the adaptive model on synthetic traffic: python3 tests/bench_adaptive.py SEED [HOSTS]

Learns 72 h of ordinary traffic, then runs every attack, two poisoning ramps and every ordinary change
separately from that state. Prints one JSON line. The traffic is simulated (flow_sim.py), so the numbers
compare versions of the model; they do not predict detection on a real network. Needs fork (Linux).
"""
import heapq
import itertools
import os
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
for d in ("karamazov-ml", "karamazov-heuristics", "karamazov-avd"):
    sys.path.insert(0, str(ROOT / "daemon" / d))
sys.path.insert(0, str(ROOT / "tests"))

from adaptive_model import AdaptiveModel  # noqa: E402
from detectors import HeuristicDetectors  # noqa: E402
from flow_sim import ATTACKS, DRIFTS, FlowSim  # noqa: E402
from zones import ZoneMap  # noqa: E402

ZONES = ZoneMap.from_config({"zones": [{"name": "LAN", "mode": "monitor", "networks": ["192.0.2.0/24"]}]})
OPEN = []
COUNTER = itertools.count()
NOW = [1_750_000_000.0]  # where FlowSim starts


def _late(ev, seed=[0]):
    """Seconds between the end of a connection and its record, as Suricata 7.0.3 writes them with its default time limits
    (measured with real connections). It waits for more packets first, and less long after a TCP connection was closed."""
    seed[0] = (seed[0] * 1103515245 + 12345) & 0x7FFFFFFF
    replies, more = ev["flow"].get("pkts_toclient"), 5 * seed[0] / 0x7FFFFFFF
    return more + (30 if not replies else 12 if ev["proto"] == "TCP" else 300)


def logged(stream):
    """Flow records are written after the connection ends, so hand them over in that order.

    RECORDS=suricata in the environment: with the delays of Suricata. Otherwise at the moment the connection ends.
    Connections still open when a stream ends stay in OPEN and finish during the next one.
    """
    late = os.environ.get("RECORDS") == "suricata"
    for ev, label in stream:
        start = ev["timestamp"]
        while OPEN and OPEN[0][0] <= start:
            yield heapq.heappop(OPEN)
        end = start + ev.get("flow", {}).get("age", 0)
        if late and ev["event_type"] == "flow":
            end, ev = end + _late(ev), {**ev, "flow": {**ev["flow"], "start": float(start)}}
        heapq.heappush(OPEN, (end, next(COUNTER), ev, label))


def feed(model, stream):
    """Delay from the first attack event to the first alert on a device involved, and other alerts."""
    hit = first = None
    false = n = 0
    involved = set()
    for end, _, ev, label in logged(stream):
        NOW[0] = max(NOW[0], end)
        n += 1
        ev["timestamp"] = NOW[0]
        if label not in ("benign", "poison_ramp") and first is None:
            first = NOW[0]
        if label != "benign":
            involved.add(ev["src_ip"])
        for alert in model.observe(EXTRACT(ev)):
            if alert["src_ip"] not in involved:
                false += 1
            elif hit is None:
                hit = NOW[0] - first if first else -1.0
    return hit, false, n


EXTRACT = HeuristicDetectors(zone_map=ZONES)._extract_fields


def job(task):
    kind, name = task
    if kind == "attack":
        return task, feed(MODEL, itertools.chain(SIM.mix(6, [name]), SIM.benign(2)))[:2]
    if kind == "poison":
        return task, feed(MODEL, SIM.poison(24, name))[:2]
    if name:
        SIM.drift(name)
    return task, (feed(MODEL, SIM.benign(24))[1], feed(MODEL, SIM.benign(24))[1])


if __name__ == "__main__":
    seed = int(sys.argv[1])
    size = {"max_hosts": int(sys.argv[2]), "max_known": 256} if len(sys.argv) > 2 else {}
    SIM = FlowSim(seed=seed)
    MODEL = AdaptiveModel(is_local=lambda ip: bool(ZONES.zone_for_ip(ip)), clock=lambda: NOW[0], wall=lambda: NOW[0], **size)
    began = time.perf_counter()
    events = feed(MODEL, SIM.benign(72))[2]
    cost = (time.perf_counter() - began) / events * 1e6
    tasks = ([("attack", a) for a in ATTACKS] + [("poison", a) for a in ("exfil_slow", "beacon_odd_port")]
             + [("drift", d) for d in ("", *DRIFTS)])
    with mp.get_context("fork").Pool(1, maxtasksperchild=1) as pool:
        results = pool.map(job, tasks, chunksize=1)
    print(json.dumps({"cfg": "", "seed": seed, "us": round(cost), "th": [round(s.cutoff, 2) for s in MODEL.scales],
                      "status": MODEL.status(), "r": results}))
