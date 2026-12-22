#!/usr/bin/env python3
"""Measure the whole engine on a simulated company network: python3 tests/bench_office.py SEED [DEVICES]

Learns two working days of office_sim.py traffic (about 200 devices in six zones), then runs every attack, two more working
days and every ordinary change separately from that state. Prints one JSON line. The traffic is simulated, so
the numbers compare versions; they do not predict anything about a real network. Needs fork (Linux).
"""
import collections
import itertools
import json
import multiprocessing as mp
import os
import resource
import sys
import time

from bench_adaptive import NOW, logged  # first: it sets the import path
from adaptive_model import AdaptiveModel
from detectors import HeuristicDetectors
from flow_sim import DRIFTS, GATEWAY
from incidents import Incidents
from office_sim import ATTACKS, PREFIX, ZONES as NETS, OfficeSim
from zones import ZoneMap

ZONES = ZoneMap.from_config({"zones": [{"name": name, "mode": "enforce", "networks": [f"10.20.{n}.0/24"]} for name, n in NETS.items()]})
SHOW = os.environ.get("SHOW")  # print each notice about ordinary traffic
PHASE = ["learning"]


def real(ip):
    """Documentation addresses are not taken for a local network, so they are replaced. Nothing is sent to them."""
    if ip.startswith(PREFIX):
        zone, _, host = ip[len(PREFIX):].partition("::")
        return f"10.20.{zone}.{host}"
    for old, new in (("192.0.2.", "10.20.10."), ("198.51.100.", "45.10.10."), ("203.0.113.", "91.20.20."), ("2001:db8:", "2600:db8:")):
        if ip.startswith(old):
            return new + ip[len(old):]
    return ip


def feed(stream):
    found, start, n, guilty = [], NOW[0], 0, set()
    for end, _, ev, label in logged(stream):
        NOW[0] = max(NOW[0], end)
        n += 1
        ev["timestamp"] = NOW[0]
        for key in ("src_ip", "dest_ip"):
            ev[key] = real(ev.get(key) or "")
        if label != "benign":
            guilty.add(ev["src_ip"])
        for f in DET.process_event(ev):
            label = "attack" if f.src_ip in guilty else "benign"  # whom it names counts, not what set it off
            v = INC.judge(f, outside=not ZONES.zone_for_ip(f.src_ip))
            if v.news != "repeat":
                told = v.news in ("incident", "escalation")
                found.append((NOW[0] - start, label, told, not v.hold and f.score >= 70, f.evidence.get("behaviour") or f.detector))
                if SHOW and (told or SHOW == "all") and label == "benign":
                    print(f"{PHASE[0]:12} {(NOW[0] - start) / 3600:6.1f} h {v.news:10} {f.src_ip:15} {f.dst_ip}:{f.dst_port} {f.summary}", file=sys.stderr, flush=True)
    return found, n


def job(task):
    kind, name = task
    PHASE[0] = name or "ordinary"
    if kind == "attack":
        return task, feed(itertools.chain(SIM.mix(6, [name]), SIM.benign(2)))[0]
    if name:
        SIM.drift(name)
    return task, feed(SIM.benign(48 if not name else 24))[0]


if __name__ == "__main__":
    seed = int(sys.argv[1])
    # Monday 6 o'clock, so that the learning days are working days.
    SIM = OfficeSim(seed=seed, hosts=int(sys.argv[2]) if len(sys.argv) > 2 else 200, start_ts=1_750_032_000.0 + 6 * 3600)
    NOW[0] = SIM.t
    MODEL = AdaptiveModel(is_local=lambda ip: bool(ZONES.zone_for_ip(ip)), clock=lambda: NOW[0], wall=lambda: NOW[0], max_hosts=512)
    DET = HeuristicDetectors(zone_map=ZONES, configured_dns_ips={real(GATEWAY)}, adaptive=MODEL,
                             max_rule_devices=512)  # as in the OPNsense package
    INC = Incidents(lambda ip: ip == real(GATEWAY), DET.flow_rules.known_destination)
    cpu = time.process_time()
    learned, events = feed(SIM.benign(50))
    cpu = (time.process_time() - cpu) / events
    tasks = [("attack", a) for a in ATTACKS] + [("change", d) for d in ("", *DRIFTS)]
    if len(sys.argv) > 3:  # only these, "" being the two ordinary days
        tasks = [t for t in tasks if t[1] in sys.argv[3].split(",")]
    with mp.get_context("fork").Pool(maxtasksperchild=1) as pool:
        results = pool.map(job, tasks, chunksize=1)
    reported = {name: any(told and label != "benign" for _, label, told, _, _ in found)
                for (kind, name), found in results if kind == "attack"}
    print(json.dumps({
        "seed": seed, "devices": len(SIM.hosts), "events_per_day": round(events / 50 * 24),
        "attacks_reported": f"{sum(reported.values())}/{len(reported)}", "missed": [n for n, ok in reported.items() if not ok],
        "notices_first_day": sum(told for t, _, told, _, _ in learned if t < 86400),
        "notices_later_learning": sum(told for t, _, told, _, _ in learned if t >= 86400),
        "notices": {name or "two ordinary days": sum(told for _, _, told, _, _ in found) for (kind, name), found in results if kind == "change"},
        "what": dict(collections.Counter(b for (kind, name), found in results if kind == "change" and not name
                                         for _, _, told, _, b in found if told)),
        "could_block_ordinary_traffic": sum(block for found in [learned, *(f for _, f in results)]
                                            for _, label, _, block, _ in found if label == "benign"),
        "ignored_devices": DET.flow_rules.ignored_devices,
        "cpu_us_per_event": round(cpu * 1e6), "peak_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024,
    }))
