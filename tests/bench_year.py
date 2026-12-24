#!/usr/bin/env python3
"""Run thirteen simulated months through the engine: python3 tests/bench_year.py SEED [DEVICES] [DAYS]

One long stream in time order: rules, device model, incidents and the findings database, with a restart from the saved
files at the start of each month. Nothing is repeated from a fork, so what is learned, forgotten and
stored adds up as it does on a firewall. Progress goes to stderr, one JSON line with the result to stdout.
The traffic is simulated: the numbers compare versions and show trends, they do not predict a real network.
"""
import collections
import json
import os
from pathlib import Path
import resource
import sys
import tempfile
import time

from bench_adaptive import NOW, logged  # first: it sets the import path
from bench_office import ZONES, real
from adaptive_model import AdaptiveModel
from detectors import HeuristicDetectors
from engine import TelemetryDB, _atomic_write_text
from findings_db import count_findings
from flow_sim import GATEWAY
from incidents import REPEAT_SEC, Incidents
from year_sim import DAYS, OWN_SCANS, YearSim


def rss_mb():
    with open("/proc/self/statm", encoding="ascii") as fh:
        return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6


class Engine:
    """What the daemon builds, without sockets, threads and bans."""

    def __init__(self, folder, limit):
        self.folder, self.limit = folder, limit
        self.db = TelemetryDB(folder / "findings.db")
        self.start()

    def start(self):
        self.model = AdaptiveModel(self.folder / "adaptive.json", is_local=lambda ip: bool(ZONES.zone_for_ip(ip)),
                                   clock=lambda: NOW[0], wall=lambda: NOW[0], max_hosts=self.limit, max_known=256)
        self.det = HeuristicDetectors(zone_map=ZONES, configured_dns_ips={real(GATEWAY)}, adaptive=self.model,
                                      max_rule_devices=self.limit, flow_rules_state=self.folder / "flow-rules.json")
        self.inc = Incidents(lambda ip: ip == real(GATEWAY), self.det.flow_rules.known_destination)
        self.inc.restore((f, row, count, incident, False, self.outside(f), f.dst_ip)
                         for f, row, count, incident, *_ in self.db.recent_findings(NOW[0] - REPEAT_SEC))

    def outside(self, f):
        return bool(f.src_ip) and not self.det.is_inside(f.src_ip)

    def restart(self):
        self.model.save()
        self.det.flow_rules.save(_atomic_write_text)
        self.db.enforce_size_cap()
        sizes = {p.name: round(p.stat().st_size / 1e6, 2) for p in sorted(self.folder.iterdir())}
        self.start()
        return sizes

    def event(self, ev):
        """(finding, verdict) of everything worth recording."""
        out = []
        for f in self.det.process_event(ev):
            v = self.inc.judge(f, outside=self.outside(f))
            if v.news != "repeat":
                self.inc.stored(f, self.db.insert_finding(f, incident=v.incident))
                out.append((f, v))
            elif v.write and v.row:
                self.db.update_repeat(v.row, v.count, f.ts)
        return out


def main():
    seed, hosts = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 200
    days = int(sys.argv[3]) if len(sys.argv) > 3 else DAYS
    sim = YearSim(seed, hosts)
    NOW[0] = sim.t
    clock = time.thread_time
    months, causes, what, attacks, slowest = [], collections.Counter(), collections.Counter(), {}, 0.0
    blocks, busiest = 0, collections.Counter()
    with tempfile.TemporaryDirectory() as tmp:
        engine, month, suspects = Engine(Path(tmp), 512), None, {}
        for n in range(days):
            date = sim.date
            if month is None or date.month != month["month"]:
                sizes = engine.restart() if month else {}
                month = dict(month=date.month, name=f"{date:%Y-%m}", events=0, notices=0, scans=0, attack_notices=0, cpu=0.0, rss_mb=0, files_mb=sizes)
                months.append(month)
            first_of_attack = None
            for end, _, ev, label in logged(sim.day()):
                NOW[0] = max(NOW[0], end)
                ev["timestamp"] = NOW[0]
                for key in ("src_ip", "dest_ip"):
                    ev[key] = real(ev.get(key) or "")
                if label != "benign":
                    suspects[ev["src_ip"]] = label, NOW[0]
                    if label not in OWN_SCANS and first_of_attack is None:
                        first_of_attack = NOW[0]
                        attacks[f"{date} {label}"] = None
                began = clock()
                found = engine.event(ev)
                took = clock() - began
                month["cpu"] += took
                month["events"] += 1
                slowest = max(slowest, took)
                for f, v in found:
                    who, since = suspects.get(f.src_ip, ("benign", 0.0))
                    if NOW[0] - since > 86400:
                        who = "benign"
                    told = v.news in ("incident", "escalation")
                    blocks += who == "benign" and not v.hold and f.score >= 70
                    if not told:
                        continue
                    if who == "benign":
                        month["notices"] += 1
                        busiest[str(date)] += 1
                        what[f.evidence.get("behaviour") or f.detector] += 1
                        causes[" + ".join(sorted(sim.tags[date])) or "ordinary day"] += 1
                        if os.environ.get("SHOW"):
                            print(date, f"{NOW[0] % 86400 / 3600:5.1f}", sorted(sim.tags[date]), v.news, f.src_ip, f"{f.dst_ip}:{f.dst_port}", f.summary, file=sys.stderr)
                    elif who in OWN_SCANS:
                        month["scans"] += 1
                    else:
                        month["attack_notices"] += 1
                        name = next(reversed(attacks))
                        if attacks[name] is None:
                            attacks[name] = round((NOW[0] - (first_of_attack or NOW[0])) / 60, 1)
            month["rss_mb"] = max(month["rss_mb"], round(rss_mb()))
            month["us_per_event"] = round(month["cpu"] / month["events"] * 1e6)
            if (n + 1) % 7 == 0:
                print(json.dumps({"day": n + 1, **month}), file=sys.stderr, flush=True)
        sizes = engine.restart()
        findings = count_findings(engine.db)
        engine.db.close()
    ordinary = collections.Counter(" + ".join(sorted(t)) or "ordinary day" for t in sim.tags.values())
    false, true = sum(m["notices"] for m in months), sum(m["attack_notices"] for m in months)
    settled = [m for m in months[1:]]
    print(json.dumps({
        "seed": seed, "devices": len(sim.hosts), "days": days, "events": sum(m["events"] for m in months),
        "attacks_reported": f"{sum(v is not None for v in attacks.values())}/{len(attacks)}",
        "minutes_to_first_notice": attacks,
        "false_notices": false, "false_notices_per_day_after_first_month": round(sum(m["notices"] for m in settled) / max(1, days - 31), 2),
        "days_without_false_notice": sum(not busiest[str(d)] for d in sim.tags), "busiest_days": busiest.most_common(6),
        "share_of_notices_about_attacks": round(true / max(1, true + false), 3),
        "notices_by_kind_of_day": {k: [v, ordinary[k]] for k, v in causes.most_common(20)}, "what": dict(what.most_common()),
        "could_block_ordinary_traffic": blocks, "findings_stored": findings, "ignored_devices": engine.det.flow_rules.ignored_devices,
        "us_per_event": round(sum(m["cpu"] for m in months) / sum(m["events"] for m in months) * 1e6), "slowest_event_ms": round(slowest * 1000, 1),
        "peak_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, "files_mb": sizes, "months": months,
    }))


if __name__ == "__main__":
    main()
