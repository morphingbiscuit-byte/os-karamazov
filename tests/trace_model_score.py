#!/usr/bin/env python3
"""Record what the device model thinks of one device, for a figure in the README.

    python3 tests/trace_model_score.py > docs/figures/model-score.json

A simulated home network of 20 devices runs for 72 h without an attack. Then a device looks for file shares (port 445)
on its neighbours for 6 h; another attack of flow_sim.py can be named as an argument. The output has one entry for each finished 10-minute window of that device from hour 60:
the hour, its score and the cut-off at that time. "peak" explains the highest score: the two kinds of behaviour it
is made of, each with the usual value, the value in that window and the evidence. The simulator is deterministic, so the same seed gives the same file.
"""
import json
import math
import sys

import bench_adaptive as bench
from adaptive_model import FEATURES, PRIOR_WINDOWS, VAR_FLOOR, AdaptiveModel
from flow_sim import FlowSim

SEED, QUIET_HOURS, ATTACK_HOURS, SHOW_FROM = 901, 72, 6, 60
ROWS: list[tuple[str, float, float, float, list]] = []


class Traced(AdaptiveModel):
    def _judge(self, scale, host, b, final, alerts):
        n, cutoff = len(scale.scores), scale.cutoff
        parts = self._parts(scale, b)
        super()._judge(scale, host, b, final, alerts)
        if scale is self.scales[0] and len(scale.scores) == n + 1:
            ROWS.append((host.ip, self.t / 3600, scale.scores[-1], cutoff, parts))

    def _parts(self, scale, b):
        """The two strongest kinds as _judge() finds them: name, usual value, value now (both as plain counts), evidence."""
        r, net, best = b.n / (b.n + PRIOR_WINDOWS), scale.base, {}
        for i, x in enumerate(self._summary(b.w)):
            usual = r * b.m[i] + (1 - r) * net.m[i]
            spread = r * b.v[i] + (1 - r) * (net.v[i] + (net.m[i] - usual) ** 2)
            z = (x - usual) / math.sqrt(spread + VAR_FLOOR)
            evidence, (name, family) = scale.tails[i].evidence(z) if z > 0 else 0.0, FEATURES[i]
            if evidence > best.get(family, (0.0,))[0]:
                best[family] = (evidence, name, usual, x)
        return [{"name": name, "usual": round(2 ** usual - 1, 1), "now": round(2 ** x - 1, 1), "evidence": round(e, 3)}
                for e, name, usual, x in sorted(best.values(), reverse=True)[:2]]


def main() -> None:
    attack = sys.argv[1] if len(sys.argv) > 1 else "host_sweep"
    sim, attackers = FlowSim(seed=SEED), []

    def watch(stream):
        for ev, label in stream:
            if label != "benign" and ev["src_ip"] not in attackers:
                attackers.append(ev["src_ip"])
            yield ev, label

    model = Traced(is_local=lambda ip: ip.startswith("192.0.2."), clock=lambda: bench.NOW[0], wall=lambda: bench.NOW[0])
    for stream in (sim.benign(QUIET_HOURS), watch(sim.mix(ATTACK_HOURS, [attack])), sim.benign(6)):
        bench.feed(model, stream)
    shown = [row[1:] for row in ROWS if row[0] == attackers[0] and row[1] >= SHOW_FROM]
    rows = [[round(t, 2), round(score, 2), round(cutoff, 2)] for t, score, cutoff, _ in shown]
    _, score, cutoff, parts = max(shown, key=lambda row: row[1])
    peak = {"score": round(score, 3), "cutoff": round(cutoff, 3), "parts": parts}
    json.dump({"seed": SEED, "attack_from_hour": QUIET_HOURS, "attack_hours": ATTACK_HOURS, "peak": peak, "windows": rows}, sys.stdout, separators=(",", ":"))
    print()


if __name__ == "__main__":
    main()
