#!/usr/bin/env python3
"""Record what the device model thinks of one device, for a figure in the README.

    python3 tests/trace_model_score.py > docs/figures/model-score.json

A simulated home network of 20 devices runs for 72 h without an attack. Then a device tries remote administration
on its neighbours for 6 h; another attack of flow_sim.py can be named as an argument. The output has one entry for each finished 10-minute window of that device from hour 60:
the hour, its score and the cut-off at that time. The simulator is deterministic, so the same seed gives the same file.
"""
import json
import sys

import bench_adaptive as bench
from adaptive_model import AdaptiveModel
from flow_sim import FlowSim

SEED, QUIET_HOURS, SHOW_FROM = 901, 72, 60
ROWS: list[tuple[str, float, float, float]] = []


class Traced(AdaptiveModel):
    def _judge(self, scale, host, b, final, alerts):
        n, cutoff = len(scale.scores), scale.cutoff
        super()._judge(scale, host, b, final, alerts)
        if scale is self.scales[0] and len(scale.scores) == n + 1:
            ROWS.append((host.ip, self.t / 3600, scale.scores[-1], cutoff))


def main() -> None:
    attack = sys.argv[1] if len(sys.argv) > 1 else "host_sweep"
    sim, attackers = FlowSim(seed=SEED), []

    def watch(stream):
        for ev, label in stream:
            if label != "benign" and ev["src_ip"] not in attackers:
                attackers.append(ev["src_ip"])
            yield ev, label

    model = Traced(is_local=lambda ip: ip.startswith("192.0.2."), clock=lambda: bench.NOW[0], wall=lambda: bench.NOW[0])
    for stream in (sim.benign(QUIET_HOURS), watch(sim.mix(6, [attack])), sim.benign(6)):
        bench.feed(model, stream)
    rows = [[round(t, 2), round(score, 2), round(cutoff, 2)] for ip, t, score, cutoff in ROWS
            if ip == attackers[0] and t >= SHOW_FROM]
    json.dump({"seed": SEED, "attack_from_hour": QUIET_HOURS, "windows": rows}, sys.stdout, separators=(",", ":"))
    print()


if __name__ == "__main__":
    main()
