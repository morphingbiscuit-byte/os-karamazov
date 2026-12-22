#!/usr/bin/env python3
"""Run a large number of different cases: python3 tests/sparring/run.py KIND FIRST COUNT [WORKERS] [packets program]

KIND is packets, records, files or botnet. Prints one JSON line with every result counted. Everything is simulated and
offline. The numbers compare versions; they do not predict how many real attacks would be seen.
"""
import collections
import importlib
import json
import multiprocessing as mp
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def work(task):
    kind, span = task
    count, seen = importlib.import_module(kind).job(span)
    return list(count.items()), b"".join(seen)


def packets(first, count, workers, program):
    each = count // workers
    with tempfile.TemporaryDirectory() as tmp:
        runs = [subprocess.Popen([program, str(first + i * each), str(each), "-", f"{tmp}/{i}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for i in range(workers)]
        parts = [(json.loads(r.communicate()[0]), r.returncode) for r in runs]
        digests = np.concatenate([np.fromfile(f"{tmp}/{i}", dtype=np.uint64) for i in range(workers)])
    total = {"cases": sum(p["cases"] for p, _ in parts), "distinct": int(len(np.unique(digests))), "wrong": sum(p["wrong"] for p, _ in parts)}
    total["kinds"] = {k: {f: sum(p["kinds"][k][f] for p, _ in parts) for f in ("cases", "frames", "wrong")} for k in parts[0][0]["kinds"]}
    total["hidden"] = {k: [sum(p["hidden"][k][i] for p, _ in parts) for i in (0, 1)] for k in parts[0][0]["hidden"]}
    return total


def main():
    kind, first, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    workers, began = int(sys.argv[4]) if len(sys.argv) > 4 else 4, time.time()
    if kind == "packets":
        out = packets(first, count, workers, sys.argv[5])
    else:
        if kind == "botnet":
            importlib.import_module(kind).load([1, 2, 3])  # before the fork, so that every worker has it
        step, total, digests = 2000, collections.Counter(), []
        with mp.get_context("fork").Pool(workers) as pool:
            for items, seen in pool.imap_unordered(work, [(kind, (n, min(n + step, first + count))) for n in range(first, first + count, step)]):
                total.update(dict(items))
                digests.append(np.frombuffer(seen, dtype=np.uint64))
        out = {"cases": count, "distinct": int(len(np.unique(np.concatenate(digests)))),
               "results": sorted([*k, n] for k, n in ((tuple(map(str, k)), n) for k, n in total.items()))}
    print(json.dumps({"kind": kind, "first": first, "seconds": round(time.time() - began), **out}))


if __name__ == "__main__":
    main()
