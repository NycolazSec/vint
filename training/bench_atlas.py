"""How long Vint Atlas takes to check, compute and explain a network, by size.

    .venv/bin/python training/bench_atlas.py [--out runs/atlas/moteur.json]

Random connected networks (a tree plus as many extra links again) with OSPF costs; each size is
drawn five times with other seeds. The time is that of atlas.evaluate(): validation, best path,
alternatives, failures, single points of failure, sentences. No model is loaded."""
import argparse
import json
import os
import random
import resource
import statistics
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vint import atlas  # noqa: E402

SIZES = (5, 10, 50, 100, 500, 1000)


def network(n, seed, extra=1.0):
    rng = random.Random(seed)
    names = [f"R{i + 1}" for i in range(n)]
    pairs = {(i, rng.randrange(i)) for i in range(1, n)}
    room = n * (n - 1) // 2
    while len(pairs) < min(room, int((n - 1) * (1 + extra))):
        a, b = rng.randrange(n), rng.randrange(n)
        if a > b:
            pairs.add((a, b))
    links = [{"source": names[a], "target": names[b], "cost": rng.randint(1, 100), "status": "down" if rng.random() < .05 else "up"} for a, b in sorted(pairs)]
    return {"schema": 1, "protocol": "OSPF", "nodes": [{"id": x, "type": "router"} for x in names], "links": links, "path": {"source": names[0], "target": names[-1]}}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out")
    a = p.parse_args()
    rows = []
    for n in SIZES:
        times, size, links = [], 0, 0
        for seed in range(5):
            d = network(n, seed)
            links = len(d["links"])
            for _ in range(3):
                t = time.perf_counter()
                r = atlas.evaluate(d, "fr")
                times.append((time.perf_counter() - t) * 1000)
                assert r["ok"], r
            size = len(json.dumps(r))
        tracemalloc.start()
        atlas.evaluate(network(n, 0), "fr")
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        rows.append({"nodes": n, "links": links, "median_ms": round(statistics.median(times), 2), "max_ms": round(max(times), 2), "peak_kb": round(peak / 1024), "answer_kb": round(size / 1024, 1)})
        print(rows[-1], flush=True)
    dense = network(1000, 1, extra=4.0)
    t = time.perf_counter()
    r = atlas.evaluate(dense, "fr")
    rows.append({"nodes": 1000, "links": len(dense["links"]), "one_run_ms": round((time.perf_counter() - t) * 1000, 1), "ok": r["ok"]})
    print(rows[-1])
    print("process, peak MB:", round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2 ** 20, 1))
    if a.out:
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        json.dump(rows, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
