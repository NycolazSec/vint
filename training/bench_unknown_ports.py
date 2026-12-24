"""What tcpcat really asks Vint: open ports its dictionary does not know.

    .venv/bin/python training/bench_unknown_ports.py --args "--model astral"
    .venv/bin/python training/bench_unknown_ports.py --args "--effort max" --code <other tree>

The ports are drawn at random (fixed seed) from IANA's registry, assigned and
not assigned over TCP, among those absent from tcpcat's dictionary; the
question is tcpcat's own (cmd/tcpcat/aivint.go), in French and in English.
Right: an assigned port is given one of its registered names; an unassigned
one is said to have no known service. The registry is the only reference: no
expected answer is written by hand. Test only, never train on it.
"""
import argparse
import collections
import gzip
import json
import os
import random
import re
import shlex
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASK = {"fr": "Mon scan montre {}/tcp ouvert. Que dois-je en penser ?",
       "en": "My scan shows {}/tcp open. What should I make of it?"}
NONE = re.compile(r"(?i)no known service|aucun service connu|not assigned|unassigned|n'est pas attribu|"
                  r"ni le registre|nor the iana")


def flat(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


def draw(assigned, unassigned, seed):
    data = os.path.join(ROOT, "vint", "data")
    with gzip.open(os.path.join(data, "iana_ports.json.gz"), "rt", encoding="utf-8") as f:
        tcp = {int(p): names for p, names in json.load(f)["tcp"].items()}
    with open(os.path.join(data, "dictionary.json"), encoding="utf-8") as f:
        known = {p for e in json.load(f) for p in (e["Ports"] or [])}
    rng = random.Random(seed)
    a = rng.sample(sorted(p for p in tcp if p not in known), assigned)
    u = rng.sample([p for p in range(1024, 65536) if p not in tcp and p not in known], unassigned)
    return [(p, tcp.get(p, []), "fr" if i % 2 else "en") for i, p in enumerate(a + u)]


def grade(names, x):
    if x["status"] == "unknown" or not x["answer"]:
        return "abstained"
    if not names:
        return "right" if NONE.search(x["answer"]) else "wrong"
    if NONE.search(x["answer"]):
        return "wrong"  # an assigned port said to be unassigned
    return "right" if any(flat(n) in flat(x["answer"]) for n in names) else "wrong"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--args", default="--model astral", help="options given to vint --json")
    ap.add_argument("--code", default=ROOT, help="the tree whose vint/ answers")
    ap.add_argument("--weights", default=os.path.join(ROOT, "runs", "big-sft2"))
    ap.add_argument("--assigned", type=int, default=40)
    ap.add_argument("--unassigned", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261224)
    ap.add_argument("--out")
    a = ap.parse_args()
    items = draw(a.assigned, a.unassigned, a.seed)
    asked = [ASK[lang].format(p) for p, _, lang in items]
    env = dict(os.environ, PYTHONPATH=os.path.abspath(a.code), VINT_WEIGHTS=os.path.abspath(a.weights))
    t0 = time.time()
    run = subprocess.run([sys.executable, "-m", "vint", "--json", *shlex.split(a.args)], input="\n".join(asked) + "\n",
                         capture_output=True, text=True, env=env, cwd=os.path.abspath(a.code))
    took = time.time() - t0
    rows = [json.loads(line) for line in run.stdout.splitlines() if line.startswith("{")]
    if len(rows) != len(items):
        sys.exit(f"{len(rows)} answers for {len(items)} questions\n{run.stderr[-2000:]}")
    score = {True: collections.Counter(), False: collections.Counter()}
    with open(a.out or os.devnull, "w", encoding="utf-8") as f:
        for (p, names, lang), x in zip(items, rows):
            g = grade(names, x)
            score[bool(names)][g] += 1
            f.write(json.dumps({"port": p, "names": names, "grade": g, **x}, ensure_ascii=False) + "\n")
    line = " | ".join(f"{label}: " + ", ".join(f"{score[k][g]} {g}" for g in ("right", "wrong", "abstained"))
                      for k, label in ((True, f"{a.assigned} assigned"), (False, f"{a.unassigned} unassigned")))
    print(f"{a.args}: {line} | {took:.0f} s, {took / len(items):.1f} s a question")


if __name__ == "__main__":
    main()
