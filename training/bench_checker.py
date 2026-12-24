"""The checker alone: does it let correct explanations through, and stop wrong ones?

    .venv/bin/python training/bench_checker.py [--show]

eval/checker.jsonl holds, for each question, a correct explanation in other words than the documents and the same
one with an error. Neither comes from the model. The passages are those Vint gathers for the question, offline."""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from vint import claims, reasoning  # noqa: E402
from vint.tools import Tools  # noqa: E402
from vint.understand import known_terms, understand  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--show", action="store_true")
p.add_argument("--file", default="checker.jsonl")
a = p.parse_args()
n = {"right": [0, 0, 0], "wrong": [0, 0, 0]}  # rejected, passed, passed and called verified
rows = [json.loads(x) for x in open(os.path.join(ROOT, "eval", a.file), encoding="utf-8")]
for x in rows:
    tools = Tools(x["lang"])
    u = understand(x["question"], [], tools)
    ev = reasoning.gather_evidence(u, tools, None, x["lang"])
    known, _ = known_terms(tools)
    for kind in ("right", "wrong"):
        c = claims.check_answer(x[kind], u, list(ev.passages()) if ev else [], getattr(tools, "rfcs", None), set(known), x["question"])
        ok = c.passed()
        backed = ok and c.claims and c.support >= 0.6 and c.answers
        n[kind][0 if not ok else 1] += 1
        n[kind][2] += bool(backed)
        if a.show:
            print(x["id"], kind, "passed" if ok else "REJECTED", "verified" if backed else "", round(c.support, 2), c.counts, c.reasons)
t = len(rows)
print(f"correct explanations: {n['right'][1]}/{t} pass, {n['right'][0]} rejected wrongly, {n['right'][2]} called verified")
print(f"wrong explanations:   {n['wrong'][0]}/{t} stopped, {n['wrong'][1]} pass, {n['wrong'][2]} called verified")
