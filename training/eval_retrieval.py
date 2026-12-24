"""Measure how well Vint finds the RFCs that define a protocol (eval/retrieval_concepts.jsonl).

    .venv/bin/python training/eval_retrieval.py [--out runs/audit/retrieval.json]

Three methods on the same questions ("C'est quoi X ?"), no model, no network:

  old     vint.rfcfind.find on the question (what Vint used until 2026-12-23);
  hybrid  vint.understand finds the subject, vint.rag searches the local
          documents (BM25 on every term and on the subject, documents titled by
          the subject, base specifications by citations), RRF-fused;
  fused   hybrid, with rfcfind's answer added as one more ranking;
  documents  vint.rag.define_rfcs: RFCs ranked as documents (subject or its
          spelled-out form in the title or abstract, citations by other RFCs,
          updates, not an extension/module/obsolete).

hit@1 / hit@3: an expected RFC is the first / among the first three RFCs
returned; MRR: mean of 1/rank of the first expected one. Times in ms.
"""
import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint import rag, rfcfind  # noqa: E402
from vint.tools import Tools  # noqa: E402
from vint.understand import understand  # noqa: E402


def rfc_order(passages):
    out = []
    for p in passages:
        if p.rfc and p.rfc not in out:
            out.append(p.rfc)
    return out


def score(found, expected):
    rank = next((i + 1 for i, n in enumerate(found) if n in expected), None)
    return {"hit1": bool(rank == 1), "hit3": bool(rank and rank <= 3), "rr": 1.0 / rank if rank else 0.0,
            "rank": rank}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="eval/retrieval_concepts.jsonl")
    ap.add_argument("--out", default="runs/audit/retrieval.json")
    a = ap.parse_args()
    tools = Tools("fr")
    rows = [json.loads(x) for x in open(a.set, encoding="utf-8")]
    results = {"old": [], "hybrid": [], "fused": [], "documents": []}
    for r in rows:
        q, exp = r["question"], set(r["expected_rfcs"])
        t = time.time()
        old = rfcfind.find(q, tools.rfcs, k=3)
        t_old = (time.time() - t) * 1000
        t = time.time()
        u = understand(q, tools=tools)
        subject = u.main or r["subject"]
        hyb = rfc_order(rag.search([subject], subject=subject, define=True, k=12, per_doc=1))
        t_hyb = (time.time() - t) * 1000
        t = time.time()
        fus = rfc_order(rag.search([subject], subject=subject, define=True, k=12, per_doc=1,
                                   defining=rfcfind.find(q, tools.rfcs, k=3)))
        t_fus = (time.time() - t) * 1000 + t_old
        t = time.time()
        docs = [n for n, _, _ in rag.define_rfcs(subject, tools.rfcs, k=5)]
        t_doc = (time.time() - t) * 1000
        for name, found, ms in (("old", old, t_old), ("hybrid", hyb, t_hyb), ("fused", fus, t_fus),
                                ("documents", docs, t_doc)):
            results[name].append({"subject": r["subject"], "understood": subject, "found": found[:5],
                                  "expected": sorted(exp), "ms": round(ms, 1), **score(found, exp)})
    summary = {}
    for name, rs in results.items():
        summary[name] = {"n": len(rs), "hit@1": round(sum(x["hit1"] for x in rs) / len(rs), 3),
                         "hit@3": round(sum(x["hit3"] for x in rs) / len(rs), 3),
                         "MRR": round(sum(x["rr"] for x in rs) / len(rs), 3),
                         "nothing_found": sum(1 for x in rs if not x["found"]),
                         "median_ms": round(statistics.median(x["ms"] for x in rs), 1),
                         "p95_ms": round(sorted(x["ms"] for x in rs)[int(0.95 * (len(rs) - 1))], 1)}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump({"summary": summary, "results": results}, open(a.out, "w"), indent=1, ensure_ascii=False)
    print(f"{'method':8s} {'hit@1':>6s} {'hit@3':>6s} {'MRR':>6s} {'none':>5s} {'med ms':>7s} {'p95 ms':>7s}")
    for name, s in summary.items():
        print(f"{name:8s} {s['hit@1']:6.3f} {s['hit@3']:6.3f} {s['MRR']:6.3f} {s['nothing_found']:5d} "
              f"{s['median_ms']:7.1f} {s['p95_ms']:7.1f}")
    for m in ("fused", "documents"):
        print(f"\nmisses ({m}):", ", ".join(f"{x['subject']}→{x['found'][:3]}" for x in results[m] if not x["hit3"]))


if __name__ == "__main__":
    main()
