"""The new decision against the old one, on the same tries of the family
benchmark (training/bench_family.py writes both: the row, and "legacy").

    .venv/bin/python training/compare_decide.py runs/bench

Per profile: right answers (training/eval_ports.py grade), strict score,
invented facts shown, abstentions, and what changed between the two:
wrong answers the new decision withholds, right answers it withholds
(the price), and answers that changed otherwise.
"""
import json
import os
import sys

PROFILES = ("spark", "pulse", "nova", "astral", "zenith")


def last_status(row, key):
    return row["turns"][-1][key] if row.get("turns") else None


def table(d):
    out = ["| Profile | Questions | Right (old → new) | Strict | Invented and shown | Abstentions |"
           " Wrong withheld | Right withheld | Other changes |",
           "|---|---|---|---|---|---|---|---|---|"]
    notes = []
    for p in PROFILES:
        f = os.path.join(d, f"{p}.jsonl")
        if not os.path.exists(f):
            continue
        rows = [json.loads(line) for line in open(f, encoding="utf-8") if line.strip()]
        rows = [r for r in rows if "legacy" in r]
        if not rows:
            notes.append(f"{p}: no legacy decision recorded (benchmark run before this change)")
            continue
        n = len(rows)
        ok_new = sum(r["ok"] for r in rows)
        ok_old = sum(r["legacy"]["ok"] for r in rows)
        st = [r for r in rows if r["strict"] is not None]
        strict_new = sum(bool(r["strict"]) for r in st)
        strict_old = sum(bool(r["legacy"]["strict"]) for r in st)
        abst = lambda r, k: last_status(r, k) == "cannot_confirm"
        ab_new = sum(abst(r, "status") for r in rows)
        ab_old = sum(abst(r, "legacy_status") for r in rows)
        inv_new = sum(r["invents"] and not abst(r, "status") for r in rows)
        inv_old = sum(r["legacy"]["invents"] and not abst(r, "legacy_status") for r in rows)
        held_wrong = sum(abst(r, "status") and not abst(r, "legacy_status") and not r["legacy"]["ok"] for r in rows)
        held_right = sum(abst(r, "status") and not abst(r, "legacy_status") and r["legacy"]["ok"] for r in rows)
        other = sum(r["answer"] != r["legacy"]["answer"] and not (abst(r, "status") and not abst(r, "legacy_status"))
                    for r in rows)
        out.append(f"| {p} | {n} | {ok_old} → {ok_new} | {strict_old} → {strict_new} (of {len(st)}) | "
                   f"{inv_old} → {inv_new} | {ab_old} → {ab_new} | {held_wrong} | {held_right} | {other} |")
    return "\n".join(out + [""] + notes)


if __name__ == "__main__":
    print(table(sys.argv[1] if len(sys.argv) > 1 else "runs/bench"))
