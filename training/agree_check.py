"""How well vint/agree.py tells answers apart, on answers already recorded
(no model is run). Two kinds of pairs:

  same question       two recorded answers to one question (two profiles,
                      or two tries of one answer in a trace file): they
                      should mostly agree, though some really differ;
  drifted              the answer to another question, judged as if it were
                      a try of this one (a try gone off to another subject):
                      it should almost never agree.

    .venv/bin/python training/agree_check.py runs/bench/cpu-quiet/spark.jsonl runs/bench/cpu-quiet/pulse.jsonl
    .venv/bin/python training/agree_check.py --traces runs/bench/zenith.jsonl.traces.jsonl

A threshold is right when drifted answers agree rarely (few false
agreements) while same-question pairs still agree most of the time.
"""
import argparse
import collections
import itertools
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))


def questions(path):
    import eval_ports as E
    return {x["id"]: (x["turns"][-1], x["lang"]) for x in E.load(path)}


def rate(pairs, agree):
    reasons = collections.Counter(agree.conflict(a, b) or "agree" for a, b in pairs)
    n = max(1, len(pairs))
    return reasons["agree"] / n, reasons


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="*", help="two benchmark files with the same questions")
    ap.add_argument("--traces", help="a trace file: the tries of each answer are the same-question pairs")
    ap.add_argument("--questions", default=os.path.join(HERE, "fixtures", "eval_ports_ia.yaml"))
    ap.add_argument("--words", type=float, help="try another WORDS_MIN")
    a = ap.parse_args()
    from vint import agree
    from vint.tools import Tools
    if a.words is not None:
        agree.WORDS_MIN = a.words
    tools = {"fr": Tools("fr"), "en": Tools("en")}
    same, by_q = [], {}
    if a.traces:
        for line in open(a.traces, encoding="utf-8"):
            r = json.loads(line)
            t = tools.get(r.get("lang"), tools["fr"])
            segs = [x["segs"] for x in r["tries"] if x.get("sure", 0) > -100]
            sums = [agree.summary(x, r["question"], t) for x in segs]
            same += list(itertools.combinations(sums, 2))
            if segs:
                by_q[r["question"]] = (segs[0], r["question"], t)
    else:
        qs = questions(a.questions)
        rows = [{json.loads(line)["id"]: json.loads(line) for line in open(p, encoding="utf-8")} for p in a.runs]
        for i in sorted(set(rows[0]) & set(rows[1])):
            q, lang = qs[i]
            s = [agree.summary([{"text": r[i]["answer"]}], q, tools[lang]) for r in rows]
            same.append((s[0], s[1]))
            by_q[i] = ([{"text": rows[0][i]["answer"]}], q, tools[lang])
    keys = sorted(by_q)
    random.seed(0)
    other = []
    for x, y in random.sample(list(itertools.combinations(keys, 2)), min(2000, len(keys) * (len(keys) - 1) // 2)):
        segs_x, q, t = by_q[x]
        other.append((agree.summary(segs_x, q, t), agree.summary(by_q[y][0], q, t)))
    r_same, why_same = rate(same, agree)
    r_other, why_other = rate(other, agree)
    print(f"WORDS_MIN {agree.WORDS_MIN}, WORDS_ENOUGH {agree.WORDS_ENOUGH}, FACTS_MIN {agree.FACTS_MIN}")
    print(f"same question:       {len(same):5d} pairs, agree {r_same:6.1%}  {dict(why_same)}")
    print(f"drifted:             {len(other):5d} pairs, agree {r_other:6.1%}  {dict(why_other)}")


if __name__ == "__main__":
    main()
