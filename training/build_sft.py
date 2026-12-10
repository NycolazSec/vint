"""Assemble the fine-tuning set: tool conversations, hand-written knowledge,
and multi-turn conversations made by chaining two single-turn ones.

Every conversation gets an effort level, written in the system prompt, and
is rendered for it:
  low     no reasoning, the answer (and tool calls) at once;
  medium  the short reasoning of the generators;
  high    the question restated first, then the reasoning, then a check
          of the answer before writing it.

Knowledge is used once, plus once with messier wording: repeating it more
made the model recite it whatever the question.

Questions too close to the test sets (eval.py, hardtest.py) are dropped,
so the tests keep measuring understanding.

    python build_sft.py data/sft.jsonl
"""
import ast
import json
import os
import random
import re
import sys
import unicodedata

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))  # the repo root, for `vint`
from noise import noisy  # noqa: E402
from vint.chat_format import system_for  # noqa: E402

R = random.Random(21)
NR = np.random.default_rng(22)
MULTI = 600  # two single-turn conversations chained, languages mixed on purpose
EFFORT_P = {"goal": (0.25, 0.40, 0.35), "plain": (0.30, 0.70, 0.0)}  # low, medium, high


def rows(path):
    return [json.loads(line) for line in open(path, encoding="utf-8")]


def _words(q):
    q = "".join(c for c in unicodedata.normalize("NFD", q.lower()) if unicodedata.category(c) != "Mn")
    return set(re.sub(r"\d+", "#", w) for w in re.findall(r"[a-z0-9#/.:-]+", q))


def held_out_questions():
    """Every question of the test sets, read from the source without running it."""
    qs = []
    for name in ("eval.py", "hardtest.py"):
        tree = ast.parse(open(os.path.join(HERE, name), encoding="utf-8").read())
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.List):
                for item in ast.literal_eval(node.value):
                    if isinstance(item, tuple):
                        qs += [x for x in item if isinstance(x, str) and len(x) > 12 and " " in x][:1]
    return [_words(q) for q in qs]


def too_close(q, held, limit=0.7):
    w = _words(q)
    return any(len(w & h) / max(1, len(w | h)) >= limit for h in held)


def effort_of(rec):
    has_goal = any(t.get("goal") for t in rec["turns"] if "assistant" in t)
    p = EFFORT_P["goal" if has_goal else "plain"]
    return R.choices(("low", "medium", "high"), weights=p)[0]


def render_effort(rec, effort):
    turns = []
    for t in rec["turns"]:
        if "user" in t:
            turns.append(t)
            continue
        segs = [dict(s) for s in t["assistant"]]
        if effort == "low":
            segs = [s for s in segs if "think" not in s]
        elif effort == "high" and t.get("goal"):
            if segs and "think" in segs[0]:
                segs[0] = {"think": t["goal"] + " " + segs[0]["think"]}
            else:
                segs.insert(0, {"think": t["goal"]})
            last = max(i for i, s in enumerate(segs) if "text" in s)
            if t.get("check"):
                if last > 0 and "think" in segs[last - 1]:
                    segs[last - 1] = {"think": segs[last - 1]["think"] + " " + t["check"]}
                else:
                    segs.insert(last, {"think": t["check"]})
        turns.append({"assistant": segs})
    return {"lang": rec.get("lang"), "effort": effort, "system": system_for(effort), "turns": turns}


def main():
    held = held_out_questions()
    tools = rows("data/sft_tools.jsonl")
    know = rows("data/sft_knowledge.jsonl")
    messy = []
    for r in know:
        q = noisy(r["turns"][0]["user"], r.get("lang", "fr"), NR)
        if q != r["turns"][0]["user"]:
            messy.append(dict(r, turns=[{"user": q}] + r["turns"][1:]))
    singles = tools + know + messy
    for _ in range(MULTI):
        a, b = R.sample(tools + know, 2)
        singles.append({"lang": b.get("lang"), "turns": a["turns"] + b["turns"]})
    kept = [r for r in singles if not any(too_close(t["user"], held) for t in r["turns"] if "user" in t)]
    out = [render_effort(r, effort_of(r)) for r in kept]
    R.shuffle(out)
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for r in out:
            w.write(json.dumps(r, ensure_ascii=False) + "\n")
    count = lambda k, v: sum(r.get(k) == v for r in out)  # noqa: E731
    print(f"{len(tools)} tool + {len(know)} knowledge + {len(messy)} messy knowledge + {MULTI} multi-turn; "
          f"{len(singles) - len(kept)} dropped as too close to a test question; {len(out)} conversations")
    print(f"languages: fr {count('lang', 'fr')}, en {count('lang', 'en')}; "
          f"effort: low {count('effort', 'low')}, medium {count('effort', 'medium')}, high {count('effort', 'high')} -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
