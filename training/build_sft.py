"""Assemble the fine-tuning set: tool conversations, hand-written knowledge
(over-sampled, it is the rarest and richest part), and multi-turn
conversations made by chaining two single-turn ones.

    python build_sft.py data/sft.jsonl
"""
import json
import random
import sys

R = random.Random(21)
MULTI = 1000  # two single-turn conversations chained, languages mixed on purpose


def rows(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]


def main():
    tools = rows("data/sft_tools.jsonl")
    know = rows("data/sft_knowledge.jsonl")
    out = tools + know * 4
    singles = tools + know
    for _ in range(MULTI):
        a, b = R.sample(singles, 2)
        out.append({"turns": a["turns"] + b["turns"]})
    R.shuffle(out)
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for r in out:
            w.write(json.dumps(r, ensure_ascii=False) + "\n")
    langs = {l: sum(r.get("lang") == l for r in tools + know * 4) for l in ("fr", "en")}
    print(f"{len(tools)} tool + {len(know)}x4 knowledge + {MULTI} multi-turn = {len(out)} conversations "
          f"(single-turn: {langs['fr']} fr, {langs['en']} en) -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
