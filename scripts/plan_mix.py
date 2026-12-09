"""Decide how many times each source is read during pretraining, from the
real token counts, and write data/mix.json (each source's share of tokens).

Repetition is capped per source: rare, precious text (tcpcat, French
technical articles) is read several times, big sources about once.

    python plan_mix.py data 550e6
"""
import json
import os
import sys

# source -> (wanted epochs, max share of all tokens)
PLAN = {
    "wiki_fr_tech": (5.0, 0.20),
    "wiki_fr_general": (2.5, 0.35),
    "rfc_clean": (1.2, 0.35),
    "wiki_en_tech": (2.0, 0.25),
    "wiki_en_general": (1.5, 0.05),
    "tcpcat": (25.0, 0.03),
}


def main():
    data, budget = sys.argv[1], float(sys.argv[2])
    sizes = {}
    for name in PLAN:
        path = os.path.join(data, f"{name}.train.bin")
        if os.path.exists(path):
            sizes[name] = os.path.getsize(path) // 2
    want = {n: min(PLAN[n][0] * sizes[n], PLAN[n][1] * budget) for n in sizes}
    total = sum(want.values())
    scale = budget / total  # stretch or shrink everything to fit the budget
    mix = {n: round(want[n] / total, 4) for n in sizes}
    print(f"{'source':18} {'tokens':>9} {'share':>6} {'epochs':>6}")
    for n in sizes:
        print(f"{n:18} {sizes[n]/1e6:8.1f}M {mix[n]:6.3f} {want[n] * scale / sizes[n]:6.2f}")
    json.dump(mix, open(os.path.join(data, "mix.json"), "w"), indent=1)
    print(f"budget {budget/1e6:.0f}M tokens -> {os.path.join(data, 'mix.json')}")


if __name__ == "__main__":
    main()
