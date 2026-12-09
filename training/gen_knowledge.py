"""Turn the hand-written knowledge files (knowledge/<lang>/k*.py) into fine-tuning
conversations: each entry gives one conversation per question wording,
with its reasoning and its answer.

    python gen_knowledge.py data/sft_knowledge.jsonl
"""
import glob
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load():
    entries = []
    for path in sorted(glob.glob(os.path.join(HERE, "training", "knowledge", "*", "k*.py"))):
        lang = os.path.basename(os.path.dirname(path))
        spec = importlib.util.spec_from_file_location(os.path.basename(path)[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for e in mod.K:
            assert e["q"] and e["think"] and e["a"], path
            entries.append(dict(e, lang=lang))
        print(f"{lang}/{os.path.basename(path)}: {len(mod.K)} entries")
    return entries


def main():
    entries = load()
    n = 0
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for e in entries:
            for q in e["q"]:
                w.write(json.dumps({"lang": e["lang"], "turns": [{"user": q}, {"assistant": [
                    {"think": e["think"]}, {"text": e["a"]}]}]}, ensure_ascii=False) + "\n")
                n += 1
    print(f"{len(entries)} entries, {n} conversations -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
