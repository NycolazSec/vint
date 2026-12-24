"""Assemble the fine-tuning set: tool conversations, hand-written knowledge,
and multi-turn conversations made by chaining two single-turn ones.

Every conversation gets an effort level, written in the system prompt, and
is rendered for it:
  low     no reasoning, the answer (and tool calls) at once;
  medium  the short reasoning of the generators;
  high    the question restated first, then the reasoning, then a check
          of the answer before writing it.

Knowledge comes in its hand-written wordings plus a few messier ones (all
lower case, no accents, SMS spelling). Its reasoning starts by restating the
entry's plain question, which ties "ddos c koi" to the DDoS answer, and at
high effort it says that no tool applies: otherwise the model, which sees
tools in most conversations, reaches for one on every question.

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
from vint.tools import Tools  # noqa: E402

R = random.Random(21)
NR = np.random.default_rng(22)
MULTI = 600  # two single-turn conversations chained, languages mixed on purpose
GREET_FIRST = 500  # "salut", then a real question: how most chats start
SMALL_AFTER = 400  # a real question, then "merci" or "what else can you do"
EFFORT_P = {"goal": (0.25, 0.40, 0.35), "plain": (0.30, 0.70, 0.0)}  # low, medium, high
MESSY = 5  # messier copies of each knowledge question
KNOW = {  # restated question, goal and check of a knowledge answer
    "fr": ("Question de cours : {q}.", "Ce qu'on me demande : une explication, sans outil à appeler.",
           "Vérification : ma réponse traite bien cette question, sans chiffre ni nom inventé."),
    "en": ("A knowledge question: {q}.", "What I am asked: an explanation, with no tool to call.",
           "Check: my answer is about this question, with no made-up number or name."),
}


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
    out = {"lang": rec.get("lang"), "effort": effort, "system": system_for(effort, rec.get("mode")), "turns": turns}
    if rec.get("mode"):
        out["mode"] = rec["mode"]  # conversation, report (tcpcat --ai) or analysis (--ai-deep)
    return out


ACRONYM = re.compile(r"\b[A-Z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*\b")
SHORT = {"fr": ("c'est quoi {k} ?", "c koi {k}", "{k} c'est quoi ?", "explique-moi {k}", "{k} ?"),
         "en": ("what is {k}?", "whats {k}", "{k}?", "explain {k}", "{k} what is it?")}
TOO_BROAD = {"API", "UFW", "SYN"}  # the entry is about something narrower than the acronym


def short_questions(know):
    """'c'est quoi ddos': two words, the acronym of one knowledge entry, in its
    usual and lower case. Only acronyms of a single entry, and not service
    names, which are tool questions."""
    topics = {r.get("topic", "") for r in know}
    seen = {}
    for t in topics:
        for k in set(ACRONYM.findall(t)):
            seen[k] = seen.get(k, 0) + 1
    tools, out, done = Tools("fr"), [], set()
    for r in know:
        lang, topic = r.get("lang", "fr"), r.get("topic", "")
        if topic in done:
            continue
        done.add(topic)
        for k in set(ACRONYM.findall(topic)):
            if seen[k] > 1 or k in TOO_BROAD or "pas dans le dictionnaire" not in tools.call(f'service("{k}")'):
                continue
            for form in SHORT[lang]:
                for key in (k, k.lower()):
                    out.append(dict(r, turns=[{"user": form.format(k=key)}] + r["turns"][1:]))
    return out


def plain(q):
    """'ddos amplification c koi': what people type when they do not bother."""
    q = re.sub(r"[?!.]+$", "", q.strip()).strip()
    return unicodedata.normalize("NFC", "".join(
        c for c in unicodedata.normalize("NFD", q.lower()) if unicodedata.category(c) != "Mn"))


def knowledge(r):
    """A knowledge conversation whose reasoning restates the plain question,
    with the goal and check that let it be rendered at high effort."""
    lang = r.get("lang", "fr")
    topic = re.sub(r"[?!.]+$", "", r.get("topic", r["turns"][0]["user"]).strip()).strip()
    restate, goal, check = KNOW[lang]
    segs = [dict(s) for s in r["turns"][1]["assistant"]]
    segs[0] = {"think": restate.format(q=topic[:1].lower() + topic[1:]) + " " + segs[0]["think"]}
    return {"lang": lang, "topic": r.get("topic", ""), "turns": [r["turns"][0], {"assistant": segs, "goal": goal, "check": check}]}


def main():
    held = held_out_questions()
    tools = rows("data/sft_tools.jsonl")
    know = [knowledge(r) for r in rows("data/sft_knowledge.jsonl")
            if not too_close(r.get("topic", ""), held)]
    messy = []
    for r in know:
        q0, lang = r["turns"][0]["user"], r.get("lang", "fr")
        seen = {q0}
        for q in [plain(q0)] + [noisy(q0, lang, NR) for _ in range(MESSY - 1)]:
            if q not in seen:
                seen.add(q)
                messy.append(dict(r, turns=[{"user": q}] + r["turns"][1:]))
    short = short_questions(know)
    singles = tools + know + messy + short
    for _ in range(MULTI):
        a, b = R.sample(tools + know, 2)
        singles.append({"lang": b.get("lang"), "turns": a["turns"] + b["turns"]})
    small = {k: [r for r in tools if r.get("kind") == k] for k in ("greet", "thanks", "ident")}
    real = [r for r in tools if not r.get("kind")] + know

    def pick(pool, lang):  # mostly the same language, sometimes a switch
        same = [r for r in pool if r.get("lang") == lang]
        return R.choice(same if same and R.random() < 0.85 else pool)

    for _ in range(GREET_FIRST):
        b = R.choice(real)
        singles.append({"lang": b.get("lang"), "turns": pick(small["greet"], b.get("lang"))["turns"] + b["turns"]})
    for _ in range(SMALL_AFTER):
        a = R.choice(real)
        b = pick(small[R.choices(("thanks", "ident", "greet"), weights=(6, 3, 1))[0]], a.get("lang"))
        singles.append({"lang": b.get("lang"), "turns": a["turns"] + b["turns"]})
    kept = [r for r in singles if not any(too_close(t["user"], held) for t in r["turns"] if "user" in t)]
    out = [render_effort(r, effort_of(r)) for r in kept]
    R.shuffle(out)
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for r in out:
            w.write(json.dumps(r, ensure_ascii=False) + "\n")
    count = lambda k, v: sum(r.get(k) == v for r in out)  # noqa: E731
    print(f"{len(tools)} tool + {len(know)} knowledge + {len(messy)} messy + {len(short)} short knowledge + "
          f"{MULTI + GREET_FIRST + SMALL_AFTER} multi-turn; "
          f"{len(singles) - len(kept)} dropped as too close to a test question; {len(out)} conversations")
    print(f"languages: fr {count('lang', 'fr')}, en {count('lang', 'en')}; "
          f"effort: low {count('effort', 'low')}, medium {count('effort', 'medium')}, high {count('effort', 'high')} -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
