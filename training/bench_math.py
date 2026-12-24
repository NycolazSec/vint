"""Exercises solved by the whole system, or by the model alone (eval/math500.jsonl).

    .venv/bin/python training/bench_math.py run --profile zenith --out runs/calcul/zenith.jsonl
    .venv/bin/python training/bench_math.py run --code <another tree> --out ...
    .venv/bin/python training/bench_math.py raw --out runs/calcul/raw.jsonl          the model alone
    .venv/bin/python training/bench_math.py arith --n 5000                           elementary operations, exact
    .venv/bin/python training/bench_math.py score runs/calcul/*.jsonl

"raw" is the model alone: one try, no document, no tool (the token that opens a
tool call is forbidden), no vote, no checker; what it writes is graded as is.
Test only: never train on it. Grading reads the text shown: the expected
numbers with their sign, or one of the expected wordings. That is generous:
a wrong answer that happens to contain the right number passes, so for the
answers that put their result in bold, "strict" also asks it to be there.
"""
import argparse
import ast
import json
import operator
import os
import random
import re
import statistics
import sys
import time
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from bench_reasoning import fold  # noqa: E402

NUM = re.compile(r"(?<![\w.,])\d+(?:[.,]\d+)*")


def signed(text):
    """The numbers of a text, with their sign; "65 024", "65,024" and "1,5" are read both ways.
    "5-3" and "5 - 3" are subtractions; "soit -3", "= - 3" and "x = −3" are signs."""
    out = set()
    t = re.sub(r"(?<=\d)[\u00a0\u202f ](?=\d{3}(?!\d))", "", text)
    for m in NUM.finditer(t):
        k = -1 if re.search(r"(?:(?:^|[^\w)\]²³°%])[-−–]|(?:^|[=(≈:;*])\s*[-−–] )$", t[:m.start()]) else 1
        for v in {m.group(0).replace(",", ""), m.group(0).replace(",", ".")}:
            try:
                out.add(k * float(v))
            except ValueError:
                pass
    return out


def fact_ok(f, text):
    if "num" in f or "nums" in f:
        want = f.get("nums", [f.get("num")])
        return any(abs(x - v) <= f.get("tol", .006) for x in signed(text) for v in want)
    t = fold(text).replace("−", "-").replace("*", "×")
    ok = any(re.search(r"(?<![\w/.,])" + re.escape(fold(w).replace("−", "-").replace("*", "×")) + r"(?![\w/])(?![.,]\d)", t) for w in f["any"])
    return ok or "or" in f and fact_ok(f["or"], text)


def grade(x, text):
    if "unsolved" in x or any("path" in f for f in x["facts"]):  # a row of eval/reasoning.jsonl, or a path to find
        import bench_reasoning
        return bench_reasoning.grade(x, {"text": text})[0]
    return all(fact_ok(f, text) for f in x["facts"])


def grade_strict(x, text):
    bold = " ; ".join(re.findall(r"\*\*(.+?)\*\*", text))
    return grade(x, bold) if bold else False


def load(path, limit=None):
    items = [json.loads(x) for x in open(path, encoding="utf-8")]
    return items[:limit] if limit else items


def run(a):
    code = os.path.abspath(a.code)
    sys.path.insert(0, code)
    from vint import cli, family, online, reasoning, run_family
    from vint.tools import Tools
    assert os.path.abspath(cli.__file__).startswith(code), cli.__file__
    sent = []

    class Dry:  # the lookups Vint would make with the Internet on: recorded, never sent
        def __init__(self, *_, **__):
            self.events, self.network, self.local, self.searxng = [], True, {"127.0.0.1"}, "http://127.0.0.1:8888"

        def get(self, url, kind, **_):
            sent.append(url)
            return None, None, "none"

        get_page = get

        def forget(self, url):
            pass

    online.Fetcher = Dry
    bound_subnets()
    brain = cli.Brain(os.path.abspath(a.weights), temp=.5)
    answer = getattr(run_family, "answer_question", None)  # the entry both front ends share, when the tree has one
    with open(a.out, "w", encoding="utf-8") as out:
        items = load(a.questions, a.limit)
        for i, x in enumerate(items, 1):
            tools, history = Tools(x["lang"]), []
            sent.clear()
            for q in x["turns"]:
                t0 = time.perf_counter()
                if answer:
                    choice, analysis, res = answer(brain, tools, history, q, a.profile, a.level, online=True)
                else:
                    choice, analysis = family.choose(a.profile, a.level, q, history, tools, True)
                    research = run_family.research_for(q, analysis, choice, True, tools)
                    res = reasoning.respond(brain, tools, history, q, choice.profile, choice.level, research=research)
                took = time.perf_counter() - t0
            text = "\n".join(s["text"] for s in res.segs if "text" in s)
            calls = [s["call"] for t in res.tries for s in t.segs if "call" in s]
            write(out, x, text, status=res.status, seconds=round(took, 4), tries=len(res.tries), calls=calls, lookups=len(sent))
            print(f"\r{i}/{len(items)}", end="", file=sys.stderr)
    print(file=sys.stderr)


def bound_subnets():
    """The old split() listed up to 2^30 networks and blocked the measure for minutes: 8 are enough."""
    import ipaddress
    import itertools
    real = ipaddress.IPv4Network.subnets
    if real.__name__ != "few":
        def few(self, prefixlen_diff=1, new_prefix=None):
            return itertools.islice(real(self, prefixlen_diff, new_prefix), 8)
        ipaddress.IPv4Network.subnets = few


def write(out, x, text, **more):
    out.write(json.dumps({**x, "text": text, "ok": grade(x, text), **more}, ensure_ascii=False) + "\n")
    out.flush()


def raw_answer(brain, turns, level):
    """The model alone: its text, with no tool, no document, no check."""
    import numpy as np
    from vint.chat_format import render, system_for
    from vint.cli import BUDGET, parse
    sp = brain.sp
    plain = brain.next_token

    def no_tool(logits, recent, out=()):
        logits = logits.copy()
        logits[sp["<|tool_call|>"]] = -np.inf
        return plain(logits, recent, out)

    brain.next_token = no_tool
    try:
        ids, _ = render(brain.tok, {"system": system_for(level, None), "turns": turns + [{"assistant": []}]})
        out = brain.generate(ids[:-2], stop={sp["<|end|>"], sp["<|endoftext|>"]}, budget=BUDGET[level])
    finally:
        del brain.next_token
    return parse(brain, out)


def raw(a):
    sys.path.insert(0, ROOT)
    from vint import cli
    brain = cli.Brain(os.path.abspath(a.weights), temp=0.0)  # its most likely answer, the same every time
    items = load(a.questions, a.limit)
    with open(a.out, "w", encoding="utf-8") as out:
        for i, x in enumerate(items, 1):
            turns = []
            for q in x["turns"]:
                t0 = time.perf_counter()
                turns.append({"user": q})
                segs = raw_answer(brain, turns, a.level or "low")
                turns.append({"assistant": segs})
            text = "\n".join(s["text"] for s in segs if "text" in s)
            write(out, x, text, status="raw", seconds=round(time.perf_counter() - t0, 4), tries=1, calls=[], lookups=0,
                  think=" ".join(s["think"] for s in segs if "think" in s))
            print(f"\r{i}/{len(items)}", end="", file=sys.stderr)
    print(file=sys.stderr)


def arith(a):
    """Random elementary operations against Python's own exact fractions; the solver alone, no model."""
    sys.path.insert(0, ROOT)
    from vint import solve
    R = random.Random(a.seed)
    ops = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.USub: operator.neg}

    def value(n):
        if isinstance(n, ast.Constant):
            return Fraction(str(n.value))
        return ops[type(n.op)](value(n.operand)) if isinstance(n, ast.UnaryOp) else ops[type(n.op)](value(n.left), value(n.right))

    def number():
        k = R.random()
        return str(R.randint(0, 9) if k < .4 else R.randint(10, 999) if k < .8 else R.randint(1000, 10 ** 7)) if k < .9 else f"{R.randint(0, 99)}.{R.randint(1, 99):02d}"

    def go(k):
        if k == 0:
            return number()
        s = f"{go(R.randint(0, k - 1))} {R.choice('+-*/')} {go(R.randint(0, k - 1))}"
        return f"({s})" if R.random() < .5 else s

    show = [lambda s: s, lambda s: s.replace(" ", ""), lambda s: s.replace("*", "×").replace("/", "÷"), lambda s: f"Combien font {s} ?", lambda s: f"calcule {s}",
            lambda s: s.replace(".", ","), lambda s: f"What is {s}?", lambda s: f"{s} = ?", lambda s: s.replace("*", "x"), lambda s: f"stp ça fait combien {s}"]
    wrong, unread, times, zero = [], [], [], 0
    for _ in range(a.n):
        s = go(R.choice([1, 1, 1, 2, 3]))
        try:
            v = value(ast.parse(s, mode="eval").body)
        except ZeroDivisionError:
            v = None
        q = R.choice(show)(s)
        t0 = time.perf_counter()
        r = solve.solve(q, [], "fr")
        times.append((time.perf_counter() - t0) * 1000)
        if r is None:
            unread.append(q)
        elif v is None:
            zero += 1
            if r.value is not None:
                wrong.append((q, "division by zero", r.value))
        elif r.value != v:
            wrong.append((q, v, r.value))
    times.sort()
    print(f"{a.n} operations: {a.n - len(wrong) - len(unread)} right, {len(wrong)} wrong, {len(unread)} not read, {zero} divisions by zero refused | "
          f"median {statistics.median(times):.2f} ms, p99 {times[int(.99 * len(times))]:.2f} ms, longest {times[-1]:.2f} ms")
    for x in wrong[:8] + unread[:8]:
        print("  ", x)


def score(a):
    names, cols = [], []
    for path in a.results:
        rows = load(path)
        names.append(os.path.basename(path)[:-6])
        for x in rows:
            x["ok"] = grade(x, x["text"])
        ts = sorted(x["seconds"] for x in rows)
        byc = {}
        for x in rows:
            byc.setdefault(x["category"], []).append(x["ok"])
        cols.append({"rows": rows, "byc": byc, "ts": ts})
    lines = ["| Mesure | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]

    def row(label, f):
        lines.append(f"| {label} | " + " | ".join(str(f(t)) for t in cols) + " |")
    row("Justes", lambda t: f"{sum(x['ok'] for x in t['rows'])}/{len(t['rows'])} ({100 * sum(x['ok'] for x in t['rows']) / len(t['rows']):.1f} %)")
    row("Justes, résultat mis en avant", lambda t: sum(grade_strict(x, x["text"]) for x in t["rows"]) or "—")
    row("Réponse affirmée alors qu'elle est fausse", lambda t: sum(1 for x in t["rows"] if not x["ok"] and x["status"] in ("ok", "verified", "calculated", "raw", "sourced")))
    for c in ("primaire", "collège", "lycée", "bts", "réseau"):
        row(c, lambda t: f"{sum(t['byc'][c])}/{len(t['byc'][c])}" if c in t["byc"] else "—")
    row("Exercices avec un appel d'outil", lambda t: sum(1 for x in t["rows"] if x["calls"]))
    row("Exercices avec une recherche Internet", lambda t: sum(1 for x in t["rows"] if x["lookups"]))
    row("Temps médian / p95 / maximum (ms)", lambda t: f"{1000 * statistics.median(t['ts']):.0f} / {1000 * t['ts'][int(.95 * (len(t['ts']) - 1))]:.0f} / {1000 * t['ts'][-1]:.0f}")
    print("\n".join(lines))
    if a.md:
        open(a.md, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    if a.failures:
        for x in cols[-1]["rows"]:
            if not x["ok"]:
                print("✗", x["id"], x["topic"], x["status"], x["turns"], [f.get("any", [f.get("nums", f.get("num"))])[:2] for f in x["facts"]], "→", x["text"][:a.failures].replace("\n", " / "))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, f in (("run", run), ("raw", raw)):
        s = sub.add_parser(name)
        s.add_argument("--out", required=True)
        s.add_argument("--questions", default=os.path.join(ROOT, "eval", "math500.jsonl"))
        s.add_argument("--weights", default=os.path.join(ROOT, "runs", "big-sft2"))
        s.add_argument("--limit", type=int)
        s.add_argument("--level")
        s.add_argument("--profile", default="zenith")
        s.add_argument("--code", default=ROOT)
        s.set_defaults(f=f)
    s = sub.add_parser("arith")
    s.add_argument("--n", type=int, default=5000)
    s.add_argument("--seed", type=int, default=1)
    s.set_defaults(f=arith)
    s = sub.add_parser("score")
    s.add_argument("results", nargs="+")
    s.add_argument("--md")
    s.add_argument("--failures", type=int, default=0)
    s.set_defaults(f=score)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
