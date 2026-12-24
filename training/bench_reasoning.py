"""Exercises to solve: written ones (eval/reasoning.jsonl) and random variants.

    .venv/bin/python training/bench_reasoning.py run --profile zenith --out runs/raisonnement/zenith.jsonl
    .venv/bin/python training/bench_reasoning.py run --random 300 --seed 1 --out ...
    .venv/bin/python training/bench_reasoning.py run --code <another tree> --out ...
    .venv/bin/python training/bench_reasoning.py score runs/raisonnement/*.jsonl --md report.md

Test only: never train on it. The random variants change the names, the
values, the topology and the wording; their expected results come from this
file (every path tried one by one, Python's ipaddress, exact fractions), with
no code of vint/. The grade reads the text shown, as a person would: the
right path, the right numbers, yes or no, what is missing.

Nothing goes out: with --online-dry (the default), the lookups Vint would
make with the Internet on are recorded, not sent.
"""
import argparse
import ipaddress
import json
import math
import os
import random
import re
import statistics
import sys
import time
import unicodedata
from fractions import Fraction

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------- grading
def fold(s):
    s = unicodedata.normalize("NFD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c)).replace("’", "'")


def numbers(text):
    """The numbers of a text: "65 024", "65,024", "65.024", "1,2", "1.2" (both readings when unsure)."""
    out = set()
    t = re.sub(r"(?<=\d)[\u00a0\u202f ](?=\d{3}(?!\d))", "", text)
    for m in re.finditer(r"(?<![\w.])\d+(?:[.,]\d+)*", t):
        s = m.group(0)
        if s.count(".") + s.count(",") == 0:
            out.add(float(s))
        elif s.count(".") <= 1 and s.count(",") <= 1:
            for v in (s.replace(",", ""), s.replace(",", ".") if "." not in s else s.replace(",", "")):
                try:
                    out.add(float(v))
                except ValueError:
                    pass
    return out


def fact_ok(f, text):
    if "path" in f:
        nodes = [re.escape(fold(n)) for n in f["path"]]
        sep = r"\s*(?:->|→|—|–|-|>|,|puis|then|vers|to|via|par)\s*"
        return bool(re.search(r"(?<![\w>→–-])(?<!→ )(?<!> )" + sep.join(nodes) + r"(?!\s*(?:->|→|–)\s*\w)(?!\w)", fold(text)))
    if "num" in f or "nums" in f:
        tol = f.get("tol", 0.006)
        return any(abs(x - v) <= tol for x in numbers(text) for v in f.get("nums", [f.get("num")]))
    t = fold(text)
    return any(re.search(r"(?<![\w.])" + re.escape(fold(w)) + r"(?![\w])", t) for w in f["any"])


def grade(x, r):
    hits = [fact_ok(f, r["text"]) for f in x["facts"]]
    return all(hits), hits


# ---------------------------------------------------------------- random variants
def all_paths(links, src, dst, down=()):
    down = {frozenset(d) if not isinstance(d, str) else d for d in down}
    adj = {}
    for a, b, c in links:
        if frozenset((a, b)) in down or a in down or b in down:
            continue
        adj.setdefault(a, []).append((b, c))
        adj.setdefault(b, []).append((a, c))
    out = []

    def go(n, seen, cost):
        if n == dst:
            out.append((cost, tuple(seen)))
            return
        for m, c in adj.get(n, []):
            if m not in seen:
                go(m, seen + [m], cost + c)
    if src in adj:
        go(src, [src], 0)
    return sorted(out)


def best_of(links, src, dst, down=()):
    ps = all_paths(links, src, dst, down)
    return (None, []) if not ps else (ps[0][0], [p for c, p in ps if c == ps[0][0]])


POOLS = [lambda r, n: r.sample([chr(65 + i) for i in range(20)], n),
         lambda r, n: [f"R{i}" for i in r.sample(range(1, 40), n)],
         lambda r, n: [f"SW{i}" for i in r.sample(range(1, 30), n)],
         lambda r, n: r.sample(["Lille", "Metz", "Tours", "Dijon", "Pau", "Oslo", "Rome", "Porto", "Turin", "Berne", "Gand"], n),
         lambda r, n: [f"{p}{i}" for p, i in zip(r.choices(["PE", "P", "CE", "core", "edge"], k=n), r.sample(range(1, 60), n))]]
LINKS = {"fr": [lambda a, b, c: f"{a}-{b} coûte {c}", lambda a, b, c: f"{a}-{b} = {c}", lambda a, b, c: f"{a} vers {b} : {c}",
                lambda a, b, c: f"le lien {a}-{b} a un coût de {c}", lambda a, b, c: f"{a} est relié à {b} avec une métrique de {c}"],
         "en": [lambda a, b, c: f"{a}-{b} costs {c}", lambda a, b, c: f"{a}-{b} = {c}", lambda a, b, c: f"{a} to {b} is {c}",
                lambda a, b, c: f"the link {a}-{b} has a cost of {c}", lambda a, b, c: f"{a} connects to {b} with a metric of {c}"]}
ASK = {"fr": ["Quel chemin prend le trafic de {s} vers {d} ?", "Quel est le meilleur chemin de {s} à {d} ?",
              "Par où passent les paquets de {s} à {d}, et à quel coût ?", "Calcule le plus court chemin entre {s} et {d}."],
       "en": ["Which path does traffic take from {s} to {d}?", "What is the best path from {s} to {d}?",
              "Find the lowest-cost route from {s} to {d}.", "What is the shortest path between {s} and {d}, and its cost?"]}
DOWN = {"fr": {"link": ["Le lien {a}-{b} tombe.", "La liaison {a}-{b} est coupée.", "Le lien entre {a} et {b} est en panne."],
               "node": ["Le routeur {a} tombe en panne.", "{a} est éteint."]},
        "en": {"link": ["The link {a}-{b} goes down.", "The {a}-{b} link fails.", "The link between {a} and {b} is cut."],
               "node": ["Router {a} fails.", "{a} is powered off."]}}
CUT = ["aucun chemin", "plus de chemin", "injoignable", "no path", "unreachable", "cannot reach", "ne peut plus", "plus aucun"]


def topology(r):
    n = r.randint(3, 7)
    names = r.choice(POOLS)(r, n)
    links = {}
    order = names[:]
    r.shuffle(order)
    for i in range(1, n):  # connected
        links[frozenset((order[i], r.choice(order[:i])))] = None
    for _ in range(r.randint(1, n)):
        links[frozenset(r.sample(names, 2))] = None
    top = r.choice([3, 10, 60])  # small costs make ties
    out = [(*sorted(e, key=lambda _: r.random()), r.randint(1, top)) for e in links]
    r.shuffle(out)
    return names, out


def graph_variant(r, lang):
    names, links = topology(r)
    s, d = r.sample(names, 2)
    how = r.choice(LINKS[lang])
    text = "; ".join(how(a, b, c) for a, b, c in links) if r.random() < .5 else ", ".join(how(a, b, c) for a, b, c in links)
    text = text[0].upper() + text[1:] if text.startswith(("le ", "the ")) else text
    down, sentence = [], ""
    kind = r.choice(["none", "none", "link", "link", "node", "talk-cost", "talk-down"])
    ask = r.choice(ASK[lang]).format(s=s, d=d)
    if kind == "talk-cost":
        i = r.randrange(len(links))
        a, b, _ = links[i]
        new = r.randint(1, 80)
        changed = links[:i] + [(a, b, new)] + links[i + 1:]
        cost, paths = best_of(changed, s, d)
        second = r.choice({"fr": ["Et si le lien {a}-{b} coûte {n} ?", "Le coût de {a}-{b} passe à {n}. Et maintenant ?"],
                           "en": ["What if {a}-{b} costs {n}?", "The cost of {a}-{b} becomes {n}. And now?"]}[lang]).format(a=a, b=b, n=new)
        turns, links = [f"{text}. {ask}", second], changed
    else:
        if kind in ("link", "talk-down"):
            a, b, _ = r.choice(links)
            down, sentence = [(a, b)], r.choice(DOWN[lang]["link"]).format(a=a, b=b)
        elif kind == "node" and len(names) > 2:
            a = r.choice([n for n in names if n not in (s, d)])
            down, sentence = [a], r.choice(DOWN[lang]["node"]).format(a=a)
        cost, paths = best_of(links, s, d, down)
        turns = ([f"{text}. {ask}", sentence] if kind == "talk-down" else [f"{text}. {sentence} {ask}".replace("  ", " ")])
    facts = [{"any": CUT}] if cost is None else [{"num": cost, "tol": .001}] + [{"path": list(p)} for p in paths[:4]]
    tag = "unreachable" if cost is None else "tie" if len(paths) > 1 else kind
    return {"category": f"graph-{tag}", "lang": lang, "turns": turns, "kind": "graph", "facts": facts,
            "data": {"links": [list(x) for x in links], "from": s, "to": d, "down": [x if isinstance(x, str) else list(x) for x in down]}}


def other_variant(r, lang):
    fr = lang == "fr"
    k = r.choice(["transfer", "rate", "hosts", "broadcast", "network", "need", "sum", "fragments", "mss", "series", "parallel",
                  "convert", "talk-transfer", "mesh", "arith"])
    f = lambda x: str(x).replace(".", ",") if fr else str(x)  # noqa: E731
    size, unit = r.choice([1, 2, 3, 5, 8, 12, 25, 40, 120, 700]), r.choice(["Go", "Mo"] if fr else ["GB", "MB"])
    rate, ru = r.choice([10, 20, 50, 100, 200, 250, 400, 1000]), "Mb/s" if fr else "Mbps"
    bits = size * (10 ** 9 if unit[0] == "G" else 10 ** 6) * 8
    secs = Fraction(bits, rate * 10 ** 6)
    near = lambda v, t=.006: {"num": float(v), "tol": max(t, abs(float(v)) * .0006)}  # noqa: E731
    net = ipaddress.ip_network((r.randint(0x0A000000, 0x0AFFFFFF), r.randint(17, 29)), strict=False)
    host = net[r.randint(1, net.num_addresses - 2)]
    if k == "transfer":
        q = r.choice([f"Combien de temps pour envoyer {size} {unit} à {rate} {ru} ?", f"Je copie {size} {unit} sur un lien à {rate} {ru}. Durée ?"] if fr else
                     [f"How long does it take to send {size} {unit} at {rate} {ru}?", f"I copy {size} {unit} over a {rate} {ru} link. How long?"])
        facts = [near(secs)]
    elif k == "rate":
        t = r.choice([10, 20, 40, 80, 100])
        q = f"{size} {unit} sont transférés en {t} secondes. Quel est le débit en Mb/s ?" if fr else f"{size} {unit} are transferred in {t} seconds. What is the rate in Mbps?"
        facts = [near(Fraction(bits, t * 10 ** 6))]
    elif k == "hosts":
        p = r.randint(17, 30)
        q = f"Combien d'hôtes utilisables dans un /{p} ?" if fr else f"How many usable hosts are there in a /{p}?"
        facts, k = [near(2 ** (32 - p) - 2, .001)], "subnet"
    elif k == "broadcast":
        q = f"Quelle est l'adresse de broadcast de {host}/{net.prefixlen} ?" if fr else f"What is the broadcast address of {host}/{net.prefixlen}?"
        facts, k = [{"any": [str(net.broadcast_address)]}], "subnet"
    elif k == "network":
        q = f"À quel réseau appartient {host}/{net.prefixlen} ?" if fr else f"What network does {host}/{net.prefixlen} belong to?"
        facts, k = [{"any": [str(net.network_address)]}], "subnet"
    elif k == "need":
        h = r.randint(3, 4000)
        q = f"Quel préfixe IPv4 me faut-il pour {h} machines ?" if fr else f"Which IPv4 prefix do I need for {h} hosts?"
        facts, k = [{"any": [f"/{32 - math.ceil(math.log2(h + 2))}"]}], "subnet"
    elif k == "sum":
        ds = [r.randint(1, 60) for _ in range(r.randint(2, 6))]
        lst = ", ".join(f"{d} ms" for d in ds[:-1]) + (" et " if fr else " and ") + f"{ds[-1]} ms"
        q = f"Les liens traversés ont des latences de {lst}. Quelle est la latence totale ?" if fr else f"The links crossed have latencies of {lst}. What is the total latency?"
        facts = [near(sum(ds))]
    elif k == "fragments":
        size, mtu = r.randint(1600, 9000), r.choice([576, 1280, 1400, 1500])
        q = (f"En combien de fragments est découpé un paquet IPv4 de {size} octets sur un lien de MTU {mtu} ?" if fr else
             f"How many fragments does a {size}-byte IPv4 packet need on a link with an MTU of {mtu}?")
        facts, k = [near(math.ceil((size - 20) / ((mtu - 20) // 8 * 8)), .001)], "mtu"
    elif k == "mss":
        mtu, v6 = r.randint(1280, 9000), r.random() < .5
        q = (f"Quel est le MSS TCP en {'IPv6' if v6 else 'IPv4'} pour un MTU de {mtu} ?" if fr else
             f"What is the TCP MSS over {'IPv6' if v6 else 'IPv4'} for an MTU of {mtu}?")
        facts, k = [near(mtu - (60 if v6 else 40), .001)], "mtu"
    elif k in ("series", "parallel"):
        n, a = r.randint(2, 4), r.choice([90, 95, 98, 99, 99.5])
        words = ({2: "Deux", 3: "Trois", 4: "Quatre"} if fr else {2: "Two", 3: "Three", 4: "Four"})[n]
        p = Fraction(str(a)) / 100
        v = p ** n if k == "series" else 1 - (1 - p) ** n
        q = ((f"{words} équipements en série sont disponibles à {f(a)} % chacun. Quelle est la disponibilité globale ?" if k == "series" else
              f"{words} liens redondants sont disponibles à {f(a)} % chacun. Quelle est la disponibilité globale ?") if fr else
             (f"{words} devices in series each have {a}% availability. What is the overall availability?" if k == "series" else
              f"{words} redundant links each have {a}% availability. What is the overall availability?"))
        facts, k = [{"num": float(v * 100), "tol": max(1e-7, float(100 - v * 100) * .01) if k == "parallel" else .006}], "probability"
    elif k == "convert":
        v = r.choice([1, 2, 4, 8, 10, 40, 100])
        q = f"Convertis {v} Gb/s en Mo/s." if fr else f"Convert {v} Gbps to MB/s."
        facts = [near(v * 125)]
    elif k == "talk-transfer":
        rate2 = r.choice([x for x in (10, 20, 50, 100, 500) if x != rate])
        q = ([f"Combien de temps pour transférer {size} {unit} à {rate} {ru} ?", f"Et à {rate2} {ru} ?"] if fr else
             [f"How long to transfer {size} {unit} at {rate} {ru}?", f"And at {rate2} {ru}?"])
        facts, k = [near(Fraction(bits, rate2 * 10 ** 6))], "transfer"
    elif k == "mesh":
        n = r.randint(3, 40)
        q = f"Combien de liens dans un maillage complet de {n} commutateurs ?" if fr else f"How many links are there in a full mesh of {n} switches?"
        facts, k = [near(n * (n - 1) // 2, .001)], "count"
    else:
        a, b, c = r.randint(2, 99), r.randint(2, 99), r.randint(2, 999)
        q, v = r.choice([(f"{a} × {b} + {c}", a * b + c), (f"({a} + {c}) * {b}", (a + c) * b), (f"{c} - {a} * {b}", c - a * b)])
        q = f"Combien font {q} ?" if fr else f"What is {q}?"
        facts, k = [near(abs(v), .001)], "arithmetic"
    kind = {"rate": "transfer", "sum": "latency"}.get(k, k)
    return {"category": kind, "lang": lang, "turns": q if isinstance(q, list) else [q], "kind": kind, "facts": facts, "data": None}


def variants(n, seed):
    r = random.Random(seed)
    out = []
    for i in range(n):
        lang = r.choice(["fr", "en"])
        x = graph_variant(r, lang) if r.random() < .5 else other_variant(r, lang)
        out.append({"id": f"v{seed}-{i + 1:03d}", **x})
    return out


# ---------------------------------------------------------------- running
def run(a):
    code = os.path.abspath(a.code)
    sys.path.insert(0, code)
    from vint import cli, family, online, reasoning, run_family
    from vint.tools import Tools
    assert os.path.abspath(cli.__file__).startswith(code), cli.__file__
    sent = []

    class Dry:  # what would be looked up with the Internet on: recorded, never sent
        def __init__(self, *_, **__):
            self.events, self.network, self.local = [], True, {"127.0.0.1"}
            self.searxng = "http://127.0.0.1:8888"

        def get(self, url, kind, **_):
            sent.append((kind, url))
            return None, None, "none"

        get_page = get

        def forget(self, url):
            pass

    online.Fetcher = Dry
    items = variants(a.random, a.seed) if a.random else [json.loads(x) for x in open(a.questions, encoding="utf-8")]
    items = items[:a.limit] if a.limit else items
    brain = cli.Brain(os.path.abspath(a.weights), temp=0.5)
    with open(a.out, "w", encoding="utf-8") as out:
        for i, x in enumerate(items, 1):
            tools, history = Tools(x["lang"]), []
            sent.clear()
            for q in x["turns"]:
                t0 = time.time()
                if hasattr(run_family, "answer_question"):  # the one way in of the terminal, the page and the JSON
                    choice, analysis, res = run_family.answer_question(brain, tools, history, q, a.profile, a.level, online=True)
                    took = time.time() - t0
                    continue
                choice, analysis = family.choose(a.profile, a.level, q, history, tools, True)
                research = run_family.research_for(q, analysis, choice, True, tools, history=history) if a.history_aware \
                    else run_family.research_for(q, analysis, choice, True, tools)
                res = reasoning.respond(brain, tools, history, q, choice.profile, choice.level, research=research)
                took = time.time() - t0
            text = "\n".join(s["text"] for s in res.segs if "text" in s)
            p = getattr(res, "problem", None)
            r = {"id": x["id"], "text": text, "status": res.status, "seconds": round(took, 2), "tries": len(res.tries),
                 "lookups": [{"kind": k, "url": u} for k, u in sent], "problem": p.as_dict() if p is not None else None}
            r["ok"], r["hits"] = grade(x, r)
            out.write(json.dumps({**x, **r}, ensure_ascii=False) + "\n")
            out.flush()
            print(f"\r{i}/{len(items)}", end="", file=sys.stderr)
    print(file=sys.stderr)


def score(a):
    names, tables = [], []
    for path in a.results:
        rows = [json.loads(x) for x in open(path, encoding="utf-8")]
        names.append(os.path.basename(path)[:-6])
        cats = {}
        for r in rows:
            r["ok"], r["hits"] = grade(r, r)
            cats.setdefault(r["category"], []).append(r["ok"])
        ts = sorted(r["seconds"] for r in rows)
        read = [r for r in rows if r.get("problem")]
        g = [r for r in rows if r["data"]]
        tables.append({"n": len(rows), "right": sum(r["ok"] for r in rows), "cats": cats,
                       "read": sum(1 for r in read if r["problem"]["kind"] == r["kind"]),
                       "data": (sum(1 for r in g if r.get("problem") and same_data(r)), len(g)),
                       "lookups": sum(len(r.get("lookups") or []) for r in rows), "with": sum(1 for r in rows if r.get("lookups")),
                       "median": statistics.median(ts), "p95": ts[int(.95 * (len(ts) - 1))]})
    lines = ["| Mesure | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]

    def row(label, f):
        lines.append(f"| {label} | " + " | ".join(f(t) for t in tables) + " |")
    row("Exercices", lambda t: str(t["n"]))
    row("Réponse finale juste", lambda t: f"{t['right']}/{t['n']} ({100 * t['right'] / t['n']:.1f} %)")
    row("Type de problème reconnu", lambda t: f"{t['read']}/{t['n']}")
    row("Topologie extraite sans erreur", lambda t: f"{t['data'][0]}/{t['data'][1]}")
    row("Exercices avec des recherches Internet (total)", lambda t: f"{t['with']} ({t['lookups']})")
    row("Temps médian / p95 (s)", lambda t: f"{t['median']:.2f} / {t['p95']:.2f}")
    for c in sorted({c for t in tables for c in t["cats"]}):
        row(c, lambda t: f"{sum(t['cats'][c])}/{len(t['cats'][c])}" if c in t["cats"] else "—")
    text = "\n".join(lines) + "\n"
    if a.md:
        open(a.md, "w", encoding="utf-8").write(text)
    print(text)
    if a.failures:
        for r in rows:
            if not r["ok"]:
                print("✗", r["id"], r["status"], r["turns"], "\n   ", [f for f, h in zip(r["facts"], r["hits"]) if not h],
                      "\n    →", r["text"][:a.failures].replace("\n", " / "))


def same_data(r):
    """The links, the ends and the failures read are those of the exercise."""
    d, p = r["data"], r["problem"].get("data") or {}
    links = lambda ls: {(frozenset(map(fold, x[:2])), x[2]) for x in ls}  # noqa: E731
    down = lambda ds: {frozenset(map(fold, x)) if isinstance(x, list) else fold(x) for x in ds}  # noqa: E731
    return (links(d["links"]) == links(p.get("links", [])) and fold(d["from"]) == fold(p.get("from") or "")
            and fold(d["to"]) == fold(p.get("to") or "") and down(d["down"]) == down(p.get("down", [])))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("run")
    s.add_argument("--profile", default="zenith")
    s.add_argument("--level")
    s.add_argument("--out", required=True)
    s.add_argument("--questions", default=os.path.join(ROOT, "eval", "reasoning.jsonl"))
    s.add_argument("--random", type=int)
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--limit", type=int)
    s.add_argument("--code", default=ROOT)
    s.add_argument("--weights", default=os.path.join(ROOT, "runs", "big-sft2"))
    s.add_argument("--history-aware", action="store_true", help="the tree's research_for takes the history")
    s.set_defaults(f=run)
    s = sub.add_parser("score")
    s.add_argument("results", nargs="+")
    s.add_argument("--md")
    s.add_argument("--failures", type=int, default=0, help="show the last file's wrong answers, cut at N characters")
    s.set_defaults(f=score)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
