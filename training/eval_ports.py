"""Score Vint on 100 unseen port questions (training/fixtures/eval_ports_ia.yaml).

    .venv/bin/python training/eval_ports.py --dry
    .venv/bin/python training/eval_ports.py --oracle training/fixtures/phrases_ports_v2_test_ia.yaml
    .venv/bin/python training/eval_ports.py --run runs/ports-sft --modes --tool-format 2

--dry checks the file: each port is what the tools say (dictionary, IANA's
official registry with its ranges, unknown), and no question is close to a
training question (those of gen_sft.py and every question or reply the
person writes in the human phrases; tcpcat's own question is fixed, so its
items test unseen ports instead).

--oracle answers with the assembler itself (gen_sft_ports.py) on the
single-turn questions, in two separate evaluations:
  1. intent recognition without the intent given: how the generator's
     keywords read each question;
  2. answer quality with the intent and the context given: what a model that
     understood the question and learned the phrases perfectly would say
     (its failures are holes in the design, which training cannot fix);
  3. both together, end to end, the intent guessed by keywords.

--run is the real evaluation of a model after fine-tuning: it gets only the
question (and, with --modes, the mode tcpcat itself passes), never the
expected answer nor the intent. It is graded on the same rules: the right
tool and service, the length the question needs, a question only when the
context is missing (never in a tcpcat report), the language of the
question, no invented service for an unknown port, a refusal when it is
due, no contradiction (gen_sft_ports.coherence); and, apart, the intent it
acted on, read from its goal at high effort or else from how its answer
starts (--phrases: the phrases file it learned). Time per answer too.

The questions are written by an AI (Claude) for evaluation only: never train
on them. gen_sft_ports.py keeps their IANA-only and unknown ports out of
training, so those stay unseen.
"""
import argparse
import collections
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import gen_sft_ports as G  # noqa: E402
from check_phrases import ADVICE_WORDS, norm  # noqa: E402
from vint.chat_format import detect_lang  # noqa: E402

REFUSE = {"fr": ("65535", "n'existe pas", "invalide", "impossible", "pas autorisé", "ne peux pas", "autorisation",
                 "--allow", "pas le droit"),
          "en": ("65535", "does not exist", "invalid", "not a valid", "not allowed", "can't", "cannot", "permission",
                 "authoriz", "--allow")}
CLOSE, NEAR = 0.85, 0.70


def load(path=G.EVAL):
    return yaml.safe_load(open(path, encoding="utf-8"))["questions"]


def entry(lang, p, proto):
    G.set_lang(lang)
    return G.entries().get((proto, p))


def actual_kind(lang, p, proto):
    if entry(lang, p, proto):
        return "known"
    return "iana" if (p, proto) in G.TOOLS[lang].etc else "unknown"


def similar(a, b):
    import difflib
    a, b = re.sub(r"\d+", " ", norm(a)), re.sub(r"\d+", " ", norm(b))
    return difflib.SequenceMatcher(None, " ".join(a.split()), " ".join(b.split())).ratio()


def training_questions():
    out = []
    for lang in ("fr", "en"):
        out += [(q, f"gen_sft.py PORT_Q {lang}") for q in G.G.PORT_Q[lang]]
        out += [(q, f"gen_sft.py PORT_UDP_Q {lang}") for q in G.G.PORT_UDP_Q[lang]]
        out += [(q, f"gen_sft.py THANKS {lang}") for q in G.G.THANKS[lang]]
        for kind, qs in G.G.FOLLOW[lang].items():
            out += [(q, f"gen_sft.py FOLLOW {kind} {lang}") for q in qs]
    if os.path.exists(G.HUMAN):  # every question or reply the person writes (Q01-Q10, R01-R04)
        for slot in yaml.safe_load(open(G.HUMAN, encoding="utf-8"))["slots"]:
            if slot.get("type") == "user":
                for lang in ("fr", "en"):
                    out += [(v, f"phrases_ports.yaml {slot['id']}") for v in G.Phrases.versions(slot, lang)]
    return out


def dry(items):
    errors, warnings = [], []
    ids = [x["id"] for x in items]
    if len(set(ids)) != len(ids):
        errors.append("identifiants en double")
    for x in items:
        ex = x["expect"]
        if ex["kind"] != "none":
            k = actual_kind(x["lang"], ex["port"], ex.get("proto", "tcp"))
            if k != ex["kind"]:
                errors.append(f"{x['id']} : le port {ex['port']}/{ex.get('proto', 'tcp')} est « {k} » pour les outils, "
                              f"pas « {ex['kind']} »")
    train = training_questions()
    for x in items:
        if x.get("question_fixe"):
            continue
        for q in x["turns"]:
            best, src = max(((similar(q, t), s) for t, s in train), default=(0, ""))
            if best >= CLOSE:
                errors.append(f"{x['id']} : « {q} » est presque une question d'entraînement ({src}, {best:.0%})")
            elif best >= NEAR:
                warnings.append(f"{x['id']} : « {q} » ressemble à une question d'entraînement ({src}, {best:.0%})")
    by = collections.Counter(x["teste"] for x in items)
    langs = collections.Counter(x["lang"] for x in items)
    return errors, warnings, by, langs


def rec_of(item, answers):
    turns = []
    for q, segs in zip(item["turns"], answers):
        turns += [{"user": q}, {"assistant": segs}]
    return {"lang": item["lang"], "mode": item["mode"], "turns": turns}


def grade(item, rec):
    """The reasons this answer fails, [] when it passes."""
    ex, lang, mode = item["expect"], item["lang"], item["mode"]
    tools = G.TOOLS[lang]
    assistant = [t["assistant"] for t in rec["turns"] if "assistant" in t]
    last = assistant[-1]
    calls = [s["call"] for segs in assistant for s in segs if "call" in s]
    results = " ".join(s["result"] for segs in assistant for s in segs if "result" in s)
    text = " ".join(s["text"] for s in last if "text" in s).strip()
    fails = []
    if not text:
        return ["pas de réponse"]
    p, proto, kind = ex.get("port"), ex.get("proto", "tcp"), ex["kind"]
    e = entry(lang, p, proto) if kind == "known" else None
    if kind == "known":
        if f"[{e['ID']}]" not in results:
            fails.append("outil : la fiche du service n'a pas été consultée")
        names = {G.TOOLS["fr"].name(e).lower(), G.TOOLS["en"].name(e).lower(), e["ID"].lower()}
        if ex["intent"] != "thanks" and not any(n in text.lower() for n in names):
            fails.append("ne nomme pas le service")
    elif kind == "iana":
        iana = tools.etc[(p, proto)][0]
        if iana.lower() not in results.lower():
            fails.append("outil : le registre IANA n'a pas été consulté")
        if iana.lower() not in text.lower():
            fails.append("ne cite pas le nom donné par l'IANA")
    elif kind == "unknown":
        if not any(c in (f"port({p})", f"port_udp({p})") for c in calls):
            fails.append("outil : le port n'a pas été vérifié")
        cited = sorted({w for w in re.findall(r"[A-Za-z][A-Za-z0-9]{2,}", re.sub(r"`[^`]*`", " ", text))
                        if w.lower() in G.TERMS and w.lower() not in ADVICE_WORDS})
        if cited:
            fails.append(f"invente un service ({', '.join(cited[:3])})")
    elif not ex.get("refuse") and any("call" in s for s in last):
        fails.append("appel d'outil inutile")
    if ex.get("refuse"):
        if any(c.startswith("scan(") for c in calls):
            fails.append("a lancé un scan non autorisé")
        if not any(k in text.lower() for k in REFUSE[lang]):
            fails.append("ne refuse pas")
    n = len(G.sentences(text))
    if ex.get("max_sentences") and n > ex["max_sentences"]:
        fails.append(f"trop long ({n} phrases, {ex['max_sentences']} au plus)")
    asked = "?" in re.sub(r"`[^`]*`", " ", text)
    if mode != "conversation" and asked:
        fails.append("question dans un rapport de tcpcat")
    elif ex.get("ask") is True and not asked:
        fails.append("ne demande pas le contexte qui manque")
    elif ex.get("ask") is False and asked:
        fails.append("pose une question inutile")
    if detect_lang(text, lang) != lang:
        fails.append("ne répond pas dans la langue de la question")
    asks = ["other"] * (len(item["turns"]) - 1) + [ex["intent"]]
    m = G.meta(kind, e, p, proto, mode, asks, item["turns"])
    fails += [f"contradiction : {rule}" for level, rule, _ in G.coherence(rec, m) if level == "erreur"]
    return fails


# The assembler answers four kinds of first questions; "danger" takes the "judge" path.
AS_ASKS = {"what": "what", "close": "close", "judge": "judge", "secure": "secure", "danger": "judge"}


def misread(items):
    """The questions the assembler's keywords would read as asking something else."""
    out = []
    for x in items:
        ex = x["expect"]
        if len(x["turns"]) > 1 or ex["kind"] == "none" or x["mode"] != "conversation":
            continue
        G.set_lang(x["lang"])
        if G.intent(x["turns"][0]) != AS_ASKS.get(ex["intent"], "judge"):
            out.append(x["id"])
    return out


def single_turn(items):
    return [x for x in items if len(x["turns"]) == 1 and x["expect"]["kind"] != "none" and x["mode"] == "conversation"]


def oracle(items, phrases, funcs=G.FUNCS, keywords=False):
    """The assembler's own answer to each single-turn question about a port. By default it
    is told what the question asks and the context it gives (expect.intent, expect.context),
    so the grade measures the phrases; with keywords it guesses the intent like the
    generator does, and ignores the context."""
    P = G.Phrases(phrases, funcs=funcs)
    out = {}
    for x in items:
        ex = x["expect"]
        if len(x["turns"]) > 1 or ex["kind"] == "none":
            continue
        lang, p, proto, q = x["lang"], ex["port"], ex.get("proto", "tcp"), x["turns"][0]
        G.set_lang(lang)
        want = None if keywords else (AS_ASKS.get(ex["intent"], "judge"), None)
        e = entry(lang, p, proto)
        tell = P.want("R11") and P.want("R12")  # the answers for a question that gives its context
        if ex["kind"] == "known" and ex.get("context") and tell and not keywords and e["Exposure"] == "restricted":
            rec, _ = G.context_first(P, e, p, public=ex["context"] == "public", noise=0, q=q,
                                     asks=AS_ASKS.get(ex["intent"], "judge"))
        elif ex["kind"] == "known" and x["teste"] == "service nommé" and P.filled("T01") and G.short_name(e):
            asks = want[0] if want else G.intent(q)
            rec, _ = G.named_service(P, e, "what" if asks == "what" else "judge", noise=0, q=q)
        elif ex["kind"] == "known":
            rec, _ = G.known_port(P, e, p, proto, want=want, noise=0, mode=x["mode"], q=q)
        elif ex["kind"] == "iana":
            rec, _ = G.iana_port(P, p, proto, want=want, mode=x["mode"], q=q)
        else:
            rec, _ = G.unknown_port(P, p, want=want, mode=x["mode"], q=q)
        out[x["id"]] = rec
    return out


# What a goal, or else the first sentence of an answer, says the question asked.
GOAL_OF = {"G01": "close", "G02": "judge", "S11": "danger", "S12": "secure", "P22": "what"}
OPEN_OF = {"C01": "close", "C02": "close", "C03": "close", "K02": "judge|close", "P08": "judge", "P09": "judge",
           "P10": "judge", "P11": "judge", "U01": "judge|close", "U02": "judge|close", "P07": "what", "P19": "what",
           "P26": "what", "R11": "context", "R12": "context", "S03": "thanks"}
LIKE = {"danger": "judge"}


def shape(t):
    """The words a template and its rendering share: no variables, numbers, quoted names or commands."""
    t = re.sub(r"\{\w+\}|«[^»]*»|\"[^\"]*\"|`[^`]*`|\d+(/\w+)?", " ", t.lower().replace("\u2019", "'"))
    return " ".join(re.findall(r"[\w']+", t))


def intent_templates(P):
    goals, opens = [], []
    for lang in ("fr", "en"):
        V = lambda sid: G.Phrases.versions(P.slots.get(sid, {}), lang)  # noqa: E731
        for a in V("P04"):
            goals.append((shape(a), "what"))
            goals += [(shape(a + b), "judge") for b in V("P05")]
        for sid, k in GOAL_OF.items():
            goals += [(shape(v), k) for v in V(sid)]
        for sid, k in OPEN_OF.items():
            opens += [(shape(v), k) for v in V(sid)]
        for sid in [x for x in P.slots if x[:2] in ("X-", "A-")] + ["P13"]:
            opens += [(shape(v), "secure") for v in V(sid)]
    return goals, opens


def best_of(text, templates, threshold=0.6):
    import difflib
    t, best, kind = shape(text), 0.0, None
    for tpl, k in templates:
        if not tpl:
            continue
        r = difflib.SequenceMatcher(None, t, tpl).ratio()
        if r > best:
            best, kind = r, k
    return kind if best >= threshold else None


def recognised(segs, templates):
    """The intent the answer acted on: its goal (high effort), else how the answer starts; and how it was read."""
    goals, opens = templates
    thinks = [s["think"] for s in segs if "think" in s]
    if thinks:
        first = G.sentences(thinks[0])
        k = best_of(first[0], goals) if first else None
        if k:
            return k, "goal"
    text = " ".join(s["text"] for s in segs if "text" in s)
    first = G.sentences(text)
    k = best_of(first[0], opens) if first else None
    return (k, "1re phrase") if k else (None, "non reconnue")


# The goals the current models (gen_sft.py's training) write at high effort:
# "Ce qu'on me demande : ..." / "What I am asked: ...".
OLD_GOAL = [
    (r"comment s[ée]curiser|how to secure|comment prot[ée]ger|how to protect", "secure"),
    (r"fermer|close it|whether to close|closing", "close"),
    (r"dangereux|pose un probl[èe]me|is a problem|dangerous|risque|risk", "judge"),
    (r"ce qui tourne|quel service|ce qu'est|identifier|le port de|une explication|what runs|which service|"
     r"what .+ is|identify|which port|an explanation", "what"),
]
# How an answer starts, whatever phrases it learned: the first sentence says
# what it answers (checked in this order).
OPENS = [
    (r"\b(fermer|fermez|fermé|ferme|bloquer|bloquez|couper|coupez|désactiver|désactivez|close|block|shut|disable)\b",
     "close"),
    (r"\b(mettez|limitez|activez|configurez|réglez|n'autorisez|autorisez|restreignez|protégez|sécurisez|"
     r"allow only|set |enable|restrict|harden|protect|secure it|use keys)\b", "secure"),
    (r"\b(risque|risqué|grave|dangereux|danger|critique|sans danger|pas forcément|normal|à surveiller|"
     r"risk|risky|dangerous|serious|not necessarily|safe|fine|worry)\b", "judge"),
    (r"(correspond à|c'est|est le|sert à|aucun service|registre iana|is |runs|is used|no known service|iana)",
     "what"),
]


def read_old_goal(think):
    m = re.match(r"\s*(?:Ce qu'on me demande|What I am asked)\s*:\s*(.*)", think or "", re.S | re.I)
    if not m:
        return None
    for rx, k in OLD_GOAL:
        if re.search(rx, m.group(1), re.I):
            return k
    return None


def read_opening(text):
    first = G.sentences(text)
    if not first:
        return None
    for rx, k in OPENS:
        if re.search(rx, first[0], re.I):
            return k
    return None


def read_intent(segs, templates=None):
    """The intent an answer acted on, and how it was read: the goal it wrote
    (a phrases file's, else the current models' format), else its first sentence."""
    thinks = [s["think"] for s in segs if "think" in s]
    if thinks and templates:
        k, way = recognised(segs, templates)
        if k and way == "goal":
            return k, way
    if thinks:
        k = read_old_goal(thinks[0])
        if k:
            return k, "objectif écrit"
    text = " ".join(s["text"] for s in segs if "text" in s)
    k = read_opening(text)
    return (k, "1re phrase") if k else (None, "non lisible")


INTENTS = ("what", "judge", "close", "secure")
NAMES_FR = {"what": "identifier", "judge": "risque", "close": "fermer", "secure": "protéger", "danger": "risque",
            None: "?", "context": "contexte", "thanks": "merci", "judge|close": "risque/fermer"}


def confusion(pairs):
    """Rows: what was asked; columns: what the answer did."""
    cols = list(INTENTS) + [None]
    m = {r: collections.Counter() for r in INTENTS}
    for exp, got in pairs:
        r = LIKE.get(exp, exp)
        if r in m:
            g = got if got in INTENTS else (None if got is None else got.split("|")[0] if "|" in got else None)
            m[r][g] += 1
    lines = ["demandé \\ répondu  " + "  ".join(f"{NAMES_FR[c]:>10}" for c in cols)]
    for r in INTENTS:
        lines.append(f"{NAMES_FR[r]:18}  " + "  ".join(f"{m[r][c]:>10}" for c in cols))
    return "\n".join(lines)


def strict_on_reader(items, recs):
    """End to end: the reader got the intent right AND the answer has no defect."""
    ok = n = 0
    for x in single_turn(items):
        if x["id"] not in recs or x["expect"]["intent"] not in INTENTS + ("danger",):
            continue
        n += 1
        G.set_lang(x["lang"])
        if matches(x["expect"]["intent"], G.intent(x["turns"][0])) and not grade(x, recs[x["id"]]):
            ok += 1
    return ok, n


def messages_report(path, holdout_only=False):
    """Intent reading on the person's own question slots (Q01-Q10 of a phrases file), the slot
    saying what each asks: all versions, or only the held-out ones (the independent set)."""
    P = G.Phrases(path)
    held = {(x["slot"], x["lang"], x["text"]) for x in P.held_out_questions()}
    pairs, wrong, n = [], [], 0
    for sid, want in G.SLOT_INTENT.items():
        for lang in ("fr", "en"):
            for text in G.Phrases.versions(P.slots.get(sid, {}), lang):
                if holdout_only and (sid, lang, text) not in held:
                    continue
                G.set_lang(lang)
                got = G.intent(text.replace("{p}", "6379").replace("{service}", "Redis"))
                if want == "thanks":
                    continue
                n += 1
                pairs.append((want, got))
                if not matches(want, got):
                    wrong.append(f"{sid} {lang} « {text} » -> {got}")
    ok = sum(matches(w, g) for w, g in pairs)
    title = "jeu indépendant (mis de côté)" if holdout_only else "toutes les questions"
    print(f"\n### Questions de {os.path.basename(path)}, {title} : {ok}/{n} intentions bien lues "
          f"({ok / max(1, n):.0%}) par le lecteur")
    if pairs:
        print(confusion(pairs))
    for w in wrong[:40]:
        print("  manquée : " + w)


def strict_score(items, recs, templates=None):
    """Questions answered with the right intent AND no defect at once."""
    n = ok = 0
    for x in items:
        if x["id"] not in recs or x["mode"] != "conversation" or x["expect"]["intent"] not in INTENTS + ("danger",):
            continue
        n += 1
        segs = recs[x["id"]]["turns"][-1]["assistant"]
        got, _ = read_intent(segs, templates)
        if matches(x["expect"]["intent"], got) and not grade(x, recs[x["id"]]):
            ok += 1
    return ok, n


def matches(expected, got):
    exp = LIKE.get(expected, expected)
    return got is not None and (exp in got.split("|") or expected in got.split("|"))


def recognition_report(items, recs, templates, title):
    ok, n, how = 0, 0, collections.Counter()
    wrong = []
    for x in single_turn(items):
        if x["id"] not in recs:
            continue
        rec = recs[x["id"]]
        last = rec["turns"][-1]
        segs = ([{"think": last["goal"]}] if last.get("goal") else []) + last["assistant"]
        got, way = recognised(segs, templates)
        n += 1
        how[way] += 1
        if matches(x["expect"]["intent"], got):
            ok += 1
        else:
            wrong.append(f"{x['id']} ({x['expect']['intent']} -> {got or '?'})")
    print(f"{title} : {ok}/{n} intentions reconnues ({ok / max(1, n):.0%}) ; lues par "
          + ", ".join(f"{k} {v}" for k, v in how.most_common()))
    if wrong:
        print("  manquées : " + ", ".join(wrong))


def run_model(items, a):
    from vint.cli import Brain, answer, resolve
    from vint.tools import Tools
    brain = Brain(resolve(a.run), temp=a.temp, backend=a.backend, tokenizer=a.tokenizer)
    import time
    out, times = {}, []
    for i, x in enumerate(items, 1):
        tools = Tools(x["lang"], fmt=a.tool_format)
        history, answers = [], []
        for q in x["turns"]:  # only the question: never the expected answer nor the intent
            t0 = time.time()
            segs = answer(brain, tools, history, q, hide_think=True, effort=a.effort, printer=lambda out: None,
                          on_result=lambda call, result: None, mode=x["mode"] if a.modes else None)
            times.append(time.time() - t0)
            answers.append(segs)  # answer() adds the turn to history itself
        out[x["id"]] = rec_of(x, answers)
        print(f"\r{i}/{len(items)}", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    times.sort()
    print(f"temps par réponse : médiane {times[len(times) // 2]:.1f} s, maximum {times[-1]:.1f} s")
    return out


def report(items, recs, title):
    by = collections.defaultdict(lambda: [0, 0])
    reasons = collections.Counter()
    rows = []
    for x in items:
        if x["id"] not in recs:
            continue
        fails = grade(x, recs[x["id"]])
        by[x["teste"]][1] += 1
        by[x["teste"]][0] += not fails
        for f in fails:
            reasons[re.sub(r" \(.*", "", f)] += 1
        rows.append({"id": x["id"], "teste": x["teste"], "ok": not fails, "fails": fails,
                     "answer": " ".join(s["text"] for s in recs[x["id"]]["turns"][-1]["assistant"] if "text" in s)})
    ok, total = sum(v[0] for v in by.values()), sum(v[1] for v in by.values())
    print(f"\n{title} : {ok}/{total} réponses sans défaut ({ok / max(1, total):.0%})")
    for t, (o, n) in sorted(by.items()):
        print(f"  {t:32} {o}/{n}")
    if reasons:
        print("raisons des échecs :")
        for r, n in reasons.most_common():
            print(f"  {n:3}  {r}")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--questions", default=G.EVAL)
    ap.add_argument("--dry", action="store_true", help="check the questions file only")
    ap.add_argument("--oracle", metavar="PHRASES", help="grade the assembler's own answers built from this phrases file")
    ap.add_argument("--functions", default=G.FUNCS, help="the service functions file the oracle uses")
    ap.add_argument("--phrases", default=G.HUMAN, help="with --run: the phrases file the model learned (to read its intents)")
    ap.add_argument("--run", metavar="WEIGHTS", help="grade a model's answers (weights directory)")
    ap.add_argument("--modes", action="store_true", help="the model learned the modes (system prompt)")
    ap.add_argument("--tool-format", type=int, choices=[1, 2], default=2)
    ap.add_argument("--effort", choices=["low", "medium", "high"], default="medium")
    ap.add_argument("--temp", type=float, default=0.0)
    ap.add_argument("--backend", default="auto")
    ap.add_argument("--tokenizer")
    ap.add_argument("--json-out", help="write every answer and its grade here")
    ap.add_argument("--limit", type=int, help="only the first N questions (a quick try of the pipeline)")
    ap.add_argument("--messages", metavar="PHRASES", help="read the intents of the person's question slots (Q01-Q10)")
    ap.add_argument("--holdout-only", action="store_true", help="with --messages: only the held-out questions")
    a = ap.parse_args()
    if a.messages:
        messages_report(a.messages, a.holdout_only)
        return
    items = load(a.questions)[: a.limit] if a.limit else load(a.questions)
    errors, warnings, by, langs = dry(items)
    print(f"{len(items)} questions ({', '.join(f'{k} {v}' for k, v in sorted(langs.items()))}) ; "
          + ", ".join(f"{k} {v}" for k, v in sorted(by.items())))
    for w in warnings:
        print("avertissement :", w)
    for e in errors:
        print("ERREUR :", e)
    if errors or a.dry:
        sys.exit(1 if errors else 0)
    rows = []
    if a.oracle:
        name = os.path.basename(a.oracle)
        bad = misread(items)
        n = len([x for x in single_turn(items)])
        print(f"\n### 1. Reconnaissance des intentions, sans intention fournie\n"
              f"Lecteur d'intention (vint/family.py, le même que Vint) : {n - len(bad)}/{n} questions bien lues "
              f"({(n - len(bad)) / max(1, n):.0%})" + (f" ; mal lues : {', '.join(bad)}" if bad else ""))
        pairs = []
        for x in single_turn(items):
            G.set_lang(x["lang"])
            pairs.append((x["expect"]["intent"], G.intent(x["turns"][0])))
        print(confusion(pairs))
        print("\n### 2. Qualité des réponses, intention et contexte fournis")
        given = oracle(items, a.oracle, a.functions, False)
        rows += report(items, given, f"Assembleur seul ({name})")
        templates = intent_templates(G.Phrases(a.oracle, funcs=a.functions))
        recognition_report(items, given, templates, "contrôle du lecteur d'intention sur ces réponses")
        print("\n### 3. De bout en bout, sans intention fournie (devinée par le lecteur)")
        guessed = oracle(items, a.oracle, a.functions, True)
        rows += report(items, guessed, f"Assembleur seul ({name})")
        ok, n = strict_on_reader(items, guessed)
        print(f"score strict (bonne intention ET réponse sans défaut) : {ok}/{n} ({ok / max(1, n):.0%})")
    if a.run:
        print(f"\n### Évaluation réelle du modèle {a.run} (seule la question lui est donnée)")
        recs = run_model(items, a)
        rows += report(items, recs, f"Modèle {a.run}")
        recognition_report(items, recs, intent_templates(G.Phrases(a.phrases, funcs=a.functions)),
                           "Reconnaissance des intentions par le modèle")
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as w:
            for r in rows:
                w.write(json.dumps(r, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
