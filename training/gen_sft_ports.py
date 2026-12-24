"""Port conversations for fine-tuning, assembled from a phrases file.

Everything Vint learns to write here (its reasoning, its high-effort goal
and check, its answers) comes from training/human/phrases_ports.yaml and
training/human/services_fonction.yaml, which a person writes. Facts come from
really running the tools, in tool format 2 (tcpcat's dictionary with its
corrections and the service category, the IANA registry). The user questions
are those of gen_sft.py, tcpcat's own question (cmd/tcpcat/aivint.go) and the
questions and replies the person writes in the phrases file: context, never
learned (their loss mask is 0). No question of the evaluation set
(fixtures/eval_ports_ia.yaml) ever reaches training: its ports are held out
and --out refuses a user turn close to one of its questions.

Three modes, written in the system prompt (vint/chat_format.py MODES):
- conversation: a person asks. The first sentence answers the question, and
  the answer is as long as the question needs: "what is it" gets the
  service, what it does and, for a private service, that it must stay
  private (3 sentences at most, no advice nobody asked for); "is it
  serious" and "should I close it" get the direct answer, then advice that
  fits the service (X-<id>), else its category (A-<category>), else the
  generic P13 + P14/P15; "how do I protect it" gets the advice first. When
  who should reach a restricted service decides the answer, Vint says so
  (K02) and asks (K-<id>, else K01); once the person says (R01/R02), or when
  the question already says it (R03/R04), Vint answers (R11/R12) with the
  advice for that use (X-<id>-public / X-<id>-interne, A-<category>-...),
  and keeps it for the rest of the conversation: it never asks again.
- report: tcpcat --ai, a short finding (3 sentences at most), never a question.
- analysis: tcpcat --ai-deep, the detailed reading (open port versus presumed
  service L01, local versus internet exposure L02, why P30), never a question.

The person's own questions (Q01-Q10), when the phrases file has them, carry
their intent with them: Vint learns what a question asks from how people
really put it, misspelt, abbreviated or indirect, not from keywords.

The goal says what was asked (G01 "should I close it", G02 judging an
unidentified port, S11/S12 the two kinds of follow-up; else P04, P22, S07).
No sentence is used twice in a conversation when the slot has another
version. Every assembled conversation goes through coherence(): a port that
is not the service's, a risk level or an exposure the tool contradicts, a
cleartext claim for an encrypted service, a question in a tcpcat report, an
answer longer than the question needs, two sentences saying the same thing.

    .venv/bin/python training/gen_sft_ports.py --preview
    .venv/bin/python training/gen_sft_ports.py --phrases training/fixtures/phrases_ports_v2_test_ia.yaml --preview
    .venv/bin/python training/gen_sft_ports.py --check        # every conversation through coherence()
    .venv/bin/python training/gen_sft_ports.py --out data/sft_ports.jsonl

Training data is written only from the two human files, when they declare
`provenance: humain`, no sentence in them is close to a text made by an AI
tool (see human/check_phrases.py) and coherence() finds no error. Any other
phrases file can only be previewed or checked.
"""
import argparse
import collections
import datetime
import difflib
import hashlib
import json
import os
import random
import re
import sys

import numpy as np
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "human"))
sys.path.insert(0, os.path.dirname(HERE))
import gen_sft as G  # noqa: E402  (the questions: context, never learned)
from noise import noisy  # noqa: E402
from vint.tools import EXPO, RISK, Tools  # noqa: E402
from vint.chat_format import detect_lang  # noqa: E402
import check_phrases  # noqa: E402

HUMAN = os.path.join(HERE, "human", "phrases_ports.yaml")
EVAL = os.path.join(HERE, "fixtures", "eval_ports_ia.yaml")
FUNCS = os.path.join(HERE, "human", "services_fonction.yaml")
TOOLS = {lang: Tools(lang, fmt=2) for lang in ("fr", "en")}
SEVERE = {"high", "critical"}
LANG = "fr"
R = random.Random(21)
NR = np.random.default_rng(22)

# tcpcat's own question to Vint, word for word (cmd/tcpcat/aivint.go)
REPORT_Q = {"fr": "Mon scan montre {p}/tcp ouvert. Que dois-je en penser ?",
            "en": "My scan shows {p}/tcp open. What should I make of it?"}

CLOSE_W = {"fr": ("fermer",), "en": ("close",)}
JUDGE_W = {"fr": ("grave", "dangereux", "penser", "risqué", "inquiét"),
           "en": ("bad", "dangerous", "make of it", "worry", "risky")}
SCAN_W = {"fr": ("scan", "ouvert"), "en": ("scan", "open")}

# The person's own questions (phrases file, section N), by what they ask; used
# instead of gen_sft.py's in USER_Q of the conversations once written.
QSLOT = {"what": "Q01", "judge": "Q02", "close": "Q03", "secure": "Q04"}
# V7: once a slot is written, every question of that kind is the person's
# own (gen_sft.py's were written with an AI: they only fill the kinds the
# person has not written yet, and --check counts them).
USER_Q = 1.0
# What each of the person's question slots asks (the slot says it, not keywords).
SLOT_INTENT = {"Q01": "what", "Q02": "judge", "Q03": "close", "Q04": "secure", "Q05": "what", "Q06": "judge",
               "Q07": "danger", "Q08": "secure", "Q09": "close", "Q10": "thanks"}
# Share of the versions of each of the person's question slots kept out of
# training, the same ones every time: the independent set that measures
# whether Vint understands questions it never saw (--export-holdout).
HOLDOUT = 0.2
BALANCE = ("what", "judge", "close", "secure")
Q_SOURCE = collections.Counter()
ADVICE_FROM = collections.Counter()

# How people shorten or misspell questions about ports, on top of noise.py
# (only ever applied to the person's side of the conversation).
SLANG = {"fr": [(r"\ble port (\d+)", (r"le \1", r"port \1", r"le port \1")), (r"\bInternet\b", ("internet", "le net", "Internet")),
                (r"\bserveur\b", ("serv", "srv", "serveur")), (r"\bdois-je\b", ("je dois", "dois je", "jdois")),
                (r"\bfermer\b", ("fermé", "fermer", "couper")), (r"\best-il\b", ("est il", "il est")),
                (r"\bc'est grave\b", ("c grave", "cest grave", "c'est grave")), (r"\bqu'est-ce qui\b", ("qu'est ce qui", "kes qui"))],
         "en": [(r"\bport (\d+)", (r"port \1", r"\1")), (r"\binternet\b", ("the net", "internet", "the web")),
                (r"\bshould I\b", ("should i", "shud i", "do i need to")), (r"\bserver\b", ("server", "box", "srv")),
                (r"\bdangerous\b", ("dangerous", "dangerus", "risky")), (r"\bwhat is\b", ("whats", "what's", "wat is"))]}


def set_lang(lang):
    global LANG
    LANG = lang


def T():
    return TOOLS[LANG]


def tool(call):
    return {"call": call}, {"result": T().call(call)}


def name_of(e):
    return T().name(e)


def lower_first(s):
    return s[:1].lower() + s[1:] if s and not s[:2].isupper() else s


def end(s):
    return s if s.endswith((".", "!", "?", ")", "…", "⟧")) else s + "."


def join(parts):
    return " ".join(end(x) for x in parts if x)


def first_sentence(t):
    """The main measure of an advice: its first sentence (tcpcat --ai stays at three)."""
    if not t:
        return t
    return re.split(r"(?<=[.!?…])\s+(?=[A-ZÀ-ÖØ-Þ«(`\"])", t.strip(), maxsplit=1)[0]


def n_sentences(t):
    return len(sentences(t)) if t else 0


def slang(q):
    for pat, subs in SLANG[LANG]:
        if re.search(pat, q, re.I) and NR.random() < 0.5:
            q = re.sub(pat, subs[NR.integers(len(subs))], q, count=1, flags=re.I)
    return q


def intent(q):
    """What the question asks for, so the answer starts with it: close, secure, judge or what.
    The same reading as Vint's own at run time (vint/family.py, intent_of)."""
    from vint.family import intent_of
    k = intent_of(q)
    return k if k in ("close", "secure", "judge") else "what"


def from_scan(q):
    ql = q.lower()
    return any(w in ql for w in SCAN_W[LANG])


class Phrases:
    def __init__(self, path, placeholders=False, funcs=FUNCS):
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        self.slots = {s["id"]: s for s in data["slots"]}
        self.provenance = str(data.get("provenance") or "").strip()
        self.placeholders = placeholders
        self.rng = random.Random(23)
        self.used = set()
        self.holes = collections.Counter()
        self.funcs, self.funcs_provenance = {}, ""
        self.holdout = self._holdout()
        if funcs and os.path.exists(funcs):
            with open(funcs, encoding="utf-8") as f:
                fd = yaml.safe_load(f) or {}
            self.funcs_provenance = str(fd.get("provenance") or "").strip()
            self.funcs = {s["id"]: s for s in fd.get("services") or []}

    @staticmethod
    def versions(slot, lang):
        return [v.replace("\u2019", "'").strip() for v in (slot.get(lang) or []) if v and v.strip()]

    def _holdout(self):
        """(slot, lang, text) of the question versions kept out of training: HOLDOUT of each
        user slot with five versions or more, chosen by a hash (stable, not by hand)."""
        out = set()
        for sid, s in self.slots.items():
            if s.get("type") != "user":
                continue
            for lang in ("fr", "en"):
                vs = self.versions(s, lang)
                if len(vs) < 5:
                    continue
                ranked = sorted(vs, key=lambda x: hashlib.sha1(f"{sid}|{x}".encode()).hexdigest())
                out |= {(sid, lang, x) for x in ranked[:max(1, round(len(vs) * HOLDOUT))]}
        return out

    def held_out_questions(self):
        return [{"slot": sid, "lang": lang, "intent": SLOT_INTENT.get(sid, "?"), "text": text}
                for sid, lang, text in sorted(self.holdout)]

    def start(self):
        """A new conversation: every version is available again."""
        self.used = set()

    def filled(self, sid):
        return sid in self.slots and bool(self.versions(self.slots[sid], LANG))

    def want(self, sid):
        """Use this slot: it is filled, or the preview shows where its text will go."""
        return self.filled(sid) or self.placeholders

    def has(self, sid):
        """Like want(), for slots that exist only when the file adds them (X-<id>, K-<id>)."""
        return sid in self.slots and self.want(sid)

    def __call__(self, sid, avoid=None, **v):
        """A version of the slot, filled in; avoid: a pattern the next sentence already says
        (a version without it is taken when there is one)."""
        if not self.filled(sid):
            if self.placeholders:
                self.holes[sid] += 1
                return f"⟦{sid}⟧"
            raise KeyError(f"phrase {sid} is empty")
        vs = self.versions(self.slots[sid], LANG)
        vs = [x for x in vs if (sid, LANG, x) not in self.holdout] or vs  # the independent set stays unseen
        if avoid is not None:
            vs = [x for x in vs if not avoid.search(x)] or vs
        fresh = [x for x in vs if (sid, x) not in self.used] or vs
        s = self.rng.choice(fresh)
        self.used.add((sid, s))
        out = re.sub(r"\{(\w+)\}", lambda m: v.get(m.group(1), m.group(0)), s)
        if re.search(r"\{\w+\}", out):
            raise ValueError(f"{sid}: variable left unfilled in {out!r}")
        return out

    def function(self, e, **v):
        """What the service does, in the person's words (services_fonction.yaml), or None."""
        text = str((self.funcs.get(e["ID"]) or {}).get(LANG) or "").replace("\u2019", "'").strip()
        if text:
            return re.sub(r"\{name\}", v.get("name", name_of(e)), text)
        if self.placeholders:
            self.holes[f"D-{e['ID']}"] += 1
            return f"⟦D-{e['ID']}⟧"
        return None

    def range_label(self, p):
        key = "systeme" if p < 1024 else "enregistree" if p < 49152 else "dynamique"
        return self.slots["P25"][f"{LANG}_plages"][key].strip()

    def missing_required(self):
        out = []
        for sid, s in self.slots.items():
            if s.get("facultatif"):
                continue
            if sid == "P25":
                ok = all((s.get(k) or {}).get(n, "").strip() for k in ("fr_plages", "en_plages")
                         for n in ("systeme", "enregistree", "dynamique"))
            else:
                ok = all(self.versions(s, lang) for lang in ("fr", "en"))
            if not ok:
                out.append(sid)
        return out


def cmds(p, proto):
    flag = "t" if proto == "tcp" else "u"
    return {"cmd_listen": f"`sudo ss -l{flag}np | grep :{p}`", "cmd_process": f"`sudo ss -l{flag}np`",
            "cmd_linux": f"`sudo ss -ltnp | grep :{p}`", "cmd_macos": f"`sudo lsof -nP -iTCP:{p} -sTCP:LISTEN`"}


def facts(e, p=None, proto="tcp"):
    v = {"name": name_of(e), "expo": EXPO[LANG][e["Exposure"]].split(" (")[0], "risk": RISK[LANG][e["Risk"]]}
    if p is not None:
        v.update(p=str(p), proto=proto, PROTO=proto.upper(), **cmds(p, proto))
    return v


def verdict(P, e, v, asked, avoid=None):
    if e["Exposure"] == "public":
        return P("P08", avoid, **v)
    if e["Exposure"] == "restricted":
        return P("P09", avoid, **v)
    return P("P10" if e["Risk"] in SEVERE and asked else "P11", avoid, **v)


def close_answer(P, e, v, avoid=None):
    sid = {"public": "C01", "restricted": "C02", "private": "C03"}[e["Exposure"]]
    return P(sid, avoid, **v) if P.want(sid) else verdict(P, e, v, True, avoid)


def unlike(text):
    """What the sentence before `text` should not say again: restricting who connects."""
    return RESTRICT[LANG] if text and RESTRICT[LANG].search(text) else None


CTX = {"public": "public", "internal": "interne"}


def advice(P, e, v, ctx=None):
    """The measure that fits this service, else its category, else the generic one; once the
    person has said who should reach it (ctx), the measure written for that use first."""
    if ctx:
        for sid, level in ((f"X-{e['ID']}-{CTX[ctx]}", "X-<id>-usage"), (f"A-{e['Category']}-{CTX[ctx]}", "A-<cat>-usage")):
            if P.has(sid):
                ADVICE_FROM[(ctx, level)] += 1
                return P(sid, **v)
    if P.has(f"X-{e['ID']}"):
        ADVICE_FROM[(ctx, "X-<id>")] += 1
        return P(f"X-{e['ID']}", **v)
    if P.want(f"A-{e['Category']}"):
        ADVICE_FROM[(ctx, "A-<cat>")] += 1
        return P(f"A-{e['Category']}", **v)
    if e["Exposure"] == "public":
        return None
    ADVICE_FROM[(ctx, "générique P13")] += 1
    return P("P13") + " " + lower_first(P("P14" if e["Exposure"] == "private" else "P15", **v))


def ask_slot(P, e):
    """The question Vint asks when who should reach the service decides the answer."""
    if P.has(f"K-{e['ID']}"):
        return f"K-{e['ID']}"
    return "K01" if P.want("K01") else None


def insecure(P, e):
    return P("P12") if e["Insecure"] else None


def describe(P, e, v, asks, scan=False, mode="conversation"):
    """The answer, as long as the question needs, its first sentence answering it
    (see the module docstring)."""
    head = P("P07", **v)
    if mode == "report":  # tcpcat --ai: three sentences at most, never a question
        a = first_sentence(advice(P, e, v)) if e["Exposure"] != "public" else None
        return join([verdict(P, e, v, True, unlike(a)), head, a])
    if mode == "analysis":  # tcpcat --ai-deep: the detailed reading
        a = advice(P, e, v)
        parts = [verdict(P, e, v, True, unlike(a)), head, P.function(e, **v)]
        if P.want("L01"):
            parts.append(P("L01", **v))
        if e["Exposure"] != "public" and P.want("L02"):
            parts.append(P("L02", **v))
        parts += [insecure(P, e), a]
        if e["Exposure"] != "public" and P.want("P30"):
            parts.append(P("P30", **v))
        return join(parts)
    if asks == "what":
        return join([head, P.function(e, **v), verdict(P, e, v, False) if e["Exposure"] == "private" else None])
    if asks == "secure":
        return join([advice(P, e, v) or verdict(P, e, v, True), head, insecure(P, e)])
    k = ask_slot(P, e) if e["Exposure"] == "restricted" else None
    if k:  # who should reach it decides: say so (K02), then ask; the advice waits (context_talk)
        who = ASK_WHO[LANG]  # without K02, a version that does not announce the question
        first = P("K02", **v) if P.want("K02") else close_answer(P, e, v, who) if asks == "close" \
            else verdict(P, e, v, True, who)
        return join([first, head, insecure(P, e), P(k, **v)])
    a = advice(P, e, v)
    first = close_answer(P, e, v, unlike(a)) if asks == "close" else verdict(P, e, v, True, unlike(a))
    return join([first, head, insecure(P, e), a])


def messy(q, noise):
    """The person's question as people type it: noise.py, sometimes with port slang first."""
    if noise and NR.random() < noise:
        q = noisy(slang(q) if NR.random() < 0.5 else q, LANG, NR)
    return q


def record(q, segs, goal=None, check=None, noise=0.3, mode="conversation"):
    q = messy(q, noise)
    t = {"assistant": segs}
    if goal:
        t["goal"] = goal
    if check:
        t["check"] = check
    return {"lang": LANG, "mode": mode, "turns": [{"user": q}, t]}


def questions(proto, want=None):
    qs = (G.PORT_Q if proto == "tcp" else G.PORT_UDP_Q)[LANG]
    if want is None:
        return qs
    asks, scan = want
    return [q for q in qs if intent(q) == asks and (scan is None or from_scan(q) == scan)] or qs


def ask_question(proto, p, want, mode, q=None, P=None, intents=("what", "judge", "close", "secure")):
    """The question and what it asks: tcpcat's own in its two modes, else a person's. The
    person's own questions (Q01-Q04) say what they ask by their slot; gen_sft.py's by keywords.
    q forces the question (eval_ports.py --oracle), with want its known intent."""
    if mode != "conversation":
        return q or REPORT_Q[LANG].format(p=p), "judge", True
    if q and want and want[0]:  # --oracle, intent given: what the question is known to ask
        return q, want[0], from_scan(q) if want[1] is None else want[1]
    if q is None and P is not None and proto == "tcp":
        mine = [a for a, sid in QSLOT.items() if a in intents and P.filled(sid) and (want is None or want[0] == a)]
        if mine and R.random() < USER_Q:
            a = R.choice(mine)
            q = P(QSLOT[a], p=str(p))
            Q_SOURCE["person"] += 1
            return q, a, from_scan(q)
    if q is None:
        Q_SOURCE["gen_sft.py"] += 1
    q = q or R.choice(questions(proto, want)).format(p=p)
    return q, intent(q), from_scan(q)


# What the answer of each turn may be at most, in sentences: an error past
# LIMIT (the person asked a simple question, or tcpcat wants a short report),
# a warning past LONG.
LIMIT = {("conversation", "what"): 3, ("report", "judge"): 3}
LONG = {("conversation", "judge"): 6, ("conversation", "close"): 6, ("conversation", "danger"): 6,
        ("conversation", "secure"): 6}


def meta(kind, e, p, proto, mode, asks, q, ctx=None, ctx_from=None):
    """ctx: what the person said about who should reach the service, known from the
    assistant answer number ctx_from on (it must never ask again)."""
    return {"kind": kind, "id": e["ID"] if e else None, "p": p, "proto": proto, "mode": mode,
            "asks": asks if isinstance(asks, list) else [asks], "questions": q if isinstance(q, list) else [q],
            "ctx": ctx, "ctx_from": ctx_from}


def port_goal(P, asks, v):
    if asks == "close" and P.want("G01"):
        return P("G01", **v)
    if asks == "secure" and P.want("S12"):
        return P("S12", **v)
    return P("P04", **v) + (P("P05") if asks != "what" else ".")


def known_port(P, e, p, proto, want=None, noise=0.3, mode="conversation", q=None):
    P.start()
    q, asks, scan = ask_question(proto, p, want, mode, q, P)
    c, r = tool(f"port({p})" if proto == "tcp" else f"port_udp({p})")
    v = facts(e, p, proto)
    think = P("P01", **v) + (" " + P("P02") if asks != "what" else "")
    rec = record(q, [{"think": think}, c, r, {"think": P("P03", **v)}, {"text": describe(P, e, v, asks, scan, mode)}],
                 port_goal(P, asks, v), P("P06", **v), noise if mode == "conversation" else 0, mode)
    return rec, meta("known", e, p, proto, mode, asks, q)


def short_name(e):
    """The one word people use for a service ("Redis", "SSH"), when the tool finds it by that word."""
    n = name_of(e)
    for cand in [n] + re.findall(r"\(([^)]+)\)", n) + [x.strip() for x in n.split(" / ")] + [e["ID"]]:
        if cand and " " not in cand and T().lookup(cand) is e:
            return cand
    return None


def can_name(P):
    return P.filled("T01") and (P.filled("Q05") or P.filled("Q06"))


def named_service(P, e, asks, noise=0.3, q=None):
    """A question that names the service without its port (Q05, Q06): service(), not port()."""
    P.start()
    s = short_name(e)
    p, proto = (e["Ports"][0], "tcp") if e["Ports"] else (e["UDP"][0], "udp")
    v = facts(e, p, proto)
    if q is None:
        q = P("Q05" if asks == "what" else "Q06", service=s)
    c, r = tool(f'service("{s}")')
    goal = P("S11", **v) if asks != "what" and P.want("S11") else None
    rec = record(q, [{"think": P("T01", service=s)}, c, r, {"think": P("P03", **v)},
                     {"text": describe(P, e, v, asks)}], goal, P("P06", **v), noise)
    return rec, meta("named", e, p, proto, "conversation", asks, q)


def unnamed_goal(P, asks, v):
    """The goal for a port tcpcat does not know: G01 for "should I close it", G02 when the
    question judges it."""
    if asks == "close" and P.want("G01"):
        return P("G01", **v)
    return P("G02", **v) if asks != "what" and P.want("G02") else P("P22", **v)


def iana_port(P, p, proto, want=None, mode="conversation", q=None):
    P.start()
    q, asks, _ = ask_question(proto, p, want, mode, q, P, ("what", "judge", "close"))
    c, r = tool(f"port({p})" if proto == "tcp" else f"port_udp({p})")
    names = T().etc[(p, proto)]
    v = {"p": str(p), "proto": proto, "PROTO": proto.upper(), "iana": names[0], **cmds(p, proto)}
    v["also"] = " " + P("P18", others=", ".join(names[1:3])) if len(names) > 1 else ""
    body = [P("P19", **v), P(R.choice(("P20", "P21")), **v)]
    direct = None
    if asks != "what" and P.want("U02"):
        direct = P("U02", **v)
        if mode == "report" and n_sentences(join([direct] + body)) > LIMIT[("report", "judge")]:
            direct = None  # tcpcat --ai: three sentences at most
    rec = record(q, [{"think": P("P16", **v)}, c, r, {"think": P("P17")}, {"text": join([direct] + body)}],
                 unnamed_goal(P, asks, v), P("P23", **v), 0.3 if mode == "conversation" else 0, mode)
    return rec, meta("iana", None, p, proto, mode, asks, q)


def unknown_port(P, p, want=None, mode="conversation", q=None):
    P.start()
    q, asks, _ = ask_question("tcp", p, want, mode, q, P, ("what", "judge", "close"))
    c, r = tool(f"port({p})")
    v = {"p": str(p), "proto": "tcp", "PROTO": "TCP", "range": P.range_label(p), **cmds(p, "tcp")}
    head = P("P26", **v).rstrip(".")
    if p >= 49152:
        tail = P("P27").strip()
        head += (" " + tail if LANG == "fr" and tail.startswith(":") else tail)
    body = [head, P("P28", **v)]
    direct = None
    if asks != "what" and P.want("U01"):
        direct = P("U01", **v)
        if mode == "report" and n_sentences(join([direct] + body)) > LIMIT[("report", "judge")]:
            direct = None
    rec = record(q, [{"think": P("P16", **v)}, c, r, {"think": P("P24")}, {"text": join([direct] + body)}],
                 unnamed_goal(P, asks, v), P("P29"), 0.3 if mode == "conversation" else 0, mode)
    return rec, meta("unknown", None, p, "tcp", mode, asks, q)


FOLLOW_SLOT = {"danger": "Q07", "secure": "Q08", "close": "Q09", "thanks": "Q10"}


def follow_question(P, kind):
    """The person's next question: theirs (Q07-Q10) in USER_Q of the cases, else gen_sft.py's."""
    sid = FOLLOW_SLOT[kind]
    if P.filled(sid) and R.random() < USER_Q:
        Q_SOURCE["person"] += 1
        return P(sid)
    Q_SOURCE["gen_sft.py"] += 1
    if kind == "thanks":
        return R.choice(G.THANKS[LANG])
    if kind == "close":
        return R.choice([q for q in G.FOLLOW[LANG]["danger"] if intent(q) == "close"])
    return R.choice([q for q in G.FOLLOW[LANG][kind] if intent(q) != "close"] if kind == "danger" else G.FOLLOW[LANG][kind])


def followup(P, e, p, kind, switch=False, noise=0.25):
    P.start()
    first, n1 = LANG, name_of(e)
    q1 = R.choice(G.PORT_Q[LANG][:9]).format(p=p)
    c, r = tool(f"port({p})")
    v = facts(e, p, "tcp")
    t1 = {"assistant": [{"think": P("P16", **v)}, c, r, {"text": describe(P, e, v, "what")}],
          "goal": P("P04", **v) + ".", "check": P("S01", **v)}
    if switch:
        set_lang("en" if first == "fr" else "fr")
    v = facts(e, p, "tcp")
    q2 = follow_question(P, kind)
    if kind == "thanks":
        t2 = {"assistant": [{"think": P("S02")}, {"text": P("S03")}]}
    else:
        c2, r2 = tool(f'service("{n1}")')
        why = P("P30", **v) if P.want("P30") else ""
        if kind == "danger":  # the person says it is on the Internet: no "a local test proves nothing" here
            a = advice(P, e, v)
            parts = [verdict(P, e, v, True, unlike(a)), P("S05") + " " + lower_first(why) if why else None, a]
        elif kind == "close":
            k = ask_slot(P, e) if e["Exposure"] == "restricted" else None
            a = None if k else advice(P, e, v)
            parts = ([P("K02", **v) if P.want("K02") else close_answer(P, e, v, ASK_WHO[LANG]), P(k, **v)] if k
                     else [close_answer(P, e, v, unlike(a)), a])
        else:
            parts = [advice(P, e, v), P("S06") + " " + lower_first(why) if why else None]
        extra, goal_id = {"danger": ("S09", "S11"), "secure": ("S10", "S12"), "close": (None, "G01")}[kind]
        think = P("S04", **v) + (" " + P(extra, **v) if extra and P.want(extra) else "")
        goal = P(goal_id, **v) if P.want(goal_id) else P("S07", **v)
        t2 = {"assistant": [{"think": think}, c2, r2, {"text": join(parts)}], "goal": goal, "check": P("S08", **v)}
    if noise and R.random() < noise:
        q2 = messy(q2, 1)
    rec = {"lang": LANG, "mode": "conversation", "turns": [{"user": q1}, t1, {"user": q2}, t2]}
    set_lang(first)
    return rec, meta(f"followup-{kind}", e, p, "tcp", "conversation", ["what", kind], [q1, q2])


def after_context(P, e, v, ctx, kind):
    """One more turn once the person has said who should reach the service: Vint keeps it,
    answers from it, and asks nothing again. Returns the user turn and the assistant turn."""
    q = messy(follow_question(P, kind), 0.25)
    if kind == "close":
        text = P("C01" if ctx == "public" else "C03", **v)
        goal = P("G01", **v) if P.want("G01") else P("S07", **v)
    else:
        text = P("P08" if ctx == "public" else "P11", **v)
        goal = P("S11", **v) if P.want("S11") else P("S07", **v)
    think = P("R13", **v) if P.want("R13") else P("R10", **v)
    return {"user": q}, {"assistant": [{"think": think}, {"text": text}], "goal": goal, "check": P("S08", **v)}


def context_talk(P, e, p, public=None, noise=0.25, more=None):
    """A restricted service: Vint asks who should reach it, the person says, Vint advises
    for that use (and, with more, answers one more question without asking again)."""
    P.start()
    q1, asks, scan = ask_question("tcp", p, ("judge", None), "conversation", None, P, ("judge", "close"))
    c, r = tool(f"port({p})")
    v = facts(e, p, "tcp")
    t1 = {"assistant": [{"think": P("P01", **v) + " " + P("P02")}, c, r, {"think": P("P03", **v)},
                        {"text": describe(P, e, v, asks, scan)}],
          "goal": port_goal(P, asks, v), "check": P("P06", **v)}
    public = R.random() < 0.5 if public is None else public
    ctx = "public" if public else "internal"
    q2 = P("R01" if public else "R02", **v)
    if noise and R.random() < noise:
        q2 = noisy(q2, LANG, NR)
    a = advice(P, e, v, ctx)
    text = join([P("R11" if public else "R12", unlike(a), **v), a])
    t2 = {"assistant": [{"think": P("R10", **v)}, {"text": text}], "goal": P("S07", **v), "check": P("S08", **v)}
    turns, asked, qs = [{"user": q1}, t1, {"user": q2}, t2], [asks, "context"], [q1, q2]
    if more:
        u3, t3 = after_context(P, e, v, ctx, more)
        turns += [u3, t3]
        asked.append(more)
        qs.append(u3["user"])
    rec = {"lang": LANG, "mode": "conversation", "turns": turns}
    return rec, meta("context-" + ctx, e, p, "tcp", "conversation", asked, qs, ctx, 1)


def context_first(P, e, p, public=None, noise=0.25, q=None, more=None, asks="judge"):
    """A restricted service, and the question already says who should reach it: no question
    back (q forces the question, for eval_ports.py --oracle)."""
    P.start()
    public = R.random() < 0.5 if public is None else public
    ctx = "public" if public else "internal"
    v = facts(e, p, "tcp")
    if q is None:
        q = P("R03" if public else "R04", **v)
        if noise and R.random() < noise:
            q = noisy(q, LANG, NR)
    c, r = tool(f"port({p})")
    a = advice(P, e, v, ctx)
    text = join([P("R11" if public else "R12", unlike(a), **v), P("P07", **v), insecure(P, e), a])
    rec = record(q, [{"think": P("P01", **v) + " " + P("P02")}, c, r, {"think": P("P03", **v)}, {"text": text}],
                 port_goal(P, asks, v), P("P06", **v), 0)
    asked, qs = [asks], [q]
    if more:
        u2, t2 = after_context(P, e, v, ctx, more)
        rec["turns"] += [u2, t2]
        asked.append(more)
        qs.append(u2["user"])
    return rec, meta("context-" + ctx + "-given", e, p, "tcp", "conversation", asked, qs, ctx, 0)


def entries():
    out = {}
    for e in T().dict:
        for p in e["Ports"] or []:
            out.setdefault(("tcp", p), e)
        for p in e["UDP"] or []:
            out.setdefault(("udp", p), e)
    return out


def held_out():
    """The IANA-only and unknown ports of the evaluation: never in training, so they stay unseen."""
    if not os.path.exists(EVAL):
        return set()
    items = (yaml.safe_load(open(EVAL, encoding="utf-8")) or {}).get("questions", [])
    return {(x["expect"]["port"], x["expect"].get("proto", "tcp")) for x in items
            if x["expect"].get("kind") in ("iana", "unknown")}


def eval_leaks(convs, threshold=0.85):
    """Training user turns too close to a question of the evaluation set (digits aside)."""
    if not os.path.exists(EVAL):
        return []
    def bare(t):
        return " ".join(re.sub(r"\d+", " ", check_phrases.norm(t)).split())
    items = (yaml.safe_load(open(EVAL, encoding="utf-8")) or {}).get("questions", [])
    tests = {bare(q) for x in items if not x.get("question_fixe") for q in x["turns"]}
    tests = [t for t in tests if len(t) >= 12]
    seen, out = set(), []
    for _, rec, _ in convs:
        for t in rec["turns"]:
            if "user" not in t:
                continue
            u = bare(t["user"])
            if u in seen or len(u) < 12:
                continue
            seen.add(u)
            for q in tests:
                m = difflib.SequenceMatcher(None, u, q)
                if m.real_quick_ratio() >= threshold and m.quick_ratio() >= threshold and m.ratio() >= threshold:
                    out.append((t["user"], q))
    return out


def holdout_overlap(P, convs, threshold=0.85):
    """Held-out questions almost identical to a training question (same author, near copy):
    they would not measure generalisation, so they are reported and left out of its score."""
    def bare(t):
        return " ".join(re.sub(r"\d+", " ", check_phrases.norm(t)).split())
    held = [(x, bare(x["text"])) for x in P.held_out_questions()]
    users = {bare(t["user"]) for _, rec, _ in convs for t in rec["turns"] if "user" in t}
    out = []
    for x, h in held:
        for u in users:
            if difflib.SequenceMatcher(None, h, u).ratio() >= threshold:
                out.append((x["slot"], x["text"]))
                break
    return out


def understanding_report(convs, P):
    """V7: what the conversations teach about intents, context and advice."""
    lines = []
    first = collections.Counter(m["asks"][0] for _, _, m in convs if m["mode"] == "conversation")
    total = sum(first.values())
    lines.append("intentions des premières questions (conversation) : " + ", ".join(
        f"{k} {v} ({100 * v / max(1, total):.0f} %)" for k, v in first.most_common()))
    per = collections.defaultdict(set)
    for _, _, m in convs:
        if m["mode"] == "conversation" and m.get("id"):
            per[m["id"]].update(a for a in m["asks"] if a in ("what", "judge", "close", "secure", "danger"))
    n4 = sum(len(v & {"what", "judge", "close", "secure"}) == 4 for v in per.values())
    n3 = sum(len(v & {"what", "judge", "close", "secure"}) >= 3 for v in per.values())
    lines.append(f"services vus avec les 4 intentions (identifier, risque, fermer, protéger) : {n4}/{len(per)} ; "
                 f"avec au moins 3 : {n3}/{len(per)}")
    src = sum(Q_SOURCE.values())
    lines.append(f"questions de la personne : {Q_SOURCE['person']}/{src} ; de gen_sft.py (écrites avec une IA, "
                 f"à remplacer avant un affinage propre) : {Q_SOURCE['gen_sft.py']}/{src}")
    ctx = [(rec, m) for _, rec, m in convs if m.get("ctx")]
    later = [(rec, m) for rec, m in ctx if len(m["asks"]) > (m["ctx_from"] or 0) + 1]
    bad = sum(any(level == "erreur" and ("contexte" in rule or "déjà fournie" in rule)
                  for level, rule, _ in coherence(rec, m)) for rec, m in ctx)
    lines.append(f"mémoire du contexte : {len(ctx) - bad}/{len(ctx)} conversations sans oubli ni contradiction "
                 f"({len(later)} avec un tour de plus après le contexte)")
    for c in ("public", "internal"):
        got = {lvl: n for (cx, lvl), n in ADVICE_FROM.items() if cx == c}
        if got:
            lines.append(f"conseils après un usage {CTX[c]} : " + ", ".join(f"{k} {v}" for k, v in sorted(got.items())))
    held = P.held_out_questions()
    lines.append(f"jeu indépendant : {len(held)} question(s) de la personne mises de côté ({int(HOLDOUT * 100)} % "
                 f"de chaque case de questions), jamais générées ; {len(holdout_overlap(P, convs))} presque identique(s) "
                 "à une question d'entraînement")
    return lines


def mode_of(share_report, share_analysis):
    x = R.random()
    return "report" if x < share_report else "analysis" if x < share_report + share_analysis else "conversation"


def unnamed_want(P, i, proto, mode):
    """V7: ports no dictionary card covers, in turn identify / risk / close (a question of that
    kind must exist, the person's or gen_sft.py's)."""
    if mode != "conversation":
        return None
    a = ("what", "judge", "close")[i % 3]
    return (a, None) if P.filled(QSLOT[a]) or any(intent(q) == a for q in questions(proto)) else None


def generate(P, per_port=4, iana_n=450, unknown_n=160, followups=450, contexts=2):
    """All the conversations, each with its kind and what coherence() needs, for both languages.

    tcpcat asks Vint only about the ports its own dictionary lacks, so its
    reports are mostly about IANA-only and unknown ports."""
    out = []
    hold = held_out()
    can_ask = all(P.filled(s) for s in ("K01", "R01", "R02", "R10", "R11", "R12"))
    can_tell = all(P.filled(s) for s in ("R03", "R04", "R11", "R12"))
    for lang in ("fr", "en"):
        set_lang(lang)
        ents = entries()
        for (proto, p), e in ents.items():
            for i in range(per_port):
                # V7: each TCP port once with each intent (identify, risk, close, protect), so the
                # answer can only follow the question, never the port alone; an intent no question
                # is written for yet (person's slot or gen_sft.py) falls back to any question
                a = BALANCE[i % len(BALANCE)] if proto == "tcp" else None
                want = (a, None) if a and (P.filled(QSLOT[a]) or any(intent(q) == a for q in questions(proto))) else None
                rec, m = known_port(P, e, p, proto, want=want)
                out.append((f"known-{e['Exposure']}" + ("-udp" if proto == "udp" else ""), rec, m))
            if proto == "tcp":
                for mode in ("report", "analysis"):
                    if R.random() < 0.25:
                        rec, m = known_port(P, e, p, proto, mode=mode)
                        out.append((f"{mode}-known", rec, m))
        known = {p for (_, p) in ents}
        iana = [(p, pr) for (p, pr) in T().etc if p not in known and pr in ("tcp", "udp") and p > 0
                and (p, pr) not in hold]
        for p, pr in R.sample(sorted(iana), min(iana_n, len(iana))):
            mode = mode_of(0.17, 0.17) if pr == "tcp" else "conversation"
            rec, m = iana_port(P, p, pr, mode=mode, want=unnamed_want(P, len(out), pr, mode))
            out.append(("iana" if mode == "conversation" else f"{mode}-iana", rec, m))
        made = 0
        while made < unknown_n:
            p = R.randint(1, 65535)
            if ("tcp", p) in ents or (p, "tcp") in T().etc or (p, "tcp") in hold:
                continue
            mode = mode_of(0.19, 0.19)
            rec, m = unknown_port(P, p, mode=mode, want=unnamed_want(P, made, "tcp", mode))
            out.append((("unknown-dynamic" if p >= 49152 else "unknown") if mode == "conversation" else f"{mode}-unknown",
                        rec, m))
            made += 1
        tcp = [e for e in T().dict if e["Ports"] and e["Exposure"] != "public"]
        kinds = ("danger", "secure", "thanks") + (("close",) if P.filled("Q09") else ())
        for _ in range(followups):
            e = R.choice(tcp)
            if T().lookup(name_of(e)) is not e:
                continue
            kind = R.choice(kinds)
            rec, m = followup(P, e, R.choice(e["Ports"]), kind, R.random() < 0.3)
            out.append((m["kind"], rec, m))
        for e in [x for x in T().dict if x["Ports"] and x["Exposure"] == "restricted"]:
            for i in range(contexts if can_ask else 0):  # the second one goes on one more turn
                rec, m = context_talk(P, e, R.choice(e["Ports"]), more=R.choice(("close", "danger")) if i else None)
                out.append((m["kind"], rec, m))
            for i in range(contexts if can_tell else 0):
                rec, m = context_first(P, e, R.choice(e["Ports"]), more=R.choice(("close", "danger")) if i else None)
                out.append((m["kind"], rec, m))
        if can_name(P):
            asks = [a for a, sid in (("what", "Q05"), ("judge", "Q06")) if P.filled(sid)]
            for e in T().dict:
                if short_name(e) and (e["Ports"] or e["UDP"]):
                    rec, m = named_service(P, e, R.choice(asks))
                    out.append((m["kind"], rec, m))
    return out


# ---------------------------------------------------------------- coherence
# Sentences that say a port stays open, or that it must never be reached from
# the Internet: the first contradicts a private service, the second a public
# one, unless the sentence is about an administration or internal part.
KEEP = {"fr": ("garde ce port ouvert", "garde-le ouvert", "laisse-le ouvert", "peut rester ouvert", "est attendue",
               "est normal qu'il soit joignable"),
        "en": ("keep the port open", "keep it open", "leave it open", "can stay open", "can remain open", "is expected")}
NEVER = {"fr": ("jamais depuis internet", "ferme l'accès direct depuis internet", "bloque l'accès depuis internet",
                "bloque les connexions entrantes depuis internet", "ne doit pas être joignable depuis internet"),
         "en": ("never from the internet", "block access from the internet", "block public access",
                "block incoming connections from the internet", "must not be reachable from the internet")}
PART = ("admin", "interne", "internal", "privé", "private", "api", "gestion", "management")
CLEAR = {"fr": ("en clair", "sans chiffrement", "non chiffré"),
         "en": ("cleartext", "clear text", "plain text", "unencrypted", "without encryption")}
RISK_RE = {"fr": re.compile(r"risque[^.?!]{0,50}?\b(critique|élevé|moyen|faible)\b", re.I),
           "en": re.compile(r"risk[^.?!]{0,50}?\b(critical|high|medium|low)\b", re.I)}
RISK_OF = {"critique": "critical", "élevé": "high", "moyen": "medium", "faible": "low",
           "critical": "critical", "high": "high", "medium": "medium", "low": "low"}
RANGE_EDGES = {1023, 1024, 49151, 49152, 65535}
# Saying the context question is coming, then asking it (P09 then K01), and
# giving the same "restrict who can connect" measure twice (R12 then advice).
ASK_WHO = {"fr": re.compile(r"\bqui (doit|peut|a besoin|devrait)|\bà qui\b", re.I),
           "en": re.compile(r"\bwho (needs|should|must|can|has to)\b", re.I)}
RESTRICT = {"fr": re.compile(r"\b(limite[rsz]?|réserve[rsz]?|restreins|restreindre|filtre[rsz]?|n'autorise que|"
                             r"autorise (uniquement|seulement)|bloque[rsz]? les autres)\b[^.!?]*"
                             r"\b(connexions?|accès|adresses?|clients?|postes?|appareils?|sources?|réseaux?)\b", re.I),
            "en": re.compile(r"\b(limit|restrict|allow only|only allow|block other|filter)\b[^.!?]*"
                             r"\b(connections?|access|addresses|clients|devices|sources|networks?)\b", re.I)}


def _terms():
    """Service names the answer could cite: id, one-word names, acronyms in brackets."""
    out = collections.defaultdict(set)
    for e in TOOLS["fr"].dict:
        cands = {e["ID"]} if "-" not in e["ID"] else set()
        for n in (e.get("Name") or "", e.get("NameFR") or ""):
            for part in n.split(" / "):
                if " " not in part.strip():
                    cands.add(part.strip())
            cands |= set(re.findall(r"\(([A-Za-z0-9]{3,})\)", n))
        for c in cands:
            if len(c) >= 3:
                out[c.lower()].add(e["ID"])
    return out


TERMS = _terms()


def sentences(text):
    plain = re.sub(r"`[^`]*`", "CMD", text)
    return [s for s in re.split(r"(?<=[.!?…])\s+", plain.strip()) if s.strip()]


def coherence(rec, m):
    """What contradicts the tool or the question in a conversation: [(level, rule, text)]."""
    issues = []
    lang = rec["lang"]
    e = TOOLS[lang].lookup(m["id"]) if m["id"] else None
    texts = [s["text"] for t in rec["turns"] if "assistant" in t for s in t["assistant"] if "text" in s]
    results = " ".join(s["result"] for t in rec["turns"] if "assistant" in t for s in t["assistant"] if "result" in s)
    asked = " ".join(m["questions"])
    allowed = {m["p"]} | RANGE_EDGES | {int(x) for x in re.findall(r"\d+", asked + " " + results)}
    if e:
        allowed |= set(e["Ports"] or []) | set(e["UDP"] or [])
    own = {k for k, ids in TERMS.items() if e and e["ID"] in ids}
    if e:  # every word of its own names: "Apache" is Apache Kafka's, "Prometheus" its exporter's
        own |= {w.lower() for n in (e.get("Name") or "", e.get("NameFR") or "", e["ID"].replace("-", " "))
                for w in re.findall(r"[A-Za-z0-9]+", n)}
    for i, text in enumerate(texts):
        tl = detect_lang(text, lang)  # a follow-up may switch language
        low = text.lower()
        plain = re.sub(r"`[^`]*`", " ", text)
        asks = m["asks"][i] if i < len(m["asks"]) else m["asks"][-1]
        for n in re.findall(r"(?<![\w.,/-])(\d{2,5})(?![\w.,/%-])", re.sub(r"\bRFC \d+", " ", plain)):
            if int(n) not in allowed:
                issues.append(("erreur", "port étranger au service", f"{n} : {text}"))
        if e:
            for sent in sentences(text):
                sl = sent.lower()
                if e["Exposure"] == "private" and any(k in sl for k in KEEP[tl]) and m["kind"] != "context-public":
                    issues.append(("erreur", "exposition contredite (service privé laissé ouvert)", sent))
                if e["Exposure"] == "public" and any(k in sl for k in NEVER[tl]) and not any(w in sl for w in PART):
                    issues.append(("erreur", "exposition contredite (service public fermé)", sent))
            for lvl in RISK_RE[tl].findall(text):
                if RISK_OF[lvl.lower()] != e["Risk"]:
                    issues.append(("erreur", "niveau de risque contredit", f"{lvl} au lieu de {e['Risk']} : {text}"))
            if not e["Insecure"] and any(k in low for k in CLEAR[tl]):
                issues.append(("avertissement", "en clair affirmé pour un service chiffré", text))
            for word in set(re.findall(r"[A-Za-z][A-Za-z0-9]{2,}", plain)):
                ids = TERMS.get(word.lower())
                if ids and word.lower() not in own | check_phrases.ADVICE_WORDS and word.lower() not in asked.lower() \
                        and e["ID"] not in ids:
                    issues.append(("avertissement", "autre service cité", f"{word} : {text}"))
        if m["mode"] != "conversation" and "?" in plain:
            issues.append(("erreur", "question dans un rapport de tcpcat", text))
        if m.get("ctx") and m.get("ctx_from") is not None and i >= m["ctx_from"]:
            if "?" in plain:
                issues.append(("erreur", "redemande une information déjà fournie", text))
            for sent in sentences(text) if e else []:
                sl = sent.lower()
                if m["ctx"] == "internal" and any(k in sl for k in KEEP[tl]):
                    issues.append(("erreur", "contexte contredit (usage interne, port laissé ouvert)", sent))
                if m["ctx"] == "public" and any(k in sl for k in NEVER[tl]) and not any(w in sl for w in PART):
                    issues.append(("erreur", "contexte contredit (usage public, accès fermé)", sent))
                elif m["ctx"] == "public" and RESTRICT[tl].search(sent) and not any(w in sl for w in PART):
                    issues.append(("avertissement", "conseil de restreindre l'accès alors que la personne le veut public "
                                                    "(une case X-<id>-public le remplacerait)", f"X-{e['ID']}-public : {sent}"))
        ss = sentences(text)
        if any(x.rstrip().endswith("?") for x in ss) and any(ASK_WHO[tl].search(x) for x in ss if "?" not in x):
            issues.append(("avertissement", "annonce la question de contexte avant de la poser", text))
        if sum(bool(RESTRICT[tl].search(x)) for x in ss) >= 2:
            issues.append(("avertissement", "même conseil répété (restreindre l'accès)", text))
        limit = LIMIT.get((m["mode"], asks))
        n = len(sentences(text))
        if limit and n > limit and "⟦" not in text:
            issues.append(("erreur", f"réponse trop longue pour la question ({limit} phrases au plus)", f"{n} phrases : {text}"))
        long_ = LONG.get((m["mode"], asks))
        if long_ and n > long_ and "⟦" not in text:
            issues.append(("avertissement", f"réponse longue ({long_} phrases conseillées au plus)", f"{n} phrases : {text}"))
        sents = [re.sub(r"\W+", " ", s.lower()).strip() for s in sentences(text)]
        for a in range(len(sents)):
            for b in range(a + 1, len(sents)):
                if len(sents[a]) > 25 and difflib.SequenceMatcher(None, sents[a], sents[b]).ratio() >= 0.75:
                    issues.append(("avertissement", "deux phrases disent la même chose", f"{sents[a]} / {sents[b]}"))
        firsts = collections.Counter(s.split()[0] for s in sents if s)
        for w, c in firsts.items():
            if c >= 3:
                issues.append(("avertissement", "plusieurs phrases commencent par le même mot", f"{c} × « {w} » : {text}"))
    return issues


def coherence_report(convs, show=3):
    by = collections.defaultdict(list)
    for _, rec, m in convs:
        for level, rule, text in coherence(rec, m):
            by[(level, rule)].append(f"[{rec['lang']} {m['kind']} {m['p']}] {text}")
    lines, errors = [], 0
    for (level, rule), items in sorted(by.items(), key=lambda x: (x[0][0] != "erreur", -len(x[1]))):
        errors += len(items) if level == "erreur" else 0
        lines.append(f"{level.upper()} {rule} : {len(items)} cas sur {len(convs)} conversations")
        lines += [f"    {x[:230]}" for x in items[:show]]
    return errors, lines


def length_stats(convs):
    by = collections.defaultdict(list)
    for _, rec, m in convs:
        texts = [s["text"] for t in rec["turns"] if "assistant" in t for s in t["assistant"] if "text" in s]
        for i, text in enumerate(texts):
            asks = m["asks"][i] if i < len(m["asks"]) else m["asks"][-1]
            by[(m["mode"], asks)].append(len(sentences(text)))
    return {f"{mode} {asks}": f"{min(v)}-{max(v)} phrases (moyenne {sum(v) / len(v):.1f}, {len(v)} réponses)"
            for (mode, asks), v in sorted(by.items())}


# The preview: the cases worth reading, the four services found inconsistent first.
PREVIEW = [
    ("fr", "known", "http", 80, "tcp", ("what", None), "conversation"),
    ("fr", "known", "http", 80, "tcp", ("judge", False), "conversation"),
    ("fr", "known", "http", 80, "tcp", ("close", None), "conversation"),
    ("fr", "known", "dns", 53, "udp", None, "conversation"),
    ("fr", "known", "dns", 53, "tcp", ("judge", True), "conversation"),
    ("fr", "context", "dns", 53, "tcp", (True, None), "conversation"),
    ("fr", "context", "ssh", 22, "tcp", (False, "close"), "conversation"),
    ("fr", "context-given", "dns", 53, "tcp", (False, "danger"), "conversation"),
    ("fr", "known", "ssh", 22, "tcp", ("secure", None), "conversation"),
    ("fr", "named", "redis", None, None, "judge", "conversation"),
    ("fr", "followup", "ftp", 21, "close", None, "conversation"),
    ("fr", "known", "etcd", 2380, "tcp", ("judge", True), "conversation"),
    ("fr", "followup", "etcd", 2379, "danger", None, "conversation"),
    ("fr", "known", "snmp", 161, "udp", None, "conversation"),
    ("fr", "known", "ssh", 22, "tcp", ("what", None), "conversation"),
    ("fr", "known", "telnet", 23, "tcp", ("judge", True), "conversation"),
    ("fr", "known", "postgresql", 5432, "tcp", ("close", None), "conversation"),
    ("fr", "followup", "postgresql", 5432, "secure", None, "conversation"),
    ("fr", "known", "redis", 6379, "tcp", ("judge", False), "conversation"),
    ("fr", "known", "redis", 6379, "tcp", ("what", None), "conversation"),  # V7: the same port, four intents
    ("fr", "known", "redis", 6379, "tcp", ("close", None), "conversation"),
    ("fr", "known", "redis", 6379, "tcp", ("secure", None), "conversation"),
    ("fr", "known", "redis", 6379, "tcp", None, "report"),
    ("fr", "known", "redis", 6379, "tcp", None, "analysis"),
    ("fr", "iana", None, 888, "tcp", ("what", None), "conversation"),
    ("fr", "iana", None, 888, "tcp", ("close", None), "conversation"),
    ("fr", "iana", None, 888, "tcp", None, "report"),
    ("fr", "unknown", None, 52017, "tcp", ("judge", None), "conversation"),
    ("fr", "unknown", None, 52017, "tcp", None, "analysis"),
    ("en", "known", "dns", 53, "tcp", ("judge", False), "conversation"),
    ("en", "known", "etcd", 2380, "tcp", ("close", None), "conversation"),
    ("en", "known", "snmp", 161, "udp", None, "conversation"),
    ("en", "iana", None, 888, "tcp", None, "report"),
    ("en", "followup", "smb", 445, "thanks", None, "conversation"),
    ("en", "context-given", "ssh", 22, "tcp", (True, "close"), "conversation"),
    ("en", "named", "etcd", None, None, "what", "conversation"),
]
MODE_LABEL = {"conversation": "conversation", "report": "rapport tcpcat --ai", "analysis": "analyse tcpcat --ai-deep"}


def preview(P):
    out = []
    for lang, kind, sid, p, proto, want, mode in PREVIEW:
        set_lang(lang)
        e = T().lookup(sid) if sid else None
        if kind == "known":
            q = P(QSLOT[want[0]], p=str(p)) if want and want[0] == "secure" else None  # only the person's questions ask it
            rec, m = known_port(P, e, p, proto, want, noise=0, mode=mode, q=q)
        elif kind == "named":
            rec, m = named_service(P, e, want, noise=0)
        elif kind == "followup":
            rec, m = followup(P, e, p, proto, noise=0)
        elif kind == "context":
            rec, m = context_talk(P, e, p, public=want[0], noise=0, more=want[1])
        elif kind == "context-given":
            rec, m = context_first(P, e, p, public=want[0], noise=0, more=want[1])
        elif kind == "iana":
            rec, m = iana_port(P, p, proto, want, mode=mode)
        else:
            rec, m = unknown_port(P, p, want, mode=mode)
        shown_proto = "tcp" if kind in ("followup", "context", "context-given") else proto
        where = f"{m['p']}/{m['proto']}" if kind == "named" else f"{p}/{shown_proto}"
        out.append((f"{lang} {kind} {sid or ''} {where} · {MODE_LABEL[mode]}".replace("  ", " "), rec, m))
    return out


def show(rec):
    lines = []
    for t in rec["turns"]:
        if "user" in t:
            lines.append(f"USER    {t['user']}")
            continue
        if t.get("goal"):
            lines.append(f"  goal    {t['goal']}   [high effort]")
        for s in t["assistant"]:
            if "think" in s:
                lines.append(f"  think   {s['think']}")
            elif "call" in s:
                lines.append(f"  call    {s['call']}")
            elif "result" in s:
                res = " ".join(s["result"].split())
                lines.append(f"  result  {res[:170]}{'…' if len(res) > 170 else ''}")
            else:
                lines.append(f"VINT    {s['text']}")
        if t.get("check"):
            lines.append(f"  check   {t['check']}   [high effort]")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phrases", default=HUMAN)
    ap.add_argument("--functions", default=FUNCS, help="what each service does, in a person's words")
    ap.add_argument("--out", help="write the training conversations (JSONL); only from the human files")
    ap.add_argument("--preview", action="store_true", help="print the preview cases; empty slots show as ⟦ID⟧")
    ap.add_argument("--check", action="store_true", help="assemble every conversation and report what contradicts")
    ap.add_argument("--export-holdout", metavar="YAML", help="write the person's held-out questions (the independent set)")
    a = ap.parse_args()

    if a.out:
        if os.path.realpath(a.phrases) != os.path.realpath(HUMAN) or os.path.realpath(a.functions) != os.path.realpath(FUNCS):
            sys.exit(f"refusing to write training data from {a.phrases}: only the files in training/human/ "
                     "(written by a person) are used for training")
        P = Phrases(a.phrases, funcs=a.functions)
        if P.provenance.lower() not in ("humain", "human"):
            sys.exit(f"{a.phrases} must declare `provenance: humain` once every sentence in it is yours")
        if P.funcs and any(str(s.get(l) or "").strip() for s in P.funcs.values() for l in ("fr", "en")) \
                and P.funcs_provenance.lower() not in ("humain", "human"):
            sys.exit(f"{a.functions} must declare `provenance: humain` once every sentence in it is yours")
        for path in (a.phrases, a.functions):
            if os.path.exists(path):
                errors, _w, _d, _t = check_phrases.check(path)
                if errors:
                    sys.exit(f"check_phrases.py finds errors in {path} (format or closeness to AI-made text): fix them first")
        missing = P.missing_required()
        if missing:
            sys.exit(f"phrases missing in {a.phrases}: {', '.join(missing)}")
        convs = generate(P)
        errors, lines = coherence_report(convs)
        if errors:
            print("\n".join(lines), file=sys.stderr)
            sys.exit(f"{errors} contradiction(s) in the assembled conversations: fix the phrases first")
        leaks = eval_leaks(convs)
        if leaks:
            print("\n".join(f"  {a}  ~  {b}" for a, b in leaks[:10]), file=sys.stderr)
            sys.exit(f"{len(leaks)} training question(s) close to an evaluation question: the evaluation must stay unseen")
        recs = [rec for _, rec, _ in convs]
        R.shuffle(recs)
        with open(a.out, "w", encoding="utf-8") as w:
            for rec in recs:
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
        digests = {}
        for path in (a.phrases, a.functions):
            if os.path.exists(path):
                with open(path, "rb") as f:
                    digests[os.path.relpath(path, os.path.dirname(HERE))] = hashlib.sha256(f.read()).hexdigest()
        counts = collections.Counter(f"{rec['lang']} {cat}" for cat, rec, _ in convs)
        manifest = {"files_sha256": digests, "provenance": P.provenance, "functions_provenance": P.funcs_provenance,
                    "made": datetime.date.today().isoformat(), "tool_format": 2, "modes": True,
                    "held_out_ports": sorted(f"{p}/{pr}" for p, pr in held_out()),
                    "conversations": len(recs), "by_kind": dict(sorted(counts.items())),
                    "slots_filled": sorted(s for s in P.slots if any(P.versions(P.slots[s], l) for l in ("fr", "en"))),
                    "functions_filled": sorted(i for i, s in P.funcs.items() if str(s.get("fr") or "").strip())}
        with open(a.out + ".provenance.json", "w", encoding="utf-8") as w:
            json.dump(manifest, w, ensure_ascii=False, indent=1)
        print(f"{len(recs)} conversations -> {a.out} (provenance in {a.out}.provenance.json)", file=sys.stderr)
        return

    if a.export_holdout:
        P = Phrases(a.phrases, funcs=a.functions)
        with open(a.export_holdout, "w", encoding="utf-8") as w:
            yaml.safe_dump({"provenance": P.provenance or "?", "source": os.path.basename(a.phrases),
                            "note": "held out of training by gen_sft_ports.py (HOLDOUT); evaluation only",
                            "questions": P.held_out_questions()}, w, allow_unicode=True, sort_keys=False)
        print(f"{len(P.held_out_questions())} question(s) -> {a.export_holdout}", file=sys.stderr)
        return

    if a.check:
        P = Phrases(a.phrases, funcs=a.functions)
        missing = P.missing_required()
        if missing:
            sys.exit(f"phrases missing in {a.phrases}: {', '.join(missing)} (--check needs every required slot)")
        convs = generate(P)
        errors, lines = coherence_report(convs)
        leaks = eval_leaks(convs)
        print(f"{len(convs)} conversations assemblées, {errors} contradiction(s) bloquante(s), "
              f"{len(leaks)} question(s) d'entraînement proche(s) d'une question d'évaluation")
        print("\n".join(lines) if lines else "aucune contradiction trouvée")
        print("\nlongueur des réponses :")
        for k, v in length_stats(convs).items():
            print(f"  {k:24} {v}")
        print("\ncompréhension (V7) :")
        for line in understanding_report(convs, P):
            print("  " + line)
        sys.exit(1 if errors or leaks else 0)

    if a.preview:
        P = Phrases(a.phrases, placeholders=True, funcs=a.functions)
        cases = preview(P)
        for title, rec, _ in cases:
            print(f"\n=== {title}")
            print(show(rec))
        errors, lines = coherence_report(cases, show=10)
        print("\n=== contrôle des contradictions sur ces cas")
        print("\n".join(lines) if lines else "  aucune contradiction trouvée")
        if P.holes:
            print("\n=== cases encore à écrire (⟦ID⟧ ci-dessus ; D-… = services_fonction.yaml)")
            for sid, n in sorted(P.holes.items()):
                print(f"  {sid:20} {n}x")


if __name__ == "__main__":
    main()
