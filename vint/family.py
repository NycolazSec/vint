"""The Vint family: five profiles and six reasoning levels.

    Spark   minimal  one quick try, one tool
    Pulse   low      one try, retried once if the checks fail (tcpcat --ai)
    Nova    medium   several checked tries; one online source with --online
    Astral  high     more tries and tools; several online sources (tcpcat --ai-deep)
    Zenith  ultra    every try, sources cross-checked, abstains when nothing is verified

Phase 1: every profile runs on the same weights, the ones Vint loads today.
A profile changes how Vint works (tries, checks, tools, online sources,
time), never what it knows. Each profile is vint/models/<id>/<version>/
model.json; the reasoning levels are vint/models/reasoning.json; the cards
(card.md, next to model.json) are written by training/bench_family.py from
measurements only.

This module also reads a question before any generation: what it asks
(identify, judge the risk, close, protect), the things it names (ports,
CVEs, versions, RFCs, addresses, banners) and how much work it needs. That
analysis picks the profile for --model auto and the level for --reasoning
auto, independently of each other.
"""
import json
import os
import re
import unicodedata
from dataclasses import dataclass, field

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
LEVEL_ORDER = ("minimal", "low", "medium", "high", "ultra")
EFFORT_TO_LEVEL = {"low": "low", "medium": "medium", "high": "high", "max": "ultra"}


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


REGISTRY = _load(os.path.join(HERE, "registry.json"))
LEVELS = _load(os.path.join(HERE, "reasoning.json"))


@dataclass
class Profile:
    id: str
    title: str
    version: str
    summary: str
    weights: str = None
    shared_weights: bool = True
    weights_note: str = ""
    tool_format: int = 1
    reasoning: dict = field(default_factory=dict)
    tools: dict = field(default_factory=dict)
    online: dict = field(default_factory=dict)
    max_time: float = 30
    rank: int = 0
    path: str = ""

    @property
    def default_level(self):
        return self.reasoning["default"]

    @property
    def max_level(self):
        return self.reasoning["max"]

    def cap(self, level):
        """The level this profile runs at when asked for `level`."""
        return LEVEL_ORDER[min(LEVEL_ORDER.index(level), LEVEL_ORDER.index(self.max_level))]

    def allows(self, level):
        return LEVEL_ORDER.index(level) <= LEVEL_ORDER.index(self.max_level)

    @property
    def card(self):
        p = os.path.join(os.path.dirname(self.path), "card.md")
        return open(p, encoding="utf-8").read() if os.path.exists(p) else None


def profiles():
    out = {}
    for pid in REGISTRY["order"]:
        version = REGISTRY["current"][pid]
        path = os.path.join(HERE, pid, version, "model.json")
        out[pid] = Profile(**_load(path), path=path)
    return out


def get(pid):
    p = profiles().get(pid)
    if not p:
        raise SystemExit(f"vint: unknown model {pid!r} (choices: {', '.join(REGISTRY['order'])}, auto)")
    return p


# ------------------------------------------------------------------ reading a question

def fold(text):
    """Lower case, no accents, straight apostrophes."""
    text = unicodedata.normalize("NFD", text.lower().replace("\u2019", "'"))
    return "".join(c for c in text if unicodedata.category(c) != "Mn")


# What a question asks, by the words people use for it (accents and case
# folded). Checked in this order: closing, then protecting, then the risk,
# then what it is; a question that names none of them asks what it is.
INTENT_WORDS = {
    "close": r"\bfermer\b|\bferme[zs]?\b|\bfermerais\b|\bcouper\b|\bcoupe[zr]?\b|\bbloquer\b|\bbloque[zr]?\b|"
             r"desactiv|\barreter\b|\beteindre\b|\bsupprimer\b|\bretirer\b|\bvirer\b|s'en passer|m'en passer|"
             r"\bclose\b|\bshut\b|\bdisable\b|\bblock\b|turn (it )?off|get rid|\bkill\b|\bdrop it\b|do i need it",
    "secure": r"securis|proteg|\bdurcir\b|blinder|renforcer|bonnes? pratiques?|que faire|quoi faire|"
              r"comment (je )?(le |la |les )?(rendre|mettre) (plus )?s[uû]r|restreindre|\bsecure\b|\bprotect|"
              r"\bharden|lock (it )?down|best practice|what should i do|what do i do|how (do i|to|can i) "
              r"(make it )?(safe|restrict)",
    "judge": r"\bgrave\b|dangere|dangerous|\bdanger\b|risque|\brisky?\b|inquiet|s'inquieter|probleme|\bsouci\b|"
             r"\bnormal\b|\bfaille|vulnerab|que dois-je en penser|\bpenser\b|\bsafe\b|\bworr|\bconcern|"
             r"\bproblem|\bbad\b|make of it|\bexposed?\b|\bexpose\b|is it ok|c'est ok|\bok \?",
    "what": r"c'est quoi|qu'est-ce|a quoi sert|ca sert a quoi|quel service|qui ecoute|qu'est ce|identifi|"
            r"correspond|what is|what's|whats|which service|what runs|used for|what does",
}
THANKS = r"^\s*(merci|thanks|thank you|super merci|parfait merci|ok merci)\b"


def intent_of(question):
    """What the question asks: close, secure, judge, what, thanks or other (no port question)."""
    q = fold(question)
    if re.search(THANKS, q) and len(q.split()) <= 6:
        return "thanks"
    for intent in ("close", "secure", "judge", "what"):
        if re.search(INTENT_WORDS[intent], q):
            return intent
    return "what" if re.search(r"\b\d{1,5}\b|\bport", q) else "other"


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
IP6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RFC_RE = re.compile(r"\bRFC\s*(\d{1,5})\b", re.I)
VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:p\d+)?\b")
PORT_RE = re.compile(r"\b(\d{1,5})\s*/\s*(tcp|udp)\b|\bports?\s+(\d{1,5})\b|\b(\d{2,5})\b", re.I)
BANNER_RE = re.compile(r"SSH-\d\.\d-|\bServer:\s|HTTP/\d|\b220[ -]|\+OK\b|_\d+\.\d+", re.I)
DEEP = r"pourquoi|explique|en detail|detaille|compare|difference|\bwhy\b|explain|in detail|compare|difference"
VERIFY = r"verifie|verifier|sources?|contradictoir|confirme|\bverify|\bcheck the sources|cross-check|contradict"
FRESH = r"actualite|derniere|dernier|recent|nouvelle?s? faille|mise a jour|cette annee|latest|recent|news|this year|" \
        r"\b20[2-3]\d\b"


@dataclass
class Analysis:
    intent: str
    ports: list
    cves: list
    rfcs: list
    versions: list
    addresses: list
    banner: bool
    unknown_ports: list
    score: int
    reasons: list

    def as_dict(self):
        return dict(self.__dict__)


def analyse(question, history=(), tools=None, online=False):
    """What the question needs, as a score and its reasons (more work, higher score)."""
    q, f = question, fold(question)
    addresses = IP_RE.findall(q) + [m for m in IP6_RE.findall(q) if m.count(":") >= 2]
    stripped = IP_RE.sub(" ", q)
    cves = sorted({c.upper() for c in CVE_RE.findall(q)})
    rfcs = [int(n) for n in RFC_RE.findall(q)]
    no_cve = CVE_RE.sub(" ", stripped)
    versions = [v for v in VERSION_RE.findall(RFC_RE.sub(" ", no_cve))]
    ports = []
    for m in PORT_RE.finditer(RFC_RE.sub(" ", VERSION_RE.sub(" ", no_cve))):
        n = m.group(1) or m.group(3) or m.group(4)
        if m.group(4) and 1990 <= int(n) <= 2039:  # a bare year, not a port
            continue
        if n and 0 < int(n) <= 65535 and int(n) not in ports:
            ports.append(int(n))
    unknown = []
    if tools is not None:
        for p in ports:
            r = tools.port(p)
            if not re.match(r"^[^|\n]+\[[\w.-]+\]", r):  # no dictionary card: IANA name or nothing
                unknown.append(p)
    intent = intent_of(q)
    score, reasons = 0, []

    def add(n, why):
        nonlocal score
        score += n
        reasons.append(f"{why} (+{n})" if n >= 0 else f"{why} ({n})")

    weight = {"what": 0, "judge": 2, "close": 2, "secure": 3, "other": 2, "thanks": -10}[intent]
    add(weight, f"intent: {intent}")
    if cves:
        add(2, "names a CVE")
    if versions:
        add(2, "names a software version")
    if unknown:
        add(2, "port missing from the dictionary")
    if len(ports) > 1:
        add(min(2, len(ports) - 1), f"{len(ports)} ports")
    if BANNER_RE.search(q):
        add(1, "a banner to read")
    if re.search(DEEP, f):
        add(2, "asks for an explanation or a comparison")
    if re.search(VERIFY, f):
        add(3, "asks to verify or compare sources")
    if re.search(FRESH, CVE_RE.sub(" ", f)):  # the year inside a CVE id is not a request for news
        add(2, "asks for recent information")
    words = len(f.split())
    if words > 25:
        add(1 if words <= 50 else 2, f"long question ({words} words)")
    if q.count("?") >= 2:
        add(1, "several questions")
    if len(history) >= 4:
        add(1, "a conversation to keep in mind")
    if online and (cves or versions):
        add(1, "online lookups possible")
    return Analysis(intent, ports, cves, rfcs, versions, addresses, bool(BANNER_RE.search(q)), unknown,
                    max(0, score), reasons)


def auto_level(a):
    """--reasoning auto: the level a question needs."""
    if a.intent == "thanks":
        return "minimal", "thanks"
    if any("verify" in r for r in a.reasons):
        return "ultra", "asks to verify sources"
    if a.cves or a.versions or a.unknown_ports or any("recent" in r for r in a.reasons):
        return "high", "a CVE, a version, recent news or a port missing from the dictionary"
    if a.intent in ("judge", "close", "secure", "other"):
        return "medium", f"a {a.intent} question"
    return "low", "a lookup"


def auto_model(a):
    """--model auto: the profile a question needs, from its score; a request to
    verify or compare sources goes to the one profile that checks them
    against each other."""
    if any("verify" in r for r in a.reasons):
        return REGISTRY["order"][-1]
    for limit, pid in REGISTRY["auto"]["thresholds"]:
        if a.score <= limit:
            return pid
    return REGISTRY["order"][-1]


@dataclass
class Choice:
    profile: Profile
    level: str
    why: list


def choose(model, reasoning, question, history=(), tools=None, online=False, max_time=None, seconds_per_try=None):
    """The profile and level for one question. `model` and `reasoning` are
    the user's choices (None, a name, or "auto"); they are independent: auto
    picks the profile from the question's needs, then a level asked for
    explicitly above that profile's ceiling raises the profile just enough.
    With max_time and an estimate of seconds per try, the level comes down
    until its tries fit."""
    a = analyse(question, history, tools, online)
    why = []
    allp = profiles()
    if model in (None, "auto"):
        pid = auto_model(a)
        why.append(f"model auto: score {a.score} → {pid} ({'; '.join(a.reasons) or 'simple question'})"
                   + ("; sources to verify: the profile that checks contradictions"
                      if any("verify" in r for r in a.reasons) else ""))
        prof = allp[pid]
        if online and not prof.online.get("allowed"):  # Internet on: a profile that can search
            for oid in REGISTRY["order"]:
                if allp[oid].online.get("allowed") and allp[oid].rank >= prof.rank:
                    why.append(f"Internet on: {prof.title} stays offline, so {allp[oid].title}")
                    prof = allp[oid]
                    break
    else:
        prof = allp[model] if model in allp else get(model)
    if reasoning in (None, ""):
        level = prof.default_level
    elif reasoning == "auto":
        level, reason = auto_level(a)
        why.append(f"reasoning auto: {level} ({reason})")
    else:
        level = reasoning
        if model in (None, "auto") and not prof.allows(level):
            for pid in REGISTRY["order"]:
                if allp[pid].rank >= prof.rank and allp[pid].allows(level):
                    why.append(f"{level} asked: {prof.title} stops at {prof.max_level}, so {allp[pid].title}")
                    prof = allp[pid]
                    break
    if not prof.allows(level):
        why.append(f"{prof.title} stops at {prof.max_level}: {level} → {prof.max_level}")
        level = prof.cap(level)
    if max_time and seconds_per_try:
        while level != "minimal" and len(LEVELS[level]["tries"]) * seconds_per_try > max_time:
            lower = LEVEL_ORDER[LEVEL_ORDER.index(level) - 1]
            why.append(f"{len(LEVELS[level]['tries'])} tries × {seconds_per_try:.1f} s exceed {max_time:g} s: "
                       f"{level} → {lower}")
            level = lower
    return Choice(prof, level, why), a


# ------------------------------------------------------------------ listings

def list_models():
    lines = ["Vint models (phase 1: all five share the same weights; a profile changes how Vint works, "
             "not what it knows)", ""]
    for p in profiles().values():
        online = (f"online: up to {p.online['max_sources']} source(s)"
                  + (f" + {p.online['web_queries']} web search(es)" if p.online.get("web_queries") else "")
                  + (", contradictions checked" if p.online.get("contradictions") else "")
                  if p.online.get("allowed") else "offline only")
        lines.append(f"  {p.id:7} {p.title:12} {p.version:4} reasoning {p.default_level} (up to {p.max_level}), "
                     f"{p.tools['max_calls']} tool call(s), {online}, about {p.max_time:g} s")
    lines += ["", "  auto    picks one of them from the question (vint --model auto)",
              "Without --model, Vint answers as before (--effort)."]
    return "\n".join(lines)


def list_reasoning():
    lines = ["Reasoning levels (what really changes, not the length of the answer)", ""]
    for name in LEVEL_ORDER:
        x = LEVELS[name]
        lines.append(f"  {name:7} {len(x['tries'])} tr{'y' if len(x['tries']) == 1 else 'ies'}, "
                     f"up to {x['max_tools']} tool call(s), {x['sources']} online source(s): {x['summary']}")
    lines.append(f"  auto    {LEVELS['auto']['summary']}")
    lines.append("--effort still works: low, medium, high, max = low, medium, high, ultra.")
    return "\n".join(lines)


def model_info(pid):
    p = get(pid)
    lines = [f"{p.title} {p.version}", "", p.summary, "",
             f"weights        {'shared: ' + p.weights_note if p.shared_weights else p.weights}",
             f"reasoning      default {p.default_level}, ceiling {p.max_level}",
             f"tools          up to {p.tools['max_calls']} call(s) per answer",
             f"online         " + (f"with --online, up to {p.online['max_sources']} official source(s)"
                                   + (f", then {p.online['web_queries']} web search(es) on the local SearXNG "
                                      "(unverified, at high and ultra)" if p.online.get("web_queries") else "")
                                   + (", contradictions between sources reported" if p.online.get("contradictions")
                                      else "") if p.online.get("allowed") else "never (offline profile)"),
             f"time           about {p.max_time:g} s per answer (later tries are skipped past it)",
             f"definition     {p.path}"]
    card = p.card
    lines += ["", card if card else "No measurements yet: run training/bench_family.py to write this card."]
    return "\n".join(lines)
