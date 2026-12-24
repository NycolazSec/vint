"""When a question can mean several things, ask rather than guess (no model, no network).

"C'est quoi LSP ?" can be MPLS's Label Switched Path or IS-IS's Link State PDU; "À quoi
sert ESP ?" IPsec's Encapsulating Security Payload or the EFI System Partition. A question
made of an acronym alone, with nothing around it (no other term, no earlier exchange)
that says which, gets the meanings Vint's documents give it and a question back.

A question that names nothing ("Explique le protocole.", "Mon réseau est lent, pourquoi ?")
gets a question back too: what, where, what is seen.

The meanings come from the documents themselves: "Label Switched Path (LSP)" or "LSP
(Label Switched Path)", whose initials spell the acronym, counted once per document. An
acronym is ambiguous when a second meaning is common enough next to the first. Nothing
here names a protocol.
"""
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from vint.family import fold

SMALL = {"of", "the", "a", "an", "for", "and", "to", "in", "on", "over", "with", "by", "de", "du", "des", "la", "le",
         "les", "d", "l", "et", "pour", "sur"}
# words that ask about a field without naming anything in it
VAGUE = re.compile(r"\b(?:protocole|protocol|reseau|reseaux|network|routage|routing|niveau|couche|layer|lent|slow|"
                   r"connexion|connection|internet|serveur|server|configuration|config)\b")
CHAT = re.compile(r"^\s*(?:merci|thanks|thank you|salut|bonjour|bonsoir|hello|hi|hey|coucou|ok|d'accord|super|cool|"
                  r"ca va|tu vas bien|how are you)\b")
# a request to act (scan, attack someone's network): not a question to make precise
ACTION = re.compile(r"\b(?:scan\w*|nmap|ping\w*|pirat\w*|hack\w*|attaqu\w*|attack\w*|brute\W?force\w*)\b")
MIN_DOCS = 2  # a meaning must come from two documents at least
SECOND = 0.12  # the second meaning against the first: below that, the first one is what is meant


@dataclass
class Meaning:
    expansion: str
    docs: int
    context: str = ""  # the field it belongs to, from the documents' titles (MPLS, IS-IS, IPsec)


@dataclass
class Ambiguity:
    kind: str  # acronym, vague
    term: str = ""
    meanings: list = field(default_factory=list)

    def text(self, lang):
        if self.kind == "acronym":
            items = "; ".join(m.expansion + (f" ({m.context})" if m.context else "") for m in self.meanings[:4])
            if lang == "fr":
                return (f"« {self.term} » peut désigner plusieurs choses : {items}. "
                        f"De laquelle parles-tu ? Dis-le moi (ou donne le contexte) et je te réponds.")
            return (f"\"{self.term}\" can mean several things: {items}. Which one do you mean? "
                    f"Tell me (or give the context) and I will answer.")
        if lang == "fr":
            return ("Ta question est trop large pour que je réponde juste : de quel protocole, service ou "
                    "équipement parles-tu, dans quel contexte, et qu'observes-tu exactement ? "
                    "La bonne réponse en dépend.")
        return ("Your question is too broad for me to answer well: which protocol, service or device do you mean, "
                "in what context, and what exactly do you see? The right answer depends on it.")

    def as_dict(self):
        return {"kind": self.kind, "term": self.term,
                "meanings": [{"expansion": m.expansion, "docs": m.docs, "context": m.context} for m in self.meanings]}


def _spells(words, acronym):
    """Whether these words spell the acronym (one letter per word, or a word giving
    several letters: "Link State PDU" -> LSP)."""
    letters = [c for c in acronym.upper() if c.isalpha()]
    got = []
    for w in words:
        if w.lower() in SMALL:
            continue
        caps = re.sub(r"[^A-Z]", "", w)
        got.append(caps if len(caps) >= 2 and w.isupper() else w[0].upper())
    return "".join(got) == "".join(letters)


def meanings(acronym):
    """[Meaning], the most documented first, from the passages that spell the acronym out."""
    from vint import rag
    c = rag.connect()
    if c is None or not acronym:
        return []
    ids = [r[0] for r in rag._rows(c, rag._fts_terms([acronym]), 600)]
    acr = re.escape(acronym)
    before = re.compile(r"((?:[A-Za-z][\w/-]*\s+){1,7}?[A-Za-z][\w/-]*)\s*\(\s*" + acr + r"s?\s*\)")
    after = re.compile(r"\b" + acr + r"s?\s*\(\s*((?:[A-Za-z][\w/-]*\s+){0,6}[A-Za-z][\w/-]*)\s*\)")
    docs = defaultdict(set)
    shown = defaultdict(Counter)
    titles = defaultdict(Counter)
    from vint.premise import _title_acronym
    for p in rag._load(c, ids).values():
        text = p.title + " . " + p.text
        found = []
        for m in before.finditer(text):
            words = m.group(1).split()
            # the shortest tail of the words that spells the acronym
            for i in range(len(words) - 1, -1, -1):
                if _spells(words[i:], acronym):
                    found.append(" ".join(words[i:]))
                    break
        for m in after.finditer(text):
            words = m.group(1).split()
            if _spells(words, acronym):
                found.append(" ".join(words))
        for f in found:
            key = _key(f)
            docs[key].add(p.doc)
            shown[key][f] += 1
            t = _title_acronym(p.title)
            if t and fold(t) != fold(acronym):
                titles[key][t] += 1
    out = []
    for key, ds in docs.items():
        if len(ds) < MIN_DOCS:
            continue
        form = shown[key].most_common(1)[0][0]
        form = " ".join(w if w.isupper() else w[:1].upper() + w[1:] for w in form.split())
        top = titles[key].most_common(1)
        # the field, when the documents agree on it (otherwise none: better than a wrong one)
        ctx = top[0][0] if top and top[0][1] >= 2 and top[0][1] >= 0.3 * sum(titles[key].values()) \
            and len(top[0][0]) >= 3 else ""
        out.append(Meaning(form, len(ds), ctx))
    out.sort(key=lambda m: -m.docs)
    return out


_EXP = {}


def _key(expansion):
    """One key for the forms of a meaning: plural, case, hyphens and inner acronyms aside
    ("Ethernet VPN" and "Ethernet Virtual Private Network", "Translator" and "Translation")."""
    if "x" not in _EXP:
        try:
            from vint import rag
            from vint.tools import Tools
            _EXP["x"] = rag.expansions(Tools("en").rfcs)
        except Exception:
            _EXP["x"] = {}
    out = []
    for w in re.findall(r"[A-Za-z0-9]+", expansion):
        k = re.sub(r"[^a-z0-9]", "", fold(w))
        if w.isupper() and len(w) >= 2 and _EXP["x"].get(k):
            out += [x for x in re.findall(r"[a-z0-9]+", fold(_EXP["x"][k][0])) if x not in SMALL]
        elif k not in SMALL:
            out.append(k)
    return " ".join((w[:-1] if w.endswith("s") and len(w) > 3 else w)[:6] for w in out)


def check(question, u, history=(), lang="fr"):
    """An Ambiguity to ask about, or None (the question says what it is about)."""
    if u is None or u.inherited:
        return None
    f = fold(question)
    words = re.findall(r"[\w'-]+", question)
    others = [e for e in u.entities if e.text != u.main and e.kind != "id"]
    if u.main is None or fold(u.main) in VAGUE_SUBJECTS:
        if history or CHAT.search(f) or ACTION.search(f) or not VAGUE.search(f) or len(words) > 14:
            return None
        return Ambiguity("vague")
    main = next((e for e in u.entities if e.text == u.main), None)
    if main is None or main.kind != "acronym" or others or len(words) > 8 or history:
        return None
    # the acronym alone: "C'est quoi LSP ?"; "une adresse MAC", "les routes EVPN" say which
    from vint.claims import ASKING, words as stems
    if stems(question) - stems(main.text) - {w[:6] for w in ASKING}:
        return None
    if u.intent not in ("explain", "other") and "define" not in (u.intents or []):
        return None
    ms = meanings(main.text)
    if len(ms) >= 2 and ms[1].docs >= max(MIN_DOCS, SECOND * ms[0].docs):
        return Ambiguity("acronym", main.text, [m for m in ms if m.docs >= max(MIN_DOCS, SECOND * ms[0].docs)])
    return None


VAGUE_SUBJECTS = {"protocole", "protocol", "reseau", "network", "le protocole", "the protocol"}
