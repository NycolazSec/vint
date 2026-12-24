"""The evidence for a question, and an answer made of it when the model's does not hold.

gather() looks for passages per sub-question (vint.understand): the local
documents (vint.rag: RFC full texts, Wikipedia, documentation), the RFCs the
official index says define the subject (vint.rfcfind), and, with Internet,
the pages opened on recognised sites (vint.online.pages). A passage counts
for a sub-question only if it names what that sub-question is about.

compose() writes the answer from those passages, sub-question by
sub-question: the sentences that deal with each one, quoted as they are
(in English when the source is), each with its source. Nothing is
paraphrased or invented; what no passage covers is listed as not found.
This is what Vint shows when no try of the model passes the checks
(vint.claims): sourced extracts rather than a fluent wrong answer.
"""
import re
import time
from dataclasses import dataclass, field

from vint import rag
from vint.family import fold

KIND = {"rfc": "standard", "wiki_fr": "reference", "wiki_en": "reference", "frr": "documentation",
        "netbooks": "reference", "wikibooks_fr": "reference", "freebsd": "documentation", "man_en": "documentation",
        "man_fr": "documentation", "mdn_en": "documentation", "mdn_fr": "documentation"}
DAMAGED = re.compile(r"\b(?:la|le|les|l'|de|du|des|une?|the|a|an|in|of|dans|par|en)\s*[.;,:]\s*$|\+-{3,}|"
                     r"(?:\|[^|]*){4,}|^\W*o\s|MUST|SHOULD NOT|SHALL|(?:^|\s)(?:''|\"\"|«\s*»)(?=\s|$)|^Précision\b")
# cut, ASCII art, a list item, normative text, a term lost from the source ("L'ARP '' est"), a wiki banner
NOT_EXPLAINING = re.compile(r"(?i)security considerations|iana considerations|acknowledg|terminology|"
                            r"requirements? (?:notation|language)|conventions|normative|appendix|abbreviations")
CUES = {  # what sentences that answer this kind of sub-question tend to contain
    "how": r"utilis|use[sd]?\b|maint|echang|exchang|envo|send|construi|build|calcul|comput|diffus|flood|transm|"
           r"forward|base de donn|database|topolog|chemin|path|route|voisin|neighbo|annonc|advertis|fonctionn|works",
    "why": r"\bcar\b|parce|because|afin|so that|avantage|advantage|prefer|stabilit|scalab|econom|mieux|better|"
           r"permet|allows?|fournisseur|provider|operat|opérat",
    "compare": r"tandis|alors que|whereas|while|unlike|contrairement|differ|compar|les deux|both|similar|"
               r"plus que|moins que|than",
    "define": r"\best\b|\bis\b|\bsont\b|\bare\b|protocole|protocol|standard|norme|describes|specifies|"
              r"defines|décrit|définit|technolog",
    "relation": r"control plane|plan de contr|data plane|plan de donn|encapsul|transport|carr|achemin|uses?\b|"
                r"utilis|over\b|sur\b|signal|advertis|annonc",
}
STOP = set("""les des une est sont pour par avec dans sur aux que qui quoi cela cette ces son ses leur comment
pourquoi quel quelle quels quelles explique expliquer moi difference entre fonctionnement fonctionne niveaux
niveau paquets paquet protocole protocoles ainsi certains certaines utilisent utilise plutot what how why which
the and for are with does work works between explain protocol""".split())

TEXTS = {
    "fr": {"not_found": "Pas trouvé dans mes documents", "sources": "Sources",
           "note": "Réponse composée d'extraits de mes documents, cités tels quels : je n'ai pas réussi à rédiger "
                   "moi-même une réponse qui passe mes vérifications.",
           "en": " (en anglais)", "web": "page web, non vérifiée"},
    "en": {"not_found": "Not found in my documents", "sources": "Sources",
           "note": "Answer made of extracts of my documents, quoted as they are: I could not write an answer of my "
                   "own that passes my checks.",
           "en": "", "web": "web page, unverified"},
}


@dataclass
class Doc:
    label: str
    title: str
    section: str
    text: str
    url: str
    kind: str  # standard, reference, documentation, web:<site kind>, card
    lang: str
    score: float
    names_subject: bool
    source: str = ""
    rfc: int = None
    why: list = field(default_factory=list)

    def as_dict(self):
        return {"label": self.label, "section": self.section, "kind": self.kind, "lang": self.lang,
                "score": round(self.score, 4), "names_subject": self.names_subject, "url": self.url,
                "why": self.why, "extract": self.text[:200]}


@dataclass
class Evidence:
    understanding: object
    general: list = field(default_factory=list)
    by_sub: list = field(default_factory=list)  # one list of Docs per sub-question
    timings: dict = field(default_factory=dict)
    queries: list = field(default_factory=list)

    def docs(self):
        seen, out = set(), []
        for d in self.general + [d for ds in self.by_sub for d in ds]:
            k = (d.label, d.section, d.text[:60])
            if k not in seen:
                seen.add(k)
                out.append(d)
        return out

    def passages(self):
        """(label, title, text) for vint.claims."""
        return [(d.label, d.title, d.text) for d in self.docs()]

    @property
    def found(self):
        return any(d.names_subject for d in self.docs())

    def as_dict(self):
        u = self.understanding
        return {"general": [d.as_dict() for d in self.general],
                "by_sub": [{"sub": s.text, "docs": [d.as_dict() for d in ds]}
                           for s, ds in zip(u.subquestions if u else [], self.by_sub)],
                "queries": self.queries, "timings": {k: round(v, 3) for k, v in self.timings.items()}}


def _doc(p):
    return Doc(p.label, p.title, p.section or "", p.text, p.url, KIND.get(p.source, "reference"), p.lang, p.score,
               p.names_subject, p.source, p.rfc, list(p.why))


def _words(text, drop=()):
    out = []
    for w in re.findall(r"[A-Za-zÀ-ÿ0-9]+", text):
        f = fold(w)
        if len(f) >= 4 and f not in STOP and f not in drop and not w.isupper():
            out.append(w)
    return out


def gather(u, tools=None, research=None, lang="fr", k=4):
    """The passages for each sub-question of an Understanding (see the module doc)."""
    ev = Evidence(u)
    if not u or not u.main or not rag.available():
        return ev
    t0 = time.time()
    defining = []
    if tools is not None and hasattr(tools, "rfcs"):
        defining = [n for n, sc, why in rag.define_rfcs(u.main, tools.rfcs, k=2) if "title" in why or sc >= 6]
    main = u.main
    ev.queries.append({"terms": [main], "define": True, "defining": defining})
    found = rag.search([main], subject=main, lang=lang, define=True, defining=defining, k=6, per_doc=2)
    # the subject's own documents whole: the article titled by it, the lead of the RFC that defines it
    own = rag.document(main, limit=30)  # the articles titled by the subject, in every language
    for p in found:
        if "document titled by the subject" in p.why and p.doc not in [x.doc for x in own]:
            own += rag.document(p.doc, limit=14)
    for n in defining[:1]:
        own += rag.document(f"RFC {n}", limit=6, lead_only=True)
    seen = {p.id for p in found}
    for p in own:
        if p.id not in seen:
            p.score = max(x.score for x in found) * 0.9 if found else 0.05
            found.append(p)
            seen.add(p.id)
    ev.general = [_doc(p) for p in found]
    ev.timings["general"] = time.time() - t0
    pages = _page_docs(research)
    for s in u.subquestions:
        t = time.time()
        focus = [f for f in s.focus if f and f != main] or [main]
        drop = {fold(x) for f in s.focus for x in re.split(r"[-/ ]", f)}
        extra = _words(s.text, drop)
        if s.kind in ("define",) and focus == [main]:
            docs = list(ev.general)
        elif s.kind == "define":
            f0 = focus[0]
            ev.queries.append({"terms": [f0], "define": True})
            nums = [n for n, sc, why in rag.define_rfcs(f0, tools.rfcs, k=2) if "title" in why or sc >= 6] \
                if tools is not None and hasattr(tools, "rfcs") else []
            found = rag.search([f0], subject=f0, lang=lang, define=True, defining=nums, k=8, per_doc=2)
            own = rag.document(f0, limit=6, lead_only=True)
            for p in found:
                if "document titled by the subject" in p.why and p.doc != f0:
                    own += rag.document(p.doc, limit=4, lead_only=True)
            for n in nums[:1]:
                own += rag.document(f"RFC {n}", limit=4, lead_only=True)
            ids = {p.id for p in found}
            top = max((p.score for p in found), default=0.05)
            found += [p for p in own if p.id not in ids and not setattr(p, "score", top) and True]
            if f0 in u.aspects and main and not rag.mentions(main, f0):
                # "les paquets LSP" in a question on IS-IS: an aspect of the subject, defined in its
                # context (a link state PDU), never by the documents of another field (MPLS tunnels)
                found = _in_context(found + rag.search([f0, main], subject=f0, lang=lang, k=12, per_doc=2), main)
            docs = [_doc(p) for p in found]
        elif s.kind == "relation":
            ev.queries.append({"terms": s.focus, "relation": True})
            found = rag.search(s.focus, subject=s.focus[-1], lang=lang, extra=extra, k=12, per_doc=2)
            docs = [_doc(p) for p in found if sum(rag.mentions(p.text, f) for f in s.focus) >= 2]
        elif s.kind == "compare" and len(s.focus) >= 2:
            a, b = s.focus[0], s.focus[1]
            ev.queries.append({"terms": [a, b], "extra": extra})
            found = rag.search([a, b], subject=a, lang=lang, extra=extra + [b], k=10, per_doc=2)
            both = [p for p in found if rag.mentions(p.text, b) and rag.mentions(p.text + " " + p.title, a)]
            docs = [_doc(p) for p in (both or found)][:k]
        else:
            f0 = focus[0]
            terms = [f0] + ([main] if f0 != main else [])
            ev.queries.append({"terms": terms, "extra": extra})
            found = rag.search(terms, subject=f0, lang=lang, extra=extra, k=12, per_doc=2)
            if f0 != main and not rag.mentions(main, f0):
                # an aspect of the subject: only passages that are about the subject too. "LSP" in a
                # question on IS-IS is a link state PDU, not an MPLS tunnel: the context decides.
                found = _in_context(found, main)
                for p in found:
                    p.why.append("also names the subject")
            docs = [_doc(p) for p in found][:k]
        docs += [d for d in pages if rag.mentions(d.text, focus[0])][:2]
        ev.by_sub.append(docs)
        ev.timings[f"sub {len(ev.by_sub)}"] = time.time() - t
    return ev


def _in_context(found, main):
    """The passages read in the subject's context: first those of documents about the subject
    (RFC 5311 « … Link State PDU (LSP) Space for IS-IS »), then those that only name it
    (a GMPLS document that mentions IS-IS-TE in passing), never the others."""
    seen, about, naming = set(), [], []
    for p in found:
        if p.id in seen:
            continue
        seen.add(p.id)
        if rag.mentions(p.title, main):
            about.append(p)
        elif rag.mentions(p.text, main):
            naming.append(p)
    return about + naming


def _page_docs(research):
    out = []
    for pg in getattr(research, "pages", None) or []:
        for head, text in pg.passages:
            out.append(Doc(f"{pg.title} — {pg.domain}", pg.title, head, text, pg.url, f"web:{pg.kind}",
                           pg.lang or "en", 0.0, True, "web"))
    return out


# ------------------------------------------------------------------ composing
@dataclass
class Composition:
    text: str
    used: list
    covered: list
    missing: list
    sections: list = field(default_factory=list)


def _clean(sentence):
    s = re.sub(r"\s*\(\s*\)", "", sentence)
    s = re.sub(r"\s+([,.;:])", r"\1", s)
    return re.sub(r"\s{2,}", " ", s).strip()


def _pick(docs, focus, words, used, lang, kind="other", define_of=None, n=2, prefer=(), context=None):
    """The best sentences for one sub-question. They name its focus (both terms for a
    comparison); for a definition, a sentence that says what the subject is; for how,
    why and compare, sentences with what such answers contain (uses, because,
    whereas...). Passages of the subject's own documents (prefer) and in the question's
    language come first; normative clauses, ASCII art and boilerplate never."""
    cue = re.compile(CUES[kind], re.I) if kind in CUES else None
    wset = {fold(w)[:6] for w in words}
    best = None
    for rank, d in enumerate(docs):
        if NOT_EXPLAINING.search(d.section or "") or not rag.mentions(d.text + " " + d.title, focus[0]):
            continue
        sents = [_clean(x) for x in rag.sentences(d.text)]
        sents = [x for x in sents if not DAMAGED.search(x) and x not in used and 8 <= len(x.split()) <= 70]
        if len(focus) > 1:
            sents = [x for x in sents if all(rag.mentions(x + " " + (d.title if i == 0 else ""), f)
                                             for i, f in enumerate(focus))]
        else:
            sents = [x for x in sents if rag.mentions(x, focus[0]) or (define_of is None and rag.mentions(d.title, focus[0])
                                                                        and cue and cue.search(x))]
        if context and not rag.mentions(d.title, context):
            # an aspect of the subject (LSP in a question on IS-IS): a sentence of a document about
            # another field counts only if it names the subject itself
            sents = [x for x in sents if rag.mentions(x, context)]
        if define_of:
            names = [define_of] + [x for x in re.split(r"[-\s]", define_of)
                                   if sum(c.isupper() for c in x) >= 2 and len(x) >= 3 and x != define_of]
            defs = []
            for x in sents:  # "… les trois éléments suivants: MP-BGP (…) Le MultiProtocole BGP (MP-BGP) est …"
                tail = x.rsplit(": ", 1)[-1] if ": " in x else x
                if any(rag._definition(tail, nm) for nm in names):
                    defs.append(tail if any(rag._definition(tail, nm) for nm in names) else x)
            lead = not d.section or re.match(r"(?i)(?:abstract|(?:1\.\s*)?(?:introduction|overview|description))\b",
                                             d.section)
            about = "document titled by the subject" in d.why or (d.rfc and rag.mentions(d.title, define_of)
                                                                   and "an extension or a side document" not in d.why)
            if not defs and lead and about:  # no "X is a...": what the lead of a document about it says
                defs = [x for x in sents if cue and cue.search(x) and rag.mentions(x, define_of)][:1]
            if not defs:
                continue
            pick = defs[:1] + [x for x in sents if x not in defs and cue and cue.search(x)][:n - 1]
        else:
            def sc(x):
                f = {w[:6] for w in re.findall(r"[a-z0-9]+", fold(x))}
                return (2 if cue and cue.search(x) else 0) + len(wset & f) + sum(rag.mentions(x, t) for t in focus)
            ranked = sorted(sents, key=lambda x: -sc(x))
            pick = [x for x in ranked[:n] if sc(x) >= 2]
            pick.sort(key=sents.index)
        if not pick:
            continue
        # what the sentences say for this sub-question first, then the passage's own rank
        def worth(x):
            f = {w[:6] for w in re.findall(r"[a-z0-9]+", fold(x))}
            return (2 if cue and cue.search(x) else 0) + len(wset & f) + sum(rag.mentions(x, t) for t in focus)
        quality = sum(worth(x) for x in pick) + (4 if define_of and any(
            rag._definition(pick[0], nm) for nm in [define_of]) else 0)
        score = (1 + quality) * (1.3 if d.lang == lang else 1.0) * (1.6 if d in prefer else 1.0)
        if define_of and "an extension or a side document" in d.why:
            score *= 0.4  # what a subject is: its own documents, not those of its extensions
        score *= (1 + 10 * (d.score or 0)) / (1 + 0.05 * rank)
        if best is None or score > best[0]:
            best = (score, d, pick)
    return best


def _pick_relation(docs, terms, used, lang, n=2):
    """Sentences that name two of the terms at least and say how they go together."""
    cue = re.compile(CUES["relation"], re.I)
    best = None
    for rank, d in enumerate(docs):
        sents = [_clean(x) for x in rag.sentences(d.text)]
        sents = [x for x in sents if not DAMAGED.search(x) and x not in used and 8 <= len(x.split()) <= 70
                 and sum(rag.mentions(x, t) for t in terms) >= 2 and cue.search(x)]
        if not sents:
            continue
        sents.sort(key=lambda x: -sum(rag.mentions(x, t) for t in terms))
        score = (d.score or 0.01) * (1.3 if d.lang == lang else 1.0) / (1 + 0.1 * rank) * \
            (1 + 0.3 * sum(rag.mentions(sents[0], t) for t in terms))
        if best is None or score > best[0]:
            best = (score, d, sents[:n])
    return best


def compose(ev, lang="fr"):
    """An answer made of extracts, one block per sub-question (see the module doc)."""
    u = ev.understanding
    T = TEXTS["fr" if lang == "fr" else "en"]
    if not u or not u.subquestions or not ev.found:
        return None
    used_docs, used_sents, blocks, covered, missing = [], set(), [], [], []

    def cite(d):
        for i, x in enumerate(used_docs, 1):
            if x.label == d.label and x.url == d.url and (x.section == d.section or x.source != "rfc"):
                return i
        used_docs.append(d)
        return len(used_docs)

    for s, docs in zip(u.subquestions, ev.by_sub):
        focus = [f for f in s.focus if f and f != u.main] or [u.main]
        if s.kind == "compare" and len(s.focus) >= 2:
            focus = s.focus[:2]
        if s.kind == "relation":
            got = _pick_relation(docs, s.focus, used_sents, lang)
            if got:
                _, d, sents = got
                n = cite(d)
                used_sents.update(sents)
                body = " ".join(sents)
                if d.lang != lang and lang == "fr":
                    body = f"« {body} »{T['en']}"
                blocks.append((s, f"{body} [{n}]"))
                covered.append(s.text)
            else:
                missing.append(s.text)
            continue
        if s.kind == "troubleshoot":
            # a failure the user describes is not diagnosed by quoting standards or encyclopedias: what a
            # document says about the subject is no cause and no fix ("pose un problème" is not a diagnosis)
            missing.append(s.text)
            continue
        words = _words(s.text)
        define = focus[0] if s.kind == "define" and len(focus) == 1 else None
        pool = list(ev.general) + [d for d in docs if d not in ev.general]
        context = u.main if u.main and focus[0] in u.aspects and not rag.mentions(u.main, focus[0]) else None
        got = _pick(pool, focus, words, used_sents, lang, kind=s.kind, define_of=define, prefer=ev.general,
                    context=context)
        if not got:
            missing.append(s.text)
            continue
        _, d, sents = got
        n = cite(d)
        used_sents.update(sents)
        body = " ".join(sents)
        if d.lang != lang and lang == "fr":
            body = f"« {body} »{T['en']}"
        blocks.append((s, f"{body} [{n}]"))
        covered.append(s.text)
    # extracts must answer what is asked: those for what Vint added itself (what each term is) or for the
    # situation told around the question are no answer when the question itself found nothing
    asked = [s for s in u.subquestions if s.kind != "other" and not s.derived] or \
        [s for s in u.subquestions if not s.derived] or list(u.subquestions)
    if not any(any(s is a for a in asked) for s, _ in blocks):
        return None
    lines = []
    for i, (s, body) in enumerate(blocks):
        if i == 0 and s.kind == "define":
            lines.append(body)
        else:
            lines.append(f"**{s.text}** — {body}")
    if missing:
        lines.append(f"**{T['not_found']}** : " + " ; ".join(missing) + ".")
    lines.append(T["note"])
    src = [f"{T['sources']} :"]
    for i, d in enumerate(used_docs, 1):
        sec = f", §{d.section}" if d.section and d.source == "rfc" else ""
        web = f" ({T['web']})" if d.kind.startswith("web") else ""
        src.append(f"[{i}] {d.label}{sec}{web}" + (f" — {d.url}" if d.url else ""))
    lines.append("\n".join(src))
    return Composition("\n\n".join(lines), used_docs, covered, missing, [b for _, b in blocks])
