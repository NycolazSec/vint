"""What a question takes for granted, checked before answering (no model, no network).

"Pourquoi le port 443 est-il réservé à SSH ?", "Why was RFC 2328 the specification of
BGP-4?", "Pourquoi OSPF est-il limité à 15 sauts ?": a question can carry a false idea.
Answering it as asked spreads the error, so Vint checks what the question asserts against
what it can check, and says so first when the documents or the registries disagree.

Checks, all against local data:

  - a port said to belong to a service: tcpcat's dictionary and the IANA registry;
  - an RFC said to define something: the RFC index (title), and the RFC that does define it;
  - a figure with a unit (128 bytes, 15 hops): how the documents about the subject state it,
    and to which subject they tie it;
  - a statement the documents contradict in so many words ("UDP does not guarantee
    delivery", "IPv6 does not use ARP"): a sentence naming the subject and the asserted
    thing with a negation, quoted with its source.

Each correction carries its source. Nothing is invented: when no check applies, nothing is
said. The rules are generic: nothing here names a protocol.
"""
import re
from dataclasses import dataclass, field

from vint.family import fold


@dataclass
class Correction:
    kind: str  # port, rfc, figure, contradicted
    text: str  # what to tell the reader, in the question's language
    source: str = ""
    quote: str = ""
    wrong: tuple = ()  # (what it is said of, the figure, words of the right owner): OSPF, 179, (bgp,)

    def as_dict(self):
        return {"kind": self.kind, "text": self.text, "source": self.source, "quote": self.quote}


@dataclass
class Premises:
    corrections: list = field(default_factory=list)

    def text(self, lang):
        if not self.corrections:
            return ""
        head = ("Attention, la question part d'une idée qui ne correspond pas à mes sources : " if lang == "fr" else
                "Note: the question assumes something my sources do not support: ")
        return head + " ".join(c.text for c in self.corrections)

    def repeated_in(self, sentence):
        """The correction a sentence of an answer goes against: it says of the same subject the same wrong figure,
        without denying it and without naming the right owner."""
        f = fold(sentence)
        for c in self.corrections:
            if not c.wrong:
                continue
            who, n, owners = c.wrong
            says = rf"(?<![\w.]){re.escape(str(n))}(?![\w.]\d)"
            if (re.search(rf"(?<![\w-]){re.escape(fold(who))}(?![\w-])", f) and re.search(says, f)
                    and not any(o and o in f for o in owners)
                    and not re.search(rf"(?:\bpas\b|\bnot\b|\bjamais\b|\bnever\b)[^.,;:]{{0,30}}{says}", f)):
                return c
        return None

    def as_dict(self):
        return [c.as_dict() for c in self.corrections]


# "pourquoi X fait Y ?", "why does X do Y?": the asserted part is what follows the subject
WHY = re.compile(r"(?i)^\s*(?:pourquoi|why|comment se fait-il que|how come)\b")
NEG = re.compile(r"(?i)\b(?:not|no longer|never|without|instead of|rather than|unlike|cannot|can't|doesn't|does not|"
                 r"don't|do not|isn't|is not|aren't|are not|removed|replaced|deprecated|obsoleted|eliminat\w*|"
                 r"ne\b[^.]{0,40}?\bpas|n'[^.]{0,40}?\bpas|ne\b[^.]{0,40}?\bplus|n'[^.]{0,40}?\bplus|jamais|aucun\w*|"
                 r"sans|au lieu d[eu]|contrairement|remplac\w*|supprim\w*|retir\w*|obsol[eè]te)\b")
UNITS = {"bit": "bits", "bits": "bits", "byte": "bytes", "bytes": "bytes", "octet": "bytes", "octets": "bytes",
         "hop": "hops", "hops": "hops", "saut": "hops", "sauts": "hops"}
FIGURE = re.compile(r"(?i)\b(\d{1,6})[\s-]*(bits?|bytes?|octets?|hops?|sauts?)\b")
SAY = {"fr": {"port": "le port {n}/{proto} est celui de {names}{also}.",
              "port_also": " ; {svc} utilise le port {ports}",
              "port_proto": "{svc} utilise le port {n} en {right}, pas en {wrong}.",
              "rfc": "la RFC {n} s'intitule « {title} »{other}.",
              "rfc_other": " ; {term} est défini par la RFC {m} (« {mtitle} »)",
              "rfc_none": "la RFC {n} n'existe pas dans l'index des RFC.",
              "unit": "mes documents sur {subject} parlent de {n} {unit_seen}, pas de {n} {unit_asked} ({src}).",
              "owner": "mes documents associent « {phrase} » à {owner}, pas à {subject} ({src}).",
              "said": "{src} dit : « {quote} »."},
       "en": {"port": "port {n}/{proto} is {names}{also}.",
              "port_also": "; {svc} uses port {ports}",
              "port_proto": "{svc} uses port {n} over {right}, not {wrong}.",
              "rfc": "RFC {n} is titled \"{title}\"{other}.",
              "rfc_other": "; {term} is defined by RFC {m} (\"{mtitle}\")",
              "rfc_none": "RFC {n} does not exist in the RFC index.",
              "unit": "my documents on {subject} speak of {n} {unit_seen}, not {n} {unit_asked} ({src}).",
              "owner": "my documents tie \"{phrase}\" to {owner}, not to {subject} ({src}).",
              "said": "{src} says: \"{quote}\"."}}
UNIT_FR = {"bits": "bits", "bytes": "octets", "hops": "sauts"}


def check(question, u, tools, lang="fr"):
    """The corrections to make before answering (empty when the question's premises hold
    or cannot be checked)."""
    out = Premises()
    if u is None or not question:
        return out
    for fn in (_ports, _rfcs, _figures, _contradicted):
        try:
            out.corrections += fn(question, u, tools, lang)
        except Exception:  # a check that fails says nothing
            continue
        if len(out.corrections) >= 2:
            break
    return out


# ------------------------------------------------------------------ ports
def _service_terms(question, u, tools):
    """The services and protocols the question names, with their dictionary entries."""
    out = []
    for e in u.entities:
        if e.kind not in ("acronym", "compound", "name"):
            continue
        hit = tools.lookup(e.text) if len(e.text) >= 3 else None
        out.append((e.text, hit))
    return out


def _ports(question, u, tools, lang):
    from vint.understand import PORT_NAMED
    m = PORT_NAMED.search(question)
    if not m:
        return []
    n = int(m.group(1) or m.group(2))
    proto = "udp" if re.search(r"(?i)\budp\b", question) else "tcp"
    on_port = [e for e in tools.dict if n in (e.get("UDP" if proto == "udp" else "Ports") or [])]
    names_on = {fold(x) for e in on_port for x in [e.get("ID") or "", e.get("Name") or ""] + list(e.get("Aliases") or [])}
    iana = [x for x in (tools.etc.get((n, proto)) or [])]
    names_on |= {fold(x) for x in iana}
    other_proto = "tcp" if proto == "udp" else "udp"
    names_other = {fold(x) for x in (tools.etc.get((n, other_proto)) or [])}
    if not on_port and not iana and not names_other:
        return []
    say = SAY[lang if lang in SAY else "en"]
    out = []
    for term, hit in _service_terms(question, u, tools):
        if fold(term) in ("tcp", "udp", "port") or fold(term) in names_on:
            continue
        if fold(term) in names_other and not (on_port or iana):
            # "VXLAN ... port TCP 4789": the registry assigns it in UDP only
            out.append(Correction("port", say["port_proto"].format(svc=term, n=n, right=other_proto.upper(),
                                                                    wrong=proto.upper()), "IANA registry",
                                  wrong=(term, f"{n}/{proto}", ())))
            break
        if hit is not None and hit in on_port:
            continue
        if hit is None and not _is_protocol(term, tools):
            continue  # a word the registries do not know: nothing to compare
        if hit is not None and not (hit.get("Ports") or hit.get("UDP")):
            continue
        if not on_port and not iana:
            continue
        names = ", ".join(dict.fromkeys([tools.name(e) for e in on_port[:2]] or [x.upper() for x in iana[:2]]))
        also = ""
        if hit is not None:
            ports = sorted(set(hit.get("Ports") or []) | set(hit.get("UDP") or []))[:3]
            also = say["port_also"].format(svc=term, ports=", ".join(map(str, ports)))
        out.append(Correction("port", say["port"].format(n=n, proto=proto, names=names, also=also),
                              "tcpcat dictionary, IANA registry", wrong=(term, n, tuple(x for x in names_on if x))))
        break
    return out


def _is_protocol(term, tools):
    from vint.understand import known_terms, key_of
    shown, counts = known_terms(tools)
    return counts.get(key_of(term), 0) >= 5


# ------------------------------------------------------------------ RFC numbers
def _rfcs(question, u, tools, lang):
    from vint import rag
    nums = [int(x) for x in re.findall(r"(?i)\bRFC\s*(\d{1,5})\b", question)]
    if not nums:
        return []
    say = SAY[lang if lang in SAY else "en"]
    terms = [e.text for e in u.entities if e.kind in ("acronym", "compound", "phrase") and fold(e.text) != "rfc"]
    out = []
    for n in nums[:2]:
        e = tools.rfcs.get(n)
        if e is None:
            out.append(Correction("rfc", say["rfc_none"].format(n=n), "RFC index"))
            continue
        for term in terms:
            if rag.mentions(e["title"], term) or rag.mentions(e.get("abstract") or "", term):
                continue
            other = ""
            try:
                found = rag.define_rfcs(term, tools.rfcs, k=3)
            except Exception:
                found = []
            for m, why in [(x[0], x[1]) if isinstance(x, tuple) else (x, None) for x in found]:
                me = tools.rfcs.get(int(m)) if str(m).isdigit() else None
                if me and rag.mentions(me["title"], term):
                    other = say["rfc_other"].format(term=term, m=m, mtitle=me["title"])
                    break
            out.append(Correction("rfc", say["rfc"].format(n=n, title=e["title"], other=other), "RFC index"))
            break
    return out


# ------------------------------------------------------------------ figures with a unit
def _figures(question, u, tools, lang):
    from vint import rag
    if not u.main:
        return []
    m = FIGURE.search(question)
    if not m:
        return []
    n, unit = m.group(1), UNITS[m.group(2).lower()]
    c = rag.connect()
    if c is None:
        return []
    say = SAY[lang if lang in SAY else "en"]
    ids = [r[0] for r in rag._rows(c, rag._fts_terms([u.main]) + f' AND "{n}"', 400)]
    passages = rag._load(c, ids).values()
    seen = {}
    src = {}
    for p in passages:
        for mm in FIGURE.finditer(p.text):
            if mm.group(1) == n:
                k = UNITS[mm.group(2).lower()]
                seen[k] = seen.get(k, 0) + 1
                src.setdefault(k, p.label)
    asked, other = seen.get(unit, 0), {k: v for k, v in seen.items() if k != unit}
    if other:
        best = max(other, key=other.get)
        if other[best] >= 3 and other[best] >= 5 * asked and {best, unit} <= {"bits", "bytes"}:
            shown = (lambda x: UNIT_FR.get(x, x)) if lang == "fr" else (lambda x: x)
            return [Correction("figure", say["unit"].format(subject=u.main, n=n, unit_seen=shown(best),
                                                           unit_asked=shown(unit), src=src[best]), src[best])]
    if asked == 0 and unit == "hops":
        # the figure belongs to another subject: which acronyms the documents tie it to
        phrase_q = f'"{n} hops" OR "{n} sauts"'
        ids = [r[0] for r in rag._rows(c, phrase_q, 200)]
        owners, where, docs = {}, {}, set()
        for p in rag._load(c, ids).values():
            acr = _title_acronym(p.title)
            if not acr or (p.doc, acr) in docs:
                continue
            docs.add((p.doc, acr))
            owners[acr] = owners.get(acr, 0) + 1
            where.setdefault(acr, p.label)
        mine = owners.pop(u.main.upper(), 0)
        if owners and not mine:
            top = max(owners, key=owners.get)
            if owners[top] >= 2:
                phrase = f"{n} {UNIT_FR['hops'] if lang == 'fr' else 'hops'}"
                return [Correction("figure", say["owner"].format(phrase=phrase, owner=top, subject=u.main,
                                                                 src=where[top]), where[top],
                                   wrong=(u.main, n, (fold(top),)))]
    return []


def _title_acronym(title):
    """The acronym a document title is about: "RIP Version 2", "RIPng for IPv6" -> RIP,
    "Network Service Header (NSH) ..." -> NSH, "Routing Information Protocol" -> RIP."""
    m = re.search(r"\(([A-Z][A-Z0-9-]{1,9})\)", title or "")
    if m:
        return m.group(1)
    m = re.search(r"\b([A-Z][A-Z0-9]{1,5}(?:-[A-Z0-9]{1,5})?)(?:ng|v\d)?\b", title or "")
    if m:
        return m.group(1)
    words = [w for w in re.findall(r"[A-Za-z][\w-]*", title or "") if w.lower() not in ("of", "the", "a", "an", "for",
                                                                                     "and", "to", "in", "on")]
    if 2 <= len(words) <= 4 and all(w[0].isupper() for w in words):
        return "".join(w[0] for w in words).upper()
    return None


# ------------------------------------------------------------------ statements the documents contradict
INSTEAD = re.compile(r"(?i)\b(?:instead of|rather than|au lieu d[eu']|plut[oô]t que|replac\w* by|remplac\w* par|"
                     r"without (?:the )?need (?:for|of)|no need (?:for|of)|eliminat\w* the need (?:for|of)|"
                     r"sans (?:avoir )?besoin d[eu'])\s*(?:the |a |an |any |le |la |les |l')?$")
COMPARING = re.compile(r"\b(?:prefer\w*|prefere\w*|better than|worse than|mieux que|moins bien|plus que|rather|versus|vs|"
                       r"compar\w*|difference|than|choos\w*|chose|chois\w*|over|plutot que|au lieu de|instead of)\b")
DENY = re.compile(r"(?i)\b(?:not|no longer|never|cannot|can't|doesn't|does not|don't|do not|isn't|is not|aren't|"
                  r"are not|removed|replaced|ne\b[^.]{0,30}?\bpas|n'[^.]{0,30}?\bpas|ne\b[^.]{0,30}?\bplus|"
                  r"n'[^.]{0,30}?\bplus|jamais|aucun\w*|supprim\w*|retir\w*)\b")


def _at(s, term):
    return [m.start() for m in re.finditer(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", s, re.I)]


def _denied(s, main, other):
    """Whether the sentence denies `other` of `main`: "...over UDP instead of TCP" after the
    subject, or the subject, a few words, a negation and the term ("TLS 1.3 does not support
    RSA")."""
    mains = _at(s, main)
    if not mains:
        return False
    for o in _at(s, other):
        before = s[:o]
        if INSTEAD.search(before) and any(m < o for m in mains):
            return True
        for m in mains:
            if m >= o:
                continue
            span = s[m + len(main):o]
            if len(span.split()) > 8 or re.search(r"[.;:]", span):
                continue
            neg = DENY.search(span)
            if neg and len(span[:neg.start()].split()) <= 3 and len(span[neg.end():].split()) <= 3:
                return True
    return False
def _asserted(question, u):
    """The words of what a "why" question asserts, without the subject and the asking words."""
    from vint.claims import ASKING, words
    if not WHY.search(question):
        return set()
    subject = words(" ".join([u.main or ""] + list(getattr(u, "aliases", None) or [])))
    return words(question) - subject - {w[:6] for w in ASKING} - {"pourqu"}


def _contradicted(question, u, tools, lang):
    """For "why does X do Y?" where Y names another protocol or technique: a sentence of the
    documents naming X in which a negation bears on Y ("instead of TCP", "does not support
    RSA key transport")."""
    from vint import rag
    from vint.claims import sentences, words
    if not u.main or not WHY.search(question):
        return []
    # a comparison ("préfèrent IS-IS à OSPF", "scale better than OSPF") asserts nothing of the other
    if COMPARING.search(fold(question)):
        return []
    others = [e.text for e in u.entities if e.text != u.main and e.kind in ("acronym", "compound")
              and fold(e.text) not in ("rfc",)]
    if not others:
        return []
    asserted = _asserted(question, u)
    c = rag.connect()
    if c is None:
        return []
    query = rag._fts_terms([u.main], all_of=True) + " AND (" + rag._fts_terms(others[:2]) + ")"
    ids = [r[0] for r in rag._rows(c, query, 150)]
    best = None
    for p in rag._load(c, ids).values():
        for s in sentences(p.text):
            if len(s) > 260 or not rag.mentions(s, u.main):
                continue
            for o in others[:2]:
                if _denied(s, u.main, o):
                    score = 2 + len(asserted & words(s)) + (1 if p.authority >= 0.8 else 0)
                    if best is None or score > best[0]:
                        best = (score, s.strip(), p.label)
    if best is None:
        return []
    say = SAY[lang if lang in SAY else "en"]
    return [Correction("contradicted", say["said"].format(src=best[2], quote=best[1]), best[2], best[1])]
