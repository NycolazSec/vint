"""What a question asks, read before anything is looked up (no model, no network).

understand(question, history) gives an Understanding:

  - every technical term, kept whole: IS-IS, MP-BGP, EVPN-VXLAN, BGP-LS,
    SR-MPLS, SRv6, OSPFv3, L2TPv3, TCP-AO, IPv6, DNS-over-HTTPS, Level-1;
  - the main subject, the subjects it is compared with (secondary) and the
    aspects asked about (LSP, the DIS...), with the relations between them;
  - the intent (explain, how it works, compare, why, how to, troubleshoot,
    judge) and the detail expected;
  - the sub-questions, one per thing asked ("the LSP, CSNP and PSNP packets"
    gives three).

Acronyms typed in lower case (ospf) or with a slip (OSFP, VXALN) are matched
against the acronyms of the RFC index and tcpcat's dictionary: the correction
is recorded (fixed_from), never silent. A follow-up without a subject ("et
comment il converge ?") takes the subject of the previous question.

The rules are generic: nothing here names a protocol.
"""
import re
from collections import Counter
from dataclasses import asdict, dataclass, field

from vint.family import fold

TOKEN = re.compile(r"[A-Za-zÀ-ÿ0-9]+(?:(?:[-/+]|\.(?=\d))[A-Za-zÀ-ÿ0-9]+)*")
CVE_ID = re.compile(r"(?i)^cve-\d{4}-\d+$")
NUMBERED = re.compile(r"^[A-Z][a-z]+-\d+$")  # Level-1, Type-5
COMPARED_BEFORE = re.compile(r"(?:plutot qu[e ]?|au lieu d[eu ]?|par rapport (?:a|au|aux)|compare(?:e|s)? (?:a|au|avec)|"
                             r"versus|vs\.?|contre|ou bien|rather than|instead of|compared (?:to|with)|"
                             r"(?:plus|moins|mieux|pire|meilleure?s?)(?: \w+)? qu[e ]?|"
                             r"(?:more|less|better|worse|faster|slower)(?: \w+)? than)\s*(?:l[ea ]\s*|les\s+|the\s+|d[eu ]\s*)?$")
DEFINE = re.compile(r"\b(?:c ?est quoi|c koi|cest koi|kesako|qu ?est[- ]ce que?|qu ?est[- ]ce qu|definition|"
                    r"definis|que (?:veut dire|signifie)|a quoi sert|ca sert a quoi|sert a quoi|what is|what are|"
                    r"what s|whats|define|meaning of|explique|expliquez|explain|presente|describe|decris)\b")
HOW = re.compile(r"\b(?:comment (?:il |elle |ils |elles |ca |cela |on )?(?:fonctionne|marche|ca marche|ca fonctionne|travaille|converge|se passe|se deroule)|"
                 r"fonctionnement|fonctionne-t-il|fonctionne-t-elle|marche-t-il|mecanisme|how does|how do|"
                 r"how (?:\w+ ){0,3}works?|algorithme|election|processus|deroulement)\b")
COMPARE = re.compile(r"\b(?:difference|differences|differe|compar\w*|plutot qu|versus|vs|par rapport|au lieu d|"
                     r"rather than|instead of|better than|mieux que|ou bien|"
                     r"(?:plus|moins|aussi) \w+ que|(?:more|less|better|worse|faster|slower|safer) (?:\w+ )?than)\b")
WHY = re.compile(r"\b(?:pourquoi|why)\b")
HOWTO = re.compile(r"\b(?:comment (?:configurer|installer|mettre en place|activer|desactiver|securiser|deployer|"
                   r"faire|bloquer|ouvrir|fermer|tester|diagnostiquer|verifier|regler)|how (?:to|can i|do i|should i))\b")
TROUBLE = re.compile(r"\b(?:ne (?:marche|fonctionne|repond|monte|passe) (?:pas|plus)|erreur|panne|plante|bloque|"
                     r"probleme|souci|doesn t work|does not work|error|fails?|failing|down)\b")
JUDGE = re.compile(r"\b(?:grave|dangereux|risque|securise|vulnerable|faut-il|dois-je|est-ce que je dois|should i|"
                   r"is it safe|dangerous|safe|serieux|serious|inquiet\w*|worried|worry|concerned|how bad|"
                   r"a quel point|est[- ]ce (?:que c ?est )?(?:un )?(?:probleme|souci)|c ?est (?:un )?(?:probleme|souci) si|"
                   r"is (?:it|that|this) a problem)\b")
# "quel problème ARP résout-il ?" asks what ARP is for, not for a repair
SOLVES = re.compile(r"\bproblemes? (?:qu e |que |qu )?(?:\w+ ){0,4}(?:resout|resolvent|regle|reglent|corrige|corrigent|evite|evitent|"
                    r"solves?|addresses|fixes)\b|\b(?:solves?|addresses|fixes) (?:\w+ ){0,2}problems?\b")
# "est-ce un problème si 6443 est joignable ?" asks for a judgement, not a repair
JUDGE_PROBLEM = re.compile(r"\b(?:est[- ]ce (?:que c ?est )?(?:un )?(?:probleme|souci)|"
                           r"c ?est (?:un )?(?:probleme|souci) si|is (?:it|that|this) a problem)\b")
DEEP = re.compile(r"\b(?:en detail|detaille|approfondi|en profondeur|tout sur|complet|in depth|in detail|deep dive)\b")
SHORT = re.compile(r"\b(?:en bref|rapidement|en une phrase|en deux mots|court|resume|tl ?dr|briefly|quickly|"
                   r"in one sentence|short)\b")
BEGINNER = re.compile(r"\b(?:simplement|simple|debutant|pour les nuls|vulgaris\w*|comme si j avais|simply|beginner|"
                      r"eli5|plain words)\b")
FOLLOW = re.compile(r"\b(?:il|elle|ils|elles|ce protocole|cette technologie|ca|cela|celui-ci|it|this|that|they)\b")

# words that start a sentence or a clause with a capital without naming anything
COMMON = set("""c est quoi qu explique explique-moi expliquez dis donne pourquoi comment quel quelle quels quelles
quand ou est sont le la les un une des du de et en dans pour par sur avec sans mon ma mes ton ta tes son sa ses
notre votre leur je tu il elle on nous vous ils elles ce cet cette ces cela ca bonjour salut merci oui non peux
peut puis dois doit faut existe y a-t-il what why how which when where who is are does do can could should would
the a an and or but in on for with about tell explain describe give please hello hi thanks yes no si mais donc
alors aussi ainsi certains certaines quelques plusieurs tous toutes chaque autre autres voici voila""".split())
STOPLIKE = COMMON | set("protocole protocoles protocol protocols paquet paquets packet packets niveau niveaux level "
                        "levels algorithme algorithm election mode modes reseau reseaux network networks".split())


# who the question is addressed to is not what it is about: "Salut Vint, tu vas bien ?"
ASSISTANT = {"vint"}
GREETED = re.compile(r"^\s*(?:salut|bonjour|bonsoir|coucou|hello|hi|hey|merci|thanks|thank you|dear)\s*,?\s*$")
# a port asked about: "port 5000", "3389/tcp", or a number that is open, exposed, reachable...
PORT_NAMED = re.compile(r"(?i)\b(?:ports?|tcp|udp)\s+(?:(?:tcp|udp)\s+)?(?:n[°o]\s*)?(\d{1,5})\b(?![.,]\d)"
                        r"|\b(\d{1,5})\s*/\s*(?:tcp|udp)\b")
PORT_BARE = re.compile(r"(?<![\w./:-])(\d{2,5})(?![\w.:/%-]|\s*(?:ms|s|mo|go|ko|mb|gb|kb|octets|bytes|bits?|"
                       r"ans|years?|jours?|days?|heures?|hours?|minutes?|secondes?|seconds?|fois|times|%)\b)")
EXPOSED = re.compile(r"\b(?:ouverts?|ouvertes?|open|opened|expos\w*|joignables?|reachable|accessibles?|"
                     r"visibles?|en ecoute|ecoute|listening|listens?|shows? up|apparait|shodan|pare-feu|firewall|"
                     r"bloquer|block|fermer|close|services?|derriere|behind|tourne\w*|running|repond\w*|"
                     r"answers?|responds?)\b")
NOT_A_PORT_BEFORE = re.compile(r"(?:\b(?:rfc|tls|ssl|http|ipv|version|v|vlan|vni|as|asn|area|zone|mtu|mss|ttl|"
                               r"en|in|since|depuis|de|from|to|a|jusqu|sur)|\d)\s*$")
ACRONYM_BEFORE = re.compile(r"\b(?!TCP\b|UDP\b)[A-Z]{2,}\d*\s*$")


@dataclass
class Entity:
    text: str  # as it will be shown: IS-IS, OSPF (an acronym typed "ospf" comes back in capitals)
    key: str  # folded, without separators: isis, mpbgp, dnsoverhttps
    kind: str  # acronym, compound, numbered, name, phrase, id
    pos: int
    count: int = 1
    role: str = "aspect"  # main, secondary, aspect
    fixed_from: str = None  # the token as typed, when it was a slip (OSFP)
    parts: list = field(default_factory=list)  # for a phrase: MP-BGP EVPN-VXLAN -> both


@dataclass
class SubQuestion:
    text: str
    kind: str  # define, how, compare, why, howto, troubleshoot, judge, other
    focus: list  # entity texts
    derived: bool = False  # added by Vint (each term of a phrase, how they go together), not asked as such


@dataclass
class Understanding:
    question: str
    lang: str
    main: str = None
    secondary: list = field(default_factory=list)
    aspects: list = field(default_factory=list)
    entities: list = field(default_factory=list)
    acronyms: list = field(default_factory=list)
    intent: str = "other"
    intents: list = field(default_factory=list)
    relations: list = field(default_factory=list)
    detail: str = "normal"  # short, normal, deep
    audience: str = "default"  # default, beginner
    subquestions: list = field(default_factory=list)
    fixes: list = field(default_factory=list)  # [(typed, understood)]
    inherited: bool = False  # the subject comes from the previous question
    aliases: list = field(default_factory=list)  # other names of the subject: the service on the port asked

    def as_dict(self):
        d = asdict(self)
        d["entities"] = [{"text": e.text, "kind": e.kind, "role": e.role, "fixed_from": e.fixed_from}
                         for e in self.entities]
        return d

    def terms(self):
        """The subject first, then the others: what retrieval looks for."""
        out = [self.main] if self.main else []
        return out + [x for x in self.secondary + self.aspects if x not in out]


def norm(text):
    """Folded, apostrophes as spaces: "C'est quoi" -> "c est quoi"."""
    return re.sub(r"['’`]", " ", fold(text))


def key_of(text):
    return re.sub(r"[-/+.\s_]+", "", fold(text))


# ------------------------------------------------------------------ known acronyms
_KNOWN = {}


def known_terms(tools=None):
    """{key: shown form} for the acronyms of the RFC index titles and tcpcat's dictionary,
    with their counts (to pick the likeliest when a slip has two neighbours)."""
    if "terms" in _KNOWN:
        return _KNOWN["terms"], _KNOWN["counts"]
    if tools is None:
        from vint.tools import Tools
        tools = Tools("en")
    forms, counts, plain = {}, Counter(), Counter()
    for e in tools.rfcs.values():
        for tok in TOKEN.findall(e["title"]):
            if not _acronymish(tok) and tok.isalpha():
                plain[key_of(tok)] += 1  # "Internet", "Search": a word, wherever a title shouts it
            if _acronymish(tok):
                k = key_of(tok)
                counts[k] += 1
                forms.setdefault(k, Counter())[tok] += 1
                for part in re.split(r"[-/]", tok):
                    if _acronymish(part) and len(part) >= 2:
                        kp = key_of(part)
                        counts[kp] += 1
                        forms.setdefault(kp, Counter())[part] += 1
    for e in tools.dict:
        for name in [e.get("Name") or "", e.get("ID") or ""] + list(e.get("Aliases") or []):
            if _acronymish(name):
                k = key_of(name)
                counts[k] += 3
                forms.setdefault(k, Counter())[name] += 3
    shown = {k: c.most_common(1)[0][0] for k, c in forms.items()}
    _KNOWN["terms"], _KNOWN["counts"], _KNOWN["plain"] = shown, counts, plain
    return shown, counts


def _a_word(key):
    """Whether the titles mostly write it as a word ("Internet" 722 times, "INTERNET" in a
    few titles all in capitals): typed in lower case, it is that word, not an acronym."""
    plain = _KNOWN.get("plain") or Counter()
    return plain[key] >= max(1, _KNOWN["counts"][key])


def _count(tok):
    """How often the local documents (the retrieval index, when built) use this term."""
    try:
        from vint import rag
        return rag.term_count(key_of(tok))
    except Exception:
        return 0


def _a_slip_for(tok, near):
    """Whether the typed term is a slip for its known neighbour: the documents never or
    hardly use it (OSFP: 3 times, against 8,337 for OSPF), while a real term next to
    another one (CSNP 107, PSNP 65) is kept as typed."""
    typed = _count(tok)
    return typed < 3 or (typed <= 10 and _count(near) >= 500 * typed)


def _acronymish(tok):
    caps = sum(c.isupper() for c in tok)
    return len(tok) >= 2 and caps >= 2 and not tok.isdigit() and not re.fullmatch(r"[IVXLC]+", tok)


def _slip(tok, shown, counts):
    """The known acronym one slip away from an unknown one (a letter wrong, missing, extra,
    or two swapped), the most frequent if several: OSFP -> OSPF, VXALN -> VXLAN."""
    k = key_of(tok)
    if len(k) < 3 or k in shown:
        return None
    best = None
    for cand in shown:
        if abs(len(cand) - len(k)) > 1 or cand[0] != k[0] or counts[cand] < 3 or len(k) < 4:
            continue
        if _damerau1(k, cand) and (best is None or counts[cand] > counts[best]):
            best = cand
    return best


def _damerau1(a, b):
    if a == b:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if b[:i] + b[i + 1:] == a:
            return True
    return False


# ------------------------------------------------------------------ entities
def entities(question, tools=None):
    shown, counts = known_terms(tools)
    out, starts = [], _sentence_starts(question)
    for m in TOKEN.finditer(question):
        tok, pos = m.group(0), m.start()
        f = fold(tok)
        if CVE_ID.match(tok) or re.fullmatch(r"(?i)rfc\s*\d+", tok):
            out.append(Entity(tok.upper(), key_of(tok), "id", pos))
            continue
        if tok.isdigit() or len(tok) < 2 or (f in COMMON and not _acronymish(tok)):
            continue
        kind, text, fixed = None, tok, None
        if "-" in tok and any(_acronymish(p) for p in tok.split("-")):
            kind = "compound"
        elif NUMBERED.match(tok):
            kind = "numbered"
        elif _acronymish(tok):
            kind = "acronym"
            if key_of(tok) not in shown and tok.isupper() and tok.isalpha():
                near = _slip(tok, shown, counts)
                if near and _a_slip_for(tok, near):
                    fixed, text = tok, shown[near]
        elif tok.islower() and key_of(tok) in shown and len(tok) >= 3 and counts[key_of(tok)] >= 5 \
                and f not in STOPLIKE and not _a_word(key_of(tok)):
            kind, text = "acronym", shown[key_of(tok)]  # "ospf" typed in lower case
        elif tok[0].isupper() and tok[1:].islower() and pos not in starts and f not in STOPLIKE and len(tok) >= 4 \
                and f not in ASSISTANT and not GREETED.search(norm(question[:pos])):
            kind = "name"  # a name inside the sentence: Dijkstra, Juniper, Multihoming
        if kind is None:
            continue
        if kind == "acronym":  # "TLS 1.3", "HTTP 2": the version is part of the name
            v = re.match(r"\s+(?:v(?:ersion)?\s*)?(\d(?:\.\d)?)(?![\d.])", question[m.end():])
            if v and not re.match(r"\s+\d{2,}", question[m.end():]):
                text = f"{text} {v.group(1)}"
        k = key_of(text)
        prev = next((e for e in out if e.key == k), None)
        if prev:
            prev.count += 1
            continue
        out.append(Entity(text, k, kind, pos, fixed_from=fixed))
    return _phrases(question, out, tools)


def _sentence_starts(q):
    starts = {0}
    for m in re.finditer(r"[.?!;:]\s+|^\s*", q):
        starts.add(m.end())
    for m in re.finditer(r"\s*\n\s*", q):
        starts.add(m.end())
    for m in re.finditer(r"(?:^|\n)\s*(?:[-•*–]|\d{1,2}[.)])\s+", q):  # "- Masque : …": an item starts like a sentence
        starts.add(m.end())
    return starts


_TITLE_PAIRS = {}


def _title_pairs(tools):
    """Pairs of words that RFC titles use side by side ("segment routing", "graceful restart")."""
    rfcs = getattr(tools, "rfcs", None) or {}
    key = id(rfcs)
    if key not in _TITLE_PAIRS:
        pairs = set()
        for e in rfcs.values():
            w = re.findall(r"[a-z0-9]+", fold(e.get("title", "")))
            pairs.update(zip(w, w[1:]))
        _TITLE_PAIRS.clear()
        _TITLE_PAIRS[key] = pairs
    return _TITLE_PAIRS[key]


def _phrases(question, ents, tools=None):
    """Two technical terms side by side make one subject: "MP-BGP EVPN-VXLAN"; two names
    too when standards titles use them together ("Segment Routing", not "Juniper Cisco")."""
    pairs = _title_pairs(tools) if tools is not None else set()
    out, i = [], 0
    while i < len(ents):
        e = ents[i]
        j = i
        while j + 1 < len(ents) and (_joins(ents[j], ents[j + 1]) or (
                ents[j].kind == ents[j + 1].kind == "name"
                and (fold(ents[j].text), fold(ents[j + 1].text)) in pairs)):
            gap = question[ents[j].pos + len(_typed(question, ents[j])):ents[j + 1].pos]
            if gap.strip():
                break
            j += 1
        if j > i:
            parts = ents[i:j + 1]
            text = " ".join(p.text for p in parts)
            out.append(Entity(text, key_of(text), "phrase", e.pos, parts=[p.text for p in parts]))
            out.extend(parts)  # the parts stay known, as aspects of the phrase
            i = j + 1
        else:
            out.append(e)
            i += 1
    return out


def _joins(a, b):
    """Side by side, two terms name one thing when one at least is an acronym or a compound
    (MP-BGP EVPN-VXLAN, Multihoming All-Active), not two plain names (Juniper Cisco)."""
    techn = ("acronym", "compound", "name")
    return a.kind in techn and b.kind in techn and ("name", "name") != (a.kind, b.kind)


def _typed(question, e):
    m = TOKEN.match(question, e.pos)
    return m.group(0) if m else e.text


# ------------------------------------------------------------------ sub-questions
CLAUSE_SPLIT = re.compile(r"(?<=[?!])\s+|(?<=\.)\s+(?=[A-ZÀ-Ý])|\s*;\s*|,?\s+ainsi que\s+|,?\s+as well as\s+|"
                          r",?\s+(?:et|and)\s+(?=(?:comment|pourquoi|quel|quelle|quels|quelles|quand|how|why|what|"
                          r"which|when)\b)|,\s+(?=(?:le|la|les|l'|l’|du|des|the)\s?)")
ITEM_SPLIT = re.compile(r",\s*|\s+(?:et|and|ou|or)\s+")


def _clean(text):
    text = re.sub(r"^(?:explique[sz]?-moi|expliquez-moi|explique|dis-moi|parle-moi d[eu']|peux-tu m'expliquer|"
                  r"can you explain|explain|tell me about)\s+", "", text.strip(), flags=re.I)
    text = text.strip(" ,.;?!")
    return text[:1].upper() + text[1:] if text else text


def _kinds(text):
    f = norm(text)
    out = [k for k, rx in (("compare", COMPARE), ("troubleshoot", TROUBLE), ("why", WHY), ("howto", HOWTO),
                           ("how", HOW), ("define", DEFINE), ("judge", JUDGE))
           if rx.search(SOLVES.sub(" ", JUDGE_PROBLEM.sub(" ", f)) if k == "troubleshoot" else f)]
    return out or ["other"]


def _clauses(question):
    raw = [c for c in CLAUSE_SPLIT.split(question) if c and c.strip(" ,.;?!")]
    out = []
    for c in raw:  # "C'est quoi ce protocole ? MP-BGP EVPN-VXLAN": the terms belong to the question before
        if out and _kinds(c) == ["other"] and len(c.split()) <= 6 and not any(
                w in norm(c) for w in (" est ", " sont ", " a ", " ont ")) and _kinds(out[-1]) != ["other"] \
                and not TOKEN.search(out[-1]) or (out and _kinds(c) == ["other"] and len(c.split()) <= 4
                                                  and _kinds(out[-1]) != ["other"]):
            out[-1] = out[-1].rstrip(" ?") + " : " + c
        else:
            out.append(c)
    return out


TELLS = re.compile(r"^(?:(?:mais|et|or|pourtant|cependant|alors|du coup|but|and|however|yet|so)\s+)?"
                   r"(?:je|j|mon|ma|mes|nous|notre|nos|on|i|i m|i ve|my|we|our)\s")
WANTS = re.compile(r"\b(?:veux|voudrais|aimerais|souhaite|cherche a|j ai besoin|besoin de savoir|want|would like|"
                   r"need to know|wonder|like to know)\b")
DATA_LINE = re.compile(r"^\s*(?:[-•*–]\s*)?[^:\n]{1,40}:\s*\S*\d")


def _situation(clause):
    """A clause that tells the situation instead of asking: "Mon ordinateur a cette configuration :
    - Masque : 255.255.255.0", "mais je n'arrive pas à accéder à Internet". The values and the symptom
    are what the question is about, not things to look up one by one."""
    c = clause.strip()
    if c.endswith("?") or _kinds(c) != ["other"]:
        return False
    lines = [x for x in c.split("\n") if x.strip()]
    return all(DATA_LINE.match(x) or x.rstrip().endswith(":") or (TELLS.match(norm(x).strip(" -")) and not WANTS.search(norm(x)))
               for x in lines)


def subquestions(question, ents, main):
    out = []
    clauses = _clauses(question)
    asking = [c for c in clauses if not _situation(c)]
    if asking and len(asking) < len(clauses) and any(c.strip().endswith("?") or _kinds(c) != ["other"] for c in asking):
        clauses = asking  # what is asked is looked up; the situation it is asked about is not a question
    for clause in clauses:
        kinds = _kinds(clause)
        kind = kinds[0]
        inside = [e for e in ents if re.search(rf"(?<![\w-]){re.escape(_shown_in(clause, e))}(?![\w-])", clause)]
        inside = _drop_parts(inside)
        focus = [e.text for e in inside]
        if "why" in kinds and "compare" in kinds and len(inside) >= 2:
            # "pourquoi ... IS-IS plutôt qu'OSPF": the comparison, then the reason
            ref = main if main in focus else focus[0]
            others = [x for x in focus if x != ref]
            out.append(SubQuestion(f"{ref} comparé à {', '.join(others)}", "compare", [ref] + others))
            out.append(SubQuestion(_clean(clause), "why", focus))
            continue
        if kind == "compare" or len(inside) < 2:
            out.append(SubQuestion(_clean(clause), kind, focus or ([main] if main else [])))
            continue
        # an enumeration: "le fonctionnement des paquets LSP, CSNP et PSNP" -> one per term
        head = None
        for seg in ITEM_SPLIT.split(clause):
            seg_ents = [e for e in inside if re.search(rf"(?<![\w-]){re.escape(_shown_in(seg, e))}(?![\w-])", seg)]
            if not seg_ents:
                continue
            e = seg_ents[0]
            typed = _shown_in(seg, e)
            before = seg[:seg.find(typed)].strip()
            if before and norm(before) not in COMMON:
                head = before
                text = seg
            else:
                text = f"{head} {typed}" if head else seg
            k = _kinds(text)[0]
            out.append(SubQuestion(_clean(text), k if k != "other" else kind, [e.text]))
    seen, uniq = set(), []
    for s in out:
        k = (norm(s.text), s.kind)
        if k not in seen and s.text:
            seen.add(k)
            uniq.append(s)
    return uniq


def _shown_in(text, e):
    """How the entity is written in this text (typed in lower case, with a slip...)."""
    if e.fixed_from and e.fixed_from in text:
        return e.fixed_from
    if e.text in text:
        return e.text
    m = re.search(rf"(?i)(?<![\w-]){re.escape(e.text)}(?![\w-])", text)
    return m.group(0) if m else e.text


def _drop_parts(inside):
    phrases = [e for e in inside if e.kind == "phrase"]
    parts = {p for e in phrases for p in e.parts}
    return [e for e in inside if e.text not in parts]


# ------------------------------------------------------------------ the whole reading
def understand(question, history=(), tools=None, lang=None):
    from vint.chat_format import detect_lang
    lang = lang or detect_lang(question, "fr")
    ents = entities(question, tools)
    u = Understanding(question, lang)
    u.fixes = [(e.fixed_from, e.text) for e in ents if e.fixed_from]
    techn = [e for e in ents if e.kind != "id"]
    fq = norm(question)
    # roles: a term right after "plutôt que", "par rapport à", "vs"... is compared with the subject
    for e in techn:
        before = norm(question[max(0, e.pos - 30):e.pos])
        if COMPARED_BEFORE.search(before) and not re.search(r"\b(?:entre|between)\b", before):
            e.role = "secondary"
    parts = {p for e in techn if e.kind == "phrase" for p in e.parts}
    candidates = [e for e in techn if e.role != "secondary" and e.text not in parts and e.kind != "numbered"]
    main = None
    if candidates:
        defined = [e for e in candidates if DEFINE.search(norm(question[max(0, e.pos - 40):e.pos]))
                   or re.search(r"\b(?:protocole|protocol|technologie|technology|norme|standard)\s*$",
                                fold(question[max(0, e.pos - 25):e.pos]))]
        pool = defined or candidates
        main = max(pool, key=lambda e: (e.count * 2 + (3 if e is pool[0] else 0) + (2 if e.kind == "phrase" else 0),
                                        -e.pos))
        main.role = "main"
    prev = _previous(history, tools) if history else None
    if main is None and prev and prev.main and (FOLLOW.search(fq) or len(question.split()) <= 8):
        u.main, u.inherited = prev.main, True
    elif main is not None and prev and prev.main and _refers_back(question, main) \
            and fold(prev.main) not in fold(question):
        # "Et quel port UDP utilise-t-il ?" after a question on VXLAN: "il" is VXLAN, UDP an aspect;
        # "Et SRv6, quelle différence ?" changes the subject (the term comes right after "et")
        main.role = "aspect"
        main, u.main, u.inherited = None, prev.main, True
    at = _port_at(question)
    port = at[0] if at else None
    named = main is not None and main.kind in ("acronym", "compound", "phrase")
    if port is not None and not (named and (DEFINE.search(norm(question[max(0, main.pos - 40):main.pos]))
                                            or (main.pos < at[1] and USES_PORT.search(fq)))):
        # "le 3389 exposé sur mon VPS": the port is the subject, the VPS or the NAS only where it is
        if main is not None:
            main.role = "aspect"
        main, u.main, u.inherited = None, f"port {port}", False
        u.aliases = service_names(port, tools)
    if main is None and not u.main:
        head = _head_phrase(question)
        if head:
            u.main = head
    if main is not None:
        u.main = main.text
    if main is not None:
        first = _clauses(question)[0]
        listed = [e for e in techn if e is not main and e.role == "aspect" and e.text not in parts
                  and e.kind in ("acronym", "compound", "phrase")
                  and re.search(rf"(?<![\w-]){re.escape(_shown_in(first, e))}(?![\w-])", first)
                  and re.search(rf"(?<![\w-]){re.escape(_shown_in(first, main))}(?![\w-])", first)]
        for e in listed:  # listed with the subject in the same first clause: subjects too
            e.role = "secondary"
    u.secondary = [e.text for e in techn if e.role == "secondary"]
    u.aspects = [e.text for e in techn if e.role == "aspect" and e.text != u.main]
    u.entities = ents
    u.acronyms = [e.text for e in ents if e.kind in ("acronym", "compound")]
    u.subquestions = subquestions(question, techn, u.main)
    if not u.subquestions:
        u.subquestions = [SubQuestion(_clean(question), _kinds(question)[0], [u.main] if u.main else [])]
    for s in u.subquestions:  # "comment fonctionne-t-il ?": the subject is the main one
        if not s.focus and u.main:
            s.focus = [u.main]
    if main is not None and main.kind == "phrase":
        # "MP-BGP EVPN-VXLAN": what each term is, then how they go together
        names = []
        for p in main.parts:  # EVPN-VXLAN is also EVPN and VXLAN
            names.append(p)
            acr = [x for x in p.split("-") if _acronymish(x) and len(x) >= 3]
            if len(acr) >= 2:
                names += acr
        extra = [SubQuestion(("C'est quoi " if lang == "fr" else "What is ") + p, "define", [p], True) for p in names]
        # the term-by-term definitions replace the definition of the whole, which no text gives as such
        u.subquestions = [x for x in u.subquestions if not (x.kind == "define" and x.focus == [main.text])]
        u.subquestions += [x for x in extra if norm(x.text) not in {norm(y.text) for y in u.subquestions}]
        together = [p for p in names if p not in main.parts or "-" not in p or len(names) == len(main.parts)]
        u.subquestions.append(SubQuestion(
            (f"Comment {', '.join(together[:-1])} et {together[-1]} fonctionnent ensemble" if lang == "fr" else
             f"How {', '.join(together[:-1])} and {together[-1]} work together"), "relation", together, True))
    kinds = [s.kind for s in u.subquestions]
    u.intents = list(dict.fromkeys(kinds))
    order = ("troubleshoot", "howto", "judge", "compare", "define", "how", "why", "other")
    main_kinds = [k for k in kinds if k != "other"] or ["other"]
    if "define" in main_kinds and "compare" in main_kinds:
        u.intent = "explain+compare"
    elif "define" in main_kinds or "how" in main_kinds:
        u.intent = "explain"
    else:
        u.intent = min(main_kinds, key=order.index)
    for e in techn:
        if e.role == "secondary" and u.main:
            u.relations.append((u.main, "compared_with", e.text))
        elif e.kind == "phrase":
            for a, b in zip(e.parts, e.parts[1:]):
                u.relations.append((a, "combined_with", b))
        elif e.role == "aspect" and u.main and e.text != u.main and e.text not in parts:
            u.relations.append((u.main, "has_aspect", e.text))
    words = len(question.split())
    if SHORT.search(fq):
        u.detail = "short"
    elif DEEP.search(fq) or len(u.subquestions) >= 4 or words >= 35:
        u.detail = "deep"
    if BEGINNER.search(fq):
        u.audience = "beginner"
    return u


REFERS_BACK = re.compile(r"-t-(?:il|elle)s?\b|\b(?:il|elle)s? (?!y\b)[a-z]|\b(?:on|je|tu|nous|vous) (?:le|la|les|l) ?[a-z]"
                         r"|\b(?:it|its|they|them|that context|this context|in that case)\b")
HEAD_CUE = re.compile(r"^(?:c ?est quoi|qu ?est[- ]ce qu ?(?:e )?|qu ?est[- ]ce que|a quoi sert|que fait|quel est le role d|"
                      r"explique(?: moi)?|what is|what are|what does|how does|how do)\s+")
HEAD_STOP = set("sur dans en et pour par avec sans entre ou au aux est sont fait do does work works mean in on for "
                "and with between or is are used".split())
DETERMINERS = set("le la les l un une des d du the a an".split())


# "OSPF utilise le port 179", "DHCP uses port 53": the protocol is the subject, its port an aspect
USES_PORT = re.compile(r"\b(?:utilis\w*|emploi\w*|uses?|using|ecout\w* sur|listens? on|tourn\w* sur|runs? on|"
                       r"passe par|goes through)\b")


def port_asked(question):
    """The port number a question is about, or None: "port 5000", "3389/tcp", or a bare
    number when the question says it is open, exposed or reachable ("le 3389 exposé sur
    mon VPS", "443 reachable from the whole internet"); never a version, an RFC, a VLAN,
    an MTU or a duration."""
    found = _port_at(question)
    return found[0] if found else None


def _port_at(question):
    m = PORT_NAMED.search(question)
    if m:
        n = int(m.group(1) or m.group(2))
        return (n, m.start()) if 0 < n <= 65535 else None
    if not EXPOSED.search(norm(question)):
        return None
    for m in PORT_BARE.finditer(question):
        n = int(m.group(1))
        before = question[max(0, m.start() - 12):m.start()]
        if 0 < n <= 65535 and not NOT_A_PORT_BEFORE.search(fold(before)) and not ACRONYM_BEFORE.search(before):
            return n, m.start()
    return None


_TOOLS = {}


def service_names(port, tools=None):
    """What tcpcat's dictionary calls the service on a port (an answer naming MongoDB names
    the subject of "port 27017" too): its id, aliases and short names."""
    if tools is None:
        if "t" not in _TOOLS:
            from vint.tools import Tools
            _TOOLS["t"] = Tools("en")
        tools = _TOOLS["t"]
    out = []
    for e in tools.dict:
        if port not in (e.get("Ports") or []):
            continue
        names = [e.get("ID") or ""] + list(e.get("Aliases") or [])
        for n in (e.get("Name") or "", e.get("NameFR") or ""):
            names += re.findall(r"\(([^)]+)\)", n)  # "Remote Desktop (RDP)" -> RDP
            n = re.sub(r"\s*\([^)]*\)", "", n).strip()
            if n and len(n.split()) <= 2:
                names.append(n)
        for n in names:
            if len(n) >= 3 and n.lower() not in {x.lower() for x in out}:
                out.append(n)
    return out


def _refers_back(question, main):
    """The question speaks of the previous subject with a pronoun, and its own term is not
    what it is about ("Et VXLAN ?", "Et SRv6, quelle différence ?" change the subject)."""
    f = norm(question)
    if not REFERS_BACK.search(f):
        return False
    lead = re.match(r"^\s*(?:et|and|puis|then)\s+(?:le |la |l |les |du |de )?(\S+)", f)
    return not (lead and fold(lead.group(1)).startswith(fold(main.text.split()[0])))


def _head_phrase(question):
    """With no technical term, what the question asks about: the words after "c'est quoi",
    "à quoi sert", "what is" (determiners left out), up to a clause word: "une passerelle
    par défaut" -> "passerelle", "a subnet" -> "subnet", "la commande ping" -> "commande ping"."""
    f = norm(question).strip(" ?!.")
    m = HEAD_CUE.match(f)
    if not m:
        return None
    words = f[m.end():].split()
    while words and words[0] in DETERMINERS:
        words = words[1:]
    out = []
    for w in words:
        end = w[-1] in ",;:"
        w = w.rstrip(",;:")
        if not w or w in HEAD_STOP or w in DETERMINERS and out and out[-1] not in ("de", "of"):
            break
        out.append(w)
        if len(out) == 4 or end:
            break
    while out and out[-1] in ("de", "of", "d"):
        out.pop()
    if not out:
        return None
    # the same words as typed (accents kept): "masque de sous-réseau", not "masque de sous-reseau"
    m2 = re.search(r"(?<![a-z0-9])" + r"\s+".join(map(re.escape, out)) + r"(?![a-z0-9])", f)
    shown = question.strip(" ?!.")
    if m2 and norm(shown)[m2.start():m2.end()] == f[m2.start():m2.end()]:
        return shown[m2.start():m2.end()]
    return " ".join(out)


def _previous(history, tools):
    for turn in reversed(list(history)):
        if "user" in turn:
            u = understand(turn["user"], (), tools)
            if u.main:
                return u
    return None
