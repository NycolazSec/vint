"""Analytic questions on scan results (read by vint/solve/scan.py): which machines have SSH and HTTPS,
which one has the most open ports, how many ports are open on at least two machines, what share of the
ports is open, what would stay open if port 22 were closed...

Each sentence is read into a Query, the structured form of what it asks, before anything is computed:

    op        count, distinct, list, yesno, best (the most / the least), extreme (highest / lowest port
              number), avg, sum, percent, rank, group, sets, compare, change (a real change to the data)
    unit      what is counted or given back: host, port (an entry: a port of a machine), number (a port
              number, whatever the machine), service
    where     a condition on entries: ("atom", field, value), ("and", ...), ("or", ...), ("not", c),
              ("xor", a, b), ("true",)
    having    a condition on machines: ("has", where) — the machine has an entry that meets it —,
              ("count", where, cmp, n), and the same and / or / not / xor
    by        the groups of a group, a rank, a best or an average: host, number, service, state, proto
    measure   what is counted in each group: entries, hosts, services
    cmp       a numeric condition: (operator, n, on what) — "exactly two machines", "at least 3 ports"
    hosts     the machines named, in the order said; setop: inter, union, diff, symdiff
    changes   what a hypothesis changes, on a copy of the data (the data given stays as it is)

The Query is then computed on the entries, computed again another way, and checked against what the
question asks (a list of machines is no answer to "which one has the most"). What cannot be read into a
Query is said as such, never answered with a list that looks like an answer. Nothing here uses the
model or the network.
"""
import copy
import re
from collections import Counter
from dataclasses import dataclass, field

from vint.family import fold, without_non_ports

NUMBERS = {"zero": 0, "aucun": 0, "aucune": 0, "none": 0, "no": 0, "un": 1, "une": 1, "one": 1, "a": 1, "single": 1, "seul": 1, "seule": 1,
           "deux": 2, "two": 2, "trois": 3, "three": 3, "quatre": 4, "four": 4, "cinq": 5, "five": 5, "six": 6, "sept": 7, "seven": 7,
           "huit": 8, "eight": 8, "neuf": 9, "nine": 9, "dix": 10, "ten": 10}
NUM = r"(\d+|zero|un|une|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|one|two|three|four|five|seven|eight|nine|ten)"
HOST_NOUN = r"(?:machines?|hotes?|hosts?|serveurs?|servers?|equipements?|postes?|cibles?|targets?|devices?|vms?|ip|adresses?|nodes?|noeuds?)"
PORT_NOUN = r"(?:ports?)"
SERVICE_NOUN = r"(?:services?|protocoles applicatifs)"
CMP_WORDS = [  # (pattern before the number, operator)
    (r"exactement|exactly|precisement|tout juste|pile", "=="), (r"au moins|at least|au minimum|pas moins de|no fewer than|no less than", ">="),
    (r"au plus|at most|au maximum|pas plus de|no more than|tout au plus", "<="), (r"strictement plus de|plus de|more than|over|davantage de", ">"),
    (r"strictement moins de|moins de|fewer than|less than", "<"), (r"une seule|un seul|only one|a single|seulement une|seulement un", "==1"),
]
SUPER = r"(?:le|la|les|the)\s+(?:plus|moins|most|least|fewest)\b|\b(?:maximum|minimum)\b"
CHANGE_VERBS = {
    "closed": r"ferm\w*|clos(?:e|ed|es|ing)\b|shut(?:s|ting)?\b(?! down)|desactiv\w*|disabl\w*|arret\w*|stop\w*|coup\w*",
    "open": r"ouvr\w*|ouvert\w*|open(?:ed|s|ing)?\b|activ\w*|enabl\w*|demarr\w*|start\w*|lanc\w*",
    "filtered": r"filtr\w*|bloqu\w*|block\w*|pare-feu\w*",
    "removed": r"retir\w*|supprim\w*|enlev\w*|remov\w*|eteign\w*|etein\w*|deconnect\w*|shut down|shuts down|turn(?:ed)? off|debranch\w*|"
               r"dispar\w*|disappear\w*|tomb\w* en panne|goes down|went down|is gone|n'existait plus|"
               r"(?:taken|went|goes|go|gone|is|was|were|be|been|put|got) offline|hors ligne|hors service|hors tension",
}
HYPO = re.compile(r"\b(?:si (?:je|j'|on|nous|tu|vous|l'on)|s'(?:il|ils|on)|if (?:i|we|you|someone|the)|what if|what would|supposons (?:que|qu')|"
                  r"imaginons (?:que|qu')|admettons (?:que|qu')|en supposant (?:que|qu')|suppose (?:that|i|we)?|imagine (?:that|i|we)?|"
                  r"hypothetiquement|hypothetically|dans l'hypothese|et si\b|"
                  r"si\b(?=(?:[^?.:]|\.(?=\w)){0,60}\b(?:etait|etaient|serait|seraient|avait|avaient)\b)|if\b(?=(?:[^?.:]|\.(?=\w)){0,60}\b(?:were|was|went|got|had)\b))", re.I)
REAL = re.compile(r"\b(?:j'ai|j ai|nous avons|on a|i have|i've|we have|we've|i just|je viens d'|je viens de|nous venons de)\b|"
                  r"\b(?:a|ont|has|have) (?:ete|been)\b|\b(?:est|sont|is|are) (?:maintenant|desormais|now)\b|\b(?:i|we) (?:closed|opened|blocked|disabled|stopped|removed|filtered)\b")
QUALITY_WORDS = (r"risqu\w*|danger\w*|grave\w*|vuln\w*|critique\w*|critical|expos\w*|sensibl\w*|sensitive|important\w*|securis\w*|secure\w*|"
                 r"menac\w*|attaqu\w*|pirat\w*|faille\w*")
QUALITY = re.compile(rf"\b(?:{QUALITY_WORDS})")
MARKERS = re.compile(
    r"\b(?:le|la|les|the) (?:plus|moins|most|least|fewest)\b|\b(?:maximum|minimum|max|min)\b|\bmoyen\w*|\baverage|\b(?:the|a|weighted|arithmetic) mean\b|\bmean (?:of|number|value|per|ports?|count|score)\b|\bsomme\b|\bsum\b|"
    r"pourcentage|pour ?cent|%|\bproportion|\bpart des\b|\bquelle part\b|\bratio\b|\bfraction\b|\bpercent\w*|\bshare of\b|"
    r"\bclasse\w*|\bclassement|\btrie[rz]?\b|\btries\b|\bordonne\w*|\brank\w*|\bsort(?:ed|ing|s)?\b|\bin (?:\w+ )?order\b|\btop\s*\d+|\bordre (?:croissant|decroissant)|"
    r"\bcommuns?\b|\ben commun\b|\bin common\b|\bpartag\w*|\bshared\b|\ba la fois\b|\bsimultanement\b|\ben meme temps\b|\bboth\b|\btous les deux\b|"
    r"\btoutes les deux\b|\bmais pas\b|\bbut not\b|\bsauf\b|\bexcept\b|\bsans\b|\bwithout\b|\bsoit\b.*\bsoit\b|\beither\b|\bneither\b|\bni\b.*\bni\b|"
    r"\bxor\b|\bpas les deux\b|\bnot both\b|\bdifferen\w*|\bunion\b|\bintersection\b|\bseulement sur\b|\buniquement sur\b|\bonly on\b|"
    r"\bexactement\b|\bexactly\b|\bau moins\b|\bat least\b|\bau plus\b|\bat most\b|\b(?:plus|moins) de \S+ (?:machines?|ports?|services?|hotes?|serveurs?)\b|"
    r"\b(?:more|fewer|less) than \S+ (?:hosts?|machines?|ports?|services?|servers?)\b|\bune seule\b|\bun seul\b|\bonly one\b|"
    r"\bpar (?:machine|hote|serveur|service|etat|protocole|port)s?\b|\bper (?:host|machine|server|service|state|protocol|port)\b|"
    r"\bpour chaque\b|\bfor each\b|\bchaque (?:machine|hote|serveur)\b|\beach (?:host|machine|server)\b|"
    r"\bdistincts?\b|\bdifferents?\b|\buniques?\b|\bdistinct\b|\bdifferent\b|\bcompare\w*|\bautant de\b|\bas many\b|"
    r"\bplus de (?:\S+ ){1,3}?que\b|\bmoins de (?:\S+ ){1,3}?que\b|\bmore (?:\S+ ){1,3}?than\b|\bfewer (?:\S+ ){1,3}?than\b|\bsur toutes les\b|"
    r"\bon (?:all|every)\b|\bsur aucune\b|\bon no\b|\bne (?:sont|est) pas\b|\bn'(?:est|ont|a) pas\b|\bpas (?:du|de|d')|\b(?:are|is|do|does)n't\b|"
    r"\b(?:are|is|do|does) not\b|\bautres? que\b|\bother than\b|\bmedian\w*|\becart[- ]type\b|\bstandard deviation\b|\bvariance\b|\bcorrelation\b|"
    r"\bquartile\w*|\bpercentile\w*|\bet pas sur\b|\band not on\b|\bpas sur\b|\bmeme nombre\b|\bsame number\b|\baucun port\b|\bno (?:open )?ports?\b|"
    r"\bpas de ports?\b|\bde (?:plus|moins) que\b|\b(?:more|fewer) than\b|\breuni\w*|\bensemble\b|\bcombined\b|\bthe most \w+|"
    r"\b(?:ou|or) (?:sur|on)\b|\becart\b|\bgap\b|\bde combien\b|\bhow many (?:more|fewer)\b|\b(?:plus|moins|autant) de \w+ (?:\S+ ){0,4}?qu'")
SET_WORDS = re.compile(r"\binclu\w*|\bsous-ensemble\b|\bsubset\b|\bcontenu\w* dans\b|\bcontained in\b|\bcontien\w*|\bcontains?\b|\benglob\w*|"
                       r"\b(?:aussi|egalement) (?:\w+ )?(?:sur|on)\b|\balso (?:\w+ )?on\b|\bmemes? (?:ports?|services?)\b|\bidentiques?\b|\bsame (?:open |closed )?(?:ports?|services?)\b|"
                       r"\bidentical\b|\bdisjoint\w*|\brien en commun\b|\bnothing in common\b|\bmutuellement exclusi\w*|\bmutually exclusive\b|\bexclusion\b|"
                       r"\bdifference symetrique\b|\bsymmetric difference\b|\boverlap\w*|\bse recoupent\b")
STATS = re.compile(r"\bmedian\w*|\becarts?[- ]types?\b|\bstandard deviation\b|\bvariance\b|\bcorrelation\b|\bquartile\w*|\bpercentile\w*|\bmode statistique\b|"
                   r"\bcentile\w*|\bdecile\w*|\bquantile\w*|\bpondere\w*|\bweighted\b|\betendue\b|\binterquartile\b|\bmodal\w*|\bcovariance\b|\bregression\b")


# ------------------------------------------------------------------ the intermediate representation
@dataclass
class Change:
    to: str  # closed, open, filtered, removed
    where: tuple  # the entries it applies to (("true",) for a whole machine)
    hosts: list  # the machines it applies to ([] = all)
    text: str = ""


@dataclass
class Query:
    op: str
    unit: str = "port"
    where: tuple = ("true",)
    having: tuple = None
    by: str = None
    measure: str = "entries"
    cmp: tuple = None
    hosts: list = field(default_factory=list)
    setop: str = None
    order: str = "desc"
    limit: int = 0
    changes: list = field(default_factory=list)
    real: bool = False
    text: str = ""
    notes: list = field(default_factory=list)  # what was understood beyond the words: "et" between services of one port
    stat: dict = None  # op stat: {"kinds": [...], "sample", "method", "q", "p", "weights"} (vint/solve/scan_stats.py)
    vary: dict = None  # a change asked between before and after: {"kinds": {"abs", "rel", "points"}, "dir"}
    base: str = None  # "initial": on the data before the changes said to be real
    den: tuple = None  # op percent on machines: the machines the share is taken among ("parmi les machines qui ont SSH")
    refs: list = field(default_factory=list)  # (fr, en): what the references to the conversation were read as
    origin: str = ""  # a follow-up ("Et la médiane ?"): the question that said what is computed

    def as_dict(self):
        out = {"op": self.op, "unit": self.unit, "where": self.where, "having": self.having, "by": self.by, "measure": self.measure,
               "cmp": self.cmp, "hosts": self.hosts, "setop": self.setop, "order": self.order, "limit": self.limit,
               "changes": [{"to": c.to, "where": c.where, "hosts": c.hosts} for c in self.changes], "real": self.real}
        if self.stat:
            out["stat"] = {k: (sorted(v) if isinstance(v, set) else str(v) if k == "p" else v) for k, v in self.stat.items() if k != "weights"}
            if "weights" in self.stat:
                w = self.stat["weights"]
                out["stat"]["weights"] = {k: ({h: str(x) for h, x in v.items()} if isinstance(v, dict) else v) for k, v in w.items()}
        if self.vary:
            out["vary"] = {"kinds": sorted(self.vary["kinds"]), "dir": self.vary.get("dir")}
        if self.base:
            out["base"] = self.base
        if self.den:
            out["den"] = self.den
        return out


@dataclass
class Limit:
    """A question this engine reads as analytic but cannot compute: said, not answered with a list."""
    why: str
    text: str = ""
    op: str = "limit"

    def as_dict(self):
        return {"op": "limit", "why": self.why}


# ------------------------------------------------------------------ reading
def _t(lang, fr, en):
    return fr if lang == "fr" else en


def _num(w):
    w = fold(w)
    return int(w) if w.isdigit() else NUMBERS.get(w)


def hosts_in(text, scan):
    """The machines a text names, in the order it names them: [(start, end, host)]; those of the data with no
    port read are machines too."""
    from vint.solve.scan import IPV4, machines_named
    f = fold(text)
    found = []
    for h in machines_named(scan):
        if not h:
            continue
        keys = set(re.findall(IPV4, h)) | {x for x in re.split(r"[ ()]+", fold(h)) if len(x) >= 2 and not re.fullmatch(IPV4, x)}
        for k in keys:
            for m in re.finditer(rf"(?<![\w.-]){re.escape(fold(k))}(?![\w-]|\.\d)", f):
                found.append((m.start(), m.end(), h))
    found.sort()
    out, seen = [], set()
    for a, b, h in found:
        if h not in seen:
            seen.add(h)
            out.append((a, b, h))
    return out


def _names(scan):
    from vint.solve.scan import _service_names
    names = sorted(_service_names(scan) - {"domain"} | {"dns"}, key=len, reverse=True)
    return [n for n in names if n and not n.isdigit()]


def mentions(text, scan, skip=()):
    """Services and ports a text names, in order: [(start, end, atom)], skipping the spans given (machines, numbers)."""
    f = without_non_ports(fold(text))  # a date, a time or "WEB-01" names no port (same length: the spans stay)
    out = []
    taken = list(skip)

    def free(a, b):
        return all(b <= x or a >= y for x, y in taken)
    for m in re.finditer(r"\b(\d{1,5})/(tcp|udp)\b|\bports?\s+(\d{1,5})(?![\d.]|\s*(?:-|a|to|et \d)\s*\d)|\ble (\d{1,5})\b(?![\d.])", f):
        if free(m.start(), m.end()):
            port = int(m.group(1) or m.group(3) or m.group(4))
            if 0 < port <= 65535:
                out.append((m.start(), m.end(), ("atom", "port", port)))
                taken.append((m.start(), m.end()))
    for n in _names(scan):
        for m in re.finditer(rf"(?<![\w/-]){re.escape(n)}(?![\w-])", f):
            if free(m.start(), m.end()):
                out.append((m.start(), m.end(), ("atom", "service", "dns" if n == "domain" else n)))
                taken.append((m.start(), m.end()))
    # a bare number that is a port of the data ("si je ferme 3306 sur web1"), not a count ("3 machines") or a share
    known = {e.port for e in getattr(scan, "entries", []) or [] if e.port}
    for m in re.finditer(r"(?<![\w.:/-])(\d{1,5})(?![\w.:/%-])(?!\s*(?:%|fois|times|ports?|machines?|hotes?|hosts?|serveurs?|servers?|services?|premi\w*|first|derni\w*|last)\b)", f):
        if free(m.start(), m.end()) and int(m.group(1)) in known:
            out.append((m.start(), m.end(), ("atom", "port", int(m.group(1)))))
            taken.append((m.start(), m.end()))
    # "les ports 22 et 443": the second number of a list of ports
    for m in re.finditer(r"\bports?\s+\d{1,5}((?:\s*(?:,|et|and|ou|or)\s*\d{1,5}(?![\d.]))+)", f):
        base = m.start(1)
        for n in re.finditer(r"\d{1,5}", m.group(1)):
            a, b = base + n.start(), base + n.end()
            if free(a, b):
                out.append((a, b, ("atom", "port", int(n.group(0)))))
                taken.append((a, b))
    out.sort()
    return out


CONNECT = [  # between two mentions, what joins them (checked in this order)
    (r"\bni\b|\bnor\b", "nor"), (r"\bmais pas\b|\bbut not\b|\bet pas\b|\band not\b|\bsauf\b|\bexcept\b|\bsans\b|\bwithout\b|\bpas\b|\bnot\b", "andnot"),
    (r"\bsoit\b", "xor"), (r"\bou\b|\bor\b", "or"), (r"\bet\b|\band\b|,|\+|&", "and"),
]


def logic(text, f_orig, scan, skip=()):
    """The condition the services and ports of a text make, with "et", "ou", "mais pas", "ni", "soit... soit":
    (condition, [atoms]), or (None, [])."""
    ms = mentions(text, scan, skip)
    if not ms:
        return None, []
    low = text.lower()
    f = fold(text)
    atoms = [m[2] for m in ms]
    terms, factors = [], []
    before = f[:ms[0][0]][-30:]
    neg_first = bool(re.search(r"(?:\bsans\b|\bwithout\b|\bpas de\b|\bpas d'|\bpas\b|\bno\b|\bnot\b|\bn'ont pas\b|\bn'a pas\b|\bdon't have\b|"
                               r"\bdoesn't have\b|\bni\b|\bneither\b|\baucun\w* \w+ (?:de )?)\s*(?:le |la |les |de |du |d')?(?:service |port )?$", before))
    either = bool(re.search(r"\bsoit\b|\beither\b", before))
    neither = bool(re.search(r"\bni\b|\bneither\b", before))
    first = ("not", atoms[0]) if (neg_first or neither) else atoms[0]
    factors.append(first)
    op_seen = []
    for (a1, b1, _), (a2, b2, atom) in zip(ms, ms[1:]):
        gap_f = f[b1:a2]
        gap_low = low[b1:a2]
        kind = "and"
        for rx, k in CONNECT:
            g = gap_f
            if k == "or":
                g = re.sub(r"\bou\b", lambda m: "ou" if "où" not in gap_low else "", gap_f)  # "où" is "where", not "or"
            if re.search(rx, g):
                kind = k
                break
        op_seen.append(kind)
        if kind == "or" or kind == "xor":
            terms.append(factors)
            factors = [atom]
        elif kind in ("andnot", "nor"):
            factors.append(("not", atom))
        else:
            factors.append(atom)
    terms.append(factors)
    groups = [f[0] if len(f) == 1 else ("and",) + tuple(f) for f in terms]
    cond = groups[0] if len(groups) == 1 else ("or",) + tuple(groups)
    after = f[ms[-1][1]:]
    if (either or "xor" in op_seen or re.search(r"\bpas les deux\b|\bnot both\b|\bun seul des deux\b|\bonly one of\b|\bl'un ou l'autre mais\b", after)
            or re.search(r"\bexclusi\w*", f)) and len(groups) == 2:
        cond = ("xor", groups[0], groups[1])
    return cond, atoms


def _cmp(f):
    """The numeric conditions of a sentence: [(operator, n, noun, start)]."""
    out = []
    for rx, op in CMP_WORDS:
        if op == "==1":
            for m in re.finditer(rf"\b(?:{rx})\s+(?:de\s+|d')?(\w+)", f):
                out.append(("==", 1, _noun(m.group(1)), m.start()))
            continue
        for m in re.finditer(rf"\b(?:{rx})\s+{NUM}\s+(?:des\s+|de\s+|d')?(\w+)(?:\s+(\w+))?", f):
            n = _num(m.group(1))
            if n is not None:
                out.append((op, n, _noun(m.group(2)) or _noun(m.group(3) or ""), m.start()))
    for m in re.finditer(r"\b(?:aucun|n'ont aucun|n'a aucun|zero|pas de|no)\s+(?:open\s+|closed\s+)?(ports?|services?)\b", f):
        out.append(("==", 0, _noun(m.group(1)), m.start()))
    for m in re.finditer(rf"\b{NUM}\s+(\w+)\s+(?:ou plus|or more|au moins|minimum)\b", f):
        out.append((">=", _num(m.group(1)), _noun(m.group(2)), m.start()))
    for m in re.finditer(rf"\b{NUM}\s+(\w+)\s+(?:ou moins|or fewer|or less|au plus|maximum)\b", f):
        out.append(("<=", _num(m.group(1)), _noun(m.group(2)), m.start()))
    for m in re.finditer(rf"\b(?:sur|on)\s+(?:une seule|un seul|a single|only one|one)\s+(\w+)", f):
        out.append(("==", 1, _noun(m.group(1)), m.start()))
    for m in re.finditer(rf"\b(?:sur|on)\s+(?:aucune?|no)\s+(\w+)", f):
        out.append(("==", 0, _noun(m.group(1)), m.start()))
    out.sort(key=lambda x: x[3])
    dedup = []
    for c in out:
        if not any(abs(c[3] - d[3]) < 4 for d in dedup):
            dedup.append(c)
    return dedup


def _noun(w):
    w = fold(w or "")
    if re.fullmatch(HOST_NOUN, w):
        return "host"
    if re.fullmatch(PORT_NOUN, w):
        return "port"
    if re.fullmatch(SERVICE_NOUN, w):
        return "service"
    return None


def unit_of(f):
    """What a question counts or wants back: host, port, service, from the first noun after its question word."""
    m = re.search(r"\b(?:combien|nombre|how many|number of|quel(?:le)?s?|lesquel\w*|which|what|liste\w*|list|donne\w*(?:-moi)?|affiche\w*|"
                  r"show|classe\w*|trie\w*|rank|sort|compte\w*)\s+(?:de\s+|d'|des\s+|les\s+|la\s+|le\s+|l'|the\s+|of\s+)?(\w+)", f)
    if m and _noun(m.group(1)):
        return _noun(m.group(1))
    if m and re.fullmatch(r"ont|possedent|exposent|hebergent|disposent|have|run|expose|host", m.group(1)):
        return "host"  # "combien ont SSH ou HTTPS ?": only machines have services
    if re.match(r"\s*(?:qui|who)\b", f):
        return "host"
    for w in re.findall(r"\w+", f):
        if _noun(w):
            return _noun(w)
    return "port"


def _states(f):
    from vint.solve.scan import ASKED_STATE, _tokens, close_to
    toks = _tokens(f)
    states = tuple(s for s, words in ASKED_STATE.items() if any(close_to(t, words) for t in toks if t not in ("expose", "exposes", "exposed")))
    return states


def _with_state(cond, states):
    st = ("or",) + tuple(("atom", "state", s) for s in states) if len(states) > 1 else ("atom", "state", states[0]) if states else None
    if st is None:
        return cond
    if cond == ("true",) or cond is None:
        return st
    return ("and", cond, st)


def _host_has(cond, state):
    """A condition on services and ports, made one on machines: each atom becomes "the machine has it"."""
    if cond is None:
        return None
    if cond[0] == "atom":
        return ("has", _with_state(cond, state))
    if cond[0] == "not":
        return ("not", _host_has(cond[1], state))
    return (cond[0],) + tuple(_host_has(c, state) for c in cond[1:])


def _entry_level(cond, notes, lang):
    """The same condition on one entry: a port has one service, so "SSH et HTTPS" asks for both kinds."""
    if cond is None or cond[0] == "atom":
        return cond
    if cond[0] == "and":
        pos = [c for c in cond[1:] if c[0] != "not"]
        neg = [c for c in cond[1:] if c[0] == "not"]
        if len(pos) > 1:
            notes.append(_t(lang, "un port n'a qu'un service : « et » entre deux services compte les ports de l'un et de l'autre",
                            "a port has one service: \"and\" between two services counts the ports of both"))
            base = ("or",) + tuple(_entry_level(c, notes, lang) for c in pos)
            return ("and", base) + tuple(neg) if neg else base
    if cond[0] == "xor":
        return ("or", _entry_level(cond[1], notes, lang), _entry_level(cond[2], notes, lang))
    return (cond[0],) + tuple(_entry_level(c, notes, lang) if isinstance(c, tuple) else c for c in cond[1:])


def _changes(clause, scan, lang):
    """The changes a clause makes ("je ferme le port 22 sur A", "on retire la machine B"): [Change]."""
    f = fold(clause)
    to = next((k for k, rx in CHANGE_VERBS.items() if re.search(rf"\b(?:{rx})", f)), None)
    if to is None:
        return []
    hs = hosts_in(clause, scan)
    cond, atoms = logic(clause, f, scan, [(a, b) for a, b, _ in hs])
    if re.search(r"\b(?:partout|everywhere|toutes les machines|all (?:the )?(?:hosts|machines|servers)|tous les serveurs)\b", f):
        hs = []
    hosts = [h for _, _, h in hs]
    if cond is None:
        stop = to == "removed" or re.search(r"\b(?:arret\w*|stop\w*|coup\w*|eteign\w*|etein\w*)", f) or \
            re.search(rf"\b(?:la|le|l'|the|this|cette|ce)\s*{HOST_NOUN}\b", f)
        if to in ("removed", "closed") and hosts and stop and not re.search(r"\bports?\b", f):
            return [Change("removed", ("true",), hosts, clause)]
        return []  # "si je ferme web1": which port? said as a limit, not guessed
    if cond[0] == "and" and all(c[0] == "atom" for c in cond[1:]):
        cond = ("or",) + cond[1:]  # "je ferme 22 et 80": each of them
    return [Change(to if to != "removed" else "closed", cond, hosts, clause)]


ASKING = re.compile(r"\?|^\s*(?:is|are|does|do|did|has|have|can)\b|\b(?:combien|quel\w*|lesquel\w*|laquelle|lequel|qui|quoi|est-ce|y a-t-il|how|which|what|"
                    r"who|whom|whose|classe[rz]?|trie[rz]?|liste[rz]?|donne[rz]?|compte[rz]?|calcule[rz]?|affiche[rz]?|montre[rz]?|indique[rz]?|dis-moi|"
                    r"compare[rz]?|rank|sort|list|give|count|compute|calculate|show|tell|si|if|supposons|imaginons|suppose|imagine|fais|faites|"
                    r"admettons)\b|-t-(?:il|elle)\b")


def parse(sentence, scan, lang="fr", ctx=None):
    """The Query a sentence asks of the scan, a Limit, or None (not an analytic question: the usual reader takes it).
    ctx (vint/solve/scan_refs.Context): the questions before, for "cette machine", "la nouvelle moyenne"..."""
    from vint.solve import scan_refs, scan_stats
    original = sentence
    f = fold(sentence)
    if sentence.strip().endswith(":") and "?" not in sentence:
        return None  # it introduces the data
    if not ASKING.search(f) and not REAL.search(f):
        return None  # "C'est mon serveur web.", "Sortie de l'outil": said, not asked
    res = scan_refs.resolve(sentence, scan, lang, ctx)
    if res.limit:
        return Limit(_t(lang, *res.limit), original)
    sentence = res.text
    f = fold(sentence)
    notes = [_t(lang, *n) for n in res.notes]
    real = bool(REAL.search(f)) and not HYPO.search(f)
    hypo = HYPO.search(f)
    changes, rest, own = [], sentence, False
    if hypo and re.search(rf"\b(?:{'|'.join(CHANGE_VERBS.values())})", f[hypo.end():]):
        # the clause of the hypothesis: up to a comma, "alors"/"then", or the end
        start = hypo.start()
        m = re.search(r",|:|\balors\b|\bthen\b|\?|$", f[hypo.end():])
        end = hypo.end() + m.start()
        clause = sentence[start:end]
        new = _changes(clause, scan, lang)
        if not new:
            return Limit(_t(lang, "je ne vois pas quel changement l'hypothèse fait (port, service ou machine, et sur quelle machine)",
                            "I cannot tell what the hypothesis changes (port, service or machine, and on which machine)"), original)
        own = True
        before = ctx.changes if ctx is not None else []
        if before and scan_refs.CUMUL.search(fold(clause)):
            changes = list(before) + new  # "et si en plus je ferme 80": asked to add up
            notes.append(_t(lang, "hypothèses cumulées, comme demandé : " + " ; ".join(say_change(c, "fr") for c in changes),
                            "hypotheses added up, as asked: " + "; ".join(say_change(c, "en") for c in changes)))
        else:
            changes = new
            if before and not res.carried:
                notes.append(_t(lang, "hypothèse indépendante : elle part des données fournies, sans l'hypothèse précédente ("
                                + " ; ".join(say_change(c, "fr") for c in before) + ") ; dites « en plus » pour les cumuler",
                                "a hypothesis of its own: it starts from the data given, without the previous one ("
                                + "; ".join(say_change(c, "en") for c in before) + "); say \"also\" to add them up"))
        rest = (sentence[:start] + " " + sentence[end:]).strip(" ,")
    elif real and not res.changes:
        ch = _changes(sentence, scan, lang)
        if ch and not re.search(r"\?|\b(?:combien|quel\w*|how many|which)\b", f):
            return Query("change", changes=ch, real=True, text=original)
    if res.changes:
        own = own or not res.carried
        changes = changes + [c for c in res.changes if c not in changes]  # "sans web1", "la nouvelle moyenne"
    rf_ = fold(rest)
    vary = scan_stats.vary_asked(rf_, hypothesis=bool(changes) or res.before or bool(ctx is not None and ctx.real))
    if res.before and vary is None:
        vary = {"kinds": {"abs", "rel"}, "dir": None}
    follow = scan_refs.follow_up(rest, res, scan, lang, ctx, scan_stats.asks_stat, bool(vary) or own or bool(res.base))
    if isinstance(follow, tuple):
        return Limit(_t(lang, *follow), original)
    if follow is not None:
        q = follow
        q.notes = [_t(lang, *n) for n in q.notes]
        if own or res.base == "initial":  # "Et sans web2 ?": its own hypothesis, from the data given; "dans les données initiales": none
            q.notes = [n for n in q.notes if not n.startswith(("même hypothèse", "same hypothesis"))]
            q.changes = changes if own else []
        q.notes = notes + q.notes
        q.vary = vary or (follow.vary if own and follow.vary and not follow.vary.get("between") else None)  # "Et si je ferme 80 ?" asks the same change again
        q.base, q.text = res.base, original
        return q
    if vary:
        rest = scan_stats.strip_vary(rest, lang)
        rf_ = fold(rest)
    if changes and (not re.search(r"\w", rf_) or not re.search(r"\b(?:combien|quel|quelle|quels|quelles|lesquel|est-ce|reste|how|which|what|is|are|would|qui|who|"
                                                         r"moyen\w*|median\w*|ecart|variance|quartile\w*|percentile\w*|part|proportion|pourcentage|nombre|number)\b|\?", rf_)):
        rest = rest + (" Combien de ports restent ouverts ?" if lang == "fr" else " How many ports stay open?")
        rf_ = fold(rest)
    if scan_stats.CORRELATION.search(rf_):
        return Limit(_t(lang, "une corrélation, une covariance ou une régression entre deux mesures n'est pas encore prise en charge",
                        "a correlation, a covariance or a regression between two measures is not handled yet"), original)
    if not changes and not vary and not STATS.search(rf_) and not MARKERS.search(rf_) and not (SET_WORDS.search(rf_) and len(hosts_in(rest, scan)) >= 2) \
            and not _host_question(rest, rf_, scan):
        return None
    if re.search(rf"\b(?:le|la|les|the)\s+(?:plus|moins|most|least)\s+(?:{QUALITY_WORDS})", rf_):
        return None  # "le service le plus risqué": a judgement, for the analysis (vint/solve/scan_context.py)
    q = _read(rest, scan, lang, plain=bool(changes) or bool(vary))
    if q is None:
        if changes or vary:
            return Limit(_t(lang, "je comprends l'hypothèse ou la comparaison, pas ce qu'elle doit permettre de calculer",
                            "I understand the hypothesis or the comparison, not what it is to compute"), original)
        return None if not _strong(rf_) else Limit(_why_not(rf_, lang), original)
    if isinstance(q, Limit):
        q.text = original
        return q
    q.changes = changes
    q.vary = vary if not (q.vary and q.vary.get("between")) else q.vary
    q.base = res.base
    q.notes = notes + q.notes
    q.text = original
    return q


def rewritten(sentence, scan, lang="fr", ctx=None):
    """(sentence, notes): the sentence with its machines pointed at named ("cette machine" -> web1), for the usual
    reader, and what each reference was read as; the sentence as it is when a reference changes more than a name
    (a hypothesis, "par rapport à avant")."""
    from vint.solve import scan_refs
    try:
        res = scan_refs.resolve(sentence, scan, lang, ctx)
    except (ValueError, IndexError):
        return sentence, []
    if res.limit or res.changes or res.before or res.base or not res.notes:
        return sentence, []
    return res.text, [_t(lang, *n) for n in res.notes]


def lang_fr(f):
    return bool(re.search(r"\bcombien\b", f))


TWO_COUNTS = re.compile(r"^(.*?\b(?:combien|how many)\b.*?)(?:,\s*|\s+)(?:et|and)\s+(?:(?:sur|on|across|pour|for|dans|in)\s+)?(combien|how many)\b(.*)$")


def split_counts(sentence):
    """Two counts asked in one sentence, each read on its own: "Combien de machines ont SSH, et combien ont HTTPS ?".
    When the second only names a unit ("..., et sur combien de machines ?"), it counts what the first counts."""
    f = fold(sentence)
    m = TWO_COUNTS.match(f)
    if not m or len(f) != len(sentence):
        return [sentence]
    tail = m.group(3)
    if re.search(r"\b(?:cela|ca|ceux-ci|celles-ci|ceux-la|celles-la|en|that|those|these|them|it|this)\b", tail):
        return [sentence]  # "et combien cela fait-il de ports ?": it points back, kept whole
    fr = m.group(2) == "combien"
    end = "?" if not fr else " ?"
    first = sentence[:m.end(1)].rstrip(" ,;") + end
    b = re.match(r"\s*(?:de\s+|d'|of\s+)?(\w+)(.*)$", tail)
    filler = r"\b(?:are there|is there|y a-t-il|il y a|au total|in total|en tout|altogether)\b"
    words = list(re.finditer(r"[\w']+", f[:m.end(1)]))
    k = next((i for i, w in enumerate(words) if w.group(0) in ("combien", "many")), None)
    noun = next((w for w in words[k + 1:k + 5] if _noun(w.group(0))), None) if k is not None else None
    what = ""
    if noun is not None:
        start = next(w for w in words[k + 1:] if w.group(0) not in ("de", "d'", "of")).start()
        what = re.sub(r"\s+", " ", re.sub(filler, " ", sentence[start:m.end(1)])).strip(" ,;")
    if (b and _noun(b.group(1)) == "host" and not re.sub(rf"{filler}|\W", "", b.group(2)) and noun is not None
            and _noun(noun.group(0)) in ("port", "service") and len(what.split()) > 1):
        head = sentence[m.start(2):m.start(3) + b.end(1)]  # "sur combien de machines ?": the machines that have them
        second = f"{head} {'ont des' if fr else 'have'} {what}{end}"
    else:
        second = sentence[m.start(2):].strip()
    return [first, second[0].upper() + second[1:]]


PORTS_IN_STATE = r"\b(?:un|a|any|au moins un) port\b|\b(?:des|de|some|any|open|closed|filtered) ports\b|\bports (?:ouverts|fermes|filtres|open|closed|filtered)\b"


def _host_question(text, f, scan):
    """"Quelles machines ont SSH ?", "Sur quelle machine le port 22 est-il ouvert ?": machines chosen by what they have."""
    if unit_of(f) != "host":
        return False
    return bool(mentions(text, scan, [(a, b) for a, b, _ in hosts_in(text, scan)]))  # "des ports ouverts" alone: the usual reader


def _strong(f):
    """Words that leave no doubt that an analytic operation is asked."""
    return bool(re.search(r"\b(?:le|la|les|the) (?:plus|moins|most|least|fewest) de\b|\bmoyen\w*|\baverage|\bsomme\b|\bsum\b|pourcentage|%|proportion|"
                          r"\bclasse\w*|\bclassement|\brank\w*|\bcommuns?\b|\ben commun\b|\bin common\b|\bintersection\b|\bunion\b|\bmedian\w*|"
                          r"\becart[- ]type\b|\bstandard deviation\b|\bvariance\b|\bcorrelation\b", f))


def _why_not(f, lang):
    if re.search(r"\bcorrelation\b|\bcovariance\b|\bregression\b", f):
        return _t(lang, "une corrélation, une covariance ou une régression n'est pas encore prise en charge",
                  "a correlation, a covariance or a regression is not handled yet")
    if STATS.search(f):
        return _t(lang, "je reconnais une statistique mais pas sur quelles valeurs la prendre (le nombre de ports par machine ? les numéros de port ?)",
                  "I see a statistic but not on which values to take it (each machine's number of ports? the port numbers?)")
    return _t(lang, "je reconnais une opération (maximum, moyenne, pourcentage, classement ou ensembles) mais pas sur quoi elle porte",
              "I see an operation (maximum, average, percentage, rank or sets) but not what it applies to")


def _read(text, scan, lang, plain=False):
    f = fold(text)
    hs = hosts_in(text, scan)
    named = [h for _, _, h in hs]
    spans = [(a, b) for a, b, _ in hs]
    cmps = _cmp(f)
    for c in cmps:  # the numbers of a numeric condition are no ports
        m = re.search(rf"{NUM}", f[c[3]:])
        if m:
            spans.append((c[3] + m.start(), c[3] + m.end()))
    from vint.solve.scan import span_of
    span, _ = span_of(f)
    cond, atoms = logic(text, f, scan, spans)
    states = _states(f)
    unit = unit_of(f)
    notes = []
    yesno = bool(re.match(r"\s*(?:est-ce|y a-t-il|y-a-t-il|is\b|are\b|do\b|does\b|has\b|have\b|can\b)", f) or
                 re.search(r"-t-(?:il|elle|ils|elles)\b|\b(?:ont|a|sont|est)-(?:elles|ils|elle|il)\b", f))
    count = bool(re.search(r"\b(?:combien|nombre|how many|number of|count)\b", f))
    st = states or ("open",)
    base = _with_state(cond if cond is not None else ("true",), st)
    if span:
        base = ("and", base, ("atom", "span", span))

    # a ratio between two numbers ("deux fois plus de ports que"): not computed, said
    if re.search(r"\bfois (?:plus|moins|autant)\b|\btimes (?:more|fewer|less|as many)\b|\btwice as\b|\bthrice\b|\bmoitie moins\b|\bhalf as\b", f):
        return Limit(_t(lang, "un rapport entre deux nombres (« deux fois plus », « moitié moins ») n'est pas encore pris en charge",
                        "a ratio between two numbers (\"twice as many\", \"half as many\") is not handled yet"))

    # a statistic: median, variance, standard deviation, quartiles, percentiles, mode, weighted mean, range
    from vint.solve import scan_stats
    if scan_stats.asks_stat(f) or (re.search(r"\bmoyen\w*|\baverage\b|\b(?:the|a|weighted|arithmetic) mean\b|\bmean (?:of|number|value|per|ports?|count|score)\b", f) and re.search(
            r"\bnumeros?\b|\bport numbers?\b|\bpar (?:numero de )?(?:services?|ports?)\b|\bper (?:service|port)\b|\bpour chaque (?:service|port)\b|\bchaque (?:service|port)\b", f)
            and not re.search(r"\bports? par\b|\bports? per\b", f)):
        by, measure = scan_stats.distribution(f, unit, named, HOST_NOUN)
        if by == "?":
            return Limit(_why_not(f, lang))
        spec, why = scan_stats.read_stat(text, f, scan, named, hs, unit, HOST_NOUN)
        if spec is None:
            return Limit(_t(lang, *why))
        spec["kinds"] = spec["kinds"] or ["mean"]
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        scope = named if not (spec.get("weights") or {}).get("hosts") else []  # weights name every machine: none is left out
        return Query("stat", "host" if by == "host" else (by or "number"), where=_with_state(where, st), by=by, measure=measure or "entries",
                     hosts=scope, stat=spec, text=text, notes=notes)

    # two machines compared in percent: "de combien de % web1 a-t-il plus de ports que db1 ?"
    if len(named) >= 2 and re.search(r"%|\bpour ?cent\w*|\bpourcentage\b|\bpercent\w*|\brelati\w*", f) and \
            re.search(r"\b(?:plus|moins|more|fewer|less)\b.*\b(?:que|qu'|than)\b|\bde combien\b|\bby how much\b|\becart\b|\bdifferen\w*|\bpar rapport (?:a|au)\b|\bcompared (?:to|with)\b", f):
        ref = None
        for a, _, h in hs:
            if re.search(r"(?:\bque|\bqu'|\bthan|\bpar rapport (?:a|au)|\bcompared (?:to|with)|\brelative to)\s*(?:la machine |le serveur |the host |the machine )?$", f[:a]):
                ref = h
        ref = ref or named[1]
        other = next(h for h in named if h != ref)
        measure = "services" if re.search(r"\bservices?\b", f) and not re.search(r"\bports?\b", f) else "entries"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        d = "up" if re.search(r"\bplus\b|\bmore\b", f) else "down" if re.search(r"\bmoins\b|\bfewer\b|\bless\b", f) else None
        return Query("compare", "host", where=_with_state(where, st), hosts=[other, ref], cmp=("diff", None, measure), measure=measure, text=text, notes=notes,
                     vary={"kinds": {"abs", "rel"}, "dir": d, "between": True})

    # a share
    if re.search(r"pourcentage|pour ?cent|%|\bproportion|\bpart des\b|\bquelle part\b|\bratio\b|\bfraction\b|\bpercent\w*|\bshare of\b", f):
        m = re.search(r"(?:des|of the|of|parmi les|parmi|among the|among|d'entre les)\s+((?:\w+\s+){0,2}?)(ports?|machines?|hotes?|hosts?|serveurs?|servers?|services?)\b(.{0,40}?)(?:\b(?:ont|a|sont|est|have|has|are|is|qui|that|which|run|tournent|utilisent|exposent|expose)\b|,|$)", f)
        den_unit = _noun(m.group(2)) if m else unit
        den_phrase = (m.group(1) + " " + m.group(3)) if m else ""
        den_states = _states(den_phrase) if den_phrase else ()
        if den_unit == "host":
            # "parmi les machines qui ont SSH, quelle part a aussi HTTPS ?": the share is taken among those
            dm = re.search(rf"\b(?:parmi|among|d'entre)\s+(?:les |the |ces |those )?{HOST_NOUN}\s+(?:qui |that |which |with |avec |ayant |having |where )?(.*?)(?=,|\b(?:quel\w*|combien|what|how|which)\b|$)", f) or \
                re.search(rf"\b(?:des|of the)\s+{HOST_NOUN}\s+(?:qui |that |which |with |avec |ayant |having )(.*?)\s*(?=,|\b(?:ont|a|have|has|possedent|exposent)\s+(?:aussi|egalement|also|as well|en plus|de plus)\b)", f)
            den = None
            if dm and dm.group(1).strip():
                same = len(fold(text)) == len(text)
                src = text if same else f
                d_text = src[dm.start(1):dm.end(1)]
                n_text = src[:dm.start()] + " " * (dm.end() - dm.start()) + src[dm.end():]
                cd, _ = logic(d_text, fold(d_text), scan)
                cn, _ = logic(n_text, fold(n_text), scan, spans)
                ds = _states(fold(d_text))
                if cd is not None or ds:
                    den = _host_has(cd, ds or ("open",)) if cd is not None else ("has", _with_state(("true",), ds))
                    if cn is None:
                        return Limit(_t(lang, "je vois parmi quelles machines prendre la part, pas laquelle est demandée", "I can see among which machines to take the share, not which share is asked"))
                    having = ("and", den, _host_has(cn, st))
                    return Query("percent", "host", having=having, den=den, text=text, notes=notes, hosts=named)
            having = _host_has(cond, st) if cond is not None else (("has", _with_state(("true",), st)) if states else None)
            if having is None:
                return Limit(_t(lang, "je ne vois pas quelle part des machines est demandée", "I cannot tell which share of the machines is asked"))
            return Query("percent", "host", having=having, text=text, notes=notes)
        den = _with_state(("true",), den_states) if den_states else ("true",)
        num_cond = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        num = _with_state(num_cond, [s for s in states if s not in den_states]) if any(s not in den_states for s in states) else num_cond
        if den_states and num == ("true",) and not cond:
            return Limit(_t(lang, "je ne vois pas quelle part est demandée", "I cannot tell which share is asked"))
        num = num if den == ("true",) else ("and", den, num)
        return Query("percent", den_unit or "port", where=num, having=den, text=text, notes=notes, hosts=named)

    # a rank
    if re.search(r"\bclasse\w*|\bclassement|\btrie[rz]?\b|\btries\b|\bordonne\w*|\brank\w*|\bsort(?:ed|ing|s)?\b|\btop\s*\d+|\bordre (?:croissant|decroissant)|\bpar ordre\b", f):
        by = unit if unit in ("host", "service") else ("number" if unit == "port" else "host")
        m = re.search(r"\bpar (?:nombre de |number of )?(\w+)|\bby (?:the )?(?:number of )?(\w+)", f)
        measure = "entries"
        if by != "host":
            measure = "hosts"
        if m and _noun(m.group(1) or m.group(2)) == "service" and by == "host":
            measure = "services"
        order = "asc" if re.search(r"\bcroissant|\bascend\w*|\bdu (?:plus petit|moins)\b|\bfrom (?:the )?(?:least|fewest|lowest)", f) else "desc"
        lim = re.search(r"\btop\s*(\d+)|\b(?:les|the)\s+(\d+|deux|trois|quatre|cinq|three|two|four|five)\s+(?:premi\w+|first)", f)
        n = _num((lim.group(1) or lim.group(2))) if lim else 0
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        return Query("rank", by, where=_with_state(where, st), by=by, measure=measure, order=order, limit=n or 0, hosts=named, text=text, notes=notes)

    # the highest / lowest port number
    if re.search(r"(?:port|numero)\w*(?: \w+){0,2} (?:le |la )?plus (?:eleve|haut|grand|bas|petit)|plus (?:grand|haut|eleve|petit|bas) (?:numero de )?port|"
                 r"(?:highest|largest|lowest|smallest|biggest) port|port (?:number )?(?:maximum|minimum|max|min)\b|\b(?:max|min)imum port", f):
        low = bool(re.search(r"\bbas\b|\bpetit|\blowest|\bsmallest|\bmin", f))
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        where = _with_state(where, st)
        if named:
            where = ("and", where, _host_atom(named))
        return Query("extreme", "number", where=where, order="asc" if low else "desc", hosts=named, text=text, notes=notes)

    # the most / the least
    sup = re.search(r"\b(?:le|la|les|the)\s+(plus|moins|most|least|fewest)\b(?:\s+(?:de\s+|d'|of\s+)?(?:open\s+|closed\s+)?(\w+))?", f)
    if sup:
        least = sup.group(1) in ("moins", "least", "fewest")
        noun = _noun(sup.group(2)) if sup.group(2) else None
        by = unit if unit in ("host", "service") else "number" if unit == "port" else "host"
        if by == "number" and noun is None and re.search(r"\b(?:frequent|courant|repandu|present|common|widespread)\w*", f):
            by = "number"
        measure = "entries" if by == "host" else "hosts"
        if by == "host" and noun == "service":
            measure = "services"
        if by != "host" and noun == "port":
            measure = "entries"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        where = _with_state(where, st)
        if not noun and not re.search(r"\b(?:de|d'|of)\s*\w+|\b(?:frequent|courant|repandu|present|common|widespread|souvent|often|appears?)\w*|\bouvert\w*|\bopen\b", f[sup.start():]):
            return Limit(_t(lang, "je ne vois pas selon quoi chercher le plus ou le moins", "I cannot tell by what to look for the most or the least"))
        return Query("best", by, where=where, by=by, measure=measure, order="asc" if least else "desc", hosts=named, text=text, notes=notes)

    # an average, a sum
    if re.search(r"\bmoyen\w*|\baverage|\b(?:the|a|weighted|arithmetic) mean\b|\bmean (?:of|number|value|per|ports?|count|score)\b", f):
        by = "host" if re.search(rf"\b(?:par|per|by|for each|pour chaque|chaque|each)\s+(?:la |le |l')?{HOST_NOUN}\b|{HOST_NOUN}", f) or unit == "host" or len(named) >= 2 else None
        if by is None:
            return Limit(_t(lang, "je ne vois pas de quoi faire la moyenne (par machine ?)", "I cannot tell what to average (per machine?)"))
        measure = "services" if re.search(r"\bservices?\b", f) and not re.search(r"\bports?\b", f) else "entries"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        return Query("avg", "host", where=_with_state(where, st), by="host", measure=measure, hosts=named, text=text, notes=notes)
    if re.search(r"\bsomme\b|\bsum\b|\badditionn\w*", f):
        if not re.search(r"\bnumeros?\b|\bnumbers?\b", f):
            return Limit(_t(lang, "une somme de quoi ? (des numéros de port, ou des ports de chaque machine, ce qui est leur nombre total)",
                            "a sum of what? (port numbers, or each machine's ports, which is their total count)"))
        where = _with_state(_entry_level(cond, notes, lang) if cond is not None else ("true",), st)
        if named:
            where = ("and", where, _host_atom(named))
        return Query("sum", "number", where=where, hosts=named, text=text, notes=notes)

    # two counts compared: "plus de machines avec A qu'avec B", "more hosts with A than with B"
    vs = re.search(r"\b(plus|moins|autant|more|fewer|less|as many)\s+(?:de\s+|d')?((?:[\w.'-]+\s+){0,2}?)(machines?|hotes?|serveurs?|ports?|services?|hosts?|servers?)\b(.*?)"
                   r"\b(?:que(?=\W)|qu'|than(?=\W)|as(?=\W))(.*)", f)
    if vs and any(_num(w) is not None for w in vs.group(2).split()):
        vs = None  # "plus de deux machines": a number, not a comparison
    if vs and not named:
        same = len(fold(text)) == len(text)
        src = text if same else f
        left = src[vs.start(2):vs.end(2)] + " " + src[vs.start(4):vs.end(4)]
        right = src[vs.start(5):]
        cl, _ = logic(left, fold(left), scan)
        cr, _ = logic(right, fold(right), scan)
        sl, sr = _states(fold(left)) or _states(fold(f[:vs.start(3)])), _states(fold(right))
        sr = sr or sl
        if (cl is not None or sl) and (cr is not None or sr) and (cl, sl) != (cr, sr):
            rel = {"plus": ">", "more": ">", "moins": "<", "fewer": "<", "less": "<"}.get(vs.group(1), "=")
            u = _noun(vs.group(3))
            if u != "host" and re.search(rf"{HOST_NOUN}\W+(?:\w+\W+){{0,2}}?(?:ont|a|have|has|exposent|expose|exposes|possedent|possede)\s+$", f[:vs.start()]):
                # "quelles machines ont plus de ports ouverts que de ports fermés ?": a condition on each machine
                lc = _with_state(_entry_level(cl, notes, lang) if cl is not None else ("true",), sl or ("open",))
                rc = _with_state(_entry_level(cr, notes, lang) if cr is not None else ("true",), sr or ("open",))
                having = ("pair", lc, {">": ">", "<": "<", "=": "=="}[rel], rc, "services" if u == "service" else "entries")
                yes = bool(re.match(r"\s*(?:est-ce|y a-t-il|is\b|are\b|do\b|does\b)", f)) and not count
                return Query("count" if count else "yesno" if yes else "list", "host", having=having, text=text, notes=notes)
            if u == "host":
                left_c = _host_has(cl, sl or ("open",)) if cl is not None else ("has", _with_state(("true",), sl))
                right_c = _host_has(cr, sr or ("open",)) if cr is not None else ("has", _with_state(("true",), sr))
            else:
                left_c = _with_state(_entry_level(cl, notes, lang) if cl is not None else ("true",), sl or ("open",))
                right_c = _with_state(_entry_level(cr, notes, lang) if cr is not None else ("true",), sr or ("open",))
            return Query("versus", u, where=left_c, having=right_c, cmp=(rel,), measure="services" if u == "service" else "entries", text=text, notes=notes)

    # two machines compared
    counted = re.search(r"\bnombre\b|\bcombien\b|\bnumber\b|\bhow many\b|\bplus de\b|\bmoins de\b|\bautant\b|\bmore\b|\bfewer\b|\bas many\b|\becart\b|\bgap\b|\bqui a le plus\b|\bwhich has (?:the )?more\b", f)
    if len(named) >= 2 and re.search(r"\becart\b|\bgap\b|\bde combien\b|\bhow many (?:more|fewer)\b|\bdifferen\w* (?:de|du|entre|in|between) (?:le |the )?(?:nombre|number)|\bmeme nombre\b|\bsame number\b|\bplus de \S+.*\b(?:que|qu')|\bmoins de \S+.*\b(?:que|qu')|\bautant de\b|\bmore \S+ than\b|\bfewer \S+ than\b|\bas many\b|"
                                     r"\bplus de ports que\b|\bcompare\w*", f) and not re.search(r"\bcommun|\bin common\b|\bmais pas\b|\bbut not\b|\bseulement sur\b|\bonly on\b", f) \
            and not (re.search(r"\bcompare\w*", f) and not counted):
        rel = "diff" if re.search(r"\becart\b|\bgap\b|\bde combien\b|\bhow many (?:more|fewer)\b|\bdifferen\w*", f) else "=" if re.search(r"\bautant\b|\bas many\b|\bmeme nombre\b|\bsame number\b", f) else ">" if re.search(r"\bplus de\b|\bmore\b", f) else "<" if re.search(r"\bmoins de\b|\bfewer\b|\bless\b", f) else None
        measure = "services" if re.search(r"\bservices?\b", f) and not re.search(r"\bports?\b", f) else "entries"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        return Query("compare", "host", where=_with_state(where, st), hosts=named[:2], cmp=(rel, None, measure) if rel else None,
                     measure=measure, text=text, notes=notes)

    # sets of ports between machines
    setop = None
    if len(named) >= 2 and re.search(r"\bdifference symetrique\b|\bsymmetric difference\b|\bsur une seule des deux\b|\bsur un seul des deux\b|\bon only one of (?:the )?(?:two|both)\b", f):
        setop = "symset"
    elif len(named) >= 2 and re.search(r"\baucun (?:port|service)s? (?:\w+ )?(?:en )?commun\b|\brien en commun\b|\bpas de (?:port|service)s? (?:\w+ )?(?:en )?commun\b|\bdisjoint\w*|"
                                       r"\bnothing in common\b|\bno (?:open )?(?:port|service)s? in common\b|\bmutuellement exclusi\w*|\bmutually exclusive\b|\bexclusion\b|\bse recoupent\b|\boverlap\w*", f):
        setop = "disjoint"
    elif len(named) >= 2 and re.search(r"\bmemes? (?:ports?|services?)\b|\bidentiques?\b|\bsame (?:open |closed )?(?:ports?|services?)\b|\bidentical\b|\begaux\b|\bequal\b|\bpareils?\b", f):
        setop = "equal"
    elif len(named) >= 2 and re.search(r"\binclu\w*|\bsous-ensemble\b|\bsubset\b|\bcontenu\w* dans\b|\bcontained in\b|\bcontien\w*|\bcontains?\b|\bcontaining\b|\benglob\w*|\bcouvr\w*|\bcovers?\b|"
                                       r"\b(?:aussi|egalement) (?:\w+ )?(?:sur|on)\b|\balso (?:\w+ )?on\b|\btous (?:\w+ )?(?:presents? )?sur\b", f) and re.search(r"\bports?\b|\bservices?\b", f):
        setop = "subset"
        if re.search(r"\bcontien\w*|\bcontains?\b|\bcontaining\b|\binclu(?:t|ent)\b|\bincludes?\b|\benglob\w*|\bcouvr\w*|\bcovers?\b", f) and not re.search(r"\binclus? dans\b|\bcontenu\w* dans\b|\bcontained in\b", f):
            named = named[:2][::-1]  # "B contient-il tous les ports de A ?": is A in B
    elif re.search(r"\bcommuns?\b|\ben commun\b|\bin common\b|\bpartag\w*|\bshared\b|\bintersection\b", f) or (
            re.search(r"\b(?:sur|on)\s+(?:toutes les|all|every|chaque|each)\b", f) and unit != "host"):
        setop = "inter"
    elif re.search(r"\bmais pas sur\b|\bet pas sur\b|\band not on\b|\bbut not on\b|\bseulement sur\b|\buniquement sur\b|\bonly on\b|\bpas sur\b|\bnot on\b|\bsauf sur\b|\bexcept on\b", f):
        setop = "diff"
    elif re.search(r"\bdifferences?\b|\bdiffere\w*|\bcompare\w*", f) and len(named) >= 2:
        setop = "symdiff"
    elif re.search(r"\bunion\b", f) or (len(named) >= 2 and re.search(rf"\b(?:sur|on)\s+\S+\s+(?:ou|or)\s+(?:sur\s+|on\s+)?\S+", f) and unit != "host"):
        setop = "union"
    if setop:
        if setop in ("diff", "symdiff") and len(named) < 2 and not (setop == "diff" and named):
            return Limit(_t(lang, "il me faut les machines à comparer, nommées comme dans les données", "I need the machines to compare, named as in the data"))
        if setop in ("symdiff", "symset", "subset") and len(named) > 2:
            return Limit(_t(lang, "cette comparaison se fait entre deux machines : nommez-en deux", "this comparison is between two machines: name two"))
        what = "service" if unit == "service" else "number"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        return Query("sets", what, where=_with_state(where, st), setop=setop, hosts=named, text=text, notes=notes)

    # numbers per group
    grp = re.search(r"\b(?:par|per|by|pour chaque|for each|chaque|each)\s+(?:la |le |l'|the )?(machine|hote|serveur|server|host|service|etat|state|protocole|protocol|port)s?\b", f)
    hc = [c for c in cmps if c[2] in ("host", "port", "service")]
    if grp and not hc:
        by = {"etat": "state", "state": "state", "protocole": "proto", "protocol": "proto", "service": "service", "port": "number"}.get(grp.group(1), "host")
        measure = "entries" if by in ("host", "state", "proto") else "hosts"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        if by == "state":
            where = ("true",) if not cond else where
        else:
            where = _with_state(where, st)
        return Query("group", by, where=where, by=by, measure=measure, hosts=named, text=text, notes=notes)

    # machines compared with one machine named: "deux ports de plus que B", "plus de ports ouverts que B"
    if len(named) == 1:
        m = re.search(rf"(?:{NUM}\s+(?:\w+\s+){{0,2}}?)?\b(de plus|de moins|more|fewer|less|plus de|moins de|autant de|as many)\b(?:\s+\w+){{0,3}}?\s+(?:que|qu'|than|as)\s", f)
        if m and unit != "host" and not any(a >= m.end() - 1 for a, _, _ in hs):
            m = None  # only a machine can be compared with a machine: "lesquelles ont autant de ports que B ?"
        if m:
            n = _num(m.group(1)) if m.group(1) else None
            word = m.group(2)
            if word in ("de plus", "more") and n is not None:
                op, delta = "==", n
            elif word in ("de moins", "fewer", "less") and n is not None:
                op, delta = "==", -n
            elif word in ("plus de", "more"):
                op, delta = ">", 0
            elif word in ("moins de", "fewer", "less"):
                op, delta = "<", 0
            else:
                op, delta = "==", 0
            measure = "services" if re.search(r"\bservices?\b", f) and not re.search(r"\bports?\b", f) else "entries"
            where = _with_state(_entry_level(cond, notes, lang) if cond is not None else ("true",), st)
            having = ("and", ("vs", where, op, named[0], delta, measure), ("other", named[0]))
            return Query("count" if count else "list", "host", having=having, hosts=named, text=text, notes=notes)

    # machines chosen by what they have, or numbers of machines
    on_hosts = [c for c in cmps if c[2] == "host"]
    on_ports = [c for c in cmps if c[2] in ("port", "service")]
    if unit == "host" or (cond is not None and len(atoms) >= 1 and re.search(rf"{HOST_NOUN}", f) and unit != "port"):
        having = _host_has(cond, st) if cond is not None else None
        for op, n, noun, _ in on_ports:
            measure_where = _with_state(("true",), st)
            c = ("count", measure_where, op, n) if noun == "port" else ("services", measure_where, op, n)
            having = ("and", having, c) if having else c
        if having is None and (plain or re.search(PORTS_IN_STATE, f)):
            having = ("has", _with_state(("true",), st))  # "combien de machines auront encore un port ouvert ?"
        if having is None and not on_hosts:
            return None if not _strong(f) else Limit(_why_not(f, lang))
        if having is None:
            having = ("has", _with_state(("true",), st))
        op_ = "yesno" if (yesno or on_hosts) and not count and not re.search(r"\b(?:quel\w*|lesquel\w*|which)\b", f) else "count" if count else "list"
        q = Query(op_, "host", having=having, cmp=on_hosts[0][:2] if on_hosts else None, hosts=named, text=text, notes=notes)
        if on_hosts and op_ != "yesno" and not count:
            q.op = "list"  # "quelles machines, exactement deux ?" lists, the number is checked
        return q
    if on_hosts and unit in ("port", "service"):
        # ports (or services) on a number of machines: group by port number, keep those whose machines meet the condition
        by = "service" if unit == "service" else "number"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        op, n, _, _ = on_hosts[0]
        return Query("count" if count else "list", by, where=_with_state(where, st), by=by, measure="hosts", cmp=(op, n), hosts=named, text=text, notes=notes)
    if re.search(r"\bdistincts?\b|\bdifferents?\b|\buniques?\b|\bdistinct\b|\bdifferent\b", f) and count:
        what = "service" if unit == "service" else "host" if unit == "host" else "number"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        return Query("distinct", what, where=_with_state(where, st), hosts=named, text=text, notes=notes)
    if cond is not None and cond[0] in ("or", "not", "xor", "and") and unit in ("port", "service"):
        where = _entry_level(cond, notes, lang)
        where = _with_state(where, st)
        if named:
            where = ("and", where, _host_atom(named))
        return Query("count" if count else "yesno" if yesno else "list", "port" if unit != "service" else "service", where=where, hosts=named, text=text, notes=notes)
    if on_ports and unit == "port" and not named:
        return Limit(_t(lang, "je ne vois pas à quoi s'applique la condition sur le nombre de ports", "I cannot tell what the condition on the number of ports applies to"))
    if plain:  # after a hypothesis: "combien de ports restent ouverts (sur A) ?"
        where = _entry_level(cond, notes, lang) if cond is not None else ("true",)
        where = _with_state(where, st)
        if span:
            where = ("and", where, ("atom", "span", span))
        if named:
            where = ("and", where, _host_atom(named))
        return Query("count" if count else "yesno" if yesno else "list", "service" if unit == "service" else "port", where=where, hosts=named, text=text, notes=notes)
    return None


def _host_atom(named):
    return ("atom", "host", tuple(named)) if len(named) > 1 else ("atom", "host", named[0])


# ------------------------------------------------------------------ computing
def _match_service(e, name):
    from vint.solve.scan import _svc_matches, PROCESS
    if _svc_matches(e, (name,)) or (name == "dns" and _svc_matches(e, ("domain",))):
        return True
    return bool(e.process and fold(PROCESS.get(e.process.lower(), e.process)) == name)


def holds(c, e):
    """Whether an entry meets an entry condition."""
    k = c[0]
    if k == "true":
        return True
    if k == "atom":
        _, f, v = c
        if f == "state":
            return not e.clash and e.state == v
        if f == "service":
            return _match_service(e, v)
        if f == "port":
            return e.port == v
        if f == "proto":
            return e.proto == v
        if f == "host":
            return e.host in (v if isinstance(v, tuple) else (v,))
        if f == "span":
            return v[0] <= e.port <= v[1]
        raise ValueError(f)
    if k == "and":
        return all(holds(x, e) for x in c[1:])
    if k == "or":
        return any(holds(x, e) for x in c[1:])
    if k == "not":
        return not holds(c[1], e)
    if k == "xor":
        return holds(c[1], e) != holds(c[2], e)
    raise ValueError(k)


CMP = {"==": lambda a, b: a == b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, "<": lambda a, b: a < b}


def host_holds(c, es, others=None):
    """Whether a machine (its entries) meets a machine condition; others: {machine: entries}, for a comparison."""
    k = c[0]
    if k == "other":
        return not any(e.host == c[1] for e in es)
    if k == "pair":
        _, left, op, right, measure = c
        return CMP[op](_measure([e for e in es if holds(left, e)], measure), _measure([e for e in es if holds(right, e)], measure))
    if k == "vs":
        _, where, op, ref, delta, measure = c
        mine = _measure([e for e in es if holds(where, e)], measure)
        theirs = _measure([e for e in (others or {}).get(ref, []) if holds(where, e)], measure)
        return CMP[op](mine, theirs + delta)
    if k == "has":
        return any(holds(c[1], e) for e in es)
    if k == "count":
        return CMP[c[2]](sum(1 for e in es if holds(c[1], e)), c[3])
    if k == "services":
        return CMP[c[2]](len({fold(e.service) for e in es if e.service and holds(c[1], e)}), c[3])
    if k == "and":
        return all(host_holds(x, es, others) for x in c[1:])
    if k == "or":
        return any(host_holds(x, es, others) for x in c[1:])
    if k == "not":
        return not host_holds(c[1], es, others)
    if k == "xor":
        return host_holds(c[1], es, others) != host_holds(c[2], es, others)
    raise ValueError(k)


def machines(entries, names=None):
    """{machine: its entries}, every machine of the data, in order (None: the data names none); names: the
    machines of the data, those with no entry read too (all their ports filtered, or none listed)."""
    out = {h: [] for h in names or []}
    for e in entries:
        out.setdefault(e.host, []).append(e)
    return out


def _key(e, by):
    return {"host": e.host, "number": e.port, "service": fold(e.service) if e.service else None, "state": None if e.clash else e.state,
            "proto": e.proto}[by]


def _measure(es, measure):
    if measure == "entries":
        return len(es)
    if measure == "hosts":
        return len({e.host for e in es})
    if measure == "services":
        return len({fold(e.service) for e in es if e.service})
    raise ValueError(measure)


def apply_changes(entries, changes):
    """A copy of the entries with the changes made; the entries given are not touched."""
    out = []
    for e in entries:
        x = copy.copy(e)
        drop = False
        for c in changes:
            if (not c.hosts or e.host in c.hosts) and holds(c.where, e):
                if c.to == "removed":
                    drop = True
                else:
                    x.state, x.clash = c.to, []
        if not drop:
            out.append(x)
    return out


def plain(x):
    """A value as JSON holds it: fractions as numbers, tuples and sets as lists."""
    from fractions import Fraction
    if isinstance(x, Fraction):
        return x.numerator if x.denominator == 1 else float(x)
    if isinstance(x, dict):
        return {str(k): plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [plain(v) for v in x]
    if isinstance(x, set):
        return sorted(plain(v) for v in x)
    return x


@dataclass
class Result:
    kind: str  # number, bool, list, best, ranking, groups, sets, compare, percent, stats
    value: object = None
    items: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def as_dict(self):
        return {"kind": self.kind, "value": plain(self.value), "items": [plain(list(x)) if isinstance(x, tuple) else x if hasattr(x, "port") else plain(x) for x in self.items],
                "extra": plain({k: v for k, v in self.extra.items() if k not in ("what",)})}


def _order(v):
    return (isinstance(v, str), v if isinstance(v, (int, str)) else str(v))


SCOPED = ("best", "rank", "group", "avg", "sum", "distinct", "extreme", "percent", "stat")


def _rel(rel, va, vb):
    if rel == "diff":
        return abs(va - vb)
    return None if rel is None else va > vb if rel == ">" else va < vb if rel == "<" else va == vb


def compute(q, entries, names=None):
    """The Result of a Query on entries; names: every machine of the data, those with no entry too."""
    if q.hosts and q.op in SCOPED:
        entries = [e for e in entries if e.host in q.hosts]  # "en moyenne sur A et B": those machines only
        names = [h for h in names or [] if h in q.hosts]
    hosts = machines(entries, names)
    if q.op == "stat":
        from vint.solve import scan_stats
        pairs = scan_stats.values(q, entries, hosts, holds, _measure, _key)
        ws = scan_stats.weights_for(q, pairs, entries, hosts, holds, _measure)
        out, why = scan_stats.compute(q, pairs, ws)
        return Result("stats", scan_stats.main_value(out), pairs, {"stats": out, "why": why, "weights": ws})
    if q.op == "versus":  # two conditions, each counted on its own
        sel = []
    else:
        sel = [e for e in entries if holds(q.where, e)]
    if q.op in ("count", "list", "yesno") and q.unit == "host":
        chosen = [h for h, es in hosts.items() if host_holds(q.having, es, hosts)]
        if q.op == "count":
            return Result("number", len(chosen), chosen)
        if q.op == "list":
            return Result("list", len(chosen), chosen, {"cmp_ok": CMP[q.cmp[0]](len(chosen), q.cmp[1]) if q.cmp else None})
        ok = CMP[q.cmp[0]](len(chosen), q.cmp[1]) if q.cmp else bool(chosen)
        return Result("bool", ok, chosen, {"n": len(chosen)})
    if q.op in ("count", "list") and q.by and q.cmp:
        groups = {}
        for e in sel:
            groups.setdefault(_key(e, q.by), []).append(e)
        kept = [(k, _measure(es, q.measure)) for k, es in groups.items() if k is not None and CMP[q.cmp[0]](_measure(es, q.measure), q.cmp[1])]
        return Result("number" if q.op == "count" else "list", len(kept), kept)
    if q.op in ("count", "list", "yesno"):
        if q.op == "count":
            return Result("number", len(sel), sel)
        if q.op == "yesno":
            return Result("bool", bool(sel), sel, {"n": len(sel)})
        return Result("list", len(sel), sel)
    if q.op == "distinct":
        vals = {_key(e, {"service": "service", "host": "host"}.get(q.unit, "number")) for e in sel} - {None}
        return Result("number", len(vals), sorted(vals, key=_order))
    if q.op == "extreme":
        if not sel:
            return Result("best", None, [])
        v = (min if q.order == "asc" else max)(e.port for e in sel)
        return Result("best", v, [e for e in sel if e.port == v])
    if q.op in ("best", "rank", "group", "avg"):
        groups = {}
        base = list(hosts) if q.by == "host" else []
        for h in base:
            groups[h] = []
        for e in (sel if q.by != "state" else [e for e in entries if holds(q.where, e)]):
            k = _key(e, q.by)
            if k is None and q.by != "host":
                continue
            groups.setdefault(k, []).append(e)
        vals = [(k, _measure(es, q.measure)) for k, es in groups.items()]
        if q.op == "group":
            return Result("groups", sum(v for _, v in vals), vals)  # the total; the groups are the items
        if q.op == "avg":
            return Result("number", sum(v for _, v in vals) / len(vals) if vals else None, vals)
        if not vals:
            return Result("best" if q.op == "best" else "ranking", None, [])
        if q.op == "best":
            v = (min if q.order == "asc" else max)(v for _, v in vals)
            return Result("best", v, [k for k, x in vals if x == v], {"all": vals})
        ranked = sorted(vals, key=lambda kv: (kv[1] if q.order == "asc" else -kv[1], str(kv[0])))
        return Result("ranking", len(ranked), ranked[:q.limit] if q.limit else ranked, {"all": vals})
    if q.op == "sum":
        return Result("number", sum(e.port for e in sel), sel)
    if q.op == "percent":
        if q.unit == "host":
            pool = [h for h, es in hosts.items() if q.den is None or host_holds(q.den, es, hosts)]
            n = sum(1 for h in pool if host_holds(q.having, hosts[h], hosts))
            d = len(pool)
        else:
            den = [e for e in entries if holds(q.having or ("true",), e)]
            n = sum(1 for e in den if holds(q.where, e))
            d = len(den)
        return Result("percent", 100 * n / d if d else None, [], {"n": n, "d": d})
    if q.op == "sets":
        key = "service" if q.unit == "service" else "number"
        per = {}
        for h in hosts:
            per[h] = {_key(e, key) for e in hosts[h] if holds(q.where, e)} - {None}
        named = q.hosts or list(hosts)
        sets = [per.get(h, set()) for h in named]
        if q.setop in ("equal", "subset", "disjoint", "symset"):
            a, b = sets[0], sets[1] if len(sets) > 1 else set()
            extra = {"per": [(h, sorted(per.get(h, set()), key=_order)) for h in named], "a": named[0], "b": named[1] if len(named) > 1 else None,
                     "only_a": sorted(a - b, key=_order), "only_b": sorted(b - a, key=_order), "both": sorted(a & b, key=_order)}
            if q.setop == "equal":
                return Result("sets", all(x == sets[0] for x in sets[1:]), [], extra)
            if q.setop == "subset":
                return Result("sets", a <= b, [], extra)
            if q.setop == "symset":
                out = a ^ b
                return Result("sets", len(out), sorted(out, key=_order), extra)
            seen = Counter(x for st in sets for x in st)
            extra["common"] = sorted((x for x, k in seen.items() if k > 1), key=_order)
            return Result("sets", not extra["common"], [], extra)
        if q.setop == "inter":
            out = set.intersection(*sets) if sets else set()
        elif q.setop == "union":
            out = set.union(*sets) if sets else set()
        elif q.setop == "diff":
            others = [per[h] for h in hosts if h not in named[:1]] if len(named) == 1 else sets[1:]
            out = sets[0] - (set.union(*others) if others else set())
        else:
            a, b = sets[0], sets[1]
            return Result("sets", None, [], {"only_a": sorted(a - b, key=_order), "only_b": sorted(b - a, key=_order), "both": sorted(a & b, key=_order),
                                             "a": named[0], "b": named[1]})
        return Result("sets", len(out), sorted(out, key=_order), {"hosts": named})
    if q.op == "compare":
        a, b = q.hosts[:2]
        va = _measure([e for e in hosts.get(a, []) if holds(q.where, e)], q.measure)
        vb = _measure([e for e in hosts.get(b, []) if holds(q.where, e)], q.measure)
        return Result("compare", _rel(q.cmp[0] if q.cmp else None, va, vb), [(a, va), (b, vb)])
    if q.op == "versus":
        if q.unit == "host":
            va = sum(1 for es in hosts.values() if host_holds(q.where, es, hosts))
            vb = sum(1 for es in hosts.values() if host_holds(q.having, es, hosts))
        else:
            va = _measure([e for e in entries if holds(q.where, e)], q.measure)
            vb = _measure([e for e in entries if holds(q.having, e)], q.measure)
        return Result("compare", _rel(q.cmp[0], va, vb), [("a", va), ("b", vb)])
    raise ValueError(q.op)


# ------------------------------------------------------------------ checking: another way, and the kind of answer
EXPECTED_KIND = {"count": "number", "distinct": "number", "list": "list", "yesno": "bool", "best": "best", "extreme": "best", "avg": "number",
                 "sum": "number", "percent": "percent", "rank": "ranking", "group": "groups", "sets": "sets", "compare": "compare", "versus": "compare",
                 "stat": "stats"}


def recheck(q, entries, names=None):
    """The main value again, computed without compute()'s grouping: machine by machine, then entry by entry."""
    if q.hosts and q.op in SCOPED:
        entries = [e for e in entries if e.host in q.hosts]
        names = [h for h in names or [] if h in q.hosts]
    names = list(names or [])
    for e in entries:
        if e.host not in names:
            names.append(e.host)

    def of(h):
        return [e for e in entries if e.host == h]
    everyone = {h: of(h) for h in names}
    if q.unit == "host" and q.op in ("count", "list", "yesno"):
        n = 0
        for h in names:
            if host_holds(q.having, of(h), everyone):
                n += 1
        return n
    if q.op == "stat":
        from vint.solve import scan_stats
        if q.by == "host":
            pairs = [(h, _measure([e for e in of(h) if holds(q.where, e)], q.measure)) for h in names]
        elif q.by in ("service", "number"):
            keys = []
            for e in entries:
                k = _key(e, q.by)
                if holds(q.where, e) and k is not None and k not in keys:
                    keys.append(k)
            pairs = [(k, _measure([e for e in entries if holds(q.where, e) and _key(e, q.by) == k], q.measure)) for k in keys]
        elif (q.stat or {}).get("distinct"):
            pairs = [(p, p) for p in sorted({e.port for e in entries if holds(q.where, e)})]
        else:
            pairs = [(e.host, e.port) for h in names for e in of(h) if holds(q.where, e)]
        ws = scan_stats.weights_for(q, pairs, entries, everyone, holds, _measure)
        return scan_stats.recheck(q, pairs, ws)
    if q.op == "sets" and q.setop in ("equal", "subset", "disjoint"):
        key = "service" if q.unit == "service" else "number"
        named = q.hosts or names
        sets = [{_key(e, key) for e in of(h) if holds(q.where, e)} - {None} for h in named]
        if q.setop == "equal":
            return all(not (x ^ sets[0]) for x in sets)
        if q.setop == "subset":
            return all(x in sets[1] for x in sets[0])
        return all(not (sets[i] & sets[j]) for i in range(len(sets)) for j in range(i + 1, len(sets)))
    if q.op == "percent":
        if q.unit == "host":
            pool = [h for h in names if q.den is None or host_holds(q.den, of(h), everyone)]
            n = len([h for h in pool if host_holds(q.having, of(h), everyone)])
            return 100 * n / len(pool) if pool else None
        d = [e for e in entries if holds(q.having or ("true",), e)]
        return 100 * len([e for e in d if holds(q.where, e)]) / len(d) if d else None
    picked = [e for e in entries if holds(q.where, e)] if q.op != "versus" else []
    if q.op in ("count", "list") and q.by and q.cmp:
        keys = []
        for e in picked:
            k = _key(e, q.by)
            if k is not None and k not in keys:
                keys.append(k)
        return len([k for k in keys if CMP[q.cmp[0]](_measure([e for e in picked if _key(e, q.by) == k], q.measure), q.cmp[1])])
    if q.op in ("count", "list", "yesno"):
        return len(picked)
    if q.op == "distinct":
        return len({_key(e, {"service": "service", "host": "host"}.get(q.unit, "number")) for e in picked} - {None})
    if q.op == "extreme":
        ports = sorted(e.port for e in picked)
        return (ports[0] if q.order == "asc" else ports[-1]) if ports else None
    if q.op in ("best", "avg", "rank", "group"):
        keys = names if q.by == "host" else []
        for e in picked:
            k = _key(e, q.by)
            if k is not None and k not in keys:
                keys.append(k)
        if q.by == "state":
            return len([e for e in entries if holds(q.where, e) and not e.clash])
        vals = [_measure([e for e in picked if _key(e, q.by) == k], q.measure) for k in keys]
        if q.op == "group":
            return sum(vals)
        if q.op == "best":
            return (min(vals) if q.order == "asc" else max(vals)) if vals else None
        if q.op == "avg":
            return sum(vals) / len(vals) if vals else None
        return len(vals)
    if q.op == "sum":
        return sum(e.port for e in picked)
    if q.op == "sets":
        return None  # checked by the kind and by the sets themselves
    if q.op == "compare":
        if not q.cmp:
            return None
        a, b = q.hosts[:2]
        va = _measure([e for e in entries if e.host == a and holds(q.where, e)], q.measure)
        vb = _measure([e for e in entries if e.host == b and holds(q.where, e)], q.measure)
        return _rel(q.cmp[0], va, vb)
    if q.op == "versus":
        if q.unit == "host":
            va = len([h for h in names if host_holds(q.where, of(h), everyone)])
            vb = len([h for h in names if host_holds(q.having, of(h), everyone)])
        else:
            va = vb = 0
            for h in names:  # machine by machine
                va += _measure([e for e in of(h) if holds(q.where, e)], "entries") if q.measure == "entries" else 0
                vb += _measure([e for e in of(h) if holds(q.having, e)], "entries") if q.measure == "entries" else 0
            if q.measure != "entries":
                va = _measure([e for e in entries if holds(q.where, e)], q.measure)
                vb = _measure([e for e in entries if holds(q.having, e)], q.measure)
        return _rel(q.cmp[0], va, vb)
    raise ValueError(q.op)


def satisfies(q, r, entries, names=None):
    """What is wrong with a Result as an answer to its Query (empty: it answers it)."""
    probs = []
    want = EXPECTED_KIND.get(q.op)
    if r.kind != want:
        probs.append(f"asked {want}, computed {r.kind}")
        return probs
    if q.op in ("best", "extreme"):
        if r.value is not None and not r.items:
            probs.append("a best value with nothing that has it")
        if q.op == "best":
            vals = dict(r.extra.get("all", []))
            if any((v > r.value if q.order == "desc" else v < r.value) for v in vals.values()):
                probs.append("another group goes beyond the value given")
            if any(vals.get(k) != r.value for k in r.items):
                probs.append("a group given does not have the value given")
    if q.op == "rank":
        vs = [v for _, v in r.items]
        if vs != sorted(vs, reverse=q.order == "desc"):
            probs.append("not in order")
    if q.op == "percent" and r.value is not None and not 0 <= r.value <= 100:
        probs.append("a share outside 0-100 %")
    if q.op == "yesno" and not isinstance(r.value, bool):
        probs.append("no yes or no")
    if q.op == "stat":
        if not isinstance(r.extra.get("stats"), dict) or set(r.extra["stats"]) - set(r.extra["why"]) and any(
                v is None for k, v in r.extra["stats"].items() if k not in r.extra["why"]):
            probs.append("a statistic with no value and no reason")
    again = recheck(q, entries, names)
    if q.op == "stat":
        if again is not None and r.value is not None and abs(float(again) - float(r.value)) > 1e-9:
            probs.append(f"computed again: {again}, not {r.value}")
        return probs
    if q.op == "sets" and q.setop in ("equal", "subset", "disjoint"):
        if again != r.value:
            probs.append(f"computed again: {again}, not {r.value}")
        return probs
    main = r.value if q.op not in ("list", "rank", "group") else (r.value if q.op != "list" or q.unit != "host" else len(r.items))
    if q.op in ("compare", "versus") and again is not None and again != r.value:
        probs.append(f"computed again: {again}, not {r.value}")
    if again is not None and q.op not in ("yesno", "sets", "compare", "versus"):
        if isinstance(again, float) or isinstance(main, float):
            if main is None or abs(again - main) > 1e-9:
                probs.append(f"computed again: {again}, not {main}")
        elif again != main:
            probs.append(f"computed again: {again}, not {main}")
    if q.op == "yesno" and q.unit == "host":
        n = recheck(q, entries, names)
        if (CMP[q.cmp[0]](n, q.cmp[1]) if q.cmp else n > 0) != r.value:
            probs.append("the yes / no does not follow from the count")
    return probs


# ------------------------------------------------------------------ saying it
FIELD_FR = {"state": {"open": "ouvert", "closed": "fermé", "filtered": "filtré", "open|filtered": "ouvert|filtré", "unfiltered": "non filtré", "closed|filtered": "fermé|filtré"}}
SHOWN = {"https": "HTTPS", "mysql": "MySQL", "redis": "Redis", "postgresql": "PostgreSQL", "postgres": "PostgreSQL", "mongodb": "MongoDB", "mongod": "MongoDB",
         "rdp": "RDP", "smb": "SMB", "web": "web", "mail": "mail", "docker": "Docker", "telnet": "Telnet", "memcached": "Memcached"}
CMP_FR = {"==": "exactement", ">=": "au moins", "<=": "au plus", ">": "plus de", "<": "moins de"}
CMP_EN = {"==": "exactly", ">=": "at least", "<=": "at most", ">": "more than", "<": "fewer than"}


def say_cond(c, lang, plural=False):
    k = c[0]
    if k == "true":
        return _t(lang, "tous", "all")
    if k == "atom":
        _, f, v = c
        if f == "state":
            from vint.solve.scan import _state_word
            return _state_word(v, 2 if plural else 1, lang)
        if f == "service":
            return SHOWN.get(v, v.upper() if len(v) <= 4 else v)
        if f == "port":
            return _t(lang, f"port {v}", f"port {v}")
        if f == "host":
            return _t(lang, "sur ", "on ") + (", ".join(v) if isinstance(v, tuple) else v)
        if f == "span":
            return _t(lang, f"ports {v[0]} à {v[1]}", f"ports {v[0]} to {v[1]}")
        return f"{f}={v}"
    if k == "and" and len(c) == 3 and c[2][0] == "atom" and c[2][1] == "state":
        if c[1] == ("true",):
            return say_cond(c[2], lang, plural)
        return f"{say_cond(c[1], lang, plural)} {say_cond(c[2], lang, plural)}"  # "SSH ouvert"
    if k == "not":
        inner = c[1]
        if inner[0] == "has":
            return _t(lang, ("n'ont pas " if plural else "n'a pas ") + say_cond(inner[1], lang), "does not have " + say_cond(inner[1], lang))
        return _t(lang, "pas ", "not ") + say_cond(inner, lang, plural)
    if k == "xor":
        return _t(lang, f"{say_cond(c[1], lang, plural)} ou {say_cond(c[2], lang, plural)}, mais pas les deux",
                  f"{say_cond(c[1], lang, plural)} or {say_cond(c[2], lang, plural)}, not both")
    if k == "or":
        return "(" + _t(lang, " ou ", " or ").join(say_cond(x, lang, plural) for x in c[1:]) + ")"
    if k == "and":
        other = [x[1] for x in c[1:] if x[0] == "other"]
        rest = [x for x in c[1:] if x[0] != "other"]
        both = len(rest) > 1 and all(x[0] == "has" for x in rest)
        return (_t(lang, " et ", " and ").join(say_cond(x, lang, plural) for x in rest) + (_t(lang, " (les deux à la fois)", " (both)") if both else "")
                + "".join(_t(lang, f" (en dehors de {h})", f" (other than {h})") for h in other))
    if k == "other":
        return _t(lang, f"en dehors de {c[1]}", f"other than {c[1]}")
    if k == "pair":
        _, left, op, right, measure = c
        what = "service(s)" if measure == "services" else "port(s)"
        rel = {">": _t(lang, "plus de", "more"), "<": _t(lang, "moins de", "fewer"), "==": _t(lang, "autant de", "as many")}[op]
        return _t(lang, f"{'ont' if plural else 'a'} {rel} {what} ({say_cond(left, lang, True)}) que de {what} ({say_cond(right, lang, True)})",
                  f"{'have' if plural else 'has'} {rel} {what} ({say_cond(left, lang, True)}) than {what} ({say_cond(right, lang, True)})")
    if k == "has":
        return _t(lang, ("ont " if plural else "a ") + say_cond(c[1], lang), ("have " if plural else "has ") + say_cond(c[1], lang))
    if k == "count":
        return _t(lang, f"{'ont' if plural else 'a'} {CMP_FR[c[2]]} {c[3]} port(s) {say_cond(c[1], lang, True)}",
                  f"{'have' if plural else 'has'} {CMP_EN[c[2]]} {c[3]} port(s) {say_cond(c[1], lang, True)}")
    if k == "vs":
        _, where, op, ref, delta, measure = c
        what = "service(s)" if measure == "services" else "port(s)"
        if op == "==" and delta:
            return _t(lang, f"{'ont' if plural else 'a'} {abs(delta)} {what} {say_cond(where, lang, True)} de {'plus' if delta > 0 else 'moins'} que {ref}",
                      f"{'have' if plural else 'has'} {abs(delta)} {'more' if delta > 0 else 'fewer'} {what} {say_cond(where, lang, True)} than {ref}")
        rel = {"==": _t(lang, "autant de", "as many"), ">": _t(lang, "plus de", "more"), "<": _t(lang, "moins de", "fewer")}[op]
        return _t(lang, f"{'ont' if plural else 'a'} {rel} {what} {say_cond(where, lang, True)} que {ref}", f"{'have' if plural else 'has'} {rel} {what} {say_cond(where, lang, True)} than {ref}")
    if k == "services":
        return _t(lang, f"{'ont' if plural else 'a'} {CMP_FR[c[2]]} {c[3]} service(s) {say_cond(c[1], lang, True)}",
                  f"{'have' if plural else 'has'} {CMP_EN[c[2]]} {c[3]} service(s) {say_cond(c[1], lang, True)}")
    return str(c)


STAT_FR = {"mean": "moyenne", "median": "médiane", "variance": "variance", "sd": "écart-type", "quartile": "quartiles", "iqr": "écart interquartile",
           "mode": "mode", "wmean": "moyenne pondérée", "range": "étendue"}
STAT_EN = {"mean": "mean", "median": "median", "variance": "variance", "sd": "standard deviation", "quartile": "quartiles", "iqr": "interquartile range",
           "mode": "mode", "wmean": "weighted mean", "range": "range"}


def values_what(q, lang):
    """What the values of a statistic are, in words."""
    w = say_cond(q.where, lang, True)
    if q.measure == "hosts" and q.where[0] == "atom" and q.where[1] == "state":
        w = _t(lang, "ports ", "ports ") + w  # "nombre de machines (ports ouverts) par service"
    m = {"entries": ("nombre de ports", "number of ports"), "services": ("nombre de services", "number of services"),
         "hosts": ("nombre de machines", "number of machines")}[q.measure or "entries"]
    if q.by == "host":
        out = _t(lang, f"{m[0]} ({w}) par machine, toutes les machines des données comptées, même à zéro", f"{m[1]} ({w}) per machine, every machine of the data counted, even at zero")
    elif q.by == "service":
        out = _t(lang, f"{m[0]} ({w}) par service", f"{m[1]} ({w}) per service")
    elif q.by == "number":
        out = _t(lang, f"{m[0]} ({w}) par numéro de port", f"{m[1]} ({w}) per port number")
    elif (q.stat or {}).get("distinct"):
        out = _t(lang, f"numéros de port distincts ({w})", f"distinct port numbers ({w})")
    else:
        out = _t(lang, f"numéros de port ({w}), un par port de chaque machine", f"port numbers ({w}), one per port of each machine")
    if q.hosts:
        out += _t(lang, f", sur {', '.join(map(str, q.hosts))}", f", on {', '.join(map(str, q.hosts))}")
    return out


def say_query(q, lang):
    """The Query in words: what was understood, to be checked by the reader."""
    if q.op == "stat":
        from vint.solve.scan_stats import ordinal
        kinds = [ordinal(q.stat["p"], lang) if k == "percentile" else _t(lang, STAT_FR[k], STAT_EN[k]) for k in q.stat["kinds"]]
        sample = q.stat.get("sample")
        if any(k in ("variance", "sd") for k in q.stat["kinds"]):
            kinds.append(_t(lang, "de population (n)" if sample is False else "d'échantillon (n − 1)" if sample else "de population et d'échantillon",
                            "population (n)" if sample is False else "sample (n − 1)" if sample else "population and sample"))
        return _t(lang, f"{', '.join(kinds)} — valeurs : {values_what(q, lang)}",
                  f"{', '.join(kinds)} — values: {values_what(q, lang)}")
    if q.op == "sets" and q.setop in ("equal", "subset", "disjoint", "symset"):
        what = _t(lang, "services", "services") if q.unit == "service" else _t(lang, "ports", "ports")
        w = say_cond(q.where, lang, True)
        a, b = (q.hosts + [None, None])[:2]
        return {"equal": _t(lang, f"les {what} ({w}) sont-ils les mêmes sur {', '.join(map(str, q.hosts))} ?", f"are the {what} ({w}) the same on {', '.join(map(str, q.hosts))}?"),
                "subset": _t(lang, f"chaque {what[:-1]} ({w}) de {a} est-il aussi sur {b} ? (inclusion)", f"is each {what[:-1]} ({w}) of {a} also on {b}? (inclusion)"),
                "disjoint": _t(lang, f"aucun {what[:-1]} ({w}) en commun entre {', '.join(map(str, q.hosts))} ? (exclusion)", f"no {what[:-1]} ({w}) in common between {', '.join(map(str, q.hosts))}? (exclusion)"),
                "symset": _t(lang, f"différence symétrique : {what} ({w}) présents sur {a} ou sur {b}, mais pas sur les deux", f"symmetric difference: {what} ({w}) on {a} or on {b}, not on both")}[q.setop]
    if q.op == "percent" and q.unit == "host" and q.den is not None:
        return _t(lang, f"part, parmi les machines qui {say_cond(q.den, lang, True)}, de celles qui {say_cond(q.having, lang, True)}",
                  f"share, among the machines that {say_cond(q.den, lang, True)}, of those that {say_cond(q.having, lang, True)}")
    if q.op == "compare" and q.vary and q.vary.get("between"):
        m = {"entries": _t(lang, "nombre de ports", "number of ports"), "services": _t(lang, "nombre de services", "number of services")}.get(q.measure, q.measure)
        return _t(lang, f"écart du {m} ({say_cond(q.where, lang)}) de {q.hosts[0]} par rapport à {q.hosts[1]}, en nombre et en pourcentage de {q.hosts[1]}",
                  f"difference in the {m} ({say_cond(q.where, lang)}) of {q.hosts[0]} compared with {q.hosts[1]}, in number and in percent of {q.hosts[1]}")
    unit = {"host": _t(lang, "machines", "machines"), "port": _t(lang, "ports", "ports"), "number": _t(lang, "numéros de port", "port numbers"),
            "service": _t(lang, "services", "services")}.get(q.unit, q.unit)
    m = {"entries": _t(lang, "nombre de ports", "number of ports"), "hosts": _t(lang, "nombre de machines", "number of machines"),
         "services": _t(lang, "nombre de services", "number of services")}[q.measure]
    w = say_cond(q.where, lang)
    if q.op in ("count", "list", "yesno") and q.unit == "host":
        verb = {"count": _t(lang, "compter les machines qui", "count the machines that"), "list": _t(lang, "lister les machines qui", "list the machines that"),
                "yesno": _t(lang, "vérifier si des machines", "check whether machines")}[q.op]
        s = f"{verb} {say_cond(q.having, lang, True)}"
        if q.cmp:
            s += _t(lang, f" ; condition sur leur nombre : {CMP_FR[q.cmp[0]]} {q.cmp[1]}", f"; condition on their number: {CMP_EN[q.cmp[0]]} {q.cmp[1]}")
        return s
    if q.op in ("count", "list") and q.by and q.cmp:
        return _t(lang, f"{'compter' if q.op == 'count' else 'lister'} les {unit} ({w}) présents sur {CMP_FR[q.cmp[0]]} {q.cmp[1]} machine(s)",
                  f"{'count' if q.op == 'count' else 'list'} the {unit} ({w}) found on {CMP_EN[q.cmp[0]]} {q.cmp[1]} machine(s)")
    if q.op in ("count", "list", "yesno"):
        verb = _t(lang, {"count": "compter", "list": "lister", "yesno": "vérifier s'il existe"}[q.op], {"count": "count", "list": "list", "yesno": "check for"}[q.op])
        c = q.where
        if c[0] == "atom" and c[1] == "state":
            return f"{verb} {_t(lang, 'les', 'the')} {unit} {say_cond(c, lang, True)}"
        if c[0] == "and" and c[-1][0] == "atom" and c[-1][1] == "state" and len(c) == 3:
            return f"{verb} {_t(lang, 'les', 'the')} {unit} {say_cond(c[2], lang, True)}" + _t(lang, f", condition : {say_cond(c[1], lang)}", f", condition: {say_cond(c[1], lang)}")
        return f"{verb} {_t(lang, 'les', 'the')} {unit}" + _t(lang, f", condition : {say_cond(c, lang, True)}", f", condition: {say_cond(c, lang, True)}")
    if q.op == "distinct":
        return _t(lang, f"compter les {unit} distincts ({w})", f"count the distinct {unit} ({w})")
    if q.op == "extreme":
        return _t(lang, f"le numéro de port le plus {'bas' if q.order == 'asc' else 'élevé'} ({w})", f"the {'lowest' if q.order == 'asc' else 'highest'} port number ({w})")
    by = {"host": _t(lang, "machine", "machine"), "number": _t(lang, "numéro de port", "port number"), "service": "service",
          "state": _t(lang, "état", "state"), "proto": _t(lang, "protocole", "protocol")}.get(q.by, q.by)
    if q.op == "best":
        return _t(lang, f"regrouper par {by}, mesurer le {m} ({w}), garder {'le minimum' if q.order == 'asc' else 'le maximum'} (ex aequo compris)",
                  f"group by {by}, measure the {m} ({w}), keep the {'minimum' if q.order == 'asc' else 'maximum'} (ties included)")
    if q.op == "rank":
        return _t(lang, f"regrouper par {by}, mesurer le {m} ({w}), classer par ordre {'croissant' if q.order == 'asc' else 'décroissant'}"
                  + (f", garder les {q.limit} premiers" if q.limit else ""),
                  f"group by {by}, measure the {m} ({w}), sort {'ascending' if q.order == 'asc' else 'descending'}" + (f", keep the first {q.limit}" if q.limit else ""))
    if q.op == "group":
        return _t(lang, f"regrouper par {by} et compter ({w})", f"group by {by} and count ({w})")
    if q.op == "avg":
        if q.hosts:
            return _t(lang, f"moyenne du {m} ({w}) sur ces machines : {', '.join(q.hosts)}", f"average of the {m} ({w}) over these machines: {', '.join(q.hosts)}")
        return _t(lang, f"moyenne par machine du {m} ({w}), toutes les machines des données comptées, même à zéro",
                  f"average per machine of the {m} ({w}), every machine of the data counted, even at zero")
    if q.op == "sum":
        return _t(lang, f"somme des numéros de port ({w})", f"sum of the port numbers ({w})")
    if q.op == "percent":
        if q.unit == "host":
            return _t(lang, f"part des machines qui {say_cond(q.having, lang, True)}", f"share of the machines that {say_cond(q.having, lang, True)}")
        den = "" if (q.having or ("true",)) == ("true",) else " " + say_cond(q.having, lang, True)
        return _t(lang, f"part des ports{den} qui sont : {say_cond(q.where, lang, True)}", f"share of the{den} ports that are: {say_cond(q.where, lang, True)}")
    if q.op == "sets":
        hs = ", ".join(q.hosts) if q.hosts else _t(lang, "toutes les machines", "every machine")
        op = {"inter": _t(lang, "communs à", "common to"), "union": _t(lang, "présents sur au moins une de", "found on at least one of"),
              "diff": _t(lang, "présents sur la première machine et sur aucune autre de", "on the first machine and on no other of"),
              "symdiff": _t(lang, "différences entre", "differences between")}[q.setop]
        return _t(lang, f"{unit} ({w}) {op} : {hs}", f"{unit} ({w}) {op}: {hs}")
    if q.op == "compare":
        if q.cmp and q.cmp[0] == "diff":
            return _t(lang, f"écart entre le {m} ({w}) de {q.hosts[0]} et celui de {q.hosts[1]}", f"gap between the {m} ({w}) of {q.hosts[0]} and that of {q.hosts[1]}")
        rel = {">": _t(lang, "plus", "more"), "<": _t(lang, "moins", "fewer"), "=": _t(lang, "autant", "as many")}.get(q.cmp[0] if q.cmp else None, "")
        return _t(lang, f"comparer le {m} ({w}) de {q.hosts[0]} et de {q.hosts[1]}" + (f" : {q.hosts[0]} en a-t-elle {rel} ?" if rel else ""),
                  f"compare the {m} ({w}) of {q.hosts[0]} and {q.hosts[1]}" + (f": does {q.hosts[0]} have {rel}?" if rel else ""))
    if q.op == "versus":
        a, b = _side(q, q.where, lang), _side(q, q.having, lang)
        rel = {">": _t(lang, "plus nombreux", "more"), "<": _t(lang, "moins nombreux", "fewer"), "=": _t(lang, "aussi nombreux", "as many")}[q.cmp[0]]
        return _t(lang, f"compter d'un côté les {a}, de l'autre les {b}, puis comparer : les premiers sont-ils {rel} ?",
                  f"count the {a} on one side, the {b} on the other, then compare: are there {rel} of the first?")
    return q.op


def _side(q, c, lang):
    """One side of a comparison of two counts, in words: "machines qui ont SSH ouvert", "ports HTTP ouverts"."""
    if q.unit == "host":
        return _t(lang, "machines qui ", "machines that ") + say_cond(c, lang, True)
    what = {"port": "ports", "service": "services"}.get(q.unit, "ports")
    return f"{what} ({say_cond(c, lang, True)})"


def _h(h, lang):
    return h or _t(lang, "machine non nommée", "unnamed machine")


def _items(r, lang):
    from vint.solve.scan import _join, _short
    out = []
    for x in r.items:
        if hasattr(x, "port"):
            out.append(_short(x, lang, True))
        elif isinstance(x, tuple):
            out.append(f"{_h(x[0], lang) if not isinstance(x[0], int) else x[0]} ({x[1]})")
        else:
            out.append(str(x) if x is not None else _h(x, lang))
    return _join(out, lang, 20)


def pct(v, lang):
    """A share as a reader writes it: two decimals at most, none when they are zeros."""
    x = f"{round(v, 2):.2f}".rstrip("0").rstrip(".")
    return (x.replace(".", ",") if lang == "fr" else x) + " %"


def _measure_noun(n, measure, lang):
    one = n == 1 or (lang == "fr" and n == 0)
    return {"entries": "port" if one else "ports", "hosts": "machine" if one else "machines", "services": "service" if one else "services"}[measure]


def say_result(q, r, lang, brief=False):
    """The answer's lines for a Result (brief: the value without the items)."""
    from vint.solve.scan import _join
    n = r.value
    if r.kind == "stats":
        from vint.solve import scan_stats
        if brief:
            out = r.extra["stats"]
            k = scan_stats.main_key(out)
            name = {"variance_sample": _t(lang, "variance d'échantillon", "sample variance"), "sd_sample": _t(lang, "écart-type d'échantillon", "sample standard deviation"),
                    "q1": "Q1", "q2": "Q2", "q3": "Q3", "percentile": scan_stats.ordinal(q.stat.get("p") or 0, lang)}.get(k) or _t(lang, STAT_FR.get(k, k), STAT_EN.get(k, k))
            v = scan_stats.main_value(out)
            return [f"{name}{_t(lang, ' : ', ': ')}{scan_stats.num(v, lang) if v is not None else _t(lang, 'non défini', 'not defined')}."]
        return scan_stats.say(q, r, lang, lambda k: _h(k, lang) if not isinstance(k, int) else k)
    if r.kind == "sets" and q.setop in ("equal", "subset", "disjoint", "symset"):
        e = r.extra
        per = _t(lang, " ; ", "; ").join(f"{_h(h, lang)}{_t(lang, ' : ', ': ')}{', '.join(map(str, xs)) or _t(lang, 'aucun', 'none')}" for h, xs in e["per"])
        yes = _t(lang, "**Oui**", "**Yes**") if r.value is True else _t(lang, "**Non**", "**No**")
        if q.setop == "equal":
            if r.value:
                return [yes + _t(lang, f" : les mêmes ({per}).", f": the same ({per}).")]
            return [yes + _t(lang, f" : pas les mêmes ({per}).", f": not the same ({per})."),
                    _t(lang, f"Seulement sur {e['a']} : {', '.join(map(str, e['only_a'])) or 'aucun'} ; seulement sur {e['b']} : {', '.join(map(str, e['only_b'])) or 'aucun'}.",
                       f"Only on {e['a']}: {', '.join(map(str, e['only_a'])) or 'none'}; only on {e['b']}: {', '.join(map(str, e['only_b'])) or 'none'}.")]
        if q.setop == "subset":
            if r.value:
                return [yes + _t(lang, f" : tout ce qui est sur {e['a']} est aussi sur {e['b']} ({per})." + (" Un ensemble vide est inclus dans tout ensemble." if not e["per"][0][1] else ""),
                                 f": everything on {e['a']} is also on {e['b']} ({per})." + (" An empty set is included in any set." if not e["per"][0][1] else ""))]
            return [yes + _t(lang, f" : sur {e['a']} mais pas sur {e['b']} : {', '.join(map(str, e['only_a']))} ({per}).", f": on {e['a']} but not on {e['b']}: {', '.join(map(str, e['only_a']))} ({per}).")]
        if q.setop == "disjoint":
            if r.value:
                return [yes + _t(lang, f" : rien en commun ({per}).", f": nothing in common ({per}).")]
            return [yes + _t(lang, f" : en commun : {', '.join(map(str, e['common']))} ({per}).", f": in common: {', '.join(map(str, e['common']))} ({per}).")]
        return [f"**{r.value}**{_t(lang, ' :', ':')} " + (", ".join(map(str, r.items)) if r.items else _t(lang, "aucun", "none")) + ".",
                _t(lang, f"Seulement sur {e['a']} : {', '.join(map(str, e['only_a'])) or 'aucun'} ; seulement sur {e['b']} : {', '.join(map(str, e['only_b'])) or 'aucun'} ; sur les deux (exclus) : {', '.join(map(str, e['both'])) or 'aucun'}.",
                   f"Only on {e['a']}: {', '.join(map(str, e['only_a'])) or 'none'}; only on {e['b']}: {', '.join(map(str, e['only_b'])) or 'none'}; on both (left out): {', '.join(map(str, e['both'])) or 'none'}.")]
    if r.kind == "compare" and q.vary and q.vary.get("between"):
        from vint.solve import describe, scan_stats
        (a, va), (b, vb) = r.items
        absd, rel = describe.change(vb, va)
        what = _measure_noun(abs(absd) if absd else 0, q.measure, lang)
        out = [_t(lang, f"{a} : {va} ; {b} : {vb}.", f"{a}: {va}; {b}: {vb}."),
               _t(lang, f"**Écart : {scan_stats.signed(absd, lang)} {what}** ({a} − {b}).", f"**Difference: {scan_stats.signed(absd, lang)} {what}** ({a} − {b}).")]
        d = q.vary.get("dir")
        if d and absd and (d == "up") != (absd > 0):
            out.insert(1, _t(lang, f"**{a} en a {'moins' if d == 'up' else 'plus'}, pas {'plus' if d == 'up' else 'moins'}** que {b}.",
                             f"**{a} has {'fewer' if d == 'up' else 'more'}, not {'more' if d == 'up' else 'fewer'}** than {b}."))
        if rel is None:
            out.append(_t(lang, f"**En pourcentage : non défini** : {b}, la référence, en a 0 (division par zéro).", f"**In percent: not defined**: {b}, the reference, has 0 (a division by zero)."))
        else:
            out.append(_t(lang, f"**En pourcentage : {scan_stats.signed(rel, lang)} %** par rapport à {b}, la référence (({va} − {vb}) / {vb} × 100).",
                          f"**In percent: {scan_stats.signed(rel, lang)} %** compared with {b}, the reference (({va} − {vb}) / {vb} × 100)."))
        return out
    if brief and r.kind in ("number", "list") and q.op != "avg":
        r = Result(r.kind, r.value, [] if r.kind == "number" else r.items, r.extra)
    if r.kind == "number" and q.op == "avg":
        return [_t(lang, f"**{n:.2f}** en moyenne".replace(".", ",") if n is not None else "Aucune machine", f"**{n:.2f}** on average" if n is not None else "No machine")
                + _t(lang, f" ({' ; '.join(f'{_h(k, lang)} : {v}' for k, v in r.items)}).", f" ({'; '.join(f'{_h(k, lang)}: {v}' for k, v in r.items)}).")]
    if r.kind == "number":
        what = {"host": _t(lang, "machine", "machine"), "port": "port", "number": _t(lang, "numéro de port", "port number"), "service": "service"}.get(q.unit, "")
        plural = {"machine": "machines", "port": "ports", "numéro de port": "numéros de port", "port number": "port numbers", "service": "services"}
        one = n == 1 or (lang == "fr" and n == 0)  # "0 machine" in French, "0 machines" in English
        head = f"**{n} {what if one else plural.get(what, what)}**" if q.op != "sum" else f"**{n}**"
        return [head + (_t(lang, " : ", ": ") + f"{_items(r, lang)}." if r.items and q.op != "sum" else ".")]
    if r.kind == "list":
        if not r.items:
            return [_t(lang, "**Aucune** ne correspond.", "**None** matches.")]
        out = [f"**{len(r.items)}**{_t(lang, ' :', ':')} {_items(r, lang)}."]
        if r.extra.get("cmp_ok") is False:
            out.append(_t(lang, f"Ce n'est donc pas {CMP_FR[q.cmp[0]]} {q.cmp[1]}.", f"So it is not {CMP_EN[q.cmp[0]]} {q.cmp[1]}."))
        return out
    if r.kind == "bool":
        who = _items(r, lang) if r.items else ""
        base = _t(lang, f"**{'Oui' if r.value else 'Non'}**", f"**{'Yes' if r.value else 'No'}**")
        if q.unit == "host":
            k = r.extra["n"]
            return [base + _t(lang, f" : {k} machine{'s' if k > 1 else ''} correspond{'ent' if k > 1 else ''}" + (f" ({who})." if who else "."),
                              f": {k} machine{'s' if k != 1 else ''} match{'' if k != 1 else 'es'}" + (f" ({who})." if who else "."))]
        return [base + (f" : {who}." if who else ".")]
    if r.kind == "best":
        if r.value is None:
            return [_t(lang, "**Rien** ne correspond à la condition.", "**Nothing** meets the condition.")]
        if q.op == "extreme":
            return [_t(lang, f"**{r.value}** : {_items(r, lang)}.", f"**{r.value}**: {_items(r, lang)}.")]
        ties = len(r.items)
        names = _join([str(_h(k, lang)) for k in r.items], lang)
        m = _measure_noun(r.value, q.measure, lang)
        w = q.where
        if q.measure == "entries" and len(w) == 3 and w[0] == "atom" and w[1] == "state":
            from vint.solve.scan import _state_word
            m += " " + _state_word(w[2], 1 if (r.value == 1 or (lang == "fr" and r.value == 0)) else 2, lang)
        return [_t(lang, f"**{names}** : {r.value} {m}" + (f" chacun{'e' if q.by == 'host' else ''} (ex aequo)" if ties > 1 else "") + ".",
                   f"**{names}**: {r.value} {m}" + (" each (tied)" if ties > 1 else "") + ".")]
    if r.kind == "ranking":
        if not r.items:
            return [_t(lang, "Rien à classer.", "Nothing to rank.")]
        head = {"host": _t(lang, "Machine", "Machine"), "number": "Port", "service": "Service"}.get(q.by, q.by)
        m = {"entries": _t(lang, "Ports", "Ports"), "hosts": _t(lang, "Machines", "Machines"), "services": "Services"}[q.measure]
        rows = ["| # | " + head + " | " + m + " |", "|---|---|---|"]
        rank, last = 0, None
        for i, (k, v) in enumerate(r.items, 1):
            rank = i if v != last else rank
            last = v
            rows.append(f"| {rank} | {_h(k, lang) if not isinstance(k, int) else k} | {v} |")
        return ["\n".join(rows)]
    if r.kind == "groups" and len(r.items) <= 12:
        from vint.solve.scan import _state_word
        by = {"host": _t(lang, "Par machine", "By machine"), "number": _t(lang, "Par port", "By port"), "service": _t(lang, "Par service", "By service"),
              "state": _t(lang, "Par état", "By state"), "proto": _t(lang, "Par protocole", "By protocol")}.get(q.by, q.by)
        parts = [(f"{_state_word(k, 2, lang)}" if q.by == "state" else f"{_h(k, lang) if not isinstance(k, int) else k}") + _t(lang, f" : {v}", f": {v}") for k, v in r.items]
        return [f"**{by}**{_t(lang, ' :', ':')} " + _t(lang, " ; ", "; ").join(parts) + _t(lang, f" (total : {r.value}).", f" (total: {r.value}).")]
    if r.kind == "groups":
        head = {"host": _t(lang, "Machine", "Machine"), "number": "Port", "service": "Service", "state": _t(lang, "État", "State"),
                "proto": _t(lang, "Protocole", "Protocol")}.get(q.by, q.by)
        rows = ["| " + head + " | " + _t(lang, "Nombre", "Count") + " |", "|---|---|"]
        for k, v in r.items:
            if q.by == "state":
                from vint.solve.scan import _state_word
                k = _state_word(k, 2, lang)
            rows.append(f"| {_h(k, lang) if not isinstance(k, int) else k} | {v} |")
        return ["\n".join(rows)]
    if r.kind == "percent":
        if r.value is None:
            return [_t(lang, f"Rien sur quoi calculer une part : le dénominateur ({_den_words(q, r, lang)}) vaut 0.", f"Nothing to take a share of: the denominator ({_den_words(q, r, lang)}) is 0.")]
        out = [_t(lang, f"**{pct(r.value, lang)}** ({r.extra['n']} sur {r.extra['d']}).", f"**{pct(r.value, lang)}** ({r.extra['n']} of {r.extra['d']}).")]
        if not brief:
            out.append(_t(lang, f"Numérateur : {r.extra['n']} ({_num_words(q, lang)}) ; dénominateur : {r.extra['d']} ({_den_words(q, r, lang)}).",
                          f"Numerator: {r.extra['n']} ({_num_words(q, lang)}); denominator: {r.extra['d']} ({_den_words(q, r, lang)})."))
        return out
    if r.kind == "sets":
        if q.setop == "symdiff":
            e = r.extra
            return [_t(lang, f"Seulement sur {e['a']} : {', '.join(map(str, e['only_a'])) or 'aucun'}.", f"Only on {e['a']}: {', '.join(map(str, e['only_a'])) or 'none'}."),
                    _t(lang, f"Seulement sur {e['b']} : {', '.join(map(str, e['only_b'])) or 'aucun'}.", f"Only on {e['b']}: {', '.join(map(str, e['only_b'])) or 'none'}."),
                    _t(lang, f"Sur les deux : {', '.join(map(str, e['both'])) or 'aucun'}.", f"On both: {', '.join(map(str, e['both'])) or 'none'}.")]
        return [f"**{r.value}**{_t(lang, ' :', ':')} " + (", ".join(map(str, r.items)) if r.items else _t(lang, "aucun", "none")) + "."]
    if r.kind == "compare" and q.op == "versus":
        (_, va), (_, vb) = r.items
        head = _t(lang, f"**{'Oui' if r.value else 'Non'}** : ", f"**{'Yes' if r.value else 'No'}**: ")
        return [head + _t(lang, f"{va} d'un côté ({_side(q, q.where, lang)}), {vb} de l'autre ({_side(q, q.having, lang)}).",
                          f"{va} on one side ({_side(q, q.where, lang)}), {vb} on the other ({_side(q, q.having, lang)}).")]
    if r.kind == "compare" and q.cmp and q.cmp[0] == "diff":
        (a, va), (b, vb) = r.items
        return [_t(lang, f"**Écart : {r.value}** ({a} : {va} ; {b} : {vb}).", f"**Gap: {r.value}** ({a}: {va}; {b}: {vb}).")]
    if r.kind == "compare":
        (a, va), (b, vb) = r.items
        head = "" if r.value is None else _t(lang, f"**{'Oui' if r.value else 'Non'}** : ", f"**{'Yes' if r.value else 'No'}**: ")
        return [head + _t(lang, f"{a} : {va} ; {b} : {vb}.", f"{a}: {va}; {b}: {vb}.")]
    return [str(r.as_dict())]


def _num_words(q, lang):
    if q.unit == "host":
        return _t(lang, "machines qui ", "machines that ") + say_cond(q.having, lang, True)
    return _t(lang, "ports : ", "ports: ") + say_cond(q.where, lang, True)


def _den_words(q, r, lang):
    """The population a share is taken on, said: what is counted in, and what is not."""
    empty = [h for h in r.extra.get("empty", []) if not q.hosts or h in q.hosts]
    if q.unit == "host":
        if q.den is not None:
            return _t(lang, "population de référence : les machines qui ", "reference population: the machines that ") + say_cond(q.den, lang, True)
        out = _t(lang, "population de référence : toutes les machines des données", "reference population: every machine of the data")
        if empty:
            out += _t(lang, f", y compris {', '.join(map(str, empty))}, sans port lu", f", {', '.join(map(str, empty))} included, with no port read")
        return out
    den = q.having or ("true",)
    out = _t(lang, "population de référence : les ports listés dans les données", "reference population: the ports listed in the data")
    if den != ("true",):
        out += " (" + say_cond(den, lang, True) + ")"
    if q.hosts:
        out += _t(lang, f", sur {', '.join(map(str, q.hosts))}", f", on {', '.join(map(str, q.hosts))}")
    hidden = sum(k for h, k, st in r.extra.get("hidden_rows", []) if (not q.hosts or h in q.hosts) and _states_allow(den, st))
    if hidden:
        out += _t(lang, f" ; les {hidden} ports non listés (« Not shown ») ne sont pas comptés", f"; the {hidden} ports not listed (\"Not shown\") are not counted")
    return out


def _states_allow(c, st):
    """Whether a port in state st may meet a condition, its other fields unknown (a port counted, not listed)."""
    k = c[0]
    if k == "atom":
        return c[2] == st if c[1] == "state" else True
    if k == "and":
        return all(_states_allow(x, st) for x in c[1:])
    if k == "or":
        return any(_states_allow(x, st) for x in c[1:])
    return True


def numeric(q, r):
    """The number a Result gives, for a change between before and after (None: it is no number)."""
    from fractions import Fraction
    if r.kind in ("number", "percent", "best", "stats") and isinstance(r.value, (int, float, Fraction)) and not isinstance(r.value, bool):
        return r.value
    if r.kind == "list":
        return len(r.items)
    if r.kind == "groups":
        return r.value
    if r.kind == "sets" and isinstance(r.value, int) and not isinstance(r.value, bool):
        return r.value
    if r.kind == "compare" and q.cmp and q.cmp[0] == "diff":
        return r.value
    return None


def say_change(c, lang):
    what = say_cond(c.where, lang) if c.where != ("true",) else _t(lang, "la machine", "the machine")
    to = {"closed": _t(lang, "fermé", "closed"), "open": _t(lang, "ouvert", "open"), "filtered": _t(lang, "filtré", "filtered"),
          "removed": _t(lang, "retirée", "removed")}[c.to]
    where = (_t(lang, " sur ", " on ") + ", ".join(c.hosts)) if c.hosts and c.where != ("true",) else (" " + ", ".join(c.hosts) if c.hosts else _t(lang, " partout", " everywhere"))
    return f"{what} {to}{where}" if c.where != ("true",) else f"{what}{where} {to}"


def say(q, scan, lang):
    """(lines, value, record) for a Query or a Limit on a scan; the scan's entries are never changed here."""
    from fractions import Fraction
    from vint.solve.scan import _t as t, machines_named
    from vint.solve import scan_stats
    if isinstance(q, Limit):
        return [t(lang, f"**Je ne sais pas calculer cela** : {q.why}. Je préfère le dire plutôt que de donner une liste qui n'y répondrait pas.",
                  f"**I cannot compute this**: {q.why}. I would rather say so than give a list that would not answer it.")], None, q.as_dict()
    asked = say_query(q, lang)
    read_as = asked + ("" if asked.endswith(("?", ".")) else ".")
    lines = [t(lang, f"Lecture : {n}.", f"Reading: {n}.") for n in q.notes]
    names = machines_named(scan)
    initial = getattr(scan, "initial", None)
    entries = initial if q.base == "initial" and initial is not None else scan.entries
    before, base_names = None, names
    if q.changes:
        changed = apply_changes(entries, q.changes)
        gone = {h for c in q.changes if c.to == "removed" and c.where == ("true",) for h in c.hosts}
        lines.append(t(lang, "Hypothèse (les données fournies restent inchangées) : ", "Hypothesis (the data given stays as it is): ")
                     + "; ".join(say_change(c, lang) for c in q.changes) + ".")
        hit = [e for e in entries for c in q.changes if (not c.hosts or e.host in c.hosts) and holds(c.where, e)] + [h for h in gone if h in names]
        if not hit:
            lines.append(t(lang, "Rien dans les données ne correspond à ce changement : le résultat est le même qu'avant.",
                           "Nothing in the data matches this change: the result is the same as before."))
        before = compute(q, entries, names)
        entries, names = changed, [h for h in names if h not in gone]
    r = compute(q, entries, names)
    empty = [h for h in names if not any(e.host == h for e in entries)]
    for x in (r, before):
        if x is not None:
            x.extra.setdefault("empty", empty)
            x.extra.setdefault("hidden_rows", [tuple(h) for h in scan.hidden])
            if q.op == "stat":
                x.extra["what"] = values_what(q, lang)
    probs = satisfies(q, r, entries, names)
    record = {"query": q.as_dict(), "result": r.as_dict(), "check": probs, "read_as": read_as, "verified": None}
    if probs:
        lines.append(t(lang, "**Je n'ai pas pu vérifier que ce résultat répond à la question** ; je ne le donne pas. (" + "; ".join(probs) + ")",
                       "**I could not check that this result answers the question**; I do not give it. (" + "; ".join(probs) + ")"))
        return lines, None, record
    lines += say_result(q, r, lang)
    if q.vary and not q.vary.get("between"):
        unit_word = t(lang, "un nombre (pas un pourcentage)", "a number (not a percentage)")
        if q.changes:
            pair, labels = (before, r), (t(lang, "données fournies", "data given"), t(lang, "avec l'hypothèse", "with the hypothesis"))
        elif initial is not None and initial is not scan.entries and q.base != "initial":
            pair = (compute(q, initial, base_names), r)
            pair[0].extra.setdefault("empty", empty)
            labels = (t(lang, "données initiales", "initial data"), t(lang, "après les modifications signalées", "after the changes said"))
        else:
            pair = None
        if pair is None:
            lines.append(t(lang, "**Pas de situation « avant » à comparer** : ni hypothèse dans la question, ni modification signalée dans la conversation. La valeur ci-dessus est celle des données fournies.",
                           "**No \"before\" to compare with**: no hypothesis in the question and no change said in the conversation. The value above is that of the data given."))
        else:
            b, a = numeric(q, pair[0]), numeric(q, pair[1])
            if b is None and a is None and r.kind in ("bool", "sets", "compare", "ranking", "best"):
                lines.append(t(lang, "Cette réponse n'est pas un nombre : je ne calcule pas de variation.", "This answer is no number: I compute no change."))
            else:
                lines += scan_stats.say_vary(q, b, a, lang, r.kind == "percent", labels[0], labels[1], unit_word)
                record["vary"] = {"before": plain(b), "after": plain(a), "kinds": sorted(q.vary["kinds"]), "dir": q.vary.get("dir")}
            record["before"] = pair[0].as_dict()
    elif before is not None:
        lines.append(t(lang, "Sans l'hypothèse (données fournies) : ", "Without the hypothesis (data given): ") + " ".join(say_result(q, before, lang, brief=True)))
        record["before"] = before.as_dict()
    if scan.unread:
        # data left unread: the result covers the entries read only, and nothing says it was checked
        record["not_verified"] = t(lang, "des lignes de données n'ont pas pu être lues : ce résultat ne porte que sur les entrées lues",
                                   "some lines of data could not be read: this result covers the entries read only")
    else:
        record["verified"] = t(lang, "recalculé machine par machine, et le type de réponse correspond à l'opération demandée",
                               "computed again machine by machine, and the kind of answer matches the operation asked")
    value = r.value
    if isinstance(value, Fraction):
        value = value.numerator if value.denominator == 1 else float(value)
    value = value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
    return lines, value, record


def apply_real(q, scan):
    """A real change said by the user ("j'ai fermé le port 22 sur A"): made to the scan for this answer and those after.
    With several scans (Monday and Tuesday), to the latest one only: the earlier ones are what was seen then."""
    last = scan.snapshots[-1].id if getattr(scan, "snapshots", None) else None
    out = []
    for e in scan.entries:
        out += apply_changes([e], q.changes) if last is None or e.snap == last else [e]
    scan.entries = out
