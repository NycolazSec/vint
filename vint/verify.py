"""Check an answer against what is verified: the question, the tool results
and the online sources Vint consulted.

A small model can repeat the same mistake on every try, so agreement
between tries proves nothing on its own. What counts is whether what the
answer states can be found in verified data:

  hard  a port, CVE or link that appears nowhere in the question, the tool
        results or the sources; a service named for a port the tools know
        nothing about; a risk level or an exposure that contradicts the
        tool's card; a version, when the question is about versions; a name
        IANA never gave the port, or "no known service" on a port that has one.
  soft  a service name or a version the tools never returned (maybe right,
        not confirmed); an answer about a port given without asking the tools.

Each try gets a score from it; tries with a hard problem are set aside
before agreement is even counted (vint/reasoning.py).
"""
import re
from dataclasses import dataclass, field

from vint.family import CVE_RE, fold

OWN_PAGE = re.compile(r"https?://(?:localhost|127\.|\[::1\]|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)", re.I)
URL_RE = re.compile(r"https?://[^\s)>\]»\"'`]+")
RFC_IN_TEXT = re.compile(r"\bRFC\s*(\d{1,5})\b", re.I)
# What a sheet of official facts says, as it could appear in an answer: a
# score (8.1 or 8,1), a severity, exploitation, a publication date
FACT_TOKEN = re.compile(r"\b\d{1,2}[.,]\d\b|\b(?:critique|elevee|moyenne|faible|critical|high|medium|low)\b|"
                        r"exploit|\b20\d\d-\d\d-\d\d\b|touche|affect|vulnerable|corrig|fixed|patch")
PORT_IN_TEXT = re.compile(r"\b(\d{1,5})\s*/\s*(?:tcp|udp)\b|\bports?[ \t]+(\d{1,5})\b", re.I)  # not "these ports", then "3." of a list
VERSION_IN_TEXT = re.compile(r"(?<![\w.])\d+\.\d+(?:\.\d+)*(?:p\d+)?(?![\w.])")
IPLIKE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
LEVEL = {"critique": 4, "critical": 4, "eleve": 3, "high": 3, "moyen": 2, "medium": 2, "faible": 1, "low": 1}
CARD_RISK = re.compile(r"(?:risque si expose ?:|risk if exposed:)\s*(\w+)")
TEXT_RISK = re.compile(r"risque\s+(?:est\s+|reste\s+)?(critique|eleve|moyen|faible)\b"
                       r"|\b(critical|high|medium|low)[- ]risk\b|\brisk\s+(?:is\s+)?(critical|high|medium|low)\b")
CARD_EXPO = re.compile(r"(?:exposition ?:|exposure:)\s*(\w+)")
SAYS_PUBLIC_OK = re.compile(r"peut (?:rester|etre) (?:expose|public|ouvert)[^.]{0,20}internet|peut rester public"
                            r"|(?:can|may) (?:stay|be) (?:public|exposed|open)[^.]{0,20}internet|safe to expose")
SAYS_NEVER = re.compile(r"ne doit (?:jamais |pas )etre expose|jamais depuis internet|must not be exposed"
                        r"|never (?:be )?(?:exposed|reachable) from the internet|should never be exposed")
NO_SERVICE = ("aucun service connu", "no known service")
# "The IANA registry assigns port 7000/tcp to "afs3-fileserver"", « ... attribue le port 7000/tcp à « ... » »
IANA_NAME = re.compile(r"(?i)\biana\b[^.«\"“]{0,60}?\b(\d{1,5})\s*/\s*(tcp|udp)\s+(?:to|à)\s+[«\"“]\s*([^»\"”]{1,60}?)\s*[»\"”]")
NOBODY = re.compile(r"(?i)\b(?:no known service|aucun service connu)\b[^.:]{0,40}?\b(\d{1,5})\s*/\s*(tcp|udp)\b")
GENERIC = {"web", "http", "https", "mail", "proxy", "api", "ssl", "tls", "tcp", "udp", "port", "ports", "server",
           "serveur", "service", "client", "admin", "agent", "base", "cache", "data", "file", "files", "remote",
           "console", "panel", "dashboard", "manager", "registry", "monitor", "monitoring", "metrics"}


LABEL = {  # (kind) -> how a finding reads, by language
    "fr": {"link": "lien {v}", "number": "nombre {v}", "cve_other": "la réponse ne nomme pas le logiciel touché par {v}", "cve": "{v}", "port": "port {v}", "version": "version {v}", "service": "service {v}",
           "service_unknown": "service {v} (aucun service connu sur ce port)",
           "iana": "nom « {v} » (ce n'est pas celui que l'IANA attribue à ce port)",
           "assigned": "port {v} dit sans service (il en a un)",
           "pair": "port {v} (ni tcpcat ni l'IANA ne donnent ce port à ce service)",
           "risk": "niveau de risque (la fiche indique {v})", "exposure": "exposition (la fiche indique {v})",
           "risk_ok": "niveau de risque", "no_tool": "réponse donnée sans consulter les outils",
           "risk_unbacked": "niveau de risque « {v} » qu'aucune fiche ni source ne donne",
           "off_topic": "la réponse ne traite pas {v}", "rfc": "RFC {v}",
           "unsourced": "{v} : la réponse n'utilise aucun fait des sources officielles",
           "cve_as_service": "{v} traitée comme un service ou une machine (c'est une faille)",
           "constraint": "contrainte non respectée : {v}"},
    "en": {"link": "link {v}", "number": "number {v}", "cve_other": "the answer does not name the software affected by {v}", "cve": "{v}", "port": "port {v}", "version": "version {v}", "service": "service {v}",
           "service_unknown": "service {v} (no known service on this port)",
           "iana": "name \"{v}\" (not the one IANA gives this port)",
           "assigned": "port {v} said to have no service (it has one)",
           "pair": "port {v} (neither tcpcat nor IANA gives this port to this service)",
           "risk": "risk level (the card says {v})", "exposure": "exposure (the card says {v})",
           "risk_ok": "risk level", "no_tool": "answer given without asking the tools",
           "risk_unbacked": "risk level \"{v}\" that no card or source gives",
           "off_topic": "the answer does not address {v}", "rfc": "RFC {v}",
           "unsourced": "{v}: the answer uses none of the official sources' facts",
           "cve_as_service": "{v} taken for a service or a machine (it is a vulnerability)",
           "constraint": "constraint broken: {v}"},
}


def label(item, lang="en"):
    kind, v = item
    return LABEL.get(lang, LABEL["en"])[kind].format(v=v)


@dataclass
class Report:
    verified: list = field(default_factory=list)  # (kind, value)
    soft: list = field(default_factory=list)
    hard: list = field(default_factory=list)
    grounded: bool = False
    constraints: list = field(default_factory=list)  # [(kind, message)] broken (vint/constraints.py)
    web: list = field(default_factory=list)  # what only a web page says: not made up by the model, and proven by nothing

    @property
    def score(self):
        return len(self.verified) + (1 if self.grounded else 0) - 0.5 * len(self.soft) - 3 * len(self.hard)

    def labels(self, which, lang="en"):
        return [label(x, lang) for x in getattr(self, which)]

    def as_dict(self, lang="en"):
        return {"verified": self.labels("verified", lang), "unconfirmed": self.labels("soft", lang),
                "contradictions": self.labels("hard", lang), "only_on_the_web": self.labels("web", lang), "grounded": self.grounded,
                "score": round(self.score, 2)}


_NAMES = {}


def service_names(tools):
    """(folded name, service id) for every dictionary name, alias and product worth matching."""
    key = id(tools.dict)
    if key not in _NAMES:
        out = []
        for e in tools.dict:
            for n in [e["Name"], e["NameFR"], e["ID"]] + (e["Aliases"] or []) + (e["Products"] or []):
                if not n:
                    continue
                for part in re.split(r"\s*[/(),]\s*", n):
                    f = fold(part).strip()
                    if len(f) >= 3 and f not in GENERIC and not f.isdigit():
                        out.append((f, e["ID"]))
        _NAMES[key] = sorted(set(out), key=lambda x: -len(x[0]))
    return _NAMES[key]


# A service named as the way to protect another one ("through an SSH tunnel",
# "behind a VPN") is advice, not a claim about what runs on the port.
# A CVE written into the sentence made for an exposed service ("CVE-... should
# never be reachable", "CVE-... is an authorised target"): the model took the
# identifier for a service name. Not a claim any source could back.
CVE_AS_SERVICE = re.compile(
    r"\bcve-\d{4}-\d{4,7}\s+(?:(?:ne devrait|ne doit|should|must)\s+(?:jamais\s+|never\s+|pas\s+|not\s+)?"
    r"(?:etre\s+|be\s+)?(?:joignable|expose|reachable|exposed|accessible)"
    r"|(?:est|is)\s+(?:une?|an?)\s+(?:cible|service|port|target))"
    r"|(?:scanner|scan|--allow|cible|target)\s+cve-\d{4}-\d{4,7}\b")  # a CVE taken for a machine to scan

ADVICE_MEANS = re.compile(
    r"\b(?:tunnels?\s+(?:ssh|vpn)|(?:ssh|vpn)\s+tunnels?|"
    r"(?:via|par|over|through|using|derriere|behind|a travers|avec|with|ou|or)\s+(?:un |une |a |an |le |the )?"
    r"(?:tunnel\s+)?(?:ssh|vpn|wireguard|openvpn|ipsec))\b")


SWITCH = r"\b(?:switch(?:es)?|commutateurs?|err-?disabled?|trunk|spanning[- ]tree|stp|prise murale|brassage|patch panel|poe)\b"


def switch_port(question):
    """Whether the ports a question speaks of are the sockets of a switch, not TCP or UDP ports."""
    f = fold(question)
    return bool(re.search(SWITCH, f) and re.search(r"\bports?\b", f) and not re.search(r"\b(?:tcp|udp|ecoute\w*|listen\w*|scan\w*)\b", f))


def _card_backs(tools, n, folded_text):
    """Whether tcpcat's dictionary, or else the IANA port registry, says what the
    answer says about port n: the service it gives for the port is the one the
    answer names ("BGP ... port 179"). Both are verified data, like a tool result."""
    if tools is None or not str(n).isdecimal() or not 0 < int(n) <= 65535:
        return False
    card = tools.port(int(n))
    iana = re.match(r"^(?:registre IANA|IANA registry)[^:]*:\s*([\w.+-]+)", card)  # the official port registry
    if iana:
        name = fold(iana.group(1))
        return len(name) >= 3 and bool(re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", folded_text))
    m = re.match(r"^[^|\n]+\[([\w.-]+)\]", card)
    if not m:
        return False
    sid = m.group(1)
    own = next((e for e in tools.dict if e["ID"] == sid), None)
    if own and any(re.search(rf"(?<![\w-]){re.escape(fold(x))}(?![\w-])", folded_text) for x in [sid] + (own["Aliases"] or []) if len(x) >= 3 and not x.isdigit()):
        return True  # "port 80 for HTTP": a word too general to name a service on its own says enough beside its port
    return any(s == sid and re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", folded_text)
               for name, s in service_names(tools))


def registry_errors(text, tools):
    """What the answer says of a port's assignment and the registry contradicts."""
    out = []
    for n, proto, name in IANA_NAME.findall(text):
        given = {re.sub(r"[^a-z0-9]", "", fold(x)) for x in tools.etc.get((int(n), proto.lower())) or []}
        if not {re.sub(r"[^a-z0-9]", "", fold(x)) for x in name.split(",")} <= given:
            out.append(("iana", name))
    for n, proto in NOBODY.findall(text):
        if tools.etc.get((int(n), proto.lower())) or any(
                int(n) in (e["UDP" if proto.lower() == "udp" else "Ports"] or []) for e in tools.dict):
            out.append(("assigned", f"{n}/{proto.lower()}"))
    return out


PAIRS = (re.compile(r"(?<![\d./:])(\d{2,4})(?:\s*/\s*(?:tcp|udp))?\s+(?:pour|for)\s+(?:le |la |les |l'|the )?([A-Za-z][\w-]{2,})"),
         re.compile(r"\b([A-Za-z][\w-]{2,})\*{0,2}\s*\((?:TCP |UDP )?ports?\s+(?:TCP |UDP )?(\d{2,4})(?:\s*/\s*(?:tcp|udp))?\)", re.I))


def wrong_pairs(text, tools):
    """A reserved port given to a service that neither the dictionary nor IANA gives it: "135 for SSH", "SMTP (port 143)".
    Below 1024 only: above, anyone may move a service. Sentences that speak of ports, plain statements."""
    out = []
    for sent in re.split(r"(?<=[.!?])\s+|\n", text):
        if not re.search(r"\bports?\b|\b(?:tcp|udp)\b", sent, re.I) or re.search(r"\b(?:pas|not|jamais|never|redirig\w*|redirect\w*|forward\w*|au lieu|instead|non standard|personnalis\w*|custom)\b", fold(sent)):
            continue
        for k, pat in enumerate(PAIRS):
            for m in pat.finditer(sent):
                n, name = (m.group(1), m.group(2)) if k == 0 else (m.group(2), m.group(1))
                key = re.sub(r"[^a-z0-9]", "", fold(name))
                entries = tools.by_key.get(key) or []
                known = {p for e in entries for p in (e["Ports"] or []) + (e["UDP"] or [])}
                own = {key} | {re.sub(r"[^a-z0-9]", "", fold(x)) for e in entries for x in [e["ID"]] + (e["Aliases"] or [])}
                near = [x for pr in ("tcp", "udp") for x in tools.etc.get((int(n), pr)) or []] + [
                    x for e in tools.dict if int(n) in (e["Ports"] or []) + (e["UDP"] or []) for x in [e["ID"], e["Name"]] + (e["Aliases"] or [])]
                near = {re.sub(r"[^a-z0-9]", "", fold(x)) for x in near}  # its encrypted form counts: 853 for DNS, 465 for SMTP
                if known and int(n) < 1024 and int(n) not in known and not any(x.startswith(o) or o.startswith(x) for x in near if len(x) > 2 for o in own if len(o) > 2):
                    out.append(("pair", f"{n} – {name}"))
    return list(dict.fromkeys(out))


def answer_text(segs):
    return " ".join(s["text"] for s in segs if "text" in s).strip()


def rfc_titled(n, text):
    """Whether the answer gives this RFC its own title, as the local copy has it: RFC 3021, "Using 31-Bit Prefixes on
    IPv4 Point-to-Point Links"."""
    from vint import rag
    c = rag.connect()
    row = c and c.execute("SELECT p.title FROM meta m JOIN p ON p.rowid = m.id WHERE m.rfc = ? ORDER BY m.id LIMIT 1", (int(n),)).fetchone()

    def flat(t):
        return re.sub(r"[^a-z0-9]+", " ", fold(t)).strip()
    title = flat(re.sub(r"(?i)^\s*rfc\s*\d+\W*", "", row[0])) if row else ""
    return len(title.split()) >= 3 and title in flat(text)


def rfc_fits(n, text, rfcs=None):
    """Whether the RFC cited as "X (RFC n)" is about X, read in the local copy of the RFCs: True, False, or
    None when it cannot be told (no local index, or no name in capitals next to the citation). "UDP (RFC 768)"
    fits: RFC 768 is "User Datagram Protocol". "Un VPN (RFC 4213)" does not: RFC 4213 is about IPv6 transition."""
    from vint import rag
    c = rag.connect()
    if c is None:
        return None
    names = set()
    for m in re.finditer(rf"(?i)\brfc\s*0*{n}\b", text):
        sent = re.split(r"(?<=[.!?\n])\s+", text[:m.start()])[-1] + text[m.start():m.end() + 2]
        near = sent[-120:]
        names |= {x for x in re.findall(r"(?<![\w-])([A-Z][A-Za-z0-9]*[A-Z][A-Za-z0-9-]*)(?![\w-])", near) if fold(x) != "rfc"}
    if not names:
        return None
    row = c.execute("SELECT p.title, substr(p.body, 1, 1500) FROM meta m JOIN p ON p.rowid = m.id WHERE m.rfc = ? ORDER BY m.id LIMIT 1", (int(n),)).fetchone()
    if row is None:
        return False if c.execute("SELECT count(*) FROM meta WHERE rfc IS NOT NULL").fetchone()[0] > 1000 else None  # no such RFC
    title, body = row
    for x in names | {re.sub(r"(?i)v\d+$", "", x) for x in names if re.search(r"(?i)[a-z]v\d+$", x)}:  # IPv4 is also IP
        if rag.mentions(title + " " + body, x) or rag._initials(title) == x.upper():
            return True
        if rfcs is not None and int(n) in [m for m, _, _ in rag.define_rfcs(x, rfcs, k=15)]:
            return True  # the official index says this RFC defines it
        # "IPv4 (RFC 791)": RFC 791 never says "IPv4", but the reference article on IPv4 cites RFC 791
        for d in [x] + rag.aliases(x, k=2):
            if any(re.search(rf"(?i)\brfc\s*0*{n}\b", p.text) for p in rag.document(d, limit=80) if p.source != "rfc"):
                return True
    return False


UNKNOWN_NAME = re.compile(r"is not in tcpcat's dictionary|n'est pas dans le dictionnaire de tcpcat")


RANGE = re.compile(r"(?<!\d)\d{1,5}\s?[-–]\s?\d{1,5}(?!\d)")


def own_results(segs, given="", shown=""):
    """What Vint's own tools say, without the web pages, in one text."""
    return " ".join(own_cards(segs, given, shown))


def own_cards(segs, given="", shown=""):
    """What each of Vint's own tools says, without the web pages. A tool asked about a value a page supplied repeats it in its
    answer ("no known service on 61234/tcp"): that is no proof of it, and it is taken out. `given`: what the user wrote and
    the sources hold: a value found there is not the page's. `shown`: the pages read before the answer."""
    out, call = [], ""
    for s in segs:
        call = str(s["call"]) if "call" in s else call  # a call and its result: two segments, or one
        if "result" in s and s.get("web"):
            shown += " " + s["result"]
        elif "result" in s:
            text, asked = s["result"], call.partition("(")[2] if shown else ""
            for n in set(re.findall(r"\d+", asked)):  # however the page writes it: "Port No.61234"
                if n in re.findall(r"\d+", shown) and n not in re.findall(r"\d+", RANGE.sub(" ", f"{given} {' '.join(out)}")):
                    text = re.sub(rf"(?<!\d){n}(?!\d)", " ", text)
            if asked:
                text = "\n".join(x for x in text.split("\n") if not UNKNOWN_NAME.search(x))
            if shown and any(x in fold(text) for x in NO_SERVICE) and not set(re.findall(r"\d+", asked)) & set(re.findall(r"\d+", given)):
                text = "\n".join(x for x in text.split("\n") if not any(y in fold(x) for y in NO_SERVICE))  # it knows nothing of a port the page named
            out.append(text)
    return out


def check(question, segs, tools, sources_text="", strict_versions=False, extra_text=None, web_text=""):
    """The Report of one answer (its segments, as vint.cli.answer returns them). `web_text`: the pages given to the model
    with the question; those it read itself are in the segments."""
    text = extra_text if extra_text is not None else answer_text(segs)
    results = own_results(segs, f"{question} {sources_text or ''}", web_text)
    evidence = " ".join((question, results, sources_text or ""))
    shown = " ".join([web_text] * bool(web_text) + [s["result"] for s in segs if "result" in s and s.get("web")])  # the web pages read
    fe, ft, fs = fold(evidence), fold(text), fold(shown)
    r = Report(grounded=bool(results.strip()))

    for url in URL_RE.findall(text):
        url = url.rstrip(".,;")
        if OWN_PAGE.match(url):
            continue  # "open http://localhost:3000": the user's own machine, no source to look for
        (r.verified if url in evidence else r.web if url in shown else r.hard).append(("link", url))
    for cve in sorted({c.upper() for c in CVE_RE.findall(text)}):
        (r.verified if cve in evidence.upper() else r.web if cve in shown.upper() else r.hard).append(("cve", cve))
    for m in PORT_IN_TEXT.finditer(re.sub(r"`[^`]*`", " ", text)):
        n = m.group(1) or m.group(2)
        item = ("port", n)
        if item in r.verified or item in r.hard or item in r.web:
            continue
        if int(n) <= 64 and switch_port(question) and "/" not in m.group():
            continue  # a socket of the switch
        backed = re.search(rf"(?<!\d){n}(?!\d)", evidence) or _card_backs(tools, n, ft)
        if backed and shown and re.search(rf"(?<!\d){n}(?!\d)", shown) and not re.search(rf"(?<!\d){n}(?!\d)", RANGE.sub(" ", evidence)) and not _card_backs(tools, n, ft):
            backed = None  # only the end of a range ("dynamic, 49152-65535"): the web says it of this service, the tool does not
        (r.verified if backed else r.web if re.search(rf"(?<!\d){n}(?!\d)", shown) else r.hard).append(item)
    if shown:  # whatever it is the number of ("TCP 61234", "Port no. 61234"): only a page gives it
        known = set(re.findall(r"\d+", RANGE.sub(" ", evidence))) | {n for x in (r.verified, r.hard, r.web) for _, n in x}
        ends = set(re.findall(r"\d+", " ".join(RANGE.findall(text))))
        r.web += [("number", n) for n in dict.fromkeys(re.findall(r"\d{2,}", re.sub(r"\[\d+(?:\s*,\s*\d+)*\]|" + URL_RE.pattern, " ", text))) if n not in known and n not in ends and re.search(rf"(?<!\d){n}(?!\d)", shown)]
    if tools is not None:
        r.hard += registry_errors(text, tools) + wrong_pairs(text, tools)
    # what the answer states, recomputed: port numbers and ranges, addresses, prefixes, host counts, masks, MSS,
    # equalities (vint/constraints.py); independent of the tries, the sources and the model
    from vint import constraints
    lang = getattr(tools, "lang", None) or ("fr" if re.search(r"[éèàùç]|\b(?:le|la|les|est|une?)\b", text) else "en")
    r.constraints = constraints.check(text, lang)
    r.hard += [("constraint", msg) for _, msg in r.constraints]
    plain = URL_RE.sub(" ", text)
    for v in sorted(set(VERSION_IN_TEXT.findall(plain))):
        if IPLIKE.match(v) or re.search(rf"(?<![\d.]){re.escape(v)}(?![\d])", evidence):
            continue
        (r.web if re.search(rf"(?<![\d.]){re.escape(v)}(?![\d])", shown) else r.hard if strict_versions else r.soft).append(("version", v))

    unknown_port = any(x in fe for x in NO_SERVICE) and not re.search(r"\[[\w.-]+\]", results)
    named = set()
    claims = ADVICE_MEANS.sub(" ", ft)
    for name, sid in service_names(tools):
        if sid in named or not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", claims):
            continue
        named.add(sid)
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", fe) or f"[{sid}]" in results:
            r.verified.append(("service", name))
        elif re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", fs):
            r.web.append(("service", name))
        elif unknown_port:
            r.hard.append(("service_unknown", name))
        else:
            r.soft.append(("service", name))

    for m in CVE_AS_SERVICE.finditer(ft):
        item = ("cve_as_service", re.search(r"cve-\d{4}-\d{4,7}", m.group(0)).group(0).upper())
        if item not in r.hard:
            r.hard.append(item)

    card_risk = [LEVEL.get(fold(x)) for x in CARD_RISK.findall(fold(results))]
    said = [LEVEL.get(next(g for g in m if g)) for m in TEXT_RISK.findall(ft)]
    if card_risk and said and card_risk[0] and said[0] and abs(card_risk[0] - said[0]) >= 1:
        r.hard.append(("risk", CARD_RISK.findall(fold(results))[0]))
    elif card_risk and said:
        r.verified.append(("risk_ok", ""))
    elif said and not card_risk:
        # a risk level comes from tcpcat's card of the service; with none, it must be in the question or a
        # source ("risque élevé" for NTP, which the dictionary does not know, is made up)
        for m in TEXT_RISK.findall(ft):
            word = next(g for g in m if g)
            if not any(re.search(rf"\b{w}\b", fe) for w, n in LEVEL.items() if n == LEVEL[word]):
                (r.web if any(re.search(rf"\b{w}\b", fs) for w, n in LEVEL.items() if n == LEVEL[word]) else r.hard).append(("risk_unbacked", word))
                break
    expo = [fold(x) for x in CARD_EXPO.findall(fold(results))]
    if expo:
        if expo[0] in ("prive", "private", "restreint", "restricted") and SAYS_PUBLIC_OK.search(ft):
            r.hard.append(("exposure", expo[0]))
        elif expo[0] == "public" and SAYS_NEVER.search(ft):
            r.hard.append(("exposure", "public"))
    if not r.grounded and re.search(r"\b\d{2,5}\b", question) and re.search(r"port", fold(question)):
        r.soft.append(("no_tool", ""))
    # an RFC number must come from the question, a tool or a source
    for n in sorted(set(RFC_IN_TEXT.findall(text)), key=int):
        if re.search(rf"\brfc\s*0*{n}\b", fold(evidence)):
            r.verified.append(("rfc", n))
        elif re.search(rf"\brfc\s*0*{n}\b", fs) and not rfc_titled(n, text):
            r.web.append(("rfc", n))
        elif rfc_titled(n, text):
            r.verified.append(("rfc", n))
        elif rfc_fits(n, text, getattr(tools, "rfcs", None)) is False:
            r.hard.append(("rfc", n))  # "Un VPN (RFC 4213)": that RFC is about something else, or does not exist
        else:
            (r.hard if strict_versions else r.soft).append(("rfc", n))
    # the terms the question is about (VXLAN, Multihoming, « Proxmox ») must be dealt with
    if tools is not None:
        from vint.online.privacy import distinctive
        said = fold(" ".join((text, " ".join(s["call"] for s in segs if "call" in s))))
        said_flat = re.sub(r"[-/_\s]+", " ", said)
        for term in distinctive(question, tools):
            f = fold(term)
            parts = [x for x in re.split(r"[-/_\s]+", f) if len(x) >= 4 or (len(x) >= 2 and x.isalpha() and
                                                                            term.upper() == term)]
            whole_t = re.sub(r"[-/_\s]+", " ", f)
            if re.search(rf"(?<![a-z0-9]){re.escape(whole_t)}(?![a-z0-9])", said_flat):
                continue
            if parts and any(re.search(rf"(?<![a-z0-9]){re.escape(x)}(?![a-z0-9])", said_flat) for x in parts):
                continue
            r.soft.append(("off_topic", term))
    # the precise terms of the question (a CVE, a version, a port) must be dealt with
    for term in sorted(set(CVE_RE.findall(question.upper()))):
        if term not in (text + " " + results).upper():
            r.soft.append(("off_topic", term))
        elif sources_text and term in sources_text.upper():
            # official facts about it were found: the answer has to use at least one
            said = {fold(x).replace(",", ".") for x in FACT_TOKEN.findall(ft)}
            known = {fold(x).replace(",", ".") for x in FACT_TOKEN.findall(fold(sources_text))}
            if not said & known:
                r.soft.append(("unsourced", term))
    return r
