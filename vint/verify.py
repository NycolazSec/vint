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

URL_RE = re.compile(r"https?://[^\s)>\]»\"'`]+")
RFC_IN_TEXT = re.compile(r"\bRFC\s*(\d{1,5})\b", re.I)
# What a sheet of official facts says, as it could appear in an answer: a
# score (8.1 or 8,1), a severity, exploitation, a publication date
FACT_TOKEN = re.compile(r"\b\d{1,2}[.,]\d\b|\b(?:critique|elevee|moyenne|faible|critical|high|medium|low)\b|"
                        r"exploit|\b20\d\d-\d\d-\d\d\b|touche|affect|vulnerable|corrig|fixed|patch")
PORT_IN_TEXT = re.compile(r"\b(\d{1,5})\s*/\s*(?:tcp|udp)\b|\bports?\s+(\d{1,5})\b", re.I)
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
    "fr": {"link": "lien {v}", "cve": "{v}", "port": "port {v}", "version": "version {v}", "service": "service {v}",
           "service_unknown": "service {v} (aucun service connu sur ce port)",
           "iana": "nom « {v} » (ce n'est pas celui que l'IANA attribue à ce port)",
           "assigned": "port {v} dit sans service (il en a un)",
           "risk": "niveau de risque (la fiche indique {v})", "exposure": "exposition (la fiche indique {v})",
           "risk_ok": "niveau de risque", "no_tool": "réponse donnée sans consulter les outils",
           "off_topic": "la réponse ne traite pas {v}", "rfc": "RFC {v}",
           "unsourced": "{v} : la réponse n'utilise aucun fait des sources officielles",
           "cve_as_service": "{v} traitée comme un service ou une machine (c'est une faille)"},
    "en": {"link": "link {v}", "cve": "{v}", "port": "port {v}", "version": "version {v}", "service": "service {v}",
           "service_unknown": "service {v} (no known service on this port)",
           "iana": "name \"{v}\" (not the one IANA gives this port)",
           "assigned": "port {v} said to have no service (it has one)",
           "risk": "risk level (the card says {v})", "exposure": "exposure (the card says {v})",
           "risk_ok": "risk level", "no_tool": "answer given without asking the tools",
           "off_topic": "the answer does not address {v}", "rfc": "RFC {v}",
           "unsourced": "{v}: the answer uses none of the official sources' facts",
           "cve_as_service": "{v} taken for a service or a machine (it is a vulnerability)"},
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

    @property
    def score(self):
        return len(self.verified) + (1 if self.grounded else 0) - 0.5 * len(self.soft) - 3 * len(self.hard)

    def labels(self, which, lang="en"):
        return [label(x, lang) for x in getattr(self, which)]

    def as_dict(self, lang="en"):
        return {"verified": self.labels("verified", lang), "unconfirmed": self.labels("soft", lang),
                "contradictions": self.labels("hard", lang), "grounded": self.grounded,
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


def _card_backs(tools, n, folded_text):
    """Whether tcpcat's dictionary, or else the IANA port registry, says what the
    answer says about port n: the service it gives for the port is the one the
    answer names ("BGP ... port 179"). Both are verified data, like a tool result."""
    if tools is None or not str(n).isdigit() or not 0 < int(n) <= 65535:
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


def answer_text(segs):
    return " ".join(s["text"] for s in segs if "text" in s).strip()


def check(question, segs, tools, sources_text="", strict_versions=False, extra_text=None):
    """The Report of one answer (its segments, as vint.cli.answer returns them)."""
    text = extra_text if extra_text is not None else answer_text(segs)
    results = " ".join(s["result"] for s in segs if "result" in s)
    evidence = " ".join((question, results, sources_text or ""))
    fe, ft = fold(evidence), fold(text)
    r = Report(grounded=bool(results.strip()))

    for url in URL_RE.findall(text):
        url = url.rstrip(".,;")
        (r.verified if url in evidence else r.hard).append(("link", url))
    for cve in sorted({c.upper() for c in CVE_RE.findall(text)}):
        (r.verified if cve in evidence.upper() else r.hard).append(("cve", cve))
    for m in PORT_IN_TEXT.finditer(re.sub(r"`[^`]*`", " ", text)):
        n = m.group(1) or m.group(2)
        item = ("port", n)
        if item in r.verified or item in r.hard:
            continue
        backed = re.search(rf"(?<!\d){n}(?!\d)", evidence) or _card_backs(tools, n, ft)
        (r.verified if backed else r.hard).append(item)
    if tools is not None:
        r.hard += registry_errors(text, tools)
    plain = URL_RE.sub(" ", text)
    for v in sorted(set(VERSION_IN_TEXT.findall(plain))):
        if IPLIKE.match(v) or re.search(rf"(?<![\d.]){re.escape(v)}(?![\d])", evidence):
            continue
        (r.hard if strict_versions else r.soft).append(("version", v))

    unknown_port = any(x in fe for x in NO_SERVICE) and not re.search(r"\[[\w.-]+\]", results)
    named = set()
    claims = ADVICE_MEANS.sub(" ", ft)
    for name, sid in service_names(tools):
        if sid in named or not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", claims):
            continue
        named.add(sid)
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", fe) or f"[{sid}]" in results:
            r.verified.append(("service", name))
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
