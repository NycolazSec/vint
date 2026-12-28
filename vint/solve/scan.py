"""Port scan results given in a question, read and computed without the model.

A scan pasted in a question (nmap's or tcpcat's text, masscan's, a table, CSV,
JSON or nmap's XML) is data, not a subject. Each entry is read on its own, with
its port, protocol, state, service and machine kept together; what is asked of
them (how many, which ones, is this one open, a table) is computed from those
entries, and counted a second way to check it. Nothing goes online and nothing
goes to the model. What the question asks beyond the data ("que dois-je
vérifier pour sécuriser mon serveur ?") goes on to the usual pipeline, with
the open services' names only (no address, no version).

    read(text)                       -> Scan: the entries, and what could not be read
    answer(question, history, lang)  -> Solution, or None when the question holds no
                                        scan (nor follows one) or asks nothing of it
"""
import gzip
import json
import os
import re
import xml.etree.ElementTree as ET
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field

from vint.family import fold, without_non_ports
from vint.solve import scan_time
from vint.solve.base import Solution, Statement

MAX_TEXT = 200000
STATES = ("open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered")
STATE = {  # a state as written (folded) -> nmap's
    "open": "open", "ouvert": "open", "ouverte": "open", "ouverts": "open", "ouvertes": "open",
    "listen": "open", "listening": "open",
    "closed": "closed", "ferme": "closed", "fermee": "closed", "fermes": "closed", "fermees": "closed",
    "filtered": "filtered", "filtre": "filtered", "filtree": "filtered", "filtres": "filtered", "filtrees": "filtered",
    "unfiltered": "unfiltered", "non filtre": "unfiltered",
    "open|filtered": "open|filtered", "ouvert|filtre": "open|filtered",
    "closed|filtered": "closed|filtered", "ferme|filtre": "closed|filtered",
}
STATE_WORD = r"(?:open\|filtered|closed\|filtered|open|closed|unfiltered|filtered|ouverte?s?|ferm[ée]e?s?|filtr[ée]e?s?)"
PROTOS = ("tcp", "udp", "sctp")
IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
IPV6 = r"\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\]?"
NAME = r"[A-Za-z0-9][\w.-]*"
# words that follow a port and a state in a sentence and are no service ("22/tcp open Combien...")
STOP = set("""a and alors are au aux avec but ce ces cela combien comme dans de des donc donne du en est et for how
il ils is la le les leur leurs liste ma mais me merci mes moi mon my ne no non not nous on or ou par pas please
plus pour puis quand que quel quelle quelles quels qui sa sans se ses si son sont sur ta tes the then these this
those to ton tous tout toute toutes un une vers via vos votre what when which why with you your port ports service
services est-il est-ce sont-ils analyse analyser lesquels lesquelles""".split())
# real words one letter away from a word Vint looks for: never read as its slip ("forme" is no "fermé")
WORDS = set("""forme formes former terme termes porte portes porter sort sorts part parts post posts fort forts ombre
ouvre ouvrir ouvrent ferment liste lisse liter litre filtrer filtrez filter totale totaux compter comte conte table
tables cable cables some come home lost list cost most cent sent""".split())

COLUMNS = {  # a column's name (folded) -> what it holds
    "port": ("port", "ports", "portid", "port_id", "port id", "port number", "port_number", "numero", "numero de port",
             "num", "n°", "no", "dport", "dst_port", "port/proto", "port/protocol", "port/protocole"),
    "proto": ("protocol", "protocole", "proto", "transport", "l4"),
    "state": ("state", "etat", "status", "statut", "port_state", "port state"),
    "service": ("service", "services", "service name", "service_name", "svc", "nom", "name", "application", "app"),
    "host": ("host", "hote", "ip", "adresse", "adresse ip", "address", "addr", "ip address", "ip_address", "ipv4",
             "machine", "serveur", "server", "target", "cible", "hostname", "nom d'hote"),
    "version": ("version", "produit", "product", "banner", "banniere", "details", "detail"),
    "reason": ("reason", "raison", "ttl"),
    "vulns": ("vulnerabilities", "vulns", "cves", "cve", "vulnerabilites", "findings"),
    "when": ("date", "timestamp", "horodatage", "datetime", "date/heure", "date heure", "time", "heure", "scan", "scan_id", "scan id",
             "id scan", "snapshot", "releve", "jour", "day", "run", "passage", "moment", "periode", "period", "collecte"),
    "vantage": ("vantage", "vantage point", "vantage_point", "point d'observation", "point_observation", "observe depuis", "depuis",
                "scanner", "sonde", "probe", "origine", "origin", "seen from", "seen_from"),
}
COLUMN = {fold(a): k for k, names in COLUMNS.items() for a in names}
PORT_KEY = re.compile(r"^\s*(\d{1,6})\s*(?:/\s*(tcp|udp|sctp))?\s*$", re.I)


# ------------------------------------------------------------------ what is read
@dataclass
class Entry:
    port: int
    proto: str = None  # tcp, udp, sctp; None when the data does not say
    state: str = None  # one of STATES; None when the data does not say
    service: str = None  # as given; None when the data does not say
    host: str = None
    version: str = ""
    source: str = ""  # nmap, tcpcat, masscan, grepable, text, table, csv, json, xml
    raw: str = ""
    slip: str = ""  # the state as written, when read as a slip ("opne" read as open)
    clash: list = field(default_factory=list)  # other states or services given for the same port
    bind: list = field(default_factory=list)  # ss / netstat: the addresses it listens on
    process: str = ""  # ss / netstat: the program that listens
    vulns: list = field(default_factory=list)  # [{"id": "CVE-...", "how": "test" | "version" | "given"}]
    to: int = None  # a range given as one row ("8000-8010/tcp open"): its last port
    snap: str = None  # the scan it belongs to, when the data holds several (vint/solve/scan_time.py)
    when: str = ""  # its own date or scan, from a column ("date", "scan"...) or nmap's XML
    seen_from: str = ""  # its point of observation, from a column

    def key(self):
        return (self.snap or "", self.host or "", self.port, self.proto or "")

    def label(self):
        return f"{self.port}/{self.proto}" if self.proto else str(self.port)

    def as_dict(self):
        return {"host": self.host, "port": self.port, "proto": self.proto, "state": self.state,
                "service": self.service, "version": self.version, "source": self.source,
                **({"bind": self.bind} if self.bind else {}), **({"process": self.process} if self.process else {}),
                **({"vulns": self.vulns} if self.vulns else {}),
                **({"slip": self.slip} if self.slip else {}), **({"clash": self.clash} if self.clash else {}),
                **({"snap": self.snap} if self.snap else {})}


@dataclass
class Scan:
    entries: list = field(default_factory=list)  # each port once, in the order given
    repeats: list = field(default_factory=list)  # entries given again with the same values
    unread: list = field(default_factory=list)  # (text, why): what looks like data and could not be read
    hidden: list = field(default_factory=list)  # (host, count, state): "Not shown: 995 closed tcp ports"
    sources: list = field(default_factory=list)  # the formats read
    connections: int = 0  # ss / netstat: established connections, which are no open port
    spans: list = field(default_factory=list)  # (start, end) of the data in the text
    notes: list = field(default_factory=list)  # (fr, en) how something was read
    declared: list = field(default_factory=list)  # the machines the text names, in order, even with no entry
    snapshots: list = field(default_factory=list)  # the scans of the data, oldest first, when there are several
    marks: list = field(default_factory=list)  # where a scan starts in the text (scan_time.Mark)
    vantages: list = field(default_factory=list)  # (position, point of observation said on a line of its own)
    hidden_at: list = field(default_factory=list)  # the position of each hidden line, in the order of hidden
    hidden_snap: list = field(default_factory=list)  # the scan of each hidden line
    decl_at: list = field(default_factory=list)  # (position, machine) of each machine named
    declared_in: dict = field(default_factory=dict)  # scan -> the machines named in it

    @property
    def hosts(self):
        return list(dict.fromkeys(e.host for e in self.entries if e.host))

    @property
    def conflicts(self):
        return [e for e in self.entries if e.clash]

    def __bool__(self):
        return bool(self.entries or self.unread)


def damerau(a, b, cap=3):
    """Edits from a to b, a swap of two letters counting one (capped)."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def close_to(tok, words):
    """The word of `words` that tok is, or a slip of (one letter in a short word, two in a long one)."""
    if tok in words:
        return tok
    if len(tok) < 4 or tok in STOP or tok in WORDS:
        return None
    best = None
    for w in words:
        if len(w) < 4 or w[0] != tok[0] and w[:2] != tok[1::-1]:
            continue
        d = damerau(tok, w, 2)
        if d <= (1 if len(w) <= 6 else 2) and (best is None or d < best[0]):
            best = (d, w)
    return best[1] if best else None


def state_of(word, slips=True):
    """(nmap's state, the word when it was a slip) for a state as written, or (None, "")."""
    f = re.sub(r"\s*\|\s*", "|", fold(str(word)).strip(" .,;:()[]\"'"))
    if f in STATE:
        return STATE[f], ""
    if slips and "|" not in f and f.isalpha():
        w = close_to(f, [k for k in STATE if "|" not in k and " " not in k])
        if w:
            return STATE[w], str(word).strip()
    return None, ""


def _port(x):
    """(port, protocol) from 22, "22", "22/tcp", or None when it is no port number."""
    if isinstance(x, bool) or x is None:
        return None
    if isinstance(x, float) and x.is_integer():
        x = int(x)
    m = PORT_KEY.match(str(x))
    if not m:
        return None
    return int(m.group(1)), (m.group(2) or "").lower() or None


def _service(x):
    s = str(x).strip().strip(",;.") if x is not None else ""
    return s or None


def read(text):
    """The scan results in a text: every entry with its fields, what could not be read, where the data is."""
    s = Scan()
    if not text or len(text) > MAX_TEXT:
        return s
    found = []  # (position, Entry)
    _xml(text, found, s)
    _json(text, found, s)
    _tables(text, found, s)
    _lines(text, found, s)
    found.sort(key=lambda x: x[0])
    _same_machines(found, s)
    scan_time.assign(found, s)  # several scans (Monday and Tuesday, A and B): each entry keeps its own
    first = {}
    for _, e in found:
        k = e.key()
        f = first.get(k)
        if f is None:
            first[k] = e
            s.entries.append(e)
            continue
        same_state = e.state is None or f.state is None or e.state == f.state
        same_service = not e.service or not f.service or fold(e.service) == fold(f.service)
        if same_state and same_service:
            f.state, f.service = f.state or e.state, f.service or e.service
            f.version, f.process = f.version or e.version, f.process or e.process
            f.vulns += [v for v in e.vulns if v not in f.vulns]
            if e.bind and set(e.bind) - set(f.bind):
                f.bind += [b for b in e.bind if b not in f.bind]  # 0.0.0.0:22 and [::]:22: one port, two sockets
            else:
                s.repeats.append(e)
        else:
            if not same_state and e.state not in f.clash:
                f.clash.append(e.state)
            if not same_service and same_state and e.service not in f.clash:
                f.clash.append(e.service)
    s.sources = list(dict.fromkeys(e.source for e in s.entries)) + [x for x in s.sources if x not in [e.source for e in s.entries]]
    if s.entries:
        _coverage(text, s)
    return s


def host_parts(host):
    """(name, address) of a machine as the data names it: "web-01 (192.0.2.10)" -> ("web-01", "192.0.2.10"),
    "192.0.2.10" -> (None, "192.0.2.10"), "web-01" -> ("web-01", None)."""
    if not host:
        return None, None
    h = str(host).strip()
    m = re.fullmatch(r"(.+?)\s*\(\s*([^()]+?)\s*\)", h)
    if m:
        a, b = m.group(1).strip(), m.group(2).strip().strip("[]")
        if re.fullmatch(IPV4, b) or re.fullmatch(IPV6, b):
            return a, b
        if re.fullmatch(IPV4, a) or re.fullmatch(IPV6, a.strip("[]")):
            return b, a.strip("[]")
        return h, None
    if re.fullmatch(IPV4, h) or (":" in h and re.fullmatch(IPV6, h)):
        return None, h.strip("[]")
    return h, None


def _same_machines(found, s):
    """One identity per machine: "WEB-01 (192.0.2.10)", "192.0.2.10" and "web-01" are the same one when the data
    says so (the same address, or the same name with any case). The fuller name is kept."""
    labels = [e.host for _, e in found if e.host] + list(s.declared) + [h for h, _, _ in s.hidden if h]
    by_ip, by_name = {}, {}
    for h in labels:
        n, ip = host_parts(h)
        if n and ip:
            by_ip.setdefault(ip, h)
            by_name.setdefault(fold(n), h)
    for h in labels:
        n, ip = host_parts(h)
        if n and not ip:
            by_name.setdefault(fold(n), h)

    def one(h):
        if not h:
            return h
        n, ip = host_parts(h)
        return by_ip.get(ip) if ip and ip in by_ip else by_name.get(fold(n), h) if n else h
    for _, e in found:
        e.host = one(e.host)
    s.declared = list(dict.fromkeys(one(h) for h in s.declared))
    s.decl_at = [(p, one(h)) for p, h in s.decl_at]
    s.hidden = [(one(h), n, st) for h, n, st in s.hidden]


def machines_named(scan):
    """Every machine of the data, in the order it comes: those named and those with entries."""
    return list(dict.fromkeys(list(scan.declared) + scan.hosts))


def reading(scan):
    """What was read, counted once with the text's rules (a contradictory entry is in no state): the page's card,
    the technical details and the answer's text all show these numbers."""
    c = Counter("clash" if e.clash else e.state for e in scan.entries)
    named = machines_named(scan)
    out = {"machines": len(named) or (1 if scan.entries else 0), "named": len(named), "entries": len(scan.entries),
           "open": c["open"], "closed": c["closed"], "filtered": c["filtered"], "open_filtered": c["open|filtered"],
           "other": c["unfiltered"] + c["closed|filtered"], "unknown": c[None], "clashes": c["clash"],
           "repeats": len(scan.repeats), "unread": len(scan.unread), "hidden": sum(n for _, n, _ in scan.hidden),
           "empty": [h for h in scan.declared if h not in scan.hosts], "complete": not scan.unread}
    if scan.snapshots:
        # several scans: a machine is the same from one to the next by its name (its address may change)
        ids = list(dict.fromkeys(scan_time.machine_id(h) for h in named))
        out["machines"], out["named"] = len(ids) or (1 if scan.entries else 0), len(ids)
        out["empty"] = []
        out["snapshots"] = [{**x.as_dict(), "counts": reading(scan_time.at(scan, x.id))} for x in scan.snapshots]
    return out


def view(scan):
    """The scan as the page shows it (card, filters, exports): the entries the answer used, each with its machine's
    name and address apart, and the counts of reading()."""
    entries = []
    for e in scan.entries:
        d = e.as_dict()
        d["name"], d["ip"] = host_parts(e.host)
        d["counted"] = None if e.clash else e.state
        entries.append(d)
    named = machines_named(scan)
    out = {"entries": entries, "hosts": named,
           "machines": [dict(zip(("host", "name", "ip"), (h, *host_parts(h)))) for h in named],
           "counts": reading(scan), "hidden": [list(h) for h in scan.hidden], "sources": scan.sources,
           "unread": [raw for raw, _ in scan.unread[:20]], "repeats": [e.as_dict() for e in scan.repeats[:50]],
           "connections": scan.connections}
    if scan.snapshots:
        # several scans: each one's counts, and every pair compared, so that the page shows what the answer computed
        snaps = scan.snapshots
        out["snapshots"] = out["counts"]["snapshots"]
        out["hidden_snap"] = list(scan.hidden_snap)
        out["comparisons"] = {f"{x.id}>{y.id}": scan_time.compare(scan, x.id, y.id).as_dict()
                              for i, x in enumerate(snaps) for y in snaps[i + 1:]}
        focus = getattr(scan, "focus", None)
        out["pair"] = f"{focus[0]}>{focus[1]}" if focus else f"{snaps[0].id}>{snaps[-1].id}"
    return out


LOOKS_LIKE_DATA = re.compile(r"\b\d{1,5}\s*/\s*(?:tcp|udp|sctp)\b", re.I)


def _coverage(text, s):
    """What looks like data and was not read: a port line or a machine declaration left in the text. Said, never
    guessed: the answer then says that its results cover the entries read only, and does not say it checked them."""
    pos = 0
    for line in text.splitlines(keepends=True):
        a, b = pos, pos + len(line)
        pos = b
        l = line.strip()
        if not l or _taken(s, a, b) or "?" in l or len(l) > 160:
            continue
        first = fold(re.split(r"[\s,:;]+", l, maxsplit=1)[0])
        if first in COUNT + LIST + WHICH + PRONOUN + SUMMARY or first in ("est-ce", "y", "pourquoi", "comment", "why", "how", "is", "are", "does", "do"):
            continue
        if LOOKS_LIKE_DATA.search(l) or (DECL_START.match(l) and re.search(rf"{IPV4}|{IPV6}", l)):
            s.unread.append((l[:80], "line"))


def _hide(s, pos, h):
    """Ports a scan counted without listing them ("Not shown: 995 closed tcp ports"), with their place in the text."""
    s.hidden.append(h)
    s.hidden_at.append(pos)


def _taken(s, a, b):
    return any(a < y and x < b for x, y in s.spans)


MAX_RANGE = 4096


def _add(found, s, pos, e):
    if e.port is None or not 0 < e.port <= 65535:
        s.unread.append((e.raw or str(e.port), "port"))
        return
    if e.to is not None:
        if not e.port <= e.to <= 65535 or e.to - e.port + 1 > MAX_RANGE:
            s.unread.append((e.raw or f"{e.port}-{e.to}", "range"))
            return
        for p in range(e.port, e.to + 1):
            found.append((pos, Entry(p, e.proto, e.state, e.service, e.host, e.version, e.source, e.raw, e.slip,
                                     bind=list(e.bind), process=e.process, vulns=list(e.vulns), when=e.when, seen_from=e.seen_from)))
        return
    found.append((pos, e))


RANGE_KEY = re.compile(r"^\s*(\d{1,5})\s*(?:-|–|à|to)\s*(\d{1,5})\s*(?:/\s*(tcp|udp|sctp))?\s*$", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


# ------------------------------------------------------------------ XML (nmap -oX and the like)
def _xml(text, found, s):
    m = re.search(r"<\?xml|<nmaprun\b|<host\b|<ports\b|<port\b", text, re.I)
    if not m:
        return
    a, b = m.start(), text.rfind(">") + 1
    raw = text[a:b]
    if b <= a:
        return
    s.spans.append((a, b))
    s.sources.append("xml")
    if re.search(r"<!ENTITY|<!DOCTYPE[^>]*\[", raw, re.I):
        s.unread.append(("<!ENTITY ...>", "xml_entities"))  # never expanded
        return
    body = re.sub(r"<\?[^>]*\?>|<!DOCTYPE[^>]*>|<!--.*?-->", "", raw, flags=re.S)
    try:
        root = ET.fromstring(f"<vint-data>{body}</vint-data>")
    except ET.ParseError:
        root = None
    if root is not None:
        runs, when_of = list(root.iter("nmaprun")), {}
        if len(runs) > 1:  # several runs of nmap: each is a scan of its own, dated by its start
            for run in runs:
                for h in run.iter("host"):
                    when_of[id(h)] = run.get("startstr") or run.get("start") or ""
        hosts = list(root.iter("host")) or [root]
        for h in hosts:
            name = _xml_host(h)
            for p in h.iter("port"):
                e = _xml_port(p, name)
                e.when = when_of.get(id(h), "")
                _add(found, s, a, e)
            for ex in h.iter("extraports"):
                n, st = ex.get("count"), state_of(ex.get("state") or "", False)[0]
                if n and n.isdigit() and st:
                    _hide(s, a, (name, int(n), st))
        return
    # broken XML: each <port> element on its own
    s.notes.append(("XML mal formé : lu élément par élément.", "Malformed XML: read element by element."))
    chunks = re.split(r"(?=<host\b)", body)
    for chunk in chunks:
        addr = re.search(r'<address\b[^>]*\baddr="([^"]+)"', chunk)
        hn = re.search(r'<hostname\b[^>]*\bname="([^"]+)"', chunk)
        name = (f"{hn.group(1)} ({addr.group(1)})" if hn and addr else (addr or hn).group(1)) if (addr or hn) else None
        seen = 0
        for pm in re.finditer(r"<port\b([^>]*?)(?:/>|>(.*?)</port\s*>)", chunk, re.S):
            seen += 1
            attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', pm.group(1)))
            inner = pm.group(2) or ""
            st = re.search(r'<state\b[^>]*\bstate="([^"]+)"', inner)
            sv = re.search(r'<service\b([^>]*)', inner)
            sva = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', sv.group(1))) if sv else {}
            pp = _port(attrs.get("portid") or attrs.get("number") or attrs.get("port"))
            if pp is None:
                s.unread.append((pm.group(0)[:80], "port"))
                continue
            state, slip = state_of(st.group(1) if st else attrs.get("state") or "")
            _add(found, s, a, Entry(pp[0], (attrs.get("protocol") or pp[1] or "").lower() or None, state,
                                     _service(sva.get("name") or attrs.get("service")), name,
                                     " ".join(x for x in (sva.get("product"), sva.get("version")) if x), "xml",
                                     pm.group(0)[:120], slip))
        for _ in range(len(re.findall(r"<port\b", chunk)) - seen):
            s.unread.append(("<port ...", "xml_port"))


def _xml_host(h):
    if h.tag != "host":
        return None
    addrs = h.findall("address")
    addr = next((x.get("addr") for x in addrs if x.get("addrtype") in ("ipv4", "ipv6")), None) or (
        addrs[0].get("addr") if addrs else None)
    hn = h.find("hostnames/hostname")
    name = hn.get("name") if hn is not None else None
    return f"{name} ({addr})" if name and addr else addr or name


def _xml_port(p, host):
    def child(*names):
        for n in names:
            x = p.find(n)
            if x is not None and (x.text or "").strip():
                return x.text.strip()
        return None
    pp = _port(p.get("portid") or p.get("number") or p.get("port") or p.get("id") or child("portid", "number", "port"))
    st_el = p.find("state")
    st = (st_el.get("state") if st_el is not None and st_el.get("state") else None) or p.get("state") or child("state", "status")
    sv_el = p.find("service")
    svc = (sv_el.get("name") if sv_el is not None else None) or p.get("service") or (
        sv_el.text.strip() if sv_el is not None and (sv_el.text or "").strip() else None)
    version = " ".join(x for x in ((sv_el.get("product"), sv_el.get("version")) if sv_el is not None else ()) if x)
    raw = ET.tostring(p, encoding="unicode")[:120]
    if pp is None:
        return Entry(None, raw=raw)
    state, slip = state_of(st) if st else (None, "")
    proto = (p.get("protocol") or p.get("proto") or child("protocol", "proto") or pp[1] or "").lower() or None
    return Entry(pp[0], proto, state, _service(svc), host, version, "xml", raw, slip)


# ------------------------------------------------------------------ JSON
def _json(text, found, s):
    i = 0
    while i < len(text):
        c = text[i]
        if c not in "[{" or _taken(s, i, i + 1):
            i += 1
            continue
        nxt = text[i + 1:].lstrip()[:1]
        if not ((c == "[" and nxt in ("{", "[")) or (c == "{" and nxt in ('"', "'", "}"))):
            i += 1
            continue
        j = _balanced(text, i)
        raw = text[i:j]
        if not re.search(r"""["']?(?:port|portid|port_id|numero)["']?\s*:""", raw, re.I) and not re.search(
                r"""["']\d{1,5}(?:/(?:tcp|udp|sctp))?["']\s*:""", raw, re.I):
            i = j
            continue
        s.spans.append((i, j))
        s.sources.append("json")
        before = len(found)
        obj = _loads(raw)
        if obj is not None:
            _walk(obj, None, found, s, i, 0)
        else:
            # broken JSON: each object on its own
            s.notes.append(("JSON mal formé : lu objet par objet.", "Malformed JSON: read object by object."))
            for m in re.finditer(r"\{[^{}]*\}?", raw):
                part = m.group(0)
                o = _loads(part)
                if o is None and not part.endswith("}"):
                    o = _loads(part.rstrip(", \n\t]") + "}")
                if o is None:
                    if re.search(r"port", part, re.I):
                        s.unread.append((part.strip()[:80], "json_object"))
                    continue
                _walk(o, None, found, s, i, 0)
        if len(found) == before and not any(u for u in s.unread):
            s.unread.append((raw.strip()[:80], "json"))
        i = j


def _balanced(text, i):
    """The end of the JSON value that starts at i (the text's end when it is cut)."""
    depth, quote, k = 0, None, i
    while k < len(text):
        ch = text[k]
        if quote:
            if ch == "\\":
                k += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'" and (ch == '"' or text[k - 1] in "{[,: \n\t"):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                return k + 1
        k += 1
    return len(text)


def _loads(raw):
    for t in (raw, _repair(raw)):
        try:
            return json.loads(t)
        except (ValueError, RecursionError):
            continue
    return None


def _repair(raw):
    """What people paste: single quotes, trailing commas, Python's True/None."""
    t = raw
    if "'" in t and '"' not in t:
        t = t.replace("'", '"')
    t = re.sub(r",\s*([}\]])", r"\1", t)
    t = re.sub(r"\bTrue\b", "true", re.sub(r"\bFalse\b", "false", re.sub(r"\bNone\b", "null", t)))
    t = re.sub(r"([{,]\s*)([A-Za-z_][\w-]*)\s*:", r'\1"\2":', t)  # {port: 22}
    return t


def _col(k):
    return COLUMN.get(fold(str(k)).strip().replace("-", "_")) or COLUMN.get(fold(str(k)).strip())


def _walk(x, host, found, s, pos, depth, when=""):
    if depth > 12:
        return
    if isinstance(x, list):
        for y in x:
            _walk(y, host, found, s, pos, depth + 1, when)
        return
    if not isinstance(x, dict):
        return
    cols = {}
    for k in x:
        c = _col(k)
        if c and c not in cols:
            cols[c] = k
    h = _host_value(x.get(cols["host"])) if "host" in cols else None
    if "when" in cols and not isinstance(x[cols["when"]], (list, dict)) and x[cols["when"]] not in (None, ""):
        when = str(x[cols["when"]]).strip()
    if "port" in cols and not isinstance(x[cols["port"]], (list, dict)):
        e = _entry_of({c: x[k] for c, k in cols.items()}, h or host, "json", json.dumps(x)[:120])
        e.when = e.when or when
        _add(found, s, pos, e)
        return
    if h is None and isinstance(x.get("address"), dict):
        h = _host_value(x["address"].get("addr"))
    for k, v in x.items():
        pk = _port(k) if isinstance(k, str) and re.match(r"^\s*\d{1,6}\s*(?:/\s*\w+)?\s*$", k) else None
        if pk is not None:  # {"22/tcp": {"state": "open"}} or {"22/tcp": "open"}
            fields = {_col(a): b for a, b in v.items() if _col(a)} if isinstance(v, dict) else {"state": v}
            fields["port"] = k
            e = _entry_of(fields, h or host, "json", f"{k}: {json.dumps(v)[:100]}")
            e.when = e.when or when
            _add(found, s, pos, e)
        elif isinstance(v, (list, dict)):
            sub = h or host
            if re.fullmatch(IPV4, str(k)) or (isinstance(v, list) and _col(k) is None and re.fullmatch(NAME, str(k)) and "." in str(k)):
                sub = str(k)  # {"10.0.0.5": [...]}
            _walk(v, sub, found, s, pos, depth + 1, when)


def _host_value(v):
    if isinstance(v, dict):
        v = v.get("addr") or v.get("ip") or v.get("name")
    if isinstance(v, list):
        v = next((y.get("addr") if isinstance(y, dict) else y for y in v), None)
    return str(v).strip() if v not in (None, "") else None


def _entry_of(fields, host, source, raw):
    """An Entry from the fields of one row or object (by what they hold: port, proto, state...)."""
    pp = _port(fields.get("port"))
    to = None
    if pp is None and RANGE_KEY.match(str(fields.get("port") or "")):
        m = RANGE_KEY.match(str(fields["port"]))
        pp, to = (int(m.group(1)), (m.group(3) or "").lower() or None), int(m.group(2))
    if pp is None:
        return Entry(None, raw=raw)
    proto = fields.get("proto")
    proto = str(proto).strip().lower() if proto not in (None, "") else pp[1]
    if proto and proto not in PROTOS:
        proto = proto if re.fullmatch(r"[a-z0-9]{2,6}", proto) else None
    st = fields.get("state")
    if isinstance(st, dict):
        st = st.get("state") or st.get("status")
    state, slip = state_of(st) if st not in (None, "") else (None, "")
    svc, version = fields.get("service"), fields.get("version") or ""
    if isinstance(svc, dict):
        version = version or " ".join(str(svc[k]) for k in ("product", "version") if svc.get(k))
        svc = svc.get("name") or svc.get("service")
    e = Entry(pp[0], proto, state, _service(svc), host or _host_value(fields.get("host")), str(version or "").strip(),
              source, raw, slip, to=to)
    if fields.get("when") not in (None, "") and not isinstance(fields.get("when"), (list, dict)):
        e.when = str(fields["when"]).strip()
    if fields.get("vantage") not in (None, "") and not isinstance(fields.get("vantage"), (list, dict)):
        e.seen_from = str(fields["vantage"]).strip()
    for k in ("vulns", "version"):
        for cve in CVE.findall(json.dumps(fields.get(k)) if fields.get(k) is not None else ""):
            e.vulns.append({"id": cve.upper(), "how": "given" if k == "vulns" else "version"})
    if st not in (None, "") and state is None:
        e.slip = f"?{st}"  # a state no one knows: kept, said, never counted as one
    return e


# ------------------------------------------------------------------ tables and CSV
def _split(line, sep):
    if sep == "|":
        # "open|filtered" in a cell (escaped or not) is one state, not two cells
        line = re.sub(r"(?i)\b(open|closed|ouvert|ferm[ée])\s*\\?\|\s*(filtered|filtr[ée])\b", "\\1¦\\2", line)
        cells = line.strip().strip("|").split("|")
        cells = [c.replace("¦", "|") for c in cells]
    elif sep == "ws":
        cells = re.split(r"\t+|\s{2,}", line.strip())
    elif sep == " ":
        cells = line.split()
    else:
        cells = [c.strip().strip('"') for c in line.split(sep)]
    return [c.strip() for c in cells]


def _header(line):
    """(separator, [what each column holds]) when the line names the columns of a scan, else None."""
    if re.match(r"^\s*port\s+state\b", line, re.I) and not re.search(r"[|,;\t]", line):
        return None  # nmap's "PORT STATE SERVICE": its rows are read line by line, with their machine
    for sep in ("|", "\t", ";", ",", "ws", " "):
        if sep not in ("ws", " ") and sep not in line:
            continue
        cells = _split(line, sep)
        if len(cells) < 2:
            continue
        cols = [_col(c) for c in cells]
        if sep == " " and not all(cols):
            continue
        if "port" in cols and sum(1 for c in cols if c) >= 2 and len(set(c for c in cols if c)) == sum(1 for c in cols if c):
            return sep, cols
    return None


def _typed(cells):
    """Header-less row: what each cell holds, by its value (a port, a protocol, a state, an address, a name)."""
    fields = {}
    for c in cells:
        f = fold(c).strip()
        if not f or len(c) > 48 or len(c.split()) > 4:
            return None
        if "port" not in fields and _port(c) is not None:
            fields["port"] = c
        elif "proto" not in fields and f in PROTOS:
            fields["proto"] = f
        elif "state" not in fields and state_of(c, False)[0]:
            fields["state"] = c
        elif "host" not in fields and re.fullmatch(IPV4 + r"|" + IPV6, c.strip()):
            fields["host"] = c
        elif "service" not in fields and re.fullmatch(r"[A-Za-z?][\w.+/?-]*", c.strip()):
            fields["service"] = c
        elif "version" not in fields:
            fields["version"] = c
    return fields if "port" in fields and "state" in fields else None


def _tables(text, found, s):
    pos, head, sep, kind = 0, None, None, None
    for line in text.splitlines(keepends=True):
        a, b = pos, pos + len(line)
        pos = b
        l = line.strip()
        if _taken(s, a, b) or not l:
            head = None if not l else head
            continue
        if re.fullmatch(r"[|:\-\s+=]+", l) and ("-" in l or "=" in l):
            if head:
                s.spans.append((a, b))
            continue
        h = _header(l)
        if h and not re.search(rf"\d{{1,5}}/(?:{'|'.join(PROTOS)})\b", l):
            head, sep = h[1], h[0]
            kind = "table" if sep in ("|", "ws", " ") else "csv"
            s.spans.append((a, b))
            continue
        if head:
            cells = _split(line.rstrip("\r\n") if sep == "\t" else l, sep)
            at = head.index("port")
            if (sep in ("|", "\t", ";", ",") and sep not in l) or (
                    len(cells) > at and _port(cells[at]) is None and not re.search(r"\d", l)):
                head = None
            elif len(cells) == len(head) or (sep == " " and len(cells) >= len(head)):
                if sep == " " and len(cells) > len(head):
                    cells = cells[:len(head) - 1] + [" ".join(cells[len(head) - 1:])]
                fields = {c: v for c, v in zip(head, cells) if c and v != ""}
                s.spans.append((a, b))
                _add(found, s, a, _entry_of(fields, None, kind, l))
                continue
            else:
                s.spans.append((a, b))
                s.unread.append((l[:80], "columns"))
                continue
        # a row with no header: "22,tcp,open,ssh" or "| 22 | tcp | open | ssh |"
        for sp in ("|", "\t", ";", ","):
            if sp in l and not re.search(r"[?]", l):
                cells = _split(l, sp)
                if 2 <= len(cells) <= 7:
                    fields = _typed(cells)
                    if fields:
                        s.spans.append((a, b))
                        _add(found, s, a, _entry_of(fields, None, "table" if sp == "|" else "csv", l))
                break


# ------------------------------------------------------------------ text lines (nmap, tcpcat, masscan, prose)
NOISE = re.compile(r"^(?:starting nmap|nmap scan report|host is up|port\s+state(?:\s+service)?|not shown|all \d+ scanned ports|"
                   r"nmap done|service detection performed|service info|mac address|read data files|other addresses|"
                   r"rdns record|scanned at|warning:|# nmap|\[\*\]|\[i\]|\[~\]|(?:netid\s+)?state\s+recv-q|command\s+pid\s+user\s+fd\s+type\s+device|proto\s+recv-q|"
                   r"active internet connections|connexions actives|connexions internet actives|proto\s+(?:local address|adresse locale)|"
                   r"os details|device type|running:|network distance|traceroute|hop\s+rtt)", re.I)
ROW = re.compile(rf"^\s*(?:[-*•·>]\s*)?(?:(?P<host>{IPV4}|{NAME}|\[[0-9A-Fa-f:]+\]):)?(?P<port>\d{{1,6}})(?:\s*-\s*(?P<to>\d{{1,6}}))?/(?P<proto>tcp|udp|sctp)\b"
                 rf"\s*[:\-–—]?\s+(?P<state>\S+)(?P<rest>[^\n]*)$", re.I)
BARE_ROW = re.compile(rf"^\s*(?:[-*•·>]\s*)?(?:(?P<host>{IPV4}|{NAME}):)?(?P<port>\d{{1,5}})\s+(?P<state>{STATE_WORD})(?![\w|])"
                      rf"(?:\s+(?P<svc>[A-Za-z?][\w.+/?-]*))?\s*$", re.I)
INLINE = re.compile(rf"(?<![\w/.:-])(?:(?P<host>{IPV4}):)?(?P<port>\d{{1,5}})/(?P<proto>tcp|udp|sctp)[ \t]+(?P<state>{STATE_WORD})"
                    rf"(?![\w|])(?:[ \t]+(?P<svc>[A-Za-z0-9?][\w.+/?-]*))?", re.I)
TCPCAT = re.compile(rf"^\s*\[\+\]\s+(?P<host>{IPV4}|{NAME}|\[[0-9A-Fa-f:]+\]):(?P<port>\d{{1,6}})\s+[─—–-]+\s+(?P<state>[A-Za-z|]+)", re.I)
TCPCAT_SERVICE = re.compile(rf"^\s*\[v\]\s+(?P<host>{IPV4}|{NAME}|\[[0-9A-Fa-f:]+\]):(?P<port>\d{{1,6}})\s+[─—–-]+\s+SERVICE:\s*(?P<svc>\S+)\s*(?P<rest>.*)$", re.I)
MASSCAN = re.compile(rf"Discovered (?P<state>open|closed) port (?P<port>\d{{1,6}})/(?P<proto>tcp|udp|sctp) on (?P<host>{IPV4}|{IPV6})", re.I)
GREPABLE = re.compile(r"^\s*Host:\s+(?P<host>\S+)\s*(?:\((?P<name>[^)]*)\))?\s+Ports:\s*(?P<ports>.+?)(?:\s+Ignored State:\s*(?P<ign>\S+)\s*\((?P<n>\d+)\))?\s*$", re.I)
REPORT = re.compile(rf"^\s*Nmap scan report for (?P<a>\S+)(?:\s+\((?P<b>[^)]+)\))?", re.I)
HIDDEN = re.compile(rf"(\d+)\s+({STATE_WORD})\s+(?:(tcp|udp|sctp)\s+)?ports?", re.I)
DECL_KW = r"(?:serveur|server|machine|h[oô]te|host(?:name)?|cible|target|vm|poste|[ée]quipement|device|n[oœ]ud|node|instance)"
DECL_START = re.compile(rf"^\s*(?:[-*•·>]\s*|#+\s*|\d+[.)]\s+)?[*_]{{0,2}}(?:(?:pour|sur|on|for)\s+)?(?:(?:le|la|the|mon|ma|notre|my|our)\s+|l')?{DECL_KW}\b", re.I)
ADDR = rf"(?:{IPV4}|\[?[0-9A-Fa-f]{{0,4}}(?::[0-9A-Fa-f]{{0,4}}){{2,7}}\]?)"
NOT_A_MACHINE = {"ip", "ipv4", "ipv6", "adresse", "address", "addr", "passerelle", "gateway", "gw", "masque", "mask", "netmask", "broadcast",
                 "reseau", "network", "route", "sous-reseau", "subnet", "version", "dhcp", "ntp", "dns", "resolveur", "resolver", "date", "heure",
                 "time", "scan", "source", "destination", "port", "ports", "etat", "state", "service", "protocole", "protocol", "vlan", "mac"}


def _declaration(line):
    """(name, address) when a line only names a machine: "Serveur WEB-01 : 192.168.10.10", "Machine db-01 (10.0.0.2)",
    "Host: dns01 2001:db8::53", "WEB-01 – 192.168.10.10", "Hôte : web01", "## 192.168.10.30". None otherwise."""
    l = line.strip()
    if not l or len(l) > 100 or "?" in l:
        return None
    l = re.sub(r"\*\*|__|`", "", l).strip()
    l = re.sub(r"^(?:[-*•·>]\s*|#+\s*|\d+[.)]\s+)", "", l)
    l = re.sub(r"\s*[:.]\s*$", "", l)
    m = re.match(rf"^(?:(?:pour|sur|on|for)\s+)?(?:(?:le|la|the|mon|ma|notre|my|our)\s+|l')?(?:(?P<kw>{DECL_KW})\b\s*(?:n[°o]\.?\s*|#\s*)?(?:[:=–—-]\s*)?)?(?P<rest>.*)$", l, re.I)
    kw, rest = m.group("kw"), m.group("rest").strip()
    if not rest:
        return None
    sep = r"\s*(?:[:=,@]|[-–—]+>?|→)\s*"
    name = ip = None
    for pat in (rf"^(?P<name>{NAME}){sep}[(\[]?\s*(?P<ip>{ADDR})\s*[)\]]?$",
                rf"^(?P<name>{NAME})\s+[(\[]?\s*(?P<ip>{ADDR})\s*[)\]]?$",
                rf"^(?P<name>{NAME})\s*\(\s*(?P<ip>{ADDR})\s*\)$",
                rf"^[(\[]?(?P<ip>{ADDR})[)\]]?\s*(?:[-–—:,]\s*)?\(\s*(?P<name>{NAME})\s*\)$",
                rf"^(?P<name>[A-Za-zÀ-ÿ0-9][\w.-]*(?:\s+[\w.À-ÿ'-]+){{1,3}}){sep}[(\[]?\s*(?P<ip>{ADDR})\s*[)\]]?$",
                rf"^[(\[]?(?P<ip>{ADDR})[)\]]?$",
                rf"^(?P<name>{NAME})$"):
        x = re.match(pat, rest)
        if x:
            d = x.groupdict()
            name, ip = d.get("name"), d.get("ip")
            break
    else:
        return None
    if name and re.fullmatch(IPV4, name) and not ip:
        name, ip = None, name
    if ip:
        ip = ip.strip("[]")
        if not (re.fullmatch(IPV4, ip) and all(int(x) <= 255 for x in ip.split("."))) and not (":" in ip and ip.count(":") >= 2 and re.search(r"[0-9A-Fa-f]", ip)):
            return None
    if name:
        f = fold(name)
        if f.split()[0] in NOT_A_MACHINE and not kw:
            return None  # "Passerelle : 192.168.1.1" is a setting, not a machine
        if (f in STOP or f in WORDS) and not (kw or ip):
            return None  # "A" is a machine after "Serveur" or before an address, a word otherwise
        if re.fullmatch(r"\d+", name):
            if not kw:
                return None
            name = f"{kw.capitalize()} {name}"  # "Machine 2 : 10.0.0.2"
    if not ip and not kw and not (name and "." in name and not name.endswith(".") and not re.fullmatch(r"[\d.]+", name)):
        return None  # a lone word is a machine only with a keyword ("Hôte : web01") or a full name (db.example.org)
    return name, ip


PORT_ITEM = r"\d{1,5}(?:\s*(?:-|–|à|to)\s*\d{1,5})?(?:/(?:tcp|udp))?"
PROSE = re.compile(rf"\bports?\s+(?:n°\s*)?(?:de\s+|from\s+)?(?P<list>{PORT_ITEM}(?:\s*(?:,|et|and|&|\+)\s*{PORT_ITEM})*)\s+"
                   rf"(?:(?:est|sont|is|are|was|were|apparait|apparaissent|appears?|shows?)\s+(?:(?:tous|all|comme|as)\s+)?)?(?P<state>{STATE_WORD})(?![\w|-])", re.I)
# "open ports: 22, 80, 3306": a list under its title. Not "how do I open ports: 22, 80", nor with a firewall named: that is an order
TITLED = re.compile(rf"(?:^|[.?!;:,]\s+|\b(?:my|the|these|with|found|has|mes|les|ces|avec|trouve)\s+)(?:(?P<state>open)\s+(?:tcp\s+)?ports?|ports?\s+(?:tcp\s+)?(?P<etat>ouverts?))"
                    rf"(?:\s+(?:on|of|sur|de)\s+[^\d:,;.?!]{{1,40}})?\s*:\s*(?P<list>{PORT_ITEM}(?:\s*(?:,|et|and|&|\+)\s*{PORT_ITEM})+)(?![\w/])", re.I)
ORDERS = re.compile(r"\s*(?:(?:[,;]|et|and|puis|then|but|mais|please|also|aussi)\s*)+(?:block|close|allow|open|deny|drop|reject|bloque|ferme|ouvre|autorise|interdi|refuse)\w*\b", re.I)
WALL = re.compile(r"\b(?:ufw|nft\w*|iptables|firewall\w*|pare-?feu\w*|netsh|defender|rules?|regles?)\b", re.I)
IF = re.compile(r"\b(?:si|if|when|quand|lorsque|whether|suppose|imagine)\b[^.?!]*$", re.I)


def _asked(line, m):
    """Whether a statement in prose is the question itself: "Ports 8000-8005 ouverts ?", "Le port 22 est ouvert ?"
    (not "Le port 22 est ouvert sur mon serveur, est-ce grave ?", which says it, then asks)."""
    end = re.search(r"[.!?]", line[m.end():])
    return bool(end and end.group(0) == "?" and not re.search(r"[,;:]|\b(?:est-ce|is it|c'est|que|what|why|pourquoi|comment|how)\b",
                                                                line[m.end():m.end() + end.start()], re.I))
# sockets a machine listens on: ss, netstat (Linux, BSD/macOS, Windows)
SS = re.compile(r"^\s*(?:(?P<netid>tcp6?|udp6?|sctp|raw)\s+)?(?P<state>LISTEN|UNCONN|ESTAB|TIME-WAIT|CLOSE-WAIT|SYN-SENT|SYN-RECV|"
                r"FIN-WAIT-[12]|LAST-ACK|CLOSING|CLOSED)\s+\d+\s+\d+\s+(?P<local>\S+)\s+(?P<peer>\S+)(?:\s+(?P<proc>.*))?$")
NETSTAT = re.compile(r"^\s*(?P<proto>tcp[46]{0,2}|udp[46]{0,2})\s+\d+\s+\d+\s+(?P<local>\S+)\s+(?P<peer>\S+)\s*"
                     r"(?P<state>[A-Z][A-Z_]*[12]?)?\s*(?P<pid>\d+/\S.*|-)?\s*$")
NETSTAT_WIN = re.compile(r"^\s*(?P<proto>TCP|UDP)\s+(?P<local>\S+)\s+(?P<peer>\S+)\s*(?P<state>LISTENING|LISTEN|ESTABLISHED|TIME_WAIT|"
                         r"CLOSE_WAIT|SYN_SENT|SYN_RECEIVED|FIN_WAIT_[12]|LAST_ACK|CLOSING|CLOSED|[ÉE]COUTE|ETABLI|ATTENTE_FERMETURE)?\s*(?P<pid>\d+)?\s*$")
# lsof -nP -iTCP -sTCP:LISTEN (macOS, BSD, Linux): COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [(STATE)]
LSOF = re.compile(r"^\s*(?P<cmd>\S+)\s+(?P<pid>\d+)\s+\S+\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+(?P<proto>TCP|UDP)\s+"
                  r"(?P<local>[^\s>-]\S*?)(?:->(?P<peer>\S+))?(?:\s+\((?P<state>[A-Z_]+)\))?\s*$")
LISTENING = ("LISTEN", "LISTENING", "UNCONN", "ÉCOUTE", "ECOUTE")
PROCESS = {  # the program that listens -> the service of the tcpcat dictionary
    "sshd": "ssh", "dropbear": "ssh", "systemd-resolve": "dns", "systemd-resolved": "dns", "dnsmasq": "dns", "named": "dns",
    "unbound": "dns", "cupsd": "ipp", "dhclient": "dhcp", "dhcpcd": "dhcp", "chronyd": "ntp", "ntpd": "ntp", "mysqld": "mysql",
    "mariadbd": "mysql", "postgres": "postgresql", "redis-server": "redis", "mongod": "mongodb", "master": "smtp", "exim4": "smtp",
    "exim": "smtp", "dovecot": "imap", "smbd": "smb", "nmbd": "netbios", "rpcbind": "rpcbind", "vsftpd": "ftp", "proftpd": "ftp",
    "apache2": "http", "httpd": "http", "caddy": "http", "nginx": "nginx", "memcached": "memcached", "rsyslogd": "syslog",
    "avahi-daemon": "mdns", "elasticsearch": "elasticsearch", "slapd": "ldap", "xrdp": "rdp", "vncserver": "vnc", "x11vnc": "vnc",
    "telnetd": "telnet", "in.telnetd": "telnet", "snmpd": "snmp", "squid": "squid", "haproxy": "http", "ollama": "ollama",
}


def _sock(local):
    """(address, port) of a socket as ss or netstat write it: 0.0.0.0:22, [::]:22, *:22, 127.0.0.53%lo:53, :::80, *.22."""
    x = local.strip()
    if ":" in x and not re.fullmatch(r"[\d.]+\.\d+", x):
        addr, _, port = x.rpartition(":")
    else:
        addr, _, port = x.rpartition(".")
    if not port.isdigit():
        return None
    addr = addr.strip("[]").split("%")[0]
    if addr.startswith("::ffff:") and re.fullmatch(IPV4, addr[7:]):
        addr = addr[7:]
    return addr or "*", int(port)


def _listening(found, s, pos, proto, local, peer, state, proc, source, raw):
    """One row of ss or netstat: a listening socket is an open port of this machine; a connection is no port."""
    sk = _sock(local)
    if sk is None:
        return False
    listening = state.upper() in LISTENING if state else bool(re.fullmatch(r"(?:0\.0\.0\.0|::|\*|\[::\]):?[*0]|\*\.\*|(?:0\.0\.0\.0|::):\*|:::\*", peer or "")) and proto == "udp"
    if not listening:
        s.connections += 1
        return True
    name = ""
    if proc:
        m = re.search(r'users:\(\("([^"]+)"', proc) or re.match(r"\s*\d+/([\w.@+-]+)", proc)
        name = m.group(1) if m else ""
    e = Entry(sk[1], proto, "open", name or None, None, "", source, raw.strip(), bind=[sk[0]], process=name)
    _add(found, s, pos, e)
    return True


def _lines(text, found, s):
    pos, host, last, block = 0, None, None, ""
    for line in text.splitlines(keepends=True):
        a, b = pos, pos + len(line)
        pos = b
        l = line.rstrip("\n")
        if _taken(s, a, b) or not l.strip():
            continue
        if last is not None and re.match(r"^\s*\|", l) and not l.rstrip().endswith("|"):
            # nmap's scripts under a port: what they found belongs to that port
            head = re.match(r"^\s*\|_?\s?([\w.-]+):", l)
            if head and not re.match(r"^\s*\|\s{2,}", l):
                block = ""
            if re.search(r"\bVULNERABLE\b", l) and not re.search(r"NOT VULNERABLE", l, re.I):
                block = "test"
            for cve in CVE.findall(l):
                v = {"id": cve.upper(), "how": block or "version"}
                if all(x["id"] != v["id"] for x in last.vulns):
                    last.vulns.append(v)
            s.spans.append((a, b))
            continue
        m = SS.match(l)
        if m:
            proto = (m.group("netid") or ("udp" if m.group("state") == "UNCONN" else "tcp")).rstrip("6")
            if _listening(found, s, a, proto, m.group("local"), m.group("peer"), m.group("state"), m.group("proc"), "ss", l):
                s.spans.append((a, b))
                continue
        m = NETSTAT.match(l) or NETSTAT_WIN.match(l)
        if m:
            proto = m.group("proto").lower().rstrip("46")
            if _listening(found, s, a, proto, m.group("local"), m.group("peer"), m.group("state"), m.group("pid"), "netstat", l):
                s.spans.append((a, b))
                continue
        m = LSOF.match(l)
        if m:  # a socket of lsof: listening when TCP says LISTEN, or UDP has no peer; a connection is no port
            state = m.group("state") or ("" if m.group("peer") else "UNCONN" if m.group("proto") == "UDP" else "")
            if state and _listening(found, s, a, m.group("proto").lower(), m.group("local"), m.group("peer") or "*:*", state,
                                    f'{m.group("pid")}/{m.group("cmd")}', "lsof", l):
                s.spans.append((a, b))
                continue
        m = REPORT.match(l)
        if m:
            host = f"{m.group('a')} ({m.group('b')})" if m.group("b") else m.group("a")
            s.declared.append(host)
            s.decl_at.append((a, host))
            s.spans.append((a, b))
            continue
        mk = scan_time.nmap_start(l, a)
        if mk:  # a run of nmap of its own: with another one, two scans to compare
            s.marks.append(mk)
            host, last = None, None
            s.spans.append((a, b))
            continue
        if NOISE.match(l.strip()):
            al = re.match(r"^\s*all (\d+) scanned ports on .+? are (?:in )?(open\|filtered|closed\|filtered|filtered|closed|unfiltered)\b", l, re.I)
            if al:  # "All 1000 scanned ports on X are filtered": counted, not listed
                _hide(s, a, (host, int(al.group(1)), state_of(al.group(2), False)[0]))
            if re.search(r"not shown|ignored", l, re.I):
                th = re.match(rf"^\s*\[~\]\s+(\S+)", l)
                for n, st, _ in HIDDEN.findall(l):
                    _hide(s, a, (th.group(1) if th else host, int(n), state_of(st, False)[0]))
            s.spans.append((a, b))
            continue
        m = GREPABLE.match(l)
        if m:
            h = f"{m.group('name')} ({m.group('host')})" if m.group("name") else m.group("host")
            for part in re.split(r",\s*", m.group("ports")):
                f = part.split("/")
                if len(f) >= 3:
                    state, slip = state_of(f[1])
                    svc = f[4] if len(f) > 4 else ""
                    _add(found, s, a, Entry(_port(f[0])[0] if _port(f[0]) else None, f[2].lower() or None, state,
                                             _service(svc), h, f[6].strip() if len(f) > 6 else "", "grepable", part, slip))
            if m.group("ign"):
                _hide(s, a, (h, int(m.group("n")), state_of(m.group("ign"), False)[0]))
            s.spans.append((a, b))
            continue
        m = TCPCAT.match(l)
        if m:
            state, slip = state_of(m.group("state"))
            _add(found, s, a, Entry(int(m.group("port")), None, state, None, m.group("host"), "", "tcpcat", l.strip(), slip))
            s.spans.append((a, b))
            continue
        m = TCPCAT_SERVICE.match(l)
        if m:
            k = (m.group("host"), int(m.group("port")))
            e = next((e for _, e in found if (e.host, e.port) == k), None)
            if e is not None:
                e.service = e.service or m.group("svc")
                e.version = e.version or m.group("rest").strip()
            else:
                _add(found, s, a, Entry(k[1], None, None, m.group("svc"), k[0], m.group("rest").strip(), "tcpcat", l.strip()))
            s.spans.append((a, b))
            continue
        hits = list(MASSCAN.finditer(l))
        if hits:
            for m in hits:
                _add(found, s, a + m.start(), Entry(int(m.group("port")), m.group("proto").lower(), m.group("state").lower(),
                                                     None, m.group("host"), "", "masscan", m.group(0)))
            s.spans.append((a, b))
            continue
        inline = list(INLINE.finditer(l))
        m = ROW.match(l)
        if m and len(inline) <= 1:
            state, slip = state_of(m.group("state"))
            rest = m.group("rest")
            if state is None:
                if fold(m.group("state")).strip(".,;:?!") not in STOP and not re.search(r"[?]", l):
                    s.unread.append((l.strip()[:80], "state"))
                    s.spans.append((a, b))
                continue
            words = rest.split()
            svc = words[0].strip(",;.") if words else None
            sentence = bool(re.search(r"[?]|\b(?:combien|quels?|quelles?|how|what|which|donne|liste)\b", fold(rest)))
            if svc and (fold(svc) in STOP or (sentence and svc[:1].isupper() and len(svc) > 3 and fold(svc) not in _KNOWN)):
                svc = None
            version = " ".join(words[1:]) if svc and not sentence else ""
            end = b if not sentence else a + m.start("rest") + (rest.find(words[0]) + len(words[0]) if svc else 0)
            e = Entry(int(m.group("port")), m.group("proto").lower(), state, _service(svc),
                      m.group("host") or host, version, "nmap", l.strip(), slip, to=int(m.group("to")) if m.group("to") else None)
            for cve in CVE.findall(version):
                e.vulns.append({"id": cve.upper(), "how": "version"})
            _add(found, s, a, e)
            last, block = (e if e.to is None else None), ""
            s.spans.append((a, end))
            continue
        if inline:
            for m in inline:
                svc = m.group("svc")
                if svc and fold(svc).strip(".,;:") in STOP:
                    svc = None
                state, _ = state_of(m.group("state"), False)
                end = m.end() if svc else m.end("state")
                _add(found, s, a + m.start(), Entry(int(m.group("port")), m.group("proto").lower(), state,
                                                     _service(svc.rstrip(".,;:") if svc else None), m.group("host") or host,
                                                     "", "text", m.group(0)))
                s.spans.append((a + m.start(), a + end))
            continue
        m = BARE_ROW.match(l)
        if m:
            state, _ = state_of(m.group("state"), False)
            svc = m.group("svc") if m.group("svc") and fold(m.group("svc")) not in STOP else None
            _add(found, s, a, Entry(int(m.group("port")), None, state, _service(svc), m.group("host") or host, "",
                                     "text", l.strip()))
            s.spans.append((a, b))
            continue
        prose = [m for m in PROSE.finditer(l) if not IF.search(l[:m.start()]) and not _asked(l, m)]
        prose = prose or ([] if WALL.search(l) else [m for m in TITLED.finditer(l) if not ORDERS.match(l, m.end()) and not IF.search(l[:m.start()]) and not _asked(l, m)])
        if prose:
            for m in prose:
                state, _ = state_of(m.group("state") or m.group("etat"), False)
                for p in re.findall(PORT_ITEM, m.group("list")):
                    r = RANGE_KEY.match(p)
                    pp = (int(r.group(1)), (r.group(3) or "").lower() or None) if r else _port(p)
                    _add(found, s, a + m.start(), Entry(pp[0], pp[1], state, None, host, "", "text", m.group(0),
                                                         to=int(r.group(2)) if r else None))
                s.spans.append((a + m.start(), a + m.end()))
            continue
        mk = scan_time.marker(l, a)
        if mk:  # "Lundi :", "Scan B", "Après la mise à jour :": what follows is another scan, until the next one
            s.marks.append(mk)
            host, last = None, None
            s.spans.append((a, b))
            continue
        v = scan_time.vantage_line(l)
        if v:  # "Point d'observation : Internet": kept in the text too, where the exposure is read from it
            s.vantages.append((a, v))
            continue
        d = _declaration(l)
        if d:
            name, ip = d
            host = f"{name} ({ip})" if name and ip else (name or ip)
            s.declared.append(host)  # the next entries are this machine's, until the next one is named
            s.decl_at.append((a, host))
            s.spans.append((a, b))
            continue


_KNOWN = {"ssh", "http", "https", "ftp", "smtp", "dns", "domain", "mysql", "rdp", "smb", "telnet", "imap", "pop3", "ldap",
          "snmp", "ntp", "vnc", "redis", "mongodb", "postgresql"}


# ------------------------------------------------------------------ what is asked of the data
COUNT = ("combien", "nombre", "compte", "compter", "comptes", "denombre", "quantite", "total", "count")
LIST = ("liste", "lister", "listes", "list", "affiche", "afficher", "montre", "montrer", "show", "donne", "donner",
        "detaille", "detailler", "enumere", "enumerer", "cite", "citer", "indique", "indiquer", "give", "display")
WHICH = ("quels", "quel", "quelles", "quelle", "which", "what")
PRONOUN = ("lesquels", "lesquelles", "lequel", "laquelle")
TABLE = ("tableau", "table", "tabulaire", "colonnes", "tabular", "columns")
SUMMARY = ("analyse", "analyser", "analyze", "analyse-les", "resume", "resumer", "synthese", "synthetise", "summary",
           "summarize", "summarise", "bilan", "interprete", "interpreter", "interpret")
NOUNS = {
    "port": ("port", "ports", "entree", "entrees", "ligne", "lignes", "numero", "numeros", "resultat", "resultats", "result", "results"),
    "service": ("service", "services", "application", "applications"),
    "host": ("machine", "machines", "hote", "hotes", "host", "hosts", "serveur", "serveurs", "server", "servers", "cible", "cibles", "adresse", "adresses"),
}
ASKED_STATE = {
    "open": ("ouvert", "ouverts", "ouverte", "ouvertes", "open", "opened", "accessible", "accessibles", "joignable",
             "joignables", "expose", "exposes", "exposed", "reachable", "ecoute", "listening"),
    "closed": ("ferme", "fermes", "fermee", "fermees", "closed"),
    "filtered": ("filtre", "filtres", "filtree", "filtrees", "filtered"),
}
KNOWLEDGE = re.compile(r"\b(?:faille\w*|flaws?|breach\w*|compromi\w*|intrusion\w*|securis\w*|secur(?:e|ity|ite)\w*|proteg\w*|protect\w*|risqu\w*|risk\w*|danger\w*|vuln\w*|menace\w*|"
                       r"attaq\w*|attack\w*|pirat\w*|hack\w*|conseil\w*|recommand\w*|recommend\w*|advice|should|devrais|devrait|"
                       r"dois[- ]je|faut[- ]il|que faire|what to do|how (?:do|can|to|should)|comment|pourquoi|why|expliqu\w*|"
                       r"explain\w*|c'est quoi|qu'est|grave|normal\w*|inquiet\w*|worr\w*|harden\w*|durci\w*|corrig\w*|fix\w*|"
                       r"bonnes? pratiques?|best practices?|ferme[rz]\b|close (?:it|them|those)|desactiv\w*|disable\w*|"
                       r"mettre a jour|update|patch\w*|que signifie|what does|meaning|signifi\w*|veut dire)")
ADVICE = re.compile(r"\b(?:faille\w*|flaws?|breach\w*|compromi\w*|intrusion\w*|securis\w*|secur(?:e|ity|ite)\w*|proteg\w*|protect\w*|risqu\w*|risk\w*|danger\w*|vuln\w*|menace\w*|"
                    r"attaq\w*|attack\w*|pirat\w*|hack\w*|conseil\w*|recommand\w*|recommend\w*|advice|should|devrais|devrait|"
                    r"dois[- ]je|faut[- ]il|que faire|what to do|harden\w*|durci\w*|corrig\w*|fix\w*|bonnes? pratiques?|best practices?|"
                    r"ferme[rz]\b|desactiv\w*|disable\w*|grave|normal\w*|inquiet\w*|worr\w*|probleme\w*|problem\w*|expos\w*|"
                    r"interpret\w*|que penses|what do you think|verifi\w*|check\w*|analys\w*)")
DUPES = re.compile(r"\b(?:doublons?|en double|dupliqu\w*|duplicates?|duplicated|deux fois la meme|repeated entr\w*|entrees? repetees?)\b")
BIND = re.compile(r"\b(?:interfaces?|adresses? d'ecoute|sur quelles? adresses?|listen(?:s|ing)? (?:on|address\w*)|bind|bound|boucle locale|loopback|"
                  r"localhost|en local seulement|toutes les interfaces|all interfaces|accessibles? (?:depuis|from) (?:l'exterieur|le reseau|outside|the network))\b")
YES_NO = re.compile(r"^(?:et\s+)?(?:est[- ]ce qu|y a[- ]t[- ]il|y'?a[- ]t[- ]il|il y a|is\b|are\b|does\b|do\b|has\b|have\b|was\b|were\b)|"
                    r"\b\w+-(?:t-)?(?:il|elle|ils|elles)\b")
SERVICE_ALIASES = {
    "rdp": ("ms-wbt-server", "rdp", "ms-term-serv"), "smb": ("microsoft-ds", "smb", "netbios-ssn"), "dns": ("domain", "dns"),
    "postgres": ("postgresql", "postgres"), "web": ("http", "https", "http-proxy", "http-alt", "ssl/http", "https-alt"),
    "https": ("https", "ssl/http", "https-alt"), "mssql": ("ms-sql-s", "mssql"), "mail": ("smtp", "submission", "smtps", "imap", "imaps", "pop3", "pop3s"),
}
COMMON_SERVICES = ("ssh", "telnet", "ftp", "smtp", "dns", "domain", "http", "https", "mysql", "postgresql", "postgres", "rdp",
                   "smb", "vnc", "redis", "mongodb", "ldap", "snmp", "imap", "pop3", "ntp", "sip", "mqtt", "elasticsearch",
                   "memcached", "rsync", "nfs", "kerberos", "mssql", "oracle", "docker", "kubernetes", "openvpn", "wireguard")


@dataclass
class Ask:
    op: str  # count, list, check, summary, dupes (duplicates), bind (the addresses a port listens on)
    what: str = "port"  # port, service, host
    states: tuple = ()
    protos: tuple = ()
    ports: tuple = ()
    services: tuple = ()
    hosts: tuple = ()
    table: bool = False
    text: str = ""
    short: bool = False  # "Lesquels ?", "Et en UDP ?": about what the sentence before was about
    span: tuple = ()  # (lowest, highest) port asked: "entre 1 et 1024", "< 1024", "ports système"
    query: object = None  # an analytic question (vint/solve/scan_query.py): its Query, or a Limit


N = r"(\d{1,5})"
SPANS = [  # (pattern on the folded question, how its numbers give (lowest, highest))
    (rf"\bentre\s+(?:les\s+ports?\s+)?(?:le\s+)?{N}\s+et\s+(?:le\s+)?{N}", lambda a, b: (a, b)),
    (rf"\bbetween\s+(?:ports?\s+)?{N}\s+and\s+{N}", lambda a, b: (a, b)),
    (rf"\b(?:de|du|from)\s+(?:port\s+)?{N}\s+(?:a|au|to|jusqu'a|jusqu'au|jusqu a|through)\s+(?:port\s+)?{N}\b", lambda a, b: (a, b)),
    (rf"\bports?\s+{N}\s*(?:-|a|to|\.\.)\s*{N}\b", lambda a, b: (a, b)),
    (rf"(?<![\w.:/-]){N}-{N}(?![\w.:/]|-)", lambda a, b: (a, b)),
    (rf"(?:<=|=<|≤|\binferieurs?\s+ou\s+egaux?\s+a|\bjusqu'a|\bup to|\bat most)\s*(?:le\s+)?(?:port\s+)?{N}", lambda a: (0, a)),
    (rf"(?:<|\binferieurs?\s+a|\ben[- ]dessous\s+de|\bsous\s+(?:le\s+port\s+)?(?=\d)|\bbelow|\bunder|\bless than|\blower than|\bplus petits?\s+que|\bavant)\s*(?:le\s+)?(?:port\s+)?{N}", lambda a: (0, a - 1)),
    (rf"(?:>=|=>|≥|\bsuperieurs?\s+ou\s+egaux?\s+a|\ba partir d[eu]|\bfrom port|\bat least)\s*(?:le\s+)?(?:port\s+)?{N}", lambda a: (a, 65535)),
    (rf"(?:>|\bsuperieurs?\s+a|\bau[- ]dessus\s+de|\bau[- ]dela\s+de|\babove|\bover|\bgreater than|\bhigher than|\bplus grands?\s+que|\bapres)\s*(?:le\s+)?(?:port\s+)?{N}", lambda a: (a + 1, 65535)),
]
NAMED_SPANS = [
    (r"\bports?\s+(?:systemes?|bien[- ]connus|reserves|privilegies)\b|\b(?:well[- ]known|system|privileged)\s+ports?\b", (0, 1023)),
    (r"\bports?\s+(?:enregistres|utilisateurs?)\b|\b(?:registered|user)\s+ports?\b", (1024, 49151)),
    (r"\bports?\s+(?:dynamiques|ephemeres)\b|\b(?:dynamic|ephemeral)\s+ports?\b", (49152, 65535)),
]


def span_of(f):
    """((lowest, highest), the text without the numbers it took) for the port span a folded sentence asks, or ((), text)."""
    for rx, (lo, hi) in NAMED_SPANS:
        m = re.search(rf"(?:{rx})(?:\s*\(\s*\d{{1,5}}\s*-\s*\d{{1,5}}\s*\))?", f)
        if m:
            return (lo, hi), f[:m.start()] + " " + f[m.end():]  # "ports système (0-1023)": the span said twice
    for rx, make in SPANS:
        m = re.search(rx, f)
        if m:
            nums = [int(x) for x in m.groups()]
            if any(n > 65535 for n in nums):
                continue
            lo, hi = make(*nums)
            if lo > hi:
                lo, hi = hi, lo
            return (max(0, lo), min(65535, hi)), f[:m.start()] + " " + f[m.end():]
    return (), f


def _tokens(f):
    return re.findall(r"[a-z0-9][a-z0-9'|-]*", f)


def _has(tokens, words):
    return next((t for t in tokens if close_to(t, words)), None)


def outside(text, scan):
    """The question without its data."""
    out, last = [], 0
    for a, b in sorted(scan.spans):
        if a > last:
            out.append(text[last:a])
        out.append("\n")
        last = max(last, b)
    out.append(text[last:])
    return "".join(out)


def sentences(text):
    text = re.sub(r"(?<![.?!:;\n])[ \t]*\n(?![ \t]*\n)", " ", text)  # a line break inside a sentence
    parts = re.split(r"(?<=[.?!;])\s+|\n+|,?\s+(?=(?:et|and|puis|then)\s+(?:pourquoi|comment|lesquels|lesquelles|quels?|quelles?|combien|why|how|which|what)\b)",
                     text)
    return [p.strip(" \t-•*") for p in parts if p and re.search(r"[A-Za-zÀ-ÿ0-9]", p)]


def _service_names(scan):
    names = {fold(e.service) for e in scan.entries if e.service}
    return names | set(COMMON_SERVICES) | set(SERVICE_ALIASES)


def ask_of(sentence, scan):
    """What a sentence asks of the data: an Ask, "knowledge", or None (it asks nothing: "Voici mon scan :")."""
    f = fold(sentence)
    toks = _tokens(f)
    if not toks:
        return None
    if sentence.strip().endswith(":") and "?" not in sentence and not re.match(
            r"\s*(?:liste[rz]?|donne[rz]?[- ]moi|compte[rz]?|affiche[rz]?|montre[rz]?[- ]moi|list|give me|count|show me)\b", f):
        return None  # "Voici mon scan sur mon serveur :", "This is what the scan returned:": it introduces the data
    if KNOWLEDGE.search(f):
        return "knowledge"
    verb = toks[0] in ("filtre", "filtrer", "filtrez", "filter", "trie", "trier", "triez", "sort", "garde", "extrais", "extract", "selectionne")
    if verb:
        toks = toks[1:]  # "filtre les ports ouverts": a verb, not the state "filtered"
    states = tuple(s for s, words in ASKED_STATE.items() if _has(toks, words))
    if re.search(r"open\s*\|\s*filtered", f):
        states = ("open|filtered",)
    protos = tuple(p for p in PROTOS if re.search(rf"\b{p}\b", f))
    known = _service_names(scan)
    services = tuple(dict.fromkeys(t for t in toks if t in known and t not in ("domain",)))
    hosts = tuple(h for h in scan.hosts if any(fold(x) in f for x in re.split(r"[ ()]+", h) if len(x) >= 3))
    bare = re.sub(IPV4 + r"|" + IPV6, " ", f)
    for h in scan.hosts:
        bare = bare.replace(fold(h), " ")
        for part in host_parts(h):
            if part and len(part) >= 3:
                bare = re.sub(rf"(?<![\w.-]){re.escape(fold(part))}(?![\w-])", " ", bare)  # "WEB-01" alone, without its address
    bare = without_non_ports(bare)  # "le 23/12 à 10:30", "J-1", "srv-web-02": no port there
    span, bare = span_of(bare)
    ports = tuple(dict.fromkeys(int(n) for n, _ in re.findall(
        r"(?<![\w.:])(\d{1,5})(?:/(tcp|udp|sctp))?(?![\w.]|\s+(?:ports?|services?|machines?|hotes?|entrees?|lignes?|autres?)\b)", bare)
        if 0 < int(n) <= 65535))
    what = "port"
    for i, t in enumerate(toks):
        if (close_to(t, COUNT + WHICH + LIST + PRONOUN) or (t == "many" and i and toks[i - 1] == "how")) and i + 1 < len(toks):
            nxt = [x for x in toks[i + 1:i + 4] if x not in ("de", "d", "des", "les", "of", "the", "sont", "are")]
            for w, words in NOUNS.items():
                if nxt and close_to(nxt[0], words):
                    what = w
                    break
            break
    if what == "port" and not any(close_to(t, NOUNS["port"]) for t in toks):
        if any(close_to(t, NOUNS["service"]) for t in toks):
            what = "service"
        elif any(close_to(t, NOUNS["host"]) for t in toks) and not any(close_to(t, NOUNS["port"]) for t in toks):
            what = "host"
    table = bool(_has(toks, TABLE))
    count = bool(_has(toks, COUNT)) or bool(re.search(r"\bh\w{0,2}w\s+m\w{0,2}n\w{0,2}y\b|\bnumber of\b|\bnb\b|\bnbr\b", f))
    noun = any(close_to(t, NOUNS["port"] + NOUNS["service"] + NOUNS["host"]) for t in toks)
    listing = verb or (bool(_has(toks, LIST)) and (noun or bool(states) or table)) or bool(_has(toks, PRONOUN)) or table or bool(re.search(r"\bwhich ones\b", f))
    which = bool(_has(toks, WHICH))
    summary = bool(_has(toks, SUMMARY))
    filters = bool(states or protos or ports or services or hosts or span)
    kw = dict(what=what, states=states, protos=protos, ports=ports, services=services, hosts=hosts, table=table, text=sentence,
              short=len(toks) <= 4, span=span)
    if DUPES.search(f):
        return Ask("dupes", **kw)
    if BIND.search(f) and any(e.bind for e in scan.entries):
        return Ask("bind", **kw)
    if count:
        return Ask("count", **kw)
    if YES_NO.search(f) and (ports or services) and not which:
        return Ask("check", **kw)
    if listing or (which and (noun or states)):
        return Ask("list", **kw)
    if summary:
        return Ask("summary", **kw)
    if (ports or services) and "?" in sentence and not which:
        return Ask("check", **kw)
    if filters and ("?" in sentence or len(toks) <= 6):
        return Ask("", **kw)  # "et en UDP ?", "les fermés ?": what the previous one asked, filtered so
    return None


def asks_of(text, scan, lang="fr", ctx=None):
    """The asks of a text, sentence by sentence; ctx (vint/solve/scan_refs.Context) carries what each question
    leaves to the next ones ("cette machine", "la nouvelle moyenne")."""
    from vint.solve import scan_query
    out, know = [], []
    for s in [x for one in sentences(text) for x in (scan_query.split_counts(one) if scan.entries else [one])]:
        q = scan_query.parse(s, scan, lang, ctx) if scan.entries else None
        if q is not None:
            out.append(Ask("query", text=s, query=q))
            remember(ctx, q, scan)
            continue
        plain, refs = scan_query.rewritten(s, scan, lang, ctx) if scan.entries else (s, [])
        remember_plain(ctx, plain, scan)
        a = ask_of(plain, scan)
        if a is not None and a != "knowledge":
            a.refs = refs  # "« cette machine » : web1", said before the answer
        if a == "knowledge":
            know.append(s)
        elif a is not None:
            out.append(a)
    return out, know


# ------------------------------------------------------------------ the conversation
def remember(ctx, q, scan):
    """What a question leaves to the next ones (vint/solve/scan_refs.py): itself and the machines of its answer."""
    from vint.solve import scan_query, scan_refs
    if ctx is None or not isinstance(q, scan_query.Query):
        return
    if q.op == "change":
        ctx.real.append(q)
        return
    try:
        entries = scan_query.apply_changes(scan.entries, q.changes) if q.changes else scan.entries
        gone = {h for c in q.changes if c.to == "removed" for h in c.hosts}
        r = scan_query.compute(q, entries, [h for h in machines_named(scan) if h not in gone])
    except (ValueError, KeyError, ZeroDivisionError, TypeError, IndexError):
        r = None
    scan_refs.remember(ctx, q, r)


def remember_plain(ctx, text, scan):
    """What a question the usual reader answers leaves to the next ones: the machines it names ("Combien de ports
    a web1 ?" then "Sans cette adresse, ...")."""
    from vint.solve import scan_query
    if ctx is None or not scan.entries:
        return
    named = [h for _, _, h in scan_query.hosts_in(text, scan)]
    if named:
        ctx.named, ctx.answer = named, []


def replay(texts, scan, lang, ctx):
    """The turns after the scan read again, in order: the real changes they said are made to it ("j'ai fermé le
    port 22"), and what each question leaves to the next ones is kept in ctx. Returns the real changes."""
    from vint.solve import scan_query
    out = []
    for t in texts:
        for s in [x for one in sentences(t) for x in (scan_query.split_counts(one) if scan.entries else [one])]:
            q = scan_query.parse(s, scan, lang, ctx) if scan.entries else None
            if isinstance(q, scan_query.Query) and q.op == "change":
                scan_query.apply_real(q, scan)
                out.append(q)
            if q is None:
                remember_plain(ctx, scan_query.rewritten(s, scan, lang, ctx)[0] if scan.entries else s, scan)
            remember(ctx, q, scan)
    return out


HISTORY_TURNS = 16  # how far back a scan is looked for: a series of questions on the same data goes on


def from_history(history):
    """(the scan, the question that gave it, the asks of the turns after it), from the last user turns."""
    users = [str(t["user"]) for t in history or [] if isinstance(t, dict) and "user" in t]
    for back, q in enumerate(reversed(users[-HISTORY_TURNS:])):
        s = read(q)
        if s.entries:
            later = users[len(users) - back:] if back else []
            return s, q, later
    return None


# ------------------------------------------------------------------ the answer
WORD = {
    "fr": {"open": ("ouvert", "ouverts"), "closed": ("fermé", "fermés"), "filtered": ("filtré", "filtrés"),
           "unfiltered": ("non filtré", "non filtrés"), "open|filtered": ("ouvert ou filtré", "ouverts ou filtrés"),
           "closed|filtered": ("fermé ou filtré", "fermés ou filtrés"), None: ("d'état non indiqué", "d'état non indiqué")},
    "en": {"open": ("open", "open"), "closed": ("closed", "closed"), "filtered": ("filtered", "filtered"),
           "unfiltered": ("unfiltered", "unfiltered"), "open|filtered": ("open|filtered", "open|filtered"),
           "closed|filtered": ("closed|filtered", "closed|filtered"), None: ("with no state given", "with no state given")},
}
SOURCE = {"fr": {"ss": "sortie ss", "netstat": "sortie netstat", "nmap": "texte nmap", "tcpcat": "sortie tcpcat", "masscan": "sortie masscan", "grepable": "nmap -oG",
                 "text": "texte", "table": "tableau", "csv": "CSV", "json": "JSON", "xml": "XML"},
          "en": {"ss": "ss output", "netstat": "netstat output", "nmap": "nmap text", "tcpcat": "tcpcat output", "masscan": "masscan output", "grepable": "nmap -oG",
                 "text": "text", "table": "table", "csv": "CSV", "json": "JSON", "xml": "XML"}}


def _t(lang, fr, en):
    return fr if lang == "fr" else en


def _n(n, lang, one, many):
    return f"{n} {one if n == 1 else many}"


LISTEN = ContextVar("listening", default=False)  # ss / netstat: a socket "open" for a scan is one listening


def _state_word(st, n, lang):
    if st == "open" and LISTEN.get():
        return _t(lang, "en écoute", "listening")
    w = WORD[lang if lang in WORD else "en"].get(st) or (st, st)
    return w[0] if n == 1 else w[1]


def _runs(rows):
    """Consecutive ports alike (machine, protocol, state, service, version), given in order: [[entry, ...], ...]."""
    out = []
    for e in rows:
        last = out[-1][-1] if out else None
        if (last is not None and not e.clash and not last.clash and not e.vulns and not last.vulns and e.port == last.port + 1
                and (e.host, e.proto, e.state, e.service, e.version) == (last.host, last.proto, last.state, last.service, last.version)):
            out[-1].append(e)
        else:
            out.append([e])
    return out


def _shorts(rows, lang, host=False):
    """The entries said briefly, three or more consecutive ports alike as one span: "8000-8010/tcp (http-alt, 11 ports)"."""
    out = []
    for run in _runs(rows):
        if len(run) < 3:
            out += [_short(e, lang, host) for e in run]
            continue
        a, b = run[0], run[-1]
        svc = f"{a.service}, " if a.service else ""
        out.append(f"{a.port}-{b.port}{('/' + a.proto) if a.proto else ''} ({svc}{len(run)} ports)" + (_t(lang, " sur ", " on ") + a.host if host and a.host else ""))
    return out


def _svc_matches(e, names):
    if not e.service:
        return False
    f = fold(e.service)
    for n in names:
        if f == n or f.split("/")[-1] == n or f in SERVICE_ALIASES.get(n, ()) or f.rstrip("?") == n:
            return True
    return False


def select(scan, a, states=True):
    """The entries an ask is about, in the order given."""
    out = []
    for e in scan.entries:
        if a.protos and e.proto not in a.protos:
            continue
        if a.hosts and e.host not in a.hosts:
            continue
        if a.ports and e.port not in a.ports:
            continue
        if a.span and not a.span[0] <= e.port <= a.span[1]:
            continue
        if a.services and not _svc_matches(e, a.services):
            continue
        if states and a.states and (e.clash or e.state not in a.states):
            continue
        out.append(e)
    return out


def _short(e, lang, host=False):
    svc = f" ({e.service})" if e.service else ""
    return f"{e.label()}{svc}" + (_t(lang, " sur ", " on ") + e.host if host and e.host else "")


def _join(items, lang, limit=12):
    items = list(items)
    more = len(items) - limit
    items = items[:limit] + ([_t(lang, f"et {more} autres", f"and {more} more")] if more > 0 else [])
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + _t(lang, " et ", " and ") + items[-1]


def _table(rows, lang, hosts):
    head = ([_t(lang, "Machine", "Host")] if hosts else []) + ["Port", _t(lang, "Protocole", "Protocol"),
                                                                _t(lang, "État", "State"), "Service"]
    version = any(e.version for e in rows)
    if version:
        head.append("Version")
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for run in _runs(rows):
        e = run[0]
        span = len(run) >= 3
        state = _t(lang, "contradictoire : ", "contradictory: ") + " / ".join(str(x) for x in [e.state] + e.clash) if e.clash else (
            _state_word(e.state, 1, lang) if e.state else _t(lang, "non indiqué", "not given"))
        cells = ([e.host or "—"] if hosts else []) + [f"{e.port}-{run[-1].port}" if span else str(e.port), e.proto or _t(lang, "non indiqué", "not given"), state,
                                                     (e.service or _t(lang, "non indiqué", "not given")) + (f" ({len(run)} ports)" if span else "")]
        if version:
            cells.append(e.version or "—")
        out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(out)


def _filters(a, lang):
    bits = []
    if a.protos:
        bits.append("/".join(p.upper() for p in a.protos))
    if a.hosts:
        bits.append(_t(lang, "sur ", "on ") + _join(a.hosts, lang))
    if a.ports:
        bits.append(_t(lang, "port ", "port ") + _join(map(str, a.ports), lang))
    if a.services:
        bits.append(_join(a.services, lang))
    return (" " + " ".join(bits)) if bits else ""


def _tally(entries, lang):
    c = Counter("clash" if e.clash else e.state for e in entries)
    order = [s for s in STATES if c.get(s)] + ([None] if c.get(None) else []) + (["clash"] if c.get("clash") else [])
    return ", ".join(f"{c[s]} {_t(lang, 'contradictoire' + ('s' if c[s] > 1 else ''), 'contradictory')}" if s == "clash"
                     else f"{c[s]} {_state_word(s, c[s], lang)}" for s in order)


def _hidden_for(scan, a, lang):
    """The ports the scan counted without listing them, when the question's filters can apply to them (not a port, a span
    or a service: the scan does not say which ports they are)."""
    if a.ports or a.span or a.services:
        return []
    hid = [(h, n, st) for h, n, st in scan.hidden if (not a.states or st in a.states) and (not a.hosts or h in a.hosts)]
    return hid


def _span_text(a, lang):
    if not a.span:
        return ""
    lo, hi = a.span
    named = {(0, 1023): _t(lang, "système (0-1023)", "system (0-1023)"), (1024, 49151): _t(lang, "enregistrés (1024-49151)", "registered (1024-49151)"),
             (49152, 65535): _t(lang, "dynamiques (49152-65535)", "dynamic (49152-65535)")}
    if a.span in named:
        return " " + named[a.span]
    if lo == 0:
        return _t(lang, f" jusqu'au {hi}", f" up to {hi}")
    if hi == 65535:
        return _t(lang, f" à partir du {lo}", f" from {lo}")
    return _t(lang, f" entre {lo} et {hi}", f" between {lo} and {hi}")


def ask_record(scan, a, lang):
    """What a counting or listing question was read as, and how its answer was checked: for the details, not the text."""
    verb = {"count": ("compter", "count"), "check": ("vérifier", "check"), "summary": ("résumer", "sum up"), "dupes": ("chercher les doublons parmi", "look for duplicates among"),
            "bind": ("lire les adresses d'écoute de", "read the listening addresses of")}.get(a.op, ("lister", "list"))
    noun = {"host": ("les machines", "the hosts"), "service": ("les services", "the services")}.get(a.what, ("les ports", "the ports"))
    states = _join([_state_word(st, 2, lang) for st in a.states], lang) if a.states else ""
    if a.op == "summary":
        read_as = _t(lang, "résumer les données fournies", "sum up the data given")
    elif lang == "fr":
        read_as = f"{verb[0]} {noun[0]}{_filters(a, lang)}{' ' + states if states else ''}{_span_text(a, lang)}"
    else:
        read_as = f"{verb[1]} the{' ' + states if states else ''}{_filters(a, lang)} {noun[1].split()[-1]}{_span_text(a, lang)}"
    if len(scan.hosts) > 1 and not a.hosts and a.op != "summary":
        read_as += _t(lang, f", sur les {len(scan.hosts)} machines", f", on the {len(scan.hosts)} hosts")
    query = {"op": a.op, "what": a.what, "states": list(a.states), "protos": list(a.protos), "ports": list(a.ports),
             "services": list(a.services), "hosts": list(a.hosts), "span": list(a.span)}
    record = {"query": query, "read_as": read_as, "verified": None}
    if scan.unread:
        record["not_verified"] = _t(lang, "des lignes de données n'ont pas pu être lues : ce résultat ne porte que sur les entrées lues",
                                    "some lines of data could not be read: this result covers the entries read only")
    elif a.op == "dupes":
        record["verified"] = _t(lang, "comparé deux fois : par machine, port et protocole, puis ligne par ligne", "compared twice: by host, port and protocol, then line by line")
    elif a.op == "count":
        record["verified"] = _t(lang, "compté deux fois : par les filtres, puis par le décompte des états", "counted twice: through the filters, then by the tally of states")
    else:
        record["verified"] = _t(lang, "chaque ligne vient d'une entrée lue, sans calcul", "each line comes from an entry read, with no calculation")
    return record


def say_count(scan, a, lang):
    rows = select(scan, a)
    # computed a second way: the tally of states among the entries the other filters keep
    pool = select(scan, a, states=False)
    tally = Counter("clash" if e.clash else e.state for e in pool)
    again = sum(tally[s] for s in a.states) if a.states else len(pool)
    assert again == len(rows), "count mismatch"
    st = a.states[0] if len(a.states) == 1 else None
    hosts = len(scan.hosts) > 1
    out = []
    if a.what == "host":
        hs = list(dict.fromkeys(e.host or _t(lang, "machine non nommée", "unnamed host") for e in rows))
        cond = f" {_t(lang, 'avec au moins un port', 'with at least one port')} {_state_word(st, 1, lang)}" if st else ""
        out.append(f"**{_n(len(hs), lang, 'machine', 'machines') if lang == 'fr' else _n(len(hs), lang, 'host', 'hosts')}**{cond}"
                   + (f" : {_join(hs, lang)}." if hs else "."))
        return out, len(hs)
    if a.what == "service":
        named = [e for e in rows if e.service]
        distinct = list(dict.fromkeys(fold(e.service) for e in named))
        adj = f" {_state_word(st, len(named), lang)}" if st else ""
        head = f"**{_n(len(named), lang, 'service', 'services')}{adj}**"
        out.append(head + (f" : {_join([_short(e, lang, hosts) for e in named], lang)}." if named else "."))
        if len(distinct) != len(named):
            out.append(_t(lang, f"Soit {_n(len(distinct), lang, 'nom de service distinct', 'noms de service distincts')} ({_join(distinct, lang)}).",
                          f"That is {_n(len(distinct), lang, 'distinct service name', 'distinct service names')} ({_join(distinct, lang)})."))
        unnamed = len(rows) - len(named)
        if unnamed:
            out.append(_t(lang, f"{_n(unnamed, lang, 'port', 'ports')} sans service indiqué, non compté{'s' if unnamed > 1 else ''} ici : {_join([e.label() for e in rows if not e.service], lang)}.",
                          f"{_n(unnamed, lang, 'port', 'ports')} with no service given, not counted here: {_join([e.label() for e in rows if not e.service], lang)}."))
        return out, len(named)
    n = len(rows)
    filt, after = _filters(a, lang), _span_text(a, lang)
    if st:
        noun = f"{_n(n, lang, 'port', 'ports')}{filt} {_state_word(st, n, lang)}{after}" if lang == "fr" else f"{n} {_state_word(st, n, lang)}{filt} port{'s' if n != 1 else ''}{after}"
    else:
        noun = _n(n, lang, "port", "ports") + filt + (_t(lang, " listés", " listed") if not a.states else "") + after
    hid = _hidden_for(scan, a, lang) if a.states else []
    k = sum(x[1] for x in hid)
    if k:
        # ports the scan counted without listing them ("Not shown: 995 closed tcp ports"): part of the answer
        total, where = n + k, _join(dict.fromkeys(h for h, _, _ in hid if h), lang)
        items = f" ({_join(_shorts(rows, lang, hosts), lang)})" if n else ""
        out.append(_t(lang, f"**{_n(total, lang, 'port', 'ports')}{filt} {_state_word(st, total, lang)}{after} au total** : {n} listé{'s' if n > 1 else ''}{items} et {k} non listé{'s' if k > 1 else ''}, d'après la ligne « Not shown »{(' (' + where + ')') if where else ''}.",
                      f"**{total} {_state_word(st, total, lang)}{filt} port{'s' if total != 1 else ''} in all**: {n} listed{items} and {k} not listed, from the \"Not shown\" line{(' (' + where + ')') if where else ''}."))
        n = total
    elif n == 0:
        out.append(_t(lang, f"**Aucun port{filt} {_state_word(st, 1, lang) if st else ''}{after}**".replace(" **", "**") +
                      f" parmi les {_n(len(scan.entries), lang, 'entrée lue', 'entrées lues')} ({_tally(scan.entries, lang)}).",
                      f"**No{' ' + _state_word(st, 1, lang) if st else ''}{filt} port{after}** among the {_n(len(scan.entries), lang, 'entry', 'entries')} read ({_tally(scan.entries, lang)})."))
    elif hosts and not a.hosts and len({e.host for e in rows}) > 1:
        per = {}
        for e in rows:
            per.setdefault(e.host, []).append(e)
        out.append(_t(lang, f"**{noun}** sur {len(per)} machines :", f"**{noun}** on {len(per)} hosts:"))
        table = ["| " + _t(lang, "Machine | Adresse | Nombre | Ports", "Host | Address | Count | Ports") + " |", "|---|---|---|---|"]
        for h, es in per.items():
            name, ip = host_parts(h)
            table.append(f"| {name or ('—' if ip else _t(lang, 'non nommée', 'unnamed'))} | {ip or '—'} | {len(es)} | {', '.join(_shorts(es, lang))} |")
        out.append("\n".join(table))
        if not a.states and len(set(e.state for e in rows)) > 1:
            out.append(_t(lang, f"Par état : {_tally(rows, lang)}.", f"By state: {_tally(rows, lang)}."))
    else:
        out.append(f"**{noun}** : {_join(_shorts(rows, lang, hosts), lang)}." if lang == "fr"
                   else f"**{noun}**: {_join(_shorts(rows, lang, hosts), lang)}.")
        if not a.states and len(set(e.state for e in rows)) > 1:
            out.append(_t(lang, f"Par état : {_tally(rows, lang)}.", f"By state: {_tally(rows, lang)}."))
    unplaced = [(h, x, y) for h, x, y in scan.hidden if (not a.states or y in a.states) and (not a.hosts or h in a.hosts)] if a.span else []
    if unplaced:
        m = sum(x for _, x, _ in unplaced)
        out.append(_t(lang, f"Non comptés : {m} ports {_join(dict.fromkeys(_state_word(y, 2, lang) for _, _, y in unplaced), lang)} non listés (ligne « Not shown ») ; le scan ne dit pas lesquels, donc pas s'ils sont dans cet intervalle.",
                      f"Not counted: {m} {_join(dict.fromkeys(_state_word(y, 2, lang) for _, _, y in unplaced), lang)} ports not listed (\"Not shown\" line); the scan does not say which, so not whether they are in this span."))
    if hosts and rows and not a.hosts and not (n == len(rows) and len({e.host for e in rows}) > 1 and not k):
        per = Counter(e.host for e in rows)
        out.append(_t(lang, "Par machine : ", "By host: ") + _t(lang, " ; ", "; ").join(f"{h or '—'} : {k}" if lang == "fr" else f"{h or '—'}: {k}" for h, k in per.items()) + ".")
    distinct = len(set(e.port for e in rows))
    if hosts and distinct != len(rows) and rows and not k:
        out.append(_t(lang, f"Soit {_n(distinct, lang, 'numéro de port distinct', 'numéros de port distincts')}.",
                      f"That is {_n(distinct, lang, 'distinct port number', 'distinct port numbers')}."))
    if "open" in a.states:
        maybe = [e for e in select(scan, Ask("", states=("open|filtered",), protos=a.protos, hosts=a.hosts, ports=a.ports, services=a.services))]
        if maybe:
            one = len(maybe) == 1
            out.append(_t(lang, f"Non compté{'' if one else 's'} : {_join([e.label() for e in maybe], lang)}, « open|filtered » (le scan n'a pas pu dire s'{'il est' if one else 'ils sont'} ouvert{'' if one else 's'}).",
                          f"Not counted: {_join([e.label() for e in maybe], lang)}, \"open|filtered\" (the scan could not tell whether {'it is' if one else 'they are'} open)."))
    return out, n


def _where(e, lang):
    return f" ({e.host})" if e.host else ""


def say_dupes(scan, a, lang):
    """Duplicates, said apart from what only looks like one: the same entry given twice is a duplicate; the same port on
    two machines, or in two scans, is not; the same port on one machine with two different states is a contradiction."""
    pool = select(scan, a, states=False) if (a.ports or a.services or a.hosts or a.protos or a.span) else list(scan.entries)
    keys = {id(e) for e in pool}
    repeats = [e for e in scan.repeats if any(e.key() == p.key() for p in pool)]
    clashes = [e for e in pool if e.clash]
    shared = {}
    for e in pool:
        shared.setdefault((e.port, e.proto or "", e.snap or ""), []).append(e)
    shared = {k: v for k, v in shared.items() if len({x.host for x in v}) > 1}
    # compared a second way: two entries are the same only when machine, port, protocol and scan are equal
    seen = Counter(e.key() for e in pool)
    if any(n > 1 for n in seen.values()) or len(keys) != len(pool):
        return [_t(lang, "Je ne peux pas répondre : la comparaison des entrées ne donne pas le même résultat deux fois.",
                   "I cannot answer: comparing the entries does not give the same result twice.")]
    out = []
    if repeats:
        rows = Counter(e.key() for e in repeats)
        out.append(_t(lang, f"**{_n(len(rows), lang, 'doublon', 'doublons')}** : " + _join([f"{e.label()}{_where(e, lang)}, {_n(rows[e.key()] + 1, lang, 'fois', 'fois')}"
                                                                                       for e in {x.key(): x for x in repeats}.values()], lang)
                          + f" (même machine, même port, même protocole, mêmes valeurs ; {'compté' if len(rows) == 1 else 'chacun compté'} une seule fois).",
                          f"**{_n(len(rows), lang, 'duplicate', 'duplicates')}**: " + _join([f"{e.label()}{_where(e, lang)}, {rows[e.key()] + 1} times"
                                                                                       for e in {x.key(): x for x in repeats}.values()], lang)
                          + " (same host, port, protocol and values; counted once)."))
    else:
        out.append(_t(lang, "**Aucun doublon** dans ces données : aucune entrée n'est donnée deux fois pour la même machine, le même port et le même protocole.",
                      "**No duplicate** in this data: no entry is given twice for the same host, port and protocol."))
    if clashes:
        out.append(_t(lang, "Contradictions (même machine et même port, avec des valeurs différentes) : ", "Contradictions (same host and port, with different values): ")
                   + _join([f"{e.label()}{_where(e, lang)} : {e.state or '?'} / {', '.join(str(c) for c in e.clash)}" if lang == "fr" else
                            f"{e.label()}{_where(e, lang)}: {e.state or '?'} / {', '.join(str(c) for c in e.clash)}" for e in clashes], lang) + ".")
    if shared:
        out.append(_t(lang, "Pas des doublons : le même port sur des machines différentes est une observation par machine. ",
                      "No duplicates: the same port on different hosts is one observation per host. ")
                   + _join([f"{v[0].label()} : {_join([x.host for x in v], lang)}" if lang == "fr" else f"{v[0].label()}: {_join([x.host for x in v], lang)}"
                            for v in shared.values()], lang) + ".")
    return out


LOOPBACK = re.compile(r"^(?:127\.\d+\.\d+\.\d+|\[?::1\]?|localhost)(?:%\S+)?$")
ANY = re.compile(r"^(?:0\.0\.0\.0|\*|\[?::\]?|\[?::ffff:0\.0\.0\.0\]?)(?:%\S+)?$")


def bind_kind(b, lang):
    """What a listening address means for who can reach the port."""
    iface = re.search(r"%(\S+)$", b)
    on = _t(lang, f", interface {iface.group(1)} seulement", f", interface {iface.group(1)} only") if iface else ""
    if LOOPBACK.match(b):
        return "loopback", _t(lang, "boucle locale : joignable depuis la machine elle-même seulement", "loopback: reachable from the machine itself only") + on
    if ANY.match(b):
        v6 = ":" in b
        return "any", _t(lang, f"toutes les interfaces {'IPv6' if v6 else 'IPv4'}{on}", f"every {'IPv6' if v6 else 'IPv4'} interface{on}")
    return "one", _t(lang, f"cette adresse seulement{on}", f"this address only{on}")


def say_bind(scan, a, lang):
    """The addresses each port listens on (ss, netstat), and what each means for who can reach it."""
    pool = [e for e in (select(scan, a, states=False) if (a.ports or a.services or a.hosts or a.protos or a.span) else scan.entries) if e.bind]
    if not pool:
        return [_t(lang, "Ces données ne donnent pas d'adresse d'écoute pour ce qui est demandé (seules les sorties de ss ou netstat en donnent).",
                   "This data gives no listening address for what is asked (only ss or netstat output gives one).")]
    out = []
    kinds = Counter()
    for e in pool:
        parts = []
        for b in e.bind:
            k, said = bind_kind(b, lang)
            kinds[k] += 1
            parts.append(f"{b} ({said})")
        name = f" ({e.process or e.service})" if (e.process or e.service) else ""
        out.append(f"{e.label()}{name}{_where(e, lang)} : " + " ; ".join(parts) if lang == "fr" else f"{e.label()}{name}{_where(e, lang)}: " + "; ".join(parts))
    head = _t(lang, f"**{_n(len(pool), lang, 'port en écoute', 'ports en écoute')}** : {kinds['loopback']} sur la boucle locale seulement, "
                    f"{kinds['any']} sur toutes les interfaces, {kinds['one']} sur une adresse précise.",
              f"**{_n(len(pool), lang, 'listening port', 'listening ports')}**: {kinds['loopback']} on the loopback only, "
              f"{kinds['any']} on every interface, {kinds['one']} on one address.")
    return [head] + ["- " + x for x in out] + [_t(lang, "Un port en écoute sur toutes les interfaces peut encore être fermé par un pare-feu : ss et netstat ne le montrent pas.",
                                                  "A port listening on every interface may still be closed by a firewall: ss and netstat do not show it.")]


def say_list(scan, a, lang):
    rows = select(scan, a)
    st = a.states[0] if len(a.states) == 1 else None
    hosts = len(scan.hosts) > 1
    if a.what == "host" and not a.table:
        per = {}
        for e in rows:
            per.setdefault(e.host or _t(lang, "machine non nommée", "unnamed host"), []).append(e)
        if not per:
            return [_t(lang, "Aucune machine ne correspond.", "No host matches.")]
        return [_t(lang, "Machines", "Hosts") + (f" ({_state_word(st, 2, lang)})" if st else "") + " :" * (lang == "fr") + ":" * (lang != "fr")] + [
            f"- {h}{_t(lang, ' :', ':')} {_join([_short(e, lang) for e in es], lang)}" for h, es in per.items()]
    if not rows:
        filt = _filters(a, lang) + _span_text(a, lang)
        return [_t(lang, f"Aucun port{filt}{' ' + _state_word(st, 1, lang) if st else ''} dans les données fournies ({_tally(scan.entries, lang)}).",
                   f"No{' ' + _state_word(st, 1, lang) if st else ''}{filt} port in the data given ({_tally(scan.entries, lang)}).")]
    if a.what == "service" and not a.table:
        head = _t(lang, "Services", "Services") + (f" {_state_word(st, 2, lang)}" if st else "")
        named = [e for e in rows if e.service]
        out = [f"**{head}** ({len(named)}) : " + _join([f"{e.service} ({(e.host + ' ') if hosts and e.host else ''}{e.label()})" for e in named], lang) + "."
               if lang == "fr" else f"**{head}** ({len(named)}): " + _join([f"{e.service} ({(e.host + ' ') if hosts and e.host else ''}{e.label()})" for e in named], lang) + "."]
        if len(named) < len(rows):
            out.append(_t(lang, f"Sans service indiqué : {_join([e.label() for e in rows if not e.service], lang)}.",
                          f"With no service given: {_join([e.label() for e in rows if not e.service], lang)}."))
        return out
    if a.table or len(rows) >= 3 or hosts:
        title = _t(lang, "Ports", "Ports") + (f" {_state_word(st, 2, lang)}" if st else "") + _filters(a, lang) + _span_text(a, lang) + f" ({len(rows)})"
        return [f"**{title}** :" if lang == "fr" else f"**{title}**:", _table(rows, lang, hosts)]
    return [_t(lang, "Ports", "Ports") + (f" {_state_word(st, 2, lang)}" if st else "") + _filters(a, lang) + _span_text(a, lang) + (" : " if lang == "fr" else ": ")
            + _join([f"{e.label()}{(' (' + e.service + ')') if e.service else ''}{(' — ' + _state_word(e.state, 1, lang)) if not st and e.state else ''}" for e in rows], lang) + "."]


def say_check(scan, a, lang):
    want = a.states or ("open",)
    out = []
    targets = [("port", p) for p in a.ports] + [("service", s) for s in a.services if not a.ports]
    for kind, x in targets:
        b = Ask("", protos=a.protos, hosts=a.hosts, ports=(x,) if kind == "port" else (), services=(x,) if kind == "service" else ())
        rows = select(scan, b, states=False)
        name = (f"{x}/{a.protos[0]}" if a.protos else f"{x}") if kind == "port" else x
        if not rows:
            hid = [(h, k, st) for h, k, st in scan.hidden if not a.hosts or h in a.hosts]
            more = (_t(lang, f" Le scan signale {_join([f'{k} ports {_state_word(st, 2, lang)} non listés' for _, k, st in hid], lang)}, sans dire lesquels : les données ne permettent pas de trancher.",
                       f" The scan reports {_join([f'{k} {_state_word(st, 2, lang)} ports not listed' for _, k, st in hid], lang)}, without saying which: the data cannot settle it.")
                    if hid else _t(lang, " Absent ne veut pas dire fermé : il n'a peut-être pas été scanné.",
                                   " Absent does not mean closed: it may not have been scanned."))
            what = _t(lang, f"le port {name}", f"port {name}") if kind == "port" else _t(lang, f"aucune entrée {name}", f"no {name} entry")
            out.append(_t(lang, f"**Je ne peux pas le dire** : {what} n'apparaît pas dans les données fournies." if kind == "port"
                          else f"**Je ne peux pas le dire** : {what} dans les données fournies.",
                          f"**I cannot tell**: {what} {'does not appear' if kind == 'port' else 'appears'} in the data given.") + more)
            continue
        for e in rows:
            where = f" {_t(lang, 'sur', 'on')} {e.host}" if e.host and len(scan.hosts) > 1 else ""
            subject = (f"{e.label()}" + (f" ({e.service})" if e.service else "")) if kind == "port" else f"{e.service} ({e.label()})"
            if e.clash:
                out.append(_t(lang, f"**Je ne peux pas le dire** : {subject}{where} est donné à la fois {' et '.join(_state_word(s, 1, lang) for s in [e.state] + e.clash if s in STATES) or 'avec des valeurs différentes'}.",
                              f"**I cannot tell**: {subject}{where} is given both {' and '.join(_state_word(s, 1, lang) for s in [e.state] + e.clash if s in STATES) or 'with different values'}."))
            elif e.state is None:
                out.append(_t(lang, f"**Je ne peux pas le dire** : l'état de {subject}{where} n'est pas indiqué.",
                              f"**I cannot tell**: the state of {subject}{where} is not given."))
            else:
                yes = e.state in want
                out.append(_t(lang, f"**{'Oui' if yes else 'Non'}** : {subject}{where} est {_state_word(e.state, 1, lang)}.",
                              f"**{'Yes' if yes else 'No'}**: {subject}{where} is {_state_word(e.state, 1, lang)}."))
    return out


def say_summary(scan, a, lang):
    rows = scan.entries
    hosts = len(scan.hosts) > 1
    fmt = _join(dict.fromkeys(SOURCE[lang if lang in SOURCE else "en"].get(x, x) for x in scan.sources), lang)
    out = [_t(lang, f"**{_n(len(rows), lang, 'entrée lue', 'entrées lues')}** ({fmt})" + (f" sur {len(scan.hosts)} machines" if hosts else "") + f" : {_tally(rows, lang)}.",
              f"**{_n(len(rows), lang, 'entry', 'entries')} read** ({fmt})" + (f" on {len(scan.hosts)} hosts" if hosts else "") + f": {_tally(rows, lang)}.")]
    if rows and len(rows) <= 40:
        out.append(_table(rows, lang, hosts))
    elif rows:
        opened = [e for e in rows if e.state == "open" and not e.clash]
        out.append(_t(lang, f"Ports ouverts ({len(opened)}) :", f"Open ports ({len(opened)}):"))
        out.append(_table(opened, lang, hosts))
    for h, k, st in scan.hidden:
        out.append(_t(lang, f"Non listés : {k} ports {_state_word(st, 2, lang)}{(' (' + h + ')') if h else ''}, d'après la ligne « Not shown ».",
                      f"Not listed: {k} {_state_word(st, 2, lang)} ports{(' (' + h + ')') if h else ''}, from the \"Not shown\" line."))
    return out


_IANA = None


def iana(port, proto):
    """The registry's names for a port (IANA, shipped with Vint): external knowledge, said as such."""
    global _IANA
    if _IANA is None:
        try:
            from vint.tools import DATA
            with gzip.open(os.path.join(DATA, "iana_ports.json.gz"), "rt", encoding="utf-8") as f:
                data = json.load(f)
            _IANA = {(int(p), pr): names for pr in ("tcp", "udp") for p, names in data[pr].items()}
        except (OSError, ValueError, ImportError, KeyError):
            _IANA = {}
    return _IANA.get((port, proto)) or []


def notes(scan, shown, lang):
    """What was set aside or assumed while reading, and what comes from elsewhere than the data."""
    out = []
    for e in scan.entries:
        if e.slip and not e.slip.startswith("?"):
            out.append(Statement(_t(lang, f"« {e.slip} » ({e.label()}) lu comme « {e.state} » : faute de frappe probable, à vérifier.",
                                    f"\"{e.slip}\" ({e.label()}) read as \"{e.state}\": a likely typo, to check."), "ASSUMPTION"))
        elif e.slip:
            out.append(Statement(_t(lang, f"État inconnu « {e.slip[1:]} » pour {e.label()} : je ne le range dans aucun état.",
                                    f"Unknown state \"{e.slip[1:]}\" for {e.label()}: not counted in any state."), "UNKNOWN"))
    if scan.repeats:
        where = lambda e: (_t(lang, " sur ", " on ") + e.host) if e.host and len(scan.hosts) > 1 else ""
        out.append(Statement(_t(lang, f"Doublon{'s' if len(scan.repeats) > 1 else ''} ignoré{'s' if len(scan.repeats) > 1 else ''} : {_join([e.label() + where(e) for e in scan.repeats], lang)} (même entrée répétée sur la même machine, comptée une fois).",
                                f"Duplicate{'s' if len(scan.repeats) > 1 else ''} ignored: {_join([e.label() + where(e) for e in scan.repeats], lang)} (the same entry repeated on the same host, counted once)."), "USER_INPUT"))
    empty = [h for h in scan.declared if h not in scan.hosts]
    if empty and scan.entries:
        out.append(Statement(_t(lang, f"Aucun port lu pour {_join(empty, lang)} : {'cette machine compte' if len(empty) == 1 else 'ces machines comptent'} pour 0 port dans les calculs par machine (moyennes, médianes, parts, ensembles).",
                                f"No port read for {_join(empty, lang)}: {'it counts' if len(empty) == 1 else 'they count'} as 0 ports in the per-host results (means, medians, shares, sets)."), "UNKNOWN"))
    for e in scan.conflicts:
        vals = " / ".join(str(x) for x in [e.state, *e.clash])
        out.append(Statement(_t(lang, f"Contradiction : {e.label()}{(' sur ' + e.host) if e.host else ''} est donné deux fois avec des valeurs différentes ({vals}) ; je ne le compte dans aucun état.",
                                f"Contradiction: {e.label()}{(' on ' + e.host) if e.host else ''} is given twice with different values ({vals}); not counted in any state."), "USER_INPUT"))
    for raw, why in scan.unread[:6]:
        reason = {"port": _t(lang, "numéro de port invalide", "invalid port number"),
                  "state": _t(lang, "état illisible", "unreadable state"),
                  "columns": _t(lang, "nombre de colonnes différent de l'en-tête", "column count differs from the header"),
                  "json": _t(lang, "JSON illisible", "unreadable JSON"), "json_object": _t(lang, "objet JSON illisible", "unreadable JSON object"),
                  "xml_port": _t(lang, "élément <port> incomplet", "incomplete <port> element"),
                  "xml_entities": _t(lang, "XML avec entités, non lu par prudence", "XML with entities, not read for safety"),
                  "line": _t(lang, "ligne de données non comprise", "line of data not understood")}.get(why, why)
        out.append(Statement(_t(lang, f"Ignoré ({reason}) : « {raw} ».", f"Ignored ({reason}): \"{raw}\"."), "UNKNOWN"))
    if len(scan.unread) > 6:
        out.append(Statement(_t(lang, f"… et {len(scan.unread) - 6} autres éléments illisibles.", f"... and {len(scan.unread) - 6} more unreadable items."), "UNKNOWN"))
    for fr, en in dict.fromkeys(scan.notes):
        out.append(Statement(_t(lang, fr, en), "USER_INPUT"))
    if scan.unread and scan.entries:
        out.append(Statement(_t(lang, "Les résultats ci-dessus ne portent que sur les entrées lisibles.",
                                "The results above only cover the readable entries."), "ASSUMPTION"))
    unnamed = [e for e in shown if not e.service and e.proto in ("tcp", "udp") and iana(e.port, e.proto)]
    if unnamed:
        out.append(Statement(_t(lang, "Service non indiqué dans les données. À titre indicatif, d'après le registre IANA (connaissance externe, pas une donnée du scan) : ",
                                "Service not given in the data. For reference, from the IANA registry (external knowledge, not scan data): ")
                             + _t(lang, " ; ", "; ").join(dict.fromkeys(f"{e.label()} → {iana(e.port, e.proto)[0]}" for e in unnamed[:24])) + ".", "RETRIEVED_FACT",
                             "IANA service name and port number registry"))
    noproto = [e for e in shown if not e.proto]
    if noproto:
        out.append(Statement(_t(lang, f"Protocole non indiqué pour {_join([e.label() for e in noproto], lang)} : je ne le suppose pas.",
                                f"Protocol not given for {_join([e.label() for e in noproto], lang)}: not assumed."), "UNKNOWN"))
    return out


SERVES = (r"\bwhat(?:'s| is|s)\b[^?.!]{0,25}\b(?:for|used for)\b|\bwhat does\b[^?.!]{0,25}\bdo\b|\bwhat(?:'s| is|s) (?:it|this|that)\b|\b(?:a quoi (?:ca )?sert|(?:ca )?sert a quoi|c'est quoi|(?:ca )?veut dire quoi|que veut dire|(?:this|that|the|cette) (?:line|ligne))\b|\bwhat does (?:it|this|that)\b[^?.!]{0,20}\bmean\b"
       r"|\b(?:is|est)\b[^?.!]{0,40}\b(?:something|un truc|installed|installe\w*|legit\w*|malware|virus)\b")


def answer(question, history=(), lang="fr"):
    """The Solution for what a question asks of scan results (its own or the conversation's), or None."""
    if not question or len(question) > MAX_TEXT:
        return None
    token = LISTEN.set(False)
    try:
        return _answer(question, history, lang)
    finally:
        LISTEN.reset(token)


def _answer(question, history, lang, _given=None):
    from vint.solve import scan_refs
    later, found_q, changed = [], question, []
    ctx = scan_refs.Context()
    given = read(question) if _given is None else None
    if _given is not None:
        scan, rest = _given  # one scan of several (vint/solve/scan_time.py): answered the usual way
        scan.initial = list(scan.entries)
    elif given:
        scan = given
        scan.initial = list(scan.entries)  # "les données initiales", "par rapport à avant": before the real changes
        rest = outside(question, scan)
        if len(scan.entries) == 1 and re.search(SERVES, fold(rest)):
            return None  # "I see `631/tcp open ipp`, what's ipp for?": what the service is, not whether it is open
    else:
        f = fold(question)
        if re.search(rf"/\d{{1,3}}\b|\bmasque|\bmask\b|\bsous-reseau|\bsubnet", f):
            return None  # "combien d'hôtes dans un /26 ?" after a scan is about addressing
        gate = re.search(r"\b(?:ports?|services?|ouvert\w*|ferm\w*|filtr\w*|open|closed|filtered|tcp|udp|lesquel\w*|which|"
                         r"accessibles?|joignables?|expos\w*|tableau|table|\d{1,5})\b", f) and not re.search(rf"{IPV4}(?!.*\bport)", f)
        found = from_history(history)
        if not found:
            return None
        scan, found_q, later = found
        scan.initial = list(scan.entries)
        # the turns since the scan, read again: their real changes, and what "cette machine", "la nouvelle moyenne" point at
        changed = replay([outside(found_q, scan)] + later, scan, lang, ctx)
        if not gate:
            # "Quelles machines ont SSH ?", "Laquelle en a le plus ?", "Et la médiane ?": an analytic question on the scan of the conversation
            from vint.solve import scan_query
            import copy as _copy
            if not any(isinstance(scan_query.parse(x, scan, lang, _copy.deepcopy(ctx)), scan_query.Query) for x in sentences(question)):
                return None
        rest = question
    LISTEN.set(bool(scan.sources) and all(x in ("ss", "netstat") for x in scan.sources))
    here = _given is not None or bool(given)
    if scan.snapshots and _given is None:
        # several scans (Monday and Tuesday, A and B): compared, never merged
        return scan_time.answer(scan, rest, here, lang, changed)
    asks, know = asks_of(rest, scan, lang, ctx)
    if not here and not asks:
        return None
    from vint.solve import scan_query
    now = [a.query for a in asks if a.op == "query" and getattr(a.query, "op", None) == "change"]
    for q in now:  # "j'ai fermé le port 22 sur A": the data changes, for this answer and those after
        scan_query.apply_real(q, scan)
    asks = [a for a in asks if not (a.op == "query" and getattr(a.query, "op", None) == "change")]
    if now and not asks:
        asks = [Ask("count", states=("open",), text="")]
    if not here:
        # a follow-up: "et en UDP ?" asks what the turn before asked, filtered so
        prev = None
        for q in reversed(later):
            pa, _ = asks_of(q, scan, lang)
            prev = next((x for x in reversed(pa) if x.op and x.op != "query"), prev)
            if prev:
                break
        if prev is None:
            first = from_history(history)[1]
            pa, _ = asks_of(outside(first, read(first)), scan, lang)
            prev = next((x for x in reversed(pa) if x.op and x.op != "query"), None)
        for a in asks:
            bare = not (a.states or a.protos or a.hosts or a.ports or a.services or a.span)
            if not a.op or (a.short and bare and prev is not None and prev.op != "summary"):
                a.op = a.op or (prev.op if prev else "list")
                a.what = prev.what if prev and a.what == "port" else a.what
                for k in ("states", "protos", "hosts", "span"):  # the rest of what it filtered stays
                    if not getattr(a, k) and prev is not None:
                        setattr(a, k, getattr(prev, k))
    else:
        for i, a in enumerate(asks):
            prev = asks[i - 1] if i else None
            if prev is not None and (not a.op or a.short) and prev.op not in ("summary", "query") and a.op != "query":
                for k in ("states", "protos", "hosts", "span"):
                    if not getattr(a, k):
                        setattr(a, k, getattr(prev, k))
                a.op = a.op or prev.op
            a.op = a.op or "list"
        if not asks and not scan.entries:
            return None  # broken data and nothing asked of it
        if not asks and know and len(scan.entries) < 2:
            return None  # one port and a question about it: the usual pipeline (its cards are about that port)
        if not asks:
            asks = [Ask("summary", text="")]
    # an analysis with a more precise question after it gives the table once
    if any(a.op == "summary" for a in asks) and any(a.op in ("list",) and a.table and not (a.states or a.protos or a.hosts or a.ports or a.services) for a in asks):
        asks = [a for a in asks if not (a.op == "list" and a.table and not (a.states or a.protos or a.hosts or a.ports or a.services))]
    statements = []
    lang = lang if lang in ("fr", "en") else "en"
    fmt = _join(dict.fromkeys(SOURCE[lang].get(x, x) for x in scan.sources), lang)
    # an analysis: "analyse ces résultats", "que dois-je sécuriser ?", "est-ce grave ?"; the advice asked is its part
    advice = [k for k in know if ADVICE.search(fold(k))]
    know = [k for k in know if k not in advice]
    analysis = None
    if scan.entries and (advice or any(a.op == "summary" for a in asks)):
        from vint.solve import scan_context
        said = rest if here else outside(found_q, read(found_q)) + " " + question
        analysis = scan_context.context(scan, said, lang)
        asks = [a for a in asks if a.op != "summary"]
    if here and analysis is None and scan.entries:
        many = len(machines_named(scan))
        statements.append(Statement(_t(lang, f"D'après les données fournies ({fmt}) : " + (f"{many} machines, " if many > 1 else "") + f"{_n(len(scan.entries), lang, 'port lu', 'ports lus')} ({_tally(scan.entries, lang)}).",
                                       f"From the data given ({fmt}): " + (f"{many} hosts, " if many > 1 else "") + f"{_n(len(scan.entries), lang, 'port', 'ports')} read ({_tally(scan.entries, lang)})."), "USER_INPUT"))
    elif here:
        statements.append(Statement(_t(lang, f"D'après les données fournies ({_n(len(scan.entries), lang, 'entrée lue', 'entrées lues')}, {fmt}" + (f", {len(scan.hosts)} machines" if len(scan.hosts) > 1 else "") + ") :",
                                       f"From the data given ({_n(len(scan.entries), lang, 'entry', 'entries')} read, {fmt}" + (f", {len(scan.hosts)} hosts" if len(scan.hosts) > 1 else "") + "):"), "USER_INPUT"))
    else:
        statements.append(Statement(_t(lang, f"D'après les résultats de scan donnés plus haut ({_n(len(scan.entries), lang, 'entrée', 'entrées')}) :",
                                       f"From the scan results given earlier ({_n(len(scan.entries), lang, 'entry', 'entries')}):"), "USER_INPUT"))
    missing = []
    value = None
    shown = []
    slot = None
    queries = []  # the analytic engine's records (vint/solve/scan_query.py)
    questions = []  # every question's record, in order: what it was read as and how it was checked
    tables = set()
    for q in changed:
        statements.append(Statement(_t(lang, "Modification déjà signalée, prise en compte : ", "Change said earlier, taken into account: ")
                                    + "; ".join(scan_query.say_change(c, lang) for c in q.changes) + ".", "USER_INPUT"))
    for q in now:
        statements.append(Statement(_t(lang, "Modification réelle prise en compte (d'après ton message) : ", "Real change taken into account (from your message): ")
                                    + "; ".join(scan_query.say_change(c, lang) for c in q.changes)
                                    + _t(lang, ". Les questions suivantes partent de ces données modifiées.", ". The next questions start from the changed data."), "USER_INPUT"))
    if not scan.entries:
        missing.append(_t(lang, "des entrées lisibles (port, protocole, état, service)", "readable entries (port, protocol, state, service)"))
        statements.append(Statement(_t(lang, "**Je n'ai pu lire aucune entrée** dans les données fournies : je ne peux ni compter ni lister sans inventer. Recolle-les telles que l'outil les donne (texte nmap, JSON, CSV ou XML).",
                                       "**I could not read any entry** in the data given: I cannot count or list without making things up. Paste them as the tool gives them (nmap text, JSON, CSV or XML)."), "UNKNOWN"))
    else:
        if analysis is not None:
            statements.append(Statement(_t(lang, "### Observations (données fournies)", "### Observations (data given)"), "USER_INPUT"))
            tally = _tally(scan.entries, lang)
            statements.append(Statement(_t(lang, f"**{_n(len(scan.entries), lang, 'entrée', 'entrées')}**" + (f" sur {len(scan.hosts)} machines" if len(scan.hosts) > 1 else "") + f" : {tally}.",
                                           f"**{_n(len(scan.entries), lang, 'entry', 'entries')}**" + (f" on {len(scan.hosts)} hosts" if len(scan.hosts) > 1 else "") + f": {tally}."), "CALCULATED", "scan entries"))
            if analysis.items:
                statements.append(Statement(scan_context.services_table(analysis, lang), "CALCULATED", "scan entries"))
            others = [e for e in scan.entries if e.state != "open" or e.clash]
            if others:
                statements.append(Statement(_t(lang, "Non ouverts : ", "Not open: ") + _join([f"{e.label()} ({_state_word(e.state, 1, lang) if e.state and not e.clash else '?'})" for e in others], lang, 20) + ".", "CALCULATED", "scan entries"))
            if scan.connections:
                statements.append(Statement(_t(lang, f"{_n(scan.connections, lang, 'connexion établie ignorée', 'connexions établies ignorées')} : ce ne sont pas des ports ouverts.",
                                               f"{scan.connections} established connection(s) set aside: they are no open ports."), "CALCULATED"))
            for h, k, st in scan.hidden:
                statements.append(Statement(_t(lang, f"Non listés : {k} ports {_state_word(st, 2, lang)}{(' (' + h + ')') if h else ''}, d'après la ligne « Not shown ».",
                                               f"Not listed: {k} {_state_word(st, 2, lang)} ports{(' (' + h + ')') if h else ''}, from the \"Not shown\" line."), "USER_INPUT"))
            shown += list(scan.entries)
        for a in asks:
            for n in getattr(a, "refs", []):
                statements.append(Statement(_t(lang, f"Lecture : {n}.", f"Reading: {n}."), "USER_INPUT"))
            if a.op == "count":
                lines, value = say_count(scan, a, lang)
            elif a.op == "check":
                lines = say_check(scan, a, lang) or say_list(scan, a, lang)
            elif a.op == "summary":
                lines = say_summary(scan, a, lang)
            elif a.op == "dupes":
                lines = say_dupes(scan, a, lang)
            elif a.op == "bind":
                lines = say_bind(scan, a, lang)
            elif a.op == "query":
                lines, v, record = scan_query.say(a.query, scan, lang)
                value = v if v is not None else value
                queries.append(record)
                questions.append(record)
            else:
                lines = say_list(scan, a, lang)
            if a.op != "query":
                questions.append(ask_record(scan, a, lang))
            if (len(asks) > 1 or analysis is not None) and a.text:
                mark = ((" ?" if lang == "fr" else "?") if a.text.rstrip().endswith("?") else "")  # French spacing in French only
                statements.append(Statement(f"**{a.text.rstrip(' ?.:')}{mark}**", "USER_INPUT"))
            for x in lines:
                if x.lstrip().startswith("|") and x in tables:
                    x = _t(lang, "Même tableau que ci-dessus.", "Same table as above.")
                elif x.lstrip().startswith("|"):
                    tables.add(x)
                statements.append(Statement(x, "CALCULATED", "scan entries"))
            shown += [e for e in (scan.entries if a.op == "summary" else select(scan, a, states=a.op != "check")) if e not in shown]
        if analysis is not None:
            statements.append(Statement(_t(lang, "### Contexte", "### Context"), "INFERRED"))
            statements += [Statement(t, o, "scan entries, tcpcat dictionary") for t, o in scan_context.context_lines(analysis, scan, lang)]
            slot = len(statements)  # the model's explanations go here (vint/scan_explain.py)
            recs = scan_context.recommendations(analysis, scan, lang)
            statements.append(Statement(_t(lang, "### Recommandations défensives", "### Defensive recommendations"), "INFERRED"))
            if recs:
                for k, (rec, why) in enumerate(recs, 1):
                    why = why.rstrip(". ")
                    statements.append(Statement(f"{k}. {rec}\n   Pourquoi : {why}." if lang == "fr" else f"{k}. {rec}\n   Why: {why}.",
                                                "RETRIEVED_FACT", "tcpcat dictionary applied to the observations"))
            else:
                statements.append(Statement(_t(lang, "Aucune : rien dans ces données n'appelle une action défensive (services attendus, ou non joignables).",
                                               "None: nothing in this data calls for a defensive action (expected services, or not reachable)."), "INFERRED"))
            if analysis.missing:
                statements.append(Statement(_t(lang, "### Ce qui manque pour conclure", "### What is missing to conclude"), "UNKNOWN"))
                statements += [Statement(f"- {_t(lang, fr, en)}", "UNKNOWN") for fr, en in analysis.missing]
            if analysis.hypotheses:
                statements.append(Statement(_t(lang, "### Hypothèses (à confirmer)", "### Hypotheses (to confirm)"), "ASSUMPTION"))
                statements += [Statement(f"- {_t(lang, fr, en)}", "ASSUMPTION") for fr, en in analysis.hypotheses]
    statements += notes(scan, shown, lang)
    if analysis is not None:
        statements.append(Statement(_t(lang, "Sources : observations = données fournies, lues entrée par entrée ; connaissances et recommandations = dictionnaire tcpcat appliqué aux observations ; rien n'est parti sur Internet.",
                                       "Sources: observations = the data given, read entry by entry; knowledge and recommendations = the tcpcat dictionary applied to the observations; nothing went to the Internet."), "INFERRED"))
    else:
        statements.append(Statement(_t(lang, "Source : uniquement les données fournies, lues entrée par entrée et comptées deux fois ; ni le modèle ni Internet n'interviennent dans ce calcul.",
                                       "Source: only the data given, read entry by entry and counted twice; neither the model nor the Internet takes part in this calculation."), "INFERRED"))
    knowledge = " ".join(know)
    opened = [e for e in scan.entries if e.state == "open" and not e.clash and e.service]
    r = Solution("scan", statements, value=value,
                 data={"entries": [e.as_dict() for e in scan.entries], "asked": [a.__dict__ for a in asks],
                       "sources": scan.sources, "unread": scan.unread, "hidden": scan.hidden,
                       "repeats": len(scan.repeats), "question": True, "queries": queries, "questions": questions, "reading": reading(scan),
                       "changes": [scan_query.say_change(c, lang) for q in changed + now for c in q.changes],
                       **({"context": analysis.as_dict()} if analysis is not None else {})},
                 missing=missing, knowledge=knowledge, method=_t(lang, "lecture des entrées du scan, filtres et comptage", "scan entries read, filtered and counted"),
                 checked=_t(lang, "chaque compte refait par le décompte des états", "each count done again from the tally of states"), lang=lang)
    r.reader = "scan"
    r.limits = [x["why"] for x in queries if isinstance(x, dict) and x.get("op") == "limit"]
    r.answered = len(r.limits) < len(asks)
    r.analysis, r.slot = analysis, slot  # the model explains each open port there (vint/scan_explain.py)
    r.scan = scan
    # for the part that asks for other knowledge: the open services' names, never an address, a version or a banner
    r.context = _t(lang, "Services ouverts d'après les données : ", "Open services according to the data: ") + ", ".join(
        dict.fromkeys(e.service for e in opened)) + "." if knowledge and opened else ""
    return r




def has_data(text):
    """Whether a text holds scan entries (port, protocol and state given together)."""
    try:
        return bool(read(text).entries)
    except (ValueError, RecursionError):
        return False


def as_passage(text):
    """The scan entries of a text as a passage the claim checker can lean on (label, title, text), or None.
    Each entry in words a sentence would use: "port 22/tcp open (ouvert) ssh SSH"."""
    try:
        s = read(text) if text else None
    except (ValueError, RecursionError):
        return None
    if not s or not s.entries:
        return None
    lines = []
    for e in s.entries:
        st = e.state or ""
        fr = WORD["fr"].get(e.state, ("", ""))[0] if e.state else ""
        svc = f"{e.service} {e.service.upper()}" if e.service else ""
        lines.append(f"port {e.label()} {e.port} {st} {fr} {svc} {e.host or ''}".strip())
    tally = Counter(e.state for e in s.entries if not e.clash)
    lines.append("; ".join(f"{n} ports {st} {WORD['fr'].get(st, ('', ''))[1]}" for st, n in tally.items() if st))
    return ("USER_INPUT", "données fournies / data given", "\n".join(lines))
