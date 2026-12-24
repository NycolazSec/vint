"""Which RFC defines a protocol a question names ("c'est quoi VXLAN ?")?

Found in the official RFC index shipped with Vint (vint/data/rfc_index.json.gz,
built from the RFC Editor's rfc-index.xml), nothing else: no list written by
hand. The question's acronyms (VXLAN, MP-BGP, TLS 1.3, HTTP/2) are read;
their expansions are learnt from the index itself, where titles spell them
out ("Simple Mail Transfer Protocol (SMTP)"). An RFC counts as defining a
name when its title is the name, the name "version N", "name: ...", or
spells it out with the acronym in brackets; standards and RFCs that replace
earlier ones on the same name come first, extensions, YANG models,
requirements and the like last, obsoleted ones much later.

Only RFC numbers come out of this: the question stays on the Mac. When no
RFC clearly defines a name, nothing is returned rather than a loose match.
"""
import collections
import math
import re

ACR = re.compile(r"\b[A-Za-z0-9]*[A-Z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*(?:[-/][A-Za-z0-9.]+)*\b")
BANNER = re.compile(r"(?i)^ssh-\d|^http/\d\.\d$")
SIDE = re.compile(r"\b(?:extensions?|yang|mib|requirements|updates?|considerations|applicability|management|"
                  r"deprecating|guidance|problem statement|use cases?|operational|registry|iana|multihoming|"
                  r"monitoring|options?|suboption|attributes?|over|using|support|for|with|in)\b")
STATUS = {"INTERNET STANDARD": 3, "PROPOSED STANDARD": 1.5, "DRAFT STANDARD": 1.5, "BEST CURRENT PRACTICE": 0.5}
DEFINES = 6.0  # what a title that defines the name is worth; below it, an RFC only mentions the name
_CACHE = {}


def names(question):
    """The protocol names a question gives: ['MP-BGP', 'EVPN-VXLAN'] -> MP, BGP, EVPN, VXLAN
    (and the whole name, for HTTP/2), with a version if one follows (TLS 1.3)."""
    out = []
    for m in ACR.finditer(question):
        tok = m.group(0)
        if BANNER.match(tok) or re.match(r"(?i)cve-|rfc\d", tok):
            continue
        version = re.match(r"\s*v?(\d+(?:\.\d+)?)\b", question[m.end():])
        parts = [tok] if "/" in tok else re.split(r"-", tok)
        if len(parts) > 1 and (len({x.upper() for x in parts}) == 1 or all(len(x) < 3 for x in parts)):
            parts = [tok]  # "IS-IS" is one name, not "IS" twice
        if len(parts) > 1:  # "MP-BGP": the MP prefix alone names nothing
            parts = [x for x in parts if len(x) >= 3] or parts
        for part in parts:
            if len(part) >= 2 and sum(c.isupper() for c in part) >= 2 and part.upper() not in [x[0] for x in out]:
                out.append((part.upper(), version.group(1) if version and part == parts[-1] else None))
    return out


def _index(rfcs):
    key = id(rfcs)
    if key in _CACHE:
        return _CACHE[key]
    low = {n: (e["title"].lower(), e["abstract"].lower()) for n, e in rfcs.items()}
    seen = collections.defaultdict(collections.Counter)
    for e in rfcs.values():  # "Ethernet VPN (EVPN)", "A Border Gateway Protocol 4 (BGP-4)"
        for m in re.finditer(r"((?:[\w/-]+ ){1,8})\(([A-Za-z][A-Za-z0-9/]{1,14})(?:-\d+)?\)", e["title"]):
            if sum(c.isupper() for c in m.group(2)) < 2:
                continue
            acr, words = m.group(2).upper(), [w for w in m.group(1).split() if not w.isdigit()]
            got, i = "", len(words)
            while i > 0 and len(got) < len(acr):
                i -= 1
                w = words[i]
                got = (w if w.isupper() and len(w) > 1 else w[0]).upper() + got
            if got == acr:
                seen[acr][" ".join(words[i:]).lower()] += 1
    expand = {a: c.most_common(1)[0][0] for a, c in seen.items()}
    _CACHE[key] = (low, expand)
    return low, expand


def _forms(name, expand):
    forms = [name.lower()]
    if name in expand:
        forms.append(expand[name])
    return forms


# words that make a title about using the name, not defining it ("Storing Certificates in the DNS")
USES = re.compile(r"\b(?:in|for|using|over|with|to|of|on|and|via|into|from|by)\b")


def _defines(title, name, forms, version):
    """Whether a title defines the name: it is the name ("Multicast DNS", "HTTP/2", "OSPF Version 2"),
    begins "name: ...", gives the version asked, or spells the name out with it in brackets
    ("Virtual eXtensible Local Area Network (VXLAN): ...", "A Border Gateway Protocol 4 (BGP-4)")."""
    for form in forms:
        f = re.escape(form)
        if re.fullmatch(rf"(?:the |a )?{f}(?: protocol)?(?:,? version \S+)?", title):
            return True
        if version and re.search(rf"{f}\)?(?: protocol)?,? version {re.escape(version)}\b", title):
            return True
        if re.match(rf"(?:the |a )?{f}(?:-\d)?\s*:|(?:the |a )?{f},? version \d", title):
            return True
    a = re.escape(name.lower())
    m = re.match(rf"(.*?)\({a}(?:-\d+)?\)(?: protocol)?(?:,? version \S+)?(?::|$| specification$)", title)
    return bool(m and m.group(1).strip() and not USES.search(m.group(1)))


def score(rfcs, n, wanted):
    """How well RFC n defines the names wanted ([(NAME, version)]), and whether it defines one."""
    low, expand = _index(rfcs)
    t, a = low[n]
    e = rfcs[n]
    s, hit, defines = 0.0, 0, False
    for name, version in wanted:
        forms = _forms(name, expand)
        if any(re.search(rf"(?<![\w-]){re.escape(f)}(?![\w])", t) for f in forms):
            hit += 1
            s += 3
            if _defines(t, name, forms, version):
                s += DEFINES
                defines = True
            if version and re.search(rf"\b{re.escape(version)}\b", t):
                s += 4
        elif any(re.search(rf"(?<![\w-]){re.escape(f)}(?![\w])", a) for f in forms):
            hit += 1
            s += 1
    if not hit:
        return 0.0, False
    if len(wanted) > 1:
        s += 2 * (hit - 1)
    s += STATUS.get(e["status"], 0)
    lineage = sum(1 for o in e["obsoletes"][:6] if int(o) in rfcs and
                  any(any(f in low[int(o)][0] for f in _forms(nm, expand)) for nm, _ in wanted))
    s += 1.5 * min(lineage, 3)
    s -= 1.5 * len(SIDE.findall(t))
    s -= 0.1 * max(0, len(t.split()) - 6)
    if e["obsoleted_by"]:
        s *= 0.35
    if e["status"] in ("HISTORIC", "UNKNOWN", "EXPERIMENTAL"):
        s *= 0.6
    return s, defines


def _covers(rfcs, n, wanted):
    """For two names or more (EVPN-VXLAN): an RFC that names one in its title and another anywhere."""
    if len(wanted) < 2:
        return False
    low, expand = _index(rfcs)
    t, a = low[n]
    has = lambda text, nm: any(re.search(rf"(?<![\w-]){re.escape(f)}(?![\w])", text) for f in _forms(nm, expand))
    return any(has(t, nm) for nm, _ in wanted) and sum(has(t + " " + a, nm) for nm, _ in wanted) >= 2


MODULE = re.compile(r"(?i)\b(?:management information base|mib|yang)\b")


def find(question, rfcs, k=2):
    """The RFC numbers that best define the protocols the question names, best first.
    A MIB or a YANG module only when the question asks about one."""
    return _find(names(question), rfcs, k, modules=bool(re.search(r"(?i)\b(?:mib|yang|snmp)\b", question)))


def find_names(subjects, rfcs, k=2):
    """The same, for subjects already read (vint.understand): the main subject first."""
    wanted = []
    for sub in subjects:
        for w in names(sub):
            if w[0] not in [x[0] for x in wanted]:
                wanted.append(w)
    return _find(wanted, rfcs, k, modules=any(re.search(r"(?i)\b(?:mib|yang|snmp)\b", x) for x in subjects))


def _find(wanted, rfcs, k, modules=False):
    if not wanted:
        return []
    ranked = []
    for n in rfcs:
        if not modules and MODULE.search(rfcs[n]["title"]):
            continue
        s, defines = score(rfcs, n, wanted)
        if s > 0 and (defines or _covers(rfcs, n, wanted)):
            ranked.append((s, n))
    ranked.sort(reverse=True)
    return [n for _, n in ranked[:k]]
