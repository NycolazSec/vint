"""Local retrieval: passages of human-written documents, found for a question.

The documents are on this Mac (nothing is sent anywhere): the full text of
the RFCs (corpus/rfc), the technical articles of Wikipedia in French and
English (corpus/wiki_*_tech.txt), and documentation in corpus-domain/
(FRRouting, Wikibooks, Computer Networks: A Systems Approach, FreeBSD,
man pages, MDN). They are cut into passages (a section, at most ~170
words) kept in a SQLite full-text index (FTS5, BM25 ranking), built once:

    python -m vint.rag build          # ~ a few minutes, ~1 GB in data-rag/

Retrieval is hybrid and lexical (there is no embedding model on this Mac,
and none is downloaded without the user's agreement):

  1. BM25 on every term of the question (titles weigh most);
  2. BM25 on the subject alone;
  3. documents whose title is the subject (the article "IS-IS",
     RFC 1195 "Use of OSI IS-IS for Routing in TCP/IP...");
  4. the RFCs the official index says define the subject (vint.rfcfind);

merged by Reciprocal Rank Fusion, then weighed: a passage that does not
name the subject goes far down (an official source off the subject never
answers), a MIB or YANG module only when the question is about one, an
obsolete RFC below its replacement, the question's language first; at most
two passages per document, near-duplicates dropped. Compound terms stay
whole: IS-IS is also indexed as "isis", EVPN-VXLAN as "evpnvxlan".
"""
import gzip
import json
import math
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass, field

from vint.family import fold

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(HERE, "data-rag", "rag.sqlite")
COMPOUND = re.compile(r"(?<![\w-])[A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)+(?![\w-])")
WORDS = re.compile(r"[A-Za-zÀ-ÿ0-9]+")
MAX_WORDS = 170

# where each kind of document is, its language and how much it is trusted
SOURCES = [
    ("rfc", "corpus/rfc", "en", 1.0),
    ("wiki_fr", "corpus/wiki_fr_tech.txt", "fr", 0.85),
    ("wiki_en", "corpus/wiki_en_tech.txt", "en", 0.85),
    ("frr", "corpus-domain/frr.txt", "en", 0.95),
    ("netbooks", "corpus-domain/netbooks_en.txt", "en", 0.9),
    ("wikibooks_fr", "corpus-domain/wikibooks_fr.txt", "fr", 0.75),
    ("freebsd", "corpus-domain/freebsd.txt", "en", 0.85),
    ("man_en", "corpus-domain/man_en.txt", "en", 0.85),
    ("man_fr", "corpus-domain/man_fr.txt", "fr", 0.85),
    ("mdn_en", "corpus-domain/mdn_en.txt", "en", 0.85),
    ("mdn_fr", "corpus-domain/mdn_fr.txt", "fr", 0.85),
]
LABEL = {"rfc": "RFC Editor", "wiki_fr": "Wikipédia (fr)", "wiki_en": "Wikipedia (en)", "frr": "FRRouting docs",
         "netbooks": "Computer Networks: A Systems Approach", "wikibooks_fr": "Wikilivres (fr)",
         "freebsd": "FreeBSD Handbook", "man_en": "man page", "man_fr": "page de manuel", "mdn_en": "MDN",
         "mdn_fr": "MDN (fr)"}
SKIP_SECTIONS = re.compile(r"(?i)^(?:status of this memo|copyright notice|full copyright statement|table of contents|"
                           r"contents|(?:normative |informative )?references|authors?'? addresses?|"
                           r"acknowledge?ments?|contributors|intellectual property|editors?'? addresses?|"
                           r"index|notices?|license|licence|voir aussi|liens externes|notes et références|"
                           r"références|bibliographie|see also|external links|further reading)\b")
SIDE_DOC = re.compile(r"(?i)\b(?:management information base|mib|yang|data model)\b")


def fused(text):
    """IS-IS -> isis, EVPN-VXLAN -> evpnvxlan, Level-1 -> level1, HTTP/3 -> http3."""
    out = []
    for m in COMPOUND.finditer(text):
        t = m.group(0)
        if any(sum(c.isupper() for c in p) >= 2 for p in re.split(r"[-/]", t)) or re.match(r"[A-Z][a-z]+-\d", t):
            out.append(re.sub(r"[-/]", "", fold(t)))
    return " ".join(out)


def db_path():
    return os.environ.get("VINT_RAG") or DEFAULT_DB


_CONN = {}


def connect(path=None):
    path = path or db_path()
    if path not in _CONN:
        if not os.path.exists(path):
            return None
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
        _CONN[path] = c
    return _CONN[path]


def available():
    return connect() is not None


def term_count(key):
    """In how many passages the index has this term (0 without the index)."""
    c = connect()
    if c is None or not key:
        return 0
    row = c.execute("SELECT doc FROM vocab WHERE term = ?", (key,)).fetchone()
    return row[0] if row else 0


# ------------------------------------------------------------------ building
def _paragraphs(text):
    paras, cur = [], []
    for line in text.split("\n"):
        if line.strip():
            cur.append(line.strip())
        elif cur:
            paras.append(" ".join(cur))
            cur = []
    if cur:
        paras.append(" ".join(cur))
    return [re.sub(r"\s+", " ", p) for p in paras]


def _windows(paras, limit=MAX_WORDS):
    out, cur, n = [], [], 0
    for p in paras:
        w = len(p.split())
        if w > limit:  # a long paragraph: cut on sentences
            if cur:
                out.append(" ".join(cur))
                cur, n = [], 0
            sent, buf, m = re.split(r"(?<=[.!?])\s+", p), [], 0
            for s in sent:
                if m + len(s.split()) > limit and buf:
                    out.append(" ".join(buf))
                    buf, m = [], 0
                buf.append(s)
                m += len(s.split())
            if buf:
                out.append(" ".join(buf))
            continue
        if n + w > limit and cur:
            out.append(" ".join(cur))
            cur, n = [], 0
        cur.append(p)
        n += w
    if cur:
        out.append(" ".join(cur))
    return [x for x in out if len(x.split()) >= 12]


RFC_HEADER = re.compile(r"^RFC \d+\s.*\s(?:19|20)\d\d\s*$|^.*\[Page \d+\]\s*$|^\f")
RFC_SECTION = re.compile(r"^\s{0,4}((?:\d+|[A-Z])(?:\.\d+)*)\.?\s{1,6}([A-Z][^\n]{2,90}?)\s*$")


def rfc_passages(n, text, meta):
    lines = [ln for ln in text.replace("\r", "").split("\n") if not RFC_HEADER.match(ln)]
    sections, title, cur = [], "Abstract", []
    started, last_top = False, 0
    for ln in lines:
        s = ln.strip()
        if started and re.match(r"(?i)^(?:[\dA-Z]+\.\s+)?(?:authors?'? addresses?|full copyright statement|"
                                r"intellectual property|editors?'? addresses?)\s*$", s) and not ln.startswith("   "):
            break  # the end of the document: addresses, copyright
        if re.fullmatch(r"(?i)abstract|introduction|overview", s) and not ln.startswith("      "):
            if cur:
                sections.append((title, cur))
            title, cur, started = s.title(), [], True
            continue
        if started and ln[:1].isalpha() and ln[:1].isupper() and len(s) < 60 and not re.search(r"[.,;:]$", s) \
                and len(s.split()) <= 7 and not RFC_SECTION.match(ln):  # "Status of This Memo", "Copyright Notice"
            if cur:
                sections.append((title, cur))
            title, cur = s, []
            continue
        m = RFC_SECTION.match(ln)
        if m and (". ." in s or ".." in s):
            continue  # a line of the table of contents
        top = m.group(1).split(".")[0] if m else ""
        sane = bool(m) and (not top.isdigit() or (int(top) <= 40 and int(top) <= last_top + 3))
        if m and sane and len(s) < 95 and not s.endswith(".") and started:
            if cur:
                sections.append((title, cur))
            title, cur = f"{m.group(1)}. {m.group(2).strip()}", []
            if top.isdigit():
                last_top = max(last_top, int(top))
            continue
        if m and not started and m.group(1) == "1":
            started, last_top = True, 1
            title, cur = f"{m.group(1)}. {m.group(2).strip()}", []
            continue
        if started:
            cur.append(ln)
    if cur:
        sections.append((title, cur))
    out = []
    for sec, body in sections:
        name = re.sub(r"^(?:\d+|[A-Z])(?:\.\d+)*\.\s+", "", sec)
        if SKIP_SECTIONS.match(name) or re.match(r"(?i)iana considerations", name):
            continue
        for w in _windows(_paragraphs("\n".join(body))):
            if _toc_like(w):
                continue
            out.append((sec, w))
    return out


def _toc_like(text):
    """A table of contents or a list of section numbers, not prose."""
    numbers = len(re.findall(r"(?<![\w.])\d+(?:\.\d+)+\.?\s", text))
    ends = len(re.findall(r"[a-z)]\.\s", text))
    return "...." in text or (numbers >= 3 and numbers > ends)


def doc_passages(text):
    """A document of the dumps: its first line is the title; a short line without final
    punctuation between paragraphs is a section heading."""
    text = text.strip("\n")
    if not text:
        return None, []
    title, _, rest = text.partition("\n")
    out, sec, buf = [], "", []
    blocks = re.split(r"\n\s*\n", rest)
    for b in blocks:
        b = b.strip()
        if not b:
            continue
        first, _, after = b.partition("\n")
        first = first.strip()
        if len(first) <= 70 and not re.search(r"[.!?:;,»)]$", first) and len(first.split()) <= 8 \
                and first[:1].isupper():
            if buf:
                out += [(sec, w) for w in _windows(buf)]
                buf = []
            sec = first
            b = after.strip()
            if not b:
                continue
        if SKIP_SECTIONS.match(sec or ""):
            continue
        buf.append(re.sub(r"\s+", " ", b))
    if buf and not SKIP_SECTIONS.match(sec or ""):
        out += [(sec, w) for w in _windows(buf)]
    return title.strip(), out


def build(root=HERE, path=None, quiet=False):
    from vint.tools import Tools
    path = path or db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    c = sqlite3.connect(tmp)
    c.executescript("""
        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        CREATE VIRTUAL TABLE p USING fts5(title, section, body, fused,
            tokenize="unicode61 remove_diacritics 2", prefix='');
        CREATE TABLE meta(id INTEGER PRIMARY KEY, source TEXT, doc TEXT, lang TEXT, authority REAL,
                          url TEXT, rfc INTEGER, status TEXT, obsoleted INTEGER, side INTEGER);
        CREATE TABLE info(k TEXT PRIMARY KEY, v TEXT);
    """)
    rfcs = Tools("en").rfcs
    t0, n = time.time(), 0

    def add(source, doc, title, section, body, lang, auth, url, rfc=None, status=None, obsoleted=0, side=0):
        nonlocal n
        n += 1
        c.execute("INSERT INTO p(rowid, title, section, body, fused) VALUES (?,?,?,?,?)",
                  (n, title, section, body, fused(" ".join((title, section, body)))))
        c.execute("INSERT INTO meta VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (n, source, doc, lang, auth, url, rfc, status, obsoleted, side))

    counts = {}
    for source, rel, lang, auth in SOURCES:
        full = os.path.join(root, rel)
        if not os.path.exists(full):
            continue
        before = n
        if source == "rfc":
            for name in sorted(os.listdir(full), key=lambda x: int(re.sub(r"\D", "", x) or 0)):
                m = re.fullmatch(r"rfc(\d+)\.txt", name)
                if not m:
                    continue
                num = int(m.group(1))
                e = rfcs.get(num) or {}
                with open(os.path.join(full, name), encoding="utf-8", errors="replace") as f:
                    text = f.read()
                title = e.get("title") or f"RFC {num}"
                status = e.get("status", "")
                a = auth * (0.6 if e.get("obsoleted_by") else 1.0) * (0.8 if status in ("HISTORIC", "UNKNOWN") else 1)
                side = 1 if SIDE_DOC.search(title) else 0
                url = f"https://www.rfc-editor.org/rfc/rfc{num}"
                if e.get("abstract"):
                    add(source, f"RFC {num}", title, "Abstract", e["abstract"], lang, a, url, num, status,
                        1 if e.get("obsoleted_by") else 0, side)
                for sec, body in rfc_passages(num, text, e):
                    if sec == "Abstract" and e.get("abstract"):
                        continue
                    add(source, f"RFC {num}", title, sec, body, lang, a, url, num, status,
                        1 if e.get("obsoleted_by") else 0, side)
        else:
            with open(full, encoding="utf-8", errors="replace") as f:
                data = f.read()
            for raw in data.split("<|endoftext|>"):
                title, parts = doc_passages(raw)
                if not title:
                    continue
                url = None
                if source.startswith("wiki_"):
                    url = f"https://{source[-2:]}.wikipedia.org/wiki/{title.replace(' ', '_')}"
                for sec, body in parts:
                    add(source, title, title, sec, body, lang, auth, url)
        counts[source] = n - before
        if not quiet:
            print(f"{source}: {n - before} passages ({time.time() - t0:.0f} s)", file=sys.stderr)
    c.execute("CREATE VIRTUAL TABLE v USING fts5vocab(p, 'row')")
    c.execute("CREATE TABLE vocab AS SELECT term, doc FROM v")
    c.execute("CREATE INDEX vocab_term ON vocab(term)")
    c.execute("DROP TABLE v")
    c.execute("CREATE INDEX meta_doc ON meta(doc)")
    c.execute("INSERT INTO info VALUES ('built', ?), ('passages', ?), ('counts', ?)",
              (time.strftime("%Y-%m-%d %H:%M"), str(n), json.dumps(counts)))
    c.execute("INSERT INTO p(p) VALUES ('optimize')")
    c.commit()
    c.close()
    os.replace(tmp, path)
    _CONN.pop(path, None)
    add_rfc_signals(path, root)
    return n, counts


def add_rfc_signals(path=None, root=HERE):
    """How central each RFC is: how many other RFCs cite it, update it or obsolete it
    (corpus/rfc-index.xml and the texts). A protocol's base specification is cited by
    hundreds; an extension, by a few."""
    import collections
    path = path or db_path()
    c = sqlite3.connect(path)
    cites = collections.Counter()
    folder = os.path.join(root, "corpus/rfc")
    for name in os.listdir(folder):
        m = re.fullmatch(r"rfc(\d+)\.txt", name)
        if not m:
            continue
        me = int(m.group(1))
        with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as f:
            text = f.read()
        for n in {int(x) for x in re.findall(r"\bRFC ?(\d{1,5})\b", text)}:
            if n != me:
                cites[n] += 1
    updated = collections.Counter()
    xml = os.path.join(root, "corpus/rfc-index.xml")
    if os.path.exists(xml):
        data = open(xml, encoding="utf-8").read()
        for entry in re.findall(r"<rfc-entry>(.*?)</rfc-entry>", data, re.S):
            m = re.search(r"<doc-id>RFC0*(\d+)</doc-id>", entry)
            ub = re.search(r"<updated-by>(.*?)</updated-by>", entry, re.S)
            if m and ub:
                updated[int(m.group(1))] = len(re.findall(r"<doc-id>", ub.group(1)))
    c.execute("DROP TABLE IF EXISTS rfcinfo")
    c.execute("CREATE TABLE rfcinfo(rfc INTEGER PRIMARY KEY, cites INTEGER, updated_by INTEGER)")
    keys = set(cites) | set(updated)
    c.executemany("INSERT INTO rfcinfo VALUES (?,?,?)", [(n, cites[n], updated[n]) for n in keys])
    c.commit()
    c.close()
    _CONN.pop(path, None)
    return len(keys)


# ------------------------------------------------------------------ the RFCs that define a subject
_EXPAND = {}


def expansions(rfcs):
    """{ACRONYM: [spelled-out forms]} learnt from the RFC index titles and abstracts:
    "Address Resolution Protocol (ARP)" -> ARP: address resolution protocol."""
    if "x" in _EXPAND:
        return _EXPAND["x"]
    import collections
    seen = collections.defaultdict(collections.Counter)
    rx = re.compile(r"((?:[A-Za-z][\w/-]* ){1,8})\(([A-Za-z][A-Za-z0-9/+-]{1,14})\)")
    for e in rfcs.values():
        for text in (e["title"], e.get("abstract") or ""):
            for m in rx.finditer(text):
                acr = m.group(2)
                if sum(c.isupper() for c in acr) < 2:
                    continue
                letters = [c for c in acr.upper() if c.isalpha()]
                words = m.group(1).split()
                got, i = [], len(words)
                while i > 0 and len(got) < len(letters):
                    i -= 1
                    w = words[i]
                    got.insert(0, w[0].upper())
                if got == letters[:len(got)] and len(got) == len(letters):
                    seen[re.sub(r"[^a-z0-9]", "", fold(acr))][" ".join(words[i:]).lower()] += 1
    out = {k: [f for f, n in c.most_common(2) if n >= 1] for k, c in seen.items()}
    _EXPAND["x"] = out
    return out


_FOLDED = {}


def _folded(rfcs):
    if id(rfcs) not in _FOLDED:
        _FOLDED.clear()
        _FOLDED[id(rfcs)] = {n: (re.sub(r"[-/]", " ", fold(e["title"])), re.sub(r"[-/]", " ", fold(e.get("abstract") or "")))
                             for n, e in rfcs.items()}
    return _FOLDED[id(rfcs)]


def _subject_forms(subject, rfcs):
    """The ways a subject is written in titles: itself, its spelled-out form, "IGMPv3" as
    "IGMP ... Version 3"; and the parts that must all be there (EVPN-VXLAN, DNS-over-HTTPS,
    Multihoming All-Active, TLS 1.3)."""
    exp = expansions(rfcs)
    key = re.sub(r"[^a-z0-9]", "", fold(subject))
    forms = [subject] + exp.get(key, [])
    m = re.fullmatch(r"([A-Za-z]+)v(\d)", subject)
    if m:
        base = m.group(1)
        forms += [f"{base} version {m.group(2)}"] + [f"{x} version {m.group(2)}"
                                                    for x in exp.get(base.lower(), [])]
    parts = None
    words_ = subject.split()
    if len(words_) > 1:
        parts = words_
    elif "-" in subject:
        acr = [x for x in subject.split("-") if sum(c.isupper() for c in x) >= 2 and len(x) >= 3]
        if len(acr) >= 2:
            parts = acr
    return forms, parts


def _rx(text):
    return re.compile(rf"(?<![a-z0-9]){re.escape(re.sub(r'[-/]', ' ', fold(text)))}(?![a-z0-9])")


def define_rfcs(subject, rfcs, k=5):
    """The RFCs that define a subject, by document: its name or spelled-out form in the
    title (most) or the abstract, how central the RFC is (other RFCs citing and updating
    it), not an extension, a module or an obsolete text. [(rfc, score, why)]"""
    c = connect()
    if c is None or not subject:
        return []
    key = re.sub(r"[^a-z0-9]", "", fold(subject))
    forms, parts = _subject_forms(subject, rfcs)
    pats = [_rx(f) for f in forms]
    part_pats = [_rx(x) for x in parts] if parts else None
    if part_pats is not None:
        # each part also by its spelled-out form (EVPN: "ethernet vpn")
        exp = expansions(rfcs)
        part_pats = [[_rx(x)] + [_rx(f) for f in exp.get(re.sub(r"[^a-z0-9]", "", fold(x)), [])] for x in parts]
    try:
        cen = _CEN.get("c")
        if cen is None:
            cen = _CEN["c"] = {r[0]: (r[1] or 0, r[2] or 0)
                               for r in c.execute("SELECT rfc, cites, updated_by FROM rfcinfo")}
    except sqlite3.OperationalError:
        cen = {}
    from vint.rfcfind import USES
    out = []
    for n, (t, a) in _folded(rfcs).items():
        if part_pats is not None:
            has = [any(p.search(t + " " + a) for p in alts) for alts in part_pats]
            in_title = [any(p.search(t) for p in alts) for alts in part_pats]
            whole_t = any(p.search(t) for p in pats)
            in_t = whole_t or (all(has) and any(in_title))
            in_a = all(has) or any(p.search(a) for p in pats)
        else:
            in_t = any(p.search(t) for p in pats)
            in_a = any(p.search(a) for p in pats)
        if not (in_t or in_a):
            continue
        e = rfcs[n]
        cites, upd = cen.get(n, (0, 0))
        sc, why = 0.0, []
        if in_t:
            sc += 4
            why.append("title")
            m = re.search(rf"\({re.escape(key)}\)", re.sub(r"[-/]", "", t)) if key else None
            begins = any(re.match(rf"(?:the |a |an )?{p.pattern}", t) for p in pats)
            if begins or (m and not USES.search(t[:max(0, t.find("("))])):
                sc += 2
                why.append("title is about it")
        else:
            sc += 1.5
            why.append("abstract")
        sc += 1.2 * math.log1p(cites) + 1.0 * math.log1p(upd)
        if SIDE_TITLE.search(e["title"]) or SIDE_DOC.search(e["title"]):
            sc -= 4
            why.append("extension or module")
        if e.get("obsoleted_by"):
            sc -= 3
            why.append("obsolete")
        if e.get("status") in ("INTERNET STANDARD", "PROPOSED STANDARD", "DRAFT STANDARD"):
            sc += 1
        elif e.get("status") in ("HISTORIC", "EXPERIMENTAL", "UNKNOWN"):
            sc -= 1
        out.append((n, round(sc, 2), why))
    out.sort(key=lambda x: -x[1])
    return out[:k]


_CEN = {}


# ------------------------------------------------------------------ searching
@dataclass
class Passage:
    id: int
    source: str
    doc: str
    title: str
    section: str
    text: str
    lang: str
    authority: float
    url: str = None
    rfc: int = None
    status: str = None
    obsoleted: bool = False
    side: bool = False
    score: float = 0.0
    ranks: dict = field(default_factory=dict)
    names_subject: bool = False
    why: list = field(default_factory=list)

    @property
    def label(self):
        if self.source == "rfc":
            return f"RFC {self.rfc} « {self.title} »" if self.rfc else self.title
        return f"{LABEL.get(self.source, self.source)} — {self.title}"

    def as_dict(self):
        return {"id": self.id, "source": self.source, "doc": self.doc, "title": self.title, "section": self.section,
                "lang": self.lang, "score": round(self.score, 4), "names_subject": self.names_subject,
                "ranks": self.ranks, "why": self.why, "url": self.url, "chars": len(self.text)}


def _one(t):
    words = WORDS.findall(fold(t))
    if not words:
        return ""
    phrase = '"' + " ".join(words) + '"'
    if len(words) == 1:
        return phrase
    key = re.sub(r"[^a-z0-9]", "", fold(t))
    alts = [phrase] + ([f"fused:{key}"] if key.isalnum() and re.search(r"[-/]", t) else [])
    parts = [w for w in words if len(w) >= 3]
    if len(parts) >= 2 and re.search(r"[-/]", t):  # EVPN-VXLAN: also "EVPN ... VXLAN" in one passage
        alts.append("(" + " AND ".join(f'"{w}"' for w in parts) + ")")
    return "(" + " OR ".join(alts) + ")"


def _fts_terms(terms, all_of=False):
    """An FTS5 query: each term as a phrase, a compound also by its fused form and by its
    parts together; a subject made of several terms (Multihoming All-Active) needs them all."""
    out = []
    for t in terms:
        if " " in t.strip() and all_of:
            sub = [_one(x) for x in t.split() if _one(x)]
            if sub:
                out.append("(" + " AND ".join(sub) + ")")
            continue
        x = _one(t)
        if x:
            out.append(x)
    return " OR ".join(out)


def _rows(c, query, limit):
    if not query:
        return []
    try:
        return c.execute(
            "SELECT rowid, bm25(p, 10.0, 4.0, 1.0, 6.0) FROM p WHERE p MATCH ? ORDER BY 2 LIMIT ?",
            (query, limit)).fetchall()
    except sqlite3.OperationalError:
        return []


def _load(c, ids):
    if not ids:
        return {}
    q = ",".join("?" * len(ids))
    rows = c.execute(f"SELECT p.rowid, p.title, p.section, p.body, m.source, m.doc, m.lang, m.authority, m.url, "
                     f"m.rfc, m.status, m.obsoleted, m.side FROM p JOIN meta m ON m.id = p.rowid "
                     f"WHERE p.rowid IN ({q})", ids).fetchall()
    return {r[0]: Passage(r[0], r[4], r[5], r[1], r[2], r[3], r[6], r[7], r[8], r[9], r[10], bool(r[11]),
                          bool(r[12])) for r in rows}


def mentions(text, term):
    """Whether a text names a term: IS-IS as "IS-IS", "ISIS" or "IS IS"; a phrase by all its
    parts; a compound of acronyms (EVPN-VXLAN) also by its parts in the same text."""
    f = fold(text)
    flat = re.sub(r"[-/_]", " ", f)
    if " " not in term and "-" in term:
        parts = [x for x in term.split("-") if sum(ch.isupper() for ch in x) >= 2 and len(x) >= 3]
        if len(parts) >= 2 and len(set(parts)) == len(parts) and all(mentions(text, x) for x in parts):
            return True
    if " " in term.strip() and not re.fullmatch(r"\S+ v?\d+(?:\.\d+)?", term.strip()):
        parts = term.split()
        hits = [mentions(text, x) for x in parts]
        return hits[-1] and sum(hits) * 2 >= len(parts)
    for part in [term]:
        p = fold(part)
        k = re.sub(r"[^a-z0-9]", "", p)
        spaced = re.sub(r"[-/_]", " ", p)
        if not (re.search(rf"(?<![a-z0-9]){re.escape(spaced)}(?![a-z0-9])", flat)
                or (len(k) >= 4 and re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", f))):
            return False
    return True


SIDE_TITLE = re.compile(r"(?i)\b(?:extensions?|yang|mib|management information base|requirements|considerations|"
                        r"applicability|deprecat\w*|guidance|problem statement|use cases?|operational|registry|"
                        r"iana|monitoring|clarifications?|errata|updates? to|interoperability|sub-tlvs?|tlvs?|"
                        r"codepoints?)\b")


def _definition(text, subject):
    """A sentence that says what the subject is: "IS-IS (...) est un protocole", "VXLAN is a"."""
    f = re.sub(r"[-/]", " ", fold(text))
    s = re.escape(re.sub(r"[-/]", " ", fold(subject)))
    # the subject must be what the verb is about: "For EVPN-VXLAN [...], this field is a" is not a
    # definition, "IS-IS (Intermediate System to Intermediate System, ...) est un protocole" is
    return bool(re.search(rf"(?<![a-z0-9]){s}(?![a-z0-9])(?:\([^)]{{0,80}}\)|[^.,;:()]){{0,80}}?\b(?:est|sont|designe|is|are|refers to|"
                          rf"stands for|specifies|defines)\s+(?:un|une|le|la|l|des|a|an|the)\b", f)
                or re.search(rf"\b(?:defines|definit|specifies|introduces|describes)\s+(?:the\s+|le\s+|la\s+)?"
                             rf"{s}(?![a-z0-9])", f)
                or re.search(rf"(?<![a-z0-9]){s}(?![a-z0-9])\s*(?:\([^)]{{0,40}}\))?\s*,\s*(?:a|an|the|un|une)\s+"
                             rf"[a-z]", f)
                # "Multiprotocol Extensions for BGP (MBGP or MP-BGP), sometimes referred to as ..., is an extension"
                or re.search(rf"^[^.(]{{0,80}}\([^)]{{0,30}}(?<![a-z0-9]){s}(?![a-z0-9])[^)]{{0,30}}\)[^.]{{0,140}}?"
                             rf"\b(?:est|is)\s+(?:un|une|a|an|the)\b", f))


def search(terms, subject=None, lang="fr", k=8, per_doc=2, extra=(), want_side=False, defining=(), define=False):
    """Passages for a list of terms (the subject first). `subject` must be named for a
    passage to count fully; `extra` are plain words of the question (fonctionnement,
    élection...); `defining` are RFC numbers the index says define the subject; with
    define=True, what says what the subject is comes first: a document titled by it,
    a definition sentence, a base specification (cited by many RFCs) before its
    extensions."""
    c = connect()
    if c is None:
        return []
    terms = [t for t in terms if t]
    subject = subject or (terms[0] if terms else None)
    rankings = {}
    full = _fts_terms(list(terms) + [w for w in extra if len(w) >= 4][:8])
    rankings["bm25_all"] = [r[0] for r in _rows(c, full, 300)]
    if subject:
        rankings["bm25_subject"] = [r[0] for r in _rows(c, _fts_terms([subject], all_of=True), 200)]
        key = re.sub(r"[^a-z0-9]", "", fold(subject))
        parts = [p for p in subject.split() if p]
        title_q = " OR ".join([f'title:"{" ".join(WORDS.findall(fold(subject)))}"']
                              + ([f"fused:{key}"] if key.isalnum() and re.search(r"[-/]", subject) else []))
        rankings["title"] = [r[0] for r in _rows(c, title_q, 200)
                             if mentions(c.execute("SELECT title FROM p WHERE rowid=?", (r[0],)).fetchone()[0],
                                         parts[0] if len(parts) > 1 else subject)]
    if define and subject:
        first = subject.split()[0]
        try:
            docs = c.execute("SELECT m.rfc, MIN(m.id) FROM p JOIN meta m ON m.id = p.rowid WHERE p MATCH ? "
                             "AND m.rfc IS NOT NULL GROUP BY m.rfc LIMIT 3000",
                             (f'title:"{" ".join(WORDS.findall(fold(first)))}"',)).fetchall()
        except sqlite3.OperationalError:
            docs = []
        if docs:
            q = ",".join("?" * len(docs))
            cen = dict(c.execute(f"SELECT rfc, cites + 5 * updated_by FROM rfcinfo WHERE rfc IN ({q})",
                                 [d[0] for d in docs]).fetchall())
            titles = dict(c.execute(f"SELECT m.rfc, p.title FROM p JOIN meta m ON m.id = p.rowid WHERE p.rowid IN "
                                    f"({','.join('?' * len(docs))})", [d[1] for d in docs]).fetchall())
            ranked = sorted(docs, key=lambda d: -(cen.get(d[0], 0) * (0.4 if SIDE_TITLE.search(titles.get(d[0], ""))
                                                                       else 1.0)))
            rankings["base_documents"] = [d[1] for d in ranked[:15]]
    if defining:
        q = ",".join("?" * len(defining))
        rankings["rfc_index"] = [r[0] for r in c.execute(
            f"SELECT id FROM meta WHERE rfc IN ({q}) ORDER BY id", list(defining)).fetchall()][:60]
    fused_scores = {}
    for name, ids in rankings.items():
        for rank, i in enumerate(ids):
            fused_scores.setdefault(i, {})[name] = rank + 1
    passages = _load(c, list(fused_scores))
    rfcnums = list({p.rfc for p in passages.values() if p.rfc})
    central = {}
    if rfcnums:
        q = ",".join("?" * len(rfcnums))
        try:
            central = {r[0]: (r[1] or 0) + 5 * (r[2] or 0) for r in c.execute(
                f"SELECT rfc, cites, updated_by FROM rfcinfo WHERE rfc IN ({q})", rfcnums).fetchall()}
        except sqlite3.OperationalError:
            central = {}
    sfold = re.sub(r"[-/]", " ", fold(subject or ""))
    out = []
    for i, ranks in fused_scores.items():
        p = passages.get(i)
        if p is None:
            continue
        s = sum(1.0 / (60 + r) for r in ranks.values())
        p.ranks = ranks
        p.names_subject = bool(subject) and (mentions(p.text, subject) or mentions(p.title, subject))
        if not p.names_subject:
            s *= 0.25
            p.why.append("does not name the subject")
        if p.side and not want_side:
            s *= 0.3
            p.why.append("MIB/YANG module")
        if p.obsoleted:
            s *= 0.5
            p.why.append("obsolete")
        if p.lang == lang:
            s *= 1.15
        s *= p.authority
        if p.section and re.match(r"(?i)abstract|1\.\s|introduction|description|overview|résumé|définition",
                                  p.section or ""):
            s *= 1.1
        if p.rfc:
            s *= 1 + 0.12 * math.log1p(central.get(p.rfc, 0))
        if define and subject:
            title_f = re.sub(r"[-/]", " ", fold(p.title))
            spelled = re.search(rf"\([^()]{{0,25}}(?<![\w-]){re.escape(subject)}(?![\w-])[^()]{{0,25}}\)",
                                p.text[:250]) and not p.section
            if p.source != "rfc" and (title_f == sfold or title_f.startswith(sfold + " (") or spelled):
                s *= 3.0
                p.why.append("document titled by the subject")
            if _definition(p.text, subject):
                s *= 2.0
                p.why.append("definition sentence")
            if p.rfc and SIDE_TITLE.search(p.title):
                s *= 0.5
                p.why.append("an extension or a side document")
            if not p.section or p.section == "Abstract" or re.match(r"(?i)1\.|introduction|overview", p.section):
                s *= 1.2
        p.score = s
        out.append(p)
    out.sort(key=lambda p: -p.score)
    return _diverse(out, k, per_doc)


def _diverse(ranked, k, per_doc):
    out, per, seen = [], {}, []
    for p in ranked:
        if per.get(p.doc, 0) >= per_doc:
            continue
        words = set(WORDS.findall(fold(p.text)))
        if any(len(words & w) / max(1, len(words | w)) > 0.8 for w in seen):
            continue
        out.append(p)
        seen.append(words)
        per[p.doc] = per.get(p.doc, 0) + 1
        if len(out) >= k:
            break
    return out


def document(doc, limit=12, lead_only=False):
    """The passages of one document, in order (the article "IS-IS", "RFC 1195"); with
    lead_only, its abstract, introduction and overview only."""
    c = connect()
    if c is None:
        return []
    ids = [r[0] for r in c.execute("SELECT id FROM meta WHERE doc = ? ORDER BY id LIMIT 400", (doc,)).fetchall()]
    got = _load(c, ids)
    out = [got[i] for i in ids if i in got]
    if lead_only:
        out = [p for p in out if not p.section or re.match(r"(?i)abstract|1\.|1\.\d|introduction|overview|"
                                                           r"description|présentation|principe", p.section)]
    for p in out:
        p.names_subject = True
        p.why.append("from the subject's own document")
    return out[:limit]


def sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-ZÀ-Ý0-9«\"(])", text) if len(s.strip()) > 20]


def best_sentences(passage, focus, words=(), n=2):
    """The sentences of a passage that answer best: they name the focus terms, then the
    question's words; kept in their order."""
    sents = sentences(passage.text)
    if not sents:
        return []
    wset = {fold(w)[:6] for w in words if len(w) >= 4}

    def score(s):
        f = {w[:6] for w in WORDS.findall(fold(s))}
        return sum(3 for t in focus if mentions(s, t)) + len(wset & f) - 0.002 * len(s)

    ranked = sorted(range(len(sents)), key=lambda i: -score(sents[i]))
    keep = sorted(i for i in ranked[:n] if score(sents[i]) > 0)
    return [sents[i] for i in keep]


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="python -m vint.rag")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    s = sub.add_parser("search")
    s.add_argument("terms", nargs="+")
    s.add_argument("--lang", default="fr")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        n, counts = build()
        print(f"{n} passages -> {db_path()}  {counts}")
    else:
        for p in search(a.terms, lang=a.lang):
            print(f"{p.score:.4f} {p.label} §{p.section} {p.ranks} {p.why}\n    {p.text[:200]}")


if __name__ == "__main__":
    main()
