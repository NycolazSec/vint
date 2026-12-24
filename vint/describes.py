"""Whose description is this? A small model's most frequent error is to explain DNS with what DHCP does.

The words of an explanation are weighed (rare ones count more) against the subject's own article and against the
openings of the articles about the other subjects. When another article accounts for it clearly better, the
explanation is of something else, however well it reads.

The two thresholds were set on text written by people, never on Vint's test questions (training/calibrate_describes.py):
the later passages of 667 encyclopaedia articles, told of their own subject (2 to 3 % flagged by mistake) or of
another one drawn at random (42 to 43 % caught). It misses more than half of the confusions: an explanation it lets
through is not proved right.
"""
import json
import math
import os
import re
from collections import Counter

from vint.family import fold

RATIO, MARGIN = 1.5, 0.25
OPENING = 6  # passages of another article compared with
MIN_WORDS = 5  # shorter explanations say too little to be recognised
_CACHE = {}


def _key(text):
    return re.sub(r"[^a-z0-9]", "", fold(text))


def _vector(text):
    from vint.claims import techs, words
    return words(text) | techs(text)


def _read(lang, rfcs):
    """{key: [title, words of the opening, words of the whole article]} for the articles about a known subject."""
    from vint import rag
    from vint.understand import known_terms
    c = rag.connect()
    if c is None:
        return {}
    exp = rag.expansions(rfcs)
    spelled = {}
    for k, forms in exp.items():
        for f in forms:
            spelled.setdefault(fold(f), set()).add(k)
    known = known_terms()[0]
    docs = {}
    for doc, title, body in c.execute("SELECT m.doc, p.title, p.body FROM p JOIN meta m ON m.id = p.rowid "
                                      "WHERE m.source = ? ORDER BY m.id", ("wiki_" + lang,)):
        docs.setdefault(doc, (title, []))[1].append(body)
    out = {}
    for title, bodies in docs.values():
        name = re.sub(r"\s*\(.*", "", title)
        keys = set(spelled.get(fold(name), ()))
        # the acronym the article gives itself: "Secure Shell (SSH) est à la fois..."
        said = re.match(rf"(?:L[ea’'] ?)?(?:{re.escape(name)}\s*)?\(([A-Z][\w/-]*[A-Z])\b", bodies[0])
        if said and len(_key(said.group(1))) >= 3:
            keys.add(_key(said.group(1)))
        keys |= {_key(name)}
        keys = {k for k in keys if k and (k in exp or k in known)}
        if keys:
            entry = [name, sorted(_vector(" ".join(bodies[:OPENING]))), sorted(_vector(" ".join(bodies)))]
            for k in keys:
                out.setdefault(k, entry)
    return out


def articles(lang, rfcs):
    """The articles' words, read once and kept beside the index (0.8 s the first time, then a few ms)."""
    from vint import rag
    path = rag.db_path()
    if not os.path.exists(path):
        return {}
    st = os.stat(path)
    stamp = [int(st.st_mtime), st.st_size, OPENING, 3]
    if (path, lang) in _CACHE and _CACHE[path, lang][0] == stamp:
        return _CACHE[path, lang][1]
    kept = f"{path}.subjects-{lang}.json"
    data = None
    try:
        with open(kept, encoding="utf-8") as f:
            got = json.load(f)
        data = got["articles"] if got["stamp"] == stamp else None
    except (OSError, ValueError, KeyError):
        pass
    if data is None:
        data = _read(lang, rfcs)
        try:
            with open(f"{kept}.{os.getpid()}", "w", encoding="utf-8") as f:
                json.dump({"stamp": stamp, "articles": data}, f, ensure_ascii=False)
            os.replace(f"{kept}.{os.getpid()}", kept)
        except OSError:
            pass  # a read-only folder: read again next time
    arts = {k: (t, frozenset(o), frozenset(w)) for k, (t, o, w) in data.items()}
    seen = Counter(w for o in {t: o for t, o, _ in arts.values()}.values() for w in o)
    n_arts = len({t for t, _, _ in arts.values()})
    top = math.log((n_arts + 1) / 0.5)
    weight = {w: math.log((n_arts + 1) / (n + 0.5)) for w, n in seen.items()}
    _CACHE[path, lang] = (stamp, (arts, weight, top))
    return _CACHE[path, lang][1]


def _titles(arts):
    """{title: (words of its opening, every key it answers to)}: NAT, NATs and NAPT are one article."""
    out = {}
    for k, (title, opening, _) in arts.items():
        out.setdefault(title, (opening, set()))[1].add(k)
    return out


def own_words(subject, rfcs, lang="fr"):
    """The words of the subject's own article: RTP, found in the article on SIP, belongs to an answer about SIP."""
    got = articles(lang, rfcs) if subject and rfcs else None
    return got[0].get(_key(subject), ("", (), frozenset()))[2] if got else frozenset()


def other_subject(text, subject, question, rfcs, lang="fr"):
    """(title of the article this text describes, its score, the subject's own) when it is clearly not the
    subject's; None otherwise, or when the subject has no article to compare with."""
    if not (text and subject and rfcs):
        return None
    got = articles(lang, rfcs)
    if not got:
        return None
    arts, weight, top = got
    mine = _key(subject)
    if mine not in arts:
        return None
    asked = _vector(question or "") | {_key(w) for w in re.findall(r"[\w/-]+", question or "")}
    q = _vector(text) - _vector(subject) - {mine}
    if len(q) < MIN_WORDS:
        return None
    total = sum(weight.get(w, top) for w in q)

    def score(have):
        return sum(weight.get(w, top) for w in q & have) / total

    own = score(arts[mine][2])
    # a neighbour the text or the question names is a comparison ("unlike TCP..."), not a confusion
    best, name = max(((score(o), t) for t, (o, keys) in _titles(arts).items() if mine not in keys and not keys & (q | asked)),
                     default=(0.0, None))
    if best - own >= MARGIN and best >= RATIO * own:
        return name, round(best, 2), round(own, 2)
    return None
