"""How often vint/describes.py is wrong, on text written by people: the later passages of an encyclopaedia article,
told of their own subject (flagged = a mistake) and of another subject drawn at random (flagged = caught).

    .venv/bin/python training/calibrate_describes.py
"""
import os
import random
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from vint import describes as D, rag  # noqa: E402
from vint.tools import Tools  # noqa: E402

rfcs = Tools("en").rfcs
for lang in ("fr", "en"):
    arts, weight, top = D.articles(lang, rfcs)
    own = {t: k for k, (t, _, _) in arts.items()}
    bodies = {}
    for title, body in rag.connect().execute("SELECT p.title, p.body FROM p JOIN meta m ON m.id = p.rowid WHERE m.source = ? "
                                             "ORDER BY m.id", ("wiki_" + lang,)):
        name = re.sub(r"\s*\(.*", "", title)
        if name in own:
            bodies.setdefault(name, []).append(body)
    rng, right, wrong = random.Random(3), [], []
    for name, bs in bodies.items():
        k = own[name]
        for i in rng.sample(range(2, len(bs)), min(4, max(0, len(bs) - 2))):
            text = " ".join([s for s in rag.sentences(bs[i]) if len(s.split()) > 6][:3])
            # the passage itself is taken out of its article: it must not confirm itself
            rest = frozenset(D._vector(" ".join(b for j, b in enumerate(bs) if j != i)))
            kept, arts[k] = arts[k], (arts[k][0], arts[k][1], rest)
            right.append(D.other_subject(text, k, "", rfcs, lang) is not None)
            arts[k] = kept
            other = rng.choice([x for x in arts if arts[x][0] != name])
            wrong.append(D.other_subject(text, other, "", rfcs, lang) is not None)
    print(f"{lang}: {len(bodies)} articles, {len(right)} passages; own subject flagged {100 * sum(right) / len(right):.1f} %, "
          f"another subject caught {100 * sum(wrong) / len(wrong):.1f} %")
