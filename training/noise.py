"""Make questions look like what people really type: lower case, missing
accents, SMS spellings, typos, extra words. Facts (numbers, addresses,
banners) are never touched, and `keep` protects any other span.

    from noise import noisy
    noisy("C'est quoi une attaque DDoS ?", "fr", rng)   # e.g. "c koi une attaque ddos"
"""
import re
import unicodedata

SMS = {
    "fr": [(r"\bc'est\b", ("c", "cest", "c'est", "c")), (r"\bqu'est-ce que\b", ("keske", "c quoi", "quest ce que")),
           (r"\bqu'est-ce qu'", ("keske ", "c quoi ")), (r"\bquoi\b", ("koi", "quoi")), (r"\bj'ai\b", ("jai", "g", "j'ai")),
           (r"\bje suis\b", ("chui", "jsuis")), (r"\bpourquoi\b", ("pk", "pq", "pourquoi")), (r"\bs'il te plaît\b", ("stp",)),
           (r"\bbeaucoup\b", ("bcp",)), (r"\bça\b", ("ca", "sa")), (r"\best-ce que\b", ("", "est ce que")),
           (r"\bje ne sais pas\b", ("jsp",)), (r"\btu es\b", ("t'es", "t")), (r"\bvous\b", ("vs",)),
           (r"\bquelque chose\b", ("qqch",)), (r"\bmaintenant\b", ("mtn",)), (r"\bdangereux\b", ("dangereu", "dangereux")),
           (r"\bgrave\b", ("grav", "grave"))],
    "en": [(r"\bwhat is\b", ("whats", "wat is", "what's")), (r"\byou\b", ("u",)), (r"\bare\b", ("r",)),
           (r"\bplease\b", ("pls", "plz")), (r"\bbecause\b", ("cuz", "bc")), (r"\bI don't know\b", ("idk",)),
           (r"\bthanks\b", ("thx", "ty")), (r"\bto be honest\b", ("tbh",)), (r"\bshould\b", ("shud", "should")),
           (r"\bdoes\b", ("does", "dose")), (r"\bthe\b", ("teh", "the", "the"))],
}
PREFIX = {"fr": ("salut, ", "hello ", "dis, ", "question : ", "petite question : ", "bonjour, ", "", "yo "),
          "en": ("hey, ", "hi, ", "quick question: ", "question: ", "hello ", "", "yo ")}
SUFFIX = {"fr": (" stp", " svp", " merci", " ?", " ??", "", " (urgent)"),
          "en": (" pls", " thanks", " ?", " ??", "", " asap")}
FACT = re.compile(r"\S*\d\S*|\S*[:/]\S*|[A-Z]{2,}\S*")  # numbers, addresses, ports, acronyms with versions


def strip_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")


def typo(word, rng):
    i = rng.integers(1, len(word) - 2)
    kind = rng.integers(3)
    if kind == 0:
        return word[:i] + word[i + 1] + word[i] + word[i + 2:]  # swap two letters
    if kind == 1:
        return word[:i] + word[i + 1:]  # drop one
    return word[:i] + word[i] + word[i:]  # double one


def _noise_part(s, lang, rng):
    if rng.random() < 0.5:
        for pat, subs in SMS[lang]:
            if re.search(pat, s, re.I) and rng.random() < 0.7:
                s = re.sub(pat, subs[rng.integers(len(subs))], s, flags=re.I)
    if rng.random() < 0.3:
        words = s.split(" ")
        idx = [i for i, w in enumerate(words) if w.isalpha() and len(w) >= 5]
        if idx:
            i = idx[rng.integers(len(idx))]
            words[i] = typo(words[i], rng)
            s = " ".join(words)
    return s


def noisy(q, lang, rng, keep=()):
    """A messier version of `q` (same meaning, same facts)."""
    spans = [re.escape(k) for k in keep if k]
    pat = re.compile("(" + "|".join(spans + [FACT.pattern]) + ")")
    parts = pat.split(q)
    lower = rng.random() < 0.6
    accents = lang == "fr" and rng.random() < 0.5
    out = []
    for i, part in enumerate(parts):
        if i % 2:  # a protected span: a fact, or something the caller keeps
            if lower and part not in keep and not re.search(r"\d", part):
                part = part.lower()  # acronyms like DDoS, SSH: people type them in lower case
            out.append(part)
            continue
        part = _noise_part(part, lang, rng)
        if lower:
            part = part.lower()
        if accents:
            part = strip_accents(part)
        out.append(part)
    s = "".join(out)
    s = re.sub(r"\s+", " ", s).strip()
    if rng.random() < 0.4:
        s = re.sub(r"\s*\?+$", "", s)
        s += SUFFIX[lang][rng.integers(len(SUFFIX[lang]))]
    if rng.random() < 0.25:
        s = PREFIX[lang][rng.integers(len(PREFIX[lang]))] + s
    return s.strip() or q
