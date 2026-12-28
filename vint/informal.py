"""Familiar writing read as standard writing: SMS spellings, network shorthands and one-letter slips.

    normalize(text) -> (text, changed)

Only the words of the question are touched, never pasted data (a scan, a capture, logs, a table): a line that looks
like data is kept as it is. Each rule is a whole word, so "STP" the protocol, "cb" inside a word or an address are
left alone. A slip is corrected only towards a word the engine reads (VOCABULARY), only when one letter is wrong,
missing, extra or swapped, and only for words of six letters or more that are no French or English word of their
own (KEEP): "moyene" becomes "moyenne", "porte" stays "porte".
"""
import re

from vint.family import fold

# (pattern on the lower-cased text, replacement): whole words, in this order
RULES = [
    (r"\bc'?est koi\b|\bc koi\b|\bcé koi\b|\bc'?est quoi\b|\bc quoi\b|\bcé quoi\b|\bcest quoi\b|\bkesako\b", "c'est quoi"),
    (r"\bkoi\b", "quoi"),
    (r"\bpk\b|\bpq\b|\bpkoi\b|\bpourkoi\b", "pourquoi"),
    (r"\bcb\b|\bcmb\b|\bcombi1\b", "combien"),
    (r"\bpr\b", "pour"),
    (r"\btps\b", "temps"),
    (r"\bdl\b", "télécharger"),
    (r"\bya\b|\by'a\b|\by a\b(?= (?:combien|cb|des?|du|un|une|quoi|t-il))", "il y a"),
    (r"\bjsuis\b|\bchui\b|\bchuis\b|\bjsui\b", "je suis"),
    (r"\bjpeux\b|\bjpeu\b", "je peux"),
    (r"\bjai\b", "j'ai"),
    (r"\bjarrive pas\b|\bjy arrive pas\b", "je n'arrive pas"),
    (r"\bdhotes?\b|\bdhôtes?\b", "d'hôtes"),
    (r"\bdadresses?\b", "d'adresses"),
    (r"\bqd\b", "quand"),
    (r"\bds\b", "dans"),
    (r"\bmtn\b|\bmaint\b", "maintenant"),
    (r"\bbcp\b", "beaucoup"),
    (r"\btjr?s?\b", "toujours"),
    (r"\bstp\b|\bsvp\b|\bplz\b|\bpls\b", ""),  # politeness at the end only: see _polite
    (r"\bslash (\d{1,3})\b", r"/\1"),
    (r"\bwhats\b", "what's"),
    (r"\bhw\b", "how"),
    (r"\bu\b(?= (?:give|tell|compute|calculate|know))", "you"),
    (r"\bdebit util\b|\bdébit util\b", "débit utile"),
    # not an option of a command: "ping -c 3" stays as typed
    (r"(?<![-/=.\w])c\b(?= (?:le|la|les|un|une|mon|ma|mes|ton|ta|quoi|combien|bon|normal|grave|pas|\d))", "c'est"),
    (r"\b(?:c'est quoi|quel est|quelle est|donne(?:-moi)?) (?:mon|le) (?:reseau|réseau)\b", "quelle est l'adresse réseau"),
    (r"^(\s*)calcul\b", r"\1calcule"),
]
# a list of numbers written with spaces only ("la moyenne de 12 15 18"): commas, as the engine reads lists
SPACED = re.compile(r"(?<![\d.,/])(\d+(?:[.,]\d+)?)((?: \d+(?:[.,]\d+)?){2,})(?![\d.,/]|\s*(?:[a-zA-Z%°µ]))")
POLITE = re.compile(r"(?:^|(?<=[\s,]))(?:stp|svp|plz|pls)(?=\s*[?.!]*\s*$)", re.I)
ARTICLE_BEFORE = re.compile(r"\b(?:le|la|du|de|un|une|en|the|a|an|des|les)\s+$", re.I)

# words the engine reads, towards which a slip can be corrected
VOCABULARY = """moyenne mediane variance ecart-type quartile percentile pourcentage combien hotes utilisables adresses
masque reseau sous-reseau broadcast passerelle debit latence perte pertes gigue temps transfert transferer telecharger
octets bits ouverts fermes filtres machines services serveur routeur commutateur interface chemin panne coupure
capacite sature saturation trafic augmente diminue minimum maximum moyenne-ponderee probabilite fragment fragments
calcule calculer donne quelle quelles quels combien utilisable hostname netmask network subnet average median gateway
latency throughput bandwidth packets usable addresses""".split()
# real words one letter away from a word of VOCABULARY: never corrected
KEEP = set("""manque manques manquent marque marques porte portes forme formes former terme termes sorte parte perte pertes mettre lettre metre metres
moyen moyens moyennes medianes masques reseaux routeurs serveurs services machines octet bit bits hote hotes adresse
calculs calcul donnee donnees donner donnez quel quelle quelles quels""".split())


def _data_line(line):
    """A line of pasted data, never rewritten."""
    return bool(re.search(r"\d+/(?:tcp|udp|sctp)\b|^\s*\d{1,2}:\d{2}:\d{2}|nmap scan report|^\s*(?:state|port|proto|destination|kernel ip)\b|"
                          r"[|\t;,].*[|\t;,].*[|\t;,]|\b(?:via|dev|metric|flags|src=|dst=)\b|sshd\[|^\s*[\[{<]", line, re.I))


def _damerau1(a, b):
    """True when b is a with one letter wrong, missing, extra, or two letters swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    s, t = (a, b) if len(a) < len(b) else (b, a)
    return any(s == t[:i] + t[i + 1:] for i in range(len(t)))


ACCENTED = {"moyenne": "moyenne", "mediane": "médiane", "ecart-type": "écart-type", "hotes": "hôtes", "reseau": "réseau",
            "sous-reseau": "sous-réseau", "debit": "débit", "latence": "latence", "capacite": "capacité", "transferer": "transférer",
            "telecharger": "télécharger", "fermes": "fermés", "filtres": "filtrés", "sature": "saturé", "probabilite": "probabilité"}


def _slip(word):
    """The word of VOCABULARY a slip stands for, or None."""
    w = fold(word)
    if len(w) < 6 or w in KEEP or w in VOCABULARY or not w.isalpha():
        return None
    hits = [v for v in VOCABULARY if _damerau1(w, v)]
    if len(hits) != 1:
        return None
    return ACCENTED.get(hits[0], hits[0])


def _line(line):
    out = line
    for pat, rep in RULES:
        if rep == "":
            continue
        out = re.sub(pat, rep, out, flags=re.I)
    m = POLITE.search(out)
    if m and not ARTICLE_BEFORE.search(out[:m.start()]):
        out = (out[:m.start()].rstrip(" ,") + out[m.end():]).rstrip()
        if not out:
            out = line
    out = re.sub(r"[A-Za-zÀ-ÿ-]{6,}", lambda m: _slip(m.group(0)) or m.group(0), out)
    out = SPACED.sub(lambda m: ", ".join([m.group(1)] + m.group(2).split()), out)
    out = re.sub(r"  +", " ", out)
    # a request written without its question mark ("le broadcast de 10.0.5.77/21", "mss pour une mtu de 1500")
    if out.strip() and not re.search(r"[?:.!]\s*$", out) and len(out.split()) <= 25:
        out = out.rstrip() + " ?"
    return out


def normalize(text):
    """(the text read as standard writing, whether anything changed); pasted data is left as given."""
    if not text:
        return text, False
    lines = text.split("\n")
    out = [ln if _data_line(ln) else _line(ln) for ln in lines]
    new = "\n".join(out)
    return new, new != text
