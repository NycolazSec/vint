"""Questions people often ask, one card each in vint/data/questions, with the official page each answer rests on.

"Can two programs use the same port?", "why can I ping my server but not ssh to it?": nothing is to be calculated, and
no service's card says it. A card is found by the words of the question: each line of `asks` has to be there, in any
order, and none of `unless`. Words and not whole sentences, so that a question put another way finds the same card; when
two cards fit, the one that asks for more is taken, and when that does not settle it, none is.

The answer is quoted as written. It is found among cards, not worked out: the page says so ("sourced")."""
import functools
import math
import re

from vint.family import fold
from vint.solve.base import Solution, Statement

NEAR = 0.2  # share of what the question says, by weight, that a card has to have to be offered as close to it; half when it meets all its lines but one
LEAST = 0.8  # and how close to the best one the others have to be
MAX = 420  # letters: a long story holds the words of many cards
ASKS = (r"\?|\b(?:hows?|whys?|whats?|which|whos?|when|wheres?|can|could|do|does|is|are|should|will|would|must|need|want|help|comment|pourquoi|quel\w*|quoi|que|qui|ou|combien|est-ce|puis-je|peut|peux|peuvent|"
        r"dois|doit|faut|faire|aide|normal|possible|marche|serai\w*|veux|voudrais|sinon|but|mais|cannot|can't|fails?|errors?|erreur|says|dit|refused?|refusee?|pourtant|rien|nothing|times out|arrive pas|j'ai|i (?:get|got|lose|lost)|perd\w*|disappears?|am i|(?:slower|faster) than|vs|versus|over and over|keeps|randomly)\b")


# typed as in a search engine, with no question word: "open a port on linux", "scanner mon réseau local"
SHORT = r"\s*(?:open|block|allow|set|change|restart|install|scan|test|check|configure|enable|disable|flush|find|lower|reduce|host|ouvrir|bloquer|autoriser|mettre|changer|redemarrer|installer|scanner|tester|verifier|configurer|activer|desactiver|vider|trouver|baisser|heberger|securiser|acceder|access|reach|joindre|secure|passer|reduire|relancer|transformer|proteger|protect|connect|connecter|share|partager|generate|generer|copy|copier|add|ajouter|reset|factory|reinitialiser|create|creer|install)\b(?:\s+\S+){1,8}\s*$"
END = r"(?!\w|-(?!(?:t-)?(?:il|ils|elle|elles|on|tu|je|ce|nous|vous|moi|le|la|les)\b))"  # "faut-il" and "dois-je" are "faut" and "dois"


# or the bare words, "imprimante hors ligne", "mail server ports": nobody speaks in them, and nothing is told
BARE = r"(?!.*\b(?:i|we|you|he|she|it|they|my|the|this|je|j|on|nous|tu|il|elle|ils|mon|ma|mes|le|la|les|ce|cette|was|were|has|had|est|sont|a|an|un|une)\b)\s*[\w.'-]+(?:\s+[\w.'-]+){1,5}\s*$"


def _pattern(line):
    """"forward*|port" as a pattern: the words themselves, `*` for any ending. Signs are taken as they are."""
    out = []
    for w in line.split("|"):
        p = re.escape(w).replace(r"\*", r"[\w'-]*")
        out.append((r"(?<![\w-])" if w[:1].isalnum() else "") + p + (END if w[-1:].isalnum() else ""))
    return re.compile("|".join(out))


# "how do I block a program in the Windows firewall" has every word of the card that lets one in
AGAINST = re.compile(r"\b(?:block|blocks|blocking|stop|stopping|prevent\w*|deny|forbid|disable|disabling|close|closing|remove|removing|get rid of|"
                     r"bloquer?|bloquez|empecher?|interdire|interdis|fermer?|couper?|desactiver?|supprimer?|retirer?|enlever?|arreter?)\b")


def _opposite(f, card):
    """Whether a question wants to keep something out, or to undo it, when the questions of the card never do."""
    own = " ".join(sum(card["examples"].values(), []) + card["asks"])
    return bool(AGAINST.search(f)) and not AGAINST.search(fold(own))


@functools.lru_cache(maxsize=1)
def cards():
    from vint.without import _files
    return [(c, [_pattern(x) for x in c["asks"]], _pattern(c["unless"]) if c.get("unless") else None) for c in _files("questions")]


def _words(text):
    """The words that say what a text is about, cut to five letters: "forwarded" and "forwarding" are one."""
    from vint.cli import STOP
    from vint.host import ask, unread
    return {w[:5] for w in re.findall(r"[a-z][a-z0-9-]{2,}", re.sub(r"[’']", " ", fold(text))) if not (w in STOP or w in ask.FILLER or w in unread.PLAIN or w in SMALL)}


SMALL = frozenset("but gets get got put puts wants want says asks mis ran ain isn don doesn didn couldn wouldn aren wasn ideas idea fine thing things mets met mais pas une des".split())


@functools.lru_cache(maxsize=None)
def _vocabulary(card, lang):
    """The words of a card, those of its questions and of its answer."""
    c = next(c for c, _, _ in cards() if c["id"] == card)
    return frozenset(_words(" ".join(c["examples"].get(lang, []) + c["answer"][lang] + c["asks"]).replace("|", " ")))


ADDRESS = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"


def _another_one(f, card):
    """Whether the question names a port, or an address, other than the one the card takes as its example (`example_value`):
    asked to open 443 on Debian, nobody wants the command that opens 8080."""
    given = card.get("example_value")
    if not given:
        return False
    said = {n for m in re.finditer(r"\bports? (?:n(?:umber|umero)? )?((?:\d{1,5}(?:, | and | et | or | ou |/)?)+)", f) for n in re.findall(r"\d+", m[1])}
    at = set(re.findall(ADDRESS, f))
    return bool((at if "." in given else said) - {given})


def _elsewhere(f, card, lang):
    """Whether most of the question speaks of things the card does not: "20 computers go out through one IP and visit the
    same website" has the words of "two websites on one address", and asks something else."""
    said = _words(f)
    left = said - _vocabulary(card, lang)
    return len(left) >= 4 and 2 * len(left) > len(said)


def near(question, lang, most=3):
    """The questions the cards answer that are closest to this one, best first: offered when none answers it.

    Two signs: the share of its words a card has, the rare ones counting more, and how many of the card's lines (`asks`)
    are met. All but one is the usual case of a question put another way."""
    k, said, f = lang.upper(), _words(question), _flat(question)
    if not said:
        return []
    known = [(c, asks, _words(" ".join(c["examples"][k] + c["asks"]).replace("|", " "))) for c, asks, _ in cards() if c["examples"].get(k) and k in c["answer"]]
    seen = lambda w: sum(w in v for *_, v in known)  # noqa: E731
    weight = {w: math.log(1 + len(known) / (seen(w) or 1)) for w in said}  # a word no card has weighs as much as the rarest one
    total, scored = sum(weight.values()), []
    for c, asks, v in known:
        share, met = sum(weight[w] for w in said & v) / total, sum(1 for p in asks if p.search(f))
        if share >= (NEAR / 2 if met >= len(asks) - 1 else NEAR) and (len(said & v) >= 2 or met >= len(asks) - 1):
            scored.append((share + met / len(asks), max(c["examples"][k], key=lambda e: len(said & _words(e)))))  # said the closest way
    scored.sort(key=lambda x: -x[0])
    return [q for s, q in scored if s >= LEAST * scored[0][0]][:most]


def _flat(question):
    return re.sub(r"\s*\|\s*", " ", fold(question).replace("’", "'"))  # "open|filtered": two words


def found(question, lang):
    """The card that answers a question, or None."""
    f = _flat(question)
    if len(f) > MAX or f.count("\n") > 6 or not re.search(ASKS, f) and not re.match(SHORT, f) and not re.match(BARE, f):
        return None
    fits = [(len(asks), c) for c, asks, unless in cards() if lang.upper() in c["answer"] and all(p.search(f) for p in asks) and not (unless and unless.search(f))]
    if not fits:
        return None
    most = max(n for n, _ in fits)
    best = [c for n, c in fits if n == most]
    return best[0] if len(best) == 1 and not _opposite(f, best[0]) and not _another_one(f, best[0]) and not _elsewhere(f, best[0]["id"], lang.upper()) else None


def answer(question, lang):
    """The Solution that quotes a card, or None."""
    c = found(question, lang)
    if c is None:
        from vint.solve import figures
        return figures.meaning(question, lang)
    fr = lang == "fr"
    said = [Statement("\n\n".join(c["answer"][lang.upper()]), "RETRIEVED_FACT", c["source"][0]), Statement(("\nSource : " if fr else "\nSource: ") + ", ".join(c["source"]), "RETRIEVED_FACT", c["source"][0])]
    r = Solution("question", said, method="card", checked="quoted from the card, not worked out", lang=lang, status="sourced")
    r.reader, r.knowledge, r.ignored = "faq", "", []
    r.data = {"card": c["id"], "used": []}
    return r
