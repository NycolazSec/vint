"""What a solved exercise is: its result, how it was found, and where each statement comes from.

Origins (each statement of an answer has one):
    USER_INPUT      given in the question: taken as it is, never looked up online
    CALCULATED      computed here, and computed again another way
    INFERRED        follows from the statements before it
    ASSUMPTION      a convention Vint chose, said as such
    RETRIEVED_FACT  read in a document (vint/rag.py) or an official source
    UNKNOWN         missing: asked for, never guessed
"""
import re
from dataclasses import dataclass, field
from fractions import Fraction

from vint.family import fold
from vint.solve.num import words_to_digits

ORIGINS = ("USER_INPUT", "CALCULATED", "INFERRED", "ASSUMPTION", "RETRIEVED_FACT", "UNKNOWN")


def plain(x):
    """The same with what JSON knows: a fraction becomes a number when it is one, else "2/3"."""
    if isinstance(x, dict):
        return {str(k): plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set, frozenset)):
        return [plain(v) for v in x]
    if isinstance(x, Fraction):
        return int(x) if x.denominator == 1 else str(x)
    return x if x is None or isinstance(x, (bool, int, float, str)) else str(x)


@dataclass
class Statement:
    text: str
    origin: str = "CALCULATED"
    basis: str = ""  # what it rests on: a premise, a rule, a document


@dataclass
class Solution:
    kind: str  # arithmetic, equation, graph, subnet, transfer...
    statements: list
    value: object = None  # the result itself, when it is one thing
    data: dict = field(default_factory=dict)  # what was read in the question
    missing: list = field(default_factory=list)  # what is needed and not given
    topology: object = None  # vint.topology.Topology
    simulation: dict = None  # what the engine found on it, for the drawing
    ignored: list = field(default_factory=list)  # numbers of the question the calculation does not use
    knowledge: str = ""  # the part of the question that is not an exercise
    method: str = ""  # the tool used
    checked: str = ""  # how the result was checked
    lang: str = "fr"

    @property
    def complete(self):
        return not self.missing

    @property
    def text(self):
        return "\n".join(s.text for s in self.statements if s.text)

    def as_dict(self):
        """For the diagnostic view and the measures."""
        v = self.value
        d = {"kind": self.kind, "value": str(v) if v is not None else None, "method": self.method, "checked": self.checked,
             "missing": self.missing, "ignored": self.ignored, "knowledge": self.knowledge, "data": plain({k: v for k, v in self.data.items() if k != "used"}),
             "statements": [{"text": s.text, "origin": s.origin, "basis": s.basis} for s in self.statements]}
        return d


def S(kind, lang, *statements, **kw):
    return Solution(kind, [Statement(*s) if isinstance(s, tuple) else Statement(s) for s in statements if s], lang=lang, **kw)


def need(kind, lang, what_fr, what_en, method="", data=None):
    """The exercise is understood, one thing is missing: say which."""
    fr = lang == "fr"
    text = (f"Il me manque une donnée pour calculer : **{what_fr}**. Elle n'est pas indiquée dans ta question. Donne-la-moi et je fais le calcul."
            if fr else f"One thing is missing to compute this: **{what_en}**. Your question does not give it. Tell me and I will do the calculation.")
    return Solution(kind, [Statement(text, "UNKNOWN")], missing=[what_fr if fr else what_en], method=method, lang=lang, data=data or {})


class Q:
    """A question, ready to read: its text, the same with number words as digits, and folded."""

    def __init__(self, text, lang="fr", previous=()):
        self.raw, self.lang, self.fr = text, lang, lang == "fr"
        t = text.replace("œ", "oe").replace("Œ", "Oe").replace("æ", "ae").replace("’", "'").replace("\u00a0", " ").replace("\u202f", " ")
        self.text = words_to_digits(re.sub(r"\s+", " ", t).strip())
        self.fold = fold(self.text)
        if len(self.fold) != len(self.text):  # positions must match
            self.fold = self.text.lower()
        self.previous = list(previous)

    def has(self, pattern):
        return re.search(pattern, self.fold)

    def t(self, fr, en):
        return fr if self.fr else en
