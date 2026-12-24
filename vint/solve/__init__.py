"""Exercises solved by calculation, not by the neural model.

solve(question, history, lang) reads a question and returns a Solution, or None
when it is not an exercise. It takes about a millisecond, never goes online,
never calls the model and never runs code. What it does:

  1. classifies: a network to compute, an operation, an equation, a transfer...
     and the part that asks for knowledge ("explique IS-IS"), kept apart;
  2. extracts the data, each with its origin (vint/solve/base.py);
  3. computes with one deterministic tool, checked a second way;
  4. names what is missing instead of guessing it;
  5. keeps the thread: "et à 100 Mb/s ?", "divise ce résultat par 5", "coupe B-C".

Readers are tried from the most specific to the most general; each one gives
up (None) when the question does not have its structure. A question no reader
takes goes to the usual pipeline (vint/reasoning.py), unchanged.
"""
import re
from fractions import Fraction

from vint.chat_format import detect_lang
from vint.family import fold
from vint.solve import graph, logic, maths, more, netcalc, relations, words
from vint.solve.base import ORIGINS, Q, S, Solution, Statement  # noqa: F401
from vint.solve.expr import ExprError
from vint.solve.num import CLOCK, NUMBER, UNITS, number, quantities, words_to_digits
from vint.topology import Topology, TopologyError

MAX_QUESTION = 20000
READERS = [
    maths.expression, maths.rounding, maths.as_fraction, maths.equality, netcalc.addressing, netcalc.ospf_cost, netcalc.flows, netcalc.sizes, netcalc.counts, netcalc.latency, netcalc.loss_rate, maths.bases, more.matrices, more.complexes, more.vectors, maths.limits, maths.sequences, maths.usual_function, maths.functions, maths.equations,
    maths.integers, more.decibels, more.independent, more.counting, more.probability, more.geometry, maths.stats, relations.power_in_resistance, more.conversion, maths.percentages, relations.relation, words.word_problem,
    logic.ordering, logic.implication, logic.syllogism,
]
KNOW = (r"\b(?:explique|expliquer|expliquez|explain|c'est quoi|qu'est[- ]ce que?|comment (?:fonctionne|marche|ca marche)|how does|how do|what does|a quoi sert|definis|definition|define|describe|decris|presente|parle[- ]moi|tell me about|rappelle|what is an?|quel est le role|what is the role)\b")
SELF = r"\b(?:tes|ton|ta|vos|votre|le|ces|les|your|the|each|chaque) (?:calculs?|raisonnement|reponses?|etapes?|demarche|resultats?|choix|reasoning|calculations?|answers?|steps?|work|result)\b"


MANNER = re.compile(r",?\s*\b(?:avec (?:tes|vos) (?:propres )?mots|(?:in|with) your own words|s'il (?:te|vous) pla[iî]t|please)\b,?\s*", re.I)  # how to say it, not what it is about


def split_knowledge(question):
    """(the part that asks for knowledge, the rest): the first goes to the documents, with none of the exercise's values."""
    parts = re.split(r"(?<=[.?!;])\s+|,?\s+(?=(?:puis|then|ensuite|et calcule|and (?:compute|calculate|find|what|how|which)|et (?:trouve|quel(?:le)?s?|combien))\b)", question.strip())
    know, rest = [], []
    for p in parts:
        f = fold(p)
        ok = re.search(KNOW, f) and not re.search(SELF, f) and not re.search(r"\d", re.sub(r"\b(?:ipv[46]|802\.\w+|layer \d|couche \d|ospfv\d|ripv\d|rfc ?\d+|sha-?\d+|http/\d)\b", "", f))
        (know if ok and not graph.pairs_in(graph.devices_folded(graph.mask_protocols(p))) else rest).append(p)
    return re.sub(MANNER, " ", " ".join(know)).strip(" ,"), " ".join(rest).strip(" ,")


def last_topology(history):
    """The network the conversation is about: the last one drawn (with what was changed by hand on the drawing)."""
    for turn in reversed(history or []):
        for s in reversed(turn.get("assistant") or []) if isinstance(turn.get("assistant"), list) else []:
            if isinstance(s, dict) and isinstance(s.get("topology"), dict):
                try:
                    return Topology.load(s["topology"])
                except TopologyError:
                    return None
    return None


def user_turns(history):
    return [str(t["user"]) for t in history or [] if "user" in t]


def solve(question, history=(), lang=None):
    """The Solution of an exercise, or None. Never raises on a question."""
    if not question or len(question) > MAX_QUESTION:
        return None
    lang = lang or detect_lang(question, "fr")
    try:
        return _solve(question, list(history or []), lang)
    except (ExprError, TopologyError, ValueError, ZeroDivisionError, ArithmeticError, AssertionError, RecursionError, KeyError, IndexError, TypeError, AttributeError):
        return None  # a reader that stumbles is no answer; the usual pipeline takes the question


def _solve(question, history, lang):
    know, rest = split_knowledge(question)
    r = what_if(question, history, lang)
    if r is not None:
        r.knowledge = know
        return r
    if know and not rest:
        r = network(question, history, lang) if last_topology(history) is not None else None
        return r
    r = network(question, history, lang, know)
    if r is None:
        r = one(question, lang) if not know else (one(rest, lang) or one(question, lang))
    if r is None:
        r = follow_up(question, history, lang)
    if r is None:
        return None
    if not hasattr(r, "reader"):
        r.reader = ""
    r.knowledge = "" if r.reader == "configuration" and re.search(netcalc.DIAG, fold(know)) else know  # "c'est quoi le problème ?" asks for the check, not for documents
    if not r.data.get("question") and skipped(rest or question, r):
        return None  # a wrong answer is worse than none
    r.ignored = unused(rest or question, r)
    return r


WHAT_IF = re.compile(r"(?<=[?.!])\s+(?=(?:et si|et avec|et (?:a|pour|sur|en) |what if|and if|and with|and (?:at|over|for) |what about)\b)", re.I)


def what_if(question, history, lang):
    """"Combien de temps ? Et si le débit double ?": two questions, the second about the first."""
    m = None
    for m in WHAT_IF.finditer(question):
        pass
    if m is None:
        return None
    first, then = question[:m.start()].strip(), question[m.end():].strip()
    a = _solve(first, history, lang)
    if a is None or not a.complete:
        return None
    if a.kind == "graph" and re.search(graph.DOWN, fold(then)):
        return None  # read whole: the network before and after the failure
    past = history + [{"user": first}, {"assistant": [{"text": a.text}] + ([{"topology": a.topology.to_dict()}] if a.topology else [])}]
    b = _solve(then, past, lang)
    if b is None:
        return None
    b.statements = a.statements + [Statement(f"**{then.rstrip(' ?')} ?**" if lang == "fr" else f"**{then.rstrip(' ?')}?**", "USER_INPUT")] + [s for s in b.statements if s.text not in {x.text for x in a.statements}]
    b.data = {**b.data, "first": a.data}
    return b


ADVICE = r"\bpourquoi\b|\bwhy\b|\bque faire\b|\bdois-je\b|\bfaut-il\b|\bshould i\b|\blequel\b|\blaquelle\b"


def one(question, lang):
    q = Q(question, lang)
    r = netcalc.configuration(q)  # before the advice rule: "pourquoi je n'ai pas Internet ?" with the settings is a check
    if r is not None:
        r.reader = "configuration"
        return r
    if q.has(ADVICE) and not q.has(r"\bcombien|\bhow (?:many|much|long)|\bquel|\bwhat (?:mss|mtu|mask|prefix|size)|\bwhich (?:prefix|mask)"):
        return None
    if not re.search(r"\d|\bs'il|\bderive|\bderivative|\bprimitive|\bintegrale?|\blimite?\b|\bsi\b|\bif\b|\btous\b|\ball\b|\bplus\b|\bthan\b|\baucun|\bquand\b|[=√π]", q.fold) and not re.search(r"combien|how (?:many|long|much)|quel|what", q.fold):
        return None
    for reader in READERS:
        try:
            r = reader(q)
        except (ExprError, ValueError, ZeroDivisionError, ArithmeticError, KeyError, IndexError, TypeError, AttributeError):
            continue
        if r is not None:
            r.reader = reader.__name__
            return r
    return None


def network(question, history, lang, know=""):
    old = last_topology(history)
    if old is None:  # a conversation without drawings: read again from its messages
        for t in user_turns(history)[-8:]:
            top, _ = graph.read(t, old, lang)
            old = top if top is not None else old
    top, turn = graph.read(question, old, lang)
    if top is None or not top.nodes:
        return None
    if old is not None and not turn.changes:
        # nothing about this network: a new subject, unless a path or its weak points are asked
        about = turn.asks & {"compare", "weak", "isolated"} or "path" in turn.asks and (graph.ends_in(graph.devices_folded(graph.mask_protocols(question)), old, loose=len(question.split()) <= 8) or re.search(r"\b(?:chemin|path|trafic|traffic|route)\b", fold(question)) and len(question.split()) <= 14 and top.source)
        if not about or re.search(KNOW, fold(question)) and not turn.asks & {"compare", "weak", "isolated"} and not graph.ends_in(graph.devices_folded(question), old):
            return None
    if old is None and not (turn.asks & {"path", "weak", "isolated", "draw", "compare"}):
        return None
    if not top.links and not (turn.asks & {"draw"}) and old is None:
        return None
    r = graph.answer(top, turn, lang, had=old is not None)
    r.reader = "network"
    return r


# ------------------------------------------------------------------ the thread of a conversation
ON_RESULT = (r"\b(?:ce|le|cet|au|du|de ce|this|that|the|previous|dernier) (?:resultat|nombre|total|chiffre|result|number|answer)\b|\bca\b|\bcela\b|\bit\b|\bon (?:y )?(?:ajoute|retire|enleve|multiplie|divise)|\b(?:ajoute|retire|enleve|soustrais|multiplie|divise|add|subtract|multiply|divide)(?:-(?:lui|y|le))?\b")
OPS = [(r"\b(?:ajout\w*|add|plus)\b", "+"), (r"\b(?:retir\w*|enlev\w*|soustra\w*|subtract|moins|minus|take away)\b", "-"), (r"\b(?:multipli\w*|multiply|times|fois)\b", "*"), (r"\b(?:divis\w*|divide)\b", "/")]


def follow_up(question, history, lang):
    """"Et à 100 Mb/s ?": the previous question again, with what changes; "divise ce résultat par 5"."""
    turns = user_turns(history)
    if not turns or len(question.split()) > 16:
        return None
    f = fold(words_to_digits(question.replace("’", "'")))
    before, base = None, None
    for i in range(len(turns) - 1, max(-1, len(turns) - 7), -1):
        past = [{"user": t} for t in turns[:i]]
        text = resolved(turns, i)
        r = _solve(turns[i], past, lang if detect_lang(turns[i], lang) == lang else detect_lang(turns[i], lang))
        if r is not None and r.kind != "graph":
            before, base = r, text
            break
    if before is None:
        return None
    # "et si le débit double ?", "la moitié"
    k = scaled(base, question, lang)
    if k is not None:
        r = one(k, detect_lang(base, lang))
        if r is not None:
            r.data["question"] = k
            r.lang = lang
            return r
    # an operation on the last result
    op = next((o for p, o in OPS if re.search(p, f)), None)
    nums = [number(x, lang) for x in re.findall(rf"(?<![\w.,])({NUMBER})(?![\w%])", f)]
    if op and len(nums) == 1 and isinstance(before.value, Fraction) and re.search(ON_RESULT, f) and not quantities(question, lang):
        if op == "/" and nums[0] == 0:
            return maths.computed(Q(question, lang), "1/0")
        v = before.value
        s = f"({v.numerator}/{v.denominator})" if v.denominator > 1 else f"({v.numerator})" if v < 0 else str(v.numerator)
        n = f"({nums[0].numerator}/{nums[0].denominator})" if nums[0].denominator > 1 else str(nums[0].numerator)
        r = maths.computed(Q(question, lang), f"{s}{op}{n}")
        r.data["previous"] = str(v)
        return r
    new = replaced(base, question, lang)
    if new is None:
        return None
    r = one(new, detect_lang(base, lang))
    if r is not None:
        r.data["question"] = new
        r.lang = lang
    return r


def resolved(turns, i):
    """The whole question a turn stands for: "Et à 100 Mb/s ?" after "10 Go à 1 Gb/s ?" is the first with 100 Mb/s."""
    text = turns[0]
    for t in turns[1:i + 1]:
        lang = detect_lang(t, "fr")
        if one(t, lang) is not None:
            text = t
            continue
        new = replaced(text, t, lang)
        text = new or t
    return text


TIMES = [(r"\bdouble|\btwice\b|\b2 fois plus (?!lent|petit|court)|\bfois 2\b|\bmultipli\w+ par 2\b", 2), (r"\btripl|\b3 fois plus (?!lent|petit|court)|\bthree times\b", 3), (r"\bquadrupl", 4), (r"\bmoitie\b|\bhal(?:f|ves?|ved)\b|\bdivis\w+ par 2\b|\b2 fois (?:moins|plus (?:lent|petit|court))", Fraction(1, 2))]
DIMS = [("rate", r"debit|bande passante|\blien\b|vitesse|bandwidth|\brate\b|\blink\b|speed|throughput"), ("speed", r"vitesse|speed"), ("data", r"taille|fichier|volume|donnees|size|\bfile\b|\bdata\b"), ("time", r"duree|temps|delai|latence|\brtt\b|\btime\b|delay|latency"), ("length", r"distance|longueur|length"),
        ("voltage", r"tension|voltage"), ("current", r"intensite|courant|current"), ("resistance", r"resistance"), ("power", r"puissance|power"), ("money", r"prix|cout|price|cost")]


def scaled(base, message, lang):
    """The earlier question with one quantity doubled, halved..."""
    f = fold(words_to_digits(message))
    k = next((v for p, v in TIMES if re.search(p, f)), None)
    b = words_to_digits(base)
    if k is None:
        return None
    for dim, p in DIMS:
        same = [y for y in quantities(b, lang) if y.dim == dim]
        if re.search(p, f) and len(same) == 1:
            y = same[0]
            v = y.given * k
            m = re.match(rf"\s*({NUMBER})", b[y.start:y.end])
            if not m or v.denominator not in (1, 2, 4, 5, 8, 10, 20, 25, 40, 50, 100):
                return None
            s = str(v.numerator) if v.denominator == 1 else f"{float(v):g}".replace(".", "," if lang == "fr" else ".")
            return b[:y.start] + b[y.start:y.end].replace(m.group(1), s, 1) + b[y.end:]
    return None


ROLE = {"largeur|large|width|wide": 1, "longueur|long|length": 0, "hauteur|haut|height": -1, "rayon|radius": 0}


def replaced(base, message, lang):
    """The earlier question with the value the message changes, or None when nothing matches."""
    b, m = words_to_digits(base), words_to_digits(message.replace("’", "'"))
    f = fold(m)
    qs = quantities(m, lang)
    out = b
    if len(qs) >= 1:
        for x in qs:
            same = [y for y in quantities(out, lang) if y.dim == x.dim]
            if not same:
                if len(qs) == 1 and re.search(r"^(?:et |and |mais |but |avec |with |si |if |what if |et si |c'est |it is |it's |le |la |the |\d)", f) and not re.search(r"\?\s*\S", b):
                    out = f"{out.rstrip(' ?.')} ({m[x.start:x.end]}) ?"  # the missing value: "10 Go" after "how long at 1 Gb/s?"
                    continue
                return None
            y = same[0]
            nth = re.search(r"\b(premier|premiere|first|1er|1ere|deuxieme|second|seconde|2e|2eme|2nd|troisieme|third|3e|3eme|3rd|quatrieme|fourth|4e|dernier|derniere|last)\b(?= (?:lien|link|saut|hop|routeur|router|debit|rate|troncon|segment|serveur|server|fichier|file|disque|disk|composant))", f)
            if nth and len(same) > 1:
                i = {"p": 0, "f": 0, "1": 0, "d": 1, "s": 1, "2": 1, "t": 2, "3": 2, "q": 3, "4": 3, "l": -1}[nth.group(1)[0]]
                i = 3 if nth.group(1) == "fourth" else -1 if nth.group(1).startswith("dernier") else i
                if i >= len(same):
                    return None
                y = same[i]
                out = out[:y.start] + m[x.start:x.end] + out[y.end:]
                continue
            for p, k in ROLE.items():
                if re.search(rf"\b(?:{p})\b", f):
                    y = same[k] if -len(same) <= k < len(same) else same[0]
            old = re.search(rf"(?:au lieu de|instead of|pas) ", f)
            if len(same) > 1 and not old and not re.search("|".join(ROLE), f) and x.dim != "percent" and len({z.value for z in same}) > 1 and not _same_word(b, m, same, x):
                return None
            y = _same_word(b, m, same, x) or y
            out = out[:y.start] + m[x.start:x.end] + out[y.end:]
        return out
    p = re.findall(r"(?<![\w.])/\s?(\d{1,3})(?![\d.])", m)
    if p and re.search(r"/\s?\d{1,3}(?![\d.])", out):
        return re.sub(r"/\s?\d{1,3}(?![\d.])", "/" + p[0], out, count=1)
    ip = re.findall(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", m)
    if len(ip) == 1 and re.search(r"\d+\.\d+\.\d+\.\d+", out):
        return re.sub(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?" if "/" in ip[0] else r"\d+\.\d+\.\d+\.\d+", ip[0], out, count=1)
    v = re.search(r"\bipv([46])\b", f)
    if v and not re.search(r"\d", f.replace(v.group(0), "")):
        return re.sub(r"IPv[46]", f"IPv{v.group(1)}", out, flags=re.I) if re.search(r"ipv[46]", out, re.I) else f"{out.rstrip(' ?.')} (IPv{v.group(1)}) ?"
    n = re.findall(rf"(?<![\w.,])({NUMBER})(?![\w%])", m)
    if len(n) == 1 and re.search(r"^(?:et |and |mais |but |what (?:if|about) |si |if |pour |for |avec |with |\d)", f):
        # the number before the same word ("8 routeurs" after "6 routeurs"), else the only one there is
        noun = re.search(rf"{re.escape(n[0])}\s+([a-z]+)", f)
        fb = fold(out)
        spots = [x for x in re.finditer(rf"(?<![\w.,/])({NUMBER})(?![\w%.]|\.\d)", fb if len(fb) == len(out) else out)]
        if noun:
            hit = [x for x in spots if re.match(rf"\s+(?:\w+ )?{re.escape(noun.group(1)[:5])}", fb[x.end():])]
            spots = hit or spots
        if len(spots) == 1:
            return out[:spots[0].start()] + n[0] + out[spots[0].end():]
        var = re.search(r"\b(mtu|mtbf|mttr|vlan)\b", f)
        if var:
            hit = [x for x in spots if var.group(1) in fb[max(0, x.start() - 14):x.start()]]
            if len(hit) == 1:
                return out[:hit[0].start()] + n[0] + out[hit[0].end():]
    return None


def _same_word(b, m, same, x):
    """Among several values of the same kind, the one the message names ("le premier lien", "la remise")."""
    near = set(re.findall(r"[a-z]{4,}", fold(m[max(0, x.start - 40):x.start] + " " + m[x.end:x.end + 25]))) - {"avec", "pour", "with", "what", "then"}
    hits = [y for y in same if near & set(re.findall(r"[a-z]{4,}", fold(b[max(0, y.start - 25):y.start] + " " + b[y.end:y.end + 25])))]
    return hits[0] if len(hits) == 1 else None


def skipped(question, r):
    """A number left out of a sentence whose other numbers were used: the exercise was not read whole.

    A number in a sentence of its own ("the router weighs 12 kg") is only noise and is reported in the
    diagnostic; one in the middle of the data is not."""
    if r.missing or r.kind == "logic" or r.reader in WHOLE:
        return []
    lang = r.lang
    text = words_to_digits(question)
    flat = re.sub(r"(?<=\d)[\u00a0\u202f ,](?=\d{3}(?!\d))", "", r.text)
    seen = set()
    for x in re.findall(r"\d+(?:[.,]\d+)?", r.text) + re.findall(r"\d+(?:[.,]\d+)?", flat):
        v = number(x, lang)
        if v is not None:
            seen |= {v, v / 100, v / 1000, v * 1000} | ({v / 60, v * 60, v / 3600, v * 3600} if r.kind in ("transfer", "motion", "electricity", "latency") else set())
            if 0 < v < 3:  # a coefficient: 0.7 is 70 % or 30 % off, 1.2 is +20 %
                seen |= {v * 100, abs(1 - v), abs(1 - v) * 100}
            elif v <= 100:
                seen.add(100 - v)
    if r.kind == "graph":
        seen |= {Fraction(x[2]) for x in r.data.get("links", []) if x[2] is not None} | {Fraction(len(r.topology.nodes)), Fraction(len(r.topology.links))}
        seen |= {Fraction(str(x.latency_ms)) for x in r.topology.links if x.latency_ms is not None}
    seen |= {Fraction(str(x)) if not isinstance(x, Fraction) else x for x in r.data.get("used", [])}
    dims = {}
    for x in quantities(text, lang):
        dims[x.dim] = dims.get(x.dim, 0) + 1
    seen |= {Fraction(k) for k in dims.values() if k > 1}  # "three links of 5, 12 and 8 ms"
    text = CLOCK.sub(" ", text)
    out, read = [], []
    for s in re.split(r"(?<=[.?!;])\s+(?=[A-ZÀ-Ý0-9])", text):
        rest = NAMED_NUMBER.sub(" ", s)
        if r.kind not in ("word problem", "percent", "equation"):  # "by 4 technicians": nothing a network calculation uses
            rest = re.sub(rf"(?i)(?<![\w.,/-])\d+ (?=(?:{BYSTANDERS})\b)", " ", rest)
        ns = [x for x in re.findall(rf"(?<![\w.,/-])({NUMBER})(?![\w/]|[.,]\d)", rest)]
        vals = [(x, number(x, lang)) for x in ns]
        lost = [x for x, v in vals if v is not None and v not in seen]
        kept = [x for x, v in vals if v is not None and v in seen]
        if r.kind == "graph":
            kept = kept if re.search(r"\bcout|\bcost|\bmetri|[A-Za-z]\d*-[A-Za-z]", fold(s)) or graph.pairs_in(graph.devices_folded(s)) else []
        read.append((lost, set(kept)))
    for i, (lost, kept) in enumerate(read):
        elsewhere = set().union(*(k for j, (_, k) in enumerate(read) if j != i)) if len(read) > 1 else set()
        if lost and kept - elsewhere:
            out += lost
    return out


NAMED_NUMBER = re.compile(r"(?i)\b(?:vlans?|n°|numéro|numero|number|id|salle|room|étage|etage|floor|rack|baie|area|aire|zone|ipv|wi-?fi|cat|ospfv|ripv|layer|couche|niveau|en|in|depuis|since|debian|ubuntu|windows|version) ?\d+(?:\.\d+)*\b|\d+\.\d+\.\d+\.\d+(?:/\d+)?|/\d+")
BYSTANDERS = r"chemins?|routes?|itineraires?|itinéraires?|paths?|ways?|technicien\w*|technicians?|employ\w+|personnes?|people|salari\w+|collegues?|collègues?|colleagues?|racks?|baies?|etages?|étages?|floors?|bureaux?|offices?|ans|years?|euros?|kg|cm|metres?|mètres?|meters?|degres|degrés|degrees|fois|times"
WHOLE = {"addressing", "configuration", "clock", "expression", "equations", "functions", "sequences", "equality", "bases", "limits", "sizes", "stats", "matrices", "probability"}  # readers that check it themselves, or show another form of the number


def unused(question, r):
    """The numbers of the question that the answer does not use: said in the diagnostic, never silently mixed in."""
    if r.kind == "graph":
        used = {str(x[2]) for x in r.data.get("links", [])}
    else:
        used = set()
    text = re.sub(r"[\u00a0\u202f ](?=\d{3})", "", r.text)
    seen = set(re.findall(r"\d+(?:[.,]\d+)?", text)) | used
    out = []
    for x in re.findall(rf"(?<![\w.,/-])({NUMBER})(?![\w/]|\.\d)", words_to_digits(question)):
        k = re.sub(r"[\u00a0\u202f ]", "", x)
        if k not in seen and k.replace(",", ".") not in seen and k.replace(".", ",") not in seen:
            out.append(x)
    return out[:12]
