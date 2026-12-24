"""School word problems: gains and losses, equal groups, shares, prices, proportions, a number to find.

Each reader looks for a structure (who has what, what is asked), never for a
known sentence, and gives up when a number of the question has no place in it.
"""
import math
import re
from fractions import Fraction as F

from vint.solve.base import S, need
from vint.solve.expr import written
from vint.solve.num import NUMBER, UNITS, fmt, in_unit, number, quantities

N = rf"((?:{NUMBER}))"
GAIN = r"\baugment|\brises?\b|\brose\b|\bincreas|\bremonte|gagn|recoi|recu|achet|trouv|ajout|mont(?:e|ent)\b|arriv|offr|donne a (?:lui|elle)|rajout|refait|refont|collect|entrent|entre\b|naiss|\bwins?\b|\bwon\b|\bgets?\b|\bgot\b|\bbuys?\b|\bbought\b|\bfinds?\b|\bfound\b|\breceives?\b|\bgain|\badds?\b|\bjoin|\bget on\b|\barrive|\bbakes?\b|\bpicks?\b|\bearns?\b|cueill|empil|\brentre"
LOSE = r"\bbaiss|\bdiminu|\bchut|\bdrops?\b|\bdropped|\bfalls?\b|\bfell\b|\bdecreas|perd|mang|donn|vend|depens|prete|preten|casse|descend|part(?:ent)?\b|quitt|jett|utilis|consomm|enlev|retir|sort(?:ent)?\b|\bvol(?:e|ent)|\bmeur|\bgives?\b|\bgave\b|\bloses?\b|\blost\b|\beats?\b|\bate\b|\bsells?\b|\bsold\b|\bspends?\b|\bspent\b|\bleaves?\b|\bbreaks?\b|\bbroke\b|\bthrows?\b|\bget off\b|\buses?\b|\bused\b|\blends?\b|\blent\b|\bremoves?\b"
HAVE = r"\bavai|\ba\b|\bont\b|\bpossede|\bcompte|\bcontient|\bil y a\b|\bya\b|\bhas\b|\bhad\b|\bhave\b|\bthere (?:are|were|is)\b|\bpart(?:s)? avec\b|\bdispose|\bstarts? with\b|\bcontains?\b"
ASKED = r"combien|\blesquels?\b|\blesquelles\b|quel(?:le)?s? (?:somme|quantite|distance|est|sont|montant|prix|nombre|etait|sera|total|age|annee|heure|duree|part)|how (?:many|old|long)|when|how much|what|which"


def clauses(q):
    """The statement cut into clauses, and the final question."""
    s = q.fold
    parts = [p.strip() for p in re.split(r"(?<=[.?!;])\s+", s) if p.strip()]
    ask = next((p for p in reversed(parts) if "?" in p or re.search(ASKED, p)), "")
    told = " . ".join(p for p in parts if p != ask)
    if not told or not re.search(r"\d", told) or ask and re.search(r"\d", ask):  # the data are in the question itself
        told = " . ".join(p for p in parts)
    return told, ask


def amounts(s, lang):
    return [(m.start(), number(m.group(1), lang), m.end()) for m in re.finditer(rf"(?<![\w.,/]){N}(?![\d/])", s)]


def noun_after(s, end):
    """The thing counted: "12 boîtes de crayons" → boite."""
    m = re.match(r"\s*(?:€|%)|\s*(?:(?:nouveaux|nouvelles|petits|petites|grands|grandes|autres|more|new|red|blue)\s+)?([a-z'-]{2,})", s[end:])
    return singular(m.group(1)) if m and m.group(1) else ""


def singular(w):
    w = w.strip("'-")
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if re.search(r"(?:x|ch|sh)es$", w):
        return w[:-2]
    return w[:-1] if w.endswith("eaux") else re.sub(r"(?:aux)$", "al", w) if w.endswith("aux") and len(w) > 5 else re.sub(r"[sx]$", "", w)


def out(q, v, formula, unit="", note=None, kind="word problem", method="arithmetic"):
    r = written(v, q.lang)
    return S(kind, q.lang, f"{formula} {'' if r.startswith('≈') else '= '}**{r}{' ' + unit if unit else ''}**", note, value=v, method=method)


def w(q, v):
    return fmt(v, q.lang)


NET = r"routeur|router|\blien\b|\bliens\b|\blinks?\b|octet|\bbyte|\bmtu\b|\bmss\b|\bip\b|subnet|sous-reseau|\bport\b|\bports\b|\bvlan|\bms\b|\bttl\b|reseau|network|\bmtbf\b|latence|latency|\bpaquets? (?:ip|tcp|udp|de donnees|perdu|envoy|arriv|recu|par seconde)|\btrames?\b|\bpackets?\b|\bhops?\b|\bsauts?\b|serveur|server|\bbits?\b|masque|\bmask\b|disponib|availab|[kmgt]b/s|\b[kmgt]bps"


def word_problem(q):
    f, lang = q.fold, q.lang
    if re.search(NET, f) or not re.search(ASKED, f):
        return None
    told, ask = clauses(q)
    nums = amounts(told if told != ask else f, lang)
    if not nums:
        return None
    for reader in (number_guess, consecutive, sum_and_gap, heads_and_legs, clock, years, fraction_of, twice_as_many, times_more, more_by, part_of, shared, unit_of, one_of, rate_of, repeated, two_prices, proportion, price, groups, change):
        r = reader(q, told, ask, nums)
        if r is not None:
            return r
    return None


# ------------------------------------------------------------------ "le double d'un nombre augmenté de 5 vaut 21"
def number_guess(q, told, ask, nums):
    f = q.fold
    if not re.search(r"\b(?:un|ce|d'un|quel est (?:ce|le)|a|the) (?:nombre|number)\b", f) or not re.search(r"vaut|egal|obtien|donne|trouve|get|equals?|gives?|\bis\b", f):
        return None
    ops = []
    for m in re.finditer(rf"\bdouble|\btriple|\bquadruple|\bmoitie|\btiers|\bquart|\btwice|\bhalf|(?:multipli\w*|multiply)(?: it)?(?: par| by)? {N}|(?:divis\w*|divide)(?: it)?(?: par| by)? {N}|(?:augment\w*|ajout\w*|plus|add|increased by)(?: de| by)? {N}|(?:diminu\w*|retir\w*|soustrai\w*|enlev\w*|moins|subtract|minus|decreased by)(?: de)? {N}", f):
        t, g = m.group(0), [x for x in m.groups() if x]
        n = number(g[0], q.lang) if g else None
        fixed = {"double": 2, "twice": 2, "triple": 3, "quadruple": 4, "moitie": F(1, 2), "half": F(1, 2), "tiers": F(1, 3), "quart": F(1, 4)}.get(t)
        ops.append(("*", F(fixed)) if fixed else ("*", n) if t.startswith("multipl") else ("/", n) if t.startswith("divi") else ("-", n) if re.match("dimin|retir|soustr|enlev|moins|subtr|minus|decre", t) else ("+", n))
    m = re.search(rf"(?:vaut|egale? a|obtiens?|obtient|donne|trouve|get|equals?|gives?|result is) ?:? ?{N}", f)
    if not ops or not m:
        return None
    k = number(m.group(1), q.lang)
    x = k
    for op, n in reversed(ops):
        if n is None or op in "*/" and n == 0:
            return None
        x = x / n if op == "*" else x * n if op == "/" else x - n if op == "+" else x + n
    y = x
    for op, n in ops:
        y = y * n if op == "*" else y / n if op == "/" else y + n if op == "+" else y - n
    assert y == k
    a, b = F(1), F(0)
    for op, n in ops:
        a, b = (a * n, b * n) if op == "*" else (a / n, b / n) if op == "/" else (a, b + n) if op == "+" else (a, b - n)
    lhs = ("" if a == 1 else written(a, q.lang)) + "x" + (f" {'+' if b > 0 else '−'} {w(q, abs(b))}" if b else "")
    return S("equation", q.lang, q.t(f"Ce nombre est **{written(x, q.lang)}**", f"The number is **{written(x, q.lang)}**"), f"{lhs} = {w(q, k)}, {q.t('donc', 'so')} x = {written(x, q.lang)}", value=x, method="equation", checked="put back into the statement")


PARTS = {"demi": 2, "demis": 2, "moitie": 2, "half": 2, "tiers": 3, "third": 3, "thirds": 3, "quart": 4, "quarts": 4, "quarter": 4, "quarters": 4, "cinquieme": 5, "cinquiemes": 5, "fifth": 5, "fifths": 5, "sixieme": 6, "sixiemes": 6, "huitieme": 8, "huitiemes": 8, "eighth": 8, "eighths": 8, "dixieme": 10, "dixiemes": 10, "tenth": 10, "tenths": 10}


def fraction_of(q, told, ask, nums):
    """ "312 élèves, dont 3/8 sont des filles", "rempli aux trois quarts": the part, or what is left."""
    f = re.sub(rf"(?<![\w.,/])(?:(\d+)|un|une|le|la|a|one)[ -]({'|'.join(sorted(PARTS, key=len, reverse=True))})\b", lambda m: f"{m.group(1) or 1}/{PARTS[m.group(2)]}", q.fold)
    m = re.search(r"(?<![\w./])(\d+)/(\d+)(?![\w/])", f)
    whole = [v for _, v, _ in amounts(re.sub(r"\d+/\d+", " ", f), q.lang)]
    if not m or not int(m.group(2)) or len(whole) != 1 or len(re.findall(r"\d+/\d+", f)) != 1 or f == q.fold and not re.search(r"\d/\d+ (?:d'entre \w+ |des? |du |of (?:the |them )?|sont |are )?[a-z]{2,}", f):
        return None
    if f != q.fold and not re.search(r"\breste|\bleft\b|\bremain|contient|combien|how m|quel", ask or ""):
        return None
    part, n = F(int(m.group(1)), int(m.group(2))), whole[0]
    if re.search(r"\breste|\bleft\b|\bremain|\bne sont pas\b|\bnot\b", ask):
        return out(q, n * (1 - part), f"{w(q, n)} × (1 − {m.group(0)})", method="fraction")
    return out(q, n * part, f"{w(q, n)} × {m.group(1)} / {m.group(2)}", method="fraction")


def clock(q, told, ask, nums):
    """Two times of day, or one and a duration."""
    f = q.fold
    at = [(m.start(), int(m.group(1)) * 60 + int(m.group(2) or 0)) for m in re.finditer(r"(?:\ba|\bat|\bvers|\bde|\bfrom|\bto|\bjusqu'a|\buntil) (\d{1,2}) ?(?:h|:|heures?)(?: ?(\d{2}))?(?!\d)", f) if int(m.group(1)) < 24]
    lasts = re.search(r"(?:dure|durera|duree|lasts?|pendant|for|met|prend|takes?)[^\d.?]{0,20}(?:(\d+) ?(?:h|heures?|hours?)(?: ?(?:et )?(\d{1,2})(?: ?(?:min\w*))?)?|(\d+) ?(?:min\w*))", f)
    hm = lambda m_: f"{m_ // 60} h {m_ % 60:02d}" if m_ >= 60 else f"{m_} min"  # noqa: E731
    if len(at) == 2 and re.search(r"combien de temps|quelle (?:est la )?duree|how long|dure|duration", ask or f):
        d = at[1][1] - at[0][1]
        note = None
        if d < 0:
            d += 1440
            note = (q.t("L'arrivée est le lendemain.", "It ends the next day."), "ASSUMPTION")
        return S("word problem", q.lang, f"{hm(at[1][1])} − {hm(at[0][1])} = **{hm(d)}**" + (f" ({d} min)" if d >= 60 else ""), note, value=F(d * 60), method="clock")
    if len(at) == 1 and lasts and re.search(r"quelle heure|what time|when", ask or f):
        g = lasts.groups()
        d = int(g[2]) if g[2] else int(g[0]) * 60 + int(g[1] or 0)
        back = re.search(r"(?:commence|debut|part|parti|start|begin|leave|left)", ask or "") and re.search(r"(?:arriv|fini|termin|end)", re.sub(re.escape(ask or " "), "", f))
        v = (at[0][1] - d if back else at[0][1] + d) % 1440
        return S("word problem", q.lang, f"{hm(at[0][1])} {'−' if back else '+'} {hm(d)} = **{v // 60} h {v % 60:02d}**", value=F(v * 60), method="clock")
    return None


def sum_and_gap(q, told, ask, nums):
    """Two numbers known by their sum and their difference."""
    f = re.sub(r"\b(?:2|deux|two) (?=nombres|numbers|entiers)", "ces ", q.fold)
    s = re.search(rf"\b(?:somme|sum|total)[^.?\d]{{0,40}}{N}", f)
    d = re.search(rf"\b(?:difference|ecart)[^.?\d]{{0,40}}{N}", f)
    if not s or not d or len(amounts(re.sub(r"\b2 (?=nombres|numbers|entiers)", "", f), q.lang)) != 2 or not re.search(r"\b(?:2|deux|two|ces|these) (?:nombres|numbers|entiers)", f):
        return None
    a, b = number(s.group(1), q.lang), number(d.group(1), q.lang)
    x, y = (a + b) / 2, (a - b) / 2
    assert x + y == a and x - y == b
    return S("equation", q.lang, f"**{written(x, q.lang)}** {q.t('et', 'and')} **{written(y, q.lang)}**", f"({w(q, a)} + {w(q, b)}) / 2 = {written(x, q.lang)} ; {w(q, a)} − {written(x, q.lang)} = {written(y, q.lang)}.", value=[x, y], method="linear system", checked="sum and difference computed again")


def more_by(q, told, ask, nums):
    """ "Son frère a 5 ans de plus qu'elle": a difference between two people or things, one of them known."""
    f = q.fold
    a = amounts(f, q.lang)
    m = re.search(rf"{N} ?(?:€|[a-z]+)?(?: [a-z]+)? (de plus|de moins|more|less|fewer|older|younger|taller|shorter|heavier|lighter)(?: [a-z]+)? (?:que |qu'|than )", f)
    if not m or len(a) != 2 or not re.search(r"\bage\b|combien|how|quel", ask or ""):
        return None
    gap = number(m.group(1), q.lang)
    base = next((v for s, v, _ in a if s != m.start(1)), None)
    subject = re.findall(r"[a-z]{3,}", re.split(r"[.;,]|\bet\b", f[:m.start()])[-1])
    subject = [x for x in subject if x not in ("son", "sa", "ses", "mon", "his", "her", "the", "est", "mesure", "coute", "pese")]
    if base is None or gap is None or not subject:
        return None
    less = m.group(2) in ("de moins", "less", "fewer", "younger", "shorter", "lighter")
    v = base - gap if less else base + gap
    how = f"{w(q, base)} {'−' if less else '+'} {w(q, gap)}"
    if re.search(r"en tout|ensemble|a eux deux|total|together|altogether", ask):
        return out(q, base + v, f"{w(q, base)} + ({how})", method="difference")
    if not any(re.search(rf"\b{x[:6]}", ask) for x in subject) and not re.search(r"\b(?:il|elle|he|she|it)\b", ask):
        return None
    return out(q, v, how, method="difference")


def shared(q, told, ask, nums):
    """ "Trois amis se partagent 72 €": the amount over the number of people."""
    f = q.fold
    a = amounts(f, q.lang)
    if len(a) != 2 or not re.search(r"\bse (?:partag|repartiss)|\bshare\b|\bsplit\b|\bpartag\w+ (?:equitablement )?(?:entre|between)", f) or not re.search(r"chacun|chacune|each|par personne|per person|la part|combien (?:paie|recoit|a)", ask or f):
        return None
    people = r"(?:amis?|personnes?|enfants?|friends?|people|children|kids|collegues|associes|heritiers|freres|soeurs|joueurs|eleves|convives|colocataires|roommates)"
    m = re.search(rf"{N} {people}", f)
    if not m:
        return None
    n = number(m.group(1), q.lang)
    whole = next(v for s, v, _ in a if s != m.start(1))
    return out(q, whole / n, f"{w(q, whole)} / {w(q, n)}", "€" if "€" in f or "euro" in f else "", method="division") if n else None


def one_of(q, told, ask, nums):
    """ "Un paquet de 6 yaourts coûte 2,40 €. Quel est le prix d'un yaourt ?" """
    f = q.fold
    a = amounts(f, q.lang)
    m = re.search(rf"(?:prix|cout|price|cost|coute|costs?|pese|weigh|poids|masse)[^?]*?\b(?:d'une?|de chaque|of (?:one|a|each)|une?|chaque|one|a|each) ([a-z-]{{3,}})(?: [a-z' ]+)?\s*\??\s*$", ask or "")
    if not m or len(a) != 2:
        return None
    thing = singular(m.group(1))
    n = next(((s, v) for s, v, e in a if noun_after(f, e) == thing), None)
    p = next(((s, v, e) for s, v, e in a if n and s != n[0]), None)
    if not n or not p or not n[1] or not re.search(r"cout|cost|vaut|pes|weigh|\ba (?=\d)|for|paie|paye|prix", f):
        return None
    qs = [x for x in quantities(q.text, q.lang) if x.start <= p[0] < x.end]
    unit = "€" if re.match(r" ?(?:€|euro)", f[p[2]:]) else UNITS[qs[0].unit][2] if qs else ""
    return out(q, p[1] / n[1], f"{w(q, p[1])} / {w(q, n[1])}", unit, method="division")


def repeated(q, told, ask, nums):
    """ "15 marches de 17 cm : quelle hauteur ?": the same measure, n times."""
    f = q.fold
    a = amounts(f, q.lang)
    qs = quantities(q.text, q.lang)
    if len(a) != 2 or len(qs) != 1 or qs[0].dim not in ("length", "mass", "time", "volume") or not re.search(r"hauteur|longueur|distance|masse|poids|duree|volume|quantite|combien de temps|total|height|length|weight|how long|how (?:tall|high|heavy|far)|pese", ask or ""):
        return None
    n = next(((s, v, e) for s, v, e in a if not qs[0].start <= s < qs[0].end), None)
    if not n or n[1].denominator != 1 or not re.match(r"\s*[a-z' -]+? (?:de|of|a|chacun[es]*|each|measuring|weighing|pesant|mesurant|durant|lasting)\s*(?:de |of )?$", f[n[2]:qs[0].start]) and not re.search(r"chacun|each|chaque", f):
        return None
    v = n[1] * qs[0].value
    from vint.solve.num import duration
    u = {"length": "m", "mass": "kg", "volume": "L"}.get(qs[0].dim)
    small = in_unit(v, qs[0].unit, q.lang)
    big = duration(v, q.lang) if qs[0].dim == "time" else in_unit(v, u, q.lang)
    shown = f"**{small}**" + (f" (**{big}**)" if big != small else "")
    return S("word problem", q.lang, f"{w(q, n[1])} × {qs[0].show(q.lang)} = {shown}", value=v, method="repeated measure")


def consecutive(q, told, ask, nums):
    """ "Deux nombres consécutifs dont la somme est 47"."""
    f = q.fold
    m = re.search(r"\b(\d+) (?:nombres?|entiers?|numbers?|integers?)[^.?]*?(?:se suivent|consecuti)|\b(\d+) consecutive (?:numbers|integers)", f)
    s = re.search(rf"\b(?:somme|sum|total)[^.?\d]{{0,40}}{N}", f)
    if not m or not s or len(amounts(f, q.lang)) != 2 or re.search(r"\bpairs?\b|\bimpairs?\b|\beven\b|\bodd\b", f):
        return None
    k, v = int(m.group(1) or m.group(2)), number(s.group(1), q.lang)
    if not 2 <= k <= 20 or v is None:
        return None
    first = (v - F(k * (k - 1), 2)) / k
    if first.denominator != 1:
        return S("equation", q.lang, q.t(f"**Impossible** : {k} entiers consécutifs n'ont jamais {w(q, v)} pour somme.", f"**Impossible**: {k} consecutive integers never add up to {w(q, v)}."), method="equation")
    xs = [first + i for i in range(k)]
    assert sum(xs) == v
    return S("equation", q.lang, " ; ".join(f"**{w(q, x)}**" for x in xs), f"n + (n + 1){' + …' if k > 2 else ''} = {w(q, v)}, {q.t('donc', 'so')} n = {w(q, first)}.", value=xs, method="equation", checked="added up again", data={"used": [F(k)]})


LEGS = {"poule": 2, "poulet": 2, "canard": 2, "oie": 2, "autruche": 2, "chicken": 2, "hen": 2, "duck": 2, "bird": 2, "oiseau": 2, "lapin": 4, "vache": 4, "cochon": 4, "mouton": 4, "chevre": 4, "cheval": 4, "chevaux": 4, "chien": 4, "chat": 4, "rabbit": 4, "cow": 4, "pig": 4, "sheep": 4, "goat": 4, "horse": 4,
        "velo": 2, "moto": 2, "voiture": 4, "tricycle": 3, "bike": 2, "bicycle": 2, "motorbike": 2, "car": 4, "camion": 6}


def heads_and_legs(q, told, ask, nums):
    """Two kinds counted together, and their legs or wheels: two equations."""
    f = q.fold
    kinds = [x for x in dict.fromkeys(singular(y) for y in re.findall(r"[a-z]+", f)) if x in LEGS]
    a = re.search(rf"{N} (?:pattes|pieds|jambes|roues|legs|feet|wheels)", f)
    every = amounts(f, q.lang)
    if len(kinds) != 2 or not a or len(every) != 2 or LEGS[kinds[0]] == LEGS[kinds[1]]:
        return None
    legs, heads = number(a.group(1), q.lang), next((v for s, v, _ in every if s != a.start(1)), None)
    if heads is None:
        return None
    (x, p), (y, r) = ((k, LEGS[k]) for k in kinds)
    ny = (legs - p * heads) / (r - p)
    nx = heads - ny
    if ny < 0 or nx < 0 or ny.denominator != 1:
        return S("equation", q.lang, q.t("**Impossible** avec ces nombres : le système n'a pas de solution entière positive.", "**Impossible** with these numbers: the system has no positive whole solution."), method="linear system")
    assert nx * p + ny * r == legs
    want = next((k for k in kinds if re.search(rf"\b{k[:5]}", ask or "")), None)
    text = {x: nx, y: ny}
    lead = f"**{w(q, text[want])}** {want}{'s' if text[want] > 1 and not want.endswith('x') else ''}" if want and len([k for k in kinds if re.search(rf'\b{k[:5]}', ask or '')]) == 1 else " ; ".join(f"{k} : **{w(q, v)}**" for k, v in text.items())
    return S("equation", q.lang, lead, (f"{x[0]} + {y[0] if y[0] != x[0] else y[:2]} = {w(q, heads)} ; {p}{x[0]} + {r}{y[0] if y[0] != x[0] else y[:2]} = {w(q, legs)}. " + q.t(f"Vérification : {w(q, nx)} × {p} + {w(q, ny)} × {r} = {w(q, legs)}.", f"Check: {w(q, nx)} × {p} + {w(q, ny)} × {r} = {w(q, legs)}."), "CALCULATED"),
             (q.t(f"Hypothèse : {p} par {x}, {r} par {y}.", f"Assumption: {p} per {x}, {r} per {y}."), "ASSUMPTION"), value=text.get(want, ny), method="linear system", checked="put back into both sentences")


def twice_as_many(q, told, ask, nums):
    """ "Sarah has twice as many books as Ben. Ben has 14 books." """
    f = q.fold
    m = re.search(rf"\b([a-z][\w'-]*) (?:has|have|had|a|possede) (twice|half|{N} times|deux fois|la moitie)(?: as (?:many|much))?(?: [a-z'-]+){{0,3}}? (?:as|que|de) (?!many\b|much\b)([a-z][\w'-]*)", f)
    if not m or re.search(r"\bplus\b|\bmoins\b|\bmore\b|\bless\b", m.group(0)):
        return None
    k = {"twice": F(2), "half": F(1, 2), "deux fois": F(2), "la moitie": F(1, 2)}.get(m.group(2)) or number(m.group(3), q.lang)
    a, b = m.group(1), m.group(4)
    rest = f[:m.start()] + " . " + f[m.end():]
    given = re.search(rf"\b({re.escape(a)}|{re.escape(b)}) (?:has|have|had|a|possede) {N}", rest)
    if not given or not k or len(amounts(rest, q.lang)) != 1:
        return None
    v, who = number(given.group(2), q.lang), given.group(1)
    other = v * k if who == b else v / k
    if re.search(r"en tout|ensemble|a eux deux|total|together|altogether", ask or ""):
        return out(q, v + other, f"{w(q, v)} + {w(q, other)}", method="ratio")
    return out(q, other, f"{w(q, v)} × {w(q, k)}" if who == b else f"{w(q, v)} / {w(q, k)}", method="ratio")


def part_of(q, told, ask, nums):
    """ "28 élèves dont 16 filles. Combien de garçons ?": the others are what is left."""
    f = q.fold
    a = amounts(f, q.lang)
    m = re.search(rf"{N} ([a-z-]+)[^.;?\d]*?\b(?:dont|including|of (?:whom|which|them)|parmi (?:eux|elles|lesquels|lesquelles))\s*,? {N} ([a-z-]+)", f)
    want = re.search(r"(?:combien (?:y a-t-il |a-t-on |reste-t-il |sont )?(?:de |d')|how many )([a-z-]+)", ask or f)
    if not m or len(a) != 2 or not want or re.search(GAIN + "|" + LOSE, f):
        return None
    whole, part = number(m.group(1), q.lang), number(m.group(3), q.lang)
    if singular(want.group(1)) in (singular(m.group(4)), singular(m.group(2))) and not re.search(r"\bne sont pas\b|\bnot\b|\bautres\b|\breste", ask or ""):
        return None
    return out(q, whole - part, f"{w(q, whole)} − {w(q, part)}", method="difference") if whole >= part else None


def years(q, told, ask, nums):
    """An age, or the time between two years."""
    f = q.fold
    ys = [int(v) for _, v, _ in nums if v.denominator == 1 and 1000 <= v <= 2999] or []
    allv = [v for _, v, _ in amounts(f, q.lang)]
    allys = [int(v) for v in allv if v.denominator == 1 and 1000 <= v <= 2999]
    ys = allys if len(allys) >= len(ys) else ys
    if len(ys) == 2 and len(allv) == 2 and re.search(r"\bage\b|combien d'annees|quel age|how old|how many years|combien de temps", f):
        a, b = sorted(ys)
        note = (q.t("Un an de moins si l'anniversaire n'est pas encore passé.", "One year less if the birthday has not come yet."), "ASSUMPTION") if re.search(r"\bage\b|\bold\b", f) else None
        return S("word problem", q.lang, f"{b} − {a} = **{b - a}** {q.t('ans', 'years')}", note, value=F(b - a), method="years")
    if len(ys) == 1 and len(allv) == 2 and re.search(r"en quelle annee|what year|which year", f):
        n = next(v for v in allv if v != ys[0])
        back = re.search(r"\bne\b|\bnee\b|\bborn\b|il y a", ask or f)
        v = ys[0] - n if back else ys[0] + n
        return S("word problem", q.lang, f"{ys[0]} {'−' if back else '+'} {w(q, n)} = **{int(v)}**", value=v, method="years")
    return None


def times_more(q, told, ask, nums):
    """ "Paul a 3 fois plus de billes que Léa. Léa a 14 billes." """
    t, f = q.text, q.fold
    m = re.search(rf"\b([a-z][\w'-]*) (?:a|possede|has|gagne|pese|mesure|coute|earns|weighs|costs) (?:{N} (?:fois|times) (plus|moins|more|less|as (?:many|much))|(deux|trois|twice))[^.]*? (?:que|than|as) (?:le |la |l'|the )?([a-z][\w'-]*)", f)
    if not m or not m.group(2):
        return None
    a, k, how, b = m.group(1), number(m.group(2), q.lang), m.group(3), m.group(5)
    more = how not in ("moins", "less")
    rest = f[:m.start()] + " . " + f[m.end():]
    given = re.search(rf"\b({re.escape(a)}|{re.escape(b)}) (?:en )?(?:a|possede|has|gagne|pese|mesure|coute|earns|weighs|costs) {N}", rest)
    if not given or not k or len(amounts(f, q.lang)) != 2:
        return None
    v, who = number(given.group(2), q.lang), given.group(1)
    up = (who == b) == more
    if re.search(r"en tout|ensemble|a eux deux|total|together|altogether", ask or ""):
        other = v * k if up else v / k
        return out(q, v + other, f"{w(q, v)} + {w(q, other)}", method="ratio")
    return out(q, v * k if up else v / k, f"{w(q, v)} {'×' if up else '/'} {w(q, k)}", method="ratio")


VERB1 = r"(?:contien[a-z]*|contains?|compte|holds?|comporte|renferme|pese|weighs?|fait|mesure|produit|makes?|produces?|consomme|uses?|transporte|carries|carry|recoit|gets?|a|has|lit|reads?|donne|gives?|imprime|prints?|parcourt|loge|accueille|vend|sells?|fabrique|boit|drinks?|mange|eats?)"


def unit_of(q, told, ask, nums):
    """ "Une boîte contient 24 crayons. L'école commande 15 boîtes.": one makes 24, so 15 make 15 × 24 (and the other way round)."""
    f = re.sub(r"[()]", " ", q.fold)
    a = amounts(f, q.lang)
    m = re.search(rf"\b(?:une?|chaque|1|each|every|an?|la|le|l') ?([a-z-]{{3,}})(?: [a-z'-]+){{0,3}}? {VERB1} {N} ([a-z€$]+)", f)
    if not m:  # "Il faut 4 œufs pour un gâteau. Combien d'œufs pour 7 gâteaux ?"
        k = re.search(rf"{N} ([a-zœ]+)(?: [a-z' ]+?)? (?:pour|par|for|per)(?: (?:un|une|chaque|a|each|one|1))? ([a-z]{{3,}})", f)
        if k and len(a) == 2 and re.search(r"\bpar\b|\bper\b|\bpour (?:une?|chaque|1)\b|\bfor (?:a|each|one|1)\b", k.group(0)):
            v = next((v for s, v, e in a if s != k.start(1) and noun_after(f, e) == singular(k.group(3))), None)
            n = number(k.group(1), q.lang)
            if v is not None and re.search(rf"combien[^?]*{singular(k.group(2))[:5]}|how many {singular(k.group(2))[:5]}", ask or f):
                return out(q, v * n, f"{w(q, v)} × {w(q, n)}", method="equal groups")
    if not m or len(a) != 2 or re.search(r"\brest|\bleft\b|%", f):
        return None
    thing, n, inside = singular(m.group(1)), number(m.group(2), q.lang), singular(m.group(3))
    other = next(((v, e) for s, v, e in a if s != m.start(2)), None)
    if other is None or not n:
        return None
    v, noun = other[0], noun_after(f, other[1])
    if noun == thing and noun != inside:
        return out(q, v * n, f"{w(q, v)} × {w(q, n)}", method="equal groups")
    asked = re.search(r"(?:combien (?:de |d')|how many )([a-z-]+)", ask or f)
    if noun == inside and asked and singular(asked.group(1)) == thing:
        x = v / n
        if x.denominator == 1:
            return out(q, x, f"{w(q, v)} / {w(q, n)}", method="equal groups")
        up = math.ceil(x)
        return S("word problem", q.lang, f"{w(q, v)} / {w(q, n)} = {written(x, q.lang)}, {q.t('il en faut donc', 'so')} **{up}**", value=F(up), method="equal groups")
    return None


def rate_of(q, told, ask, nums):
    """ "50 m³ à 2,5 m³ par heure": the same unit twice, the second one "per hour": a division."""
    f = q.fold
    f = re.sub(r"\b(?:une|un|a|one) (?=(?:journee|heure|semaine|minute|day|hour|week)\b)", "1 ", f)
    a = amounts(f, q.lang)
    m = re.search(rf"{N} ?([a-z³²€]+)(?: [a-z]+)? ?(?:par|/|per|a|an) ?(heure|minute|jour|seconde|semaine|mois|hour|day|second|week|month|h|min|s|j)\b", f)
    if not m or len(a) != 2:
        return None
    r_, u = number(m.group(1), q.lang), m.group(2)
    other = next(((v, e) for s, v, e in a if s != m.start(1)), None)
    if not other or not r_:
        return None
    unit2 = re.match(r" ?([a-z³²€]+)", f[other[1]:])
    ts = [x for x in quantities(q.text, q.lang) if x.dim == "time" and not m.start() <= x.start < m.end()]
    base = UNITS.get({"month": None, "mois": None}.get(m.group(3), m.group(3)) or "", (None, None))
    if len(ts) == 1 and base[0] == "time" and other[1] <= ts[0].end + 1 and re.search(r"combien|how much|how many|quel", ask or f):  # 2 litres an hour, for 3 days
        k = ts[0].value / base[1]
        return out(q, k * r_, f"{w(q, r_)} × {w(q, k)}", {"litre": "L", "litres": "L", "l": "L"}.get(u, u), method="rate")
    names = {"h": "heure", "min": "minute", "s": "seconde", "j": "jour", "hour": "hour"}
    per = names.get(m.group(3), m.group(3))
    if unit2 and singular(unit2.group(1)) == singular(u) and re.search(r"combien (?:de|d')|how (?:many|long)|en combien", ask or f):
        return out(q, other[0] / r_, f"{w(q, other[0])} / {w(q, r_)}", per + ("s" if other[0] / r_ >= 2 and not per.endswith("s") else ""), method="rate")
    if unit2 and singular(unit2.group(1)) == singular(per):
        return out(q, other[0] * r_, f"{w(q, r_)} × {w(q, other[0])}", u, method="rate")
    return None


# ------------------------------------------------------------------ two baskets, two prices
def two_prices(q, told, ask, nums):
    f = told if told != ask else q.fold
    m = re.findall(rf"{N} ([a-z]+) (?:et|and) {N} ([a-z]+) (?:coutent|cost|valent) {N}", re.sub(r"\bun(?:e)? (?=[a-z]+ (?:cout|val))", "1 ", re.sub(r"\bet une? ", "et 1 ", re.sub(r"\band (?:a|one) ", "and 1 ", f))))
    if len(m) != 2:
        return None
    a = {singular(m[0][1]): number(m[0][0], q.lang), singular(m[0][3]): number(m[0][2], q.lang)}
    b = {singular(m[1][1]): number(m[1][0], q.lang), singular(m[1][3]): number(m[1][2], q.lang)}
    if set(a) != set(b) or len(a) != 2:
        return None
    x, y = a
    k1, k2 = number(m[0][4], q.lang), number(m[1][4], q.lang)
    d = a[x] * b[y] - a[y] * b[x]
    if d == 0:
        return None
    vx, vy = (k1 * b[y] - a[y] * k2) / d, (a[x] * k2 - k1 * b[x]) / d
    assert a[x] * vx + a[y] * vy == k1 and b[x] * vx + b[y] * vy == k2
    eq = lambda c, k: f"{w(q, c[x])}·{x[0]} + {w(q, c[y])}·{y[0] if y[0] != x[0] else y[:2]} = {w(q, k)}"  # noqa: E731
    return S("equation", q.lang, f"{x} : **{written(vx, q.lang)} €**, {y} : **{written(vy, q.lang)} €**", q.t("Deux inconnues, deux équations : ", "Two unknowns, two equations: ") + f"{eq(a, k1)} ; {eq(b, k2)}.", value={x: vx, y: vy}, method="linear system", checked="put back into both sentences")


# ------------------------------------------------------------------ proportions
def proportion(q, told, ask, nums):
    """n A ... p B; how many B for m A?"""
    f = q.fold
    a = amounts(f, q.lang)
    if len(a) != 3 or re.search(rf"{ 'reste|left|remain|rend|monnaie|total de la|chacune? des' }", f):
        return None
    if re.search(r"(?:" + GAIN + r")", f) and not re.search(r"cout|cost|fabriqu|parcour|produi|consomm|impri|faut|need|makes?|recette|recipe|verse|rempli|drives?|prints?", f):
        return None
    ns = [noun_after(f, e) for _, _, e in a]
    vals = [v for _, v, _ in a]
    unit3 = ns[2]
    if not unit3 or ns.count(unit3) < 2:
        return None
    i = next(k for k in (0, 1) if ns[k] == unit3)
    j = 1 - i
    if ns[j] == unit3 or vals[i] == 0:
        return None
    n, p, m = vals[i], vals[j], vals[2]
    inverse = re.search(r"ouvriers|workers|peintres|macons|painters", f) and re.search(r"jour|heure|day|hour", ns[j])
    if inverse:
        v = n * p / m
        return out(q, v, f"{w(q, n)} × {w(q, p)} / {w(q, m)}", "", (q.t("Plus il y a de monde, moins c'est long : la durée est inversement proportionnelle.", "More people, less time: the duration is inversely proportional."), "ASSUMPTION"), method="proportion")
    v = p * m / n
    qs = quantities(q.text, q.lang)
    u = next((UNITS[x.unit][2] for x in qs if x.given == p and x.start == a[j][0]), "")
    if not u and re.search(r"€|euro", f[a[j][2]:a[j][2] + 6]):
        u = "€"
    per = p / n
    one = written(per, q.lang)
    note = q.t(f"Pour 1 : {w(q, p)} / {w(q, n)} = {one}{' ' + u if u else ''}. Pour {w(q, m)} : × {w(q, m)}.", f"For 1: {w(q, p)} / {w(q, n)} = {one}{' ' + u if u else ''}. For {w(q, m)}: × {w(q, m)}.") if not one.startswith("≈") else ""
    return out(q, v, f"{w(q, p)} × {w(q, m)} / {w(q, n)}", u, note, method="proportion")


# ------------------------------------------------------------------ prices
MONEY = rf"{N} ?(?:€|euros?|eur\b|\$|dollars?)"


def price(q, told, ask, nums):
    f = q.fold
    money = [(m.start(), number(m.group(1), q.lang), m.end()) for m in re.finditer(MONEY, f)]
    if not money:
        return None
    starts = {m.start(1) for m in re.finditer(MONEY, f)}
    counts = [(s, v, noun_after(f, e), e) for s, v, e in amounts(f, q.lang) if s not in starts]
    # fixed costs / margin per unit
    if re.search(r"seuil de rentabilite|break[- ]even|point mort", f) and len(money) == 2 and not counts:
        a, b = sorted((v for _, v, _ in money), reverse=True)
        if b:
            v = a / b
            return out(q, v, f"{w(q, a)} / {w(q, b)}", q.t("unités", "units"), None if v.denominator == 1 else q.t(f"Il faut donc vendre au moins {w(q, F(math.ceil(v)))} unités.", f"At least {w(q, F(math.ceil(v)))} units must be sold."), method="break-even")
    if re.search(r"amorti|depreciat", f):
        years = re.search(r"(\d+) (?:ans|annees|years)", f)
        if not years:
            return need("word problem", q.lang, "la durée d'amortissement", "the depreciation period", "depreciation")
        return out(q, money[0][1] / int(years.group(1)), f"{w(q, money[0][1])} / {years.group(1)}", "€", method="depreciation")
    unit_price = re.search(r"chacun|chacune|l'un(?:e)?\b|piece\b|l'unite|each|apiece|coute|costs?\b|par (?:personne|place|unite)|a \d+(?:[.,]\d+)? ?€", f)
    paid = re.search(rf"(?:paie|paye|billet|donne|pays?|hands?|avec un)[^.?]*?{N} ?(?:€|euros?)", f) if re.search(r"rend|monnaie|change", f) else None
    budget = re.search(rf"(?:\ba|\bavait|dispose de|\bhas|\bhad|possede) {N} ?(?:€|euros?)", f) if re.search(r"reste|left", f) else None
    base = number((paid or budget).group(1), q.lang) if paid or budget else None
    base_at = (paid or budget).start(1) if paid or budget else -1
    prices = [(s, v, e) for s, v, e in money if s != base_at]
    if not prices:
        return None
    lines, used = [], set()
    # "3 livres à 12 €", "3 sacs de ciment à 8 €"
    for s, v, e in prices:  # "et un gâteau à 12 €": one of them
        one = re.search(r"\b(?:une?|an?|the|le|la)\s+[a-z' -]{2,40}?\s(?:a|at|for)\s*$", re.split(r"[.;,]|\bet\b|\band\b", f[:s])[-1])
        if one and not re.search(r"\d", one.group(0)) and len(prices) > 1:
            counts.append((s - 1, F(1), "", s - 4))
    for s, v, e in prices:
        before = [c for c in counts if c[0] < s and c[0] not in used and s - c[3] < 60 and re.search(r"\b(?:a|at|for)\s*$", f[c[3]:s] + "") and "." not in f[c[3]:s]]
        if before:
            c = before[-1]
            used.add(c[0])
            lines.append((c[1], v))
    if len(lines) != len(prices):
        # "Un livre coûte 12 € et un stylo 3 €. J'achète 2 livres et 5 stylos."
        lines, used = [], set()
        named = []
        for s, v, e in prices:
            left = re.split(r"[.?]|\bet\b|\band\b|,", f[:s])[-1]
            named.append(({singular(x) for x in re.findall(r"[a-z]{3,}", left)}, v))
        for c in counts:
            hit = [p for names, p in named if c[2] in names]
            if hit:
                used.add(c[0])
                lines.append((c[1], hit[0]))
        if not lines and len(prices) == 1 and len(counts) == 1:  # "un stylo coûte 2 €. J'en achète 5"
            used.add(counts[0][0])
            lines = [(counts[0][1], prices[0][1])]
    if len(counts) > len(used) or not unit_price:
        lines = [] if len(counts) > len(used) else lines
    if not lines:
        if not counts and len(prices) == 1 and base is None and re.search(r"combien (?:vais-je|dois-je|va-t|faut-il) ?(?:payer|depenser)|how much (?:will|do) i (?:pay|owe)|prix total|total", f) and re.search(r"coute|costs?|chacun|each", f):
            return need("word problem", q.lang, "le nombre d'articles achetés (la quantité : combien de cahiers, par exemple)" if "cahier" in f else "le nombre d'articles achetés (la quantité)", "how many are bought (the quantity)", "price × quantity")
        if base is not None and prices and not counts:
            total = sum(p for _, p, _ in prices)
            return out(q, base - total, f"{w(q, base)} − {' − '.join(w(q, p) for _, p, _ in prices)}", "€")
        return None
    total = sum(n * p for n, p in lines)
    how = " + ".join(f"{w(q, n)} × {w(q, p)}" for n, p in lines)
    if base is not None:
        v = base - total
        if v < 0:
            return S("word problem", q.lang, q.t(f"Il manque **{w(q, -v)} €** : le total est {how} = {w(q, total)} €, plus que {w(q, base)} €.", f"**{w(q, -v)} €** short: the total is {how} = {w(q, total)} €, more than {w(q, base)} €."), value=v, method="price × quantity")
        return out(q, v, f"{w(q, base)} − {'(' if len(lines) > 1 else ''}{how}{')' if len(lines) > 1 else ''}", "€", q.t(f"Dépense : {how} = {w(q, total)} €.", f"Spent: {how} = {w(q, total)} €."), method="price × quantity")
    return out(q, total, how, "€", method="price × quantity")


# ------------------------------------------------------------------ equal groups and shares
def groups(q, told, ask, nums):
    f = q.fold
    a = amounts(f, q.lang)
    if len(a) != 2 or re.search(r"€|euro", f):
        return None
    (s1, x, e1), (s2, y, e2) = a
    n1, n2 = noun_after(f, e1), noun_after(f, e2)
    m = re.search(r"(?:combien (?:y a-t-il )?(?:de |d'))([a-z]+)|how many ([a-z]+)", ask or f)
    want = singular(next(g for g in m.groups() if g)) if m else ""
    share = re.search(r"partag|repart|distribu|\brange[rz]?\b|\bmet(?:tre)?\b|\bforment|equipes? de|groupes? de|par equipe|\bshared?\b|\bsplit\b|\bdivided?\b|\bpack|\bput\b|\bdecoup|\bsepar", f)
    each = re.search(r"chaque|chacun|chacune|\beach\b|\bevery\b|\bpar\b|\bper\b", f)
    between = f[e1:s2]
    if share and re.search(r"entre|between|among|\bsur\b|\bdans des|\bin(?:to)?\b|equipes? de|groupes? de|boites? de|par|\bof\b|\bde\b|\ben\b", between) and y:
        rest = re.search(r"\brestent?\b|\breste\b|left over|remain|en dehors", f)
        v = x / y
        if v.denominator != 1 and x.denominator == y.denominator == 1:
            qu, r = divmod(int(x), int(y))
            if rest:
                return out(q, F(r), f"{w(q, x)} − {w(q, y)} × {qu}", "", q.t(f"{w(q, x)} = {w(q, y)} × {qu} + {r}.", f"{w(q, x)} = {w(q, y)} × {qu} + {r}."), method="division")
            up = re.search(r"faut-il|faudra|necessaire|needed|do (?:i|we|you) need|are needed", f)
            if up:
                return S("word problem", q.lang, f"{w(q, x)} / {w(q, y)} = {qu} {q.t('reste', 'remainder')} {r}, {q.t('il en faut donc', 'so')} **{qu + 1}**", value=F(qu + 1), method="division")
            return S("word problem", q.lang, f"{w(q, x)} / {w(q, y)} = **{qu}**, {q.t('et il en reste', 'with')} **{r}**{'' if q.fr else ' left over'}", value=F(qu), method="division")
        if rest:
            return out(q, F(0), f"{w(q, x)} − {w(q, y)} × {w(q, v)}", "")
        return out(q, v, f"{w(q, x)} / {w(q, y)}", method="division")
    # "8 boîtes de 12 crayons", "chaque élève reçoit 5 cahiers, il y a 24 élèves", "12 boxes with 6 pencils in each"
    qs = quantities(q.text, q.lang)
    if len(qs) == 2 and qs[0].dim == qs[1].dim and y:  # 18 m in pieces of 1.5 m: never a product
        if re.search(r"morceaux|pieces|coup|\bcut\b|decoup|bouteilles?|verres?|bottles?|parts|portions|sacs?|bags?|combien (?:de|d')|how many", f):
            v = qs[0].value / qs[1].value
            whole = F(math.floor(v))
            if v.denominator == 1:
                return out(q, v, f"{qs[0].show(q.lang)} / {qs[1].show(q.lang)}", method="division")
            return S("word problem", q.lang, f"{qs[0].show(q.lang)} / {qs[1].show(q.lang)} = {written(v, q.lang)}, {q.t('soit', 'so')} **{w(q, whole)}** {q.t('entiers', 'whole ones')}", value=whole, method="division")
        return None
    linked = re.search(r"^\s*[a-z' -]+? (?:de|of|with|avec|contenant|containing|ayant|a|comptant)(?: (?:chacune?|each))?\s*$", between) or each
    if linked and not re.search(LOSE, f):
        if want and want in (n1, n2) or re.search(r"en tout|au total|total|contient|faut-il|\bin all\b|altogether|lui faut", ask or f):
            if want == n1 and not each and re.search(r"\bde\b|\bof\b", between) and n1 != n2 and not re.search("en tout|total", f):
                return None
            return out(q, x * y, f"{w(q, x)} × {w(q, y)}")
    return None


# ------------------------------------------------------------------ gains and losses, in order
def change(q, told, ask, nums):
    f = q.fold
    if re.search(r"%|€.*€.*€|chaque|chacun|each|\bpar\b|\bper\b", f) or len(nums) < 2:
        return None
    body = told
    degrees = bool(re.search(r"°|\bdegr|\btemperature", f))
    total, how, first = None, "", True
    subject = None
    for clause in re.split(r"[.;:](?!\d)|,(?!\d)|\bpuis\b|\bthen\b|\bet (?=(?:[\w']+ ){0,7}\d)|\band (?=(?:[\w']+ ){0,7}\d)|\bensuite\b", body):
        ns = amounts(clause, q.lang)
        if not ns:
            if re.search(GAIN + "|" + LOSE, clause):
                subject = clause
            continue
        if len(ns) == 2 and first and re.match(r"\s*[a-z' -]+? (?:de|of|with|avec|contenant|containing)\s*$", clause[ns[0][2]:ns[1][0]]) and re.search(HAVE + "|achet|buys?|bought", clause):
            x, y = ns[0][1], ns[1][1]  # "3 boîtes de 12 crayons": what there is at the start
            total, how, first = x * y, f"{w(q, x)} × {w(q, y)}", False
            continue
        if len(ns) > 1:
            return None
        v = ns[0][1]
        if degrees and re.search(r"-\s*$|\bmoins\s*$|\bminus\s*$", clause[:ns[0][0]]) and first:
            v = -v
        text = clause
        if first:
            if re.search(GAIN + "|" + LOSE, clause) and not re.search(HAVE, clause):
                return None
            total, how, first = v, w(q, v), False
            continue
        lose, gain = _verb(text, LOSE, ns[0][0]), _verb(text, GAIN, ns[0][0])
        if lose is None and gain is None and re.search(r"\brest|\bleft\b|\bremain", ask or f):  # "j'en ai lu 165, combien m'en reste-t-il ?"
            lose = 0
        if lose is None and gain is None:
            return None
        minus = gain is None or lose is not None and lose < gain
        if re.search(r"\blui (?:en )?(?:offre|donne)|\bgives? (?:him|her|them)\b|\bon lui\b", text):
            minus = False
        total += -v if minus else v
        how += f" {'−' if minus else '+'} {w(q, v)}"
    if total is None or how.count(" ") < 2:
        return None
    if total < 0 and not degrees:
        return None
    return out(q, total, how, "°C" if degrees and re.search(r"° ?c|celsius", f) else "€" if "€" in f or "euro" in f else "")


def _verb(clause, pattern, at):
    """How far the nearest verb of the pattern is from the number, or None."""
    hits = [abs(m.start() - at) for m in re.finditer(pattern, clause)]
    return min(hits) if hits else None
