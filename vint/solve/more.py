"""Geometry, counting, probability, vectors, matrices, complex numbers, decibels and unit conversions."""
import math
import re
from fractions import Fraction as F

from vint.solve import algebra as A
from vint.solve import expr
from vint.solve.base import S, need
from vint.solve.expr import PI, ExprError, apply2, dec, root, written
from vint.solve.num import NUMBER, UNITS, fmt, in_unit, number, quantities, unaccent_units

N = rf"(-?(?:{NUMBER}))"


# ------------------------------------------------------------------ geometry
SHAPES = [("cylinder", r"\bcylindre|\bcylinder"), ("cone", r"\bcone\b"), ("sphere", r"\bsphere|\bboule\b(?! (?:rouge|noire|blanche|bleue|verte))|\bball\b(?=.*(?:volume|radius))"),
          ("cube", r"\bcube\b"), ("box", r"\bpave\b|parallelepipede|\bcuboid|rectangular box"), ("right", r"triangle rectangle|right(?:-angled)? triangle|hypotenuse|pythagor"),
          ("triangle", r"\btriangle"), ("circle", r"\bcercle|\bdisque\b(?! (?:dur|tombe))|\bcircle|\bdisc\b"), ("rectangle", r"\brectangle|\brectangulaire|\brectangular"), ("square", r"\bcarre\b|\bsquare\b"),
          ("trapeze", r"\btrapeze|\btrapezoid|\btrapezium"), ("parallelogram", r"parallelogramme?")]
ASKS = [("volume", r"\bvolume|\bcontenance|\bcapacite"), ("perimeter", r"\bperimetre|\bcirconference|\bperimeter|\bcircumference|\bcloture|\btour du\b|\bfence"), ("area", r"\baire\b|\bsurface\b|\bsuperficie|\barea\b"),
        ("length", r"\blongueur|\bmesure|\bcombien mesure|\blength|\bhow long|\bcote\b|\bdiagonale|\bdiagonal")]


def geometry(q):
    f, lang = q.fold, q.lang
    if re.search(r"\blien|\brouteur|\brouter|\blink|\bswitch|\boctet|\bbyte", f):
        return None
    shape = next((s for s, p in SHAPES if re.search(p, f)), None)
    ask = next((a for a, p in ASKS if re.search(p, f)), None)
    if not shape or not ask:
        return None
    # "a square whose perimeter is 36 cm: its area?": what is given is not a side
    label = r"\b(perimetre|circonference|perimeter|circumference|aire|surface|superficie|area|volume)"
    side = r"cote|rayon|longueur|largeur|hauteur|diametre|arete|side|radius|length|width|height|diameter|edge"
    told = next((m for p in (rf"{label}(?: total\w*)? (?:(?:est|vaut|mesure|fait|is|de|of|egale? a|=|:) ?)*{N}", rf"{label}(?:(?!{side})[^.?;,\d])*? (?:est de|est|vaut|mesure|fait|is|equals|est egale? a|=) {N}") for m in re.finditer(p, f)
                 if not re.search(r"(?:\bquel|\bcalcul|\btrouve|\bdetermin|\bwhat|\bfind|\bcombien)[^.?;]*$", f[:m.start()]) and not re.match(rf" ?[a-z²³]* (?:de |of |d')(?:{side})", f[m.end():])), None)
    if told and shape in ("square", "circle", "cube", "sphere", "triangle", "right"):
        return geometry_back(q, f, lang, shape, told)
    qs = [x for x in quantities(q.text, lang) if x.dim == "length"]
    angle = [x for x in quantities(q.text, lang) if x.dim == "angle"]
    u = qs[0].unit if qs else ""
    u = UNITS[u][2] if u else ""
    if qs:
        k = UNITS[qs[0].unit][1]
        xs = [x.value / k for x in qs]  # all in the unit of the first one
        m = re.search(rf"{N} (?:sur|x|×|by|par) {N}(?: (?:sur|x|×|by|par) {N})?", f)
        if m and len([g for g in m.groups() if g]) > len(qs):  # "12 sur 8 cm"
            xs = [number(g, lang) for g in m.groups() if g]
    else:
        xs = [number(x, lang) for x in re.findall(rf"(?<![\w.,]){N}(?![\w])", f)]
    xs = [x for x in xs if x is not None]
    w = lambda v: written(v, lang)  # noqa: E731
    sq = lambda v: f"{w(v)} {u}²".strip() if u else w(v)  # noqa: E731
    cu = lambda v: f"{w(v)} {u}³".strip() if u else w(v)  # noqa: E731
    ln = lambda v: f"{w(v)} {u}".strip()  # noqa: E731

    def out(value, formula, shown):
        return S("geometry", lang, f"{formula} {'' if shown.startswith('≈') else '= '}**{shown}**", value=value, method="geometry")

    def lack(fr, en):
        return need("geometry", lang, fr, en, "geometry")

    diameter = re.search(r"diametre|diameter", f)
    if shape in ("circle", "cylinder", "cone", "sphere"):
        if not xs:
            return lack("le rayon", "the radius")
        r = xs[0] / 2 if diameter else xs[0]
        r2 = apply2("*", r, r)
        half = q.t(f"Rayon = {w(xs[0])} / 2 = {w(r)}. ", f"Radius = {w(xs[0])} / 2 = {w(r)}. ") if diameter else ""
        if shape == "circle":
            if ask == "perimeter" or ask == "length":
                return out(apply2("*", PI, 2 * r), f"{half}2 × π × {w(r)}", ln(apply2("*", PI, 2 * r)))
            return out(apply2("*", PI, r2), f"{half}π × {w(r)}²", sq(apply2("*", PI, r2)))
        if shape == "sphere":
            v = apply2("*", PI, F(4, 3) * r ** 3) if ask == "volume" else apply2("*", PI, 4 * r2)
            return out(v, f"{half}4/3 × π × {w(r)}³" if ask == "volume" else f"{half}4 × π × {w(r)}²", cu(v) if ask == "volume" else sq(v))
        if ask == "volume":
            if len(xs) < 2:
                return lack("la hauteur", "the height")
            h = xs[1]
            v = apply2("*", PI, r2 * h / (3 if shape == "cone" else 1))
            return out(v, f"{half}π × {w(r)}² × {w(h)}{' / 3' if shape == 'cone' else ''}", cu(v))
        return None
    if shape == "cube" and xs:
        a = xs[0]
        return out(a ** 3, f"{w(a)}³", cu(a ** 3)) if ask == "volume" else out(6 * a * a, f"6 × {w(a)}²", sq(6 * a * a)) if ask == "area" else None
    if shape == "box":
        if len(xs) < 3:
            return lack("les trois dimensions", "the three dimensions") if ask == "volume" else None
        a, b, c = xs[:3]
        return out(a * b * c, f"{w(a)} × {w(b)} × {w(c)}", cu(a * b * c)) if ask == "volume" else out(2 * (a * b + b * c + a * c), f"2 × ({w(a)} × {w(b)} + {w(b)} × {w(c)} + {w(a)} × {w(c)})", sq(2 * (a * b + b * c + a * c)))
    if shape == "right" and ask in ("length",):
        if angle and xs:
            a, h = angle[0].given, xs[0]
            fn = "cos" if re.search(r"adjacent", f) else "sin" if re.search(r"oppose|opposite", f) else None
            hyp = re.search(r"hypotenuse (?:mesure|vaut|est|fait|is|measures|de)", f)
            if fn and hyp:
                v = apply2("*", h, expr.call(fn, [expr.apply1("deg", a)]))
                return out(v, f"{w(h)} × {fn}({w(a)}°)", ln(v))
            return None
        if len(xs) >= 2:
            a, b = xs[:2]
            known = re.search(r"hypotenuse[^.?]{0,30}?(?:mesure|vaut|est de|fait|is|measures|de|of|=) ?\d", f)
            if known:
                h, c = max(a, b), min(a, b)
                v = root(h * h - c * c)
                return out(v, f"√({w(h)}² − {w(c)}²) = √{w(h * h - c * c)}", ln(v))
            v = root(a * a + b * b)
            return out(v, f"√({w(a)}² + {w(b)}²) = √{w(a * a + b * b)}", ln(v))
        return lack("la longueur d'un deuxième côté", "the length of a second side")
    if shape in ("triangle", "right"):
        if ask == "area":
            if len(xs) < 2:
                return lack("la base et la hauteur", "the base and the height")
            v = xs[0] * xs[1] / 2
            return out(v, f"{w(xs[0])} × {w(xs[1])} / 2", sq(v))
        if ask == "perimeter" and len(xs) >= 3:
            return out(sum(xs[:3]), " + ".join(w(x) for x in xs[:3]), ln(sum(xs[:3])))
        if ask == "perimeter" and xs and re.search("equilateral", f):
            return out(3 * xs[0], f"3 × {w(xs[0])}", ln(3 * xs[0]))
        return None
    if shape == "trapeze" and ask == "area" and len(xs) >= 3:
        v = (xs[0] + xs[1]) * xs[2] / 2
        return out(v, f"({w(xs[0])} + {w(xs[1])}) × {w(xs[2])} / 2", sq(v))
    if shape == "parallelogram" and ask == "area" and len(xs) >= 2:
        return out(xs[0] * xs[1], f"{w(xs[0])} × {w(xs[1])}", sq(xs[0] * xs[1]))
    if shape == "square" and xs:
        a = xs[0]
        if re.search(r"diagonale", f):
            v = apply2("*", a, root(F(2)))
            return out(v, f"{w(a)} × √2", ln(v))
        return out(4 * a, f"4 × {w(a)}", ln(4 * a)) if ask in ("perimeter",) else out(a * a, f"{w(a)} × {w(a)}", sq(a * a)) if ask == "area" else None
    if shape == "rectangle":
        whole = [x for x in quantities(q.text, lang) if x.dim in ("area", "surface")]
        m = re.search(rf"(?:aire|surface|superficie|area)(?:(?!longueur|largeur|length|width|\bcote|\bside)[^.?\d]){{0,45}}{N}", f)
        per = re.search(rf"(?:perimetre|perimeter)(?:(?!longueur|largeur|length|width|\bcote|\bside)[^.?\d]){{0,45}}{N}", f)
        side = [x for x in xs if not per or x != number(per.group(1), lang)]
        last = re.split(r"(?<=[.])\s+", f.strip())[-1]
        if (m or per) and len(side) == 1 and re.search(r"longueur|largeur|\bcote|length|width|\bside", last) and not re.search(r"(?:quel|what)[^?]*(?:aire|area|perimetre|perimeter)", last):
            b = side[0]
            if not b:
                return None
            if m:
                a = number(m.group(1), lang)
                return out(a / b, f"{w(a)} / {w(b)}", ln(a / b))
            p = number(per.group(1), lang)
            return out(p / 2 - b, f"{w(p)} / 2 − {w(b)}", ln(p / 2 - b)) if p / 2 > b else None
        del whole
        if len(xs) < 2:
            wide = re.search(r"\blarge|\blargeur|\bwide|\bwidth", f)
            return lack("la longueur" if wide else "la largeur", "the length" if wide else "the width")
        a, b = xs[:2]
        if re.search(r"diagonale", f):
            v = root(a * a + b * b)
            return out(v, f"√({w(a)}² + {w(b)}²)", ln(v))
        return out(2 * (a + b), f"2 × ({w(a)} + {w(b)})", ln(2 * (a + b))) if ask == "perimeter" else out(a * b, f"{w(a)} × {w(b)}", sq(a * b)) if ask == "area" else None
    return None


# ------------------------------------------------------------------ counting and probability
def fraction(v, lang):
    """A probability: the fraction, and its percentage."""
    p = written(v * 100, lang)
    s = f"{v.numerator}/{v.denominator}" if v.denominator > 1 and v.denominator < 10 ** 5 else written(v, lang)
    return f"{s} {'' if p.startswith('≈') else '= '}{p} %" if v not in (0, 1) else f"{v} ({p} %)"


def binomial(n, k, p):
    return math.comb(n, k) * p ** k * (1 - p) ** (n - k)


def counting(q):
    f, lang = q.fold, q.lang
    w = lambda v: fmt(F(v), lang)  # noqa: E731
    m = re.search(r"(?:choisir|choose|tirer|former|selectionner|pick|select)\D*?(\d+)\D+?(?:parmi|among|from|out of|sur|dans un groupe de|avec)\D*?(\d+)", f) or re.search(r"\b(?:c|combinaisons?) ?\(? ?(\d+) ?(?:,|;|parmi|dans) ?(\d+)", f) or re.search(r"(\d+) parmi (\d+)", f)
    if m and re.search(r"combien|how many|facons|ways|combinaison|calcule|parmi", f) and "probabil" not in f:
        k, n = int(m.group(1)), int(m.group(2))
        if k > n:
            k, n = n, k
        if n > 1000:
            return None
        if re.search(r"dans l'ordre|podium|ordre compte|ordered|in order", f):
            v = math.perm(n, k)
            return S("counting", lang, f"{' × '.join(str(n - i) for i in range(min(k, 8)))} = **{w(v)}**", q.t("L'ordre compte : ce sont des arrangements.", "Order matters: these are permutations."), value=F(v), method="permutations")
        v = math.comb(n, k)
        return S("counting", lang, f"C({n}, {k}) = {n}! / ({k}! × {n - k}!) = **{w(v)}**", (q.t("L'ordre ne compte pas : ce sont des combinaisons.", "Order does not matter: these are combinations."), "ASSUMPTION"), value=F(v), method="combinations")
    if not m:
        m = re.search(r"(?:mains?|tirages?|paquets?|hands?|draws?) (?:de |of )?(\d+) (?:cartes?|cards?|boules?|balls?|numeros|numbers)[^\d]*(?:dans|d'un|parmi|from|in|out of|sur)[^\d]*(\d+)", f)
        if m and re.search(r"combien|how many", f) and "probabil" not in f and int(m.group(1)) <= int(m.group(2)) <= 1000:
            k, n = int(m.group(1)), int(m.group(2))
            v = math.comb(n, k)
            return S("counting", lang, f"C({n}, {k}) = {n}! / ({k}! × {n - k}!) = **{w(v)}**", (q.t("L'ordre ne compte pas : ce sont des combinaisons.", "Order does not matter: these are combinations."), "ASSUMPTION"), value=F(v), method="combinations")
    m = re.search(r"combien (?:de |d')[^?]*?\b(codes?|mots? de passe|numeros?|nombres|combinaisons?|pins?)\b[^?]*? (?:de |a |avec )(\d+) (chiffres|lettres)|how many (\d+)[- ](digit|letter) (?:codes?|passwords?|pins?|numbers)", f)
    if m and not re.search(r"\bplus de|\bmoins de|\bmajuscules|\bspecia|\bou\b|\bor\b|\bpair|\beven|\bodd", f):
        k, kind = int(m.group(2) or m.group(4)), (m.group(3) or m.group(5))[:5]
        base = 26 if kind.startswith("lett") else 10
        if k <= 100:
            if re.search(r"different|distinct|sans repetition|no repeat|without repeat", f):
                v, how = math.perm(base, k), " × ".join(str(base - i) for i in range(min(k, 8)))
            elif m.group(1) and m.group(1).startswith("nombre"):
                v, how = 9 * 10 ** (k - 1), f"9 × 10^{k - 1}"
            else:
                v, how = base ** k, f"{base}^{k}"
            return S("counting", lang, f"{how} = **{w(v)}**", (q.t("Un nombre ne commence pas par 0.", "A number does not start with 0.") if how.startswith("9 ×") and base == 10 and k > 1 and m.group(1) and m.group(1).startswith("nombre") else q.t(f"Chaque position a {base} valeurs possibles, répétitions permises.", f"Each position has {base} possible values, repeats allowed."), "ASSUMPTION") if "different" not in f else None, value=F(v), method="product rule")
    m = re.search(r"(?:ranger|classer|ordonner|aligner|arrange|order|permuter|placer)\D*?(\d+)", f)
    if m and re.search(r"facons|manieres|ways", f) and int(m.group(1)) <= 200:
        n = int(m.group(1))
        return S("counting", lang, f"{n}! = {' × '.join(str(i) for i in range(n, 0, -1)) if n <= 9 else str(n) + ' × ' + str(n - 1) + ' × … × 1'} = **{w(math.factorial(n))}**", value=F(math.factorial(n)), method="permutations")
    # binomial law
    m = re.search(rf"\bb ?\( ?(\d+) ?[;,] ?{N} ?\)", f) or re.search(rf"binomiale?.*?n ?= ?(\d+).*?p ?= ?{N}", f) or re.search(rf"binomial.*?{N} (?:trials|epreuves).*?{N}", f)
    if m and re.search(r"binomial", f):
        n, p = int(m.group(1)), number(m.group(2), lang)
        if 0 <= p <= 1 and n <= 2000:
            x = re.search(r"p ?\( ?x ?(=|<=|>=|≤|≥|<|>) ?(\d+) ?\)", f) or re.search(r"(=)?exactement (\d+)", f)
            wr = lambda v: written(v, lang)  # noqa: E731
            if x:
                k, op = int(x.group(2)), x.group(1) or "="
                rng = {"=": [k], "<=": range(0, k + 1), "≤": range(0, k + 1), "<": range(0, k), ">=": range(k, n + 1), "≥": range(k, n + 1), ">": range(k + 1, n + 1)}[op]
                v = sum(binomial(n, i, p) for i in rng if i <= n)
                how = f"C({n}, {k}) × {wr(p)}^{k} × {wr(1 - p)}^{n - k}" if op == "=" else q.t(f"somme des P(X = i) pour i de {min(rng, default=0)} à {max(rng, default=0)}", f"sum of P(X = i) for i from {min(rng, default=0)} to {max(rng, default=0)}")
                res = wr(v)
                return S("probability", lang, f"P(X {op} {k}) = {how} {'' if res.startswith('≈') else '= '}**{res}**", value=v, method="binomial law")
            if re.search(r"variance", f):
                return S("probability", lang, f"V(X) = n × p × (1 − p) = {n} × {wr(p)} × {wr(1 - p)} = **{wr(n * p * (1 - p))}**", value=n * p * (1 - p), method="binomial law")
            if re.search(r"ecart[- ]type|standard deviation", f):
                v = root(n * p * (1 - p))
                return S("probability", lang, f"σ = √({n} × {wr(p)} × {wr(1 - p)}) **{wr(v)}**", value=v, method="binomial law")
            if re.search(r"esperance|expected|mean|moyenne", f):
                return S("probability", lang, f"E(X) = n × p = {n} × {wr(p)} = **{wr(n * p)}**", value=n * p, method="binomial law")
    return None


def probability(q):
    f, lang = q.fold, q.lang
    if not re.search(r"probabil|\bchances?\b|\blikel", f):
        return None
    out = lambda v, how: S("probability", lang, f"{how} = **{fraction(v, lang)}**" if how else f"**{fraction(v, lang)}**", value=v, method="probability")  # noqa: E731
    # coins
    m = re.search(r"(?:obtenir|getting?|avoir|have)\D*?(\d+)(?: fois)? ?(?:pile|face|heads|tails)\D*?(\d+) (?:lancers?|tirages|tosses|flips|fois)", f)
    if m and re.search(r"piece|coin|pile|face", f):
        k, n = int(m.group(1)), int(m.group(2))
        least = re.search(r"au moins|at least", f)
        if k <= n <= 1000:
            ks = range(k, n + 1) if least else [k]
            v = F(sum(math.comb(n, i) for i in ks), 2 ** n)
            return out(v, f"{'Σ ' if least else ''}C({n}, {k}) / 2^{n} = {fmt(F(sum(math.comb(n, i) for i in ks)), lang)}/{fmt(F(2 ** n), lang)}")
    # dice
    if re.search(r"\bdes?\b.*faces?|\b(?:un|le|1) de\b(?=\s*(?:[?.,]|$|equilibre|non|bien|classique|normal|truque|a \d))|\bdice\b|\bdie\b|\blance(?:r)? (?:un|deux|2|3|trois) des?\b|\broll", f):
        faces = re.search(r"(\d+) (?:faces|sides)|(\d+)-sided", f)
        faces = int(next(x for x in faces.groups() if x)) if faces else 6
        two = re.search(r"\b2 (?:des|dice)\b|\bdeux des\b|two dice", f)
        n = 2 if two else 3 if re.search(r"\b3 (?:des|dice)", f) else 1
        rolls = re.search(r"\b(\d+) (?:fois|times|lancers?|rolls)\b", f)
        rolls = 2 if re.search(r"\btwice\b", f) else int(rolls.group(1)) if rolls else 1
        if n * rolls > 1 and n * rolls <= 60:  # "two sixes", "deux fois un 6", "at least one six"
            g = re.sub(r"\d+ (?:faces|sides|fois|times|lancers?|rolls)|\d+-sided", "", f).split("probab")[-1]
            face = re.search(r"\b(\d+)(?:s|es)?\b(?!.*\d)", re.sub(r"\b[23] (?=\d|six|des)", "", g)) if re.search(r"\d", re.sub(r"\b[23] (?=\d|des)", "", g)) else None
            word = re.search(r"\bsix(?:es)?\b|\bfives?\b|\bfours?\b|\bthrees?\b|\bones?\b", g)
            if face or word:
                p, k = F(1, faces), n * rolls
                if re.search(r"au moins|at least", g):
                    return out(1 - (1 - p) ** k, f"1 − ({faces - 1}/{faces})^{k}")
                if re.search(r"\baucun|\bno\b|\bnever|\bjamais", g):
                    return out((1 - p) ** k, f"({faces - 1}/{faces})^{k}")
                if k == 2 and re.search(r"\b(?:2|deux|two|double|both|chaque fois|each time)\b", g) or re.search(r"chaque fois|each time|every time|a tous les", g):
                    return out(p ** k, f"(1/{faces})^{k}")
        s = re.search(r"(?:somme|total|sum)\D*?(\d+)", re.sub(r"\d+ faces", "", f))
        if s and n > 1 and faces <= 20:
            import itertools
            want = int(s.group(1))
            hits = sum(1 for r in itertools.product(range(1, faces + 1), repeat=n) if sum(r) == want)
            return out(F(hits, faces ** n), q.t(f"{hits} cas favorables sur {faces ** n}", f"{hits} favourable cases out of {faces ** n}"))
        even = re.search(r"nombre (pair|impair)|\b(even|odd)\b", f)
        if n == 1 and even:
            odd = "impair" in f or "odd" in f
            hits = sum(1 for i in range(1, faces + 1) if i % 2 == odd)
            return out(F(hits, faces), q.t(f"{hits} faces sur {faces}", f"{hits} faces out of {faces}"))
        m = re.search(r"(?:obtenir|faire|get(?:ting)?|roll(?:ing)?)\D*?(\d+)", re.sub(r"\d+ faces|\d+-sided", "", f))
        if n == 1 and m and 1 <= int(m.group(1)) <= faces:
            return out(F(1, faces), q.t(f"1 face sur {faces}", f"1 face out of {faces}"))
        return None
    # an urn: "5 boules rouges et 7 noires ... rouge ?"
    if re.search(r"\burne|\bsac\b|\bbag\b|\burn\b|\bboite\b|\bbox\b|\bjar\b", f):
        groups = re.findall(r"(\d+) (?:boules? |billes? |jetons? |balls? |marbles? )?([a-z]+)", f)
        kinds = {}
        for n, k in groups:
            k = re.sub(r"(es|s|e)$", "", k)
            if k not in ("boule", "bille", "jeton", "ball", "marbl", "ti", "fac"):
                kinds[k] = int(n)
        ask = re.split(r"[.?]\s*", f.rstrip("? "))[-1]
        want = [k for k in kinds if re.search(rf"\b{k}(?:es|s|e)?\b", re.split(r"probabil|chance", ask)[-1])]
        total = sum(kinds.values())
        if len(want) == 1 and len(kinds) >= 2 and not re.search(r"\b(?:2|3|deux|two) boules|sans remise|avec remise|without replacement|successivement", f):
            return out(F(kinds[want[0]], total), f"{kinds[want[0]]} / ({' + '.join(str(v) for v in kinds.values())})")
    return None


def independent(q):
    """Availability and independent failures: in series, redundant, "at least one", "all"."""
    f, lang = q.fold, q.lang
    if not re.search(r"disponib|availab|fiabilit|reliab|probabil|\bpanne|\bfail|\bmtbf|\bperd\b|\bloses?\b|\bloss\b|indisponib|downtime|\barret\b|uptime|defectueu", f):
        return None
    w = lambda v: written(v, lang, 6)  # noqa: E731
    mt = re.search(rf"mtbf (?:de |of |est de |is |= ?)?{N}", f)
    if mt:
        r = re.search(rf"mttr (?:de |of |est de |is |= ?)?{N}", f)
        if not r:
            return need("probability", lang, "le MTTR (temps moyen de réparation)", "the MTTR (mean time to repair)", "availability")
        a, b = number(mt.group(1), lang), number(r.group(1), lang)
        v = a * 100 / (a + b)
        return S("probability", lang, f"MTBF / (MTBF + MTTR) = {fmt(a, lang)} / ({fmt(a, lang)} + {fmt(b, lang)}) {'' if w(v).startswith('≈') else '= '}**{w(v)} %**", value=v, method="availability")
    g = f.replace("pour cent", "%").replace("percent", "%")
    ps = [number(x, lang) / 100 for x in re.findall(rf"{N}\s*%", g)]
    if not ps:
        ps = [number(x, lang) for x in re.findall(r"(?:probabilit\w*|probability|fiabilite|reliability|disponibilite|availability)\D{0,30}?(0[.,]\d+)", g)] or [number(x, lang) for x in re.findall(r"\b(0[.,]\d+)\b", g)]
    ps = [p for p in ps if p is not None and 0 <= p <= 1]
    if not ps:
        if re.search(r"disponib|availab|fiabilit|reliab", f) and re.search(r"redond|redund|en serie|in series|en parallele|in parallel|combine|globale|totale|overall", f) and re.search(r"quel|what|calcul|combien|how", f) and re.search(r"\b\d+ \w+|\bboth\b|\bles deux\b", f) and not re.search(r"pourquoi|\bwhy\b|c'est quoi|qu'est-ce", f):
            return need("probability", lang, "la disponibilité de chacun", "the availability of each one", "availability")
        return None
    # hours of downtime a year
    if len(ps) == 1 and re.search(r"heure|hour|minute|\barret|downtime|indisponib|jours?|days", f) and re.search(r"par an|per year|yearly|a year|par mois|per month|a month|chaque annee|annuel", f) and not re.search(r"redondant|en serie|redundant|in series", f):
        month = re.search(r"mois|month", f)
        hours = 720 if month else 8760
        p = ps[0]
        h = (1 - p) * hours
        shown = f"**{w(h)} h**" + (f" ({fmt(h * 60, lang) if (h * 60).denominator == 1 else w(h * 60)} min)" if h < 24 or re.search("minute", f) else "")
        return S("probability", lang, f"(100 − {w(p * 100)}) % × {fmt(F(hours), lang)} h = {shown} {q.t('par mois' if month else 'par an', 'per month' if month else 'per year')}",
                 (q.t(f"{'Mois de 30 jours' if month else 'Année de 365 jours'}, soit {fmt(F(hours), lang)} heures.", f"{'A 30-day month' if month else 'A 365-day year'}, that is {fmt(F(hours), lang)} hours."), "ASSUMPTION"), value=h, method="availability")
    near = sorted(re.split(r"(?<=[.?!;])\s+", f), key=lambda s: -(2 * bool(re.search(r"\d ?%", s)) + bool(re.search(r"redond|redund|serie|series|parallel", s))))  # the sentence of the percentage first
    nm = next((m for s in near for m in [re.search(r"\b(\d+) (?:\w+ ){0,3}?(?:liens|links|serveurs?|servers?|disques|disks|drives|composants|components|equipements|devices|routeurs|routers|paquets|packets|pieces|parts|alimentations|power supplies|machines|commutateurs|switches|onduleurs|systemes|systems|chemins|paths|sauts|hops|sites|noeuds|nodes)", s)] if m), None)
    n = int(nm.group(1)) if nm else len(ps) if len(ps) > 1 else None
    if n is None:
        m = re.search(r"(?:de|of) (?:mes |the |ces |ses |their )?(\d+)\b", f)
        n = int(m.group(1)) if m else None
    if n is None or n > 10000:
        return None
    many = ps if len(ps) == n and n > 1 else [ps[0]] * n
    if len(ps) > 1 and len(ps) != n:
        return None
    each = f"{w(ps[0] * 100)} %"
    fails = re.search(r"(?:tombe\w*|en) (?:en )?panne|\bfails?\b|\bfailure|\bperd\b|\bpertes?\b|\bloses?\b|\bloss\b|defectueu|defective|\bdrops?\b", f)
    pct = re.search(r"%", g)
    show = lambda v: f"**{w(v * 100)} %**" + (f" ({w(v)})" if not pct else "")  # noqa: E731
    exact_k = re.search(r"exactement (\d+)|exactly (\d+)", f)
    if exact_k and fails and len(ps) == 1:
        k = int(next(x for x in exact_k.groups() if x))
        if k <= n <= 2000:
            v = binomial(n, k, ps[0])
            return S("probability", lang, f"C({n}, {k}) × {w(ps[0])}^{k} × {w(1 - ps[0])}^{n - k} **{written(v, lang)}** ({w(v * 100)} %)", value=v, method="binomial law", data={"used": [n]})
    alone = q.t("Je suppose que les pannes sont indépendantes les unes des autres.", "I assume that failures are independent of each other.")
    works = not fails and re.search(r"\b(?:works?|working|is up|are up|fonctionnent?|marchent?|en service|reussit|succeeds?|arrive[nt]*)\b", f)
    if works and not re.search(r"disponib|availab|fiabilit|reliab", f) and "probab" in f:
        if re.search(r"au moins (?:1|un|une)\b|at least (?:1|one)\b", f):
            v = 1 - math.prod(1 - p for p in many)
            how = "1 − " + (" × ".join(w(1 - p) for p in many) if n <= 6 else f"{w(1 - ps[0])}^{n}")
        elif re.search(r"\btous\b|\btoutes\b|\ball\b|\bboth\b|\bles \d+\b|en meme temps", f):
            v = math.prod(many)
            how = " × ".join(w(p) for p in many) if n <= 6 else f"{w(ps[0])}^{n}"
        else:
            return None
        return S("probability", lang, f"{how} {'' if w(v).startswith('≈') else '= '}{show(v)}", (alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
    if fails and not re.search(r"disponib|availab|fiabilit|reliab", f):
        good = [1 - p for p in many]
        if re.search(r"redond|redund|en parallele|in parallel|de secours|backup", f) and re.search(r"reste|debout|fonctionne|marche|stays?|still|survi|\bup\b|en service|continue", f):
            v = 1 - math.prod(many)
            return S("probability", lang, f"1 − {w(ps[0])}^{n} {'' if w(v).startswith('≈') else '= '}{show(v)}", (q.t("Le service ne s'arrête que si tous tombent. ", "The service only stops if they all fail. ") + alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
        if re.search(r"(?:par|per|a chaque|at each|on each) (?:saut|hop|lien|link)|chaque (?:saut|lien)|each (?:hop|link)", f) and re.search(r"passe|arrive|gets? (?:through|there)|reach|delivered|traverse|livre|survi|a destination", f):
            v = math.prod(good)
            return S("probability", lang, f"{w(1 - ps[0])}^{n} {'' if w(v).startswith('≈') else '= '}{show(v)}", (q.t("Il faut passer chaque saut. ", "It must get through every hop. ") + alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
        if re.search(r"\baucun|\bno\b|\bnone\b|tous? (?:arrivent|fonctionnent|marchent)|(?:arrivent|passent) (?:tous|toutes)|all (?:arrive|work|survive|get through)|sans (?:perte|panne)|que \d+ paquets de suite", f) and not re.search(r"au moins|at least", f):
            v = math.prod(good)
            return S("probability", lang, f"{w(1 - ps[0])}^{n} {'' if w(v).startswith('≈') else '= '}{show(v)}", (alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
        if re.search(r"au moins|at least", f):
            v = 1 - math.prod(good)
            return S("probability", lang, f"1 − {w(1 - ps[0])}^{n} = {show(v)}", (alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
        if re.search(r"\btous\b|\btoutes\b|\ball\b|\bles \d+\b|en meme temps|\bboth\b|simultane", f):
            v = math.prod(many)
            return S("probability", lang, f"{w(ps[0])}^{n} = {show(v)}", (alone, "ASSUMPTION"), value=v * 100, method="independent events", data={"used": [n]})
        return None
    if not re.search(r"disponib|availab|fiabilit|reliab", f):
        return None
    yearly = ()
    def with_hours(v):  # noqa: E306
        """The hours of downtime a year, when the question also asks for them."""
        if not re.search(r"(?:heures?|hours?|minutes?|temps|time)[^.?]{0,30}(?:arret|indisponib|downtime|panne|down)|downtime", f) or not re.search(r"par an|per year|a year|yearly|annuel", f):
            return yearly
        h = (1 - v) * 8760
        return (f"(100 − {w(v * 100).lstrip('≈ ')}) % × {fmt(F(8760), lang)} h {'' if w(h).startswith('≈') else '= '}**{w(h)} h** {q.t('d' + chr(39) + 'arrêt par an', 'of downtime a year')}", "CALCULATED")
    if re.search(r"en serie|in series|a la suite|l'un apres l'autre|traverse|one after|chaine|in a row|all needed|tous necessaires", f):
        v = math.prod(many)
        how = " × ".join(f"{w(p)}" for p in many) if n <= 6 else f"{w(ps[0])}^{n}"
        return S("probability", lang, f"{how} {'' if w(v).startswith('≈') else '= '}{show(v)}", with_hours(v), (q.t("En série, il faut que tous fonctionnent : les disponibilités se multiplient. ", "In series, all must work: availabilities multiply. ") + alone, "ASSUMPTION"), value=v * 100, method="availability in series", data={"used": [n]})
    if re.search(r"redond|redund|en parallele|in parallel|de secours|backup|un seul suffit|either|l'un ou l'autre|cluster", f):
        down = math.prod(1 - p for p in many)
        v = 1 - down
        how = "1 − " + (" × ".join(w(1 - p) for p in many) if n <= 6 else f"{w(1 - ps[0])}^{n}")
        return S("probability", lang, f"{how} {'' if w(v).startswith('≈') else '= '}{show(v)}", with_hours(v), (q.t("Redondants, il suffit qu'un seul fonctionne. ", "Redundant: one of them working is enough. ") + alone, "ASSUMPTION"), value=v * 100, method="availability in parallel", data={"used": [n]})
    if n > 1:
        return need("probability", lang, "le montage (en série, ou redondants : un seul suffit)", "how they are combined (in series, or redundant: one is enough)", "availability")
    return None


# ------------------------------------------------------------------ vectors, matrices, complex numbers
def vectors(q):
    f, lang = q.fold, q.lang
    pts = [[number(x, lang) for x in m] for m in re.findall(rf"\( ?{N} ?[;,] ?{N} ?\)", q.text)]
    pts3 = [[number(x, lang) for x in m] for m in re.findall(rf"\( ?{N} ?[;,] ?{N} ?[;,] ?{N} ?\)", q.text)]
    pts = pts3 or pts
    if not pts or re.search(r"binomial|\bpgcd|\bgcd", f):
        return None
    w = lambda v: written(v, lang)  # noqa: E731
    if re.search(r"\bnorme|\bmagnitude|\blength of the vector|\bnorm\b", f) and len(pts) == 1:
        s = sum(x * x for x in pts[0])
        v = root(s)
        return S("vector", lang, f"√({' + '.join(f'{w(x)}²' for x in pts[0])}) = √{w(s)} {'' if w(v).startswith('≈') else '= '}**{w(v)}**", value=v, method="vectors")
    if len(pts) < 2:
        return None
    a, b = pts[:2]
    if re.search(r"produit scalaire|dot product|scalar product", f):
        v = sum(x * y for x, y in zip(a, b))
        return S("vector", lang, f"{' + '.join(f'{w(x)} × {w(y)}' for x, y in zip(a, b))} = **{w(v)}**" + (q.t(" : les vecteurs sont orthogonaux.", ": the vectors are orthogonal.") if v == 0 else ""), value=v, method="vectors")
    if re.search(r"distance|\blongueur", f):
        s = sum((y - x) ** 2 for x, y in zip(a, b))
        v = root(s)
        return S("vector", lang, f"√({' + '.join(f'({w(y)} − {w(x)})²' for x, y in zip(a, b))}) = √{w(s)} {'' if w(v).startswith('≈') else '= '}**{w(v)}**", value=v, method="vectors")
    if re.search(r"\bmilieu|midpoint", f):
        c = [(x + y) / 2 for x, y in zip(a, b)]
        return S("vector", lang, f"**({' ; '.join(w(x) for x in c)})**", value=c, method="vectors")
    if re.search(r"coefficient directeur|\bpente|\bslope|equation de la droite|equation of the line", f) and len(a) == 2:
        if a[0] == b[0]:
            return S("vector", lang, q.t("La droite est **verticale** : elle n'a pas de coefficient directeur.", "The line is **vertical**: it has no slope."), method="line")
        k = (b[1] - a[1]) / (b[0] - a[0])
        line = A.show_poly([a[1] - k * a[0], k], "x", lang)
        head = f"({w(b[1])} − {w(a[1])}) / ({w(b[0])} − {w(a[0])}) = **{w(k)}**"
        return S("vector", lang, f"**y = {line}**" if "equation" in f else head, "" if "equation" in f else q.t(f"La droite a pour équation y = {line}.", f"The line is y = {line}."), value=k, method="line")
    return None


def matrices(q):
    lang = q.lang
    ms = []
    for m in re.finditer(r"\[\s*\[(.*?)\]\s*\]", q.text):
        try:
            rows = [[number(x, "en" if ". " not in x else lang) for x in re.split(r"[,;]\s*", r.strip()) if x.strip()] for r in re.split(r"\]\s*[,;]?\s*\[", m.group(1))]
        except (ValueError, TypeError):
            return None
        if any(x is None for r in rows for x in r) or len({len(r) for r in rows}) != 1 or len(rows) > 6:
            return None
        ms.append(rows)
    if not ms:
        return None
    w = lambda v: written(v, lang)  # noqa: E731
    show = lambda m: "[" + ", ".join("[" + ", ".join(w(x) for x in r) + "]" for r in m) + "]"  # noqa: E731
    a = ms[0]
    square = len(a) == len(a[0])
    if q.has(r"determinant"):
        if not square:
            return S("matrix", lang, q.t("Cette matrice n'est **pas carrée** : elle n'a pas de déterminant.", "This matrix is **not square**: it has no determinant."), method="matrix")
        d = A.det(a)
        how = f"{w(a[0][0])} × {w(a[1][1])} − {w(a[0][1])} × {w(a[1][0])} = " if len(a) == 2 else ""
        return S("matrix", lang, f"det = {how}**{w(d)}**", value=d, method="matrix")
    if len(ms) == 2:
        b = ms[1]
        op = re.search(r"\]\s*\]\s*([-+×x*·−])\s*\[", q.text)
        if op and op.group(1) in "+-−" and len(a) == len(b) and len(a[0]) == len(b[0]):
            k = 1 if op.group(1) == "+" else -1
            r = [[x + k * y for x, y in zip(p, s)] for p, s in zip(a, b)]
            return S("matrix", lang, f"**{show(r)}**", value=r, method="matrix")
        if op or q.has(r"produit|product|multipl"):
            if len(a[0]) != len(b):
                return S("matrix", lang, q.t("Ce produit **n'existe pas** : le nombre de colonnes de la première matrice doit être égal au nombre de lignes de la seconde.", "This product **does not exist**: the columns of the first matrix must match the rows of the second."), method="matrix")
            r = A.matmul(a, b)
            return S("matrix", lang, f"**{show(r)}**", q.t(f"Premier terme : {' + '.join(f'{w(a[0][k])} × {w(b[k][0])}' for k in range(len(b)))} = {w(r[0][0])}.", f"First term: {' + '.join(f'{w(a[0][k])} × {w(b[k][0])}' for k in range(len(b)))} = {w(r[0][0])}."), value=r, method="matrix")
    if q.has(r"inverse") and square and len(a) == 2:
        d = A.det(a)
        if not d:
            return S("matrix", lang, q.t("Cette matrice n'est **pas inversible** : son déterminant est nul.", "This matrix is **not invertible**: its determinant is zero."), method="matrix")
        r = [[a[1][1] / d, -a[0][1] / d], [-a[1][0] / d, a[0][0] / d]]
        assert A.matmul(a, r) == [[1, 0], [0, 1]]
        return S("matrix", lang, f"**{show(r)}**", value=r, method="matrix", checked="multiplied back")
    return None


def complexes(q):
    f, lang = q.fold, q.lang
    m = re.search(r"((?:[-+*/^().,\d\s×−²³]|(?<![a-z])i(?![a-z])|(?<=\d)i(?![a-z]))*\d ?\*? ?i(?![a-z])(?:[-+*/^().,\d\s×−²³]|(?<![a-z])i(?![a-z])|(?<=\d)i(?![a-z]))*)", f)
    if not m or not re.search(r"\d\s*[-+−]\s*\d*\s*i\b|module|conjugue|complex|argument", f):
        return None
    s = re.sub(r"^[\s.,)]+|[\s.,(]+$", "", m.group(1))
    try:
        z = A.cvalue(expr.parse(s, lang, ""))
    except ExprError:
        return None
    w = lambda v: written(v, lang)  # noqa: E731
    if re.search(r"\bmodule|\bmodulus|absolute value", f):
        n = z[0] ** 2 + z[1] ** 2
        v = root(n)
        return S("complex", lang, f"|{A.show_complex(z, lang)}| = √({w(z[0])}² + {w(z[1])}²) = √{w(n)} {'' if w(v).startswith('≈') else '= '}**{w(v)}**", value=v, method="complex numbers")
    if re.search(r"conjugu|conjugate", f):
        return S("complex", lang, f"**{A.show_complex((z[0], -z[1]), lang)}**", value=(z[0], -z[1]), method="complex numbers")
    if re.search(r"argument", f):
        v = math.degrees(math.atan2(float(z[1]), float(z[0])))
        return S("complex", lang, f"**≈ {fmt(F(round(v, 2)).limit_denominator(100), lang)}°**", value=v, method="complex numbers")
    return S("complex", lang, f"{expr.show(expr.parse(s, lang, ''), lang)} = **{A.show_complex(z, lang)}**", q.t("On développe avec i² = −1.", "Expand with i² = −1."), value=z, method="complex numbers")


# ------------------------------------------------------------------ decibels
def decibels(q):
    f, lang = q.fold, q.lang
    if not re.search(r"\bdbm?\b|decibel", f):
        return None
    w = lambda v: written(v, lang)  # noqa: E731
    qs = quantities(q.text, lang)
    db, dbm, mw = ([x for x in qs if x.dim == d] for d in ("db", "dbm", "power"))
    dbkm, km = [x for x in qs if x.dim == "dbkm"], [x for x in qs if x.dim == "length"]
    ten = lambda x: expr.exact(apply2("^", F(10), x / 10))  # noqa: E731
    out = lambda v, how, u: S("decibel", lang, f"{how} {'' if w(v).startswith('≈') else '= '}**{w(v)}{' ' + u if u else ''}**", value=v, method="decibels")  # noqa: E731
    if dbkm and km:
        v = dbkm[0].given * km[0].value / 1000
        fixed = sum(x.given for x in db)
        if dbm:
            v2 = dbm[0].given - v - fixed
            return out(v2, f"{w(dbm[0].given)} − {w(dbkm[0].given)} × {w(km[0].value / 1000)}{' − ' + w(fixed) if fixed else ''}", "dBm")
        return out(v + fixed, f"{w(dbkm[0].given)} dB/km × {w(km[0].value / 1000)} km{' + ' + w(fixed) if fixed else ''}", "dB")
    if dbm and db:
        loss = re.search(r"attenu|\bperd|\bperte|\bloss|\bloses?\b|affaibli", f)
        gain = re.search(r"\bgain|\bamplif", f)
        v, how = dbm[0].given, w(dbm[0].given)
        for x in db:
            before = f[max(0, x.start - 40):x.start]
            sign = -1 if loss and not (gain and re.search(r"gain|amplif", before)) else 1
            v += sign * x.given
            how += f" {'−' if sign < 0 else '+'} {w(x.given)}"
        return out(v, how, "dBm")
    if len(dbm) == 1 and re.search(r"\bmw\b|milliwatt|\bwatts?\b|\ben w\b|\bto w\b", f):
        v = ten(dbm[0].given)
        return out(v, f"10^({w(dbm[0].given)} / 10)", "mW")
    if mw and re.search(r"en dbm|in dbm|to dbm|dbm", f):
        x = mw[0].value * 1000
        if x <= 0:
            return None
        v = apply2("*", F(10), expr.call("log", [x]))
        return out(v, f"10 × log({w(x)})", "dBm")
    volt = re.search(r"tension|voltage|amplitude", f)
    if db and re.search(r"rapport|ratio|facteur|combien de fois|factor", f) and re.search(r"quel|what|combien|how", f):
        v = expr.exact(apply2("^", F(10), db[0].given / (20 if volt else 10)))
        return out(v, f"10^({w(db[0].given)} / {20 if volt else 10})", "")
    if len(mw) == 2 and not db and re.search(r"\bdb\b|decibel", f) and min(x.value for x in mw) > 0:  # from 100 mW to 1 mW
        a, b = mw[0], mw[1]
        v = apply2("*", F(10), expr.call("log", [max(a.value, b.value) / min(a.value, b.value)]))
        big, small = (a, b) if a.value >= b.value else (b, a)
        return out(v, f"10 × log({big.show(lang)} / {small.show(lang)})", "dB")
    m = re.search(rf"(?:rapport|ratio|facteur|factor)[^\d]*{N}", f)
    if m:
        r = number(m.group(1), lang)
        if r <= 0:
            return None
        v = apply2("*", F(20 if volt else 10), expr.call("log", [r]))
        return out(v, f"{20 if volt else 10} × log({w(r)})", "dB")
    return None


# ------------------------------------------------------------------ unit conversion
def geometry_back(q, f, lang, shape, told):
    """A shape known by its perimeter or its area: its side or radius first, then what is asked."""
    given = "perimeter" if re.match("perim|circ", told.group(1)) else "volume" if told.group(1) == "volume" else "area"
    v = number(told.group(2), lang)
    asks = [a for a, p in ASKS if re.search(p, f[:told.start()] + " " + f[told.end():])] or (["length"] if re.search(r"\brayon|\bradius|\bdiametre|\bdiameter|\barete", f) else [])
    qs = [x for x in quantities(q.text, lang) if x.dim in ("length", "area", "volume")]
    if v is None or v <= 0 or shape not in ("square", "circle", "cube") or len(re.findall(rf"(?<![\w.,]){N}(?![\w])", f)) > 1 and len(qs) != 1:
        return None
    u = re.match(r"[a-z]+", UNITS[qs[0].unit][2]) if qs else None
    u = u.group(0) if u else ""
    ask = next((a for a in asks if a != given), None)
    if ask is None:
        return None
    r = lambda x: written(x, lang)  # noqa: E731
    show = lambda x, d: f"{r(x)} {u}{'²' if d == 2 else '³' if d == 3 else ''}".strip() if u else r(x)  # noqa: E731
    if shape == "square" and given in ("perimeter", "area"):
        side = v / 4 if given == "perimeter" else root(v)
        first = f"{fmt(v, lang)} / 4 = {r(side)}" if given == "perimeter" else f"√{fmt(v, lang)} = {r(side)}"
        got = {"length": (side, 1), "area": (apply2("*", side, side), 2), "perimeter": (apply2("*", F(4), side), 1)}.get(ask)
        name = q.t("Côté", "Side")
        how = {"area": f"{r(side)}²", "perimeter": f"4 × {r(side)}"}.get(ask)
    elif shape == "cube" and given == "volume":
        side = expr.apply1("cbrt", v) if "cbrt" in getattr(expr, "FUNCTIONS", ()) else None
        k = round(float(v) ** (1 / 3))
        if side is None and k ** 3 != v:
            return None
        side = F(k)
        first, name = f"∛{fmt(v, lang)} = {r(side)}", q.t("Arête", "Edge")
        got = {"length": (side, 1), "area": (6 * side * side, 2)}.get(ask)
        how = {"area": f"6 × {r(side)}²"}.get(ask)
    elif shape == "circle" and given in ("perimeter", "area"):
        radius = apply2("/", v, apply2("*", F(2), PI)) if given == "perimeter" else root(apply2("/", v, PI))
        first = f"{fmt(v, lang)} / (2 × π) {r(radius)}" if given == "perimeter" else f"√({fmt(v, lang)} / π) {r(radius)}"
        name = q.t("Rayon", "Radius")
        wide = apply2("*", F(2), radius) if re.search(r"diametre|diameter", f) else radius
        got = {"length": (wide, 1), "area": (apply2("*", PI, apply2("*", radius, radius)), 2), "perimeter": (apply2("*", apply2("*", F(2), PI), radius), 1)}.get(ask)
        how = {"area": "π × r²", "perimeter": "2 × π × r"}.get(ask)
    else:
        return None
    if not got:
        return None
    x = show(*got)
    return S("geometry", lang, f"{name} : {first}. " + (f"{how} {'' if x.startswith('≈') else '= '}**{x}**" if how else f"**{x}**"), value=got[0], method="geometry, from the inside out")


def conversion(q):
    lang = q.lang
    t = unaccent_units(q.text)
    f = q.fold
    names = "|".join(re.escape(n) for n in sorted(UNITS, key=len, reverse=True))
    if re.search(r"\bradians?\b", f):
        m = re.search(rf"{N} ?(?:°|degr)", f)
        if m:
            a = number(m.group(1), lang)
            v = expr.apply1("deg", a)
            return S("convert", lang, f"{fmt(a, lang)} × π / 180 **{written(v, lang)} rad**", value=v, method="unit conversion")
        m = re.search(rf"{N} ?(?:rad)", f)
        if m:
            a = number(m.group(1), lang)
            v = apply2("/", apply2("*", a, F(180)), PI)
            return S("convert", lang, f"{fmt(a, lang)} × 180 / π **{written(v, lang)}°**", value=v, method="unit conversion")
        return None
    m = re.search(rf"(?:°|degr\w*)? ?(-?{NUMBER}) ?(?:°|degr\w* )? ?(c|celsius|f|fahrenheit)\b.*\b(?:en|to|in) (?:°|degr\w* )? ?(c|celsius|f|fahrenheit)\b", f)
    if m and m.group(2)[0] != m.group(3)[0]:
        a = number(m.group(1), lang)
        v = a * 9 / 5 + 32 if m.group(2)[0] == "c" else (a - 32) * 5 / 9
        return S("convert", lang, f"**{written(v, lang)} °{m.group(3)[0].upper()}**", value=v, method="unit conversion")
    qs = quantities(q.text, lang)
    if not qs:
        # "how many bits in a byte" has no number: one of them
        m = re.search(rf"(?:[Cc]ombien (?:y a-t-il )?(?:de |d')|[Hh]ow many )({names})(?![\w/]).*?\b(?:un|une|a|an|one)\b ({names})(?![\w/])", t)
        if not m or UNITS[m.group(1)][0] != UNITS[m.group(2)][0]:
            return None
        v = UNITS[m.group(2)][1]
        return S("convert", lang, f"1 {m.group(2)} = **{in_unit(v, m.group(1), lang)}**", value=v / UNITS[m.group(1)][1], method="unit conversion")
    if len(qs) != 1 and not (len(qs) == 2 and qs[0].dim == qs[1].dim == "time"):
        return None
    src = qs[0]
    if any(not any(x.start <= m.start() < x.end for x in qs) for m in re.finditer(rf"(?<![\w.,/]){N}(?![\w/])", f)):
        return None  # another number is in the question: it is about more than a unit
    rest = t[:src.start] + " " * (src.end - src.start) + t[src.end:]
    target = None
    for p in (rf"\b(?:en|in|to|into|vers) ({names})(?![\w/])", rf"(?:[Cc]ombien (?:y a-t-il |y'a |il y a |ya )?(?:de |d')|[Hh]ow many |[Nn]ombre (?:de |d'))({names})(?![\w/])", rf"(?:=|egale?|fait|font) \?? ?({names})(?![\w/])"):
        for m in re.finditer(p, rest):
            if UNITS[m.group(1)][0] == src.dim or {UNITS[m.group(1)][0], src.dim} == {"volume"}:
                target = m.group(1)
                break
            if m.group(1) in ("m", "s", "h", "l", "g", "t"):
                continue
            other = UNITS[m.group(1)][0]
            if {other, src.dim} == {"data", "rate"} and re.search(r"convert", f):
                return S("convert", lang, q.t(f"Je ne peux pas convertir {src.show(lang)} en {m.group(1)} : l'un est une **quantité de données**, l'autre un **débit** (une quantité par seconde). Il manque la durée.",
                                              f"{src.show(lang)} cannot be converted to {m.group(1)}: one is an **amount of data**, the other a **rate** (an amount per second). A duration is missing."), missing=[q.t("la durée", "the duration")], method="unit conversion")
        if target:
            break
    if not target or not re.search(r"convert|combien|how many|en |in |to |fait|font|=", f):
        return None
    if re.search(r"transfer|telecharg|download|envoyer|envoi|\bsend|copie|sauvegard|backup|a la vitesse|parcour|debit|bandwidth", f):
        return None
    v = src.value
    total = sum(x.value for x in qs)
    res = in_unit(total, target, lang)
    note = ()
    if src.dim == "data" or src.dim == "rate":
        k = (UNITS[src.unit][1] / UNITS[target][1])
        parts = []
        oc = lambda u: UNITS[u][1] % 8 == 0 and re.search(r"o(?:ctets?)?(?:/s)?$|B(?:ps|/s)?$|bytes?(?:/s)?$", u)  # noqa: E731
        if bool(oc(src.unit)) != bool(oc(target)):
            parts.append(q.t("1 octet = 8 bits", "1 byte = 8 bits"))
        if "i" in src.unit[:2] or "i" in target[:2]:
            parts.append(q.t("les unités en « i » (Kio, Mio, Gio) vont de 1 024 en 1 024", "units with an \"i\" (KiB, MiB, GiB) go by 1,024"))
        elif UNITS[src.unit][1] != UNITS[target][1] and max(k, 1 / k) >= 1000:
            parts.append(q.t("les unités sans « i » (ko, Mo, Go) vont de 1 000 en 1 000", "units without an \"i\" (kB, MB, GB) go by 1,000"))
        if parts:
            note = (" ; ".join(parts)[0].upper() + " ; ".join(parts)[1:] + ".", "ASSUMPTION")
    shown = " + ".join(x.show(lang) for x in qs)
    return S("convert", lang, f"{shown} {'' if res.startswith('≈') else '= '}**{res}**", note, value=total / UNITS[target][1], method="unit conversion")
