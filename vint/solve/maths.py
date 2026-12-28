"""School and technical maths: each reader takes a question and returns a Solution, or None when it is not for it."""
import math
import re
import statistics
from decimal import Decimal
from fractions import Fraction as F

from vint.family import fold
from vint.solve import algebra as A
from vint.solve import expr
from vint.solve.base import S, Statement, need
from vint.solve.expr import ExprError, written
from vint.solve.num import NUMBER, UNITS, fmt, in_unit, number, quantities, unaccent_units

N = rf"(-?(?:{NUMBER}))"
IPV4 = re.compile(r"\d+\.\d+\.\d+\.\d+")

# ------------------------------------------------------------------ expressions in words
LEAD = [r"(?:et |alors |donc |bonjour,? |salut,? |hello,? |hi,? |hey,? |dis,? |please,? |stp,? |svp,? |s'il te plait,? |s'il vous plait,? |vint,? )",
        r"(?:peux[- ]tu |pouvez[- ]vous |tu peux |can you |could you |je veux |je voudrais |i want to |donne[- ]moi |give me |dis[- ]moi |tell me )",
        r"(?:me )?(?:calcule[rz]?|calc|calculate|compute|evalue[rz]?|evaluate|effectue[rz]?|pose et effectue|resou[ds]re?|fais|faire|work out)\s*(?:moi )?(?:le calcul|l'operation|the value of|la valeur de|l'expression|suivante?)?\s*:?\s*",
        r"(?:c'est quoi|c'est combien|combien (?:est-ce que )?(?:ca|cela) (?:fait|donne|vaut)|combien c'est|how much is that)\s*,?\s*:?\s*",
        r"(?:ca (?:fait|donne) )?combien (?:font|fait|vaut|valent|representent?|ca fait|est-ce que font|est-ce que fait|donne|donnent)\s*:?\s*", r"ca fait (?:combien|quoi)\s*:?\s*",
        r"(?:que|quoi) (?:vaut|valent|donne|donnent|fait|font)\s*:?\s*", r"(?:quel(?:le)? est|quels? sont|what is|what's|whats|what are|how much (?:is|are|does)|what does)\s*:?\s*",
        r"(?:le |la |the )?(?:resultat|valeur|result|value|total) (?:de|of|du calcul)?\s*:?\s*", r"[a-z] ?=(?= ?[(\d√\[-])\s*"]
TAIL = r"(?:\s*(?:=\s*\??|\?|\.|!(?=\s*$)(?<!\d!)|,|s'il te plait|s'il vous plait|stp|svp|please|merci|thanks|equals?|egale?|ca (?:fait|donne) (?:combien|quoi)|ca fait|donne quoi|donne combien|combien (?:ca|cela) fait|c'est combien|fait combien|font combien|donnent quoi|make|give|egal a combien|il fait combien))+\s*$"
# how to write the answer, not what to compute: "Donne une fraction irréductible.", "Détaille ton calcul."
FORM = r"(?<=[.?!])\s*(?:(?:et )?(?:donne|ecris|exprime|mets|laisse|give|write|express|leave|simplifie|simplify|justifie|detaille|explique|show|explain|montre|arrondi[st]?|round)\b[^.?!\d=]*[.?!]?\s*)+$"
PHRASES = [
    (r"^(?:additionne[rz]?|ajoute[rz]?|add) (\S+) (?:a|et|to|and|avec) (\S+)$", r"(\1)+(\2)"), (r"^(?:multiplie[rz]?|multiply) (\S+) (?:par|et|by|and) (\S+)$", r"(\1)*(\2)"), (r"^(?:divise[rz]?|divide) (\S+) (?:par|by) (\S+)$", r"(\1)/(\2)"),
    (r"^(?:soustrai[st]|soustraire|retire[rz]?|enleve[rz]?|ote[rz]?|subtract|take(?: away)?) (\S+) (?:de|a|from) (\S+)$", r"(\2)-(\1)"), (r"^combien de fois (\S+) (?:dans|en) (\S+)$", r"(\2)/(\1)"), (r"^how many times does (\S+) go into (\S+)$", r"(\2)/(\1)"),
    (r"\bla somme (?:de|des nombres)\s+(.+?)\s+(?:et|and)\s+(.+)", r"(\1)+(\2)"), (r"\bthe sum of (.+?) and (.+)", r"(\1)+(\2)"),
    (r"\b(?:la difference (?:entre|de)|the difference between) (.+?) (?:et|and) (.+)", r"(\1)-(\2)"),
    (r"\b(?:le produit de|the product of) (.+?) (?:et|par|and|by) (.+)", r"(\1)*(\2)"), (r"\b(?:le quotient de|the quotient of) (.+?) (?:et|par|and|by) (.+)", r"(\1)/(\2)"),
    (r"\b(?:le )?double (?:de |of )", "2*"), (r"\b(?:the )?double of ", "2*"), (r"\btwice ", "2*"), (r"\b(?:le )?triple (?:de |of )", "3*"), (r"\b(?:the )?triple of ", "3*"),
    (r"^double (?=[\d(])", "2*"), (r"^triple (?=[\d(])", "3*"), (r"\b(?:la )?moitie (?:de |des )", "1/2*"), (r"\bhalf (?:of )?", "1/2*"), (r"\b(?:le )?tiers (?:de |des )", "1/3*"), (r"\b(?:a |one )?third of ", "1/3*"),
    (r"\b(?:le )?quart (?:de |des )", "1/4*"), (r"\b(?:a |one )?quarter of ", "1/4*"),
    (r"\b(?:la )?racine carree (?:de |d')", "√"), (r"\b(?:la )?racine cubique (?:de |d')", "cbrt "), (r"\b(?:la )?racine (?:de |d')", "√"), (r"\b(?:the )?square root of ", "√"),
    (r"\b(?:the )?cube root of ", "cbrt "), (r"\b(?:le )?carre (?:de |d')(\S+)", r"(\1)^2"), (r"\b(?:the )?square of (\S+)", r"(\1)^2"), (r"\b(?:le )?cube (?:de |d')(\S+)", r"(\1)^3"),
    (r"\b(?:the )?cube of (\S+)", r"(\1)^3"), (r"\b(?:l')?inverse (?:de |d')(\S+)", r"1/(\1)"), (r"\b(?:la )?factorielle (?:de |d')?(\d+)", r"\1!"), (r"\bfactorial (?:of )?(\d+)", r"\1!"),
    (r"\b(?:la )?valeur absolue (?:de |d')(\S+)", r"abs(\1)"), (r"\b(?:the )?absolute value of (\S+)", r"abs(\1)"),
    (r"\b(?:multiplie|multiplies|multipliee|multipliees|multiplied|times)\b(?:\s*(?:par|by))?", "*"), (r"\bfois\b", "*"), (r"\b(?:divise|divises|divisee|divisees|divided)\s*(?:par|by)\b", "/"),
    (r"\bplus\b", "+"), (r"\b(?:moins|minus)\b", "-"), (r"\b(?:au carre|squared)\b", "^2"), (r"\b(?:au cube|cubed)\b", "^3"),
    (r"\b(?:to the power of|to the power|a la puissance|puissance|exposant)\b", "^"), (r"\b(?:modulo|mod)\b", " mod "),
    (r"\b(?:le )?(?:logarithme decimal|log(?:arithme)? (?:en )?base 10|base 10 log(?:arithm)?) (?:de |d'|of )", "log "), (r"\b(?:le )?(?:logarithme (?:neperien|naturel)|natural log(?:arithm)?) (?:de |d'|of )", "ln "),
    (r"\b(?:le )?(?:logarithme|log(?:arithme)?) (?:en )?(?:base 2|binaire) (?:de |d')", "log2 "), (r"\b(?:le )?cosinus (?:de |d')", "cos "), (r"\b(?:le )?sinus (?:de |d')", "sin "), (r"\b(?:la )?tangente (?:de |d')", "tan "),
    (r"\bdegr(?:es?|ees?)\b", "°"), (r"\b(?:the )?(?:sine|sin) of ", "sin "), (r"\b(?:the )?(?:cosine|cos) of ", "cos "), (r"\bpour ?cent\b|\bpercent\b", "%"),
    (r"%\s*(?:de|d'|des|du|of)\s+", "%*"), (r"(\d+\s*/\s*\d+)\s+(?:de|d'|des|du|of)\s+", r"(\1)*"), (r"^(?:les?|la|the|l')\s*", "")]


def rounding(q):
    """ "Arrondis 3,14159 au centième", "round 2.678 to 1 decimal"."""
    f, lang = q.fold, q.lang
    m = re.search(rf"\b(?:arrondi[a-z]*|valeur approchee|round(?:ed)?)\b[^\d-]*(-?{NUMBER})", f)
    to = re.search(r"\b(?:a l'|au |a la |to the nearest )(unite|dixieme|centieme|millieme|dizaine|centaine|millier|whole number|integer|unit|tenth|hundredth|thousandth|ten|hundred|thousand)\b|(\d+) (?:decimales?|chiffres? apres la virgule|decimals?(?: places?)?)", f)
    if not m or not to or len(re.findall(rf"(?<![\w.,]){NUMBER}(?![\w])", f)) != (2 if to.group(2) else 1):
        return None
    places = int(to.group(2)) if to.group(2) else {"unite": 0, "whole number": 0, "integer": 0, "unit": 0, "dixieme": 1, "tenth": 1, "centieme": 2, "hundredth": 2, "millieme": 3, "thousandth": 3, "dizaine": -1, "ten": -1, "centaine": -2, "hundred": -2, "millier": -3, "thousand": -3}[to.group(1)]
    x = number(m.group(1), lang)
    if x is None or places > 30:
        return None
    k = F(10) ** places
    y = F(math.floor(abs(x) * k + F(1, 2))) / k * (1 if x >= 0 else -1)
    return S("arithmetic", lang, f"{fmt(x, lang)} ≈ **{fmt(y, lang)}**", q.t("Au-dessus de la moitié (ou juste à la moitié), on arrondit vers le haut.", "From the half up, it is rounded up."), value=y, method="rounding")


def as_fraction(q):
    """ "0,75 en fraction", "3/8 en décimal"."""
    f, lang = q.fold, q.lang
    m = re.search(rf"(?<![\w.,/])(-?{NUMBER})(?![\w/])", f)
    if m and re.search(r"\b(?:en|sous (?:la )?forme (?:de|d'une)|comme(?: une)?|as an?|into an?|to an?|as) (?:une )?(?:fraction|fraction irreductible)", f) and len(re.findall(rf"(?<![\w.,]){NUMBER}(?![\w])", f)) == 1:
        x = number(m.group(1), lang)
        if x is not None:
            return S("arithmetic", lang, f"{fmt(x, lang)} = **{x.numerator}/{x.denominator}**", value=x, method="fraction")
    return None


USUAL = {  # function: (its derivative, one of its primitives)
    "sin(x)": ("cos(x)", "−cos(x)"), "cos(x)": ("−sin(x)", "sin(x)"), "tan(x)": ("1 + tan²(x) = 1/cos²(x)", "−ln|cos(x)|"), "e^x": ("e^x", "e^x"), "ln(x)": ("1/x", "x·ln(x) − x"),
    "1/x": ("−1/x²", "ln|x|"), "√x": ("1/(2√x)", "(2/3)·x·√x"), "a^x": ("ln(a)·a^x", "a^x / ln(a)"),
}


def usual_function(q):
    """The derivative or a primitive of a function every table gives: sin, cos, tan, exp, ln, 1/x, √x."""
    f, lang = q.fold, q.lang
    d, p = re.search(r"\bderive|\bderivative|\bdifferentiate", f), re.search(r"\bprimitive|\bantiderivative|\bintegrale? (?:de|of)\b", f)
    if bool(d) == bool(p) or re.search(r"\bentre\b|\bbetween\b|\bfrom\b|\d", re.sub(r"1 ?/ ?x", "", f)):
        return None
    t = re.sub(r"\s+", "", re.split(r"\b(?:de|of|fonction|function)\s+(?:la fonction |the function )?(?:f\(x\) ?= ?)?", f)[-1]).rstrip("?.!")
    t = re.sub(r"^(?:f\(x\)=)", "", t)
    names = {"sin(x)": "sin(x)", "sinx": "sin(x)", "sinus": "sin(x)", "cos(x)": "cos(x)", "cosx": "cos(x)", "cosinus": "cos(x)", "tan(x)": "tan(x)", "tanx": "tan(x)", "e^x": "e^x", "exp(x)": "e^x", "exponentielle": "e^x", "lafonctionexponentielle": "e^x", "ln(x)": "ln(x)", "lnx": "ln(x)",
             "1/x": "1/x", "√x": "√x", "√(x)": "√x", "sqrt(x)": "√x", "racinedex": "√x", "racinecarreedex": "√x", "a^x": "a^x"}
    g = names.get(t)
    if g is None and re.search(r"racine (?:carree )?de x\b|square root of x\b", f):
        g = "√x"
    if g is None:
        return None
    shown = USUAL[g][0 if d else 1]
    if d:
        return S("algebra", lang, f"({g})' = **{shown}**", value=shown, method="table of derivatives")
    return S("algebra", lang, f"**{shown} + C**", q.t(f"Sa dérivée redonne {g}.", f"Its derivative gives {g} back."), value=shown, method="table of primitives")


def stripped(q):
    """The question without its politeness and its question words, folded."""
    s = q.fold.strip()
    s = re.sub(r"^[\s,.:]+", "", s)
    s = re.sub(FORM, "", s).strip()
    # "un plus un", "3 fois un": the article is a number next to an operation
    s = re.sub(r"\b(?:un|une|one)\b(?=\s*(?:plus|moins|fois|times|minus|divis\w+|multipli\w+|[-+x*×÷])\s*(?:\d|un\b|une\b|one\b))", "1", s)
    s = re.sub(r"(?<=[\d)])(\s*(?:plus|moins|fois|times|minus|(?:divis\w+|multipli\w+)(?: par| by)?|[-+x*/×÷])\s*)(?:un|une|one)\b(?=\s*(?:$|[?.!=]|plus|moins|fois|egal|ca ))", r"\g<1>1", s)
    s = re.sub(rf"(combien (?:font|fait) (?:{NUMBER}|un)) et (?=(?:{NUMBER}|un)\b(?! \w))", r"\1 + ", s).replace("combien font un +", "combien font 1 +")
    for _ in range(4):
        before = s
        s = re.sub(TAIL, "", s).strip()
        for p in LEAD:
            s = re.sub("^" + p, "", s).strip()
        if s == before:
            break
    return s


def as_expression(s):
    """The expression a phrase stands for ("7 fois 8" → "7*8"), or None when words are left."""
    for a, b in PHRASES:
        s = re.sub(a, b, s)
    s = s.strip()
    if IPV4.search(s) or re.search(r"\d{4}-\d\d-\d\d|(?<![\d/.])\d{1,2}/\d{1,2}/(?:19|20)\d\d(?![\d/.])|\d:\d\d(?!\d)", s) or not re.search(r"\d|π|pi", s):
        return None
    bare = re.sub(r"\b(?:sqrt|cbrt|abs|sin|cos|tan|asin|acos|atan|arcsin|arccos|arctan|ln|log10|log2|log|exp|mod|gcd|lcm|pgcd|ppcm|pi|min|max|racine|e)\b|(?<=[\d)])\s*x(?=\s*[\d(√])|(?<=[\d)])\sx(?=\s-\d)", "", s)
    if re.search(r"[a-zà-öø-ÿ_#@\"'&|~`$\\]", bare):
        return None
    if re.fullmatch(rf"\s*\(?\s*[+-]?\s*(?:{NUMBER})\s*[)%°]?\s*", s):  # a lone number is not a calculation
        return None
    return s if re.search(r"[-+*/^!%°×÷:√xX−(]|\b(?:mod|sqrt|cbrt|abs|a?sin|a?cos|a?tan|ln|log\d*|exp|gcd|lcm|pgcd|ppcm|min|max)\b|[²³⁰-⁹]", s) else None


ERRORS = {"zero": ("Ce calcul n'a pas de résultat : il divise par zéro.", "This calculation has no result: it divides by zero."),
          "big": ("Ce calcul est trop grand pour moi : le résultat aurait des milliers de chiffres.", "This calculation is too large for me: its result would have thousands of digits."),
          "domain": ("Ce calcul n'a pas de résultat réel.", "This calculation has no real result.")}


def expression(q):
    s = as_expression(stripped(q))
    if s is None or "=" in s or "<" in s or ">" in s:
        return None
    return computed(q, s)


def computed(q, s, kind="arithmetic", before=""):
    try:
        x, v = expr.compute(s, q.lang)
    except ExprError as e:
        if e.code == "unfinished":
            head = re.sub(r"[-+*/^×÷:−(\s]+$", "", s)
            done = ""
            if as_expression(head):
                try:
                    x, v = expr.compute(head, q.lang)
                    done = f" {expr.show(x, q.lang)} = {written(v, q.lang)}."
                except ExprError:
                    pass
            return S(kind, q.lang, (q.t("L'opération n'est pas finie : il manque **un nombre** à la fin.", "The operation is not finished: **a number** is missing at the end.") + done, "UNKNOWN"),
                     missing=[q.t("un nombre à la fin de l'opération", "a number at the end of the operation")], method="calculator")
        if e.code in ERRORS and e.detail != "i":
            return S(kind, q.lang, (ERRORS[e.code][not q.fr],), method="calculator", checked=e.code)
        return None
    lines = expr.steps(x, q.lang)
    if not isinstance(v, F) and x[0] == "fn" and x[1] in ("sin", "cos", "tan") and x[2][0] not in ("deg",) and x[2][0] == "num":
        before = before or q.t("(angle en radians) ", "(angle in radians) ")
    res = written(v, q.lang)
    chain = [y for y in lines if y != res]
    text = f"{before}{' = '.join(chain)} {'' if res.startswith('≈') else '= '}**{res}**" if chain else f"**{res}**"
    return S(kind, q.lang, (text, "CALCULATED", "arithmetic"), value=v, method="calculator", checked="read twice, same result", data={"expression": s})


def equality(q):
    """"2 + 2 = 5 ?": true or false."""
    s = stripped(q)
    s = re.sub(r"^(?:est-ce que |verifie que |check (?:that|if) |is it true that |is |is it |a-t-on )", "", s)
    if s.count("=") != 1 or re.search(r"[<>]", s):
        return None
    a, b = s.split("=")
    ea, eb = as_expression(a), as_expression(b) or (b.strip() if re.fullmatch(rf"\s*{N}\s*", b) else None)
    if not ea or not eb:
        return None
    try:
        (xa, va), (xb, vb) = expr.compute(ea, q.lang), expr.compute(eb, q.lang)
    except ExprError:
        return None
    ok = expr.same(va, vb)
    left = expr.show(xa, q.lang)
    text = (q.t(f"**Oui** : {left} = {written(va, q.lang)}.", f"**Yes**: {left} = {written(va, q.lang)}.") if ok else
            q.t(f"**Non** : {left} = **{written(va, q.lang)}**, pas {written(vb, q.lang)}.", f"**No**: {left} = **{written(va, q.lang)}**, not {written(vb, q.lang)}."))
    return S("arithmetic", q.lang, text, value=va, method="calculator", checked="read twice, same result")


# ------------------------------------------------------------------ equations
MATH = r"[-+*/^()\[\]=<>≤≥\d.,\sxyztXYabcπ√²³⁰-⁹−–×÷·]"


def _polys(q, s, variables):
    return expr.parse(s.strip().strip(",.;"), q.lang, variables)


def segments(q):
    """The equations written in the question: ["3x + 4 = 10", ...]."""
    t = q.text.replace("–", "-").replace("−", "-")
    t = re.sub(r"\b(?:et|and|dans [RC]|in [RC])\b", " ; ", t)
    t = re.sub(r"[,;]?\s*\b([a-z])\s*=\s*\??\s*$", "", t)  # "x² = 81, x = ?"
    t = re.sub(r"\b[eE]\^", "exp^", t)
    t = re.sub(r"\b(?:y )?a-t-\w+|\b(?:il )?y a\b|(?<=[\d)]) (?:a|admet|have|has)(?= )", " ; ", t)  # the verb "a" is no unknown
    out = []
    for part in re.split(r"[;?]|,\s|:(?!\d)|\.(?=\s|$)|\n|\{|\b(?:tel que|such that|avec|with|pour)\b", t):
        m = re.search(r"((?:(?:exp|ln|log2|log|sqrt|√|sin|cos)\b|(?<![a-zA-ZÀ-ÿ])[a-zA-Z](?![a-zA-ZÀ-ÿ])|(?<=\d)[a-zA-Z](?![a-zA-ZÀ-ÿ])|[-+*/^()\d.,\s×÷²³⁴-⁹])+(?:=|<=|>=|<|>|≤|≥)(?:(?:exp|ln|log2|log|sqrt|√)\b|(?<![a-zA-ZÀ-ÿ])[a-zA-Z](?![a-zA-ZÀ-ÿ])|(?<=\d)[a-zA-Z](?![a-zA-ZÀ-ÿ])|[-+*/^()\d.,\s×÷²³⁴-⁹])+)", part)
        if m and re.search(r"[a-zA-Z]", m.group(1)):
            out.append(m.group(1).strip())
    return out


def equations(q):
    if q.has(r"\bu ?[(_]?[n\d]|\bf ?\(|mtbf|\braison\b|\blien|\bcout|\bcost|\blink|\brouteur|\brouter|loi binom|\bn = ") or IPV4.search(q.text):
        return None
    segs = segments(q)
    if not segs or len(segs) > 4:
        return None
    names = sorted({c for s in segs for c in re.findall(r"(?<![a-zA-Z])[a-zA-Z](?![a-zA-Z])", s)} - {"e", "i"})
    if not names or len(names) > 4:
        return None
    variables = "".join(names)
    rel = [re.search(r"<=|>=|[=<>≤≥]", s).group(0) for s in segs]
    try:
        if len(segs) == 1:
            left, right = re.split(r"<=|>=|[=<>≤≥]", segs[0], maxsplit=1)
            if "=" in right:
                return None
            if left.strip() in names and not re.search("[a-zA-Z]", right):  # x = 5: nothing to solve
                return None
            if rel[0] != "=":
                return inequality(q, left, right, rel[0], names[0]) if len(names) == 1 else None
            if len(names) == 1:
                return one_unknown(q, left, right, names[0])
            return None
        if any(r != "=" for r in rel) or len(segs) != len(names):
            return None
        ps = [A.add(A.poly(_polys(q, a, variables)), A.poly(_polys(q, b, variables)), -1) for a, b in (s.split("=", 1) for s in segs)]
        sol = A.linear_system(ps, names)
    except ExprError:
        return None
    if sol == "none":
        return S("equation", q.lang, q.t("Ce système n'a **aucune solution** : les équations se contredisent.", "This system has **no solution**: the equations contradict each other."), method="linear system")
    if sol == "many":
        return S("equation", q.lang, q.t("Ce système a **une infinité de solutions** : les équations disent la même chose.", "This system has **infinitely many solutions**: the equations say the same thing."), method="linear system")
    w = " ; ".join(f"{n} = {written(sol[n], q.lang)}" for n in names)
    return S("equation", q.lang, f"**{w}**", (q.t("Vérification : ces valeurs, remises dans chaque équation, la rendent vraie.", "Check: put back into each equation, these values make it true."), "CALCULATED"),
             value=sol, method="linear system", checked="solutions put back into the equations")


def one_unknown(q, left, right, v):
    lx, rx = _polys(q, left.replace("exp^", "e^"), v), _polys(q, right.replace("exp^", "e^"), v)
    show = f"{expr.show(lx, q.lang)} = {expr.show(rx, q.lang)}"
    try:
        (a, b), (c, d) = A.ratio(lx), A.ratio(rx)
        p = A.add(A.mul(a, d), A.mul(c, b), -1)
        den = A.mul(b, d)
        cs = A.coefs(p, v)
    except ExprError:
        return transcendental(q, lx, rx, v, show)
    complex_ok = q.has(r"\bdans c\b|\bin c\b|complexe")
    count = q.has(r"combien de solutions|how many (?:real )?solutions")
    if len(cs) == 3 and cs[2]:
        d_, real, cplx = A.quadratic(cs)
        delta = f"Δ = {'' if cs[1] >= 0 else '('}{fmt(cs[1], q.lang)}{'' if cs[1] >= 0 else ')'}² − 4 × {_par(cs[2], q)} × {_par(cs[0], q)} = {fmt(d_, q.lang)}"
        if real:
            sols = q.t(" et ", " and ").join(f"{v} = {written(r, q.lang)}" for r in real)
            head = q.t(f"{len(real)} solution{'s' if len(real) > 1 else ''} : **{sols}**", f"{len(real)} solution{'s' if len(real) > 1 else ''}: **{sols}**")
            why = q.t("Δ > 0 : deux solutions réelles.", "Δ > 0: two real solutions.") if len(real) == 2 else q.t("Δ = 0 : une solution double.", "Δ = 0: one double solution.")
        else:
            w = q.t(" et ", " and ").join(f"{v} = {A.show_complex(z, q.lang)}" for z in cplx)
            if complex_ok:
                head = f"**{w}**"
            else:
                head = q.t(f"**Non, aucune solution réelle** : Δ < 0. Dans les nombres complexes : {w}." if not count else f"**Aucune solution réelle** (0 solution) : Δ < 0. Dans les nombres complexes : {w}.",
                           f"**No real solution**: Δ < 0. In complex numbers: {w}.")
            why = ""
        return S("equation", q.lang, head, (f"{delta}. {why}".strip(), "CALCULATED", "discriminant"), value=real or cplx, method="quadratic equation", checked="solutions put back into the equation")
    roots, whole = A.solve_poly(cs)
    if roots is None:
        always = not cs[0]
        return S("equation", q.lang, q.t("**Toutes les valeurs conviennent** : les deux côtés sont égaux." if always else "**Aucune solution** : les deux côtés ne sont jamais égaux.",
                                         "**Every value works**: both sides are equal." if always else "**No solution**: the two sides are never equal."), method="equation")
    dcs = A.coefs(den, v)
    roots = [r for r in roots if A.at(dcs, r) != 0]
    if not whole:
        return None
    if not roots:
        return S("equation", q.lang, q.t("**Aucune solution réelle.**", "**No real solution.**"), method="equation")
    for r in roots:
        if not A.zero(A.at(cs, r), max(abs(c) for c in cs)):
            return None
    sols = q.t(" et ", " and ").join(f"{v} = {written(r, q.lang)}" for r in roots)
    out = [f"**{sols}**"]
    if len(cs) == 2:
        chain = [show]
        if A.show_poly(cs, v, q.lang) + " = 0" != show:
            rhs = f"{A.show_poly([F(0), cs[1]], v, q.lang)} = {written(-cs[0], q.lang)}"
            if rhs != show:
                chain.append(rhs)
        out.append(" → ".join(chain + [f"{v} = {written(roots[0], q.lang)}"]))
        lv = expr.value(lx, {v: roots[0]})
        out.append(q.t(f"Vérification : chaque côté vaut {written(lv, q.lang)} pour {v} = {written(roots[0], q.lang)}.", f"Check: both sides equal {written(lv, q.lang)} when {v} = {written(roots[0], q.lang)}."))
    return S("equation", q.lang, *out, value=roots[0] if len(roots) == 1 else roots, method="equation", checked="solutions put back into the equation")


def _par(v, q):
    return f"({fmt(v, q.lang)})" if v < 0 else fmt(v, q.lang)


def transcendental(q, lx, rx, v, show):
    """2^x = 1024, e^x = 5, ln(x) = 3: one function of a linear expression equals a number."""
    if A.variables(lx) and A.variables(rx):
        return None
    if A.variables(rx):
        lx, rx = rx, lx
    k = expr.value(rx)
    from decimal import localcontext
    with localcontext() as c:
        c.prec = expr.DIGITS
        rule = ""
        if lx[0] == "bin" and lx[1] == "^" and not A.variables(lx[2]):
            base = expr.value(lx[2])
            if k <= 0 or base <= 0 or base == 1:
                return S("equation", q.lang, q.t("**Aucune solution réelle** : une puissance d'un nombre positif est toujours positive.", "**No real solution**: a power of a positive number is always positive."), method="equation")
            y = expr.exact(expr.dec(k).ln() / expr.dec(base).ln())
            inner, rule = lx[3], f"{expr.show(lx[3], q.lang)} = ln({fmt(k, q.lang) if isinstance(k, F) else written(k, q.lang)}) / ln({expr.show(lx[2], q.lang)})"
        elif lx[0] == "fn" and lx[1] in ("ln", "log", "log2", "exp", "sqrt"):
            inner = lx[2]
            if lx[1] in ("exp",) and k <= 0 or lx[1] == "sqrt" and k < 0:
                return S("equation", q.lang, q.t("**Aucune solution réelle.**", "**No real solution.**"), method="equation")
            y = {"ln": lambda: expr.dec(k).exp(), "log": lambda: expr.apply2("^", F(10), k), "log2": lambda: expr.apply2("^", F(2), k), "exp": lambda: expr.call("ln", [k]), "sqrt": lambda: k * k}[lx[1]]()
            rule = f"{expr.show(inner, q.lang)} = " + {"ln": f"e^{written(k, q.lang)}", "log": f"10^{written(k, q.lang)}", "log2": f"2^{written(k, q.lang)}", "exp": f"ln({written(k, q.lang)})", "sqrt": f"{written(k, q.lang)}²"}[lx[1]]
        else:
            return None
        cs = A.coefs(A.poly(inner), v)
        if len(cs) != 2:
            return None
        x = expr.apply2("/", expr.apply2("-", y, cs[0]), cs[1])
        back = expr.value(lx, {v: x})
        if not expr.same(expr.exact(back), k) and abs(expr.dec(back) - expr.dec(k)) > abs(expr.dec(k)) * Decimal("1e-12"):
            return None
    res = written(x, q.lang)
    return S("equation", q.lang, f"**{v} {'' if res.startswith('≈') else '= '}{res}**", f"{show} → {rule}", value=x, method="equation", checked="solution put back into the equation")


def inequality(q, left, right, op, v):
    p = A.add(A.poly(_polys(q, left, v)), A.poly(_polys(q, right, v)), -1)
    cs = A.coefs(p, v)
    if len(cs) != 2:
        return None
    op = {"<=": "≤", ">=": "≥"}.get(op, op)
    if cs[1] < 0:
        op = {"<": ">", ">": "<", "≤": "≥", "≥": "≤"}[op]
    x = -cs[0] / cs[1]
    note = q.t(" (le sens change : on divise par un nombre négatif)", " (the sign flips: we divide by a negative number)") if cs[1] < 0 else ""
    return S("equation", q.lang, f"**{v} {op} {written(x, q.lang)}**{note}", value=x, method="inequality", checked="boundary put back into both sides")


# ------------------------------------------------------------------ functions, derivatives, integrals
FX = re.compile(r"\b[fgh]\s*\(\s*x\s*\)\s*=\s*([-+*/^()\d.,\sx×÷²³⁴-⁹−]+)")
POLY = r"([-+−]?\s*(?:[-+*/^()\d.,\sx×÷²³⁴-⁹−]*x[-+*/^()\d.,\sx×÷²³⁴-⁹−]*))"


def _cs(q, s, v="x"):
    s = re.sub(r"[\s.,;]+$", "", s.replace("−", "-"))
    return A.coefs(A.poly(expr.parse(s, q.lang, v)), v)


def functions(q):
    t = q.text.replace("–", "-").replace("−", "-")
    m = FX.search(t)
    body = m.group(1) if m else None
    if body is None:
        m = re.search(r"(?:de|of|:|d[ée]rive[rz]?|factorise[rz]?|factor|d[ée]veloppe[rz]?|expand|r[ée]duis|r[ée]duire|simplifie[rz]?|simplify|calcule[rz]?|et r[ée]duis|differentiate|entre 0 et \d+ de|racines de|roots of)\s+" + POLY, t, re.I)
        body = m.group(1) if m else None
    if not body or "x" not in body:
        return None
    try:
        body = re.split(r"\s+(?:dx|sur|entre|au|pour|for|between|from)\b|\bdx\b|\.\s", body)[0]
        tree = expr.parse(re.sub(r"[\s.,;]+$", "", body), q.lang, "x")
        cs = A.coefs(A.poly(tree), "x")
    except ExprError:
        return None
    lang = q.lang
    P = lambda c: A.show_poly(c, "x", lang)  # noqa: E731
    w = lambda v: written(v, lang)  # noqa: E731
    at = re.search(rf"\b[fgh]\s*(')?\s*\(\s*{N}\s*\)", t)
    f = q.fold
    if re.search(r"\bderive|\bderivee|\bderivative|differentiate|f'|\btangente|\btangent|\bpente|\bslope", f):
        d = A.diff(cs)
        x0 = at and number(at.group(2), lang)
        if x0 is None:
            m0 = re.search(rf"(?:abscisse|x ?=|au point|en|at) {N}", t)
            x0 = number(m0.group(1), lang) if m0 and re.search(r"tangent|pente|slope|abscisse|f'", f) else None
        if x0 is not None:
            y = A.at(d, x0)
            what = q.t("La pente de la tangente est ", "The slope of the tangent is ") if re.search("tangent|pente|slope", f) else ""
            return S("algebra", lang, f"{what}f'({fmt(x0, lang)}) = **{w(y)}**", q.t(f"Dérivée : f'(x) = {P(d)}. On remplace x par {fmt(x0, lang)}.", f"Derivative: f'(x) = {P(d)}. Then x is replaced by {fmt(x0, lang)}."), value=y, method="derivative")
        return S("algebra", lang, f"f'(x) = **{P(d)}**", q.t("Règle : la dérivée de xⁿ est n·xⁿ⁻¹, terme par terme.", "Rule: the derivative of xⁿ is n·xⁿ⁻¹, term by term."), value=P(d), method="derivative", data={"f": P(cs)})
    if re.search(r"integrale|integral|aire sous|area under|primitive|antiderivative", f):
        lim = re.search(rf"(?:entre|de|between|from) {N} (?:et|a|à|and|to) {N}", t)
        pr = A.primitive(cs)
        if lim:
            a, b = number(lim.group(1), lang), number(lim.group(2), lang)
            v = A.integral(cs, a, b)
            return S("algebra", lang, f"**{w(v)}**", q.t(f"Une primitive est F(x) = {P(pr)} ; l'intégrale vaut F({fmt(b, lang)}) − F({fmt(a, lang)}) = {w(A.at(pr, b))} − {_par2(A.at(pr, a), lang)}.",
                                                        f"An antiderivative is F(x) = {P(pr)}; the integral is F({fmt(b, lang)}) − F({fmt(a, lang)}) = {w(A.at(pr, b))} − {_par2(A.at(pr, a), lang)}."), value=v, method="integral")
        return S("algebra", lang, f"F(x) = **{P(pr)}** + C", q.t("C est une constante quelconque ; en dérivant F, on retrouve la fonction de départ.", "C is any constant; the derivative of F gives the function back."), value=P(pr), method="integral")
    if re.search(r"discriminant", f) and len(cs) == 3:
        d = A.discriminant(cs)
        return S("algebra", lang, f"Δ = b² − 4ac = {_par(cs[1], q)}² − 4 × {_par(cs[2], q)} × {_par(cs[0], q)} = **{fmt(d, lang)}**", value=d, method="discriminant")
    if re.search(r"\bracines?\b|\broots?\b|\bzeros?\b", f):
        return one_unknown(q, body, "0", "x")
    if re.search(r"factoris|\bfactor\b", f):
        rs, rest = A.rational_roots(cs)
        if len(rs) < len(cs) - 1:
            if len(cs) == 3 and A.discriminant(cs) < 0:
                return S("algebra", lang, q.t(f"{P(cs)} **ne se factorise pas** dans les réels : Δ = {fmt(A.discriminant(cs), lang)} < 0.", f"{P(cs)} **cannot be factored** over the reals: Δ = {fmt(A.discriminant(cs), lang)} < 0."), method="factor")
            return None
        lead = cs[-1]
        parts = "".join("x" if not r else f"(x {'−' if r > 0 else '+'} {w(abs(r))})" for r in sorted(rs, key=lambda r: (-r)))
        k = "" if lead == 1 else "−" if lead == -1 else w(lead)
        return S("algebra", lang, f"{P(cs)} = **{k}{parts}**", value=parts, method="factor", checked="expanded again")
    if re.search(r"developp|expand|redui|simplif", f):
        return S("algebra", lang, f"{expr.show(tree, lang)} = **{P(cs)}**", value=P(cs), method="expand")
    if at and not at.group(1):
        x0 = number(at.group(2), lang)
        y = A.at(cs, x0)
        return S("algebra", lang, f"f({fmt(x0, lang)}) = **{w(y)}**", q.t(f"On remplace x par {fmt(x0, lang)} dans {P(cs)}.", f"x is replaced by {fmt(x0, lang)} in {P(cs)}."), value=y, method="function")
    ant = re.search(rf"antecedents? de {N}", f)
    if ant:
        return one_unknown(q, body, ant.group(1), "x")
    x0 = re.search(rf"\b(?:pour|for|si|when|if|quand) x ?= ?{N}", t)
    if x0:
        v = number(x0.group(1), lang)
        y = A.at(cs, v)
        return S("algebra", lang, f"{P(cs)} = **{w(y)}** {q.t('pour', 'for')} x = {fmt(v, lang)}", value=y, method="function")
    return None


INF = r"(?:([-+−])\s*)?(?:l'infini|infinity|infini|∞|\binf\b|oo\b)"


def limits(q):
    """The limit of a quotient of polynomials: at infinity by the leading terms, at a point by removing the common root."""
    if not q.has(r"\blimites?\b|\blim\b|\blimit\b"):
        return None
    t = q.text.replace("–", "-").replace("−", "-")
    m = re.search(rf"(?:limite?s?|lim)\b\s*(?:de |of |:)?\s*(?:f\(x\) = |la fonction )?(.+?)\s*,?\s*(?:quand|lorsque|when|as|en|pour|at|si)\s+(?:x\s*)?(?:tend vers|tends? to|approaches|->|→|goes to|=)?\s*(?:{INF}|{N})(?!\w)", t, re.I)
    if not m:
        return None
    lang = q.lang
    try:
        tree = expr.parse(m.group(1).strip(), lang, "x")
        top, bottom = A.ratio(tree)
        a, b = A.coefs(top, "x") or [F(0)], A.coefs(bottom, "x")
    except (ExprError, TypeError):
        return None
    shown, w = expr.show(tree, lang), lambda v: written(v, lang)
    if m.group(3) is None:
        plus = m.group(2) not in ("-", "−")
        da, db = len(a) - 1, len(b) - 1
        if not any(a) or da < db:
            return S("algebra", lang, "**0**", q.t(f"Dans {shown}, le bas grandit plus vite que le haut.", f"In {shown}, the bottom grows faster than the top."), value=F(0), method="limit")
        k = a[-1] / b[-1]
        if da == db:
            return S("algebra", lang, f"**{w(k)}**", q.t("À l'infini, seuls comptent les termes de plus haut degré.", "At infinity only the leading terms matter."), value=k, method="limit")
        up = (k > 0) == (plus or (da - db) % 2 == 0)
        return S("algebra", lang, f"**{'+' if up else '−'}∞**", q.t("À l'infini, seuls comptent les termes de plus haut degré.", "At infinity only the leading terms matter."), method="limit")
    x0 = number(m.group(3), lang)
    if x0 is None:
        return None
    for _ in range(8):
        if A.at(b, x0) != 0 or A.at(a, x0) != 0:
            break
        a, b = A._deflate(a, x0), A._deflate(b, x0)
    if A.at(b, x0) == 0:
        return S("algebra", lang, q.t(f"**Pas de limite finie** en {fmt(x0, lang)} : le bas s'annule, pas le haut.", f"**No finite limit** at {fmt(x0, lang)}: the bottom is zero there, the top is not."), method="limit")
    v = A.at(a, x0) / A.at(b, x0)
    return S("algebra", lang, f"**{w(v)}**", value=v, method="limit")


def _par2(v, lang):
    return f"({written(v, lang)})" if v < 0 else written(v, lang)


def recurrence(q):
    """u(n+1) = a·u(n) + b, computed term by term."""
    f, lang = q.fold, q.lang
    m = re.search(r"\b([uvw]) ?[(_]? ?n ?\+ ?1 ?\)? ?= ?([^,;.?]*?\b\1 ?[(_]? ?n ?\)?[^,;?]*?)(?=\s*(?:,|;|\?|\.(?:\s|$)|$|\b(?:avec|with|et|and|ou|where|calcul|quel|what|find|trouve)\b))", f)
    if not m:
        return None
    n0 = re.search(rf"\b{m.group(1)} ?[(_]? ?([01]) ?\)? ?(?:=|vaut|est) ?{N}", f)
    if not n0:
        return need("sequence", lang, "le premier terme", "the first term", "sequence")
    body = re.sub(rf"\b{m.group(1)} ?[(_]? ?n ?\)?", "x", m.group(2)).strip()
    try:
        cs = A.coefs(A.poly(expr.parse(body, lang, "x")), "x")
    except ExprError:
        return None
    ns = [int(x) for x in re.findall(rf"\b{m.group(1)} ?[(_]? ?(\d+) ?\)?(?! ?(?:=|vaut))", f)]
    start, v = int(n0.group(1)), number(n0.group(2), lang)
    if not ns or len(cs) > 3 or not start <= ns[-1] <= 200:
        return None
    terms = [v]
    for _ in range(ns[-1] - start):
        terms.append(A.at(cs, terms[-1]))
        if terms[-1].numerator.bit_length() > 4000:
            return None
    shown = " ; ".join(f"{m.group(1)}{start + i} = {written(x, lang)}" for i, x in enumerate(terms[:-1][:6])) + (" ; …" if len(terms) > 7 else "")
    return S("sequence", lang, f"{m.group(1)}{ns[-1]} = **{written(terms[-1], lang)}**", q.t("Terme après terme : ", "Term by term: ") + shown + ".", value=terms[-1], method="recurrence")


def sequences(q):
    f, lang = q.fold, q.lang
    m = re.search(rf"\b(?:somme (?:des|de tous les) (?:entiers|nombres(?: entiers)?) (?:de|entre)|sum of (?:the )?(?:integers|numbers|whole numbers) from) {N} (?:a|et|to) {N}", f) or \
        re.search(rf"^\D*{N} ?\+ ?\d+ ?\+(?: ?\d+ ?\+)* ?(?:\.\.\.|…) ?\+ ?{N}", f)
    if m:
        a, b = number(m.group(1), lang), number(m.group(2), lang)
        if a.denominator == b.denominator == 1 and a <= b:
            v = (a + b) * (b - a + 1) / 2
            return S("sequence", lang, f"**{fmt(v, lang)}**", q.t(f"Somme = nombre de termes × (premier + dernier) / 2 = {fmt(b - a + 1, lang)} × ({fmt(a, lang)} + {fmt(b, lang)}) / 2.",
                                                              f"Sum = number of terms × (first + last) / 2 = {fmt(b - a + 1, lang)} × ({fmt(a, lang)} + {fmt(b, lang)}) / 2."), value=v, method="sequence")
    r = recurrence(q)
    if r is not None:
        return r
    if not re.search(r"suite|sequence|progression", f) or not re.search(r"arithmeti|geometri", f):
        return None
    geo = re.search("geometri", f)
    ratio = re.search(rf"(?:raison|ratio|common difference)(?: (?:q|r|est|de|of|is|egale a))*\s*[=:]?\s*{N}", f)
    first = re.search(rf"u ?_?([01]) ?= ?{N}", f) or re.search(rf"premier terme()(?: (?:est|de|egal a))*(?: u ?_?[01] ?=)? ?{N}|first term() (?:is |of )?{N}", f)
    if not ratio or not first:
        return need("sequence", lang, "le premier terme" if ratio else "la raison", "the first term" if ratio else "the ratio", "sequence")
    g = [x for x in first.groups() if x is not None]
    start, u0, r = int(g[0] or 0), number(g[-1], lang), number(ratio.group(1), lang)
    name = "u"
    term = lambda n: u0 * r ** (n - start) if geo else u0 + (n - start) * r  # noqa: E731
    total = re.search(rf"somme des {N} premiers termes|sum of the first {N} terms", f)
    if total:
        n = int(number(next(x for x in total.groups() if x), lang))
        terms = [term(start + i) for i in range(min(n, 5000))]
        v = sum(terms)
        rule = f"{name}{start} × (1 − qⁿ) / (1 − q)" if geo else q.t("nombre de termes × (premier + dernier) / 2", "number of terms × (first + last) / 2")
        return S("sequence", lang, f"**{fmt(v, lang)}**", q.t(f"Somme des {n} premiers termes = {rule} ; le dernier vaut {fmt(terms[-1], lang)}.", f"Sum of the first {n} terms = {rule}; the last one is {fmt(terms[-1], lang)}."), value=v, method="sequence")
    ns = [int(x) for x in re.findall(r"\bu ?_?(\d+)\b(?! ?=)", f)]
    rank = re.search(r"\b(\d+) ?(?:e|eme|ieme|th|st|nd|rd) (?:terme|term)\b|\bterme (?:de rang |numero )(\d+)", f)
    if rank and not ns:  # the 10th term, counted from the first
        k = int(rank.group(1) or rank.group(2))
        ns = [start + k - 1] if rank.group(1) else [k]
    if not ns or ns[-1] > 5000 or ns[-1] < start:
        return None
    n = ns[-1]
    v = term(n)
    k = n - start
    calc = f"{fmt(u0, lang)} × {fmt(r, lang)}^{k}" if geo else f"{fmt(u0, lang)} + {k} × {_par2(r, lang)}"
    return S("sequence", lang, f"u{n} = {calc} = **{fmt(v, lang)}**", value=v, method="sequence")


# ------------------------------------------------------------------ whole numbers, lists
def factorize(n):
    out, p = [], 2
    while p * p <= n:
        while n % p == 0:
            out.append(p)
            n //= p
        p += 1 if p == 2 else 2
    return out + ([n] if n > 1 else [])


def integers(q):
    f, lang = q.fold, q.lang
    ns = [number(x, lang) for x in re.findall(rf"(?<![\w.,]){N}(?![\w])", re.sub(r"(\d), (?=\d)", r"\1 ; ", f))]
    whole = [int(n) for n in ns if n is not None and n.denominator == 1]
    w = lambda v: fmt(v, lang)  # noqa: E731
    if re.search(r"\bpgcd\b|\bgcd\b|plus grand (?:commun diviseur|diviseur commun)|greatest common", f) and len(whole) >= 2:
        v = math.gcd(*whole)
        return S("arithmetic", lang, f"**{w(v)}**", " ; ".join(f"{w(n)} = {w(v)} × {w(n // v)}" for n in whole) if v else "", value=F(v), method="gcd")
    if re.search(r"\bppcm\b|\blcm\b|plus petit (?:commun multiple|multiple commun)|least common", f) and len(whole) >= 2 and 0 not in whole:
        v = math.lcm(*whole)
        return S("arithmetic", lang, f"**{w(v)}**", " ; ".join(f"{w(v)} = {w(n)} × {w(v // n)}" for n in whole), value=F(v), method="lcm")
    if len(whole) == 1 and 1 < whole[0] < 10 ** 12:
        n = whole[0]
        if re.search(r"facteurs premiers|prime factor|decompos", f):
            fs = factorize(n)
            sup = "⁰¹²³⁴⁵⁶⁷⁸⁹"
            s = " × ".join(str(p) + ("".join(sup[int(c)] for c in str(fs.count(p))) if fs.count(p) > 1 else "") for p in sorted(set(fs)))
            return S("arithmetic", lang, f"{w(n)} = **{s}**" if len(fs) > 1 else q.t(f"{w(n)} est un **nombre premier** : il ne se décompose pas.", f"{w(n)} is **prime**: it has no other factors."), value=s, method="factorisation", checked="product of the factors")
        if re.search(rf"nombres? premier|\bprime\b|\d(?: est| is|,)?(?:-il| il| -t-il)? (?:un |a )?(?:nombre )?premier\b|\d est-il premier|premier (?:ou|or) (?:pas|non)", f) and not re.search(r"\b(?:en|le|la|au|du) premier|d'abord", f):
            fs = factorize(n)
            return S("arithmetic", lang, q.t(f"**Oui**, {w(n)} est un nombre premier : aucun nombre de 2 à {math.isqrt(n)} ne le divise.", f"**Yes**, {w(n)} is prime: no number from 2 to {math.isqrt(n)} divides it.") if len(fs) == 1 else
                     q.t(f"**Non**, {w(n)} n'est pas un nombre premier : {w(n)} = {w(fs[0])} × {w(n // fs[0])}.", f"**No**, {w(n)} is not prime: {w(n)} = {w(fs[0])} × {w(n // fs[0])}."), value=len(fs) == 1, method="primality")
        if re.search(r"\b(?:pair|impair|even|odd)\b", f):
            even = n % 2 == 0
            yes = even if re.search(r"\bpair\b|\beven\b", f) else not even
            return S("arithmetic", lang, (q.t("**Oui**", "**Yes**") if yes else q.t("**Non**", "**No**")) + q.t(f" : {w(n)} est {'pair' if even else 'impair'}.", f": {w(n)} is {'even' if even else 'odd'}."), value=yes, method="parity")
    m = None if re.search(r"\b(?:dhcp|baux|bail|leases?|adresses?|address\w*|ip|routeur|router|box|ports?)\b", f) else re.search(rf"\b(?:reste|quotient|remainder|division euclidienne)\b.*?{N} (?:par|by|et) {N}", f)
    if m:
        a, b = number(m.group(1), lang), number(m.group(2), lang)
        if a.denominator == b.denominator == 1 and b > 0:
            qu, re_ = divmod(int(a), int(b))
            both = re.search(r"quotient", f)
            text = q.t(f"Quotient : **{w(qu)}**, reste : **{w(re_)}**", f"Quotient: **{w(qu)}**, remainder: **{w(re_)}**") if both else q.t(f"Le reste est **{w(re_)}**", f"The remainder is **{w(re_)}**")
            return S("arithmetic", lang, text, f"{w(a)} = {w(b)} × {w(qu)} + {w(re_)}", value=F(re_), method="division")
    if re.search(r"\bsimplifi|\birreductible|\bsimplify|lowest terms", f):
        m = re.search(r"(-?\d+)\s*/\s*(\d+)", f)
        if m and int(m.group(2)):
            v = F(int(m.group(1)), int(m.group(2)))
            g = math.gcd(int(m.group(1)), int(m.group(2)))
            if re.search(r"/\s*\d+\s*[-+*/x×]", f):
                return None
            return S("arithmetic", lang, f"{m.group(1)}/{m.group(2)} = **{v.numerator}{'/' + str(v.denominator) if v.denominator > 1 else ''}**", q.t(f"On divise le haut et le bas par {g}.", f"Divide the top and the bottom by {g}."), value=v, method="fraction")
    return None


STATS = [("mean", r"\bmoyenne\b|\bmean\b|\baverage\b"), ("median", r"\bmediane?\b"), ("range", r"\betendue\b|\brange\b"), ("sd", r"ecart[- ]type|standard deviation"), ("var", r"\bvariance\b"),
         ("max", r"\bmaximum\b|plus grande? (?:valeur|nombre)|largest"), ("min", r"\bminimum\b|plus petite? (?:valeur|nombre)|smallest"), ("sum", r"\bsomme\b|\bsum\b|\btotal\b")]


def number_list(q):
    """The longest list of numbers in the question ("12, 15 et 9")."""
    f = re.sub(r"\bet\b|\band\b|;", ",", q.fold)
    best = []
    for m in re.finditer(rf"(?<![\w.,])-?(?:\d+(?:[.,]\d+)?)(?:\s*,\s+-?\d+(?:[.,]\d+)?)+|(?<![\w.,])\d+(?:\s*,\s*\d+){{2,}}", f):
        xs = [number(x, q.lang) for x in re.split(r"\s*,\s+" if re.search(r",\s", m.group(0)) else ",", m.group(0))]
        xs = [x for x in xs if x is not None]
        best = max(best, xs, key=len)
    return best


def weighted_pairs(q):
    """(values, weights) of a weighted mean said in the question, or None: "12 (coefficient 2) et 15 (coefficient 3)",
    "12 coef 2, 15 coef 3", "notes 12, 15 et 9 avec les coefficients 2, 3 et 1"."""
    f, lang = q.fold, q.lang
    n = r"(-?\d+(?:[.,]\d+)?)"
    tag = r"(?:coef\w*|poids|ponderation|weights?|weighted)"
    pairs = re.findall(rf"(?<![\w.,]){n}\s*(?:\(\s*{tag}\s*(?::|=|de|of)?\s*{n}\s*\)|(?:avec (?:un |le )?|with (?:a )?)?{tag}\s*(?::|=|de |of )?\s*{n})", f)
    if len(pairs) >= 2:
        xs = [number(x, lang) for x, w1, w2 in pairs]
        ws = [number(w1 or w2, lang) for x, w1, w2 in pairs]
        return (xs, ws) if None not in xs + ws else None
    m = re.search(rf"\b{tag}\s*(?:respectifs?\s*|respective\s*)?(?::|de |of |sont |are )?\s*{n}((?:\s*(?:,|;|et|and)\s*{n})+)", f)
    if m:
        ws = [number(x, lang) for x in re.findall(r"-?\d+(?:[.,]\d+)?", m.group(0))]
        rest = q.__class__(q.text[:m.start()] + " " + q.text[m.end():], lang)
        xs = number_list(rest)
        if len(xs) == len(ws) >= 2 and None not in ws:
            return xs, ws
    return None


SAMPLE_NAMES = {"var": ("Variance d'échantillon (division par n − 1)", "Sample variance (dividing by n − 1)"),
                "sd": ("Écart-type d'échantillon (division par n − 1)", "Sample standard deviation (dividing by n − 1)")}
POP_NAMES = {"var": ("Variance de la population (division par n)", "Population variance (dividing by n)"),
             "sd": ("Écart-type de la population (division par n)", "Population standard deviation (dividing by n)")}


def stats(q):
    """Descriptive statistics of a list of numbers, exact (vint/solve/describe.py, shared with the scan engine): each
    one under its own name; population and sample apart; a quantile with its method; what does not exist said so."""
    from vint.solve import describe, scan_stats
    f, lang = q.fold, q.lang
    if re.search(r"vitesse moyenne|debit moyen|average (?:speed|rate)|binomial|\bloi\b|\bgigue\b|\bjitter\b|coefficient de variation|coefficient of variation|"
                 r"\bcorrelation|\bcovariance\b|\bregression\b", f):
        return None
    new = [k for k in scan_stats.stat_kinds(f) if k in ("median", "variance", "sd", "iqr", "quartile", "percentile", "mode", "wmean")]
    kinds = [{"variance": "var"}.get(k, k) for k in new]
    for k, p in STATS:
        if k in ("mean", "range", "max", "min", "sum") and re.search(p, f) and not (k == "mean" and "wmean" in kinds):
            kinds.append(k)
    if "coefficient" in f and "wmean" not in kinds:
        return None
    if not kinds:
        return None
    w = lambda v: written(v, lang)  # noqa: E731
    t = q.t
    if "wmean" in kinds:
        got = weighted_pairs(q)
        if got is None:
            return need("statistics", lang, "le poids (coefficient) de chaque valeur", "the weight of each value", "weighted mean")
        xs, ws = got
        why = describe.why("wmean", xs, weights=ws)
        if why:
            return S("statistics", lang, t(f"Moyenne pondérée : **non définie** ({why[0]}).", f"Weighted mean: **not defined** ({why[1]})."), method="weighted mean")
        v = describe.weighted_mean(xs, ws)
        top = " + ".join(f"{fmt(x, lang)} × {fmt(c, lang)}" for x, c in zip(xs, ws))
        bottom = " + ".join(fmt(c, lang) for c in ws)
        return S("statistics", lang, t(f"Moyenne pondérée : ({top}) / ({bottom}) = **{w(v)}**", f"Weighted mean: ({top}) / ({bottom}) = **{w(v)}**"),
                 value=v, method="weighted mean")
    xs = number_list(q)
    if len(xs) < 2 or quantities(q.text, lang) and kinds == ["sum"]:
        return None
    n = len(xs)
    s = sorted(xs)
    sample = scan_stats.sample_asked(f)
    method = scan_stats.method_asked(f)
    m_fr, m_en = scan_stats.METHOD_SAY[method]
    out, first, again = [], None, []

    def put(text_fr, text_en, v, other=None):
        """A line; other: the same value computed by Python's statistics module, compared before answering."""
        nonlocal first
        out.append(t(text_fr, text_en))
        first = v if first is None else first
        if other is not None and v is not None:
            again.append((v, other))

    sorted_fr, sorted_en = "valeurs triées : " + ", ".join(fmt(x, lang) for x in s), "sorted values: " + ", ".join(fmt(x, lang) for x in s)
    for k in kinds:
        if k == "mean":
            v = describe.mean(xs)
            put(f"Moyenne : **{w(v)}** (({' + '.join(fmt(x, lang) for x in xs)}) / {n})", f"Mean: **{w(v)}** (({' + '.join(fmt(x, lang) for x in xs)}) / {n})", v, statistics.fmean(map(float, xs)))
        elif k == "median":
            v = describe.median(xs)
            put(f"Médiane : **{w(v)}** ({sorted_fr})", f"Median: **{w(v)}** ({sorted_en})", v, statistics.median(map(float, xs)))
        elif k == "range":
            v = s[-1] - s[0]
            put(f"Étendue : **{w(v)}** ({fmt(s[-1], lang)} − {fmt(s[0], lang)})", f"Range: **{w(v)}** ({fmt(s[-1], lang)} − {fmt(s[0], lang)})", v)
        elif k in ("var", "sd"):
            for smp in ([False, True] if sample is None else [sample]):
                names = SAMPLE_NAMES[k] if smp else POP_NAMES[k]
                why = describe.why("sd" if k == "sd" else "variance", xs, sample=smp)
                if why:
                    put(f"{names[0]} : **non défini{'e' if k == 'var' else ''}** ({why[0]})", f"{names[1]}: **not defined** ({why[1]})", None)
                    continue
                var = describe.variance(xs, smp)
                mean = describe.mean(xs)
                if k == "var":
                    put(f"{names[0]} : **{w(var)}** (somme des carrés des écarts à la moyenne {w(mean)}, divisée par {n - 1 if smp else n})",
                        f"{names[1]}: **{w(var)}** (sum of the squared deviations from the mean {w(mean)}, divided by {n - 1 if smp else n})", var,
                        (statistics.variance if smp else statistics.pvariance)([float(x) for x in xs]))
                else:
                    v = expr.root(var)
                    put(f"{names[0]} : **{w(v)}** (racine carrée de la variance {w(var)} ; moyenne {w(mean)})",
                        f"{names[1]}: **{w(v)}** (square root of the variance {w(var)}; mean {w(mean)})", v,
                        (statistics.stdev if smp else statistics.pstdev)([float(x) for x in xs]))
            if sample is None:
                out.append((t("La question ne dit pas s'il s'agit de toute la population ou d'un échantillon : je donne les deux, chacun sous son nom.",
                              "The question does not say whether this is the whole population or a sample: I give both, each under its own name."), "ASSUMPTION"))
        elif k == "quartile":
            qs = describe.quartiles(xs, method)
            for i in scan_stats.quartiles_asked(f):
                v = qs[i - 1]
                name = (["Premier quartile (Q1)", "Deuxième quartile (Q2, la médiane)", "Troisième quartile (Q3)"][i - 1], ["First quartile (Q1)", "Second quartile (Q2, the median)", "Third quartile (Q3)"][i - 1])
                if v is None:
                    why = describe.quantile_why(n, F(i, 4), method)
                    put(f"{name[0]} : **non défini** ({why[0]})", f"{name[1]}: **not defined** ({why[1]})", None)
                else:
                    put(f"{name[0]} : **{w(v)}**", f"{name[1]}: **{w(v)}**", v,
                        statistics.quantiles([float(x) for x in xs], n=4, method=method)[i - 1] if method in ("inclusive", "exclusive") and n >= 2 else None)
            out.append((t(f"Méthode : {m_fr} ({sorted_fr}). D'autres méthodes donnent d'autres valeurs.", f"Method: {m_en} ({sorted_en}). Other methods give other values."), "ASSUMPTION"))
        elif k == "iqr":
            v = describe.iqr(xs, method)
            put(f"Écart interquartile (Q3 − Q1) : **{w(v)}**" if v is not None else "Écart interquartile : **non défini**",
                f"Interquartile range (Q3 − Q1): **{w(v)}**" if v is not None else "Interquartile range: **not defined**", v)
            out.append((t(f"Méthode : {m_fr}.", f"Method: {m_en}."), "ASSUMPTION"))
        elif k == "percentile":
            p = scan_stats.percentile_asked(f)
            if p is None:
                return need("statistics", lang, "le rang du percentile (par exemple le 90e)", "which percentile (the 90th, for example)", "percentile")
            v = describe.quantile(xs, p, method)
            label = (f"Percentile {fmt(p * 100, lang)}", f"Percentile {fmt(p * 100, lang)}")
            if v is None:
                why = describe.quantile_why(n, p, method)
                put(f"{label[0]} : **non défini** ({why[0]})", f"{label[1]}: **not defined** ({why[1]})", None)
            else:
                pos = describe.position(n, p, method)
                put(f"{label[0]} : **{w(v)}** (position {w(pos)} sur {n})", f"{label[1]}: **{w(v)}** (position {w(pos)} of {n})", v)
            out.append((t(f"Méthode : {m_fr} ({sorted_fr}). D'autres méthodes donnent d'autres valeurs.", f"Method: {m_en} ({sorted_en}). Other methods give other values."), "ASSUMPTION"))
        elif k == "mode":
            if describe.no_single_mode(xs):
                c = xs.count(xs[0])
                put(f"Mode : **aucun** : chaque valeur apparaît le même nombre de fois ({c} fois)", f"Mode: **none**: every value comes as often ({c} time{'s' if c > 1 else ''})", None)
                continue
            vals, c = describe.mode(xs)
            names = " et ".join(fmt(x, lang) for x in vals) if lang == "fr" else " and ".join(fmt(x, lang) for x in vals)
            if len(vals) == 1:
                put(f"Mode : **{names}** ({c} fois)", f"Mode: **{names}** ({c} times)", vals[0])
            else:
                put(f"Modes : **{names}** (chacun {c} fois) : la série a plusieurs modes", f"Modes: **{names}** ({c} times each): the series has several modes", vals[0])
        else:
            v = {"max": s[-1], "min": s[0], "sum": sum(xs)}[k]
            how = " + ".join(fmt(x, lang) for x in xs) if k == "sum" else ""
            name = {"max": ("Maximum", "Maximum"), "min": ("Minimum", "Minimum"), "sum": ("Somme", "Sum")}[k]
            put(f"{name[0]} : **{w(v)}**" + (f" ({how})" if how else ""), f"{name[1]}: **{w(v)}**" + (f" ({how})" if how else ""), v)
    if any(abs(float(a) - float(b)) > 1e-9 * max(1.0, abs(float(b))) for a, b in again):
        return None  # the two calculations disagree: no answer rather than a doubtful one
    return S("statistics", lang, *out, value=first, method="statistics",
             checked=t("chaque valeur recalculée par le module statistics de Python", "each value computed again by Python's statistics module") if again else "")


# ------------------------------------------------------------------ bases and logic on bits
BASE = {"binaire": 2, "binary": 2, "base 2": 2, "decimal": 10, "base 10": 10, "hexadecimal": 16, "hexa": 16, "hex": 16, "base 16": 16, "octal": 8, "base 8": 8}


def bases(q):
    f, t, lang = q.fold, q.text, q.lang
    if IPV4.search(t):
        m = IPV4.search(t)
        if re.search(r"en binaire|in binary|to binary", f) and all(int(x) < 256 for x in m.group(0).split(".")):
            b = ".".join(f"{int(x):08b}" for x in m.group(0).split("."))
            return S("base", lang, f"{m.group(0)} = **{b}**", q.t("Chaque octet s'écrit sur 8 bits.", "Each byte is written on 8 bits."), value=b, method="base conversion")
        return None
    m = re.search(r"(?:combien de valeurs|how many values|plus grande? (?:valeur|nombre|entier)|largest (?:value|number)|valeur maximale|maximum value).*?(\d+) bits", f)
    if m and int(m.group(1)) <= 4096:
        n = int(m.group(1))
        biggest = not re.search(r"combien|how many", f)
        v = 2 ** n - biggest
        signed = re.search(r"(?<!non )(?<!non-)\bsigne|(?<!un)signed", f) and biggest
        v = 2 ** (n - 1) - 1 if signed else v
        return S("base", lang, f"2^{n - bool(signed)}{' − 1' if biggest else ''} = **{fmt(F(v), lang)}**", value=F(v), method="powers of two")
    op = re.search(r"\b(ET|AND|OU|OR|XOR|NAND|NOR|&|\||\^)\b|(&|\|)", t)
    lit = r"(0b[01]+|0x[0-9a-fA-F]+|\d+)"
    if op:
        m = re.search(lit + r"\s*(?:ET|AND|OU|OR|XOR|NAND|NOR|&|\|)\s*" + lit, t)
        if m:
            binary = all(re.fullmatch(r"(0b)?[01]{4,}", x) for x in m.groups())
            a, b = (int(x, 0) if x.startswith("0") and len(x) > 2 and x[1] in "xb" else int(x, 2) if binary else int(x) for x in m.groups())
            name = op.group(1) or op.group(2)
            size = max(a.bit_length(), b.bit_length(), max(len(x.replace("0b", "")) for x in m.groups()) if binary else 0)
            full = 2 ** size - 1
            v = {"ET": a & b, "AND": a & b, "&": a & b, "OU": a | b, "OR": a | b, "|": a | b, "XOR": a ^ b, "NAND": full ^ (a & b), "NOR": full ^ (a | b)}[name]
            lines = [f"{a:0{size}b}", f"{b:0{size}b}", f"{v:0{size}b}"]
            main = f"{m.group(1)} {name} {m.group(2)} = **{f'{v:0{size}b}' if binary else v}**"
            return S("base", lang, main, q.t(f"Bit à bit : {lines[0]} {name} {lines[1]} = {lines[2]}" + (f", soit {v} en décimal." if binary else "."), f"Bit by bit: {lines[0]} {name} {lines[1]} = {lines[2]}" + (f", that is {v} in decimal." if binary else ".")), value=v, method="bitwise")
    target = [(m.start(), BASE[m.group(1)]) for m in re.finditer(r"\b(?:en|in|to|vers|au|into) (?:the )?(?:un )?(?:nombre )?(" + "|".join(sorted(BASE, key=len, reverse=True)) + r")\b", f)]
    if not target or re.search(r"degre|km|\bmo\b", f):
        return None
    to = target[-1][1]
    src = re.search(r"0x([0-9a-fA-F]+)|0b([01]+)|(?:hexad[ée]cimale?|hexa|hex|base 16)\s+([0-9a-fA-F]+)\b|(?:binaire|binary|base 2)\s+([01]+)\b|\b([0-9a-fA-F]+)h\b", t)
    if src:
        g = src.groups()
        v = int(next(x for x in g if x), 2 if g[1] or g[3] else 16)
        shown = src.group(0) if g[0] or g[1] else next(x for x in g if x)
    else:
        m = re.search(r"\b(\d[\d ]*\d|\d)\b", re.sub(r"base \d+", "", t))
        if not m:
            m = re.search(r"\b([0-9A-F]{2,})\b", t)
            if not m or to == 16:
                return None
            v, shown = int(m.group(1), 16), m.group(1)
        else:
            shown = m.group(1)
            d = shown.replace(" ", "")
            v = int(d, 2) if to != 2 and re.fullmatch(r"[01]{4,}", d) and (to == 10 or "binaire" in f) else int(d)
            if re.search(rf"\b{re.escape(shown)}[A-F]+\b", t):
                return None
    if v.bit_length() > 4096:
        return None
    out = {2: f"{v:b}", 8: f"{v:o}", 10: str(v), 16: f"{v:X}"}[to]
    names = {2: q.t("en binaire", "in binary"), 8: q.t("en octal", "in octal"), 10: q.t("en décimal", "in decimal"), 16: q.t("en hexadécimal", "in hexadecimal")}
    back = {2: 2, 8: 8, 10: 10, 16: 16}[to]
    assert int(out, back) == v
    how = " + ".join(str(2 ** i) for i in range(v.bit_length() - 1, -1, -1) if v >> i & 1) if v.bit_length() <= 16 and 2 in (to, 2 if src and (src.group(2) or src.group(4)) else 0) else ""
    return S("base", lang, f"{shown} = **{out}** {names[to]}", f"{v} = {how}" if how and " + " in how else "", value=out, method="base conversion", checked="converted back")


OPPOSITES = [("occup", "libre"), ("taken", "free"), ("occup", "free"), ("pris", "libre"), ("fille", "garcon"), ("girl", "boy"), ("femme", "homme"), ("women", "men"), ("present", "absent"), ("vendu", "invendu"), ("sold", "unsold"), ("actif", "inactif"), ("active", "inactive"),
             ("reussi", "echou"), ("pass", "fail"), ("defectueu", "bon"), ("defective", "good"), ("allum", "eteint"), ("ouvert", "ferm"), ("open", "closed"), ("plein", "vide"), ("full", "empty"), ("gauch", "droit"), ("perdu", "recu"), ("lost", "received"), ("utilis", "libre"), ("used", "free"), ("pay", "impay")]


def opposite(told, ask):
    """False: the question is about the same group as the percentage; True: about the others; None: it cannot be told."""
    if re.search(r"\breste|\bautres?\b|\bleft\b|\bothers?\b|\brest\b|\bn'est pas\b|\bne sont pas\b|\bn'ont pas\b|\bnot\b|\bdon't\b", ask):
        return True
    for a, b in OPPOSITES:
        for x, y in ((a, b), (b, a)):
            if re.search(rf"\b{x}", told) and re.search(rf"\b{y}", ask) and not re.search(rf"\b{x}", ask):
                return True
    if told == ask:
        return False
    adj = re.search(r"%\s*(?:des \w+ |of (?:the )?\w+ |d'entre \w+ )?(?:sont|est|ont|are|is|have|portent|utilisent)?\s*(?:une? |des |des? |a )?([a-z]{4,})", told)
    asked = re.findall(r"[a-z]{4,}", ask)
    return False if not adj or any(x[:4] == adj.group(1)[:4] for x in asked) or not re.search(r"\b(?:sont|are|is|est)\b", ask) else None


# ------------------------------------------------------------------ percentages, trade
class _Vary:
    def __init__(self, vary):
        self.vary = vary


def percent_change(q):
    """A value said in % going from one to another ("le taux d'erreur passe de 2 % à 5 %"): the difference in
    percentage points and the relative change, each under its own name (vint/solve/scan_stats.py say_vary), the one
    asked first; never one given for the other."""
    from vint.solve import scan_stats
    f, lang = q.fold.replace("pourcents", "%").replace("pour cent", "%").replace("percent", "%"), q.lang
    m = re.search(rf"(?:\bde|\bfrom|\bpasse\w* de|\bgoes from|\bwent from)\s+{N}\s*%\s*(?:a|to|en|au|->|→)\s+{N}\s*%", f) \
        or re.search(rf"\b{N}\s*%\s*(?:->|→)\s*{N}\s*%", f)
    if not m:
        return None
    vary = scan_stats.vary_asked(f, hypothesis=True)
    if vary is None:
        if not re.search(r"\bcombien\b|\bhow much\b|\bquel\w*|\bwhat\b|\?", f):
            return None
        vary = {"kinds": {"points", "rel"}, "dir": None}
    a, b = number(m.group(1), lang), number(m.group(2), lang)
    if a is None or b is None:
        return None
    lines = scan_stats.say_vary(_Vary(vary), a, b, lang, True, q.t("départ", "start"), q.t("arrivée", "end"), q.t("un pourcentage", "a percentage"))
    absd, rel = (b - a, None if a == 0 else (b - a) * 100 / a)
    v = absd if "points" in vary["kinds"] or rel is None else rel
    return S("percent", lang, *lines, value=v, method="percentage points" if "points" in vary["kinds"] else "percentage change")


def percentages(q):
    f, lang = q.fold.replace("pourcents", "%").replace("pour cent", "%").replace("percent", "%"), q.lang
    pcts = [number(x, lang) for x in re.findall(rf"{N}\s*%", f)]
    rest = re.sub(rf"{N}\s*%", " ", f)
    money = [x for x in quantities(re.sub(r"€", " € ", rest), lang) if x.dim == "money"]
    w = lambda v, u="": written(v, lang) + (f" {u}" if u else "")  # noqa: E731
    e = "€" if money or "€" in f or "euro" in f else ""
    plain = [number(x, lang) for x in re.findall(rf"(?<![\w.,]){N}(?![\w])", rest)]
    if re.search(r"(?:solde|remise|reduction|discount|\ba|de) (?:a |de )?- ?\d", f):  # "soldé à -40 %"
        pcts = [abs(p) for p in pcts]
    down = re.search(r"\bsolde|\breduction|\bremise|\bbaiss|\bdiminu|\brabais|\bdiscount|\breduced|\bdecrease|\bdrops?\b|\bfalls?\b|\bperd\b|\boff\b|-\s?\d+(?:[.,]\d+)? ?%", f)
    up = re.search(r"\baugment|\bhausse|\bincrease|\brises?\b|\bgagne\b|\bgrow|\bcroit\b|\bmajor", f)
    # HT / TTC
    if re.search(r"\btva\b|\bvat\b|\bttc\b|\bbefore tax\b", f):
        if not pcts:
            return need("percent", lang, "le taux de TVA", "the VAT rate", "VAT")
        amounts = [x.given for x in money] or plain
        if not amounts:
            return need("percent", lang, "le prix de départ", "the starting price", "VAT")
        k, a = 1 + pcts[0] / 100, amounts[0]
        to_ht = re.search(r"(?:quel est|calcule[rz]?|donne|trouve|what is)[^.?]*\b(?:ht|hors taxe|before tax|excluding)", f) and not re.search(r"\bht\b[^.?]*(?:quel est|what is)[^.?]*\bttc\b", f)
        if re.search(r"montant de la tva|amount of (?:the )?(?:vat|tax)|combien de tva", f):
            v = a - a / k if re.search(r"\bttc\b", f) else a * (k - 1)
            return S("percent", lang, f"TVA = **{w(v, '€')}**", value=v, method="VAT")
        v = a / k if to_ht else a * k
        name = ("HT", "TTC") if not to_ht else ("TTC", "HT")
        name = name if lang == "fr" else {"HT": "before tax", "TTC": "with tax"}[name[0]] and tuple({"HT": "before tax", "TTC": "with tax"}[x] for x in name)
        return S("percent", lang, q.t(f"Prix {name[1]} : {w(a)} {'/' if to_ht else '×'} {w(k)} = **{w(v, '€')}**", f"Price {name[1]}: {w(a)} {'/' if to_ht else '×'} {w(k)} = **{w(v, '€')}**"), value=v, method="VAT")
    # buying and selling
    m = re.search(rf"achet\w*[^.]*?{N} ?(?:€|euros?)[^.]*?(?:revend|vend)\w*[^.]*?{N} ?(?:€|euros?)", f)
    if m and re.search(r"marge|marque|benefice|gain", f):
        a, b = number(m.group(1), lang), number(m.group(2), lang)
        d = b - a
        if re.search(r"taux de marque", f):
            return S("percent", lang, f"Marge = {w(b)} − {w(a)} = {w(d)} €. Taux de marque = marge / prix de vente = {w(d)} / {w(b)} = **{w(d * 100 / b, '%')}**", value=d * 100 / b, method="margin")
        if re.search(r"taux de marge", f):
            return S("percent", lang, f"Marge = {w(b)} − {w(a)} = {w(d)} €. Taux de marge = marge / prix d'achat = {w(d)} / {w(a)} = **{w(d * 100 / a, '%')}**", value=d * 100 / a, method="margin")
        return S("percent", lang, f"{w(b)} − {w(a)} = **{w(d, '€')}**", value=d, method="margin")
    # from a to b: which percentage?
    if not pcts and re.search(r"pourcentage|%|taux d'evolution|percentage", f):
        m = re.search(rf"(?:passe|goes?|went|rises?|falls?|drops?)[^.]*?(?:de|from) {N}[^\d]*?(?:a|to) {N}", f)
        if m:
            a, b = number(m.group(1), lang), number(m.group(2), lang)
            if a:
                v = (b - a) * 100 / a
                word = q.t("hausse" if v > 0 else "baisse", "increase" if v > 0 else "decrease")
                return S("percent", lang, f"({w(b)} − {w(a)}) / {w(a)} × 100 = **{'+' if v > 0 else ''}{w(v, '%')}** ({word})", value=v, method="percentage change")
        m = re.search(rf"{N}[^\d]*?(?:sur|out of|des|parmi) {N}|sur {N}[^\d]*?,? ?{N}", f)
        if m:
            g = [number(x, lang) for x in m.groups() if x]
            a, b = g if m.group(1) else g[::-1]
            if b:
                return S("percent", lang, f"{w(a)} / {w(b)} × 100 = **{w(a * 100 / b, '%')}**", value=a * 100 / b, method="percentage")
    if not pcts:
        return None
    p = pcts[0]
    # p % of n
    m = re.search(rf"{N}\s*%\s*(?:de|d'|des|du|of)\s*(?:l'|la |les? |the )?{N}(?!\s*%)", f)
    if m and not (up or down) and len(pcts) == 1:
        n = number(m.group(2), lang)
        v = p * n / 100
        return S("percent", lang, f"{w(n)} × {w(p)} / 100 = **{w(v, e)}**", value=v, method="percentage")
    # several changes in a row
    if len(pcts) == 2 and up and down and not money:
        order = [(m.start(), 1 if re.match(r"augment|hausse|increase|rise|gagne|major", m.group(0)) else -1) for m in re.finditer(r"augment|hausse|increase|rise|gagne|major|baiss|diminu|reduc|remise|decrease|fall|drop|perd", f)]
        if len(order) >= 2:
            k = (1 + order[0][1] * pcts[0] / 100) * (1 + order[1][1] * pcts[1] / 100)
            v = (k - 1) * 100
            return S("percent", lang, f"{w(1 + order[0][1] * pcts[0] / 100)} × {w(1 + order[1][1] * pcts[1] / 100)} = {w(k)}, {q.t('soit', 'that is')} **{'+' if v > 0 else ''}{w(v, '%')}**",
                     q.t("Les pourcentages se multiplient, ils ne s'additionnent pas.", "Percentages multiply, they do not add up."), value=v, method="percentage change")
    amounts = [x.given for x in money] or [x for x in plain if x is not None]
    # every year for n years
    years = re.search(r"(\d+) (?:ans|annees|years)\b", f)
    if re.search(r"par an|chaque annee|per year|a year|annuel|yearly|every year", f) and years and amounts:
        n = int(years.group(1))
        base = [x for x in amounts if x != n] or amounts
        simple = re.search(r"interets? simples?|simple interest", f)
        sign = -1 if down and not up else 1
        k = 1 + sign * p / 100
        v = base[0] * (1 + sign * p * n / 100) if simple else base[0] * k ** n
        people = re.search(r"habitant|inhabitant|people|personnes|population", f)
        r = F(round(v)) if people else F(round(v * 100), 100)
        res = fmt(r, lang) if r == v else f"≈ {fmt(r, lang)}"
        return S("percent", lang, f"{w(base[0])} × {w(k) if not simple else f'(1 + {n} × {w(p)} / 100)'}{f'^{n}' if not simple else ''} {'' if res.startswith('≈') else '= '}**{res}{' ' + e if e else ''}**",
                 q.t(f"Chaque année, la valeur est multipliée par {w(k)}.", f"Each year the value is multiplied by {w(k)}.") if not simple else "", value=v, method="compound change")
    if re.search(r"interet|interest", f) and amounts:
        v = amounts[0] * p / 100
        return S("percent", lang, f"{w(amounts[0])} × {w(p)} / 100 = **{w(v, '€')}**", value=v, method="interest")
    if up or down:
        sign = 1 if up and not down else -1
        k = 1 + sign * p / 100
        if re.search(r"prix (?:initial|de depart|d'origine|avant)|original price|etait (?:son|le) prix|avant (?:la )?(?:remise|reduction|solde)|price before", f):
            if not amounts:
                return need("percent", lang, "le prix après le changement", "the price after the change", "percentage")
            v = amounts[0] / k
            return S("percent", lang, f"{w(amounts[0])} / {w(k)} = **{w(v, e)}**", q.t(f"Le prix final est {w(k * 100)} % du prix initial.", f"The final price is {w(k * 100)}% of the original one."), value=v, method="percentage")
        if not amounts:
            return need("percent", lang, "le prix initial", "the original price", "percentage")
        a = amounts[0]
        if re.search(r"montant de la (?:reduction|remise)|economi|de combien|amount of the (?:discount|reduction)|how much (?:do i|is) save", f):
            return S("percent", lang, f"{w(a)} × {w(p)} / 100 = **{w(a * p / 100, e)}**", value=a * p / 100, method="percentage")
        return S("percent", lang, f"{w(a)} × {w(k)} = **{w(a * k, e)}**", q.t(f"{'Ajouter' if sign > 0 else 'Retirer'} {w(p)} %, c'est multiplier par {w(k)}.", f"{'Adding' if sign > 0 else 'Taking off'} {w(p)}% means multiplying by {w(k)}."), value=a * k, method="percentage")
    # "80 % are taken. How many are free?": the rest
    if len(pcts) == 1 and len(amounts) == 1 and re.search(r"combien|how many", f):
        parts = re.split(r"(?<=[.;])\s+", f.strip())
        told, ask = (" ".join(parts[:-1]), parts[-1]) if len(parts) > 1 else (f, f)
        other = opposite(told, ask)
        if other is None:
            return None
        if other:
            v = amounts[0] * (100 - p) / 100
            return S("percent", lang, f"{w(amounts[0])} × (100 − {w(p)}) / 100 = **{w(v, e)}**", value=v, method="percentage")
    # "in a school of 400 pupils, 35 % are..."
    if len(pcts) == 1 and len(amounts) == 1 and re.search(r"combien|how many|how much|quel (?:nombre|montant)", f) and not re.search(r"disponib|availab|panne|perte|perdu|\bloss|probabil", f):
        v = amounts[0] * p / 100
        return S("percent", lang, f"{w(amounts[0])} × {w(p)} / 100 = **{w(v, e)}**", value=v, method="percentage")
    return None
