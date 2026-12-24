"""Writes eval/math500.jsonl: 500 exercises, from primary school to BTS, and network arithmetic.

    .venv/bin/python eval/build_math.py

Test only: never train on it. The wordings are written by hand and the values
drawn at random (fixed seed); every expected result is computed here with
Python's own fractions, math, statistics and ipaddress, with no code of vint/.
Written before the solver (vint/solve) existed. An exercise whose result is
already one of the numbers of its question is drawn again: repeating the
question must never count as solving it.

Facts: {"num": x, "tol": t} a number to give, sign included; {"any": [...]} one of these wordings.
"""
import ipaddress
import json
import math
import os
import random
import re
import statistics
from fractions import Fraction as F

HERE = os.path.dirname(os.path.abspath(__file__))
R = random.Random(20261224)
OUT = []


def near(v):
    v = F(v) if isinstance(v, (int, F)) else v
    x = float(v)
    return {"num": x, "tol": 1e-9 if x == int(x) else min(.0051, abs(x) * .01)}


def d(x, fr=True):
    """A number as people write it."""
    s = ("%.6f" % float(x)).rstrip("0").rstrip(".")
    return s.replace(".", ",") if fr else s


def T(level, cat, n, words, draw, facts):
    """n exercises: `words` are used in turn; draw() gives the values, facts(**values) the results."""
    for i in range(n):
        q = words[i % len(words)]
        for _ in range(2000):
            v = draw()
            fs = facts(**v)
            if fs is None:
                continue
            fs = fs if isinstance(fs, list) else [fs]
            fs = [f if isinstance(f, dict) else near(f) for f in fs]
            fr = not q.startswith("EN ")
            text = q.replace("EN ", "", 1).format(**{k: d(x, fr) if isinstance(x, (F, float)) else x for k, x in v.items()})
            asked = {float(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", text)}
            if any("tol" in f and abs(f["num"]) in asked for f in fs if "num" in f) or any(text == o["turns"][0] for o in OUT):
                continue
            break
        else:
            raise SystemExit(f"no draw for {q}")
        OUT.append({"id": f"{level[:3]}-{len(OUT) + 1:03d}", "category": level, "topic": cat, "lang": "fr" if fr else "en",
                    "turns": [text], "facts": fs})


r = R.randint
c = R.choice

# ------------------------------------------------------------------ primaire
P = "primaire"
T(P, "addition", 5, ["{a} + {b}", "{a}+{b}=?", "Combien font {a} + {b} ?", "calcule {a} plus {b}", "EN What is {a} + {b}?"],
  lambda: dict(a=r(1, 99), b=r(1, 99)), lambda a, b: a + b)
T(P, "soustraction", 5, ["{a} - {b}", "{a}-{b} ?", "Combien font {a} moins {b} ?", "Calcule {a} − {b}.", "EN {a} minus {b}"],
  lambda: dict(a=r(50, 200), b=r(1, 49)), lambda a, b: a - b)
T(P, "multiplication", 6, ["{a} × {b}", "{a}*{b}", "{a} x {b} = ?", "Combien font {a} fois {b} ?", "Quel est le produit de {a} par {b} ?", "EN What is {a} times {b}?"],
  lambda: dict(a=r(2, 60), b=r(2, 30)), lambda a, b: a * b)
T(P, "division", 5, ["{a} ÷ {b}", "{a}/{b}", "{a} : {b} = ?", "Combien font {a} divisé par {b} ?", "EN {a} divided by {b}"],
  lambda: (lambda b, q: dict(a=b * q, b=b))(r(2, 12), r(3, 40)), lambda a, b: F(a, b))
T(P, "calculs à la suite", 5, ["{a} + {b} + {c}", "{a} + {b} - {c}", "Calcule : {a} + {b} + {c}", "{a}+{b}-{c}", "EN Compute {a} + {b} + {c}."],
  lambda: dict(a=r(20, 90), b=r(20, 90), c=r(2, 19)), None or (lambda a, b, c: [{"num": 0}]))
for o in OUT[-5:]:
    a_, b_, c_ = map(int, re.findall(r"\d+", o["turns"][0]))
    o["facts"] = [near(a_ + b_ - c_ if "-" in o["turns"][0] else a_ + b_ + c_)]
T(P, "nombres à virgule", 4, ["{a} + {b}", "Calcule {a} - {b}", "{a} × 10", "Pose et effectue : {a} + {b}"],
  lambda: dict(a=F(r(111, 999), 10), b=F(r(11, 99), 10)), lambda a, b: [{"num": 0}])
for o in OUT[-4:]:
    a_, *b_ = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:,\d+)?", o["turns"][0])]
    o["facts"] = [near(a_ * 10 if "×" in o["turns"][0] else a_ - b_[0] if " - " in o["turns"][0] else a_ + b_[0])]
T(P, "problème d'ajout", 4, ["Léa a {a} billes. Elle en gagne {b}. Combien en a-t-elle maintenant ?",
                             "Dans un bus il y a {a} passagers ; {b} passagers montent. Combien y a-t-il de passagers dans le bus ?",
                             "Karim possède {a} timbres et son oncle lui en offre {b}. Combien de timbres a-t-il en tout ?",
                             "EN Tom has {a} marbles and wins {b} more. How many marbles does he have now?"],
  lambda: dict(a=r(12, 90), b=r(3, 40)), lambda a, b: a + b)
T(P, "problème de retrait", 5, ["Paul avait {a} bonbons. Il en mange {b}. Combien lui en reste-t-il ?",
                                "Une bibliothèque compte {a} livres. On en prête {b}. Combien de livres reste-t-il ?",
                                "Inès a {a} euros dans sa tirelire et dépense {b} euros. Quelle somme lui reste-t-il ?",
                                "Un fermier a {a} œufs, il en casse {b}. Combien d'œufs lui reste-t-il ?",
                                "EN Anna had {a} apples and gave {b} to her brother. How many apples does she have left?"],
  lambda: dict(a=r(40, 120), b=r(3, 38)), lambda a, b: a - b)
T(P, "ajout puis retrait", 3, ["Un train part avec {a} voyageurs. Au premier arrêt, {b} montent et {c} descendent. Combien de voyageurs y a-t-il dans le train ?",
                               "Hugo a {a} cartes. Il en gagne {b} le matin puis en perd {c} l'après-midi. Combien a-t-il de cartes le soir ?",
                               "Une boulangerie a {a} croissants, en vend {b} et en refait {c}. Combien de croissants a-t-elle ?"],
  lambda: dict(a=r(60, 150), b=r(10, 50), c=r(5, 30)), lambda a, b, c: [{"num": 0}])
for o, f in zip(OUT[-3:], (lambda a, b, c: a + b - c, lambda a, b, c: a + b - c, lambda a, b, c: a - b + c)):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(P, "groupes égaux", 5, ["Il y a {a} boîtes de {b} crayons. Combien y a-t-il de crayons en tout ?",
                          "Un fleuriste prépare {a} bouquets de {b} roses. Combien de roses lui faut-il ?",
                          "Une salle contient {a} rangées de {b} chaises. Combien de chaises contient-elle ?",
                          "Chaque élève reçoit {b} cahiers. Il y a {a} élèves. Combien de cahiers faut-il ?",
                          "EN There are {a} boxes with {b} pencils in each. How many pencils are there in total?"],
  lambda: dict(a=r(3, 30), b=r(4, 25)), lambda a, b: a * b)
T(P, "partage", 5, ["On partage {a} bonbons entre {b} enfants. Combien de bonbons reçoit chaque enfant ?",
                    "{a} élèves forment des équipes de {b}. Combien d'équipes y a-t-il ?",
                    "Un libraire range {a} livres sur {b} étagères, le même nombre sur chacune. Combien de livres y a-t-il par étagère ?",
                    "On veut mettre {a} œufs dans des boîtes de {b}. Combien de boîtes faut-il ?",
                    "EN {a} sweets are shared equally between {b} children. How many sweets does each child get?"],
  lambda: (lambda b, q: dict(a=b * q, b=b))(r(3, 12), r(4, 25)), lambda a, b: F(a, b))
T(P, "division avec reste", 4, ["Quel est le reste de la division de {a} par {b} ?", "Donne le quotient et le reste de la division euclidienne de {a} par {b}.",
                                "{a} modulo {b}", "On range {a} œufs dans des boîtes de {b}. Combien d'œufs restent en dehors des boîtes pleines ?"],
  lambda: dict(a=r(50, 300), b=r(6, 17)), lambda a, b: a % b if a % b else None)
T(P, "prix et monnaie", 5, ["Un cahier coûte {p} €. Combien coûtent {n} cahiers ?", "J'achète {n} baguettes à {p} € l'une. Combien vais-je payer ?",
                            "Un stylo coûte {p} euros. J'en achète {n} et je paie avec un billet de 50 €. Combien me rend-on ?",
                            "Zoé achète {n} places de cinéma à {p} € chacune. Quel est le prix total ?", "EN A ticket costs {p} euros. How much do {n} tickets cost?"],
  lambda: dict(p=F(r(12, 60), 10), n=r(3, 8)), lambda p, n: p * n)
OUT[-3]["facts"] = [near(50 - F(re.findall(r"\d+,?\d*", OUT[-3]["turns"][0])[0].replace(",", ".")) * int(re.findall(r"en achète (\d+)", OUT[-3]["turns"][0])[0]))]
T(P, "double, moitié, tiers", 4, ["Quel est le double de {a} ?", "Quelle est la moitié de {b} ?", "Combien fait le triple de {a} ?", "Quel est le quart de {b} ?"],
  lambda: (lambda a: dict(a=a, b=4 * r(6, 60)))(r(13, 90)), lambda a, b: [{"num": 0}])
for o, k in zip(OUT[-4:], (2, F(1, 2), 3, F(1, 4))):
    o["facts"] = [near(k * int(re.findall(r"\d+", o["turns"][0])[0]))]
T(P, "périmètre et aire", 4, ["Quel est le périmètre d'un carré de {a} cm de côté ?", "Quel est le périmètre d'un rectangle de {a} m de long et {b} m de large ?",
                              "Calcule l'aire d'un rectangle de {a} cm sur {b} cm.", "Un carré a des côtés de {a} m. Quelle est son aire ?"],
  lambda: dict(a=r(8, 40), b=r(3, 7)), lambda a, b: [{"num": 0}])
for o, f in zip(OUT[-4:], (lambda a: 4 * a, lambda a, b: 2 * (a + b), lambda a, b: a * b, lambda a: a * a)):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(P, "durées et mesures", 7, ["Convertis {a} heures en minutes.", "Combien de centimètres y a-t-il dans {b} mètres ?", "Convertis {k} kg en grammes.",
                              "{m} minutes, ça fait combien de secondes ?", "Combien de jours y a-t-il dans {s} semaines ?", "Convertis {l} litres en centilitres.",
                              "EN Convert {k} kilometres to metres."],
  lambda: dict(a=r(2, 9), b=F(r(11, 95), 10), k=F(r(11, 95), 10), m=r(3, 45), s=r(3, 30), l=F(r(11, 95), 10)), lambda **v: [{"num": 0}])
for o, k in zip(OUT[-7:], (60, 100, 1000, 60, 7, 100, 1000)):
    o["facts"] = [near(F(re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])[0].replace(",", ".")) * k)]
T(P, "nombres en lettres", 4, ["Combien font sept fois huit ?", "Combien font vingt-cinq plus quarante-deux ?", "Combien font cent moins trente-sept ?", "Trois fois douze ?"],
  lambda: {}, lambda: [{"num": 0}])
for o, v in zip(OUT[-4:], (56, 67, 63, 36)):
    o["facts"] = [near(v)]

# ------------------------------------------------------------------ collège
C = "collège"
T(C, "priorités", 8, ["{a} + {b} × {c}", "({a} + {b}) × {c}", "{a} - {b} * {c} + {e}", "{a} × ({b} - {c}) + {e}", "Calcule A = {a} + {b} × ({c} + {e})",
                      "[({a} + {b}) × 2 - {c}] × {e}", "Combien font {b} * {c} - {a} / 2 ?", "EN What is ({a} - {b}) * {c} - {e}?"],
  lambda: dict(a=2 * r(5, 40), b=r(12, 30), c=r(3, 11), e=r(2, 9)), lambda a, b, c, e: [{"num": 0}])
for o, f in zip(OUT[-8:], (lambda a, b, c: a + b * c, lambda a, b, c: (a + b) * c, lambda a, b, c, e: a - b * c + e, lambda a, b, c, e: a * (b - c) + e,
                           lambda a, b, c, e: a + b * (c + e), lambda a, b, t, c, e: ((a + b) * 2 - c) * e, lambda b, c, a, t: b * c - F(a, 2), lambda a, b, c, e: (a - b) * c - e)):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(C, "nombres relatifs", 5, ["(-{a}) + {b}", "-{a} - {b}", "(-{a}) × (-{b})", "Calcule {b} - (-{a})", "(-{a}) × {b}"],
  lambda: dict(a=r(11, 40), b=r(2, 10)), lambda a, b: [{"num": 0}])
for o, f in zip(OUT[-5:], (lambda a, b: b - a, lambda a, b: -a - b, lambda a, b: a * b, lambda b, a: a + b, lambda a, b: -a * b)):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]


def frac(x):
    x = F(x)
    out = [f"{x.numerator}/{x.denominator}"] if x.denominator > 1 else [str(x.numerator)]
    if x < 0:
        out = [s.replace("-", m) for s in out for m in ("-", "−", "- ")]
    return {"any": out + ([d(x), d(x, False)] if F(d(x, False)) == x else [])}


T(C, "fractions", 8, ["{a}/{b} + {c}/{e}", "Calcule {a}/{b} - {c}/{e}", "{a}/{b} × {c}/{e}", "Calcule ({a}/{b}) ÷ ({c}/{e})",
                      "Combien font {a}/{b} + {c}/{e} ? Donne une fraction irréductible.", "Simplifie la fraction {f}/{g}.", "Rends irréductible {f}/{g}", "EN Simplify {f}/{g}."],
  lambda: (lambda k, p, q: dict(a=r(1, 9), b=r(3, 11), c=r(1, 9), e=r(3, 11), f=k * p, g=k * q))(r(3, 9), r(2, 9), r(11, 19)), lambda a, b, c, e, f, g: [{"num": 0}])
for o, f in zip(OUT[-8:], (lambda a, b, c, e: F(a, b) + F(c, e), lambda a, b, c, e: F(a, b) - F(c, e), lambda a, b, c, e: F(a * c, b * e), lambda a, b, c, e: F(a * e, b * c),
                           lambda a, b, c, e: F(a, b) + F(c, e), F, F, F)):
    o["facts"] = [frac(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(C, "fraction d'une quantité", 4, ["Combien font {a}/{b} de {n} ?", "Calcule les {a}/{b} de {n}.", "Une classe compte {n} élèves, dont {a}/{b} sont des filles. Combien y a-t-il de filles ?",
                                    "EN What is {a}/{b} of {n}?"],
  lambda: (lambda b: dict(a=r(2, b - 1), b=b, n=b * r(5, 40)))(r(3, 8)), lambda a, b, n: F(a, b) * n if math.gcd(a, b) == 1 else None)
T(C, "pourcentages", 6, ["Combien font {p} % de {n} ?", "Calcule {p}% de {n}", "{p}% de {n}", "Dans un collège de {n} élèves, {p} % sont demi-pensionnaires. Combien d'élèves mangent à la cantine ?",
                         "EN What is {p}% of {n}?", "Combien représentent {p} pour cent de {n} ?"],
  lambda: dict(p=c([5, 12, 15, 18, 20, 25, 30, 35, 60, 75]), n=20 * r(4, 60)), lambda p, n: F(p * n, 100))
T(C, "réduction, augmentation", 6, ["Un pull à {n} € est soldé à -{p} %. Quel est son nouveau prix ?", "Un article coûte {n} €. Son prix augmente de {p} %. Quel est le nouveau prix ?",
                                    "Un vélo de {n} € bénéficie d'une remise de {p} %. Combien vais-je le payer ?", "Le loyer de {n} € augmente de {p} %. Quel est le nouveau loyer ?",
                                    "Quel est le montant de la réduction de {p} % sur un article à {n} € ?", "EN A {n} euro jacket is reduced by {p}%. What is the new price?"],
  lambda: dict(n=20 * r(2, 45), p=c([5, 10, 15, 20, 25, 30, 40])), lambda n, p: [{"num": 0}])
for o, s in zip(OUT[-6:], (-1, 1, -1, 1, 0, -1)):
    n_, p_ = map(int, re.findall(r"\d+", o["turns"][0]))
    n_, p_ = (p_, n_) if "montant de la réduction" in o["turns"][0] else (n_, p_)
    o["facts"] = [near(F(n_ * p_, 100) if s == 0 else n_ + s * F(n_ * p_, 100))]
T(C, "puissances", 6, ["{a}^{n}", "Combien font {a} puissance {n} ?", "{a}² + {b}²", "Calcule 2^{m}", "Quel est le carré de {b} ?", "Quel est le cube de {a} ?"],
  lambda: dict(a=r(3, 9), n=r(3, 5), b=r(11, 25), m=r(6, 16)), lambda a, n, b, m: [{"num": 0}])
for o, f in zip(OUT[-6:], (lambda a, n: a ** n, lambda a, n: a ** n, lambda a, b: a * a + b * b, lambda t, m: 2 ** m, lambda b: b * b, lambda a: a ** 3)):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(C, "racines", 4, ["√{s}", "Quelle est la racine carrée de {s} ?", "racine de {s} + {b}", "EN What is the square root of {s}?"],
  lambda: dict(s=r(6, 40) ** 2, b=r(2, 9)), lambda s, b: math.isqrt(s))
OUT[-2]["facts"] = [near((lambda s, b: math.isqrt(s) + b)(*map(int, re.findall(r"\d+", OUT[-2]["turns"][0]))))]
T(C, "équation du premier degré", 8, ["{a}x + {b} = {k}", "Résous l'équation {a}x + {b} = {k}.", "Résoudre {a}x - {b} = {m}", "Quelle est la solution de {a}x + {b} = {e}x + {g} ?",
                                      "Trouve x tel que {a}x = {k2}", "x/{a} + {b} = {h}", "EN Solve {a}x + {b} = {k}.", "{a}(x + {b}) = {j}"],
  lambda: (lambda a, b, x, e: dict(a=a, b=b, k=a * x + b, m=a * x - b, e=e, g=(a - e) * x + b, k2=a * x, h=x + b, j=a * (x + b), x=x))(r(4, 12), r(2, 30), r(-9, 40), r(2, 3)),
  lambda a, b, k, m, e, g, k2, h, j, x: near(x) if x and m > 0 and k > 0 and g > 0 and k2 > 0 and h > 0 and j > 0 else None)
o = OUT[-3]
a_, b_, h_ = map(int, re.findall(r"\d+", o["turns"][0]))
o["facts"] = [near((h_ - b_) * a_)]
T(C, "problème à une inconnue", 4, ["Le double d'un nombre augmenté de {b} vaut {k}. Quel est ce nombre ?", "Je pense à un nombre, je le multiplie par {a} puis j'ajoute {b} : j'obtiens {k}. Quel est ce nombre ?",
                                    "Le triple d'un nombre diminué de {b} est égal à {k}. Quel est ce nombre ?", "EN I think of a number, multiply it by {a} and add {b}. I get {k}. What is the number?"],
  lambda: dict(a=r(3, 9), b=r(3, 25), k=0, x=r(6, 45)), lambda **v: [{"num": 0}])
for o in OUT[-4:]:
    t, x_ = o["turns"][0], r(26, 60)
    ns = re.findall(r"\d+", t)
    a_ = 2 if "double" in t else 3 if "triple" in t else int(ns[0])
    b_ = int(ns[0]) if ("double" in t or "triple" in t) else int(ns[1])
    o["turns"], o["facts"] = [re.sub(r"\b0\b", str(a_ * x_ + (-b_ if "diminué" in t else b_)), t)], [near(x_)]
T(C, "proportionnalité", 6, ["{n} kg de pommes coûtent {p} €. Combien coûtent {m} kg ?", "Avec {n} litres d'essence une voiture parcourt {p} km. Quelle distance parcourt-elle avec {m} litres ?",
                             "Une recette pour {n} personnes demande {p} g de farine. Quelle quantité de farine faut-il pour {m} personnes ?", "{n} stylos coûtent {p} €. Quel est le prix de {m} stylos ?",
                             "Une machine fabrique {p} pièces en {n} heures. Combien de pièces fabrique-t-elle en {m} heures ?", "EN {n} notebooks cost {p} euros. How much do {m} notebooks cost?"],
  lambda: (lambda n, u: dict(n=n, p=n * u, m=r(9, 25)))(r(2, 8), r(3, 30)), lambda n, p, m: F(p * m, n))
T(C, "vitesse, distance, durée", 6, ["Une voiture parcourt {k} km en {t} h. Quelle est sa vitesse moyenne ?", "Un cycliste roule à {v} km/h pendant {t} heures. Quelle distance parcourt-il ?",
                                     "Combien de temps faut-il pour parcourir {k} km à {v} km/h ?", "Un train roule à {v} km/h. Quelle distance parcourt-il en 1 h 30 ?",
                                     "Convertis {w} km/h en m/s.", "EN A car travels {k} km in {t} hours. What is its average speed?"],
  lambda: (lambda v, t: dict(v=v, t=t, k=v * t, w=18 * r(1, 9)))(r(6, 60) * 2, r(3, 7)), lambda **v: [{"num": 0}])
for o, f in zip(OUT[-6:], (lambda k, t: F(k, t), lambda v, t: v * t, lambda k, v: F(k, v), lambda v, *_: F(3 * v, 2), lambda w: F(w * 10, 36), lambda k, t: F(k, t))):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(C, "géométrie", 8, ["Un triangle rectangle a des côtés de l'angle droit de {a} cm et {b} cm. Quelle est la longueur de l'hypoténuse ?", "Calcule l'aire d'un disque de rayon {r1} cm.",
                      "Quel est le périmètre d'un cercle de rayon {r1} cm ?", "Quelle est l'aire d'un triangle de base {e} cm et de hauteur {h} cm ?", "Quel est le volume d'un cube de {r1} cm d'arête ?",
                      "Calcule le volume d'un pavé droit de {e} cm sur {h} cm sur {r1} cm.", "Quel est le volume d'un cylindre de rayon {r1} cm et de hauteur {h} cm ?",
                      "L'hypoténuse d'un triangle rectangle mesure {hy} cm et un autre côté {a} cm. Combien mesure le troisième côté ?"],
  lambda: (lambda t, k: dict(a=t[0] * k, b=t[1] * k, hy=t[2] * k, r1=r(3, 12), e=2 * r(7, 15), h=r(13, 25)))(c([(3, 4, 5), (5, 12, 13), (8, 15, 17)]), r(2, 5)), lambda **v: [{"num": 0}])
for o, f in zip(OUT[-8:], (math.hypot, lambda x: math.pi * x * x, lambda x: 2 * math.pi * x, lambda e, h: F(e * h, 2), lambda x: x ** 3, lambda x, y, z: x * y * z, lambda x, h: math.pi * x * x * h,
                           lambda h, a: math.isqrt(h * h - a * a))):
    v = f(*map(int, re.findall(r"\d+", o["turns"][0])))
    o["facts"] = [near(int(v) if v == int(v) else v)]
T(C, "statistiques", 5, ["Quelle est la moyenne de {l} ?", "Un élève a obtenu les notes {l}. Quelle est sa moyenne ?", "Quelle est la médiane de la série {l} ?", "Quelle est l'étendue de la série {l} ?",
                         "EN What is the mean of {l}?"],
  lambda: dict(l=", ".join(str(x) for x in [r(4, 20) for _ in range(5)])), lambda l: [{"num": 0}])
for o, f in zip(OUT[-5:], (statistics.mean, statistics.mean, statistics.median, lambda x: max(x) - min(x), statistics.mean)):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    o["facts"] = [near(F(sum(ns), len(ns)) if f is statistics.mean else F(f(ns)))]
T(C, "arithmétique", 6, ["Quel est le PGCD de {a} et {b} ?", "Quel est le PPCM de {e} et {f} ?", "{n} est-il un nombre premier ?", "Décompose {m} en produit de facteurs premiers.",
                         "Le nombre {q} est-il premier ?", "EN What is the greatest common divisor of {a} and {b}?"],
  lambda: (lambda g: dict(a=g * 7, b=g * 11, e=r(6, 14), f=r(15, 28), n=c([97, 113, 151, 211, 307]), m=c([84, 90, 360, 504, 756]), q=c([91, 143, 221, 323, 437])))(r(6, 18)), lambda **v: [{"num": 0}])


def factors(n):
    out, p = [], 2
    while n > 1:
        while n % p == 0:
            out.append(p)
            n //= p
        p += 1
    return out


for o, k in zip(OUT[-6:], range(6)):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    if k in (0, 5):
        o["facts"] = [near(math.gcd(*ns))]
    elif k == 1:
        o["facts"] = [near(math.lcm(*ns))]
    elif k in (2, 4):
        prime = factors(ns[0]) == ns
        o["facts"] = [{"any": ["Oui", "yes", "est premier", "est un nombre premier"] if prime else ["Non", "no", "n'est pas premier", "n'est pas un nombre premier"]}]
    else:
        fs = factors(ns[0])
        seen = sorted(set(fs))
        sup = str.maketrans("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹")
        long = [f" {m} ".join(map(str, fs)) for m in "×*x"]
        short = [f" {m} ".join(str(p) + (e(fs.count(p)) if fs.count(p) > 1 else "") for p in seen) for m in "×*x" for e in (lambda n: f"^{n}", lambda n: str(n).translate(sup))]
        o["facts"] = [{"any": long + short}]
T(C, "calcul littéral", 5, ["Développe ({a}x + {b})(x + {k})", "Développe et réduis {a}(x + {b}) + {k}x", "Réduis {a}x + {b} + {k}x + {m}", "Factorise x² - {s}", "Calcule {a}x + {b} pour x = {m}"],
  lambda: (lambda q: dict(a=r(2, 9), b=r(2, 9), k=r(2, 9), m=r(11, 19), s=q * q))(r(4, 12)), lambda **v: [{"num": 0}])


def poly(*cs):
    """Wordings of a polynomial, highest degree first."""
    out = ""
    n = len(cs) - 1
    for i, k in enumerate(cs):
        if not k:
            continue
        p = n - i
        body = ("" if abs(k) == 1 and p else str(abs(k))) + ("" if p == 0 else "x" if p == 1 else "x²" if p == 2 else "x³" if p == 3 else f"x^{p}")
        out += (" + " if k > 0 else " - ") + body if out else ("-" if k < 0 else "") + body
    forms = {out, out.replace(" ", ""), out.replace("-", "−"), out.replace(" ", "").replace("-", "−")}
    forms |= {f.replace("²", "^2").replace("³", "^3") for f in forms}
    return {"any": sorted(forms)}


for o, k in zip(OUT[-5:], range(5)):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0].replace("x²", "x"))]
    if k == 0:
        a_, b_, k_ = ns
        o["facts"] = [poly(a_, a_ * k_ + b_, b_ * k_)]
    elif k == 1:
        o["facts"] = [poly(ns[0] + ns[2], ns[0] * ns[1])]
    elif k == 2:
        o["facts"] = [poly(ns[0] + ns[2], ns[1] + ns[3])]
    elif k == 3:
        q = math.isqrt(ns[0])
        o["facts"] = [{"any": [f"(x {s1} {q})(x {s2} {q})" for s1, s2 in (("-", "+"), ("+", "-"), ("−", "+"), ("+", "−"))]
                       + [f"(x {s1} {q}) × (x {s2} {q})" for s1, s2 in (("-", "+"), ("+", "-"), ("−", "+"), ("+", "−"))]}]
    else:
        o["facts"] = [near(ns[0] * ns[2] + ns[1])]

# ------------------------------------------------------------------ lycée
L = "lycée"


def quad():
    x1, x2 = R.sample([i for i in range(-9, 10) if i], 2)
    a = c([1, 1, 2, 3])
    return a, -a * (x1 + x2), a * x1 * x2, x1, x2


def qtext(a, b, k):
    s = ("" if a == 1 else str(a)) + "x²"
    if b:
        s += (" + " if b > 0 else " - ") + ("" if abs(b) == 1 else str(abs(b))) + "x"
    return s + (" + " if k > 0 else " - ") + str(abs(k))


for w in ["Résous {p} = 0", "{p} = 0", "Résoudre dans R l'équation {p} = 0.", "Quelles sont les racines de {p} ?", "EN Solve {p} = 0.", "Trouve les solutions de {p} = 0",
          "Résous l'équation du second degré {p} = 0", "Quelles sont les solutions de l'équation {p} = 0 ?"]:
    T(L, "second degré", 1, [w], lambda: (lambda q: dict(p=qtext(*q[:3]), x1=q[3], x2=q[4]))(quad()), lambda p, x1, x2: [near(x1), near(x2)] if x1 + x2 else None)
T(L, "discriminant", 4, ["Calcule le discriminant de {p}.", "Combien de solutions réelles a l'équation {p} = 0 ?", "L'équation {p} = 0 a-t-elle des solutions réelles ?", "Quel est le discriminant de {p} ?"],
  lambda: (lambda a, b, k: dict(p=qtext(a, b, k), D=b * b - 4 * a * k))(r(1, 4), r(1, 9), r(6, 15)), lambda p, D: near(D) if D < 0 else None)
for o in OUT[-3:-1]:
    o["facts"] = [{"any": ["aucune", "0 solution", "n'a pas de solution", "pas de solution", "zéro", "non", "aucune solution réelle"]}]
T(L, "système", 5, ["Résous le système : {a}x + {b}y = {k} ; {e}x + {f}y = {m}", "Résoudre {a}x + {b}y = {k} et {e}x + {f}y = {m}", "Trouve x et y : {a}x + {b}y = {k}, {e}x - {f}y = {n}",
                    "Deux cafés et trois thés coûtent {u} €. Quatre cafés et un thé coûtent {w} €. Quel est le prix d'un café et celui d'un thé ?", "EN Solve the system {a}x + {b}y = {k} and {e}x + {f}y = {m}."],
  lambda: (lambda x, y, a, b, e, f: dict(a=a, b=b, e=e, f=f, k=a * x + b * y, m=e * x + f * y, n=e * x - f * y, u=0, w=0, x=x, y=y))(r(10, 19), r(20, 29), *R.sample(range(2, 10), 4)),
  lambda a, b, e, f, k, m, n, x, y, u, w: [near(x), near(y)] if a * f != b * e and n > 0 else None)
cafe, the = F(18, 10), F(23, 10)
OUT[-2]["turns"], OUT[-2]["facts"] = [f"Deux cafés et trois thés coûtent {d(2 * cafe + 3 * the)} €. Quatre cafés et un thé coûtent {d(4 * cafe + the)} €. Quel est le prix d'un café et celui d'un thé ?"], [near(cafe), near(the)]
T(L, "logarithme, exponentielle", 8, ["log({h})", "Calcule ln({e})", "Quelle est la valeur de log2({b}) ?", "exp({k})", "Résous 2^x = {b}", "Résous e^x = {e}", "Résous ln(x) = {k}", "Quel est le logarithme décimal de {h2} ?"],
  lambda: dict(h=10 ** r(3, 9), e=r(5, 90), b=2 ** r(5, 14), k=r(2, 5), h2=r(20, 900)), lambda **v: [{"num": 0}])
for o, f in zip(OUT[-8:], (lambda h: round(math.log10(h)), math.log, None, math.exp, None, math.log, math.exp, math.log10)):
    n_ = [int(x) for x in re.findall(r"\d+", o["turns"][0])][-1]
    o["facts"] = [near(round(math.log2(n_)) if f is None else f(n_))]
T(L, "trigonométrie", 6, ["Calcule sin({a}°)", "cos({b}°)", "Quel est le cosinus de {a} degrés ?", "Dans un triangle rectangle, l'hypoténuse mesure {h} cm et un angle aigu {a}°. Quelle est la longueur du côté opposé à cet angle ?",
                          "Convertis {a} degrés en radians.", "tan({b}°)"],
  lambda: dict(a=c([20, 35, 40, 50, 65, 70]), b=c([15, 25, 55, 75]), h=r(8, 24)), lambda **v: [{"num": 0}])
for o, f in zip(OUT[-6:], (lambda a: math.sin(math.radians(a)), lambda a: math.cos(math.radians(a)), lambda a: math.cos(math.radians(a)), lambda h, a: h * math.sin(math.radians(a)), math.radians, lambda a: math.tan(math.radians(a)))):
    o["facts"] = [near(f(*map(int, re.findall(r"\d+", o["turns"][0]))))]
T(L, "dérivée", 7, ["Dérive f(x) = {a}x³ + {b}x² - {k}x + {m}", "Quelle est la dérivée de {a}x² + {b}x + {k} ?", "Calcule la dérivée de f(x) = x^{n} + {b}x", "f(x) = {a}x² - {b}x + {k}. Calcule f'({z}).",
                    "Quelle est la pente de la tangente à la courbe de f(x) = {a}x² + {b}x au point d'abscisse {z} ?", "EN What is the derivative of {a}x³ - {b}x?", "Dérive {a}x⁴ - {b}x²"],
  lambda: dict(a=r(2, 9), b=r(2, 9), k=r(2, 9), m=r(2, 9), n=r(4, 7), z=r(3, 9)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-7:]):
    t = o["turns"][0].replace("x³", "x").replace("x²", "x").replace("x⁴", "x")
    ns = [int(x) for x in re.findall(r"\d+", t)]
    if i == 0:
        o["facts"] = [poly(3 * ns[0], 2 * ns[1], -ns[2])]
    elif i == 1:
        o["facts"] = [poly(2 * ns[0], ns[1])]
    elif i == 2:
        n_, b_ = ns
        sup = str(n_ - 1).translate(str.maketrans("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹"))
        o["facts"] = [{"any": [f"{n_}x^{n_ - 1} + {b_}", f"{n_}x{sup} + {b_}"]}]
    elif i == 3:
        o["facts"] = [near(2 * ns[0] * ns[3] - ns[1])]
    elif i == 4:
        o["facts"] = [near(2 * ns[0] * ns[2] + ns[1])]
    elif i == 5:
        o["facts"] = [poly(3 * ns[0], 0, -ns[1])]
    else:
        o["facts"] = [poly(4 * ns[0], 0, -2 * ns[1], 0)]
T(L, "intégrale", 4, ["Calcule l'intégrale de {a}x² + {b} entre 0 et {n}.", "Calcule l'intégrale de 0 à {n} de {a}x dx", "Quelle est l'aire sous la courbe de f(x) = x² entre {k} et {n} ?", "Donne une primitive de {e}x² + {f}x"],
  lambda: dict(a=r(2, 9), b=r(2, 9), k=r(1, 2), n=r(3, 6), e=3 * r(2, 5), f=2 * r(2, 8)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-4:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0].replace("x²", "x"))]
    o["facts"] = [near(F(ns[0] * ns[3] ** 3, 3) + ns[1] * ns[3]) if i == 0 else near(F(ns[2] * ns[1] ** 2, 2)) if i == 1 else near(F(ns[1] ** 3 - ns[0] ** 3, 3)) if i == 2 else poly(ns[0] // 3, ns[1] // 2, 0, 0)]
T(L, "suites", 6, ["Une suite arithmétique a pour premier terme u0 = {u} et pour raison {q}. Calcule u{n}.", "Suite géométrique : u0 = {v}, raison {g}. Que vaut u{m} ?", "Calcule la somme des entiers de 1 à {k}.",
                   "Une suite arithmétique vérifie u1 = {u} et a pour raison {q}. Que vaut u{n} ?", "Quelle est la somme des {n} premiers termes de la suite arithmétique de premier terme {u} et de raison {q} ?", "1 + 2 + 3 + ... + {k}"],
  lambda: dict(u=r(3, 20), q=r(2, 9), n=r(10, 30), v=r(2, 6), g=r(2, 4), m=r(5, 8), k=10 * r(3, 30)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-6:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    o["facts"] = [near([lambda: ns[1] + ns[2] * ns[3], lambda: ns[1] * ns[2] ** ns[3], lambda: ns[1] * (ns[1] + 1) // 2, lambda: ns[1] + (ns[3] - 1) * ns[2],
                        lambda: ns[0] * ns[1] + ns[2] * ns[0] * (ns[0] - 1) // 2, lambda: ns[-1] * (ns[-1] + 1) // 2][i]())]
T(L, "évolutions", 6, ["Un prix passe de {a} € à {b} €. Quel est le pourcentage d'évolution ?", "Après une remise de {p} %, un article coûte {s} €. Quel était son prix initial ?",
                       "Une ville de {v} habitants gagne 2 % d'habitants par an. Combien en aura-t-elle dans {n} ans ?", "Un prix augmente de {p} % puis baisse de {p} %. Quelle est l'évolution globale en pourcentage ?",
                       "Je place {v} € à 3 % par an, intérêts composés. Quel capital aurai-je au bout de {n} ans ?", "EN A price goes from {a} to {b} euros. What is the percentage change?"],
  lambda: (lambda a, k, p, pr: dict(a=a, b=F(a * (100 + k), 100), p=p, s=F(pr * (100 - p), 100), v=1000 * r(2, 50), n=r(2, 6)))(20 * r(3, 20), c([15, 25, 35, 45]), c([10, 20, 30]), 10 * r(4, 30)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-6:]):
    ns = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])]
    o["facts"] = [near([lambda: (ns[1] - ns[0]) * 100 / ns[0], lambda: ns[1] * 100 / (100 - ns[0]), lambda: float(ns[0]) * 1.02 ** int(ns[2]), lambda: ((1 + ns[0] / 100) * (1 - ns[0] / 100) - 1) * 100,
                        lambda: float(ns[0]) * 1.03 ** int(ns[2]), lambda: (ns[1] - ns[0]) * 100 / ns[0]][i]())]
o = OUT[-4]
o["facts"][0]["tol"] = 1.0  # a whole number of people
T(L, "dénombrement et probabilités", 6, ["Combien de façons de choisir {k} élèves parmi {n} ?", "Calcule {f}!", "De combien de façons peut-on ranger {f} livres sur une étagère ?",
                                         "Une urne contient {a} boules rouges et {b} boules noires. On tire une boule au hasard. Quelle est la probabilité qu'elle soit rouge ?",
                                         "On lance deux dés à six faces. Quelle est la probabilité d'obtenir une somme de {s} ?", "Quelle est la probabilité d'obtenir {k} fois pile en {n} lancers d'une pièce équilibrée ?"],
  lambda: dict(k=r(2, 4), n=r(7, 12), f=r(5, 9), a=r(3, 9), b=r(4, 11), s=r(3, 11)), lambda **v: [{"num": 0}])


def prob(x):
    x = F(x)
    return {"any": [f"{x.numerator}/{x.denominator}"] + [s for k in (2, 3, 4) for s in (("%.*f" % (k, x)), ("%.*f" % (k, x)).replace(".", ","))]
            + [s for k in (0, 1, 2) for t in ("%.*f" % (k, x * 100),) for s in (t + " %", t.replace(".", ",") + " %", t + "%")]}


for i, o in enumerate(OUT[-6:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    o["facts"] = [[lambda: near(math.comb(ns[1], ns[0])), lambda: near(math.factorial(ns[0])), lambda: near(math.factorial(ns[0])), lambda: prob(F(ns[0], ns[0] + ns[1])),
                   lambda: prob(F(sum(1 for x in range(1, 7) for y in range(1, 7) if x + y == ns[0]), 36)), lambda: prob(F(math.comb(ns[1], ns[0]), 2 ** ns[1]))][i]()]
T(L, "inéquation et fonctions", 5, ["Résous {a}x + {b} > {k}", "Résous l'inéquation {a}x - {b} ≤ {m}", "f(x) = {a}x² + {b}. Calcule f({z}).", "f(x) = {a}x + {b}. Quel est l'antécédent de {k} ?",
                                    "Quel est le coefficient directeur de la droite passant par A({x1} ; {y1}) et B({x2} ; {y2}) ?"],
  lambda: (lambda a, b, x: dict(a=a, b=b, k=a * x + b, m=a * x - b, z=r(3, 9), x1=1, y1=r(2, 9), x2=4, y2=r(11, 29), x=x))(r(3, 9), r(2, 20), r(21, 40)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-5:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0].replace("x²", "x"))]
    o["facts"] = [near([lambda: F(ns[2] - ns[1], ns[0]), lambda: F(ns[2] + ns[1], ns[0]), lambda: ns[0] * ns[2] ** 2 + ns[1], lambda: F(ns[2] - ns[1], ns[0]), lambda: F(ns[3] - ns[1], ns[2] - ns[0])][i]())]
T(L, "vecteurs et statistiques", 5, ["Quelle est la distance entre A({x1} ; {y1}) et B({x2} ; {y2}) ?", "Calcule la norme du vecteur ({a} ; {b}).", "Calcule l'écart-type de la série {l}.", "Calcule le produit scalaire des vecteurs ({a} ; {b}) et ({x2} ; {y2}).",
                                     "Quelle est la variance de {l} ?"],
  lambda: dict(x1=r(1, 5), y1=r(1, 5), x2=r(6, 12), y2=r(6, 14), a=r(3, 9), b=r(3, 9), l=", ".join(str(r(4, 20)) for _ in range(5))), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-5:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    o["facts"] = [near([lambda: math.dist(ns[:2], ns[2:]), lambda: math.hypot(*ns), lambda: statistics.pstdev(ns), lambda: ns[0] * ns[2] + ns[1] * ns[3], lambda: statistics.pvariance([F(x) for x in ns])][i]())]
T(L, "nombres complexes", 3, ["Calcule le module de {a} + {b}i.", "Calcule ({a} + {b}i) × ({e} + {f}i)", "Résous dans C : x² + {k} = 0"],
  lambda: (lambda t, q: dict(a=t[0], b=t[1], e=r(2, 5), f=r(2, 5), k=q * q))(c([(3, 4), (5, 12), (8, 15), (6, 8)]), r(3, 9)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-3:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0].replace("x²", "x"))]
    if i == 1:
        re_, im = ns[0] * ns[2] - ns[1] * ns[3], ns[0] * ns[3] + ns[1] * ns[2]
        o["facts"] = [{"any": [f"{m}{abs(re_)} + {im}i" for m in (("-", "−") if re_ < 0 else ("",))] if re_ else [f"{im}i"]}]
    else:
        o["facts"] = [near(math.isqrt(ns[0] ** 2 + ns[1] ** 2))] if i == 0 else [{"any": [f"{math.isqrt(ns[0])}i"]}]

# ------------------------------------------------------------------ BTS
B = "bts"
T(B, "numération", 10, ["Convertis {a} en binaire.", "Convertis 0b{b:b} en décimal.", "Convertis {a} en hexadécimal.", "Que vaut 0x{h:X} en décimal ?", "Écris le nombre binaire {b:b} en décimal.", "Convertis {h} en base 16.",
                        "Convertis l'hexadécimal {h:X} en binaire.", "EN Convert {a} to binary.", "Combien de valeurs peut-on coder sur {n} bits ?", "Quelle est la plus grande valeur non signée sur {n} bits ?"],
  lambda: dict(a=r(20, 250), b=r(70, 255), h=r(0xA1, 0xFE), n=r(5, 16)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-10:]):
    t = o["turns"][0]
    w = re.findall(r"0b[01]+|0x[0-9A-F]+|\b[01]{6,}\b|\b[0-9A-F]{2}\b(?= en binaire)|\d+", t)[0]
    v = int(w, 2) if i in (1, 4) else int(w.replace("0x", ""), 16) if i in (3, 6) else int(w)
    o["facts"] = [{"any": [f"{v:b}", f"0b{v:b}"]} if i in (0, 6, 7) else {"any": [f"{v:X}", f"0x{v:X}", f"0x{v:x}"]} if i in (2, 5) else near(2 ** v) if i == 8 else near(2 ** v - 1) if i == 9 else near(v)]
T(B, "opérations logiques", 5, ["Que vaut {a:b} ET {b:b} ?", "Calcule {a} XOR {b}", "Calcule {a:b} OU {b:b} en binaire.", "{a} AND {b}", "EN What is {a} OR {b}?"],
  lambda: dict(a=r(130, 250), b=r(130, 250)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-5:]):
    x, y = [int(w, 2) if i in (0, 2) else int(w) for w in re.findall(r"\d+", o["turns"][0])]
    v = [x & y, x ^ y, x | y, x & y, x | y][i]
    o["facts"] = [{"any": [f"{v:b}", f"{v:08b}"] if i in (0, 2) else [str(v)]}]
T(B, "électricité", 12, ["Quelle est l'intensité dans une résistance de {o} Ω alimentée en {u} V ?", "Quelle tension aux bornes d'une résistance de {o} ohms traversée par {i} A ?", "Quelle est la puissance d'un appareil de {u} V qui consomme {i} A ?",
                         "Deux résistances de {o} Ω et {p} Ω sont en série. Quelle est la résistance équivalente ?", "Deux résistances de {o} Ω et {p} Ω sont en parallèle. Quelle est la résistance équivalente ?",
                         "Un serveur de {w} W fonctionne 24 h par jour. Combien de kWh consomme-t-il en 30 jours ?", "Un onduleur a une batterie de {b} Wh. Combien de temps tient-il avec une charge de {w} W ?",
                         "Un serveur consomme {w} W en continu. Combien coûte son électricité par an à 0,20 € le kWh ?", "Quelle est l'intensité absorbée par un appareil de {w} W sous 230 V ?",
                         "Une résistance laisse passer {i} A sous {u} V. Quelle est sa valeur ?", "Quelle puissance dissipe une résistance de {o} Ω parcourue par {i} A ?", "EN What current flows through a {o} ohm resistor at {u} volts?"],
  lambda: dict(o=c([15, 22, 33, 47, 68, 100]), p=c([120, 150, 220, 330]), u=c([5, 9, 12, 24, 48]), i=F(r(3, 35), 10), w=50 * r(2, 14), b=100 * r(9, 30)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-12:]):
    ns = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])]
    v = [lambda: ns[1] / ns[0], lambda: ns[0] * ns[1], lambda: ns[0] * ns[1], lambda: ns[0] + ns[1], lambda: ns[0] * ns[1] / (ns[0] + ns[1]), lambda: ns[0] * 24 * 30 / 1000, lambda: ns[0] / ns[1],
         lambda: ns[0] * 24 * 365 / 1000 * F(1, 5), lambda: ns[0] / 230, lambda: ns[1] / ns[0], lambda: ns[0] * ns[1] ** 2, lambda: ns[1] / ns[0]][i]()
    fs = [near(v)]
    if v < 1 and i in (0, 8, 11):
        fs = [{"nums": [float(v), float(v * 1000)], "tol": min(.0051, float(v) * .01)}]
    if i == 6:
        fs = [{"nums": [float(v), float(v * 60), int(v)], "tol": .0051}]
    o["facts"] = fs
T(B, "décibels", 6, ["Convertis un rapport de puissance de {k} en dB.", "Un amplificateur a un gain de {g} dB. Quel est le rapport de puissance ?", "Convertis {m} dBm en mW.", "Convertis {w} mW en dBm.",
                     "Un signal de {m} dBm traverse un câble qui l'atténue de {a} dB. Quelle est la puissance en sortie en dBm ?", "Une fibre de {l} km atténue 0,2 dB/km. Quelle est l'atténuation totale ?"],
  lambda: dict(k=c([2, 5, 50, 200, 1000]), g=c([13, 20, 30, 40]), m=c([17, 20, 23, 27]), w=c([2, 5, 50, 500]), a=r(3, 15), l=5 * r(3, 16)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-6:]):
    ns = [float(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])]
    v = [lambda: 10 * math.log10(ns[0]), lambda: 10 ** (ns[0] / 10), lambda: 10 ** (ns[0] / 10), lambda: 10 * math.log10(ns[0]), lambda: ns[0] - ns[1], lambda: ns[0] * .2][i]()
    o["facts"] = [near(int(round(v)) if abs(v - round(v)) < 1e-9 else v)]
T(B, "gestion", 9, ["Un article coûte {h} € HT. Quel est son prix TTC avec une TVA de 20 % ?", "Un produit est vendu {t} € TTC, TVA à 20 %. Quel est son prix HT ?", "J'achète un article {a} € et je le revends {v} €. Quel est mon taux de marque ?",
                    "J'achète un article {a} € et je le revends {v} €. Quel est le taux de marge ?", "Une entreprise a {f} € de charges fixes et une marge de {u} € par unité vendue. Quel est son seuil de rentabilité en unités ?",
                    "Un matériel de {k} € est amorti linéairement sur 5 ans. Quelle est l'annuité d'amortissement ?", "Un emprunt de {k} € à 4 % par an : quels sont les intérêts de la première année ?",
                    "Une facture de {h} € HT avec une TVA de 5,5 % : quel est le montant TTC ?", "EN An item costs {h} euros before tax. What is the price including 20% VAT?"],
  lambda: (lambda u, n, a: dict(h=10 * r(3, 90), t=12 * r(5, 60), a=a, v=a + 5 * r(2, 12), u=u, f=u * n, k=1000 * r(3, 40)))(r(5, 45), r(110, 900), 5 * r(4, 30)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-9:]):
    ns = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])]
    o["facts"] = [near([lambda: ns[0] * F(6, 5), lambda: ns[0] / F(6, 5), lambda: (ns[1] - ns[0]) * 100 / ns[1], lambda: (ns[1] - ns[0]) * 100 / ns[0], lambda: ns[0] / ns[1], lambda: ns[0] / 5, lambda: ns[0] * F(4, 100),
                        lambda: ns[0] * F(1055, 1000), lambda: ns[0] * F(6, 5)][i]())]
T(B, "fiabilité", 6, ["Un système est disponible 99,{n} % du temps. Combien d'heures d'arrêt cela représente-t-il par an ?", "MTBF de {b} heures et MTTR de {t} heures : quelle est la disponibilité ?",
                      "Deux serveurs redondants ont chacun une disponibilité de {p} %. Quelle est la disponibilité de l'ensemble ?", "Trois composants en série ont chacun une fiabilité de 0,{q}. Quelle est la fiabilité du système ?",
                      "Un disque tombe en panne avec une probabilité de {k} % par an. Quelle est la probabilité qu'aucun de mes {m} disques ne tombe en panne cette année ?", "EN What yearly downtime in hours does 99.{n}% availability allow?"],
  lambda: dict(n=r(1, 8), b=500 * r(2, 12), t=r(2, 9), p=c([90, 95, 98]), q=c([90, 95, 98]), k=r(2, 6), m=r(3, 8)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-6:]):
    ns = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])]
    v = [lambda: (100 - ns[0]) / 100 * 8760, lambda: ns[0] / (ns[0] + ns[1]) * 100, lambda: (1 - (1 - ns[0] / 100) ** 2) * 100, lambda: ns[0] ** 3, lambda: (1 - ns[0] / 100) ** int(ns[1]) * 100, lambda: (100 - ns[0]) / 100 * 8760][i]()
    o["facts"] = [{"nums": [float(v), float(v / 100)] if i in (1, 2, 4) else [float(v)] + ([float(v * 100)] if i == 3 else []), "tol": .0051 if v > 1 else .0006}]
T(B, "matrices", 4, ["Calcule le déterminant de la matrice [[{a}, {b}], [{e}, {f}]].", "Calcule [[{a}, {b}], [{e}, {f}]] × [[1, 2], [3, 4]]", "Quel est le déterminant de [[{a}, {b}], [{e}, {f}]] ?", "Calcule le déterminant de [[{a}, 0, 1], [2, {b}, 0], [0, 1, {e}]]"],
  lambda: dict(a=r(3, 9), b=r(3, 9), e=r(3, 9), f=r(3, 9)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-4:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    if i == 1:
        a_, b_, e_, f_ = ns[:4]
        o["facts"] = [near(a_ + 3 * b_), near(2 * a_ + 4 * b_), near(e_ + 3 * f_), near(2 * e_ + 4 * f_)]
    elif i == 3:
        a_, _, _, _, b_, _, _, _, e_ = ns
        o["facts"] = [near(a_ * b_ * e_ + 2)]
    else:
        o["facts"] = [near(ns[0] * ns[3] - ns[1] * ns[2])]
T(B, "loi binomiale et normale", 4, ["X suit une loi binomiale B({n} ; 0,{p}). Calcule P(X = {k}).", "X suit la loi binomiale de paramètres n = {n} et p = 0,{p}. Quelle est son espérance ?", "On teste {n} pièces, chacune défectueuse avec une probabilité de 0,{p}. Quelle est la probabilité d'en trouver exactement {k} défectueuses ?",
                                     "Variance d'une loi binomiale B({n} ; 0,{p}) ?"],
  lambda: dict(n=r(8, 20), p=r(1, 6), k=r(2, 4)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-4:]):
    ns = [F(x.replace(",", ".")) for x in re.findall(r"\d+(?:,\d+)?", o["turns"][0])]
    n_, p_ = int(ns[0]), ns[1]
    v = [lambda: math.comb(n_, int(ns[2])) * p_ ** int(ns[2]) * (1 - p_) ** (n_ - int(ns[2])), lambda: n_ * p_, lambda: math.comb(n_, int(ns[2])) * p_ ** int(ns[2]) * (1 - p_) ** (n_ - int(ns[2])), lambda: n_ * p_ * (1 - p_)][i]()
    o["facts"] = [near(v)] if i in (1, 3) else [{"nums": [float(v), float(v * 100)], "tol": .0006}]

# ------------------------------------------------------------------ réseau
N = "réseau"
T(N, "débits et durées", 14, ["Combien de temps faut-il pour télécharger {g} Go à {m} Mb/s ?", "Quel débit faut-il pour transférer {g} Go en {t} minutes ?", "Convertis {m} Mb/s en Mo/s.", "Quel volume de données transfère-t-on en {t} minutes à {m} Mb/s ?",
                              "Une sauvegarde de {k} To passe sur un lien de 10 Gb/s. Combien de temps dure-t-elle ?", "Convertis {g} Go en Mo.", "Combien y a-t-il de Mio dans {g} Gio ?", "Combien de bits y a-t-il dans {o} octets ?", "Convertis {k} Tio en Gio.",
                              "Une caméra envoie un flux de {f} Mb/s. Quel espace disque faut-il pour 24 heures d'enregistrement ?", "{n} caméras émettent chacune {f} Mb/s. Quel débit total arrive sur l'enregistreur ?",
                              "EN How long does it take to download {g} GB at {m} Mbps?", "EN Convert {m} Mbps to MB/s.", "Combien de temps met un paquet de 1500 octets à être émis sur un lien à {m} Mb/s ?"],
  lambda: dict(g=r(3, 60), m=c([20, 40, 80, 200, 400]), t=r(5, 20), k=r(2, 9), o=r(300, 1400), f=r(3, 9), n=r(11, 40)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-14:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    sec = lambda s: {"nums": [float(s), float(s / 60), float(s / 3600)] + [float(s // 60)] * (s >= 60 and s % 60 > 0), "tol": .0051}  # noqa: E731
    o["facts"] = [[lambda: sec(F(ns[0] * 8000, ns[1])), lambda: near(F(ns[0] * 8000, ns[1] * 60)), lambda: near(F(ns[0], 8)), lambda: {"nums": [ns[0] * 60 * ns[1] / 8, ns[0] * 60 * ns[1] / 8000], "tol": .0051},
                   lambda: sec(F(ns[0] * 8000, 10)), lambda: near(ns[0] * 1000), lambda: near(ns[0] * 1024), lambda: near(ns[0] * 8), lambda: near(ns[0] * 1024),
                   lambda: {"nums": [ns[0] * 86400 / 8 / 1000, ns[0] * 86400 / 8], "tol": .0051}, lambda: near(ns[0] * ns[1]), lambda: sec(F(ns[0] * 8000, ns[1])), lambda: near(F(ns[0], 8)),
                   lambda: {"nums": [1500 * 8 / ns[1], 1500 * 8 / ns[1] / 1000], "tol": .00051}][i]()]


def net():
    p = r(18, 29)
    n = ipaddress.ip_network((r(0x0A000000, 0x0AFFFFFF), p), strict=False)
    return n, n[r(1, n.num_addresses - 2)]


T(N, "adressage", 14, ["Combien d'adresses contient un /{p} ?", "Combien d'hôtes utilisables dans un /{p} ?", "Quel est le masque d'un /{p} ?", "Quelle est l'adresse de broadcast de {h}/{p} ?", "Quelle est l'adresse réseau de {h}/{p} ?",
                       "Quel est le préfixe CIDR du masque {k} ?", "Quel est le plus petit sous-réseau pour {m} machines ?", "Combien de /{q} peut-on faire dans un /{s} ?", "Quelle est la première adresse utilisable de {h}/{p} ?",
                       "{h} et {h2} sont-elles dans le même réseau avec un masque /{p} ?", "Quel est le masque inverse (wildcard) d'un /{p} ?", "Combien de bits faut-il emprunter pour créer {z} sous-réseaux ?", "EN How many usable hosts are there in a /{p}?",
                       "Écris {h} en binaire."],
  lambda: (lambda x: dict(p=x[0].prefixlen, h=x[1], n=x[0], k=x[0].netmask, m=r(20, 900), s=r(16, 22), q=r(24, 28), h2=x[1] + c([4, 700, 9000]), z=r(5, 30)))(net()), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-14:]):
    t = o["turns"][0]
    ips = re.findall(r"\d+\.\d+\.\d+\.\d+", t)
    ps = [int(x) for x in re.findall(r"/(\d+)", t)]
    n_ = ipaddress.ip_network(f"{ips[0]}/{ps[0]}", strict=False) if ips and ps else ipaddress.ip_network(f"10.0.0.0/{ps[0]}", strict=False) if ps else None
    num = [int(x) for x in re.findall(r"\b\d+\b", t)]
    o["facts"] = [[lambda: near(2 ** (32 - ps[0])), lambda: near(2 ** (32 - ps[0]) - 2), lambda: {"any": [str(n_.netmask)]}, lambda: {"any": [str(n_.broadcast_address)]}, lambda: {"any": [str(n_.network_address)]},
                   lambda: {"any": [f"/{ipaddress.ip_network('0.0.0.0/' + ips[0]).prefixlen}"]}, lambda: {"any": [f"/{32 - math.ceil(math.log2(num[0] + 2))}"]}, lambda: near(2 ** (ps[0] - ps[1])), lambda: {"any": [str(n_[1])]},
                   lambda: {"any": ["Oui", "yes"] if ipaddress.ip_address(ips[1]) in n_ else ["Non", "no"]}, lambda: {"any": [str(n_.hostmask)]}, lambda: near(math.ceil(math.log2(num[0]))), lambda: near(2 ** (32 - ps[0]) - 2),
                   lambda: {"any": [".".join(f"{int(b):08b}" for b in ips[0].split("."))]}][i]()]
T(N, "paquets, latence, MTU", 10, ["Quel est le MSS pour un MTU de {m} en IPv4 ?", "Combien de paquets de {t} octets faut-il pour envoyer {v} Mo ?", "Un signal parcourt {k} km de fibre à 200 000 km/s. Quelle est la latence aller ?",
                                   "La latence aller est de {a} ms. Quel est le RTT ?", "Un saut ajoute {a} ms. Quelle latence pour {n} sauts ?", "Quel est le produit délai-bande passante d'un lien de {g} Mb/s avec un RTT de {a} ms ?",
                                   "Sur {q} paquets envoyés, {l} sont perdus. Quel est le taux de perte ?", "EN What is the TCP MSS over IPv6 for an MTU of {m}?", "Quelle taille de fenêtre TCP faut-il pour remplir un lien de {g} Mb/s avec {a} ms de RTT ?",
                                   "Combien de liens faut-il pour relier {n} routeurs en maillage complet ?"],
  lambda: dict(m=r(1300, 1499), t=c([500, 1000, 1250]), v=r(2, 40), k=100 * r(4, 60), a=r(11, 60), n=r(5, 25), g=c([100, 200, 500]), q=100 * r(4, 20), l=r(7, 60)), lambda **v: [{"num": 0}])
for i, o in enumerate(OUT[-10:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0].replace("200 000", "200000").replace("IPv4", "").replace("IPv6", ""))]
    bdp = lambda g, a: {"nums": [g * a * 1000 / 8, g * a / 8, g * a / 8000, g * a * 1000, g * a, g * a / 1000], "tol": .0051}  # noqa: E731
    o["facts"] = [[lambda: near(ns[0] - 40), lambda: near(ns[1] * 1000000 // ns[0]), lambda: near(F(ns[0], 200)), lambda: near(ns[0] * 2), lambda: near(ns[0] * ns[1]), lambda: bdp(ns[0], ns[1]), lambda: near(F(ns[1] * 100, ns[0])),
                   lambda: near(ns[0] - 60), lambda: bdp(ns[0], ns[1]), lambda: near(ns[0] * (ns[0] - 1) // 2)][i]()]

# ------------------------------------------------------------------ steps, useless and missing data: up to 500
M = "bts"
T("collège", "plusieurs étapes", 8, ["Un livre coûte {a} € et un stylo {b} €. J'achète {n} livres et {m} stylos. Combien vais-je payer ?", "Un cinéma vend {n} places à {a} € et {m} places à {b} €. Quelle est la recette totale ?",
                                     "Un maçon achète {n} sacs de ciment à {a} € et {m} pelles à {b} €. Quel est le montant de la dépense ?", "Julie a {k} €. Elle achète {n} BD à {b} € chacune. Combien lui reste-t-il ?"],
  lambda: dict(a=r(11, 25), b=r(3, 9), n=r(2, 6), m=r(2, 7), k=r(70, 120)), lambda a, b, n, m, k: [{"num": 0}])
for i, o in enumerate(OUT[-8:]):
    ns = [int(x) for x in re.findall(r"\d+", o["turns"][0])]
    o["facts"] = [near([lambda: ns[0] * ns[2] + ns[1] * ns[3], lambda: ns[0] * ns[1] + ns[2] * ns[3], lambda: ns[0] * ns[1] + ns[2] * ns[3], lambda: ns[0] - ns[1] * ns[2]][i % 4]())]
missing = ["Un cahier coûte 3 €. Combien vais-je payer ?", "Une voiture roule pendant 3 heures. Quelle distance parcourt-elle ?", "Quelle est l'aire d'un rectangle de 12 cm de long ?", "Un article est soldé à -20 %. Quel est son nouveau prix ?",
           "Combien de temps pour télécharger un fichier à 100 Mb/s ?", "Quelle intensité traverse une résistance de 47 Ω ?"]
words = [["combien de cahiers", "nombre de cahiers", "quantité", "how many"], ["vitesse"], ["largeur"], ["prix initial", "prix de départ", "prix d'origine", "prix avant", "ancien prix"], ["taille", "volume", "poids"], ["tension"]]
for q, w in zip(missing, words):
    OUT.append({"id": f"man-{len(OUT) + 1:03d}", "category": "collège", "topic": "donnée manquante", "lang": "fr", "turns": [q], "facts": [{"any": w}]})
talk = [("Combien font 12 × 7 ?", "Et si on ajoute 16 ?", 100), ("Calcule 250 - 75", "Divise ce résultat par 5", 35), ("20 % de 350", "Et 30 % ?", 105), ("Quelle est l'aire d'un rectangle de 9 m sur 6 m ?", "Et si la largeur passe à 8 m ?", 72),
        ("Combien font 15 + 27 ?", "Multiplie le résultat par 3", 126), ("Un cycliste roule à 24 km/h pendant 2 heures. Quelle distance parcourt-il ?", "Et pendant 5 heures ?", 120)]
for a, b, v in talk:
    OUT.append({"id": f"sui-{len(OUT) + 1:03d}", "category": "collège", "topic": "suite de conversation", "lang": "fr", "turns": [a, b], "facts": [near(v)]})
left = 500 - len(OUT)
print("written by topic:", len(OUT), "| big and mixed operations to reach 500:", left)


def expression():
    """A random expression and its exact value, computed here on fractions while it is written."""
    def go(k):
        if k == 0:
            n = r(1, 60) if R.random() < .8 else F(r(11, 99), 10)
            return d(n), F(n), 9
        op = c("+-×/")
        (sa, va, pa), (sb, vb, pb) = go(r(0, k - 1)), go(r(0, k - 1))
        if op == "/" and (vb == 0 or (va / vb).denominator > 40):
            op = "+"
        p = 1 if op in "+-" else 2
        sa = f"({sa})" if pa < p or va < 0 and pa == 9 else sa
        sb = f"({sb})" if pb < p or pb == p and op in "-/" else sb
        return f"{sa} {op} {sb}", {"+": va + vb, "-": va - vb, "×": va * vb, "/": va / vb if vb else 0}[op], p
    return go(r(2, 4))


while len(OUT) < 500:
    s, v, _ = expression()
    if not re.search(r"[-+×/]", s) or len(s) > 70 or abs(v) in {F(x.replace(",", ".")) for x in re.findall(r"\d+(?:,\d+)?", s)}:
        continue
    f = near(v)
    if v.denominator > 1:
        f = {"any": frac(v)["any"], "or": {"num": float(v), "tol": min(.0051, abs(float(v)) * .01)}}
    OUT.append({"id": f"exp-{len(OUT) + 1:03d}", "category": "collège", "topic": "expression au hasard", "lang": "fr", "turns": [c(["{}", "Calcule {}", "{} = ?"]).format(s)], "facts": [f]})

assert len(OUT) == 500 and not any(f.get("num") == 0 and "tol" not in f for o in OUT for f in o["facts"])
assert len({tuple(o["turns"]) for o in OUT}) == 500
order = {"primaire": 0, "collège": 1, "lycée": 2, "bts": 3, "réseau": 4}
OUT.sort(key=lambda o: order[o["category"]])
for i, o in enumerate(OUT, 1):
    o["id"] = f"m{i:03d}"
with open(os.path.join(HERE, "math500.jsonl"), "w", encoding="utf-8") as f:
    for o in OUT:
        f.write(json.dumps(o, ensure_ascii=False) + "\n")
import collections  # noqa: E402
echo = [o for o in OUT if len(o["turns"]) == 1 and any(abs(v) in {float(x.replace(",", ".")) for x in re.findall(r"\d+(?:[.,]\d+)?", o["turns"][0])}
                                                       for f in o["facts"] for v in f.get("nums", [f["num"]] if "num" in f else []))]
print("results already in their question:", len(echo), [o["turns"][0] for o in echo][:12])
print(collections.Counter(o["category"] for o in OUT))
