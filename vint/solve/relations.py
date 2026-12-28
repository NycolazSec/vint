"""Quantities tied by a law: time = size / rate, U = R × I, P = U × I...

The question gives some quantities (read with their units) and asks for one:
the laws are applied until the one asked is known, in the fewest steps. When a
law only lacks one quantity, that is the one Vint asks for. A law is declared
once in LAWS and used in every direction; nothing is written per exercise.
"""
import re
from fractions import Fraction as F

from vint.solve.base import S, Statement, need
from vint.solve.expr import written
from vint.solve.num import UNITS, best_data, best_rate, duration, fmt, in_unit, quantities

# result = product of the others (result, factors)
LAWS = [("data", ("rate", "time")), ("length", ("speed", "time")), ("voltage", ("resistance", "current")), ("power", ("voltage", "current")),
        ("energy", ("power", "hours")), ("money", ("energy", "tariff"))]
NAMES = {"data": ("la quantité de données", "the amount of data"), "rate": ("le débit", "the rate"), "time": ("la durée", "the duration"), "length": ("la distance", "the distance"),
         "speed": ("la vitesse", "the speed"), "voltage": ("la tension", "the voltage"), "resistance": ("la résistance", "the resistance"), "current": ("l'intensité", "the current"),
         "power": ("la puissance", "the power"), "energy": ("l'énergie", "the energy"), "money": ("le coût", "the cost"), "tariff": ("le prix du kWh", "the price per kWh")}
LACK = {"data": ("la taille (le volume de données) à transférer", "the size (amount of data) to transfer"), "rate": ("le débit du lien", "the rate (speed, bandwidth) of the link"), **{k: v for k, v in NAMES.items() if k not in ("data", "rate")}}
ASK = [  # what is asked, by the words of the question; the first that fits a dimension in play wins
    ("time", r"combien de temps|quelle duree|\bduree\b|how long|en combien de (?:temps|minutes|heures)|combien d'(?:heures|autonomie)|combien de (?:minutes|secondes|jours)|how many (?:hours|minutes|seconds|days)|autonomie|transfer time|temps (?:de|du) (?:transfert|transmission|serialisation|parcours|trajet|telechargement|copie)|\btemps (?:pour|necessaire|qu'il faut)|\btime to (?:send|copy|transfer|download|upload)|time needed|quel (?:est le )?temps|\bduration\b|delai de (?:propagation|transmission|serialisation)|propagation delay|(?:quel(?:le)?|what)[^?.]*(?:latence|latency|\bdelay|\bdelai)|(?:met|prend|dure)-(?:t-)?(?:il|elle)"),
    ("rate", r"quel(?:le)? (?:est le |est la )?(?:debit|bande passante)|\bdebit (?:moyen|necessaire|faut|minim)|a quel debit|what (?:is the |average |minimum )*(?:rate|bandwidth|throughput|speed)|how fast|combien de [mgk]b/s|vitesse de (?:transfert|telechargement)|throughput|quel(?:le)? [^?.]{0,20}\bdebit"),
    ("data", r"quel(?:le)? (?:est le |est la )?(?:volume|quantite|taille|espace)|combien de (?:donnees|go|mo|to|ko|gb|mb)\b|how much data|how many (?:gb|mb|gigabytes|megabytes)|espace disque|stockage|disk space|volume (?:de donnees|total|transfere)|storage"),
    ("speed", r"quelle (?:est (?:sa|la|leur) )?vitesse|vitesse moyenne|average speed|what speed|a quelle vitesse"), ("length", r"quelle (?:est la )?(?:distance|longueur)|combien de (?:km|kilometres|metres)|how far|what distance|distance (?:parcour|maxim)|how many (?:km|kilometers|kilometres|miles)"),
    ("voltage", r"quelle (?:est la )?tension|what voltage|\btension\b"), ("current", r"quelle (?:est l')?(?:intensite|le courant)|quel courant|combien d'amperes|what current|\bintensite\b|how many amps|\bcourant\b"),
    ("resistance", r"quelle (?:est (?:la|sa) )?(?:resistance|valeur)|what resistance|\bresistance (?:equivalente|totale)|quelle est la resistance|valeur de la resistance"),
    ("energy", r"combien de kwh|quelle (?:est l')?(?:energie|consommation)|how much energy|how many kwh|consomme-t|energie consommee"), ("money", r"combien coute|quel (?:est le )?(?:cout|prix|montant)|how much does|what does it cost|\bcout\b"),
    ("power", r"quelle (?:est (?:la|sa) )?puissance|what power|\bpuissance\b|how many watts|combien de watts"),
]


def asked(q):
    """The dimensions the question asks for, the last question first."""
    out = []
    parts = [p for p in re.split(r"(?<=[?.!])\s+", q.fold) if p]
    for p in sorted(parts, key=lambda p: "?" not in p):
        for dim, pat in ASK:
            m = re.search(pat, p)
            if m and dim not in out:
                out.append(dim)
    return out


def known_of(q):
    """{dimension: [values in base units]} of the question, with the tariff and the hours a day taken apart."""
    qs = quantities(q.text, q.lang)
    f = q.fold
    out, used = {}, []
    hours = None
    m = re.search(r"(\d+) ?h(?:eures?)? (?:par|/) ?j(?:our)?|(\d+) hours? (?:a|per) day|24 ?h/24|en continu|en permanence|continuously|24/7|around the clock", f)
    per_day = F(int(next((x for x in m.groups() if x), 24))) if m else None
    for x in qs:
        before, after = f[max(0, x.start - 14):x.start], f[x.end:x.end + 14]
        if x.dim == "money" and re.match(r" ?(?:le |du |par |/|per |a )(?:kwh|kilowatt)", after):
            out.setdefault("tariff", []).append(x.given / 1000)
            used.append(x)
            continue
        if x.dim == "time" and m and m.start() <= x.start < m.end():
            continue
        out.setdefault(x.dim, []).append(x.value)
        used.append(x)
    # the share of the link that is usable: "80 % utilisables", "10 % de surcoût"
    if len(out.get("rate", [])) == 1:
        m = re.search(r"(\d+(?:[.,]\d+)?) ?(?:%|pour cent|percent)", f)
        if m and F(m.group(1).replace(",", ".")) <= 100:
            p = F(m.group(1).replace(",", ".")) / 100
            near = f[max(0, m.start() - 40):m.end() + 40]
            if re.search(r"overhead|surcout|en-tete|header|\bperte|\bperd|\blost|\bloss|deja (?:utilise|occupe|pris)|already|occupe par|used by|reserve", near):
                p = 1 - p
            elif not re.search(r"utilis|usable|efficac|efficien|effecti|rendement|exploit|disponible|available|charge|\bused|\bdu debit|of the (?:link|bandwidth|rate)", near):
                p = None
            if p:
                out["rate"] = [out["rate"][0] * p]
                out["share"] = [p]
    if per_day is not None:
        days = out.get("time", [F(86400) if not re.search(r"par an\b|a year|per year|chaque annee|annuel|yearly|en un an|par mois|per month", f) else F(0)])
        total = days[0]
        if total == 0:
            total = F(30 if re.search("mois|month", f) else 365) * 86400
        out["time"] = [total * per_day / 24]
    elif "time" not in out and re.search(r"par an\b|a year|per year|chaque annee|en un an", f) and "power" in out:
        out["time"] = [F(365 * 86400)]
    return out, used


def show(dim, v, q, unit=None):
    lang = q.lang
    if unit:
        return in_unit(v, unit, lang)
    if dim == "time":
        d = duration(v, lang)
        if 0 < v < 1 and v >= F(1, 1000):
            s = in_unit(v, "s", lang)
            return f"{s} ({in_unit(v, 'ms', lang)})" if not s.startswith("≈") else in_unit(v, "ms", lang)
        s = in_unit(v, "s", lang) if v >= 1 or v == 0 else d
        return s if s == d else f"{s} ({d})"
    if dim == "data":
        return best_data(v, lang)
    if dim == "rate":
        return best_rate(v, lang)
    if dim == "length":
        return in_unit(v, "km" if v >= 1000 else "m" if v >= 1 else "cm", lang)
    if dim == "speed":
        return in_unit(v, "km/s" if v >= 10000 else "km/h", lang)
    if dim == "current":
        return in_unit(v, "A", lang) + (f" ({in_unit(v, 'mA', lang)})" if v < 1 else "")
    if dim == "energy":
        return in_unit(v, "kWh" if v >= 1000 else "Wh", lang)
    if dim == "power":
        return in_unit(v, "W", lang)
    if dim == "tariff":
        return f"{fmt(v * 1000, lang)} €/kWh"
    return in_unit(v, {"voltage": "V", "resistance": "Ω", "money": "€", "volume": "L", "mass": "g"}[dim], lang)


def wanted_unit(q, dim):
    """The unit the question asks for ("en Mo/s", "combien d'heures")."""
    names = "|".join(re.escape(n) for n in sorted((n for n in UNITS if UNITS[n][0] == dim), key=len, reverse=True))
    if not names:
        return None
    from vint.solve.num import unaccent_units
    m = None
    for m in re.finditer(rf"(?:\b[Ee]n |\b[Ii]n |[Cc]ombien (?:de |d')|[Hh]ow many )({names})(?![\w/])", unaccent_units(q.text)):
        pass
    if m and re.match(rf"\s*\d", q.text[m.end():]):
        return None
    return m.group(1) if m else None


def solve_for(target, known, laws=LAWS, depth=0):
    """[(result, value, law)] steps giving target from single known values, or None."""
    if target in known:
        return []
    if depth > 3:
        return None
    best = None
    for res, fac in laws:
        names = (res, *fac)
        if target not in names:
            continue
        others = [n for n in names if n != target]
        k, steps = dict(known), []
        for o in others:
            if o not in k:
                sub = solve_for(o, {a: b for a, b in k.items() if a != target}, [x for x in laws if x != (res, fac)], depth + 1)
                if sub is None:
                    break
                steps += sub
                k.update({a: b for a, b, _, _ in sub})
        else:
            if target == res:
                v = k[fac[0]] * k[fac[1]]
            else:
                o = [n for n in fac if n != target][0]
                if k[o] == 0:
                    continue
                v = k[res] / k[o]
            steps = steps + [(target, v, (res, fac), dict(k))]
            if best is None or len(steps) < len(best):
                best = steps
    return best


def relation(q):
    r = _relation(q)
    if r is not None:  # what it used, for the check that nothing of the sentence was left out
        dims = {d for d in SYMBOL if d in r.data.get("dims", ())} or set(known_of(q)[0])
        r.data["used"] = [x.given for x in quantities(q.text, q.lang) if x.dim in dims and x.dim not in ("time", "money") or x.dim == "percent" or x.dim in ("time", "money") and re.search(r"par j(?:our)?|a day|per day|24/7", q.fold)] + [multiplicity(q, "rate"), multiplicity(q, "energy")] + [int(x) for x in re.findall(r"(\d+) ?h(?:eures?)? (?:par|/) ?j", q.fold)]
    return r


def _relation(q):
    f, lang = q.fold, q.lang
    goals = asked(q)
    known, used = known_of(q)
    if not goals and len(q.text) <= 40 and "?" in q.text and set(known) == {"data", "rate"} and not re.search(r"[a-z]{5,}", re.sub(r"octets?|bytes?|seconde?", "", f)):
        goals = ["time"]  # "10 Mo à 10 Mb/s ?"
    every = re.search(r"\b(?:par|per|chaque|each|a|every) (jour|heure|semaine|minute|day|hour|week)\b", f)
    if "data" in goals and "rate" in known and "time" not in known and every:  # "combien de Go par jour ?"
        known["time"] = [F(UNITS[every.group(1)][1])]
    if re.search(r"plus rapide|plus vite|moins de temps|faster|quicker|less time|quickest|fastest", f) and len(known.get("data", [])) == 1 and 2 <= len(known.get("rate", [])) <= 6 and "?" in q.text:
        size, rates = known["data"][0], known["rate"]
        ts = [size / r for r in rates]
        lines = [f"{best_rate(r, lang)} : {best_data(size, lang)} / {best_rate(r, lang)} = **{show('time', t, q)}**" for r, t in zip(rates, ts)]
        given = [x.show(lang) for x in used if x.dim == "rate"]
        i = min(range(len(ts)), key=ts.__getitem__)
        head = q.t("**Autant l'un que l'autre**.", "**Both take the same time**.") if len(set(ts)) == 1 else q.t(f"Le plus rapide : **{given[i]}**.", f"The faster one: **{given[i]}**.")
        return S("transfer", lang, head, *lines, (q.t("1 octet = 8 bits : Mo/s et Mb/s ne sont pas la même unité.", "1 byte = 8 bits: MB/s and Mb/s are not the same unit."), "ASSUMPTION"), value=min(ts), method="size = rate × time")
    if not goals or re.search(r"\bmtu\b|\bmss\b|fragment|\brtt\b|produit (?:delai|debit)|bandwidth[- ]delay|delay[- ]bandwidth|\bdb\b|\bdbm\b|disponib|availab|redondant|probabil|\bttl\b|\bvitesse de rotation", f):
        return None
    share = known.pop("share", None)
    dims = {k: v for k, v in known.items() if v}
    if "time" in dims:
        dims["hours"] = [v / 3600 for v in dims["time"]]
    physical = {"rate", "data", "speed", "length", "voltage", "current", "resistance", "power", "energy", "tariff"} & set(dims)
    if not physical:
        if "length" in goals and "time" in dims and re.search(r"\broule|\bparcour|\bmarche|\bcourt\b|\bvole\b|\btravel|\bdrives?|\bruns?\b|\bwalks?|\bavance", f):
            return need("motion", lang, *LACK["speed"], method="length = speed × time")
        # "how long to download a file at...": understood, but nothing to compute with
        if "time" in goals and re.search(r"transfer|telecharg|download|copie|envoyer|sauvegard|backup", f) and re.search(r"fichier|file|\bgo\b|donnees|data", f) and re.search(r"combien de temps|how long", f) and not re.search(r"pourquoi|why|\bcomment\b", f):
            return need("transfer", lang, "la taille et le débit", "the size and the rate", "size = rate × time")
        return None
    # resistances together
    if "resistance" in goals and len(dims.get("resistance", [])) >= 2 and re.search(r"serie|series|parallele|parallel|derivation", f):
        rs = dims["resistance"]
        w = lambda v: in_unit(v, "Ω", lang)  # noqa: E731
        if re.search(r"serie|series", f):
            v = sum(rs)
            return S("electricity", lang, f"{' + '.join(w(r) for r in rs)} = **{w(v)}**", q.t("En série, les résistances s'additionnent.", "In series, resistances add up."), value=v, method="resistances")
        v = 1 / sum(1 / r for r in rs)
        res = w(v)
        how = f"({fmt(rs[0], lang)} × {fmt(rs[1], lang)}) / ({fmt(rs[0], lang)} + {fmt(rs[1], lang)})" if len(rs) == 2 else f"1 / ({' + '.join(f'1/{fmt(r, lang)}' for r in rs)})"
        return S("electricity", lang, f"{how} {'' if res.startswith('≈') else '= '}**{res}**", q.t("En parallèle, ce sont les inverses qui s'additionnent.", "In parallel, the inverses add up."), value=v, method="resistances")
    # a power dissipated by a resistance: P = R × I² ; U² / R
    extra = [("power_r", ("resistance", "current"))]
    del extra
    for goal in goals:
        if goal in dims and re.search(r"\btotal|\ben tout|altogether", f) and len(dims[goal]) == 1 and len(set(dims) - {goal, "hours"}) == 0:
            n = multiplicity(q, goal)  # 31 cameras of 7 Mb/s each
            if n > 1:
                v = n * dims[goal][0]
                return S("transfer" if goal in ("data", "rate") else "electricity", lang, f"{n} × {show(goal, dims[goal][0], q)} = **{show(goal, v, q)}**", value=v, method="sum")
        if goal in dims and not (goal == "time" or goal == "data"):
            continue
        if goal == "hours":
            goal = "time"
        single = {k: v[0] for k, v in dims.items() if len(v) == 1 and k != goal}
        many = [k for k, v in dims.items() if len(v) > 1 and k not in (goal, "hours")]
        if goal == "time":
            single.pop("hours", None)
        # the same amount over several links, one after the other
        if goal == "time" and many == ["rate"] and "data" in single:
            return one_after_another(q, single["data"], dims["rate"])
        if goal == "time" and share and "rate" in single and "data" in single:
            r = written_steps(q, goal, solve_for(goal, single), 1)
            r.statements.insert(1, Statement(q.t(f"Débit utile : {fmt(share[0] * 100, lang)} % de {best_rate(single['rate'] / share[0], lang)} = {best_rate(single['rate'], lang)}.", f"Useful rate: {fmt(share[0] * 100, lang)} % of {best_rate(single['rate'] / share[0], lang)} = {best_rate(single['rate'], lang)}."), "CALCULATED"))
            return r
        # one rate for several sizes: the total
        if goal == "time" and many == ["data"] and "rate" in single and re.search(r"\bet\b|\band\b|puis|then|total", f):
            if re.search(r"\b1 ?[kmgt]i?(?:o|b)\b ?(?:=|is|fait|vaut)", f):
                return None  # "1 GB = 10^9 bytes" says what the unit is worth: nothing more to send
            total = sum(dims["data"])
            v = total / single["rate"]
            return S("transfer", lang, f"({' + '.join(best_data(x, lang) for x in dims['data'])}) / {best_rate(single['rate'], lang)} = **{show('time', v, q)}**", value=v, method="size = rate × time")
        if many:
            continue
        # n identical flows
        steps = solve_for(goal, single)
        if goal == "time" and steps is None:
            steps = solve_for("hours", single)
        if steps is None:
            law = next(((r, fs) for r, fs in LAWS if goal in (r, *fs) and any(x in single for x in (r, *fs) if x != goal)), None)
            if law and goal not in dims:
                absent = [x for x in (law[0], *law[1]) if x != goal and x not in single]
                if len(absent) == 1 and absent[0] in LACK and q.has(r"\?|calcul|quel|combien|how|what") and not q.has(r"\bpourquoi\b|\bwhy\b|c'est quoi|qu'est-ce|difference"):
                    kind = "transfer" if goal in ("time", "rate", "data") and law[0] == "data" else "electricity" if law[0] in ("voltage", "power") else "motion"
                    return need(kind, lang, *LACK[absent[0]], method=f"{law[0]} = {' × '.join(law[1])}")
            continue
        if not steps:
            continue
        n = multiplicity(q, goal)
        return written_steps(q, goal, steps, n)
    return None


def multiplicity(q, goal):
    """"10 cameras each sending 4 Mb/s": the 10."""
    m = re.search(r"(?<![\w.,/])(\d+) (?:[^\s.?!]+ ){1,7}?(?:chacun|chacune|each|par (?:poste|camera|utilisateur|appel)|simultane)", q.fold)
    return int(m.group(1)) if m and goal in ("rate", "data", "energy", "money", "power") else 1


def one_after_another(q, size, rates):
    lang = q.lang
    ts = [size / r for r in rates]
    total = sum(ts)
    seq = re.search(r"puis|then|l'un apres|one after|a la suite|successiv", q.fold)
    if not seq:
        slow = min(rates)
        v = size / slow
        return S("transfer", lang, f"{best_data(size, lang)} / {best_rate(slow, lang)} = **{show('time', v, q)}**", (q.t("Les données traversent les liens en même temps : c'est le plus lent qui fixe la durée.", "Data crosses the links at the same time: the slowest one sets the duration."), "ASSUMPTION"), value=v, method="size = rate × time")
    lines = [f"{q.t('Lien', 'Link')} {i} : {best_data(size, lang)} / {best_rate(r, lang)} = {in_unit(t, 's', lang)}" for i, (r, t) in enumerate(zip(rates, ts), 1)]
    return S("transfer", lang, q.t("Durée totale", "Total time") + f" : {' + '.join(in_unit(t, 's', lang) for t in ts)} = **{show('time', total, q)}**", *lines, value=total, method="size = rate × time")


SYMBOL = {"data": ("taille", "size"), "rate": ("débit", "rate"), "time": ("durée", "time"), "hours": ("durée", "time"), "length": ("distance", "distance"), "speed": ("vitesse", "speed"), "voltage": ("U", "U"), "resistance": ("R", "R"),
          "current": ("I", "I"), "power": ("P", "P"), "energy": ("E", "E"), "money": ("coût", "cost"), "tariff": ("prix du kWh", "price per kWh")}


def written_steps(q, goal, steps, n=1):
    lang = q.lang
    i = lang != "fr"
    lines = []
    for target, v, (res, fac), k in steps:
        def val(d):
            if d == "hours":
                return in_unit(k[d] * 3600, "h", lang)
            return show(d, k[d], q).split(" (")[0]
        if target == res:
            rule, calc = f"{SYMBOL[fac[0]][i]} × {SYMBOL[fac[1]][i]}", f"{val(fac[0])} × {val(fac[1])}"
        else:
            o = [x for x in fac if x != target][0]
            rule, calc = f"{SYMBOL[res][i]} / {SYMBOL[o][i]}", f"{val(res)} / {val(o)}"
        lines.append((target, v, rule, calc))
    target, v, rule, calc = lines[-1]
    unit = wanted_unit(q, goal)
    dim = goal
    v_out = v * 3600 if target == "hours" else v
    total = v_out * n if goal != "time" else v_out
    shown = show(dim, total, q, unit)
    if unit and dim == "time" and show(dim, total, q) != shown and F(total).denominator >= 1:
        shown = f"{shown}** ({duration(total, lang)})**" if duration(total, lang) != shown else shown
        shown = shown.replace("** (", "** (").removesuffix("**")
    times = f"{n} × " if n > 1 and goal != "time" else ""
    name = SYMBOL[target][i]
    head = f"{name[0].upper() + name[1:]} = {rule} = {times}{calc}"
    close = "" if ")" in shown and "**" in shown else "**"
    main = f"{head} {'' if shown.startswith('≈') else '= '}**{shown}{close}"
    before = [f"{SYMBOL[t][i][0].upper() + SYMBOL[t][i][1:]} = {r} = {c} = {show(t if t != 'hours' else 'time', x * 3600 if t == 'hours' else x, q)}" for t, x, r, c in lines[:-1]]
    note = ()
    if {"data", "rate"} & {res for _, _, (r, fs), _ in steps for res in (r, *fs)}:
        qs = quantities(q.text, lang)
        octets = any(x.dim == "data" and UNITS[x.unit][1] % 8 == 0 for x in qs) or (unit and UNITS[unit][1] % 8 == 0) or goal == "data"
        bits = any(x.dim == "rate" and UNITS[x.unit][1] % 8 for x in qs) or goal == "rate" or any(x.dim == "rate" for x in qs)
        if octets and bits:
            note = (q.t("1 octet = 8 bits. C'est la durée théorique : les en-têtes et les pertes l'allongent un peu." if goal == "time" else "1 octet = 8 bits ; les en-têtes des protocoles ne sont pas comptés.",
                        "1 byte = 8 bits. This is the theoretical time: headers and losses make it a little longer." if goal == "time" else "1 byte = 8 bits; protocol headers are not counted."), "ASSUMPTION")
    kind = "transfer" if {"data", "rate"} & set(k) or goal in ("data", "rate") else "motion" if {"speed", "length"} & (set(k) | {goal}) else "electricity"
    return S(kind, lang, main, *before, note, value=total, method=f"{steps[-1][2][0]} = {' × '.join('time' if x == 'hours' else x for x in steps[-1][2][1])}", checked="units checked")


def power_in_resistance(q):
    """P = R × I², P = U² / R."""
    if not q.has(r"puissance|power|dissip") or q.has(r"\bdbm?\b"):
        return None
    known, _ = known_of(q)
    r, i, u = (known.get(k, [None])[0] for k in ("resistance", "current", "voltage"))
    lang = q.lang
    if r and i and not u:
        return S("electricity", lang, f"P = R × I² = {in_unit(r, 'Ω', lang)} × ({in_unit(i, 'A', lang)})² = **{in_unit(r * i * i, 'W', lang)}**", value=r * i * i, method="P = R × I²")
    if r and u and not i:
        v = in_unit(u * u / r, "W", lang)
        return S("electricity", lang, f"P = U² / R = ({in_unit(u, 'V', lang)})² / {in_unit(r, 'Ω', lang)} {'' if v.startswith('≈') else '= '}**{v}**", value=u * u / r, method="P = U² / R")
    return None
