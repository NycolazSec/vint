"""An address plan for a list of devices: count them, add the growth to plan for, size the smallest IPv4 subnet.

"Inventaire : - 6 téléphones IP - 6 serveurs - 32 NAS. Il faut prévoir 50 % d'équipements en plus.
Le préfixe ? Le masque ? Les adresses libres après la croissance ?" Every count is read from the
message (a list, or "40 postes, 5 imprimantes et 3 serveurs"), summed whole, grown by the percentage
or the number given, then sized; each asked value is given in the order it was asked. Nothing is
guessed: a growth that is asked for and not given is said to be missing.
"""
import ipaddress
import math
import re
from fractions import Fraction as F

from vint.family import fold
from vint.solve.base import S, Statement, need
from vint.solve.num import fmt, words_to_digits

MARK = r"^[ \t]*(?:[-*•·]|\d{1,2}[.)])[ \t]+"
NUM = r"\d+(?:[.,]\d+)?"
# what a count in a list can be of and still be no device: sizes, durations, places, rates
NOT_DEVICE = (r"^(?:%|pour ?cent|percent|[kmgt]?bits?\b|[kmgt]?bps\b|[kmgt]?o\b|[kmgt]?b\b|mo/s|go/s|ms\b|s\b|sec|min|h\b|heures?|hours?|jours?|days?|ans?\b|annees?|years?|mois\b|months?"
              r"|euros?|€|\$|dollars?|metres?|meters?|km\b|kg\b|ports?\b|vlans?\b|etages?|floors?|batiments?|buildings?|sites?\b|salles?\b|rooms?\b|bureaux\b|offices?\b"
              r"|baies?\b|racks?\b|fois\b|times\b|sous-reseaux|subnets?\b|reseaux\b|networks?\b|adresses?\b|addresses\b|bits?\b|octets?\b|bytes?\b)")
ADDRESSING = (r"\bprefixe?\b|\bcidr\b|\bmasque\b|\bnetmask\b|\bmask\b|\bsous-reseau|\bsubnet|\badresses? (?:ip(?:v4)? )?(?:utilisables|libres|disponibles|restantes)"
              r"|\b(?:usable|free|spare|remaining|available) (?:ip(?:v4)? )?addresses|\baddresses (?:left|free|available|remaining)|\bplan d'adressage|\baddress(?:ing)? plan|\bwildcard")
KINDS = [  # the first that matches a request names it; a request may name several, in its own order
    ("free", r"\blibres?\b|\bdisponibles?\b|\brestant\w*|\breste(?:nt|ra|ront)?\b|\bleft\b|\bspare\b|\bfree\b|\bremaining\b|\bmarge\b|\bheadroom\b|\bunused\b|\binutilise\w*"),
    ("total", r"\badresses (?:au total|en tout)|\btotal (?:number of )?addresses|\bnombre total d'adresses|\baddresses in total|\btaille du bloc|\bblock size"),
    ("wildcard", r"\bmasque (?:inverse|generique)|\bwildcard"),
    ("mask", r"\bmasque\b|\bnetmask\b|\bmask\b"),
    ("prefix", r"\bprefixe?\b|\bcidr\b|\bslash\b|/ ?combien|\btaille (?:du |de )?(?:sous-)?reseau|\bsubnet size|\bquel(?:le)? (?:sous-)?reseau|\b(?:which|what) (?:sub)?net(?:work)?\b"),
    ("usable", r"\butilisables?\b|\busable\b|\bhotes? possibles|\bpossible hosts|\bcombien d'hotes|\bhow many hosts|\bnombre d'hotes|\bcapacite\b|\bcapacity\b"),
    ("future", r"\bfutur\w*|\bapres (?:la )?croissance|\bavec (?:la )?croissance|\ba terme\b|\bfuture\b|\bafter (?:the )?growth|\bwith (?:the )?growth|\brounded up\b|\barrondi\w*|\beventually\b"),
    ("now", r"\bactuel\w*|\baujourd'hui|\ben ce moment|\bcurrent\w*|\btoday\b|\bright now\b|\bau total\b|\bin total\b|\btotal\b|\bcombien d'(?:equipements|appareils|machines|postes)|\bhow many (?:devices|machines|hosts)"
            r"|\bnombre (?:total )?d'(?:equipements|appareils|machines|postes)|\bnumber of (?:devices|machines|hosts)\b|\ba adresser\b|\bto address\b"),
]
PER_YEAR = r"\bpar an\b|\bpar annee\b|\bchaque annee\b|\bannuel\w*|\bper year\b|\bevery year\b|\beach year\b|\ba year\b|\bannually\b|/ ?an\b"


def _num(s):
    return F(s.replace(",", ".")) if s else None


def _lines(raw):
    return [words_to_digits(x) for x in raw.replace("\u00a0", " ").replace("\u202f", " ").split("\n")]


ONE = (r"(?:imprimante|printer|recorder|enregistreur|nvr|routeur|router|passerelle|gateway|serveur|server|switch|commutateur|nas|camera|caméra|borne|point d'accès|point d'acces|access point|pare-feu|firewall|téléphone|telephone|phone|box|scanner|tv|télé|console"
       r"|raspberry|poste|pc|ordinateur|computer|laptop|machine|copieur|photocopieuse|vidéoprojecteur|projector)")


def _singles(sent):
    """"30 postes avec une imprimante et un routeur": the ones written as an article are counted too, beside a number."""
    if not re.search(r"(?<![\w.,/%-])\d+\s+[a-zA-ZÀ-ÿ]", sent):
        return sent
    sent = re.sub(rf"\b(for|pour|with|avec|of|have|got|need|ai|avons|a|besoin d')\s*(?:une?|an?|one)\s+(?=(?:\w+ )?{ONE}\s*(?:,|\bet\b|\band\b|\+))", r"\1 1 ", sent, flags=re.I)
    return re.sub(rf"(?<=[\w,+])(\s*(?:,|\+|\bet\b|\band\b|\bavec\b|\bwith\b|\bplus\b)\s*(?:aussi |also )?)(?:une?|an?|one|the|la|le)\s+(?=(?:\w+ )?{ONE}\b)", r"\g<1>1 ", sent, flags=re.I)


def inventory(raw):
    """The counted devices: [(count, name, line index)], from list lines, else from one sentence of prose."""
    items, lines = [], _lines(raw)
    for i, line in enumerate(lines):
        if not re.match(MARK, line):
            continue
        body = re.sub(r"\s+", " ", re.sub(MARK, "", line)).strip()  # one space: the names below may hold some, and a long run could be shared out in too many ways
        m = re.match(rf"^(\d+)\s*(?:x|×)?\s+([^\d:;=?]{{2,60}}?)\s*[.;,]?$", body, re.I) or None
        if m and not re.match(NOT_DEVICE, fold(m.group(2))):
            items.append((int(m.group(1)), m.group(2).strip(), i))
            continue
        m = re.match(r"^([^\d:;=?]{2,60}?)\s*:\s*(\d+)\s*[.;]?$", body)
        if m and not re.search(r"\b(?:prefixe?|masque|mask|cidr|croissance|growth|adresses?|addresses?)\b", fold(m.group(1))):
            items.append((int(m.group(2)), m.group(1).strip(), i))
    if items:
        return items
    # prose: "nous avons 40 postes, 5 imprimantes et 3 serveurs"
    for i, line in enumerate(lines):
        for sent in re.split(r"(?<=[.!?;])\s+", line):
            sent = _singles(sent)
            found = [(int(m.group(1)), m.group(2), i) for m in re.finditer(
                r"(?<![\w.,/%-])(\d+)\s+((?:[a-zA-ZÀ-ÿ][\w'’-]*)(?:\s+(?!et\b|and\b|de plus\b|en plus\b)[a-zA-ZÀ-ÿ][\w'’-]*){0,2}?)(?=\s*(?:,|\bet\b|\band\b|\bavec\b|\bwith\b|\bplus\b|\bon (?:one|a|the|my)\b|\bin (?:one|a|the|my)\b|\bsur un\b|\bdans un\b|\+|\.|;|:|\?|!|$))", sent)
                if not re.match(NOT_DEVICE, fold(m.group(2)))]
            if len(found) >= 2 and re.search(r"\s(?:et|and|\+|avec|with|plus)\s", sent):
                return [(n, w, None) for n, w, _ in found]  # the line may hold the question too: not set aside
    return []


DEVICES = r"postes?|machines?|equipements?|appareils?|hotes?|ordinateurs?|pc|utilisateurs?|clients?|devices?|hosts?|computers?|users?|terminaux"


def growth(text, raw_without_items):
    """("pct", 50) for "50 % d'équipements en plus", ("add", 10) for "10 postes de plus", or None; "many" when two disagree."""
    f = fold(raw_without_items)
    pct = set()
    for rx in (rf"({NUM})\s?%\s*(?:(?:d'|de |des |of |en )?(?:[a-z'-]+\s){{0,2}})?(?:en plus|de plus|supplementaires?|more|additional|extra|de croissance|growth|d'augmentation|increase)\b",
               rf"(?:croissance|augmentation|hausse|progression|growth|increase|grow(?:s|th|ing)?|augmenter|croitre|expand\w*)\s+(?:de |d'environ |d'|of |by |about |around |prevue? de |expected of |attendue de )?(?:[a-z'-]+\s){{0,2}}?({NUM})\s?%",
               rf"\+\s?({NUM})\s?%"):
        pct |= {_num(m.group(1)) for m in re.finditer(rx, f)}
    add = {int(m.group(1)) for m in re.finditer(
        r"(?<![\d.,%])(\d+)\s+(?:(?:nouveaux?|nouvelles?|new|autres?|other)\s+)?(?:[a-z'-]+\s+){0,2}?(?:de plus|supplementaires?|en plus|more|additional|extra)\b(?!\s*%)", f)}
    if len(pct) + len(add) > 1:
        return "many"
    if pct:
        years = re.search(r"(\d+)\s+(?:ans|annees|years)\b", f)
        if re.search(PER_YEAR, f):
            return ("pct-years", pct.pop(), int(years.group(1))) if years else "years?"
        return ("pct", pct.pop())
    if add:
        return ("add", add.pop())
    return None


def reserved(f):
    """Addresses set aside on top of the devices: "réserver 2 adresses pour la passerelle"."""
    return sum(int(m.group(1)) for m in re.finditer(
        r"(?:reserv\w*|garder|keep|set aside|mettre de cote|prevoir aussi|plus|add)\s+(?:aussi |also |en plus |encore |another )?(\d+)\s+(?:autres? |other |more )?(?:adresses?|addresses|ip)\b", f))


def requests(raw, skip):
    """What is asked, in the order asked: [(kind, words)]."""
    lines = [x for i, x in enumerate(_lines(raw)) if i not in skip]
    pieces = []
    for para in re.split(r"\n\s*\n", "\n".join(lines)):
        cur = ""
        for line in para.split("\n"):
            if re.match(MARK, line):
                if cur:
                    pieces.append(cur)
                cur = re.sub(MARK, "", line)
            else:
                cur = (cur + " " + line).strip() if cur and not re.search(r"[.?!:]$", cur) else (pieces.append(cur) or line) if cur else line
        if cur:
            pieces.append(cur)
    out, seen = [], set()
    for p in pieces:
        for s in re.split(r"(?<=[.?!])\s+(?=[^\s\d])", p):
            g = fold(s)
            if re.search(r"\d\s?%|\bchaque\b|\bevery\b|\bil faut prevoir\b|\bwe expect\b|\bil y aura\b|\bthere will be\b", g) and "?" not in g:
                continue  # a datum, not a request
            hits = []
            for kind, rx in KINDS:
                m = re.search(rx, g)
                if m:
                    hits.append((m.start(), kind))
            kinds = [k for _, k in sorted(hits)]
            if "free" in kinds:
                kinds = [k for k in kinds if k not in ("future", "usable", "now")]
            if "total" in kinds:
                kinds = [k for k in kinds if k != "now"]
            if "wildcard" in kinds:
                kinds = [k for k in kinds if k != "mask"]
            if "usable" in kinds and "now" in kinds and not re.search(r"\b(?:equipements|appareils|machines|postes|devices)\b", g):
                kinds.remove("now")
            for k in kinds:
                if k not in seen:
                    seen.add(k)
                    out.append((k, s.strip()))
    return out


def answer(question, lang):
    raw = question
    items = inventory(raw)
    if not items:  # one count of devices, with a growth: "50 postes et 20 % de croissance"
        m = re.search(rf"(?<![\w.,/%-])(\d+)\s+(?:[a-z'-]+\s+)?({DEVICES})\b", fold(words_to_digits(raw)))
        items = [(int(m.group(1)), m.group(2), None)] if m else []
    if not items:
        return None
    f = fold(words_to_digits(re.sub(r"\s+", " ", raw)))
    skip = {i for _, _, i in items if i is not None}
    rest = "\n".join(x for i, x in enumerate(_lines(raw)) if i not in skip)
    g = growth(f, rest)
    if len(items) < 2 and g is None:
        return None  # one count: the usual addressing reader
    if not re.search(ADDRESSING, f) or re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\s?/\s?\d", f):
        return None  # no subnet asked, or a network already given: another exercise
    asks = requests(raw, skip)
    if not asks:
        if not re.search(r"\?|\b(?:quel|combien|donne|indique|calcule|what|which|how|give|tell|compute)\w*", f):
            return None
        asks = [(k, "") for k in ("now", "future", "prefix", "mask", "usable", "free")]
        if g is None:
            asks = [a for a in asks if a[0] != "future"]
    kinds = [k for k, _ in asks]
    fr = lang == "fr"
    t = (lambda a, b: a if fr else b)
    if g in ("many", "years?"):
        return None  # two growths, or a yearly one without its years: not read safely
    if g is None and "future" in kinds:
        return need("subnet", lang, "la croissance prévue (en % ou en nombre d'équipements)", "the growth to plan for (in % or in devices)", "ipaddress")
    now = sum(n for n, _, _ in items)
    if now <= 0:
        return None
    future, how = now, ""
    if g and g[0] == "pct":
        exact = F(now) * (100 + g[1]) / 100
        future = math.ceil(exact)
        k = (100 + g[1]) / 100
        how = f"{fmt(now, lang)} × {fmt(k, lang)} = {fmt(exact, lang)}" + (t(", arrondi à l'entier supérieur", ", rounded up") if exact != future else "")
    elif g and g[0] == "pct-years":
        exact = F(now) * ((100 + g[1]) / 100) ** g[2]
        future = math.ceil(exact)
        how = f"{fmt(now, lang)} × {fmt((100 + g[1]) / 100, lang)}^{g[2]} ≈ {fmt(float(exact), lang)}" + (t(", arrondi à l'entier supérieur", ", rounded up") if exact != future else "")
    elif g and g[0] == "add":
        future = now + g[1]
        how = f"{fmt(now, lang)} + {fmt(g[1], lang)}"
    extra = reserved(fold(rest))
    base = future + extra
    if not 1 <= base <= 2 ** 30:
        return None
    p = max(x for x in range(1, 31) if 2 ** (32 - x) - 2 >= base)
    net = ipaddress.ip_network(f"0.0.0.0/{p}")
    u = net.num_addresses - 2
    assert u >= base and (p == 30 or 2 ** (32 - p - 1) - 2 < base)  # the smallest that fits, checked on the block itself
    sizes = " + ".join(fmt(n, lang) for n, _, _ in items)
    grown = g is not None
    out = []
    for k, words in asks:
        if k == "now":
            out.append(t(f"Équipements aujourd'hui : **{fmt(now, lang)}** ({sizes}).", f"Devices today: **{fmt(now, lang)}** ({sizes})."))
        elif k == "future":
            gw = f"{fmt(g[1], lang)} %" if g[0].startswith("pct") else fmt(g[1], lang)
            out.append(t(f"Après la croissance ({gw}) : {how} → **{fmt(future, lang)}**.", f"After the growth ({gw}): {how} → **{fmt(future, lang)}**."))
        elif k == "prefix":
            less = (t(f" ; un /{p + 1} n'en offrirait que {fmt(2 ** (31 - p) - 2, lang)}", f"; a /{p + 1} would only give {fmt(2 ** (31 - p) - 2, lang)}") if p < 30 else "")
            need_txt = fmt(base, lang) + (t(f" (dont {fmt(extra, lang)} réservées)", f" (with {fmt(extra, lang)} set aside)") if extra else "")
            out.append(t(f"Préfixe : **/{p}**, le plus petit sous-réseau qui suffit : {fmt(u, lang)} adresses utilisables ≥ {need_txt}{less}.",
                         f"Prefix: **/{p}**, the smallest subnet that fits: {fmt(u, lang)} usable addresses ≥ {need_txt}{less}."))
        elif k == "mask":
            out.append(t(f"Masque : **{net.netmask}** (/{p}).", f"Mask: **{net.netmask}** (/{p})."))
        elif k == "wildcard":
            out.append(t(f"Masque inverse : **{net.hostmask}**.", f"Wildcard mask: **{net.hostmask}**."))
        elif k == "usable":
            out.append(t(f"Adresses utilisables : **{fmt(u, lang)}** (2^{32 - p} − 2, sans l'adresse réseau ni le broadcast).",
                         f"Usable addresses: **{fmt(u, lang)}** (2^{32 - p} − 2, without the network and broadcast addresses)."))
        elif k == "total":
            out.append(t(f"Adresses au total dans un /{p} : **{fmt(net.num_addresses, lang)}**.", f"Addresses in total in a /{p}: **{fmt(net.num_addresses, lang)}**."))
        elif k == "free":
            label = t("Adresses libres après la croissance", "Addresses left after the growth") if grown else t("Adresses libres", "Addresses left")
            out.append(f"{label} : **{fmt(u - base, lang)}** ({fmt(u, lang)} − {fmt(base, lang)})." if fr else f"{label}: **{fmt(u - base, lang)}** ({fmt(u, lang)} − {fmt(base, lang)}).")
    if not out:
        return None
    if len(items) > 1 and "mask" in kinds and "prefix" not in kinds and "now" not in kinds and p < 30:  # what the mask is for: the count, and why not a smaller block
        less = 2 ** (31 - p) - 2
        out.append(t(f"Pour {fmt(base, lang)} adresses ({sizes}{' + ' + fmt(base - now, lang) if base > now else ''}) : un /{p + 1} n'en offrirait que {fmt(less, lang)}.",
                     f"For {fmt(base, lang)} addresses ({sizes}{' + ' + fmt(base - now, lang) if base > now else ''}): a /{p + 1} would only give {fmt(less, lang)}."))
    used = [F(n) for n, _, _ in items] + ([F(g[1])] if g else []) + ([F(extra)] if extra else [])
    return S("subnet", lang, *out, value=p, method="ipaddress", checked="recomputed on the block (ipaddress)",
             data={"devices": now, "future": future, "reserved": extra, "prefix": p, "asked": kinds, "used": used})
