"""Numbers and units as people write them, in French and English, kept exact.

"1 234,5", "1,234.5", "vingt-cinq", "2^10", "1,5 Go", "100 Mb/s": read as
fractions, never as floats. fmt() writes them back in the language of the
conversation. A unit is (dimension, factor to the base unit); base units:
bit, second, metre, gram, euro, volt, ampere, ohm, watt, watt-hour.
"""
import re
from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction

from vint.family import fold

NUMBER = r"\d{1,3}(?:[\u00a0\u202f ]\d{3})+(?:[.,]\d+)?(?![\d])|\d{1,3}(?:,\d{3})+\.\d+|\d+(?:[.,]\d+)?(?:e[+-]?\d{1,3}(?![\w]))?"

FR_UNITS = {"zero": 0, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "six": 6, "sept": 7, "huit": 8, "neuf": 9, "dix": 10,
            "onze": 11, "douze": 12, "treize": 13, "quatorze": 14, "quinze": 15, "seize": 16}
FR_TENS = {"vingt": 20, "trente": 30, "quarante": 40, "cinquante": 50, "soixante": 60}
EN_UNITS = {"zero": 0, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
            "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
            "eighteen": 18, "nineteen": 19}
EN_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
BIG = {"cent": 100, "cents": 100, "hundred": 100, "mille": 1000, "thousand": 1000, "million": 10 ** 6, "millions": 10 ** 6, "milliard": 10 ** 9, "milliards": 10 ** 9, "billion": 10 ** 9, "billions": 10 ** 9}
ONE_BIG = re.compile(r"(?<![\w'’-])(?:un|one|a) (?=(?:millions?|milliards?|billions?)(?![\w'’]))", re.I)  # "un million": the article counts
ALL = {**FR_UNITS, **FR_TENS, **EN_UNITS, **EN_TENS, **BIG}
WORDS = re.compile(r"(?<![\w'’-])(?:(?:" + "|".join(sorted(ALL, key=len, reverse=True)) +
                   r"|vingts)(?:[- ]et[- ]une?(?![\w'])|[- ]et[- ]onze|[- ]and[- ]|[- ]une?(?=[\s.,;?!]|$)|[- ]one(?!\w)|[- ])?)+(?![\w'’])", re.I)


def words_to_digits(text):
    """"vingt-cinq routeurs" → "25 routeurs"; "un" and "one" alone stay articles, "neuf" after a noun stays "new"."""
    text = ONE_BIG.sub("", text)
    text = re.sub(rf"(?<![\w.,/])({NUMBER}) (millions?|milliards?|billions?)(?![\w'’])", _scaled, text, flags=re.I)
    folded = fold(text)
    if len(folded) != len(text):  # a character folded into several: keep the text as it is
        return text
    out, at = [], 0
    for m in WORDS.finditer(folded):
        raw = m.group(0)
        words = [w for w in re.split(r"[- ]+", raw.strip(" -")) if w and w not in ("et", "and")]
        if words[0] == "cent" and folded[:m.start()].endswith("pour "):  # 35 pour cent
            continue
        v = _value(words)
        if v is None or words == ["neuf"] and re.search(r"(?:tout|flambant|est|quoi de|\w{3,}) $", folded[:m.start()]) \
                and not re.search(r"(?:fois|plus|moins|font|et|a|les|de|par) $", folded[:m.start()]):
            continue
        end = m.start() + len(raw.rstrip(" -"))
        out += [text[at:m.start()], str(v)]
        at = end
    return "".join(out) + text[at:]


def _scaled(m):
    v = number(m.group(1))
    if v is None:
        return m.group(0)
    v *= BIG[m.group(2).lower()]
    return str(int(v)) if v.denominator == 1 else m.group(0)


def _value(words):
    total = part = 0
    for w in words:
        if w in ("un", "une", "one"):
            part += 1
        elif w == "vingts" or w == "vingt" and part % 100 == 4:  # quatre-vingt(s)
            part += 76 if part % 100 == 4 else 20
        elif w in ("cent", "cents", "hundred"):
            part = (part or 1) * 100
        elif w in ("mille", "thousand"):
            total, part = total + (part or 1) * 1000, 0
        elif BIG.get(w, 0) >= 10 ** 6:
            total, part = (total + part or 1) * BIG[w], 0
        elif w in ALL:
            part += ALL[w]
        else:
            return None
    return total + part


def number(s, lang="fr"):
    """The exact value of a written number, or None ("192.168.1.1", "4,5,6")."""
    s = re.sub(r"[\u00a0\u202f ]", "", s.strip())
    m = re.fullmatch(r"([+-]?)(\d+(?:[.,]\d+)*)(e[+-]?\d{1,3})?", s, re.I)
    if not m:
        return None
    d = m.group(2)
    if re.fullmatch(r"\d{1,3}(,\d{3})+\.\d+", d) or lang == "en" and re.fullmatch(r"\d{1,3}(,\d{3})+", d):
        d = d.replace(",", "")
    d = d.replace(",", ".")
    if d.count(".") > 1:
        return None
    v = Fraction(d) * Fraction(10) ** int((m.group(3) or "e0")[1:])
    return -v if m.group(1) == "-" else v


def fmt(v, lang="fr", digits=4):
    """A value as the language writes it; "≈" when the figures shown are rounded."""
    if isinstance(v, (int, Fraction)):
        v = Fraction(v)
        if v.denominator == 1:
            return _int(int(v), lang)
        d = v.denominator
        while d % 2 == 0:
            d //= 2
        while d % 5 == 0:
            d //= 5
        if d == 1:
            with localcontext() as c:
                c.prec = 60
                s = format((Decimal(v.numerator) / Decimal(v.denominator)).normalize(), "f")
            if len(s.split(".")[1]) <= 8:
                return _dec(s, lang)
    return "≈ " + approx(v, lang, digits)


def approx(v, lang="fr", digits=4):
    """Rounded to `digits` decimals (significant figures for small and very large values)."""
    with localcontext() as c:
        c.prec = 60
        x = Decimal(v.numerator) / Decimal(v.denominator) if isinstance(v, Fraction) else Decimal(repr(v) if isinstance(v, float) else v)
        if x and (abs(x) >= Decimal(10) ** 15 or abs(x) < Decimal(10) ** -9):
            m, e = f"{x:.{digits}e}".split("e")
            return f"{_dec(m, lang)} × 10^{int(e)}"
        if x and abs(x) < 1:
            digits += max(0, -x.adjusted() - 1)
        s = format(x.quantize(Decimal(1).scaleb(-digits)), "f")
    return _dec(s, lang)


def _int(n, lang):
    s = str(abs(n)) if abs(n) < 10 ** 60 else None
    if s is None:
        return approx(Fraction(n), lang)
    sep = "\u00a0" if lang == "fr" else ","
    if len(s) > 4 or lang == "en" and len(s) > 3:
        s = f"{int(s):,}".replace(",", sep)
    return ("−" if n < 0 else "") + s


def _dec(s, lang):
    neg, s = s.startswith("-"), s.lstrip("-")
    whole, _, part = s.partition(".")
    part = part.rstrip("0")
    out = _int(int(whole), lang) + ((("," if lang == "fr" else ".") + part) if part else "")
    return ("−" if neg and (int(whole) or part) else "") + out


# ---------------------------------------------------------------- units
K, KI = 1000, 1024
UNITS = {}  # name as written → (dimension, factor, name shown fr, name shown en)


def _unit(dim, factor, fr, en, *names):
    for n in names:
        UNITS[n] = (dim, Fraction(factor), fr, en)


for _i, (_p, _pi) in enumerate(zip("kMGTP", ("Ki", "Mi", "Gi", "Ti", "Pi")), 1):
    _low = _p.lower()
    _unit("data", 8 * K ** _i, f"{_p}o", f"{_p}B", f"{_p}o", f"{_p}B", f"{_p.upper()}o", f"{_p.upper()}B", f"{_low}o")
    _unit("data", 8 * KI ** _i, f"{_pi}o", f"{_pi}B", f"{_pi}o", f"{_pi}B")
    _unit("data", K ** _i, f"{_p}b", f"{_p}b", f"{_p}b", f"{_p}bit", f"{_p}bits", f"{_low}bit", f"{_low}bits")
    _unit("rate", K ** _i, f"{_p}b/s", f"{_p}b/s", f"{_p}b/s", f"{_p}bps", f"{_p}bit/s", f"{_p}bits/s", f"{_low}b/s", f"{_low}bps", f"{_low}bit/s",
          f"{_low}bits/s", f"{_p.upper()}bps", f"{_p.upper()}b/s", f"{_p}b/sec")
    _unit("rate", 8 * K ** _i, f"{_p}o/s", f"{_p}B/s", f"{_p}o/s", f"{_p}B/s", f"{_low}o/s", f"{_p}Bps", f"{_p}o/sec")
    _unit("rate", 8 * KI ** _i, f"{_pi}o/s", f"{_pi}B/s", f"{_pi}o/s", f"{_pi}B/s")
for _w, _f in (("kilo", 1), ("mega", 2), ("giga", 3), ("tera", 4)):
    _unit("data", 8 * K ** _f, "kMGT"[_f - 1] + "o", "kMGT"[_f - 1] + "B", f"{_w}octet", f"{_w}octets", f"{_w}byte", f"{_w}bytes")
    _unit("data", K ** _f, "kMGT"[_f - 1] + "b", "kMGT"[_f - 1] + "b", f"{_w}bit", f"{_w}bits")
_unit("data", 1, "bits", "bits", "bit", "bits")
_unit("data", 8, "octets", "bytes", "octet", "octets", "byte", "bytes")
_unit("rate", 1, "b/s", "b/s", "b/s", "bps", "bit/s", "bits/s")
_unit("rate", 8, "o/s", "B/s", "o/s", "B/s", "octets/s", "bytes/s")
_unit("time", 1, "s", "s", "s", "sec", "seconde", "secondes", "second", "seconds")
_unit("time", Fraction(1, 1000), "ms", "ms", "ms", "milliseconde", "millisecondes", "millisecond", "milliseconds")
_unit("time", Fraction(1, 10 ** 6), "µs", "µs", "µs", "μs", "us", "microseconde", "microsecondes", "microsecond", "microseconds")
_unit("time", Fraction(1, 10 ** 9), "ns", "ns", "ns", "nanoseconde", "nanosecondes", "nanosecond", "nanoseconds")
_unit("time", 60, "min", "min", "min", "mn", "minute", "minutes")
_unit("time", 3600, "h", "h", "h", "heure", "heures", "hour", "hours")
_unit("time", 86400, "jours", "days", "j", "jour", "jours", "day", "days")
_unit("time", 604800, "semaines", "weeks", "semaine", "semaines", "week", "weeks")
_unit("time", 365 * 86400, "ans", "years", "an", "ans", "annee", "annees", "year", "years")
for _s, _f, _fr, _en in (("km", 1000, "kilometre", "kilometer"), ("hm", 100, "hectometre", "hectometer"), ("m", 1, "metre", "meter"), ("dm", Fraction(1, 10), "decimetre", "decimeter"),
                         ("cm", Fraction(1, 100), "centimetre", "centimeter"), ("mm", Fraction(1, 1000), "millimetre", "millimeter")):
    _unit("length", _f, _s, _s, _s, _fr, _fr + "s", _en, _en + "s")
_unit("length", Fraction(1609344, 1000), "miles", "miles", "mile", "miles")
_unit("speed", Fraction(1000, 3600), "km/h", "km/h", "km/h", "kmh", "kph")
_unit("speed", 1, "m/s", "m/s", "m/s")
_unit("speed", 1000, "km/s", "km/s", "km/s")
for _s, _f, _n in (("t", 10 ** 6, "tonne"), ("kg", 1000, "kilogramme"), ("kg", 1000, "kilogram"), ("g", 1, "gramme"), ("g", 1, "gram"), ("mg", Fraction(1, 1000), "milligramme")):
    _unit("mass", _f, _s, _s, _s, _n, _n + "s", *(("kilo", "kilos") if _s == "kg" else ()))
for _s, _f, _n in (("L", 1, "litre"), ("L", 1, "liter"), ("cL", Fraction(1, 100), "centilitre"), ("mL", Fraction(1, 1000), "millilitre"), ("dL", Fraction(1, 10), "decilitre"),
                   ("hL", 100, "hectolitre")):
    _unit("volume", _f, _s, _s, _s, _s.lower(), _n, _n + "s")
_unit("volume", 1000, "m³", "m³", "m³", "m3")
_unit("volume", 1, "dm³", "dm³", "dm³", "dm3")
_unit("volume", Fraction(1, 1000), "cm³", "cm³", "cm³", "cm3")
_unit("area", 1, "m²", "m²", "m²", "m2")
_unit("area", Fraction(1, 10000), "cm²", "cm²", "cm²", "cm2")
_unit("area", 10 ** 6, "km²", "km²", "km²", "km2")
_unit("area", 10 ** 4, "ha", "ha", "ha", "hectare", "hectares")
_unit("money", 1, "€", "€", "€", "euro", "euros", "eur", "EUR")
_unit("money", Fraction(1, 100), "centimes", "cents", "centime", "centimes")
_unit("voltage", 1, "V", "V", "V", "volt", "volts")
_unit("voltage", 1000, "kV", "kV", "kV")
_unit("voltage", Fraction(1, 1000), "mV", "mV", "mV")
_unit("current", 1, "A", "A", "A", "ampere", "amperes", "amp", "amps")
_unit("current", Fraction(1, 1000), "mA", "mA", "mA", "milliampere", "milliamperes")
_unit("resistance", 1, "Ω", "Ω", "Ω", "ohm", "ohms")
_unit("resistance", 1000, "kΩ", "kΩ", "kΩ", "kohm", "kohms")
_unit("resistance", 10 ** 6, "MΩ", "MΩ", "MΩ")
_unit("power", 1, "W", "W", "W", "watt", "watts")
_unit("power", 1000, "kW", "kW", "kW", "kilowatt", "kilowatts")
_unit("power", Fraction(1, 1000), "mW", "mW", "mW", "milliwatt", "milliwatts")
_unit("energy", 1, "Wh", "Wh", "Wh", "wattheure", "wattheures")
_unit("energy", 1000, "kWh", "kWh", "kWh", "kwh", "kilowattheure", "kilowattheures")
_unit("percent", 1, "%", "%", "%", "pourcent")
_unit("angle", 1, "°", "°", "°", "degre", "degres", "degree", "degrees")
_unit("db", 1, "dB", "dB", "dB", "decibel", "decibels")
_unit("dbm", 1, "dBm", "dBm", "dBm")
_unit("dbkm", 1, "dB/km", "dB/km", "dB/km")

_NAMES = sorted(UNITS, key=len, reverse=True)
UNIT = re.compile(r"(?:" + "|".join(re.escape(n) for n in _NAMES) + r")(?![\w/²³])")
QUANTITY = re.compile(r"(?<![\w.,/:])(" + NUMBER + r")(?:\s*(-)?\s*)(" + "|".join(re.escape(n) for n in _NAMES) + r")(?![\wà-ÿ²³]|/[a-zA-Z])", 0)
CLOCK = re.compile(r"(?<![\w.,])(\d{1,3})\s*h\s*(\d{1,2})(?:\s*(?:min|mn))?(?!\w)")


@dataclass
class Quantity:
    value: Fraction  # in base units
    dim: str
    unit: str  # as written
    given: Fraction  # as written
    start: int = 0
    end: int = 0

    def show(self, lang="fr"):
        u = UNITS[self.unit]
        return f"{fmt(self.given, lang)} {u[2] if lang == 'fr' else u[3]}"


def unaccent_units(text):
    """The text with the accents of unit words removed, same length ("5 mètres" → "5 metres")."""
    out = []
    for w in re.split(r"(\w+)", text):
        f = fold(w) if w.lower() != w or any(ord(c) > 127 for c in w) else w
        out.append(f if f in UNITS and len(f) == len(w) and len(f) > 3 else w)
    return "".join(out)


ONE_TIME = re.compile(r"\b(?:en|pendant|durant|dans|in|for|during|within|over) (?:une?|one|an|a) (seconde|minute|heure|jour|journée|journee|semaine|second|hour|day|week)\b")


def quantities(text, lang="fr"):
    """Every number with a unit, in order: [Quantity]."""
    text = unaccent_units(text)
    text = re.sub(r"pour ?cent\b", lambda m: "%".ljust(len(m.group(0))), text)
    out, used = [], []
    for m in CLOCK.finditer(text):  # 1 h 30
        v = int(m.group(1)) * 3600 + int(m.group(2)) * 60
        out.append(Quantity(Fraction(v), "time", "h", Fraction(v, 3600), m.start(), m.end()))
        used.append((m.start(), m.end()))
    for m in QUANTITY.finditer(text):
        if any(a <= m.start() < b for a, b in used):
            continue
        v = number(m.group(1), lang)
        if v is None or m.group(3) in ("j", "t", "h", "an", "g", "l", "o") and m.group(2):
            continue
        dim, k, _, _ = UNITS[m.group(3)]
        out.append(Quantity(v * k, dim, m.group(3), v, m.start(), m.end()))
    for m in ONE_TIME.finditer(text):  # "in one hour", "en une journée"
        dim, k, _, _ = UNITS[{"journee": "jour", "journée": "jour"}.get(m.group(1), m.group(1))]
        out.append(Quantity(Fraction(k), dim, m.group(1).replace("journee", "jour").replace("journée", "jour"), Fraction(1), m.start(1), m.end(1)))
    return sorted(out, key=lambda q: q.start)


def in_unit(value, name, lang="fr", digits=4):
    dim, k, fr, en = UNITS[name]
    return f"{fmt(Fraction(value) / k, lang, digits)} {fr if lang == 'fr' else en}"


def duration(s, lang="fr"):
    """12 345 s → "3 h 25 min 45 s"."""
    s = Fraction(s)
    if s < 60:
        return in_unit(s, "s", lang) if s >= 1 or not s else in_unit(s, "ms" if s >= Fraction(1, 1000) else "µs", lang)
    n, out = int(s), []
    for k, u in ((86400, "j" if lang == "fr" else "d"), (3600, "h"), (60, "min")):
        if n >= k:
            out.append(f"{n // k} {u}")
            n %= k
    if n or s != int(s):
        out.append(f"{fmt(n + s - int(s), lang, 1).replace('≈ ', '')} s")
    return " ".join(out)


def best_data(bits, lang="fr"):
    b = Fraction(bits) / 8
    if b.denominator != 1 and b < 1:
        return in_unit(bits, "bits", lang)
    for u in ("To", "Go", "Mo", "ko"):
        if b >= UNITS[u][1] / 8:
            return in_unit(bits, u, lang)
    return in_unit(bits, "octets", lang)


def best_rate(r, lang="fr"):
    for u in ("Tb/s", "Gb/s", "Mb/s", "kb/s"):
        if r >= UNITS[u][1]:
            return in_unit(r, u, lang)
    return in_unit(r, "b/s", lang)
