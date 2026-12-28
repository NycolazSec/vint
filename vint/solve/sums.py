"""Sums of a few everyday numbers, each written whole in the question: ticks per second to milliseconds, players or
cameras times a rate, packets times bytes, a share of a link, a loss, an availability, a range of ports counted, disk
space for recordings, the hour a cached answer or a lease ends, the MTU left inside a tunnel, the route that wins.

As in figures.py, a reader answers only when every value is there and no other number is left unread."""
import ipaddress
import math
import re
from fractions import Fraction

from vint.solve.figures import ONE, _n, _say
from vint.solve.num import duration, fmt, in_unit, quantities

NUM = r"(\d+(?:[.,]\d+)?)"
WORDS = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "eight": 8, "ten": 10, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "huit": 8, "dix": 10}
THINGS = r"(?:players?|joueurs?|people|friends?|users?|viewers?|listeners?|clients?|cameras?|personnes?|copains|potes|amis|utilisateurs?|machines?|pcs?|postes?|disques?(?: reseau)?|disks?|drives?|nas|servers?|serveurs?|streams?|flux|devices?|appareils?|phones?|telephones?|calls?|appels?)"


def _num(x):
    return Fraction(x.replace(",", "."))


def _left(f, *spans):
    """The numbers of a question that no reader took."""
    for a, b in sorted(spans, reverse=True):
        f = f[:a] + " " * (b - a) + f[b:]
    return re.findall(r"(?<![\w.])\d+(?:[.,]\d+)?(?!\w)", f)


def ticks(q):
    """"un serveur à 20 ticks par seconde, ça laisse combien de ms": 1000 / 20."""
    f = q.fold
    m = re.search(rf"\b{NUM}[ -]?(?:ticks?(?: ?/ ?s| per second| par seconde)?|tps|tick rate|hz)\b|\btick ?rate (?:of |de )?{NUM}\b", f)
    if not m or not re.search(r"\b(?:ms|milli ?secondes?|milliseconds?|how long|combien de temps)\b", f) or _left(f, m.span()):
        return None
    n = _num(m.group(1) or m.group(2))
    if not 1 <= n <= 1000:
        return None
    ms = Fraction(1000) / n
    shown = f"{_n(ms, q)} ms" if ms.denominator == 1 else f"{'≈ '}{float(ms):.2f} ms".replace(".", "," if q.fr else ".")
    lines = [q.t(f"**{shown} par tick** : 1000 ms / {_n(n, q)}.", f"**{shown} per tick**: 1000 ms / {_n(n, q)}."),
             q.t("Si un tick prend plus longtemps, le suivant part en retard : le serveur ralentit pour tout le monde, même avec un bon ping. La cause est alors le processeur du serveur, pas le réseau.",
                 "When a tick takes longer, the next one starts late: the server slows down for everyone, even with a good ping. The cause is then the server's processor, not the network.")]
    return _say(q, lines, ms, "division")


def _each(f, rate):
    """How many send that rate each: "16 players at 80 kbit/s each", "4 disques envoient chacun 220 Mbit/s"."""
    if not re.search(r"\b(?:each|chacun\w*|per (?:player|person|user|client|camera|viewer|stream|device)|par (?:joueur|personne|tete|client|camera|utilisateur|flux|poste|appareil)|constant|apiece)\b", f):
        return None
    word = "|".join(WORDS)
    m = re.search(rf"\b(\d{{1,5}}|{word}) (?:\w+ )?{THINGS}\b", f) or re.search(r"\b(?:on est|nous sommes|we are|there are|we're) (\d{1,5})\b", f)
    if not m or rate.start <= m.start(1) < rate.end:
        return None
    n = m.group(1)
    return (int(n) if n.isdigit() else WORDS[n]), m.span(1)


def together(q):
    """"16 players at 80 kbit/s each, how much upload do I need": 16 × 80. With a link, what is left of it."""
    f = q.fold
    r = [x for x in quantities(q.text, q.lang) if x.dim == "rate"]
    if not 1 <= len(r) <= 2 or any(x.dim == "data" for x in quantities(q.text, q.lang)) or not re.search(r"\b(?:how much|how many|combien|what|total|upload|need|besoin|left|reste\w*|enough|assez|suffi\w*)\b", f):
        return None
    each = _each(f, r[0])
    if each is None:
        return None
    n, span = each
    gig = re.search(r"\b(?:gigabit|1 ?gbit|1 ?gb/s|1 ?gbps)\b", f)
    link = r[1].value if len(r) == 2 else Fraction(10 ** 9) if gig else None
    spans = [span, (r[0].start, r[0].end)] + [(x.start, x.end) for x in r[1:]] + ([gig.span()] if gig else [])
    if re.search(r"\b(?:hours?|heures?|days?|jours?|24/7|24 ?h|ticks?|store\w*|stock\w*|space|espace)\b", f) or _left(f, *spans):
        return None
    total = n * r[0].value
    unit = "Gb/s" if total >= 10 ** 9 else "Mb/s" if total >= 10 ** 6 else "kb/s"
    said = in_unit(total, unit, q.lang)
    lines = [f"**{said}**{q.t(' : ', ': ')}{n} × {in_unit(r[0].value, r[0].unit, q.lang)}."]
    if link is not None:
        rest = link - total
        lines.append(q.t(f"Sur un lien de {in_unit(link, 'Gb/s' if link >= 10 ** 9 else 'Mb/s', q.lang)}, " + (f"il reste {in_unit(rest, 'Mb/s', q.lang)}, en théorie." if rest >= 0 else f"il manque {in_unit(-rest, 'Mb/s', q.lang)} : chacun ralentira."),
                         f"On a {in_unit(link, 'Gb/s' if link >= 10 ** 9 else 'Mb/s', q.lang)} link, " + (f"{in_unit(rest, 'Mb/s', q.lang)} are left, in theory." if rest >= 0 else f"{in_unit(-rest, 'Mb/s', q.lang)} are missing: everyone will slow down.")))
    else:
        down = re.search(r"\b(?:download\w*|downstream|descendant|recoi\w*|recevoir|receiv\w*)\b", f)
        lines.append(q.t(f"C'est le strict minimum : garde 30 % de marge pour les en-têtes et le reste du trafic, et compare à ton débit **{'descendant' if down else 'montant'}**{'' if down else ', souvent bien plus faible que le descendant'}.",
                         f"That is the bare minimum: keep 30% spare for headers and the rest of the traffic, and compare it with your **{'download' if down else 'upload'}**{'' if down else ', often much lower than the download'}."))
    return _say(q, lines, total, "multiplication")


def packets(q):
    """"1000 packets a second, each 1250 bytes, what's that in megabits": 1000 × 1250 × 8."""
    f = q.fold
    n = re.search(rf"\b{NUM} ?(k)?(?: ?(?:packets?|paquets?)(?: ?/ ?s| (?:a|per) second| par seconde)\b| ?pps\b)", f)
    b = re.search(rf"\b{NUM}[ -]?(?:bytes?|octets?|o|b)\b", f[n.end():]) if n else None
    if not b or not re.search(r"\b(?:how much|how many|combien|what)\b", f):
        return None
    span = (n.end() + b.start(), n.end() + b.end())
    if _left(f, n.span(), span):
        return None
    pps, size = _num(n.group(1)) * (1000 if n.group(2) else 1), _num(b.group(1))
    v = pps * size * 8
    lines = [q.t(f"**{in_unit(v, 'Gb/s' if v >= 10 ** 9 else 'Mb/s', q.lang)}** : {_n(pps, q)} paquets × {_n(size, q)} octets × 8 bits.", f"**{in_unit(v, 'Gb/s' if v >= 10 ** 9 else 'Mb/s', q.lang)}**: {_n(pps, q)} packets × {_n(size, q)} bytes × 8 bits."),
             q.t("Sur un câble Ethernet, chaque trame occupe en plus 20 octets de préambule et de silence, que les compteurs ne montrent pas.", "On an Ethernet cable, each frame also takes 20 bytes of preamble and silence, which counters do not show.")]
    return _say(q, lines, v, "multiplication")


def share_of_link(q):
    """"copying at 112 MB/s, how close am I to maxing a 1 Gbit link in percent"."""
    f = q.fold
    qs = quantities(q.text, q.lang)
    r = [x for x in qs if x.dim == "rate"]
    bare = re.search(rf"\b{NUM}[ -]?(gbit|gigabit|gb|mbit|megabit)\b(?=[ -]?(?:link|port|lien|network|nic|line|ethernet|reseau|connection|connexion))", f)
    if not re.search(r"%|\b(?:percent\w*|pourcent\w*|pour cent|how close|share|part)\b", f) or not r:
        return None
    if len(r) == 2:
        a, b, spans = r[0].value, r[1].value, [(x.start, x.end) for x in r]
    elif len(r) == 1 and bare and not r[0].start <= bare.start() < r[0].end:
        a, b, spans = r[0].value, _num(bare.group(1)) * (10 ** 9 if bare.group(2).startswith("g") else 10 ** 6), [(r[0].start, r[0].end), bare.span()]
    else:
        return None
    a, b = min(a, b), max(a, b)
    if _left(f, *spans):
        return None
    pct = f"{float(a / b) * 100:.1f}".rstrip("0").rstrip(".").replace(".", "," if q.fr else ".")
    u = "Gb/s" if b >= 10 ** 9 else "Mb/s"
    lines = [q.t(f"**{pct} %** : {in_unit(a, 'Mb/s', q.lang)} sur {in_unit(b, u, q.lang)}.", f"**{pct}%**: {in_unit(a, 'Mb/s', q.lang)} out of {in_unit(b, u, q.lang)}."),
             q.t("Un transfert ne dépasse pas 94 % environ sur Ethernet : les en-têtes prennent le reste." if a / b >= Fraction(85, 100) else "", "A transfer does not go past about 94% on Ethernet: headers take the rest." if a / b >= Fraction(85, 100) else "")]
    return _say(q, lines, a / b, "division")


def ping_loss(q):
    """"i send 250 pings and 237 come back, what percent loss"."""
    f = q.fold
    m = re.search(r"\b(\d{1,7})\s+(?:pings?|packets?|paquets?|requests?|requetes?|probes?)\b[^.?!]{0,40}?\b(\d{1,7})\b(?: [a-z']+){0,3} ?(?:come|came|back|received|answered|replies|answers?|reviennent|revenus?|recus?|reponses?|repondent|arriv\w*|lost|perdus?)\b", f)
    if not m or not re.search(r"%|\b(?:percent\w*|pourcent\w*|pour cent|loss|perte)\b", f) or _left(f, m.span()):
        return None
    sent, got = int(m.group(1)), int(m.group(2))
    lost = got if re.search(r"\b(?:lost|perdus?)\b", m.group(0)) else sent - got
    if not 0 < sent or not 0 <= lost <= sent:
        return None
    p = Fraction(lost, sent) * 100
    pct = f"{float(p):.2f}".rstrip("0").rstrip(".").replace(".", "," if q.fr else ".")
    lines = [q.t(f"**{pct} % de perte** : {lost} perdus sur {_n(sent, q)}.", f"**{pct}% loss**: {lost} lost out of {_n(sent, q)}."),
             q.t("Au-delà de 1 %, la voix et les jeux le font sentir ; en filaire, chez soi, on attend 0.", "Past 1%, calls and games suffer; over a cable at home, expect 0.")]
    return _say(q, lines, p, "division")


def availability(q):
    """"sur 24h, 7 minutes et 12 secondes de coupure, quel pourcentage de dispo"."""
    f = q.fold
    if not re.search(r"\b(?:dispo\w*|availab\w*|uptime|sla)\b", f) or not re.search(r"%|\b(?:pourcent\w*|percent\w*|combien|what|quel\w*|how)\b", f):
        return None
    t = [x for x in quantities(q.text, q.lang) if x.dim == "time"]
    if len(t) < 2 or not re.search(r"\b(?:coup\w*|down\w*|panne\w*|outage\w*|arret\w*|unavailable|indispo\w*|offline|hors ligne)\b", f):
        return None
    whole = max(t, key=lambda x: x.value)
    down = sum((x.value for x in t if x is not whole), Fraction(0))
    if not 0 < down < whole.value or _left(f, *[(x.start, x.end) for x in t]):
        return None
    p = (1 - down / whole.value) * 100
    pct = f"{float(p):.3f}".rstrip("0").rstrip(".").replace(".", "," if q.fr else ".")
    return _say(q, [q.t(f"**{pct} % de disponibilité** : {duration(down, q.lang)} d'arrêt sur {duration(whole.value, q.lang)}.", f"**{pct}% available**: {duration(down, q.lang)} down out of {duration(whole.value, q.lang)}.")], p, "division")


def port_range(q):
    """"how many ports is 27015-27030": both ends count."""
    f = q.fold
    m = re.search(r"(?<![\d.:/-])(\d{1,5}) ?(?:-|–|to|a|:|through|jusqu'a) ?(\d{1,5})(?![\d.:/-])", f)
    if not m or not re.search(r"\b(?:how many|combien)\b[^.?!]{0,20}\bports?\b", f):
        return None
    a, b = int(m.group(1)), int(m.group(2))
    if not 0 < a < b < 65536 or _left(f, m.span()):
        return None
    n = b - a + 1
    return _say(q, [q.t(f"**{_n(n, q)} ports** : {b} − {a} + 1, les deux bouts comptent.", f"**{_n(n, q)} ports**: {b} − {a} + 1, both ends count."),
                    q.t(f"Dans un pare-feu, la plage s'écrit d'un seul tenant, `{a}:{b}` avec ufw et iptables. Un port ouvert où rien n'écoute ne donne accès à rien.", f"In a firewall, the range is written in one piece, `{a}:{b}` with ufw and iptables. An open port on which nothing listens gives access to nothing.")], n, "subtraction")


def recordings(q):
    """"8 cameras, 4 Mbps each, 24/7, how much space per day"."""
    f = q.fold
    r = [x for x in quantities(q.text, q.lang) if x.dim == "rate"]
    if len(r) != 1 or not re.search(r"\b(?:space|storage|disk|stock\w*|espace|disque|place|gb|go|tb|to)\b", f) or not re.search(r"\b(?:record\w*|enregistr\w*|cameras?|nvr|24/7)\b", f):
        return None
    each = _each(f, r[0])
    n, span = each if each else (1, (0, 0))
    always = re.search(r"\b24 ?/ ?7\b|\b24 ?/ ?24\b|\b24 ?h(?:ours|eures)?\b|\bnon-?stop\b|\ben continu\b", f)
    days = re.search(r"\b(?:for |pendant |sur |during |garder )?(\d{1,3}) (?:days?|jours?)\b", f)
    if not always and not re.search(r"\b(?:per|a|par) (?:day|jour)\b", f) or _left(f, span, (r[0].start, r[0].end), always.span() if always else (0, 0), days.span(1) if days else (0, 0)):
        return None
    d = int(days.group(1)) if days else 1
    size = n * r[0].value * 86400 * d / 8
    unit = ("To" if q.fr else "TB") if size >= 10 ** 12 else ("Go" if q.fr else "GB")
    v = in_unit(size * 8, unit, q.lang)
    rate = in_unit(r[0].value, r[0].unit, q.lang)
    lines = [q.t(f"**{v} {'par jour' if d == 1 else f'pour {d} jours'}** : {n} × {rate} × 86 400 s{f' × {d}' if d > 1 else ''} / 8 bits.", f"**{v} {'a day' if d == 1 else f'for {d} days'}**: {n} × {rate} × 86,400 s{f' × {d}' if d > 1 else ''} / 8 bits."),
             q.t("Un disque se remplit jusqu'au bout avant d'effacer : prends 10 % de plus. Avec un enregistrement au mouvement seulement, il en faut bien moins.", "Recorders fill the disk before they delete: take 10% more. Recording on motion only takes far less.")]
    return _say(q, lines, size, "multiplication")


CLOCK = r"\b([01]?\d|2[0-3])(?:h|:|h ?)([0-5]\d)\b|\b([01]?\d|2[0-3]) ?h\b"


def _clock(m):
    return int(m.group(1)) * 60 + int(m.group(2)) if m.group(1) else int(m.group(3)) * 60


def _hour(minutes, q):
    d, m = divmod(Fraction(minutes), 1440)
    s = round(m * 60)
    text = f"{s // 3600:02d}:{s % 3600 // 60:02d}" + (f":{s % 60:02d}" if s % 60 else "")
    return text + (q.t(" le lendemain", " the next day") if d else "")


def cached_until(q):
    """"TTL 3600, the resolver cached it at 14:12, I changed it at 14:20": 15:12, whatever the hour of the change."""
    f = q.fold
    t = re.search(r"\bttl\b[^.?!\d]{0,12}(\d{1,6})\b(?: ?(?:s|seconds?|secondes?)\b)?", f)
    at = re.search(r"\b(?:cached|cache|mis en cache|stored|fetched|garde|recu)\b[^.?!]{0,45}?\b(?:at|a) (?=\d)", f)
    if not t or not at or not re.search(r"\b(?:when|what time|quand|quelle heure)\b", f):
        return None
    clocks = [m for m in re.finditer(CLOCK, f) if m.group(1)]
    first = next((m for m in clocks if m.start() == at.end()), None)
    if first is None or len(clocks) > 2 or _left(f, t.span(), *[m.span() for m in clocks]):
        return None
    ttl = int(t.group(1))
    end = _clock(first) + Fraction(ttl, 60)
    return _say(q, [q.t(f"**À {_hour(end, q)} au plus tard** : {_hour(_clock(first), q)} + {duration(Fraction(ttl), q.lang)}.", f"**At {_hour(end, q)} at the latest**: {_hour(_clock(first), q)} + {duration(Fraction(ttl), q.lang)}."),
                    q.t("Le temps part du moment où ce résolveur a pris la réponse, pas de celui où tu l'as changée. Le navigateur et la machine ont leur propre cache, un peu en plus.", "The time runs from when that resolver took the answer, not from when you changed it. The browser and the machine have caches of their own, a little on top.")],
                end, "addition", "https://www.rfc-editor.org/rfc/rfc1035#section-3.2.1")


def lease_seconds(q):
    """"un bail dhcp de 86400 secondes, combien d'heures, et quand le client renouvelle si T1 est à 50 %": the two times, from
    the start of the lease."""
    f = q.fold
    m = re.search(r"\b(?:bail|baux|leases?)\b[^.?!\d]{0,20}(\d{3,8}) ?(?:s|sec|secondes?|seconds?)\b|\b(\d{3,8})[ -]?(?:s|sec|secondes?|seconds?)[ -](?:dhcp )?(?:lease|bail)\b", f)
    if not m or not re.search(r"\b(?:renouvel\w*|renew\w*|t1|heures?|hours?|jours?|days?|long|how long|combien)\b", f):
        return None
    x = re.search(r"\bt1\b[^.?!\d]{0,15}(\d{1,2}(?:[.,]\d+)?) ?%", f)
    if _left(re.sub(r"\bt[12]\b", "  ", f), m.span(), *([x.span()] if x else [])):
        return None
    n = int(m.group(1) or m.group(2))
    part = Fraction(x.group(1).replace(",", ".")) / 100 if x else Fraction(1, 2)
    t1, t2 = n * part, n * Fraction(7, 8)
    long = f"{fmt(Fraction(n, 3600), q.lang)} h" if n % 3600 == 0 else duration(Fraction(n), q.lang)
    return _say(q, [q.t(f"**{long}, et une première demande de renouvellement au bout de {duration(t1, q.lang)}** (T1).", f"**{long}, and a first request to renew after {duration(t1, q.lang)}** (T1)."),
                    q.t(f"- {fmt(Fraction(n), q.lang)} s / 3 600 = {fmt(Fraction(n, 3600), q.lang)} h ; T1 = {fmt(part * 100, q.lang)} % du bail.", f"- {fmt(Fraction(n), q.lang)} s / 3,600 = {fmt(Fraction(n, 3600), q.lang)} h; T1 = {fmt(part * 100, q.lang)}% of the lease."),
                    q.t(f"- Sans réponse du serveur, le client demande à tous à partir de {duration(t2, q.lang)} (T2, 87,5 % par défaut).", f"- Without an answer from its server, the client asks them all from {duration(t2, q.lang)} on (T2, 87.5% by default).")],
                n, "division", "https://www.rfc-editor.org/rfc/rfc2131#section-4.4.5")


def lease_times(q):
    """"bail de 8h obtenu à 9h30, quand renouvelle-t-il": T1 at half, T2 at seven eighths."""
    f = q.fold
    if not re.search(r"\b(?:bail|baux|lease)\b", f) or not re.search(r"\b(?:renouvel\w*|renew\w*|rebind\w*|t1|t2|expir\w*)\b", f) or not re.search(r"\b(?:quand|heure|when|what time)\b", f):
        return None
    m = re.search(r"\b(?:bail|lease)\b[^.?!\d]{0,20}(\d{1,3})[ -]?(h|hours?|heures?|min\w*|days?|jours?)\b", f) or re.search(r"\b(\d{1,3})[ -]?(h|hours?|heures?|min\w*|days?|jours?)[ -](?:dhcp )?(?:lease|bail)\b", f)
    at = re.search(r"\b(?:a|at) (?:" + CLOCK + ")", f)
    if not m or not at:
        return None
    c = re.search(CLOCK, at.group(0))
    rest = re.sub(r"\bt[12]\b", " ", f)
    if _left(rest, m.span(1)) and len(re.findall(CLOCK, f)) > 2:
        return None
    k = m.group(2)
    length = int(m.group(1)) * (1440 if k[0] in "dj" else 1 if k.startswith("min") else 60)
    start = _clock(c)
    t1, t2, end = start + Fraction(length, 2), start + Fraction(length * 7, 8), start + length
    return _say(q, [q.t(f"**Renouvellement à {_hour(t1, q)} (T1), rebind à {_hour(t2, q)} (T2)**, fin du bail à {_hour(end, q)}.", f"**Renewal at {_hour(t1, q)} (T1), rebinding at {_hour(t2, q)} (T2)**, the lease ends at {_hour(end, q)}."),
                    q.t("Sans valeur donnée par le serveur : T1 = la moitié du bail, demandée au même serveur ; T2 = les 7/8, demandée à tous. Le client décale un peu ces heures au hasard, pour que tous ne demandent pas ensemble.",
                        "Without values from the server: T1 = half the lease, asked of the same server; T2 = 7/8 of it, asked of all. The client shifts these hours a little at random, so that they do not all ask at once.")],
                t1, "multiplication", "https://www.rfc-editor.org/rfc/rfc2131#section-4.4.5")


def tunnel_mtu(q):
    """"physical mtu 1500, the tunnel adds 80 bytes, what inner mtu": 1420."""
    f = q.fold
    m = re.search(r"\bmtu\b[^.?!\d]{0,25}(\d{3,5})\b|\b(\d{3,5})[ -](?:byte )?mtu\b", f)
    o = re.search(r"\b(?:adds?|ajoute|overhead|surcharge|en-tetes?|headers?|encapsulation|takes?|prend|coute|costs?)\b[^.?!\d]{0,30}(\d{1,3})\b ?(?:bytes?|octets?|o)?\b|\b(\d{1,3}) (?:bytes?|octets?) (?:of )?(?:overhead|en plus|d'en-tetes?|de surcharge)\b", f)
    if not m or not o or not re.search(r"\b(?:tunnel|vpn|inner|interieur\w*|wireguard|gre|ipsec|vxlan|encapsul\w*)\b", f) or re.search(r"\bmss\b", f) or not re.search(r"\b(?:what|which|how|quel\w*|combien|max\w*|set|mettre|fits?)\b", f):
        return None
    outer, extra = int(m.group(1) or m.group(2)), int(o.group(1) or o.group(2))
    if not 576 <= outer <= 9216 or not 0 < extra < 300 or _left(f, m.span(), o.span()):
        return None
    inner = outer - extra
    return _say(q, [q.t(f"**{inner} octets** : {outer} − {extra}.", f"**{inner} bytes**: {outer} − {extra}."),
                    q.t(f"Mets cette MTU sur l'interface du tunnel, aux deux bouts. La MSS de TCP à l'intérieur est alors de {inner - 40} en IPv4, {inner - 60} en IPv6. Si un lien du chemin a une MTU plus petite que {outer} (PPPoE : 1492), pars d'elle.",
                        f"Set this MTU on the tunnel's interface, at both ends. The TCP MSS inside is then {inner - 40} for IPv4, {inner - 60} for IPv6. If a link on the way has an MTU below {outer} (PPPoE: 1492), start from that one.")], inner, "subtraction")


ROUTE = re.compile(rf"(?<![\d.])({ONE}/\d{{1,2}}|default|0\.0\.0\.0/0)\s+(?:goes )?(?:via|dev|vers|to|through|par|->)\s+({ONE}|[a-z]+\d[\w.]*)(?:[^.?!\d]{{0,12}}\b(?:metric|metrique)\s+(\d+))?")


def route_chosen(q):
    """"10.0.0.0/8 via .1 metric 10 and 10.20.0.0/16 via .2 metric 100, why does 10.20.3.4 go to .2": the longest prefix, before any metric."""
    f = q.fold
    rows = [(ipaddress.ip_network("0.0.0.0/0" if m.group(1) == "default" else m.group(1), strict=False), m.group(2), int(m.group(3)) if m.group(3) else None) for m in ROUTE.finditer(f)]
    if not 2 <= len(rows) <= 6:
        return None
    rest = ROUTE.sub(" ", f)
    to = [ipaddress.ip_address(x) for x in re.findall(rf"(?<![\d./])({ONE})(?![\d./])", rest)]
    to = [x for x in dict.fromkeys(to) if str(x) not in {r[1] for r in rows}]
    if len(to) != 1:
        return None
    x = to[0]
    fits = [r for r in rows if x in r[0]]
    if not fits:
        return None
    best = max(fits, key=lambda r: (r[0].prefixlen, -(r[2] or 0)))
    ties = [r for r in fits if r[0].prefixlen == best[0].prefixlen]
    if len(ties) > 1 and len({r[2] for r in ties}) < len(ties):
        return None
    lines = [q.t(f"**{x} part par {best[0]}, vers {best[1]}.**", f"**{x} takes {best[0]}, to {best[1]}.**")]
    others = [r for r in fits if r is not best]
    if others and len(ties) == 1:
        lines.append(q.t(f"{' et '.join(str(r[0]) for r in others)} la contient aussi, mais la route la plus précise gagne toujours : /{best[0].prefixlen} est plus long que /{max(r[0].prefixlen for r in others)}. La métrique ne départage que deux routes vers **la même** plage.",
                         f"{' and '.join(str(r[0]) for r in others)} hold{'s' if len(others) == 1 else ''} it too, but the most precise route always wins: /{best[0].prefixlen} is longer than /{max(r[0].prefixlen for r in others)}. The metric only settles between two routes to **the same** range."))
    elif others:
        lines.append(q.t(f"À plage égale, c'est la métrique la plus basse qui gagne : {best[2]}.", f"For the same range, the lowest metric wins: {best[2]}."))
    lines.append(q.t(f"Pour vérifier sur la machine : `ip route get {x}`.", f"To check on the machine: `ip route get {x}`."))
    return _say(q, lines, best[1], "ipaddress", "https://www.rfc-editor.org/rfc/rfc1812#section-5.2.4.3", checked="recomputed on the addresses")


def _bare_prefix(f):
    m = re.findall(r"(?<![\w./:])/ ?(\d{1,2})(?![\d./]|\w)", f)
    return int(m[0]) if len(m) == 1 and int(m[0]) <= 32 else None


def devices_beside_the_router(q):
    """"how many devices on a /23, one address for the router": 510 − 1."""
    f = q.fold
    p = _bare_prefix(f)
    if p is None or not 1 <= p <= 30 or re.search(ONE, f) or not re.search(r"\b(?:how many|combien)\b[^.?!]{0,30}\b(?:devices?|machines?|computers?|pcs?|appareils?|postes?|ordinateurs?|hosts?|hotes?)\b", f):
        return None
    if not re.search(r"\b(?:one|1|un|une|the|la|le)\b[^.?!]{0,20}\b(?:router|routeur|gateway|passerelle|box)\b", f) or [x for x in _left(f) if x not in (str(p), "1")]:
        return None
    n = 2 ** (32 - p) - 3
    return _say(q, [q.t(f"**{_n(n, q)} appareils** : 2^{32 - p} = {_n(2 ** (32 - p), q)} adresses, moins celle du réseau, celle de diffusion et celle du routeur.", f"**{_n(n, q)} devices**: 2^{32 - p} = {_n(2 ** (32 - p), q)} addresses, less the network's, the broadcast and the router's.")], n, "power of two")


def mask_decides(q):
    """"Is 192.168.5.0 always an invalid address for a machine or does the mask matter": for which prefixes it is one."""
    f = q.fold
    ips = re.findall(rf"(?<![\d./])({ONE})(?![\d./])", f)
    if len(ips) != 1 or ips[0].startswith("255.") or _bare_prefix(f) is not None or re.search(r"\d/\d", f) or not re.search(r"\b(?:mask|masque|prefix\w*|always|toujours|depend\w*)\b", f) or not re.search(r"\b(?:valid\w*|invalid\w*|usable|utilisable|assign\w*|give|donner|machine|host|hote|device|appareil|interdit\w*|reserv\w*)\b", f):
        return None
    x = ipaddress.ip_address(ips[0])
    v = int(x)
    low = v & 1
    k = 0
    while k < 32 and (v >> k) & 1 == low:
        k += 1
    if not 2 <= k <= 24:
        return None
    p = 32 - k
    wide = ipaddress.ip_network(f"{x}/{p - 1}", strict=False)
    what = q.t("celle du réseau" if low == 0 else "celle de diffusion", "the network's own" if low == 0 else "the broadcast")
    return _say(q, [q.t(f"**C'est le masque qui décide.** Du /{p} au /30, {x} est {what}, et aucune machine ne peut la prendre ; c'est le cas du /24 habituel." if p <= 24 else f"**C'est le masque qui décide.** Du /{p} au /30, {x} est {what} ; avec le /24 habituel, elle convient à une machine.",
                        f"**The mask decides.** From /{p} to /30, {x} is {what}, and no machine can have it; that is the case of the usual /24." if p <= 24 else f"**The mask decides.** From /{p} to /30, {x} is {what}; with the usual /24, it suits a machine."),
                    q.t(f"Avec un /{p - 1} ou plus court, elle tombe au milieu et convient : dans {wide}, les machines vont de {wide[1]} à {wide[-2]}. De vieux appareils la refusent quand même.", f"With a /{p - 1} or shorter, it falls in the middle and is fine: in {wide}, machines go from {wide[1]} to {wide[-2]}. Some old devices refuse it all the same.") if p <= 24 else ""],
                p, "ipaddress", "https://www.rfc-editor.org/rfc/rfc1812#section-4.2.2.11", checked="recomputed on the bits")


def two_ends(q):
    """"10.0.0.62/26 and 10.0.0.65/26 on one switch, no ping": two networks. "10.0.0.3/30 on one end": its broadcast address."""
    f = q.fold
    got = re.findall(rf"(?<![\d./])({ONE})/(\d{{1,2}})(?![\d./])", f)
    if len(got) != 2 or got[0] == got[1] or len({p for _, p in got}) != 1 or not 1 <= int(got[0][1]) <= 30:
        return None
    if not re.search(r"\bping\w*\b|\b(?:bad mask|invalid|not valid|pas valide|refus\w*|communi\w*|reach|joindre|parle\w*|talk|see each other|se voi\w*)\b", f) or re.search(r"\b(?:vlan|vpn|tunnel|firewall|pare-?feu|route|routes)\b", f) or re.search(rf"(?<![\d./]){ONE}(?![\d./])", f):
        return None
    ends = [ipaddress.ip_interface(f"{ip}/{p}") for ip, p in got]
    for e in ends:
        n = e.network
        if e.ip in (n[0], n[-1]):
            free = f"{n[1]}{q.t(' et ', ' and ') if n.prefixlen == 30 else q.t(' à ', ' to ')}{n[-2]}"
            return _say(q, [q.t(f"**{e.ip} ne peut pas aller à une machine : c'est l'adresse {'du réseau' if e.ip == n[0] else 'de diffusion'} de {n}.**", f"**{e.ip} cannot go to a machine: it is the {'network' if e.ip == n[0] else 'broadcast'} address of {n}.**"),
                            q.t(f"Les adresses à donner dans ce réseau : {free}. Le masque, lui, est bon.", f"The addresses to give in this network: {free}. The mask itself is right.")], str(n), "ipaddress", checked="recomputed on the bits")
    a, b = ends
    if a.network == b.network:
        return None  # the addresses are fine: the fault is elsewhere
    k = a.network
    while b.ip not in k:
        k = k.supernet()
    lines = [q.t(f"**Elles ne sont pas dans le même réseau** : {a.ip} est dans {a.network} ({a.network[1]} à {a.network[-2]}), {b.ip} dans {b.network} ({b.network[1]} à {b.network[-2]}).",
                 f"**They are not in the same network**: {a.ip} is in {a.network} ({a.network[1]} to {a.network[-2]}), {b.ip} in {b.network} ({b.network[1]} to {b.network[-2]})."),
             q.t(f"Être sur le même switch ne suffit pas : chacune cherche l'autre par un routeur. Sans routeur, change l'une des deux pour une adresse libre du réseau de l'autre" + (f", ou mets un /{k.prefixlen} partout." if k.prefixlen >= 8 else "."),
                 f"Sharing a switch is not enough: each one looks for the other through a router. Without a router, change one of them to a free address of the other's network" + (f", or use a /{k.prefixlen} everywhere." if k.prefixlen >= 8 else "."))]
    return _say(q, lines, False, "ipaddress", checked="recomputed on the bits")


def overlap(q):
    """"Docker made 172.18.0.0/16, how much of my 172.18.32.0/20 overlaps": all of it, 4,096 addresses."""
    f = q.fold
    got = list(dict.fromkeys(re.findall(rf"(?<![\d./])({ONE}/\d{{1,2}})(?![\d./])", f)))
    if len(got) != 2 or not re.search(r"\b(?:overlap\w*|chevauch\w*|recouvr\w*|en commun|in common)\b", f) or re.search(r"\b(?:vpn|allowed ?-?ips?|wireguard|tunnel|why|pourquoi)\b", f):
        return None
    a, b = (ipaddress.ip_network(x, strict=False) for x in got)
    if not a.overlaps(b):
        return _say(q, [q.t(f"**Non, rien en commun** : {a} va de {a[0]} à {a[-1]}, {b} de {b[0]} à {b[-1]}.", f"**No, nothing in common**: {a} runs from {a[0]} to {a[-1]}, {b} from {b[0]} to {b[-1]}.")], 0, "ipaddress", checked="recomputed on the bits")
    small, big = (a, b) if a.prefixlen >= b.prefixlen else (b, a)
    n = small.num_addresses
    lines = [q.t(f"**Oui, {small} tout entier** est dans {big} : {_n(n, q)} adresses, de {small[0]} à {small[-1]}." if small != big else f"**Oui, tout** : c'est la même plage, {small}, {_n(n, q)} adresses.",
                 f"**Yes, all of {small}** lies inside {big}: {_n(n, q)} addresses, from {small[0]} to {small[-1]}." if small != big else f"**Yes, all of it**: it is the same range, {small}, {_n(n, q)} addresses.")]
    if re.search(r"\bdocker\b", f):
        lines.append(q.t("Donne une autre plage à Docker, dans `/etc/docker/daemon.json` (`default-address-pools`), ou pour ce seul réseau, dans le fichier Compose (`networks: … ipam: … subnet:`).",
                         "Give Docker another range, in `/etc/docker/daemon.json` (`default-address-pools`), or for this network alone, in the Compose file (`networks: … ipam: … subnet:`)."))
    return _say(q, lines, n, "ipaddress", "https://docs.docker.com/engine/network/#subnet-allocation" if "docker" in f else "", checked="recomputed on the bits")


READERS = (devices_beside_the_router, mask_decides, two_ends, overlap, ticks, recordings, together, packets, share_of_link, ping_loss, availability, port_range, cached_until, lease_seconds, lease_times, tunnel_mtu, route_chosen)
