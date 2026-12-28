"""A range without some others: "0.0.0.0/0 except 192.168.1.0/24", "AllowedIPs for everything but my LAN 10.0.0.0/8",
"retire 10.1.0.0/16 de 10.0.0.0/8". The blocks that remain, as few as possible, computed twice."""
import ipaddress
import re

from vint.family import fold
from vint.solve.base import Solution, Statement

QUICK = "https://man7.org/linux/man-pages/man8/wg-quick.8.html"
SCRIPT = "https://github.com/WireGuard/wireguard-tools/blob/master/src/wg-quick/linux.bash"
AFTER = r"\b(?:except(?:ing|ed)?(?: for)?(?! that\b)|excluding|but(?: not)?|without|minus|leaving out|apart from|other than|sauf(?! qu)|hors|sans|moins|excepte|hormis|a part|en excluant)\b"
TAKE = r"\b(?:exclud(?:e|es|ing)|remov(?:e|es|ing)|subtract(?:s|ing)?|tak(?:e|ing)(?: out)?|leav(?:e|ing) out|carv(?:e|ing) out|exclu(?:s|re|ant)|retir(?:e|er|ant)|enlev(?:e|er|ant)|soustra(?:is|ire|yant))\b"
FROM = r"\b(?:from|out of|of|de|du|des|a)\b"
TUNNEL = r"\ballowed ?-?ips?\b|\bwire ?guard\b|\bwg\d?\b|\bwg-quick\b|\b(?:split )?tunnel\w*\b|\bvpn\b"
WHOLE = r"\b(?:everything|all|any(?:thing)?|the (?:whole |entire )?internet|tou(?:t|s|te|tes)|l'internet|internet)\b"
PRIVATE = r"\b(?:rfc ?-?1918|(?:the |all )?private (?:ranges?|networks?|addresses|ips?|subnets?)|(?:reseaux|plages|adresses|ips?) privee?s?)\b"
LOCAL = r"\b(?:lan|(?:local|home) (?:network|subnet|devices?|addresses|traffic)|reseau (?:local|domestique)|trafic local)\b"
# a firewall, a scan, a count of machines or a failure: "allow everything except 10.0.0.5" is a rule, "/24 without the gateway" a number of hosts
OTHER = (r"\b(?:allow|den(?:y|ies)|block\w*|drop\w*|reject\w*|accept\w*|open|close|permit\w*|ufw|nft\w*|iptables|firewall\w*|rules?|ports?|autoris\w*|bloqu\w*|interdi\w*|refus\w*|ouvr\w*|ferme\w*|pare-?feu|regles?|scan\w*|nmap|tcpcat|"
         r"hosts?|usable|hotes?|utilisables?|machines?|gateway|passerelle|dhcp|split .{0,20}into|decoup\w*|bgp|ospf|acl|"
         r"works?|working|fails?|failing|does(?:n'?t| not)|can(?:'?t|not)|reach\w*|ping\w*|marche\w*|fonctionne\w*|n'arrive\w*|peux pas|passe pas|(?:is|are) (?:up|down))\b")
ADDRESS = re.compile(r"(?<![\w.:/])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{2,39}(?:/\d{1,3})?)(?![\w/]|\.\d|:\w)", re.I)
RFC1918 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
MOST = 64  # ranges taken out


def _nets(text):
    """The networks written in a text, in order; a name for the private ranges stands for the three of them. None when one is no address."""
    out = [(m.start(), m.group(1)) for m in ADDRESS.finditer(text)]
    p = re.search(PRIVATE, text)
    if p:
        out += [(p.start(), n) for n in RFC1918]
    try:
        return [ipaddress.ip_network(n, strict=False) for _, n in sorted(out, key=lambda x: x[0])]
    except ValueError:
        return None


def read(question):
    """(bases, taken out, tunnel?, local only?) of a question that takes ranges out of others, or None."""
    f = fold(question.strip()).replace("’", "'")
    if not f or len(f) > 1200:
        return None
    tunnel = re.search(TUNNEL, f)
    if re.search(OTHER, re.sub(TUNNEL, " ", f)):
        return None
    m, take = re.search(AFTER, f), re.search(TAKE, f)
    before = after = None
    if take and (not m or take.start() <= m.start()):  # "exclude X from Y"; without the Y, the whole
        rest = f[take.end():]
        cut = [x for x in re.finditer(FROM, rest) if _nets(rest[:x.start()])]
        after, before = (rest[:cut[0].start()], rest[cut[0].end():]) if cut else (rest, f[:take.start()])
    elif m:
        before, after = f[:m.start()], f[m.end():]
        if tunnel and not _nets(after) and _nets(before) and not re.search(LOCAL, after):
            return None
    if before is None:
        return None
    bases, out = _nets(before), _nets(after)
    if bases is None or out is None or len(out) > MOST:
        return None
    if not out:
        return ([], [], True, True) if tunnel and not bases and re.search(LOCAL, after) and (take or re.search(WHOLE, before)) else None
    if not bases:
        if not tunnel or not (re.search(WHOLE, before) or re.search(r"allowed ?-?ips?", f) or take):
            return None
        v = {n.version for n in out}
        bases = [ipaddress.ip_network("0.0.0.0/0")] + ([ipaddress.ip_network("::/0")] if 6 in v else [])
    return bases, out, bool(tunnel), False


def without(bases, out):
    """The blocks of `bases` that `out` leaves, taken away one at a time."""
    left = list(ipaddress.collapse_addresses([b for b in bases if b.version == 4])) + list(ipaddress.collapse_addresses([b for b in bases if b.version == 6]))
    for o in out:
        kept = []
        for n in left:
            if n.version != o.version or not n.overlaps(o):
                kept.append(n)
            elif n.subnet_of(o):
                continue
            else:
                kept += n.address_exclude(o)
        left = kept
    return [n for v in (4, 6) for n in ipaddress.collapse_addresses([n for n in left if n.version == v])]


def by_bounds(bases, out):
    """The same, another way: from the first and last address of each range, the gaps between those taken out."""
    result = []
    for v in (4, 6):
        make = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        holes = sorted((int(o[0]), int(o[-1])) for o in out if o.version == v)
        for b in ipaddress.collapse_addresses([b for b in bases if b.version == v]):
            at, end = int(b[0]), int(b[-1])
            for first, last in holes:
                if last < at or first > end:
                    continue
                if first > at:
                    result += ipaddress.summarize_address_range(make(at), make(first - 1))
                at = max(at, last + 1)
            if at <= end:
                result += ipaddress.summarize_address_range(make(at), make(end))
    return result


def _list(xs, word):
    xs = [str(x) for x in xs]
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + f" {word} {xs[-1]}"


def answer(question, lang):
    found = read(question)
    if found is None:
        return None
    bases, out, tunnel, local = found
    fr = lang == "fr"
    keeps = ("Sous Linux, `wg-quick` avec `AllowedIPs = 0.0.0.0/0` laisse déjà hors du tunnel les réseaux auxquels ta machine est directement reliée : si c'est tout ce que tu veux, garde `0.0.0.0/0`." if fr else
             "On Linux, `wg-quick` with `AllowedIPs = 0.0.0.0/0` already leaves the networks your machine is directly on out of the tunnel: if that is all you want, keep `0.0.0.0/0`.")
    if local:
        r = Solution("ranges", [Statement(("**Donne-moi la plage de ton réseau local**, par exemple `192.168.1.0/24` : je calcule la liste `AllowedIPs` qui prend tout le reste." if fr else
                                           "**Give me the range of your local network**, for example `192.168.1.0/24`: I compute the `AllowedIPs` list that takes everything else."), "UNKNOWN"),
                                Statement(f"- {keeps} ([wg-quick]({SCRIPT}))", "RETRIEVED_FACT", SCRIPT)],
                     missing=["the range of the local network"], method="ranges")
        return _done(r, lang)
    left = without(bases, out)
    if left != by_bounds(bases, out):
        return None  # two methods that disagree: no answer rather than a wrong one
    apart = [o for o in out if not any(o.version == b.version and o.overlaps(b) for b in bases)]
    taken = [o for o in dict.fromkeys(out) if o not in apart]
    s = []
    if not taken:
        s.append(Statement((f"**Rien à retirer** : {_list(apart, 'et')} n'est pas dans {_list(bases, 'et')}." if fr else f"**Nothing to take out**: {_list(apart, 'and')} is not in {_list(bases, 'and')}."), "CALCULATED"))
    elif not left:
        s.append(Statement((f"**Il ne reste rien** : {_list(taken, 'et')} couvre tout {_list(bases, 'et')}." if fr else f"**Nothing is left**: {_list(taken, 'and')} covers the whole of {_list(bases, 'and')}."), "CALCULATED"))
    else:
        what = f"{_list(bases, 'et')} sans {_list(taken, 'et')}" if fr else f"{_list(bases, 'and')} without {_list(taken, 'and')}"
        n, total = len(left), sum(x.num_addresses for x in left)
        blocks = (f"{n} bloc{'s' if n > 1 else ''}" if fr else f"{n} block{'s' if n > 1 else ''}")
        if tunnel:
            s.append(Statement(f"**{what}** ({blocks}){' :' if fr else ':'}\n```ini\nAllowedIPs = {', '.join(map(str, left))}\n```", "CALCULATED"))
            v4 = any(b.prefixlen == 0 and b.version == 4 for b in bases)
            if v4 and not any(o.prefixlen == 32 and not o.is_private or o.prefixlen == 32 and any(o.subnet_of(ipaddress.ip_network(d)) for d in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")) for o in taken if o.version == 4):
                s.append(Statement(("- **Retire aussi l'adresse publique du serveur** (son `Endpoint`) sous Linux : `wg-quick` ne garde les paquets du tunnel hors du tunnel que si la liste contient `0.0.0.0/0`. Donne-la-moi et je la retire." if fr else
                                    "- **Take out the server's public address too** (its `Endpoint`) on Linux: `wg-quick` only keeps the tunnel's own packets out of the tunnel when the list holds `0.0.0.0/0`. Give it to me and I take it out."), "RETRIEVED_FACT", SCRIPT))
            if v4 and any(o.is_private for o in taken):
                s.append(Statement("- " + keeps, "RETRIEVED_FACT", SCRIPT))
            if v4 and not any(b.version == 6 for b in bases):
                s.append(Statement(("- L'IPv6 n'est pas dans cette liste et garde sa route habituelle : ajoute `::/0` pour le faire passer aussi." if fr else
                                    "- IPv6 is not in this list and keeps its usual route: add `::/0` to send it through as well."), "INFERRED"))
            s.append(Statement(f"Source{' ' if fr else ''}: {QUICK}", "RETRIEVED_FACT", QUICK))
        else:
            count = f"{total:,}".replace(",", " " if fr else ",")
            s.append(Statement(f"**{what}**{' :' if fr else ':'} {blocks}, {count} {'adresses' if fr else 'addresses'}\n" + "\n".join(f"- {x}" for x in left), "CALCULATED"))
        if apart:
            s.append(Statement((f"- {_list(apart, 'et')} n'y était pas : rien à retirer pour cela." if fr else f"- {_list(apart, 'and')} was not in it: nothing to take out for that."), "CALCULATED"))
    r = Solution("ranges", s, value=", ".join(map(str, left)), data={"from": [str(b) for b in bases], "without": [str(o) for o in out]}, method="ranges",
                 checked=("recalculé à partir de la première et de la dernière adresse de chaque plage" if fr else "computed again from the first and last address of each range"))
    return _done(r, lang)


def _done(r, lang):
    r.lang, r.reader, r.knowledge, r.ignored = lang, "ranges", "", []
    return r
