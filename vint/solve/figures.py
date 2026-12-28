"""Small sums people ask on a first visit, each one exact: what "/24" means, whether two addresses share a network, equal
subnets, how many networks of 25 hosts a /24 holds, one block for two networks, a DHCP range (is there room, may I take
this address), the MTU a ping finds, the MSS, UDP datagrams, a signal-to-noise ratio, a PoE budget, the least a fibre can
take, the name of a reverse DNS zone, the numbers of a TCP handshake.

Each reader takes the question only when it holds every value the sum needs, and returns None otherwise."""
import ipaddress
import math
import re
from fractions import Fraction

from vint.solve.base import Q, Solution, Statement
from vint.solve.netcalc import CIDR, is_mask, usable
from vint.solve.num import duration, fmt, in_unit, quantities

ASKED = (r"\?|\b(?:what|whats|which|how|is|are|can|could|do|does|did|will|should|why|give|list|need|want|tell|explain|quel\w*|combien|comment|est-ce|c'est|ca|peut|peux|puis-je|peuvent|donne\w*|quoi|"
         r"liste\w*|faut|veut|dois|pourquoi|passe|calcul\w*)\b")


def _say(q, lines, value=None, method="arithmetic", source="", checked="computed twice, two ways"):
    said = [Statement(x) for x in lines if x]
    if source:
        said.append(Statement(("Source : " if q.fr else "Source: ") + source, "RETRIEVED_FACT", source))
    r = Solution("figures", said, value=value, method=method, checked=checked, lang=q.lang)
    r.reader, r.knowledge, r.data = "figures", "", {}
    return r


def _n(x, q):
    return fmt(Fraction(x), q.lang)


def _hosts(net, q):
    """"192.168.5.1 to 192.168.5.62" of a network."""
    a, b = (net[1], net[-2]) if net.prefixlen < 31 else (net[0], net[-1])
    return str(a) if a == b else q.t(f"{a} à {b}", f"{a} to {b}")


def _given(q):
    """([(address, prefix or None)] without the masks, the prefix said on its own or as a mask, or None)."""
    ips = [(m.group(1), int(m.group(2)) if m.group(2) else None) for m in CIDR.finditer(q.text)]
    if any(int(x) > 255 for ip, _ in ips for x in ip.split(".")) or any(p is not None and p > 32 for _, p in ips):
        return None
    masks = [is_mask(ip) for ip, p in ips if p is None and ip.startswith("255.") and is_mask(ip) is not None]
    hosts = [(ip, p) for ip, p in ips if not (p is None and ip.startswith("255."))]
    bare = [int(x) for x in re.findall(r"(?<![\w./:])/\s?(\d{1,2})(?![\d./]|\w)", CIDR.sub(" ", q.text))]
    alone = list(dict.fromkeys(masks + bare))
    return hosts, alone


def prefix_meaning(q):
    """"what does the /24 mean after an ip address"."""
    f = q.fold
    n = r"(?:slash |/ ?)\d{1,2}\b"
    if not re.search(rf"\b(?:what(?:'?s| is| are| does)?|c'est quoi|a quoi sert|que (?:signifie|veut dire)|explain|explique\w*(?:[- ]moi)?|meaning of|comprends? pas)(?: (?:the|a|an|that|this|exactly|le|la|un|une|ce|du|de)){{0,3}} {n}", f) \
            and not re.search(rf"{n}[^.?!]{{0,40}}\b(?:means?|stands? for|veut dire|signifie|c'est quoi|sert a quoi)\b", f):
        return None
    g = _given(q)
    if not g or len(g[0]) > 1 or len(g[1]) + len([1 for _, p in g[0] if p is not None]) != 1 or re.search(r"\b(?:255|mask|masque|route|allowed ?ips|::)", f) or len(f.split()) > 16:
        return None
    if re.search(r"\b(?:how many|combien|split|equal|egaux|zone|reverse|out of|broadcast|first|last|premiere?|derniere?|gateway|passerelle|hosts?|hotes?|usable|utilisables?|port|ports|open|ouvert|aws|security)\b", f):
        return None
    p = g[1][0] if g[1] else g[0][0][1]
    if re.search(r"\b(?:ipv6|2001|fe80)\b|::", q.fold):
        return None
    ip = g[0][0][0] if g[0] else "192.168.1.20"
    net = ipaddress.ip_network(f"{ip}/{p}", strict=False)
    lines = [q.t(f"**/{p} dit combien de bits, au début de l'adresse, désignent le réseau** : {p} sur 32. Le reste ({32 - p} bits) désigne la machine dans ce réseau.",
                 f"**/{p} says how many bits, at the start of the address, name the network**: {p} of 32. The rest ({32 - p} bits) names the machine in it."),
             q.t(f"- Écrit comme un masque, c'est `{net.netmask}`.", f"- Written as a mask, it is `{net.netmask}`."),
             (q.t(f"- Exemple : `{ip}/{p}` est dans le réseau `{net}`, de {net[0]} à {net[-1]}. {_n(net.num_addresses, q)} adresses, dont {_n(usable(p), q)} pour des machines ({_hosts(net, q)}).",
                  f"- Example: `{ip}/{p}` is in the network `{net}`, from {net[0]} to {net[-1]}. {_n(net.num_addresses, q)} addresses, {_n(usable(p), q)} of them for machines ({_hosts(net, q)}).") if p < 32 else
              q.t("- /32, c'est donc une seule adresse.", "- So a /32 is one single address.")),
             q.t("- Un nombre plus grand fait un réseau plus petit : un /25 est la moitié d'un /24.", "- A bigger number makes a smaller network: a /25 is half of a /24."),
             q.t("Deux machines du même réseau se parlent directement ; vers un autre, elles passent par le routeur.", "Two machines of the same network talk directly; to another one, they go through the router.")]
    return _say(q, lines, p, "ipaddress", "https://www.rfc-editor.org/rfc/rfc4632#section-3.1")


TOGETHER = (r"\b(?:meme (?:sous-)?reseaux?|same (?:sub)?net(?:work)?s?|meme segment|communi\w*|se (?:voir|voient|parler|parlent|joindre|joignent|pinguer|ping\w*)|voisin\w*|talk(?: to each other)?|see each other|reach each other|"
            r"ping each other|each other|directly|on the same (?:lan|network|subnet))\b")


def same_network(q):
    """Two addresses and one mask, wherever it is said: "avec un masque /23, 192.168.1.250 et 192.168.2.10 sont dans le même réseau ?"."""
    g = _given(q)
    if not g or len(g[0]) != 2 or len(g[1]) != 1 or any(p is not None for _, p in g[0]) or not re.search(TOGETHER, q.fold) or not re.search(ASKED, q.fold):
        return None
    if re.search(r"\b(?:gateway|passerelle|router|routeur|vlan|vpn|dns|port|ports|ssh|firewall|pare-?feu|internet|box|switch)\b", q.fold):
        return None  # an outage or a design: more than the sum
    p, (a, b) = g[1][0], (ipaddress.ip_address(ip) for ip, _ in g[0])
    m = ipaddress.ip_network(f"0.0.0.0/{p}").netmask
    na, nb = (ipaddress.ip_network(f"{x}/{p}", strict=False) for x in (a, b))
    same = na == nb
    assert same == (int(a) & int(m) == int(b) & int(m))
    if a == b:
        return None
    lines = [q.t(f"**{'Oui' if same else 'Non'}, avec un /{p} ({m}), {a} et {b} {'sont' if same else 'ne sont pas'} dans le même réseau.**", f"**{'Yes' if same else 'No'}: with a /{p} ({m}), {a} and {b} are {'' if same else 'not '}in the same network.**"),
             f"- {a} : {na}, {na[0]} – {na[-1]}" if q.fr else f"- {a}: {na}, {na[0]} – {na[-1]}",
             f"- {b} : {nb}, {nb[0]} – {nb[-1]}" if q.fr else f"- {b}: {nb}, {nb[0]} – {nb[-1]}"]
    ends = [x for x, n in ((a, na), (b, nb)) if p < 31 and x in (n[0], n[-1])]
    if same:
        lines.append(q.t("Branchées sur le même réseau physique, elles se parlent directement, sans routeur.", "On the same physical network, they talk directly, without a router."))
    else:
        k = na
        while not b in k:  # noqa: E713  read as it is said
            k = k.supernet()
        lines.append(q.t("Elles ne peuvent communiquer que par un routeur qui a une adresse dans chacun des deux réseaux.", "They can only communicate through a router that has an address in each of the two networks."))
        lines.append(q.t(f"Pour les mettre ensemble sans routeur, il faudrait le même réseau pour toutes les machines : change l'une des adresses, ou prends un masque /{k.prefixlen} ({k.netmask}) partout.",
                         f"To put them together without a router, every machine needs the same network: change one of the addresses, or use a /{k.prefixlen} mask ({k.netmask}) everywhere.") if k.prefixlen >= 16 else "")
    if ends:
        lines.append(q.t(f"Attention : {ends[0]} est une adresse réservée de son réseau (celle du réseau ou celle de diffusion), aucune machine ne peut la porter.", f"Careful: {ends[0]} is a reserved address of its network (the network's own, or the broadcast), no machine can have it."))
    return _say(q, lines, same, "ipaddress", checked="recomputed on the bits")


def equal_subnets(q):
    """"i need 4 equal subnets out of 192.168.5.0/24, what are the ranges"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 1 or g[0][0][1] is None or g[1]:
        return None
    m = re.search(r"\b(\d{1,4}) (?:(?:equal[- ]sized?|equal|even|same[- ]sized?|equally sized|identical|different|separate) )?(?:subnets?|networks?|sub-?networks?|sous-reseaux|reseaux|parts|parties|blocks?|blocs?)\b(?: (?:egaux|de meme taille|identiques))?", f)
    if not m or not re.search(r"\b(?:equal|even|same[- ]size|egaux|meme taille|identiques|identical|out of|split|divid\w*|cut|decoup\w*|coup\w*|divis\w*|partag\w*|from|dans|into)\b", f):
        return None
    if not re.search(r"\b(?:ranges?|plages?|list\w*|usable|utilisables?|what are|quel\w* sont|addresses|adresses|hosts?|hotes?)\b", f) or re.search(r"\b(?:at least|au moins|each (?:with|need)|chacun)\b|\b\d+ (?:hosts?|hotes?|machines?|pcs?)\b|\bvlsm\b", f):
        return None  # without the ranges, vint/solve/netcalc.py says the same shorter
    n, base = int(m.group(1)), ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if not 2 <= n <= 64:
        return None
    b = math.ceil(math.log2(n))
    p = base.prefixlen + b
    if p > 30:
        return None
    nets = list(base.subnets(new_prefix=p))
    assert sum(x.num_addresses for x in nets) == base.num_addresses and len(nets) == 2 ** b
    lines = [q.t(f"**Des /{p}** (masque {nets[0].netmask}) : {b} bits de plus, car 2^{b} = {2 ** b}{'' if 2 ** b == n else f' ≥ {n}'}. Chacun a {_n(usable(p), q)} adresses pour des machines.",
                 f"**/{p} each** (mask {nets[0].netmask}): {b} more bits, since 2^{b} = {2 ** b}{'' if 2 ** b == n else f' ≥ {n}'}. Each has {_n(usable(p), q)} addresses for machines."),
             q.t("| Réseau | Machines | Broadcast |", "| Network | Machines | Broadcast |") + "\n|---|---|---|\n" + "\n".join(f"| {x} | {x[1]} – {x[-2]} | {x[-1]} |" for x in nets[:n]),
             "" if 2 ** b == n else q.t(f"Il reste {2 ** b - n} réseau{'x' if 2 ** b - n > 1 else ''} /{p} libre{'s' if 2 ** b - n > 1 else ''}, à partir de {nets[n]}.", f"{2 ** b - n} more /{p} {'are' if 2 ** b - n > 1 else 'is'} left, from {nets[n]}.")]
    return _say(q, lines, p, "ipaddress")


def networks_of_hosts(q):
    """"How many subnets can you get from a /24 if each one needs at least 25 usable ips?"."""
    f = q.fold
    if not re.search(r"\b(?:how many|combien de)\b[^?]{0,30}\b(?:subnets?|networks?|sous-reseaux|reseaux)\b", f):
        return None
    g = _given(q)
    m = re.search(r"\b(\d{1,5}) (?:usable |utilisables? |ip |adresses? |addresses |different )*(?:ips?|hosts?|hotes?|machines?|addresses|adresses|devices?|appareils?|pcs?|postes?|computers?|ordinateurs?)\b", f)
    if not g or not m or len(g[0]) > 1:
        return None
    whole = [p for _, p in g[0] if p is not None] + g[1]
    if len(whole) != 1 or len(re.findall(r"(?<![\d./])\d+(?![\d./])", CIDR.sub(" ", re.sub(r"/\s?\d+", " ", f)))) != 1:
        return None
    n, big = int(m.group(1)), whole[0]
    p = next((x for x in range(30, -1, -1) if usable(x) >= n), None)
    if p is None or n < 1:
        return None
    k = 2 ** (p - big) if p >= big else 0
    if not k:
        return _say(q, [q.t(f"**Aucun** : un /{big} n'a que {_n(usable(big), q)} adresses pour des machines, et il en faut {_n(n, q)}.", f"**None**: a /{big} only has {_n(usable(big), q)} addresses for machines, and {_n(n, q)} are needed.")], 0, "powers of two")
    assert k * 2 ** (32 - p) == 2 ** (32 - big)
    lines = [q.t(f"**{_n(k, q)} réseaux /{p}.**", f"**{_n(k, q)} networks, /{p} each.**"),
             q.t(f"- Pour {_n(n, q)} machines, le plus petit est un /{p} : 2^{32 - p} − 2 = {_n(usable(p), q)} adresses utilisables" + (f" (un /{p + 1} n'en a que {_n(usable(p + 1), q)})." if p < 30 else "."),
                 f"- For {_n(n, q)} machines, the smallest is a /{p}: 2^{32 - p} − 2 = {_n(usable(p), q)} usable addresses" + (f" (a /{p + 1} only has {_n(usable(p + 1), q)})." if p < 30 else ".")),
             q.t(f"- Un /{big} en contient 2^({p} − {big}) = {_n(k, q)}.", f"- A /{big} holds 2^({p} − {big}) = {_n(k, q)} of them.")]
    if g[0] and k <= 32:
        nets = list(ipaddress.ip_network(f"{g[0][0][0]}/{big}", strict=False).subnets(new_prefix=p))
        lines.append(", ".join(map(str, nets)))
    return _say(q, lines, k, "powers of two")


def one_block(q):
    """"can 192.168.10.0/24 and 192.168.11.0/24 be written as one cidr block"."""
    f = q.fold
    if not re.search(r"\b(?:as|into|in|with|en|par|avec|a) (?:one|a single|1|une? seule?|un|une)\b[^?]{0,20}\b(?:cidr|block|range|prefix|route|subnet|network|bloc|plage|prefixe|reseau|rule|regle)\b|\b(?:combin\w*|merg\w*|fusionn\w*|summar\w*|aggregat\w*|supernet\w*|resum\w*|agreg\w*|englob\w*)\b", f):
        return None
    nets = [(ip, p) for ip, p in (_given(q) or ([], []))[0]]
    if len(nets) < 2 or any(p is None for _, p in nets) or re.search(r"\b(?:vpn|ufw|allow|autoris\w*|bloqu\w*|block (?:access|traffic)|overlap\w*)\b", f):
        return None
    nets = [ipaddress.ip_network(f"{ip}/{p}", strict=False) for ip, p in nets]
    if len(nets) == 2 and nets[0].prefixlen == nets[1].prefixlen and nets[0] < nets[1] and re.search(r"/\d{1,2} (?:through|thru|to|up to|a|jusqu'a|au) (?:the )?\d", f):  # "10.0.8.0/24 through 10.0.11.0/24"
        step = nets[0].num_addresses
        between = (int(nets[1][0]) - int(nets[0][0])) // step + 1
        if between > 1024:
            return None
        nets = [ipaddress.ip_network((int(nets[0][0]) + i * step, nets[0].prefixlen)) for i in range(between)]
    k = nets[0]
    while not all(n.subnet_of(k) for n in nets):
        k = k.supernet()
    least = list(ipaddress.collapse_addresses(nets))
    exact = least == [k]
    if exact:
        lines = [q.t(f"**Oui : {k}**, de {k[0]} à {k[-1]}, exactement ces réseaux et rien d'autre.", f"**Yes: {k}**, from {k[0]} to {k[-1]}, exactly these networks and nothing else.")]
        if len(nets) == 2 and nets[0].prefixlen == nets[1].prefixlen and nets[0] != nets[1]:
            lines.append(q.t(f"Cela marche parce qu'ils se suivent et que le premier commence sur une limite de /{k.prefixlen} : {min(nets)} et {max(nets)} ne diffèrent que par leur {k.prefixlen + 1}e bit.",
                             f"It works because they follow each other and the first starts on a /{k.prefixlen} boundary: {min(nets)} and {max(nets)} only differ in bit {k.prefixlen + 1}."))
    else:
        more = k.num_addresses - sum(n.num_addresses for n in least)
        lines = [q.t(f"**Non, pas exactement.** Le plus petit bloc qui les contient est **{k}**, qui ajoute {_n(more, q)} adresses qui ne sont pas dans ta liste ({k[0]} à {k[-1]}).",
                     f"**No, not exactly.** The smallest block that holds them is **{k}**, which adds {_n(more, q)} addresses that are not in your list ({k[0]} to {k[-1]})."),
                 q.t("En ne prenant que les tiens, il en faut " if q.fr else "", "With yours alone, it takes ") + f"{len(least)}{q.t(' : ', ': ')}" + ", ".join(map(str, least)) + "."]
    return _say(q, lines, str(k), "ipaddress", checked="recomputed on the bits")


def block_of_range(q):
    """"need one cidr that matches 192.168.10.32 through 192.168.10.63 inclusive": the blocks of a range, one or several."""
    f = q.fold
    ip = r"(\d{1,3}(?:\.\d{1,3}){3})"
    m = re.search(rf"{ip}(?!/|\d) ?(?:through|thru|to|up to|-|–|a|au|jusqu'a) ?(?:the )?(?:{ip}|\.(\d{{1,3}})\b)(?!/|\d)", f)
    if not m or not re.search(r"\b(?:cidr|block|prefix|bloc|prefixe|notation|masque|mask)s?\b", f) or re.search(r"\b(?:dhcp|pool|allow\w*|autoris\w*|bloqu\w*|block (?:access|traffic)|firewall|pare-feu|exclu\w*|without|sans|except|sauf|free|libres?)\b", f):
        return None
    if len(re.findall(ip, f)) != (2 if m[2] else 1) or re.search(r"(?<![\w.])\.\d{1,3}\b", f[:m.start()] + " " + f[m.end():]):
        return None  # "and .128 to .191": a second range
    try:
        a = ipaddress.ip_address(m[1])
        b = ipaddress.ip_address(m[2] or m[1].rsplit(".", 1)[0] + "." + m[3])
    except ValueError:
        return None
    if b < a:
        return None
    nets = list(ipaddress.summarize_address_range(a, b))
    count = int(b) - int(a) + 1
    assert sum(n.num_addresses for n in nets) == count
    if len(nets) == 1:
        n = nets[0]
        return _say(q, [f"**{n}**", q.t(f"- De {a} à {b}, bornes comprises : {_n(count, q)} adresses = 2^{32 - n.prefixlen}, et la première est un multiple de {_n(count, q)}. Le bloc tombe donc juste.",
                                        f"- From {a} to {b}, both included: {_n(count, q)} addresses = 2^{32 - n.prefixlen}, and the first one is a multiple of {_n(count, q)}. So the block fits exactly.")], str(n), "ipaddress")
    if len(nets) > 24:
        return None
    k = nets[0]
    while b not in k:
        k = k.supernet()
    return _say(q, [q.t(f"**Un seul bloc ne suffit pas** : il en faut {len(nets)}, et aucun de moins.", f"**One block cannot do it**: it takes {len(nets)}, and no fewer."), "- " + ", ".join(map(str, nets)) + ".",
                    q.t(f"- {_n(count, q)} adresses de {a} à {b}. Le plus petit bloc unique qui les contient toutes est {k}, avec {_n(k.num_addresses - count, q)} de trop.",
                        f"- {_n(count, q)} addresses from {a} to {b}. The smallest single block that holds them all is {k}, with {_n(k.num_addresses - count, q)} too many.")], [str(n) for n in nets], "ipaddress")


def usable_list(q):
    """"what are the usable ips in 172.16.0.8/30": the addresses themselves when they are few, the range otherwise."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 1 or g[0][0][1] is None or g[1] or not re.search(r"\b(?:usable|utilisables?|valid|actually use|can i use|host addresses)\b", f) or not re.search(r"\b(?:what|which|list\w*|quel\w*|donne\w*|give|show)\b", f):
        return None
    if re.search(r"\b(?:\d+(?:st|nd|rd|th|e|eme)|how many|combien|first|last|premiere?|derniere?|broadcast|mask|masque|gateway|passerelle|split|subnets|sous-reseaux|number|nombre)\b", f):
        return None
    net = ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    p = net.prefixlen
    if p >= 31:
        return None
    n = usable(p)
    few = ", ".join(str(x) for x in net.hosts()) if n <= 6 else ""
    lines = [q.t(f"**{few or _hosts(net, q)}** : {_n(n, q)} adresses pour des machines.", f"**{few or _hosts(net, q)}**: {_n(n, q)} addresses for machines."),
             q.t(f"- {net[0]} est l'adresse du réseau, {net[-1]} celle de diffusion (broadcast) : aucune machine ne les porte.", f"- {net[0]} is the network's own address, {net[-1]} the broadcast: no machine has them.")]
    return _say(q, lines, n, "ipaddress", checked="recomputed on the bits")


ONE = r"\d{1,3}(?:\.\d{1,3}){3}"
RANGE = re.compile(rf"(?<![\d.])({ONE})\s*(?:-|–|a|to|jusqu'a|through|until|and|et)\s*(?:({ONE})|\.?(\d{{1,3}}))(?![\d.])")


def pool(q):
    """A DHCP range: may an address be set by hand, are there enough left for the newcomers."""
    f = q.fold
    if not re.search(r"\b(?:dhcp|distribu\w*|hands? out|gives? out|assigns?|leases?|baux|bail|plage|pool|range)\b", f):
        return None
    full = re.findall(rf"(?<![\d./])({ONE})(?![\d./])", f)
    if len(full) == 1:  # "hands out .100 to .200, can I give 192.168.1.150": the same first three numbers
        f = re.sub(r"(?<![\w.])\.(\d{1,3})( ?(?:-|to|a|et|and) ?)\.(\d{1,3})(?![\w.])", lambda m: f"{full[0].rsplit('.', 1)[0]}.{m.group(1)}{m.group(2)}{full[0].rsplit('.', 1)[0]}.{m.group(3)}", f)
    m = RANGE.search(f)
    if not m:
        return None
    try:
        a = ipaddress.ip_address(m.group(1))
        b = ipaddress.ip_address(m.group(2) or f"{m.group(1).rsplit('.', 1)[0]}.{m.group(3)}")
    except ValueError:
        return None
    if int(b) <= int(a) or int(b) - int(a) > 65535 or not a.is_private:
        return None
    size, rest = int(b) - int(a) + 1, f[:m.start()] + " " + f[m.end():]
    hole = re.search(r"\b(?:exclu\w*|except|minus|less|without|remov\w*|taking out|leaving out|retir\w*|enlev\w*|sauf|moins|sans)\b[^.?!]{0,20}?(?<![\d.])((?:\d{1,3}\.){0,3})\.?(\d{1,3}) ?(?:-|–|to|through|a|au|et|and) ?((?:\d{1,3}\.){0,3})\.?(\d{1,3})(?![\d.]\d)", rest)
    if hole and re.search(r"\b(?:how many|combien|left|reste\w*)\b", f):
        try:
            x, y = (ipaddress.ip_address((h if h.count(".") == 3 else f"{a}".rsplit(".", 1)[0] + ".") + n) for h, n in (hole.group(1, 2), hole.group(3, 4)))
        except ValueError:
            return None
        if not a <= x <= y <= b or re.search(r"\d", re.sub(r"\b\d+(?= ?(?:h|hours?|heures?)\b)", " ", rest[:hole.start()] + rest[hole.end():])):
            return None
        out, left = int(y) - int(x) + 1, size - (int(y) - int(x) + 1)
        return _say(q, [q.t(f"**{_n(left, q)} adresses** : {_n(size, q)} − {_n(out, q)}.", f"**{_n(left, q)} addresses**: {_n(size, q)} − {_n(out, q)}."),
                        q.t(f"- De {a} à {b}, bornes comprises : {_n(size, q)}. De {x} à {y}, bornes comprises : {_n(out, q)}.", f"- From {a} to {b}, both ends included: {_n(size, q)}. From {x} to {y}, both ends included: {_n(out, q)}.")], left, "subtraction")
    others = [ipaddress.ip_address(x) for x in re.findall(rf"(?<![\d./])({ONE})(?![\d./])", rest) if all(int(y) < 256 for y in x.split("."))]
    if len(others) == 1 and re.search(r"\b(?:can i|could i|je peux|puis-je|ok to|okay|safe|set|use|mettre|give|donner|fixe\w*|static|statique|assign)\b", rest):
        x = others[0]
        net = ipaddress.ip_network(f"{a}/24", strict=False)
        if b not in net or x not in net:
            return None  # not one /24: the mask is needed
        if x in (net[0], net[-1]):
            return None
        inside = a <= x <= b
        check = q.t(f"- Vérifie que personne ne l'a déjà : `ping {x}` depuis une autre machine ne doit rien répondre, et la liste des appareils de la box ne doit pas la montrer.\n- Sur la machine, mets le même masque et la même passerelle que les autres (`ip route` ou `ipconfig` sur une machine qui marche).",
                    f"- Check that nobody has it already: `ping {x}` from another machine must get no answer, and the router's list of devices must not show it.\n- On the machine, set the same mask and gateway as the others (`ip route` or `ipconfig` on one that works).")
        if inside:
            lines = [q.t(f"**Mieux vaut pas à la main : {x} est dans la plage que la box distribue** ({a} à {b}). Elle pourrait la donner un jour à un autre appareil, et les deux se gêneraient.",
                         f"**Better not by hand: {x} is inside the range the router gives out** ({a} to {b}). It could lend it to another device one day, and both would get in each other's way."),
                     q.t(f"- Le plus simple : réserve {x} pour cette machine dans la box (« bail statique »), et laisse la machine en DHCP.\n- Ou choisis une adresse hors de la plage.", f"- The simplest: reserve {x} for this machine in the router (\"static lease\"), and leave the machine on DHCP.\n- Or pick an address outside the range.")]
        else:
            lines = [q.t(f"**Oui : {x} est hors de la plage que la box distribue** ({a} à {b}), elle ne la donnera donc à personne d'autre.", f"**Yes: {x} is outside the range the router gives out** ({a} to {b}), so it will not lend it to anyone else."), check,
                     q.t(f"Cela suppose le masque habituel, 255.255.255.0 (réseau {net}).", f"This takes the usual mask for granted, 255.255.255.0 (network {net}).")]
        return _say(q, lines, not inside, "ipaddress", "https://www.rfc-editor.org/rfc/rfc2131", checked="recomputed on the addresses")
    if others:
        return None
    used = re.search(r"\b(\d{1,5}) (?:active |current |baux actifs|baux|leases?|used|in use|deja|already|adresses? (?:prises|utilisees)|devices?|appareils?|machines?|pcs?|postes?|taken)\b", rest)
    new = re.search(r"\b(\d{1,5}) (?:more|new|nouveaux|nouvelles|additional|extra|de plus|supplementaires|autres|stagiaires)\b", rest)
    asks = re.search(r"\b(?:enough|room|fit|run out|passe|suffi\w*|assez|tient|tiennent|place|how many|combien)\b", rest)
    if not asks or len(re.findall(r"(?<![\d./])\d+(?![\d./])", rest)) != max(1 if re.search(r"\b(?:exclu\w*|reserv\w*|exception\w*|mises de cote|set aside)\b", rest) else 0, len([x for x in (used, new) if x])):
        return None
    out = re.search(r"\b(\d{1,5}) (?:of (?:those|them|these) )?(?:addresses |adresses |ips? |are |sont |de ces adresses )*(?:excluded|exclues?|reserved|reservees?|exceptions?|mises de cote|set aside)\b", rest)
    if out and not used and not new:
        k = int(out.group(1))
        if not 0 < k < size:
            return None
        return _say(q, [q.t(f"**{_n(size - k, q)} adresses à distribuer** : la plage {a} à {b} en compte {_n(size, q)}, moins {_n(k, q)} mises de côté.", f"**{_n(size - k, q)} addresses to give out**: the range {a} to {b} holds {_n(size, q)}, less {_n(k, q)} set aside.")], size - k, "subtraction")
    lines = [q.t(f"**De {a} à {b}, cela fait {_n(size, q)} adresses** ({b} − {a} + 1).", f"**From {a} to {b}, that is {_n(size, q)} addresses** ({b} − {a} + 1).")]
    if used or new:
        u, k = int(used.group(1)) if used else 0, int(new.group(1)) if new else 0
        free = size - u
        ok = free >= k
        if used and free < 0:
            return None
        lines = [q.t(f"**{'Oui' if ok else 'Non'}{', tout juste' if ok and free == k else ''} : il reste {_n(free, q)} adresse{'s' if free > 1 else ''} libre{'s' if free > 1 else ''}" + (f" pour {_n(k, q)} de plus" if k else "") + ".**",
                     f"**{'Yes' if ok else 'No'}{', only just' if ok and free == k else ''}: {_n(free, q)} address{'es are' if free != 1 else ' is'} left" + (f" for {_n(k, q)} more" if k else "") + ".**"),
                 q.t(f"- La plage {a} à {b} compte {_n(size, q)} adresses" + (f", dont {_n(u, q)} prises." if u else "."), f"- The range {a} to {b} holds {_n(size, q)} addresses" + (f", {_n(u, q)} of them taken." if u else ".")),
                 q.t("- Compte un téléphone et un portable par personne, et les baux d'appareils partis, qui restent pris jusqu'à leur terme." if ok else "- Agrandis la plage si le réseau a de la place, ou raccourcis la durée des baux pour que les adresses des appareils partis reviennent plus vite.",
                     "- Count a phone and a laptop per person, and the leases of devices that left, which stay taken until they end." if ok else "- Widen the range if the network has room, or shorten the leases so that the addresses of devices that left come back sooner.")]
    return _say(q, lines, size, "subtraction")


def point_to_point(q):
    """"can both ends of a link really be 10.1.1.0 and 10.1.1.1 with a /31"."""
    g = _given(q)
    if not g or g[1] and g[1] != [31] or 31 not in g[1] + [p for _, p in g[0]] or not re.search(ASKED, q.fold):
        return None
    ips = [ipaddress.ip_address(ip) for ip, _ in g[0]]
    if len(ips) != 2 or not re.search(r"\b(?:ends?|link|router|routers|point|liaison|lien|routeurs?|bouts?|valid|really|vraiment|usable|both|les deux)\b", q.fold):
        return None
    a, b = ips
    pair = ipaddress.ip_network(f"{a}/31", strict=False)
    ok = b in pair and a != b
    lines = [q.t(f"**Oui** : {a} et {b} sont les deux adresses de {pair}, et sur une liaison entre deux routeurs un /31 utilise les deux.", f"**Yes**: {a} and {b} are the two addresses of {pair}, and on a link between two routers a /31 uses both.") if ok else
             q.t(f"**Non** : {a} est dans {pair}, dont l'autre adresse est {next(x for x in pair if x != a)}, et {b} n'y est pas.", f"**No**: {a} is in {pair}, whose other address is {next(x for x in pair if x != a)}, and {b} is not in it."),
             q.t("Il n'y a ni adresse de réseau ni broadcast à réserver : avec deux machines, ce qui part d'un bout arrive à l'autre. Un /30 en gaspillerait deux.", "No network or broadcast address is set aside: with two machines, what leaves one end reaches the other. A /30 would waste two."),
             q.t("Les deux équipements doivent accepter les /31 (RFC 3021) ; c'est le cas des routeurs actuels, pas de tous les vieux appareils ni de tous les réglages d'un PC.", "Both devices have to accept /31s (RFC 3021): today's routers do, not every old device nor every PC setting does.")]
    return _say(q, lines, ok, "ipaddress", "https://www.rfc-editor.org/rfc/rfc3021", checked="recomputed on the bits")


def path_mtu(q):
    """"ping -M do -s 1472 fails, 1392 works and 1393 fails": the path's MTU is the size that passes plus the headers."""
    f = q.fold
    if not re.search(r"\bmtu\b", f) or not re.search(r"\bping\b|-m do|\bpayload\b|-l \d", f) or not re.search(ASKED + r"|\b(?:deduite?|deduced?)\b", f):
        return None
    f = re.sub(r"\b((?:passe\w*|works?|marche\w*)) (?:mais|but) (?:pas )?(\d{3,5}) (?:non|pas|not|no|doesn't|does not)\b", r"\1 mais \2 echoue", f)
    good = [int(x) for x in re.findall(r"\b(\d{3,5})\b(?: (?:bytes?|octets?))?(?: (?:of data|de donnees|of payload))? (?:works?|passes?|ok|goes through|gets? through|replies|passe\w*|marche\w*|fonctionne\w*|repond\w*)\b", f)]
    bad = [int(x) for x in re.findall(r"\b(\d{3,5})\b(?: (?:bytes?|octets?))?(?: \d{1,3}(?:\.\d{1,3}){3})? (?:fails?|does(?:n't| not)|don't|echoue\w*|ne (?:passe|marche|fonctionne)|is too)\b", f)]
    if not good or not bad:
        return None
    top, low = max(good), min(bad)
    if top >= low:
        return None
    v6 = bool(re.search(r"\bipv6\b|\bping6\b|\bping\b[^?!]* -6\b", f))
    head = 48 if v6 else 28
    exact = low == top + 1
    seg = top + head - (60 if v6 else 40)
    lines = [q.t(f"**{top + head} octets**" + ("" if exact else f" au moins, et moins de {low + head}") + f" : {top} de données + 8 d'en-tête ICMP + {head - 8} d'en-tête IPv{6 if v6 else 4}.",
                 f"**{top + head} bytes**" + ("" if exact else f" at least, and less than {low + head}") + f": {top} of data + 8 of ICMP header + {head - 8} of IPv{6 if v6 else 4} header."),
             q.t(f"- C'est la taille du plus grand paquet IP qui passe sans être coupé, dans ce sens et par ce chemin.\n- Pour TCP, le segment le plus grand (MSS) est alors " + (f"de {seg} octets." if exact else f"entre {seg} et {seg + low - top - 1} octets."),
                 f"- That is the largest IP packet that gets through unfragmented, in this direction and on this path.\n- For TCP, the largest segment (MSS) is then " + (f"{seg} bytes." if exact else f"between {seg} and {seg + low - top - 1} bytes.")),
             "" if exact else q.t(f"- Essaie entre {top} et {low} pour trouver la valeur exacte, deux fois chaque taille : un paquet perdu par hasard ressemble à un paquet trop gros.", f"- Try sizes between {top} and {low} to find the exact value, each of them twice: a packet lost by chance looks like one that is too big.")]
    return _say(q, lines, top + head, "addition", "https://www.rfc-editor.org/rfc/rfc1191")


def too_long(q):
    """"local error: message too long, mtu=1420": the machine itself refused, and says the size its interface takes."""
    f = q.fold
    m = re.search(r"\b(?:local error|message too long|sendmsg)\b[^?!]{0,60}\bmtu ?[=:] ?(\d{3,5})\b", f)
    if not m or not 576 <= (mtu := int(m[1])) <= 9216 or not re.search(r"\bping|local error|-m do|-s ?\d", f):
        return None  # the same words from another program: no ping to resize
    v6 = bool(re.search(r"\bipv6\b|\bping6\b|\bping\b[^?!]* -6\b|(?<![\w:])[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", f))
    head = 48 if v6 else 28
    asked = re.search(r"-s ?(\d{2,5})\b", f)
    size = int(asked[1]) if asked and int(asked[1]) + head > mtu else None
    fits, v = mtu - head, 6 if v6 else 4
    lines = [q.t(f"**{fits} octets au plus** : {mtu} − {head - 8} (en-tête IPv{v}) − 8 (en-tête ICMP). Donc `ping -M do -s {fits}`.",
                 f"**{fits} bytes at most**: {mtu} − {head - 8} (IPv{v} header) − 8 (ICMP header). So `ping -M do -s {fits}`."),
             q.t(f"- Rien n'est parti sur le réseau : c'est ta machine qui refuse, parce que le chemin qu'elle prendrait a une MTU de {mtu} et que `-M do` interdit de couper le paquet.",
                 f"- Nothing went out: your own machine refuses, because the way it would take has an MTU of {mtu} and `-M do` forbids cutting the packet."),
             size and q.t(f"- Avec `-s {size}`, le paquet ferait {size + head} octets.", f"- With `-s {size}`, the packet would be {size + head} bytes."),
             q.t("- Pour un tunnel, c'est normal : sa MTU est plus petite, pour laisser la place à son propre en-tête. Les programmes s'y adaptent seuls.",
                 "- For a tunnel this is expected: its MTU is smaller, to leave room for its own header. Programs adapt to it by themselves.")]
    return _say(q, lines, fits, "subtraction", "https://man7.org/linux/man-pages/man8/ping.8.html")


def mss(q):
    """"pppoe mtu 1492 what tcp mss should i expect": the MTU given is the interface's own."""
    f = q.fold
    m = re.search(r"\bmtu\b\D{0,12}(\d{3,5})\b|\b(\d{3,5})\b[^.?!\d]{0,8}\bmtu\b", f)
    said = r"\bmss\b|\btcp\b[^?]*\b(?:data|payload|donnees|utiles?)\b|\b(?:data|payload|donnees)\b[^?]*\btcp\b"
    if not m or not re.search(said, f) or not re.search(ASKED, f) or re.search(r"\b(?:tunnel|gre|vxlan|wireguard|ipsec|openvpn|mpls|clamp\w*|extension\w*|ihl|offset|vlan|q-?in-?q|sackok|timestamps? (?:on|enabled|actives?))\b", f):
        return None
    mtu = int(m.group(1) or m.group(2))
    if len(re.findall(r"(?<![\w.])\d{3,5}(?![\w.])", f)) != 1 or not 576 <= mtu <= 9216:
        return None
    v6 = "ipv6" in f
    v = mtu - (60 if v6 else 40)
    said = re.sub(r"\b(?:no|without(?: any)?|sans|aucune?|pas d') ?(?:(?:ip|ipv4|tcp) )?options?\b", " ", f)
    options = re.search(r"\b(\d{1,2})[ -]?(?:bytes?|octets?)(?: (?:of|de|d'|in|for|en))?(?: (?:the |les |des )?tcp)? ?options?\b|\boptions?(?: tcp)?(?: (?:of|de|are|is|take|takes|font|prennent|sont))? ?[:=]? ?(\d{1,2}) ?(?:bytes?|octets?)", said)
    ip = re.search(r"\b(?:en-tetes?|headers?) ip(?:v[46])?(?: (?:de|of|is|=|a|fait))? ?(\d{1,2})\b|\bip(?:v[46])? headers?(?: (?:length|size))?(?: (?:of|is|=))? ?(\d{1,2})\b|\b(\d{1,2})[ -]?(?:bytes?|octets?)(?: (?:of|de|d'))? (?:en-tetes? ip|ip(?:v[46])? headers?)\b", f)
    if ip and int(ip[1] or ip[2] or ip[3]) != (40 if v6 else 20):
        return None  # IP options: not the usual header
    whole = re.search(r"\b(?:en-tetes?|headers?) tcp(?: (?:de|of|is|=|a|fait|mesure))? ?(\d{1,2})\b|\btcp headers?(?: (?:length|size))?(?: (?:of|is|=))? ?(\d{1,2})\b|\b(\d{1,2})[ -]?(?:bytes?|octets?)(?: (?:of|de|d'))? (?:en-tetes? tcp|tcp headers?)\b", f)
    longer = int(whole[1] or whole[2] or whole[3]) - 20 if whole else 0  # a header of 32 bytes: 12 of options
    if options or longer or re.search(r"\boptions?\b", said):
        o = int(options[1] or options[2]) if options else longer
        if options and whole and o != longer:
            return None
        if not 0 < o <= 40 or o % 4 or "mss" in f or re.search(r"\bip(?:v4)? options?\b|\boptions? ip(?:v4)?\b", f):
            return None
        return _say(q, [q.t(f"**{v - o} octets de données** : {mtu} − {40 if v6 else 20} (en-tête IPv{6 if v6 else 4}) − 20 (en-tête TCP) − {o} (options).", f"**{v - o} bytes of data**: {mtu} − {40 if v6 else 20} (IPv{6 if v6 else 4} header) − 20 (TCP header) − {o} (options)."),
                        q.t(f"- Le MSS annoncé, lui, reste {v} : il ne compte pas les options.", f"- The MSS announced stays {v}: it does not count the options.")], v - o, "subtraction", "https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1")
    lines = [q.t(f"**{v} octets** : {mtu} − {40 if v6 else 20} (en-tête IPv{6 if v6 else 4}) − 20 (en-tête TCP).", f"**{v} bytes**: {mtu} − {40 if v6 else 20} (IPv{6 if v6 else 4} header) − 20 (TCP header)."),
             q.t("- Les options TCP, comme les horodatages (12 octets), se prennent sur cette place : le MSS annoncé ne change pas, chaque segment porte un peu moins de données.",
                 "- TCP options, such as timestamps (12 bytes), are taken out of that room: the MSS announced does not change, each segment carries a little less data."),
             "" if v6 else q.t(f"- En IPv6, ce serait {mtu - 60} (en-tête de 40 octets).", f"- Over IPv6, it would be {mtu - 60} (a 40-byte header).")]
    return _say(q, lines, v, "subtraction", "https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1")


def udp_datagrams(q):
    """The fewest UDP datagrams that carry so many bytes without fragmentation, and the size of the last."""
    f = q.fold
    if not re.search(r"\budp\b", f) or not re.search(r"\bdatagram\w*\b", f) or not re.search(r"\b(?:sans fragment\w*|without fragment\w*|no fragment\w*|sans etre fragment\w*|unfragmented|not be fragmented)\b", f) or not re.search(r"\b(?:combien|how many|minimum|fewest|least)\b", f):
        return None
    m = re.search(r"\bmtu\b\D{0,12}(\d{3,5})\b", f)
    d = re.search(r"(?<![\d.,])(\d{1,3}(?:[ ,]\d{3})+|\d{2,9})\s*(?:octets?|bytes?|o\b)", f)
    if not m or not d:
        return None
    mtu, size, v6 = int(m.group(1)), int(re.sub(r"\D", "", d.group(1))), "ipv6" in f
    room = mtu - (40 if v6 else 20) - 8
    if room < 1 or size < 1:
        return None
    k, last = -(-size // room), size - (-(-size // room) - 1) * room
    assert (k - 1) * room + last == size and 0 < last <= room
    lines = [q.t(f"**{_n(k, q)} datagrammes**, et le dernier porte **{_n(last, q)} octets** de données.", f"**{_n(k, q)} datagrams**, and the last one carries **{_n(last, q)} bytes** of data."),
             q.t(f"- Place dans chacun : {mtu} − {40 if v6 else 20} (IPv{6 if v6 else 4}) − 8 (UDP) = {_n(room, q)} octets.", f"- Room in each: {mtu} − {40 if v6 else 20} (IPv{6 if v6 else 4}) − 8 (UDP) = {_n(room, q)} bytes."),
             q.t(f"- {_n(size, q)} / {_n(room, q)}, arrondi au-dessus : {_n(k, q)}. {_n(k - 1, q)} × {_n(room, q)} = {_n((k - 1) * room, q)}, il reste {_n(last, q)}.", f"- {_n(size, q)} / {_n(room, q)}, rounded up: {_n(k, q)}. {_n(k - 1, q)} × {_n(room, q)} = {_n((k - 1) * room, q)}, which leaves {_n(last, q)}."),
             q.t(f"- Sur le réseau, le dernier paquet IP fait donc {last + 8 + (40 if v6 else 20)} octets.", f"- On the wire, the last IP packet is then {last + 8 + (40 if v6 else 20)} bytes long.")]
    return _say(q, lines, k, "division", "https://www.rfc-editor.org/rfc/rfc768")


def radio(q):
    """A signal-to-noise ratio, or how much light was lost between two readings in dBm."""
    f = q.fold
    vals = [float(x.replace(",", ".").replace("−", "-")) for x in re.findall(r"(?<![\w.])([-−]\d{1,3}(?:[.,]\d+)?) ?dbm\b", f)]
    if len(vals) < 2:  # "RX -24 dBm, before I had -18"
        vals = [float(x.replace(",", ".").replace("−", "-")) for x in re.findall(r"(?<![\w.])([-−]\d{1,3}(?:[.,]\d+)?)\b", f)]
    if len(vals) != 2 or "dbm" not in f:
        return None
    if re.search(r"\b(?:noise|bruit)\b", f) and re.search(r"\bsnr\b|signal[- ]to[- ]noise|signal(?:/| sur |-)bruit|\brapport\b", f):
        s = re.search(r"([-−]\d{1,3}(?:[.,]\d+)?)(?: ?dbm)? (?:of |de )?(?:signal|rssi)|\b(?:signal|rssi)\b\D{0,12}([-−]\d{1,3}(?:[.,]\d+)?)", f)
        if not s:
            return None
        sig = float((s.group(1) or s.group(2)).replace(",", ".").replace("−", "-"))
        noise = vals[0] if vals[1] == sig else vals[1]
        d = sig - noise
        word = (("excellent" if d >= 40 else "bon" if d >= 25 else "correct pour naviguer, juste pour la vidéo et les appels" if d >= 15 else "faible : lent et instable" if d >= 10 else "à peine utilisable") if q.fr else
                ("excellent" if d >= 40 else "good" if d >= 25 else "fine for browsing, tight for video and calls" if d >= 15 else "weak: slow and unstable" if d >= 10 else "barely usable"))
        g = lambda x: fmt(Fraction(str(x)), q.lang).replace("-", "−")  # noqa: E731
        lines = [q.t(f"**{g(d)} dB** : signal moins bruit, {g(sig)} − ({g(noise)}) = {g(d)}.", f"**{g(d)} dB**: signal minus noise, {g(sig)} − ({g(noise)}) = {g(d)}."),
                 q.t(f"- C'est positif, car le signal est plus fort que le bruit. {g(d)} dB est {word}." if d > 0 else "- Le bruit est plus fort que le signal : la liaison ne tiendra pas.", f"- It is positive, since the signal is stronger than the noise. {g(d)} dB is {word}." if d > 0 else "- The noise is stronger than the signal: the link will not hold."),
                 q.t("- Ces seuils sont des repères d'usage, pas une norme.", "- These thresholds are rules of thumb, not a standard.")]
        return _say(q, lines, d, "subtraction")
    if re.search(r"\b(?:ont|optical|optique|fibre|fiber|rx|lost|perdu|loss|perte|before|avant|now|maintenant|used to)\b", f) and re.search(r"\b(?:how much|combien|quelle?|what|difference|perdu|lost)\b", f) and not re.search(r"\b(?:margin|marge|sensitiv\w*|sensibilite|budget|km|splice|noise|bruit)\b", f):
        d = abs(vals[0] - vals[1])
        if not d or d > 40:
            return None
        g = lambda x: fmt(Fraction(str(x)), q.lang)  # noqa: E731
        k = 10 ** (d / 10)
        kk = f"{k:.1f}".rstrip("0").rstrip(".").replace(".", "," if q.fr else ".")
        lo = min(vals)
        kept = f"{100 / k:.0f}"
        lines = [q.t(f"**{g(d)} dB de moins, soit une puissance divisée par {kk} environ** : il en reste {kept} %.", f"**{g(d)} dB less, so the power is divided by about {kk}**: {kept}% of it is left."),
                 q.t(f"- Chaque tranche de 3 dB divise par 2 environ, 10 dB par 10 : 10^({g(d)}/10) ≈ {kk}.", f"- Every 3 dB halves it, roughly, and 10 dB divides it by 10: 10^({g(d)}/10) ≈ {kk}."),
                 q.t("- Une perte qui apparaît d'un coup vient souvent d'un connecteur sale ou d'une fibre pliée : ne regarde jamais dans la fibre, vérifie qu'elle ne fait pas un angle serré, puis signale les deux valeurs à l'opérateur.",
                     "- A loss that appears suddenly often comes from a dirty connector or a bent fibre: never look into the fibre, check that it has no tight bend, then give both values to the provider."),
                 q.t(f"- La limite dépend de l'appareil : {g(lo)} dBm se compare à la sensibilité écrite dans sa fiche.", f"- The limit depends on the device: compare {g(lo)} dBm with the sensitivity in its data sheet.")]
        return _say(q, lines, d, "subtraction", checked="recomputed with powers of ten")
    return None


def poe_budget(q):
    """"65W PoE budget, 3 cameras at 12W and two APs at 16W: will it fit?"."""
    f = q.fold
    b = re.search(r"\b(\d{2,4})\s?w(?:atts?)?\b[^.?!]{0,20}\b(?:poe|budget)\b|\bbudget\b\D{0,25}(\d{2,4})\s?w(?:atts?)?\b", f)
    if not b or not re.search(r"\bpoe\b", f):
        return None
    rest = f[:b.start()] + " | " + f[b.end():]
    items = [(int(n), float(w.replace(",", "."))) for n, w in re.findall(r"\b(\d{1,3}) (?:[a-z][\w-]* ){1,3}?(?:[a-z']+ ){0,4}?(?:a |at |de |of |max )?(\d{1,3}(?:[.,]\d+)?)\s?w(?:atts?)?\b", rest)]
    if not items or len(items) != len(re.findall(r"\d\s?w(?:atts?)?\b", rest)):
        return None
    top, need = int(b.group(1) or b.group(2)), sum(Fraction(n) * Fraction(str(w)) for n, w in items)
    ok = need <= top
    way = " + ".join(f"{n} × {_n(Fraction(str(w)), q)}" for n, w in items)
    lines = [q.t(f"**{'Oui' if ok else 'Non'}, {'cela tient' if ok else 'pas si tout tire son maximum en même temps'} : {way} = {_n(need, q)} W**, pour un budget de {top} W.", f"**{'Yes, it fits' if ok else 'No, not if everything draws its maximum at once'}: {way} = {_n(need, q)} W**, for a budget of {top} W."),
             q.t(f"- {'Il reste' if ok else 'Il manque'} {_n(abs(top - need), q)} W.", f"- {_n(abs(top - need), q)} W {'to spare' if ok else 'short'}."),
             q.t("- Le switch réserve parfois la classe de l'appareil (15,4 W ou 30 W) et non ce qu'il consomme : regarde dans ses réglages. Il faut aussi compter la perte dans le câble.\n- Vérifie la limite de chaque port, pas seulement le total.",
                 "- The switch sometimes sets aside the device's class (15.4 W or 30 W) and not what it draws: look in its settings. The cable loses some power too.\n- Check the limit of each port, not only the total."),
             "" if ok else q.t("- En pratique, les appareils tirent rarement leur maximum ensemble, mais une caméra qui s'éteint la nuit, infrarouges allumés, vient souvent de là.", "- In practice devices rarely peak together, but a camera that drops at night, with its infrared on, often comes from this.")]
    return _say(q, lines, ok, "multiplication and addition")


def light(q):
    """The least a ping can be over a distance of fibre: "5 ms de ping à 3000 km ?"."""
    f = q.fold
    d = re.search(r"\b(\d{1,3}(?:[ ,.]\d{3})+|\d{2,5})\s?(km|kilometres?|kilometers?|miles)\b", f)
    p = re.search(r"\b(\d{1,4})\s?ms\b", f)
    if not d or not re.search(r"\b(?:ping|latenc[ey]|rtt|aller-retour|round[- ]trip)\b", f) or not re.search(r"\b(?:possible|physically|physiquement|minimum|least|mini|theor\w*|speed of light|vitesse de la lumiere)\b", f):
        return None
    km = Fraction(int(re.sub(r"\D", "", d.group(1)))) * (Fraction(1609344, 10 ** 6) if d.group(2) == "miles" else 1)
    one = km / 200  # ms: about 200 km per ms in glass, two thirds of the speed of light
    both = 2 * one
    lines = [q.t(f"**{'Non : ' if p and int(p.group(1)) < both else 'Oui, en théorie : ' if p else ''}le minimum est d'environ {_n(both, q)} ms aller-retour.**", f"**{'No: ' if p and int(p.group(1)) < both else 'Yes, in theory: ' if p else ''}the least is about {_n(both, q)} ms there and back.**"),
             q.t(f"- La lumière parcourt environ 200 km par milliseconde dans la fibre (les deux tiers de sa vitesse dans le vide) : {_n(km, q)} / 200 = {_n(one, q)} ms à l'aller, autant au retour.", f"- Light covers about 200 km per millisecond in fibre (two thirds of its speed in a vacuum): {_n(km, q)} / 200 = {_n(one, q)} ms one way, and as much back."),
             q.t("- Le vrai ping est plus haut : le câble ne va pas tout droit, et chaque routeur ajoute un peu.", "- The real ping is higher: the cable does not go straight, and each router adds a little."),
             q.t("- Si tu mesures moins, le serveur qui répond est plus près que tu ne crois : beaucoup de services répondent depuis plusieurs endroits.", "- If you measure less, the server that answers is closer than you think: many services answer from several places.")]
    return _say(q, lines, both, "division", checked="an estimate: 200 km per ms in glass")


def handshake(q):
    """The third packet of a TCP opening, from the numbers of the first two."""
    f = q.fold
    a, b = re.search(r"\bsyn\b(?![ /-]?ack)\D{0,20}?(\d{1,10})\b", f), re.search(r"\bsyn[ /+-]?ack\b\D{0,20}?(\d{1,10})\b", f)
    if not a or not b or not re.search(r"\b(?:third|3rd|troisieme|3e|last|final|dernier|ack)\b", f) or not re.search(r"\b(?:seq|sequence)\b", f) or not re.search(ASKED, f):
        return None
    x, y = int(a.group(1)), int(b.group(1))
    if max(x, y) >= 2 ** 32 or len(re.findall(r"\b\d{3,}\b", f)) > 2 or re.search(r"\b(?:bytes?|octets?)\b", f):
        return None
    s, k = (x + 1) % 2 ** 32, (y + 1) % 2 ** 32
    lines = [q.t(f"**seq = {s}, ack = {k}**, drapeau ACK seul.", f"**seq = {s}, ack = {k}**, with only the ACK flag."),
             q.t(f"- Un SYN compte pour un octet : le client a envoyé {x}, son prochain numéro est {x} + 1 = {s}.\n- Il confirme le SYN du serveur en annonçant le prochain octet attendu : {y} + 1 = {k}.\n- Le second paquet portait déjà ack = {s}.\n- Sans données, ce paquet ne consomme aucun numéro : le premier octet que le client enverra portera encore {s}.",
                 f"- A SYN counts as one byte: the client sent {x}, its next number is {x} + 1 = {s}.\n- It confirms the server's SYN by giving the next byte it expects: {y} + 1 = {k}.\n- The second packet already carried ack = {s}.\n- Without data, this packet uses no number: the first byte the client sends will still be {s}.")]
    return _say(q, lines, (s, k), "addition", "https://www.rfc-editor.org/rfc/rfc9293#section-3.5")


def tagged_frame(q):
    """An Ethernet frame with a VLAN tag: 4 bytes more on the wire, none less for IP."""
    f = q.fold
    m = re.search(r"\b(1518|1514|64)\b", f)
    if not m or not re.search(r"\b(?:802\.1q|dot1q|vlan tag|tag vlan|tag)\b", f) or not re.search(r"\b(?:frame|trame|ethernet)\b", f) or not re.search(ASKED, f) or re.search(r"\b(?:qinq|802\.1ad|double tag\w*|mpls)\b", f):
        return None
    n = int(m.group(1))
    fcs = n != 1514
    lines = [q.t(f"**{n + 4} octets** : l'étiquette 802.1Q en ajoute 4 ({n} + 4{', somme de contrôle comprise' if fcs else ', sans la somme de contrôle'}).", f"**{n + 4} bytes**: the 802.1Q tag adds 4 ({n} + 4{', checksum included' if fcs else ', without the checksum'})."),
             q.t("- **La MTU IP ne change pas** : elle reste de 1500. L'étiquette se place dans l'en-tête Ethernet, pas dans la place du paquet IP.\n- La somme de contrôle (FCS) est recalculée.\n- Les équipements doivent accepter ces trames un peu plus longues : c'est le cas de tout switch qui gère les VLAN.",
                 "- **The IP MTU does not change**: it stays at 1500. The tag goes in the Ethernet header, not in the IP packet's room.\n- The checksum (FCS) is computed again.\n- The equipment has to accept these slightly longer frames: any switch that handles VLANs does.")]
    return _say(q, lines, n + 4, "addition", "https://standards.ieee.org/ieee/802.1Q/10323/")


def reverse_zone(q):
    """The name of the reverse DNS zone of a prefix: "reverse dns for 2001:db8:abcd:1200::/56"."""
    f = q.fold
    if not re.search(r"\b(?:reverse|inverse|in-addr|ip6\.arpa|ptr)\b", f) or not re.search(r"\bzone\w*\b|\barpa\b", f) or not re.search(ASKED, f):
        return None
    m = re.search(r"(?<![\w:.])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3})/(\d{1,3})(?![\d.])", f)
    if not m:
        return None
    try:
        net = ipaddress.ip_network(m.group(0), strict=False)
    except ValueError:
        return None
    p, v6 = net.prefixlen, net.version == 6
    step = 4 if v6 else 8
    if not 0 < p <= (124 if v6 else 24):
        return None
    digits = net.network_address.exploded.replace(":", "") if v6 else str(net.network_address).split(".")
    end = "ip6.arpa" if v6 else "in-addr.arpa"
    name = lambda n: ".".join(reversed(n)) + "." + end  # noqa: E731
    k = p // step
    if p % step == 0:
        lines = [q.t(f"**`{name(digits[:k])}`**", f"**`{name(digits[:k])}`**"),
                 q.t(f"- Le préfixe a {p} bits, soit {k} {'chiffres hexadécimaux' if v6 else 'nombres'}, écrits à l'envers{', un par un' if v6 else ''}, puis `{end}`.", f"- The prefix has {p} bits, that is {k} {'hexadecimal digits' if v6 else 'numbers'}, written backwards{', one by one' if v6 else ''}, then `{end}`."),
                 q.t(f"- Dans la zone, un enregistrement PTR porte le reste de l'adresse, à l'envers lui aussi : {128 // 4 - k if v6 else 4 - k} {'chiffres' if v6 else 'nombre(s)'}." , f"- In the zone, a PTR record carries the rest of the address, backwards too: {128 // 4 - k if v6 else 4 - k} {'digits' if v6 else 'number(s)'}."),
                 q.t("- Elle ne sert que si l'hébergeur ou l'opérateur te délègue cette zone : demande-lui d'indiquer tes serveurs DNS.", "- It only works once the provider delegates that zone to you: ask it to point to your DNS servers.")]
        return _say(q, lines, name(digits[:k]), "digits reversed", "https://www.rfc-editor.org/rfc/rfc3596#section-2.5" if v6 else "https://www.rfc-editor.org/rfc/rfc1035#section-3.5")
    up = (k + 1) * step
    n = 2 ** (up - p)
    first = [x for _, x in zip(range(n if n <= 8 else 3), net.subnets(new_prefix=up))]
    names = [name((x.network_address.exploded.replace(":", "") if v6 else str(x.network_address).split("."))[:k + 1]) for x in first]
    lines = [q.t(f"**Il faut {n} zones, pas une** : /{p} ne tombe pas sur une limite de {'4 bits (un chiffre hexadécimal)' if v6 else '8 bits (un nombre)'}.", f"**It takes {n} zones, not one**: /{p} does not fall on {'a 4-bit (one hexadecimal digit)' if v6 else 'an 8-bit (one number)'} boundary."),
             "\n".join(f"- `{x}`" for x in names) + ("\n- …" if n > 8 else "")]
    return _say(q, lines, n, "digits reversed", "https://www.rfc-editor.org/rfc/rfc3596#section-2.5" if v6 else "https://www.rfc-editor.org/rfc/rfc1035#section-3.5")


def copy_time(q):
    """"How long to copy a 45 GB backup over my 100 megabit link": the link's name is its rate."""
    f = q.fold
    if not re.search(r"\b(?:how long|combien de temps|how much time|en combien|how many (?:minutes|hours)|combien (?:de |d')(?:minutes|heures))\b", f):
        return None
    unit = re.search(r"\b1 ?[gmt](?:o|b)\b ?(?:=|is|fait|vaut) ?[^?.]*", f)  # "1 Go = 10^9 octets": the unit, said again
    f = f.replace(unit[0], " ") if unit else f
    r = re.search(r"\b(\d+(?:[.,]\d+)?) ?(mega|giga)(?:bits?)?\b(?!oct|byte)(?: (?:link|connection|line|port|network|lan|switch|fibre|fiber|connexion|lien|ligne|reseau|internet|upload|download|ethernet|cable))", f)
    r = r or re.search(r"\b()(giga)bit\b(?! ?(?:s|/|per))", f) if not re.search(r"\d ?(?:mega|giga)bit|\bgbe\b", f) else r  # "over gigabit": 1 Gb/s
    d = [x for x in quantities(q.text, q.lang) if x.dim == "data" and not (r and r.start() <= x.start < r.end())]
    d = [x for x in d if not re.match(r"\s*(?:=|is|fait|vaut)", q.text[x.end:])] if len(d) > 1 else d
    v = [x for x in quantities(q.text, q.lang) if x.dim == "rate"]
    if unit and not r and len(v) == 1 and v[0].unit.endswith(("b/s", "bps", "bit/s")) and len(d) >= 1:
        rate, r = v[0].value, True
        own = re.match(r"1 ?[gmt](?:o|b)\b ?(?:=|is|fait|vaut) ?(?:[\d\s^*x×.,]|puissance|(?:to the )?power(?: of)?)*(?:octets?|bytes?|[mk](?:o|b)|bits?)?", unit[0])
        d = [x for x in d if not unit.start() <= x.start < unit.start() + own.end()]
        if len(d) != 1:
            return None  # "10 GB and 20 GB": which one?
    elif not r or len(d) != 1 or v:
        return None
    else:
        rate = None
    rate = rate or Fraction((r.group(1) or "1").replace(",", ".")) * (10 ** 6 if r.group(2) == "mega" else 10 ** 9)
    s = d[0].value / rate
    real = s / Fraction(94, 100)
    real = Fraction(-(-real // 60) * 60) if real > 600 else real  # to the minute
    shown = lambda v: duration(Fraction(round(v)) if v >= 60 else v, q.lang)  # noqa: E731
    name = in_unit(rate, "Mb/s" if rate < 10 ** 9 else "Gb/s", q.lang)
    lines = [q.t(f"**{shown(s)} au mieux, plutôt {shown(real)} en vrai.**", f"**{shown(s)} at best, more like {shown(real)} for real.**"),
             q.t(f"- {in_unit(d[0].value, d[0].unit, q.lang)} × 8 bits / {name} = {shown(s)}.", f"- {in_unit(d[0].value, d[0].unit, q.lang)} × 8 bits / {name} = {shown(s)}."),
             q.t("- Les en-têtes prennent environ 6 % sur un câble Ethernet : c'est le second chiffre. En Wi-Fi, compte souvent le double.\n- Le disque ou beaucoup de petits fichiers peuvent ralentir davantage que le réseau.",
                 "- Headers take about 6% on an Ethernet cable: that is the second figure. Over Wi-Fi, count twice as long, often.\n- The disk, or many small files, can slow it down more than the network does.")]
    return _say(q, lines, s, "division", checked="recomputed from the bits")


def bits_and_bytes(q):
    """"180 Mo/s, ça fait combien en débit réel ?", "500 Mbps, why does my laptop only download at 30 MB/s": 8 bits to a byte."""
    f = q.fold
    r = [x for x in quantities(q.text, q.lang) if x.dim == "rate"]
    if not r or len(r) > 2 or any(x.dim in ("data", "time") for x in quantities(q.text, q.lang)):
        return None
    octets = lambda x: bool(re.search(r"[oB](?:/s|ps|/sec)$|(?:octets|bytes)/s$", x.unit))  # noqa: E731
    big = [x for x in r if octets(x)]
    line = [x for x in r if not octets(x)]
    if len(big) != 1:
        return None
    b = big[0]
    if not re.search(r"\b(?:steam|download\w*|telecharg\w*|affiche|shows?|only|que|seulement|speed ?test|fibre|fiber|internet|real|reel|connexion|connection|isp)\b", f) or not re.search(r"\b(?:combien|how much|how many|what|why|pourquoi|is that|normal|equal|fait|quel)\b|\?", f):
        return None
    v = b.value
    as_line = in_unit(v, "Gb/s" if v >= 10 ** 9 else "Mb/s", q.lang)
    lines = [q.t(f"**{in_unit(v, b.unit, q.lang)} = {as_line}** : un octet fait 8 bits.", f"**{in_unit(v, b.unit, q.lang)} = {as_line}**: a byte is 8 bits.")]
    if line:
        share = v / line[0].value
        pct = f"{float(share) * 100:.0f}"
        lines.append(q.t(f"- C'est {pct} % des {in_unit(line[0].value, line[0].unit, q.lang)} de ta ligne.", f"- That is {pct}% of your line's {in_unit(line[0].value, line[0].unit, q.lang)}."))
        lines.append(q.t("- Autant dire toute la ligne : les en-têtes prennent le reste." if share >= Fraction(88, 100) else "- Le reste se perd en route : le Wi-Fi d'abord, puis un câble ou un port plus lent que la ligne, le disque, ou le serveur en face. Refais la mesure en câble, avec plusieurs téléchargements à la fois.",
                         "- As good as the whole line: headers take the rest." if share >= Fraction(88, 100) else "- The rest is lost on the way: Wi-Fi first, then a cable or a port slower than the line, the disk, or the server at the other end. Measure again over a cable, with several downloads at once."))
    lines.append(q.t("- Les opérateurs annoncent des bits par seconde (Mb/s, Gb/s), les logiciels montrent souvent des octets (Mo/s).", "- Providers advertise bits per second (Mb/s, Gb/s), programs often show bytes (MB/s)."))
    return _say(q, lines, v, "multiplication by 8")


# read before the other engines, which would take the question for a neighbouring one: fragments for datagrams, a count
# for the list itself, a missing mask for a DHCP range
FIRST = (copy_time, bits_and_bytes, pool, udp_datagrams, usable_list, light)
READERS = (same_network, equal_subnets, networks_of_hosts, one_block, block_of_range, point_to_point, too_long, path_mtu, mss, radio, poe_budget, handshake, tagged_frame, reverse_zone)


def meaning(question, lang):
    """"What does the /24 mean?": an explanation, worked out for the prefix asked about. Not an exercise: vint/faq.py asks for it."""
    return _read((prefix_meaning,), question, lang)


def answer(question, lang, first=False):
    """The Solution of the first reader that knows this sum, or None."""
    from vint.solve import blocks, daily, sums
    return _read(FIRST + blocks.READERS + sums.READERS + daily.READERS if first else READERS, question, lang)


def _read(readers, question, lang):
    """A Solution, or None. Never raises on a question."""
    if len(question) > 500 or question.count("\n") > 3:
        return None
    q = Q(question, lang)
    for reader in readers:
        try:
            r = reader(q)
        except (ValueError, ZeroDivisionError, OverflowError, IndexError, AssertionError):
            r = None
        if r is not None:
            return r
    return None
