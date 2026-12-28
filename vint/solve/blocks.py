"""Exercises on blocks of addresses: the third /26 of a /24 and its broadcast, how many bits for 500 equal networks, the
longest prefix two addresses share, how far apart they are, what is left once some addresses are kept aside, and the
largest ping an MTU lets through.

Each reader takes the question only when it holds every value the sum needs, and returns None otherwise."""
import ipaddress
import math
import re

from vint.solve.figures import ASKED, _given, _hosts, _n, _say
from vint.solve.netcalc import IP6, usable

NETS = r"(?:subnets?|networks?|sub-?networks?|sous[- ]reseaux|sous[- ]reseau|reseaux|reseau|parts|parties|blocks?|blocs?|halves|half|moities?|moitie|one|ones|lans?|tranches?)"
NTH = {1: r"1st|first|1ere?|premiere?", 2: r"2nd|second|2e|2eme|deuxieme|seconde?", 3: r"3rd|third|3e|3eme|troisieme", 4: r"4th|fourth|4e|4eme|quatrieme", 5: r"5th|fifth|5e|5eme|cinquieme",
       6: r"6th|sixth|6e|6eme|sixieme", 7: r"7th|seventh|7e|7eme|septieme", 8: r"8th|eighth|8e|8eme|huitieme", -1: r"last|dernier|derniere"}
SAME = r"(?:equal|even|identical|same[- ]size\w*|equally|egaux|egales?|identiques?|(?:de )?(?:la )?(?:meme )?taille(?: identique)?|the same size)"


def _whole(q):
    """The one network of the question, or None."""
    g = _given(q)
    if not g or len(g[0]) != 1 or g[0][0][1] is None:
        return None, []
    ip, p = g[0][0]
    return ipaddress.ip_network(f"{ip}/{p}", strict=False), g[1]


def _rank(f):
    """Which one is asked about: "the third block", "the second one", "le dernier sous-réseau"; None when none is, or two."""
    f = re.sub(r"\b(?:comme|as|est|is)(?: (?:the|le|la|un|a))? (?:premiere?|first|1st|1ere?)\b", " ", f)  # "je compte le .0 comme premier bloc"
    after = rf"(?: (?:one|equal|available|possible|usable|/ ?\d{{1,2}}))*(?: {NETS}\b| ?\?|$|,| (?:of|in|from|de|du|dans)\b)"
    got = {n for n, w in NTH.items() if re.search(rf"\b(?:{w})\b{after}|\b{NETS} (?:numero |number |no |n° ?)?(?:{w})\b", f)}
    m = re.search(rf"\b(\d{{1,5}})(?:th|st|nd|rd|e|eme)\b{after}", f)
    got |= {int(m[1])} if m else set()
    m = re.search(rf"\b{NETS} (?:numero |number |no\.? |n° ?|#)(\d{{1,5}})\b", f)
    got |= {int(m[1])} if m else set()
    return got.pop() if len(got) == 1 else None


def last_of_six(q):
    """"if my prefix is 2001:db8:abcd:1200::/56, what is the very last /64 in it"."""
    f = q.fold
    n = _rank(re.sub(r"\bvery ", "", f))
    found = [(a, int(p)) for a, p in IP6.findall(q.text) if p]
    want = re.search(r"(?<![\w:/])/ ?(\d{2,3})\b", IP6.sub(" ", f))
    if n is None or len(found) != 1 or not want or len(IP6.findall(q.text)) != 1:
        return None
    base, p = ipaddress.ip_network(f"{found[0][0]}/{found[0][1]}", strict=False), int(want[1])
    if not base.prefixlen < p <= 128:
        return None
    total = 2 ** (p - base.prefixlen)
    i = total if n == -1 else n
    if not 1 <= i <= total:
        return None
    net = ipaddress.ip_network((int(base[0]) + (i - 1) * 2 ** (128 - p), p))
    assert net.subnet_of(base)
    at = lambda k: str(ipaddress.ip_network((int(base[0]) + k * 2 ** (128 - p), p)))  # noqa: E731
    return _say(q, [f"**{net}**",
                    q.t(f"- Un /{base.prefixlen} contient 2^({p} − {base.prefixlen}) = {_n(total, q)} réseaux /{p} : de {at(0)} à {at(total - 1)}.", f"- A /{base.prefixlen} holds 2^({p} − {base.prefixlen}) = {_n(total, q)} /{p} networks: from {at(0)} to {at(total - 1)}."),
                    q.t("- Le premier porte le numéro 0 : le dernier a donc le numéro " if n == -1 else "- Le premier porte le numéro 0 : celui-ci a donc le numéro ", "- The first one is number 0, so the last one is number " if n == -1 else "- The first one is number 0, so this one is number ") + f"{i - 1}" + (f" = `{i - 1:x}`" + q.t(" en hexadécimal.", " in hexadecimal.") if i > 10 else ".")],
                str(net), "ipaddress")


def reserved_address(q):
    """"ma box est en 192.168.1.1/24 et mon pc en 192.168.1.255, ça marche pas": an address no machine can have."""
    f = q.fold
    g = _given(q)
    if not g or not 1 <= len(g[0]) <= 2 or not re.search(r"\b(?:marche pas|fonctionne pas|not work\w*|doesn't work|won't|refus\w*|invalid\w*|why|pourquoi|error|erreur|can i (?:use|give|set)|puis-je)\b", f) or re.search(r"\b(?:broadcast|diffusion|subnet of|split|ping|scan)\b", f):
        return None
    prefixes = {p for _, p in g[0] if p is not None} | set(g[1])
    if len(prefixes) != 1 or not 8 <= (p := prefixes.pop()) <= 30:
        return None
    for ip, own in g[0]:
        a, net = ipaddress.ip_address(ip), ipaddress.ip_network(f"{ip}/{p}", strict=False)
        if a not in (net[0], net[-1]) or own is not None and a == net[0]:
            continue  # "192.168.1.0/24" is the network itself, said as such
        first = a == net[0]
        others = [x for x, _ in g[0] if x != ip]
        free = next(str(net[k]) for k in (-2, -3) if str(net[k]) not in others)
        return _say(q, [q.t(f"**{ip} ne peut pas être l'adresse d'une machine** : avec un /{p}, c'est {'celle du réseau lui-même' if first else 'l’adresse de diffusion, celle qui parle à tout le monde'}.".replace("’", "'"), f"**{ip} cannot be a machine's address**: with a /{p}, it is {'the name of the network itself' if first else 'the broadcast address, the one that speaks to everybody'}."),
                        q.t(f"- Les machines vont de {net[1]} à {net[-2]}. Prends par exemple `{free}`, si personne ne l'a déjà.", f"- Machines go from {net[1]} to {net[-2]}. Take `{free}` for instance, if nobody has it already."),
                        q.t("- Choisis-la hors de la plage que la box distribue (DHCP), ou réserve-la dans la box.", "- Choose it outside the range the router gives out (DHCP), or reserve it in the router.")], False, "ipaddress", "https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.3")
    return None


def nth_block(q):
    """"192.168.88.64/26 in two equal subnets, what is the broadcast of the second one?", "le troisième /26 de 192.168.100.0/24"."""
    f = q.fold
    base, alone = _whole(q)
    n = _rank(f)
    if base is None or n is None or not re.search(ASKED, f) or re.search(r"\b(?:exclu\w*|except|sauf|sans|without|how many|combien)\b|\b(?:hosts?|hotes?|machines?|pcs?|postes?|vlsm) (?:each|chacun|par)\b|\bat least|\bau moins", f):
        return None
    m = re.search(rf"\b(\d{{1,5}}) (?:{SAME} )?{NETS}\b", f)
    if len(alone) == 1 and alone[0] > base.prefixlen:
        p = alone[0]
    elif not alone and m and int(m[1]) >= 2:
        p = base.prefixlen + math.ceil(math.log2(int(m[1])))
    else:
        return None
    if not base.prefixlen < p <= 30:
        return None
    total = 2 ** (p - base.prefixlen)
    i = total if n == -1 else n
    if not 1 <= i <= total:
        return _say(q, [q.t(f"**Il n'y en a pas** : {base} ne contient que {_n(total, q)} réseaux /{p}.", f"**There is none**: {base} only holds {_n(total, q)} /{p} networks.")], None, "ipaddress")
    size = 2 ** (32 - p)
    net = ipaddress.ip_network((int(base[0]) + (i - 1) * size, p))
    assert net.subnet_of(base) and (int(net[0]) - int(base[0])) // size == i - 1
    of = r"\b(?:broadcast|diffusion)\b"
    head = (q.t(f"**{net[-1]}** est l'adresse de broadcast du {i}e bloc, {net}.", f"**{net[-1]}** is the broadcast address of block {i}, {net}.") if re.search(of, f) else
            q.t(f"**{net}**, de {net[0]} à {net[-1]}.", f"**{net}**, from {net[0]} to {net[-1]}."))
    row = " ; ".join if q.fr else "; ".join
    shown = [ipaddress.ip_network((int(base[0]) + k * size, p)) for k in range(min(total, 8))]
    return _say(q, [head,
                    q.t(f"- Un /{p} compte {_n(size, q)} adresses ; le {i}e bloc commence donc à {base[0]} + {i - 1} × {_n(size, q)}.", f"- A /{p} is {_n(size, q)} addresses; so block {i} starts at {base[0]} + {i - 1} × {_n(size, q)}."),
                    q.t(f"- Machines : {_hosts(net, q)}. Masque {net.netmask}.", f"- Machines: {_hosts(net, q)}. Mask {net.netmask}."),
                    q.t("- Dans l'ordre : ", "- In order: ") + row(map(str, shown)) + ("…" if total > 8 else "")], str(net), "ipaddress")


def bits_for_networks(q):
    """"il me faut 6 sous-réseaux de taille identique dans un /24", "500 equal networks from 172.16.0.0/16, which mask?"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) > 1 or re.search(r"\b(?:at least|au moins|vlsm)\b|\b\d+ (?:usable |utilisables )?(?:hosts?|hotes?|machines?|pcs?|postes?|devices?|appareils?|addresses|adresses|ips?)\b", f):
        return None
    whole = [p for _, p in g[0] if p is not None] + g[1]
    m = re.search(rf"\b(\d{{1,5}}) (?:{SAME} )?(?:subnets?|networks?|sub-?networks?|sous[- ]reseaux|reseaux)\b", f)
    if len(whole) != 1 or not m or not (re.search(rf"\b{SAME}", f) or re.search(r"\b(?:max\w*|minimum|moins de bits|fewest|largest)\b", f)):
        return None
    if not re.search(r"\b(?:mask|masque|prefix\w*|prefixe|bits?|en combien|what size|quelle taille|which size|passe|slash|cidr)\b", f):
        return None
    n, big = int(m[1]), whole[0]
    if n < 2:
        return None
    b = math.ceil(math.log2(n))
    p = big + b
    if p > 30:
        return _say(q, [q.t(f"**Impossible** : il faudrait {b} bits de plus, soit un /{p}, et il ne resterait pas d'adresse pour deux machines.", f"**Not possible**: it would take {b} more bits, a /{p}, which leaves no room for two machines.")], None, "powers of two")
    assert 2 ** b >= n > 2 ** (b - 1) and 2 ** b * 2 ** (32 - p) == 2 ** (32 - big)
    mask = ipaddress.ip_network(f"0.0.0.0/{p}").netmask
    lines = [q.t(f"**/{p}, masque {mask}** : {b} bit{'s' if b > 1 else ''} de plus.", f"**/{p}, mask {mask}**: {b} more bit{'s' if b > 1 else ''}."),
             q.t(f"- {b} bits donnent 2^{b} = {_n(2 ** b, q)} réseaux, assez pour {_n(n, q)}" + (f" ; {b - 1} n'en donneraient que {_n(2 ** (b - 1), q)}." if b > 1 else "."),
                 f"- {b} bits give 2^{b} = {_n(2 ** b, q)} networks, enough for {_n(n, q)}" + (f"; {b - 1} would only give {_n(2 ** (b - 1), q)}." if b > 1 else ".")),
             q.t(f"- Chacun a 2^{32 - p} − 2 = {_n(usable(p), q)} adresses pour des machines.", f"- Each has 2^{32 - p} − 2 = {_n(usable(p), q)} addresses for machines.")]
    if g[0]:
        base = ipaddress.ip_network(f"{g[0][0][0]}/{big}", strict=False)
        shown = 2 ** b if b <= 4 else 3  # up to sixteen, all of them
        lines.append((q.t("- Les voici : ", "- Here they are: ") if b <= 4 else q.t("- Les premiers : ", "- The first ones: ")) + ", ".join(str(ipaddress.ip_network((int(base[0]) + k * 2 ** (32 - p), p))) for k in range(shown)) + ("." if b <= 4 else "…"))
    return _say(q, lines, p, "powers of two")


def shared_prefix(q):
    """"the longest common prefix of 192.168.4.12 and 192.168.5.200, I get /24, is that right?"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) < 2 or len(g[1]) > 1 or not re.search(r"\b(?:longest|smallest|plus long|plus petit|common|commun\w*|shared?)\b", f) or not re.search(r"\b(?:prefix\w*|prefixe|cidr|bits?)\b", f) or any(p is not None for _, p in g[0]):
        return None
    if re.search(r"\b(?:route\w*|routing|table|bgp|ospf)\b", f):
        return None  # the longest prefix of a routing table is another question
    ips = [ipaddress.ip_address(x) for x, _ in g[0]]
    a, b = min(ips), max(ips)
    p = 32 - (int(a) ^ int(b)).bit_length()
    net = ipaddress.ip_network(f"{a}/{p}", strict=False)
    assert all(x in net for x in ips) and (p == 32 or not all(x in ipaddress.ip_network(f"{a}/{p + 1}", strict=False) for x in ips))
    said = g[1][0] if g[1] else None
    verdict = "" if said is None else (q.t("Oui, ", "Yes, ") if said == p else q.t("Non, ", "No, "))
    lines = [f"**{verdict}/{p}** : {net}." if q.fr else f"**{verdict}/{p}**: {net}."]
    if p < 32:
        k = p // 8
        x, y = (str(v).split(".")[k] for v in (a, b))
        lines.append(q.t(f"- Le premier nombre qui diffère est le {k + 1}e : {x} = `{int(x):08b}`, {y} = `{int(y):08b}`. Ils ont {p - 8 * k} bit{'s' if p - 8 * k > 1 else ''} en commun, après les {8 * k} des nombres identiques : {8 * k} + {p - 8 * k} = {p}.",
                         f"- The first number that differs is number {k + 1}: {x} = `{int(x):08b}`, {y} = `{int(y):08b}`. They share {p - 8 * k} bit{'s' if p - 8 * k != 1 else ''}, after the {8 * k} of the identical numbers: {8 * k} + {p - 8 * k} = {p}."))
    if said is not None and said > p:
        lines.append(q.t(f"- Avec un /{said}, elles seraient dans deux réseaux : {ipaddress.ip_network(f'{a}/{said}', strict=False)} et {ipaddress.ip_network(f'{b}/{said}', strict=False)}.",
                         f"- With a /{said}, they would be in two networks: {ipaddress.ip_network(f'{a}/{said}', strict=False)} and {ipaddress.ip_network(f'{b}/{said}', strict=False)}."))
    elif said is not None and said < p:
        lines.append(q.t(f"- Un /{said} les contient aussi, mais /{p} est plus long, donc plus précis.", f"- A /{said} holds them too, but /{p} is longer, so more precise."))
    return _say(q, lines, p, "comparison of the bits", checked="recomputed with ipaddress")


def apart(q):
    """"how far apart are 192.168.0.254 and 192.168.1.1 numerically"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 2 or g[1] or any(p is not None for _, p in g[0]) or not re.search(r"\b(?:how far apart|apart|numerical\w*|numeriquement|ecart|difference (?:between|entre)|how many (?:addresses|ips?) (?:between|are there between|from)|combien d'(?:adresses|ip)[^?]{0,20} entre|gap)\b", f):
        return None
    if re.search(r"\b(?:ping|latenc\w*|ms|km|meters?|metres?|hops?|sauts?|vlan|route\w*|mean|what is the difference|quelle (?:est la )?difference)\b", f):
        return None
    a, b = sorted(ipaddress.ip_address(x) for x, _ in g[0])
    d = int(b) - int(a)
    if not d:
        return None
    between = [str(ipaddress.ip_address(int(a) + k)) for k in range(1, d)] if d <= 6 else []
    x, y = str(a).split("."), str(b).split(".")
    w = [2 ** 24, 2 ** 16, 256, 1]
    assert d == sum((int(j) - int(i)) * k for i, j, k in zip(x, y, w))
    lines = [q.t(f"**{_n(d, q)}** : {b} est {_n(d, q)} adresse{'s' if d > 1 else ''} après {a}, avec {_n(d - 1, q)} entre les deux.", f"**{_n(d, q)}**: {b} is {_n(d, q)} address{'es' if d > 1 else ''} after {a}, with {_n(d - 1, q)} in between."),
             "- " + (q.t("Entre les deux : ", "In between: ") + ", ".join(between) + "." if between else ""),
             q.t("- Une adresse est un seul nombre de 32 bits : après .255, le nombre de gauche augmente de 1.", "- An address is one 32-bit number: after .255, the number on its left goes up by 1.")]
    return _say(q, [x for x in lines if x != "- "], d, "subtraction of the 32-bit numbers")


def covered(q):
    """"j'ai mis 192.168.2.0/24 et je cherche 192.168.20.4, je pensais que ça prenait tout ce qui commence par 192.168.2"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 2 or g[1] or not re.search(r"\b(?:commence\w* par|start\w* with|begin\w* with|covers?|covered|couvr\w*|(?:ca|cela) pren\w*|includ\w*|inclu\w*|englob\w*)\b", f):
        return None
    nets, ips = [x for x in g[0] if x[1] is not None], [x for x in g[0] if x[1] is None]
    if len(nets) != 1 or len(ips) != 1 or not 8 <= nets[0][1] <= 30:
        return None
    net, ip = ipaddress.ip_network(f"{nets[0][0]}/{nets[0][1]}", strict=False), ipaddress.ip_address(ips[0][0])
    ok = ip in net
    assert ok == (int(net[0]) <= int(ip) <= int(net[-1]))
    lines = [q.t(f"**{'Oui' if ok else 'Non'} : {net} va de {net[0]} à {net[-1]}, et {ip} est {'dedans' if ok else 'dehors'}.**", f"**{'Yes' if ok else 'No'}: {net} goes from {net[0]} to {net[-1]}, and {ip} is {'inside' if ok else 'outside'}.**")]
    if not ok:
        near = ipaddress.ip_network(f"{ip}/{net.prefixlen}", strict=False)
        lines += [q.t(f"- Le masque compare des nombres entiers, pas le début du texte : {str(net[0]).rsplit('.', 1)[0]} et {str(ip).rsplit('.', 1)[0]} sont deux réseaux différents.", f"- The mask compares whole numbers, not the start of the text: {str(net[0]).rsplit('.', 1)[0]} and {str(ip).rsplit('.', 1)[0]} are two different networks.") if net.prefixlen == 24 else "",
                  q.t(f"- Ajoute `{near}`, ou `{ip}/32` pour cette machine seule.", f"- Add `{near}`, or `{ip}/32` for that machine alone.")]
    return _say(q, lines, ok, "ipaddress", checked="recomputed on the bits")


def left_after(q):
    """"réseau 192.168.32.0/22, je réserve les 10 premières ip utilisables, combien il m'en reste ?"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) > 1:
        return None
    whole = [p for _, p in g[0] if p is not None] + g[1]
    m = re.search(r"\b(?:reserv\w*|keep\w*|gard\w*|set aside|exclu\w*|mets? de cote|met de cote|bloqu\w*|take|prend\w*)\b[^.?!]{0,30}?\b(\d{1,5})\b[^.?!]{0,30}?\b(?:ips?|addresses|adresses|hosts?|usable|utilisables?|ones|premieres?|first|last|dernieres?)\b"
                  r"|\b(\d{1,5})\b (?:[a-z]+ ){0,3}?(?:ips?|addresses|adresses) (?:are |sont |is )?(?:reserv\w*|taken|prises|kept|exclu\w*)\b", f)
    if len(whole) != 1 or not m or not re.search(r"\b(?:how many|combien)\b[^?]{0,60}\b(?:left|remain\w*|rest\w*|available|disponibles?|still|encore)\b|\b(?:rest\w*|left|remain\w*)\b[^?]{0,30}\b(?:combien|how many)\b|\bwhat(?:'s| is) left\b", f):
        return None
    if len(re.findall(r"(?<![\d./])\d+(?![\d./])", re.sub(r"\d+(?:\.\d+){3}(?:/\d+)?|/\s?\d+", " ", f))) != 1:
        return None
    n, p = int(m[1] or m[2]), whole[0]
    if p > 30:
        return None
    left = usable(p) - n
    if left < 0:
        return _say(q, [q.t(f"**Pas assez** : un /{p} n'a que {_n(usable(p), q)} adresses pour des machines, et tu en réserves {_n(n, q)}.", f"**Not enough**: a /{p} only has {_n(usable(p), q)} addresses for machines, and you keep {_n(n, q)} of them.")], left, "powers of two")
    lines = [q.t(f"**{_n(left, q)} adresses.**", f"**{_n(left, q)} addresses.**"),
             q.t(f"- Un /{p} a 2^{32 - p} = {_n(2 ** (32 - p), q)} adresses, moins celle du réseau et celle de broadcast : {_n(usable(p), q)} pour des machines.", f"- A /{p} has 2^{32 - p} = {_n(2 ** (32 - p), q)} addresses, minus the network's own and the broadcast: {_n(usable(p), q)} for machines."),
             f"- {_n(usable(p), q)} − {_n(n, q)} = {_n(left, q)}."]
    if g[0] and re.search(r"\b(?:first|premieres?)\b", f) and left:
        net = ipaddress.ip_network(f"{g[0][0][0]}/{p}", strict=False)
        lines.append(q.t(f"- Il reste de {net[n + 1]} à {net[-2]}. Compte aussi la passerelle, si elle n'est pas parmi les {_n(n, q)}.", f"- What is left goes from {net[n + 1]} to {net[-2]}. Count the gateway too, if it is not one of the {_n(n, q)}."))
        assert int(net[-2]) - int(net[n + 1]) + 1 == left
    return _say(q, lines, left, "powers of two")


def ping_of_mtu(q):
    """"MTU 1500, how big can the ping data be without fragmenting?"."""
    f = q.fold
    m = re.search(r"\bmtu(?: (?:of|is|de|a|est|=|at|set to|est de|est a))? ?[:=]? ?(\d{3,5})\b|\b(\d{3,5}) (?:bytes? |octets? )?(?:de )?mtu\b", f)
    if not m or not re.search(r"\bping\b", f) or not re.search(r"\b(?:size|big|large\w*|max\w*|taille|gros\w*|grand\w*|payload|data|donnees|-s|value|valeur|how much|combien)\b", f) or not re.search(ASKED, f):
        return None
    if re.search(r"\b(?:tunnel|wireguard|vpn|vxlan|gre|ipsec|pppoe|overhead|fails?|works?|passe\w*|echoue\w*|error|erreur|too long|mss)\b", f) or len(re.findall(r"(?<![\w./-])\d{3,5}\b", f)) != 1:
        return None
    mtu = int(m[1] or m[2])
    if not 576 <= mtu <= 9216:
        return None
    v6 = bool(re.search(r"\bipv6\b|\bping6\b|\bping -6\b", f))
    v, h = (6, 40) if v6 else (4, 20)
    n = mtu - h - 8
    lines = [q.t(f"**{n} octets** : {mtu} − {h} (en-tête IPv{v}) − 8 (en-tête ICMP).", f"**{n} bytes**: {mtu} − {h} (IPv{v} header) − 8 (ICMP header)."),
             q.t(f"- Linux : `ping {'-6 ' if v6 else ''}-M do -s {n} ADRESSE` ; Windows : `ping {'-6 ' if v6 else '-f '}-l {n} ADRESSE` ; macOS : `{'ping6 -D' if v6 else 'ping -D'} -s {n} ADRESSE`.", f"- Linux: `ping {'-6 ' if v6 else ''}-M do -s {n} ADDRESS`; Windows: `ping {'-6 ' if v6 else '-f '}-l {n} ADDRESS`; macOS: `{'ping6 -D' if v6 else 'ping -D'} -s {n} ADDRESS`."),
             q.t(f"- Un octet de plus ({n + 1}) doit être refusé, si toute la route a cette MTU.", f"- One more byte ({n + 1}) must be refused, if the whole path has that MTU.") if not v6 else ""]
    if not v6:
        lines.append(q.t(f"- En IPv6, l'en-tête en prend 40 : {mtu - 48} octets.", f"- In IPv6 the header takes 40: {mtu - 48} bytes."))
    return _say(q, lines, n, "subtraction", "https://man7.org/linux/man-pages/man8/ping.8.html")


READERS = (last_of_six, reserved_address, nth_block, bits_for_networks, shared_prefix, apart, covered, left_after, ping_of_mtu)
