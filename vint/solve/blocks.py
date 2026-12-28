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


LESS = r"\b(?:exclu\w*|except\w*|sauf|hormis|reserv\w*|without|sans compter|apart from|not counting|kept|set aside|de cote|avant-dernier\w*|penultimate|last but one)\b"  # some are taken away
CHANGED = r"\b(?:chang\w*|switch\w*|mov\w*|convert\w*|replac\w*|turn\w*|passe\w*|remplac\w*|transform\w*)\b[^?]{0,60}?/ ?\d{1,2}[^?]{0,20}? (?:to|into|by|with|en|a|au|vers|par) (?:an? |un )?/ ?\d{1,2}\b"  # "10.0.0.1/30 to /31": the second is the one asked about
V6 = r"\bipv6\b|\bping6\b|\bping\b[^?!]* -6\b"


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
    f = re.sub(r"\b(?:counting|if|en comptant|en partant de|sachant que)\b[^.?!,]{0,20}\b(?:first|premiere?)\b(?: \w+){0,3} (?:number |numero |n° ?)?1\b", " ", f)  # "counting the first one as number 1"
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
    n = _rank(re.sub(r"\bvery |\b(?:possible|available|disponible)\b", "", f)) or (-1 if re.search(r"\b(?:last|dernier) (?:prefixe?|/64|one|network|reseau)\b", f) else None)
    found = [(a, int(p)) for a, p in IP6.findall(q.text) if p]
    want = re.search(r"(?<![\w:/])/ ?(\d{2,3})\b", IP6.sub(" ", f))
    if n is None or len(found) != 1 or not want or len(IP6.findall(q.text)) != 1:
        return None
    if re.search(LESS, f):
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
        far = [ipaddress.ip_network(f"{x}/{p}", strict=False) for x in others if ipaddress.ip_address(x) not in net]
        if far:
            return _say(q, [q.t(f"**Non : {ip} n'est pas dans le réseau de {others[0]}**, {far[0]}, qui va de {far[0][0]} à {far[0][-1]}.", f"**No: {ip} is not in the network of {others[0]}**, {far[0]}, which goes from {far[0][0]} to {far[0][-1]}."),
                            q.t(f"- Prends une adresse libre entre {far[0][1]} et {far[0][-2]}.", f"- Take a free address between {far[0][1]} and {far[0][-2]}."),
                            q.t(f"- Avec un /{p}, {ip} est de toute façon {'le nom d’un réseau' if first else 'une adresse de diffusion'}, pas celle d'une machine.".replace("’", "'"), f"- With a /{p}, {ip} is {'the name of a network' if first else 'a broadcast address'} anyway, not a machine's.")], False, "ipaddress", "https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.3")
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
    alone = alone or [int(x) for x in re.findall(r"(?<![\d.])/ ?(\d{1,2})s\b", f)]  # "into /27s"
    if len(alone) == 1 and alone[0] > base.prefixlen:
        p = alone[0]
    elif not alone and m and int(m[1]) >= 2:
        p = base.prefixlen + math.ceil(math.log2(int(m[1])))
    else:
        return None
    if not base.prefixlen < p <= 30:
        return None
    total = 2 ** (p - base.prefixlen)
    wanted = int(m[1]) if m and not alone else total  # "three equal subnets": the last one is the third, and a fourth stays free
    i = wanted if n == -1 else n
    if wanted < i <= total:
        return None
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
                    q.t("- Dans l'ordre : ", "- In order: ") + row(map(str, shown)) + ("…" if total > 8 else ""),
                    "" if wanted == total else q.t(f"- Des blocs égaux vont par puissances de deux : pour {wanted}, il faut en couper {total}, et {total - wanted} {'reste libre' if total - wanted == 1 else 'restent libres'}.", f"- Equal blocks come in powers of two: for {wanted}, cut {total}, and {total - wanted} {'stays' if total - wanted == 1 else 'stay'} free.")], str(net), "ipaddress")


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
    if p == 31 and re.search(r"\b(?:point[- ]to[- ]point|point[- ]a[- ]point|p2p|links?|liens?|liaisons?)\b", f):
        base = ipaddress.ip_network(f"{g[0][0][0]}/{big}", strict=False) if g[0] else None
        return _say(q, [q.t(f"**/31, masque 255.255.255.254** : {2 ** b} réseaux de deux adresses, une pour chaque bout du lien.", f"**/31, mask 255.255.255.254**: {2 ** b} networks of two addresses, one for each end of the link."),
                        "" if base is None else q.t("- Les voici : ", "- Here they are: ") + ", ".join(str(x) for x in list(base.subnets(new_prefix=31))[:16]) + ("." if 2 ** b <= 16 else "…"),
                        q.t("- Sur un lien entre deux équipements, un /31 n'a besoin ni d'adresse de réseau ni de diffusion (RFC 3021). Les deux doivent l'accepter ; sinon il faut un /30 par lien.", "- On a link between two devices, a /31 needs neither a network address nor a broadcast (RFC 3021). Both have to support it; otherwise it takes a /30 for each link.")], 31, "powers of two", "https://www.rfc-editor.org/rfc/rfc3021")
    if p > 30:
        return _say(q, [q.t(f"**Impossible** : il faudrait {b} bit{'s' if b > 1 else ''} de plus, soit un /{p}, et il ne resterait pas d'adresse pour deux machines.", f"**Not possible**: it would take {b} more bit{'s' if b > 1 else ''}, a /{p}, which leaves no room for two machines."),
                        q.t("- Seule exception : un lien entre deux équipements, où un /31 suffit (RFC 3021).", "- The one exception: a link between two devices, where a /31 is enough (RFC 3021).") if p == 31 else ""], None, "powers of two")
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
    if ok and ip in (net[0], net[-1]):
        host = bool(re.search(r"\b(?:usable|utilisables?|hosts?|hotes?|machines?|assign\w*|attribu\w*|devices?|appareils?)\b", f))
        what = q.t("l'adresse du réseau lui-même" if ip == net[0] else "l'adresse de diffusion", "the network's own address" if ip == net[0] else "the broadcast address")
        return _say(q, [q.t(f"**{'Pas pour une machine' if host else 'Oui'} : {ip} fait partie de {net}, mais c'est {what}.**", f"**{'Not for a machine' if host else 'Yes'}: {ip} is part of {net}, but it is {what}.**"),
                        q.t(f"- Machines : {net[1]} à {net[-2]}.", f"- Machines: {net[1]} to {net[-2]}.")], not host, "ipaddress", "https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.3")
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
    share = bool(re.search(rf"\b{n} ?(?:%|percent\b|pour ?cents?\b)", f))
    if share and (n > 100 or usable(p) * n % 100):
        return None  # no whole number of addresses
    said, n = n, usable(p) * n // 100 if share else n
    left = usable(p) - n
    if left < 0:
        return _say(q, [q.t(f"**Pas assez** : un /{p} n'a que {_n(usable(p), q)} adresses pour des machines, et tu en réserves {_n(n, q)}.", f"**Not enough**: a /{p} only has {_n(usable(p), q)} addresses for machines, and you keep {_n(n, q)} of them.")], left, "powers of two")
    lines = [q.t(f"**{_n(left, q)} adresses.**", f"**{_n(left, q)} addresses.**"),
             q.t(f"- Un /{p} a 2^{32 - p} = {_n(2 ** (32 - p), q)} adresses, moins celle du réseau et celle de broadcast : {_n(usable(p), q)} pour des machines.", f"- A /{p} has 2^{32 - p} = {_n(2 ** (32 - p), q)} addresses, minus the network's own and the broadcast: {_n(usable(p), q)} for machines."),
             (q.t(f"- {said} % de {_n(usable(p), q)} = {_n(n, q)}. ", f"- {said}% of {_n(usable(p), q)} = {_n(n, q)}. ") if share else "- ") + f"{_n(usable(p), q)} − {_n(n, q)} = {_n(left, q)}."]
    if g[0] and re.search(r"\b(?:first|premieres?)\b", f) and left:
        net = ipaddress.ip_network(f"{g[0][0][0]}/{p}", strict=False)
        lines.append(q.t(f"- Il reste de {net[n + 1]} à {net[-2]}. Compte aussi la passerelle, si elle n'est pas parmi les {_n(n, q)}.", f"- What is left goes from {net[n + 1]} to {net[-2]}. Count the gateway too, if it is not one of the {_n(n, q)}."))
        assert int(net[-2]) - int(net[n + 1]) + 1 == left
    return _say(q, lines, left, "powers of two")


def other_end(q):
    """"other end of a /30 link if my side is 10.0.0.9/30?", "10.12.0.4/31 on a point to point link, what are the two usable IPs"."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 1 or re.search(r"\b(?:broadcast|diffusion|route|ospf|bgp|ping)\b", f):
        return None
    ip, own = g[0][0]
    if own is not None and len(g[1]) == 1 and re.search(CHANGED, f):
        own = None
    p = own if own is not None else (g[1][0] if len(g[1]) == 1 else None)
    if p not in (30, 31) or own is not None and any(x != own for x in g[1]):
        return None  # "changing 10.0.0.1/30 to /31": two prefixes, and only one is asked about
    a, net = ipaddress.ip_address(ip), ipaddress.ip_network(f"{ip}/{p}", strict=False)
    two = [net[0], net[1]] if p == 31 else [net[1], net[2]]
    if re.search(r"\b(?:other|far|remote|opposite) (?:end|side|address|one|ip)\b|\b(?:l'autre|en face|autre (?:bout|cote|extremite|adresse))\b", f):
        if a not in two:
            return _say(q, [q.t(f"**{a} ne peut pas être ton côté** : dans {net}, les deux adresses de machines sont {two[0]} et {two[1]}.", f"**{a} cannot be your side**: in {net}, the two machine addresses are {two[0]} and {two[1]}.")], False, "ipaddress")
        o = two[1] if a == two[0] else two[0]
        return _say(q, [f"**{o}/{p}**", q.t(f"- {net} : {net[0]} à {net[-1]}." + (" La première est le réseau, la dernière la diffusion ; il reste deux adresses, la tienne et celle d'en face." if p == 30 else " Un /31 n'a que deux adresses, et les deux servent."),
                                                f"- {net}: {net[0]} to {net[-1]}." + (" The first is the network, the last the broadcast; two addresses are left, yours and the other end's." if p == 30 else " A /31 only has two addresses, and both are used."))], str(o), "ipaddress")
    if p == 31 and re.search(r"\b(?:usable|utilisables?|two|deux|which|quelles?)\b", f) and re.search(r"\bips?\b|\baddress\w*|\badresses?\b|\bhosts?\b", f):
        return _say(q, [q.t(f"**{two[0]} et {two[1]}** : les deux adresses du /31 servent.", f"**{two[0]} and {two[1]}**: both addresses of the /31 are used."),
                        q.t("- « Moins 2 » retire l'adresse du réseau et celle de diffusion. Sur un lien entre deux machines, elles ne servent à rien : la RFC 3021 les donne aux deux bouts.",
                            '- "Subtract 2" takes away the network and broadcast addresses. On a link between two machines neither is of any use: RFC 3021 gives them to the two ends.'),
                        q.t("- Les deux équipements doivent l'accepter ; sinon, prends un /30.", "- Both devices have to support it; if one does not, use a /30.")], [str(x) for x in two], "ipaddress", "https://www.rfc-editor.org/rfc/rfc3021")
    return None


def others_in_block(q):
    """"192.168.7.46/29 combien d'autres appareils si .46 est déjà pris par le routeur": the hosts of the block, less that one."""
    f = q.fold
    base, alone = _whole(q)
    if base is None or alone or not 8 <= base.prefixlen <= 30 or not re.search(r"\b(?:how many|combien d'|combien de)\b ?(?:other |more |autres? )(?:devices?|machines?|computers?|hosts?|pcs?|appareils?|postes?|hotes?)\b", f):
        return None
    a = ipaddress.ip_address(_given(q)[0][0][0])
    if a in (base[0], base[-1]) or re.search(LESS + r"|(?<![\w./])\d+(?![\w./]|\.\d)|\b(?:two|three|four|five|deux|trois|quatre|cinq)\b", re.sub(r"\d+(?:\.\d+){3}(?:/\d+)?|(?<!\w)\.\d+", " ", f)):
        return None
    n = usable(base.prefixlen)
    free = [str(x) for x in base.hosts() if x != a] if n <= 14 else []
    return _say(q, [q.t(f"**{_n(n - 1, q)}** : {base} a {_n(n, q)} adresses pour des machines, et {a} en prend une.", f"**{_n(n - 1, q)}**: {base} has {_n(n, q)} addresses for machines, and {a} takes one."),
                    q.t("- Restent ", "- Left: ") + (", ".join(free) if free else q.t(f"de {base[1]} à {base[-2]}, sans {a}", f"{base[1]} to {base[-2]}, without {a}")) + ".",
                    q.t(f"- {base[0]} désigne le réseau et {base[-1]} sert à la diffusion.", f"- {base[0]} names the network and {base[-1]} is for broadcast.")], n - 1, "ipaddress")


def bounds(q):
    """"192.168.11.34 avec masque 255.255.254.0, ça commence à 192.168.10 ou 192.168.11, et ça finit où": both ends of the network."""
    f = q.fold
    g = _given(q)
    if not g or not g[0] or not re.search(r"\b(?:starts?|begins?|commence\w*|debut\w*)\b.{0,80}?\b(?:ends?|finit|fini\w*|termine\w*|stops?|s'arrete)\b", f) or re.search(r"\b(?:dhcp|pool|lease|bail)\b", f):
        return None
    ip, own = g[0][0]
    if own is not None and len(g[0]) == len(g[1]) == 1 and re.search(CHANGED, f):
        g, own = ([(ip, None)], g[1]), None
    p = own if own is not None else (g[1][0] if len(set(g[1])) == 1 else None)
    if p is None or not 1 <= p <= 30 or any(own2 not in (None, p) for _, own2 in g[0]) or any(x != p for x in g[1]):
        return None
    net = ipaddress.ip_network(f"{ip}/{p}", strict=False)
    if any(ipaddress.ip_address(x) not in net for x, _ in g[0]):
        return None
    return _say(q, [q.t(f"**De {net[0]} à {net[-1]}** : le réseau est {net}, masque {net.netmask}.", f"**From {net[0]} to {net[-1]}**: the network is {net}, mask {net.netmask}."),
                    q.t(f"- Machines : {net[1]} à {net[-2]}, soit {_n(usable(p), q)}. {net[0]} désigne le réseau, {net[-1]} sert à la diffusion.", f"- Machines: {net[1]} to {net[-2]}, that is {_n(usable(p), q)}. {net[0]} names the network, {net[-1]} is for broadcast."),
                    q.t(f"- Le début se trouve en gardant les {p} premiers bits de {ip} et en mettant les autres à zéro.", f"- The start is found by keeping the first {p} bits of {ip} and setting the others to zero.")], str(net), "ipaddress")


def with_the_gateway(q):
    """"30 postes + la passerelle, je peux prendre un /27 ? sinon quoi au minimum": 31 addresses, and the mask they take."""
    f = q.fold
    m = re.search(r"\b(\d{1,5}) (?:[a-z]+ )?(?:machines?|hosts?|hotes?|pcs?|computers?|devices?|postes?|appareils?|ordinateurs?)\b(?: (?:chacun|each))? ?(?:\+|plus|and|et|avec|with|en plus de) ?(?:(?:the|la|le|its|sa|une?|a|one|1) )?(?:router|routeur|gateway|passerelle|box)\b", f)
    p = re.findall(r"(?<![\d.])/ ?(\d{1,2})\b", f)
    if not m or len(set(p)) != 1 or re.search(r"\b(?:how many|combien|each|chacune?|subnets|networks|reseaux|per)\b", f) or re.search(r"\b(?:\d{1,3}\.){3}\d", f) or not re.search(ASKED, f):
        return None
    more = re.findall(r"(?:,|\+|\bplus|\band|\bet|\bavec|\bwith) ?(une?|an?|one|the|la|le|1) (?:(?:wifi|wi-fi|network|reseau) )?(printers?|imprimantes?|switch|access point|borne|nas|servers?|serveurs?|phones?|telephones?|cameras?|tv|tele|scanner|console)\b", f)
    p, n = int(p[0]), int(m[1]) + 1 + len(more)
    if not 1 <= p <= 30 or re.findall(r"(?<![\d./])\d+(?![\d.])", f[:m.start()] + re.sub(r"/ ?\d{1,2}", " ", f[m.end():])):
        return None
    ok, best = usable(p) >= n, next(x for x in range(30, -1, -1) if usable(x) >= n)
    lines = [q.t(f"**{'Oui' if ok else 'Non'}{', tout juste' if ok and usable(p) == n else ''}** : {_n(int(m[1]), q)} + {n - int(m[1])} = {_n(n, q)} adresses à donner, et un /{p} en a {_n(usable(p), q)} (2^{32 - p} − 2).",
                 f"**{'Yes' if ok else 'No'}{', only just' if ok and usable(p) == n else ''}**: {_n(int(m[1]), q)} + {n - int(m[1])} = {_n(n, q)} addresses to give, and a /{p} has {_n(usable(p), q)} (2^{32 - p} − 2).")]
    mask = lambda x: ipaddress.ip_network(f"0.0.0.0/{x}").netmask  # noqa: E731
    if best != p:
        lines.append(q.t(f"- Le minimum est un **/{best}** (masque {mask(best)}), avec {_n(usable(best), q)} adresses.", f"- The minimum is a **/{best}** (mask {mask(best)}), with {_n(usable(best), q)} addresses."))
    lines.append(q.t(f"- Une imprimante, une borne Wi-Fi ou un téléphone prennent aussi une adresse{'' if usable(min(p, best)) - n > 5 else f' : avec un /{min(p, best) - 1}, tu serais tranquille'}.",
                     f"- A printer, an access point or a phone each take an address too{'' if usable(min(p, best)) - n > 5 else f': a /{min(p, best) - 1} would leave you room'}."))
    return _say(q, lines, ok, "powers of two")


def ping_of_mtu(q):
    """"MTU 1500, how big can the ping data be without fragmenting?"."""
    f = q.fold
    m = re.search(r"\bmtu(?: (?:of|is|de|a|est|=|at|set to|est de|est a))? ?[:=]? ?(\d{3,5})\b|\b(\d{3,5}) (?:bytes? |octets? )?(?:de )?mtu\b", f)
    if not m or not re.search(r"\bping\b", f) or not re.search(r"\b(?:size|big|large\w*|max\w*|taille|gros\w*|grand\w*|payload|data|donnees|-s|value|valeur|how much|combien)\b", f) or not re.search(ASKED, f):
        return None
    if re.search(r"\b(?:tunnel|wireguard|vpn|vxlan|gre|ipsec|pppoe|overhead|fails?|works?|passe\w*|echoue\w*|error|erreur|too long|mss|(?<!no )(?<!without )(?<!sans )options?)\b", f) or len(re.findall(r"(?<![\w./-])\d{3,5}\b", f)) != 1:
        return None
    mtu = int(m[1] or m[2])
    if not 576 <= mtu <= 9216:
        return None
    v6 = bool(re.search(V6, f))
    v, h = (6, 40) if v6 else (4, 20)
    n = mtu - h - 8
    lines = [q.t(f"**{n} octets** : {mtu} − {h} (en-tête IPv{v}) − 8 (en-tête ICMP).", f"**{n} bytes**: {mtu} − {h} (IPv{v} header) − 8 (ICMP header)."),
             q.t(f"- Linux : `ping {'-6 ' if v6 else ''}-M do -s {n} ADRESSE` ; Windows : `ping {'-6 ' if v6 else '-f '}-l {n} ADRESSE` ; macOS : `{'ping6 -D' if v6 else 'ping -D'} -s {n} ADRESSE`.", f"- Linux: `ping {'-6 ' if v6 else ''}-M do -s {n} ADDRESS`; Windows: `ping {'-6 ' if v6 else '-f '}-l {n} ADDRESS`; macOS: `{'ping6 -D' if v6 else 'ping -D'} -s {n} ADDRESS`."),
             q.t(f"- Un octet de plus ({n + 1}) doit être refusé, si toute la route a cette MTU.", f"- One more byte ({n + 1}) must be refused, if the whole path has that MTU.") if not v6 else ""]
    if not v6:
        lines.append(q.t(f"- En IPv6, l'en-tête en prend 40 : {mtu - 48} octets.", f"- In IPv6 the header takes 40: {mtu - 48} bytes."))
    return _say(q, lines, n, "subtraction", "https://man7.org/linux/man-pages/man8/ping.8.html")


READERS = (last_of_six, other_end, others_in_block, bounds, with_the_gateway, reserved_address, nth_block, bits_for_networks, shared_prefix, apart, covered, left_after, ping_of_mtu)
