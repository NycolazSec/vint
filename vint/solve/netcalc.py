"""Network arithmetic: addresses and masks, sizes and fragments, latency, counts of links.

IPv4 and IPv6 results come from Python's ipaddress and are computed a second
time on the bits themselves. Every number used comes from the question; the
few conventions (headers without options) are said.
"""
import difflib
import ipaddress
import math
import re
from fractions import Fraction as F

from vint.family import fold
from vint.solve.base import S, Statement, need
from vint.solve.expr import written
from vint.tools import TUNNELS
from vint.solve.num import UNITS, best_data, best_rate, duration, fmt, in_unit, number, quantities

IP = r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)"
CIDR = re.compile(IP + r"(?:\s?/\s?(\d{1,2})(?!\d|\.\d))?")
IP6 = re.compile(r"(?<![\w:])((?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?::?[0-9a-f]{1,4})*|(?:[0-9a-f]{1,4}:){1,7}:|::(?:[0-9a-f]{1,4}:?)*)(?:/(\d{1,3}))?", re.I)
PREFIX = re.compile(r"(?<![\w.])/\s?(\d{1,3})(?!\d|\.\d)")


def w(v, q):
    return fmt(F(v), q.lang)


def net_of(ip, p):
    """The network, computed by ipaddress and again on the bits."""
    n = ipaddress.ip_network(f"{ip}/{p}", strict=False)
    size = n.max_prefixlen
    bits = int(ipaddress.ip_address(ip))
    low = bits >> (size - p) << (size - p)
    assert int(n.network_address) == low and int(n.broadcast_address) == low | (1 << (size - p)) - 1
    return n


def usable(p):
    return {32: 1, 31: 2}.get(p, 2 ** (32 - p) - 2)


def is_mask(s):
    try:
        v = int(ipaddress.IPv4Address(s))
    except ValueError:
        return None
    b = f"{v:032b}"
    return b.count("1") if "01" not in b else None


def is_wildcard(s):
    try:
        v = int(ipaddress.IPv4Address(s))
    except ValueError:
        return None
    b = f"{v:032b}"
    return b.count("0") if "10" not in b and v else None


ASK = {"broadcast": r"broadcast|diffusion", "network": r"adresse (?:de |du )?reseau|a quel (?:reseau|sous-reseau)|dans quel (?:reseau|sous-reseau)|quel (?:est le )?(?:reseau|sous-reseau)|network address|(?:what|which) (?:network|subnet)|appartient|belong",
       "first": r"premi(?:er|ere)s?(?: et (?:la |le |les )?derni(?:er|ere)s?)? (?:adresse|ip|machine|hote|utilisable)|first(?: and (?:the )?last)? (?:usable|host|address|ip)", "last": r"derni(?:er|ere)s?(?: et (?:la |le |les )?premi(?:er|ere)s?)? (?:adresse|ip|machine|hote|utilisable)|last(?: and (?:the )?first)? (?:usable|host|address|ip)", "range": r"\bplage|\brange\b", "wildcard": r"masque inverse|masque generique|wildcard|inverse mask",
       "mask": r"\bmasque\b|\bmask\b|netmask", "hosts": r"\bhotes?\b|\bhosts?\b|\bmachines?\b|\bpostes?\b|adresses? (?:ip )?utilisables?|usable|\bequipements?\b|\bdevices?\b|\bordinateurs?\b|\bclients\b",
       "addresses": r"combien d'(?:adresses|ips?\b)|how many (?:ip )?addresses|how many ips?\b|nombre d'adresses|adresses (?:au total|en tout)|total (?:number of )?addresses", "prefix": r"\ben /(?! ?\d)|\bin /(?! ?\d)|\bprefixe?\b|notation cidr|\bcidr\b|longueur de prefixe|prefix length|\bslash\b"}


ASKING = r"\?|\b(?:quel(?:le)?s?|combien|calcul\w*|donne\w*|trouve\w*|indique\w*|determine\w*|convert\w*|liste\w*|montre\w*|what|which|how|give|find|compute|calculate|list|show|tell)\b"


def asked(t):
    """The part of the question that asks: its questions and requests, not the values it gives.

    In "- Masque : 255.255.255.0 … Quel est le problème ?" the mask is data, not what is asked;
    "les ordinateurs de mon réseau" in a statement asks for no count of hosts either. A question
    without any such sentence ("broadcast de 10.0.0.0/8") is read whole."""
    parts = [fold(x) for x in re.split(r"(?<=[.?!:;])\s+|\n+", t) if x.strip()]
    ask = [x for x in parts if re.search(ASKING, x)]
    return " ".join(ask) if ask else fold(t)


# words that ask for a prefix's description and nothing more: "calcule le réseau de 10.20.30.40/27", "details of 10.0.0.0/8"
PLAIN = set("""calcule calculer calcules calculez calcul donne donner donnez moi me le la les l de du des d un une au sur pour of the for on a an give show get find compute calculate
trouve trouver determine analyse analyser analyze detail details detaille detailler decris decrire describe info infos information informations reseau reseaux sous network subnet
adresse adressage address addressing ip ipv4 cidr prefixe prefix bloc block est c quoi quel quelle what which is s il te vous plait stp svp please merci thanks""".split())


def described(q, ip, p):
    """All there is to say of one prefix, for a message that asks for nothing else."""
    lang, net, u = q.lang, net_of(ip, p), usable(p)
    lines = [q.t(f"Adresse réseau : **{net.network_address}** (réseau {net})", f"Network address: **{net.network_address}** (network {net})"),
             q.t(f"Masque : **{net.netmask}** ; masque inverse : {net.hostmask}", f"Mask: **{net.netmask}**; wildcard mask: {net.hostmask}")]
    if p < 31:
        lines += [q.t(f"Adresse de broadcast : **{net.broadcast_address}**", f"Broadcast address: **{net.broadcast_address}**"),
                  q.t(f"Adresses utilisables : de **{net[1]}** à **{net[-2]}**, soit 2^(32 − {p}) − 2 = **{w(u, q)}** hôtes", f"Usable addresses: **{net[1]}** to **{net[-2]}**, 2^(32 − {p}) − 2 = **{w(u, q)}** hosts")]
    elif p == 31:
        lines.append(q.t(f"Liaison point à point (RFC 3021) : {net[0]} et {net[1]} sont utilisables, sans broadcast.", f"Point-to-point link (RFC 3021): {net[0]} and {net[1]} are usable, with no broadcast."))
    else:
        lines.append(q.t("Une seule adresse, sans broadcast.", "A single address, with no broadcast."))
    return S("subnet", lang, *lines, value=str(net), method="ipaddress", checked="recomputed on the bits", data={"network": str(net), "prefix": p})


def addressing(q):
    f, lang, t = q.fold, q.lang, q.text
    ips = [(m.group(1), int(m.group(2)) if m.group(2) else None) for m in CIDR.finditer(t)]
    if any(any(int(x) > 255 for x in ip.split(".")) for ip, _ in ips):
        bad = next(ip for ip, _ in ips if any(int(x) > 255 for x in ip.split(".")))
        return S("subnet", lang, q.t(f"**{bad} n'est pas une adresse IPv4** : chaque nombre va de 0 à 255.", f"**{bad} is not an IPv4 address**: each number goes from 0 to 255."), method="ipaddress")
    if any(p is not None and p > 32 for _, p in ips):
        return S("subnet", lang, q.t("**Ce préfixe n'existe pas** en IPv4 : il va de /0 à /32.", "**That prefix does not exist** in IPv4: it goes from /0 to /32."), method="ipaddress")
    masks = [(ip, is_mask(ip)) for ip, p in ips if p is None and ip.startswith(("255.", "254.", "252.", "248.", "240.", "224.", "192.0.0.0", "128.0.0.0")) and is_mask(ip) is not None]
    hosts_ip = [(ip, p) for ip, p in ips if ip not in {m for m, _ in masks}]
    bare = [int(x) for x in PREFIX.findall(re.sub(IP + r"\s?/\s?\d{1,2}", " ", t))]
    if any(x > 32 for x in bare) or IP6.search(t) or bare and re.search(r"\bipv6\b", f) and not hosts_ip:
        return ipv6(q)
    want = [k for k, p in ASK.items() if re.search(p, asked(t))]
    if len(ips) == 1 and ips[0][1] is None and not bare and re.search(r"\bvalid|\bcorrect|\bpossible\b|\bexist", f) and re.search(r"\bmasque|\bmask", f):
        ip, bits = ips[0][0], f"{int(ipaddress.IPv4Address(ips[0][0])):032b}"
        pre = is_mask(ip)
        shown = ".".join(bits[i:i + 8] for i in range(0, 32, 8))
        return S("subnet", lang, (q.t(f"**Oui** : c'est un /{pre}.", f"**Yes**: it is a /{pre}.") if pre is not None else q.t("**Non**.", "**No**.")),
                 q.t(f"En binaire : {shown}. Un masque est une suite de 1 puis une suite de 0{'' if pre is not None else ', ce qui n' + chr(39) + 'est pas le cas ici'}.", f"In binary: {shown}. A mask is a run of 1s then a run of 0s{'' if pre is not None else ', which is not the case here'}."), value=pre, method="bits")
    prefixes = [p for _, p in hosts_ip if p is not None] or [p for _, p in masks] or bare
    p = prefixes[0] if prefixes else None
    N = lambda s: re.search(s, f)  # noqa: E731

    # two addresses: the same network?
    if len(hosts_ip) >= 2 and N(r"meme (?:sous-)?reseau|meme /\s?\d|meme prefixe|same (?:sub)?net|same /\s?\d|same prefix|meme segment|se (?:voir|joindre|parler) (?:directement|sans routeur)|sans (?:passer par un )?routeur|directly reach|without a router"):
        pre = p if p is not None else None
        if pre is None:
            return need("subnet", lang, "le masque ou le préfixe", "the mask or prefix", "ipaddress")
        ps = [x if x is not None else pre for _, x in hosts_ip[:2]]
        nets = [net_of(ip, x) for (ip, _), x in zip(hosts_ip, ps)]
        same = nets[0] == nets[1]
        a, b = hosts_ip[0][0], hosts_ip[1][0]
        if ps[0] != ps[1]:
            return two_masks(q, a, b, nets, talk=not N(r"meme (?:sous-)?reseau|meme prefixe|same (?:sub)?net|same prefix"))
        return S("subnet", lang, (q.t("**Oui**", "**Yes**") if same else q.t("**Non**", "**No**")) + q.t(f" : {a} est dans {nets[0]} et {b} est dans {nets[1]}.", f": {a} is in {nets[0]} and {b} is in {nets[1]}."),
                 q.t("Elles se parlent directement, sans routeur.", "They talk directly, without a router.") if same else q.t("Il faut un routeur entre les deux.", "A router is needed between them."), value=same, method="ipaddress", checked="recomputed on the bits")
    # a point in a network
    if len(hosts_ip) >= 2 and N(r"appartient|fait partie|dans le reseau|belong|part of|inside|contient|contains|\b(?:is|est|est-ce que|se trouve)\b[^?!]*\b(?:in|within|dans)\b"):
        inside = [x for x in hosts_ip if x[1] is not None]
        single = [x for x in hosts_ip if x[1] is None]
        if len(inside) == 1 and single:
            n = net_of(*inside[0])
            ip = ipaddress.ip_address(single[0][0])
            ok = ip in n
            if ok and n.prefixlen < 31 and ip in (n.network_address, n.broadcast_address) and N(r"usable|utilisable|assign|attribu|\bhosts?\b|\bhotes?\b|machine|configur|\bdonner\b|\bgive\b"):
                end = ip == n.network_address
                return S("subnet", lang, q.t(f"**Non** : {ip} est dans {n}, mais c'est son adresse {'de réseau' if end else 'de diffusion (broadcast)'}. Aucune machine ne la porte.",
                                             f"**No**: {ip} is in {n}, but it is its {'network' if end else 'broadcast'} address. No machine can have it."),
                         q.t(f"Hôtes : {n[1]} à {n[-2]}.", f"Hosts: {n[1]} to {n[-2]}."), value=False, method="ipaddress", checked="recomputed on the bits")
            return S("subnet", lang, (q.t("**Oui**", "**Yes**") if ok else q.t("**Non**", "**No**")) + q.t(f" : {n} va de {n.network_address} à {n.broadcast_address}, et {single[0][0]} est {'dedans' if ok else 'en dehors'}.",
                                                                                                    f": {n} goes from {n.network_address} to {n.broadcast_address}, and {single[0][0]} is {'inside' if ok else 'outside'}."), value=ok, method="ipaddress", checked="recomputed on the bits")
    # an address and a bare prefix: "is 192.168.10.64 an address I can give to my PC, with a /26?"
    if len(hosts_ip) == 1 and hosts_ip[0][1] is None and len(bare) == 1 and not masks and bare[0] < 31 and N(r"usable|utilisable|\bassign|\battribu|\bdonner\b|\bgive\b|\bvalide?\b") and N(r"\b(?:is|can|could|est|est-ce|peux|peut|puis-je|may)\b") and not N(r"\b(?:how many|combien|which|quelles?|quels?|what)\b"):
        n, ip = net_of(hosts_ip[0][0], bare[0]), ipaddress.ip_address(hosts_ip[0][0])
        end = ip == n.network_address
        return S("subnet", lang, (q.t(f"**Non** : dans un /{bare[0]}, {ip} est l'adresse {'de réseau' if end else 'de diffusion (broadcast)'} de {n}. Aucune machine ne la porte.", f"**No**: in a /{bare[0]}, {ip} is the {'network' if end else 'broadcast'} address of {n}. No machine can have it.")
                                  if ip in (n.network_address, n.broadcast_address) else q.t(f"**Oui** : {ip} est une adresse de machine de {n}.", f"**Yes**: {ip} is a host address of {n}.")),
                 q.t(f"Hôtes : {n[1]} à {n[-2]}.", f"Hosts: {n[1]} to {n[-2]}."), value=ip not in (n.network_address, n.broadcast_address), method="ipaddress", checked="recomputed on the bits")
    # so many machines on a /p: is there room?
    if (room := capacity(q, f, p, bare, hosts_ip)) is not None:
        return room
    # two networks: do they overlap?
    if len([1 for _, x in hosts_ip if x is not None]) >= 2 and N(r"chevauch|recouvr|overlap|en conflit"):
        a, b = [net_of(*x) for x in hosts_ip if x[1] is not None][:2]
        ok = a.overlaps(b)
        return S("subnet", lang, (q.t("**Oui**", "**Yes**") if ok else q.t("**Non**", "**No**")) + f" : {a} = {a.network_address} – {a.broadcast_address} ; {b} = {b.network_address} – {b.broadcast_address}.", value=ok, method="ipaddress")
    # summary of several networks
    if len([1 for _, x in hosts_ip if x is not None]) == 2 and re.search(r"/\d{1,2} (?:through|thru|up to|jusqu'a|jusqu'au) (?:the )?\d", f):
        return None  # the networks between the two count as well: vint/solve/figures.py one_block
    if len([1 for _, x in hosts_ip if x is not None]) >= 2 and N(r"agreg|resum|summari|supernet|aggregat|super-?reseau|regroup|\bcouvr|\bcover|\benglob|\bcontain(?:s|ing)? (?:all|both|them)|qui contient"):
        nets = [net_of(*x) for x in hosts_ip if x[1] is not None]
        k = nets[0]
        while not all(n.subnet_of(k) for n in nets):
            k = k.supernet()
        exact = sum(n.num_addresses for n in ipaddress.collapse_addresses(nets)) == k.num_addresses
        return S("subnet", lang, f"**{k}**", q.t("Il couvre exactement ces réseaux." if exact else "Il couvre aussi des adresses qui ne sont pas dans ta liste.", "It covers exactly these networks." if exact else "It also covers addresses that are not in your list."), value=str(k), method="ipaddress")

    if len(ips) == 1 and p is not None and hosts_ip and set(re.findall(r"[a-z0-9]+", fold(CIDR.sub(" ", t)))) <= PLAIN:
        return described(q, ips[0][0], p)

    # cutting a network in /q
    small = [x for x in bare if p is None or True]
    fits = subnets_with_hosts(q, hosts_ip)
    if fits is not None:
        return fits
    cut = N(r"combien de (?:sous-reseaux|/ ?\d+|reseaux)|how many (?:subnets|/ ?\d+|networks)|decoup|\bcoup(?:e|er|es|ez)\b|divis|\bdivid|\bsplit|\bcut\b|contient-il de /|fit (?:in|into)")
    if cut:
        whole = next((x for x in hosts_ip if x[1] is not None), None)
        if whole and bare:
            big, sub = whole[1], bare[0]
        elif len(bare) >= 2:
            big, sub = min(bare[:2]), max(bare[:2])
        else:
            big = sub = None
        # "combien de /24 dans un /26": the one counted is the first, and a bigger network is not in a smaller one
        counted = re.search(r"(?:combien de|how many)(?: [a-z-]+){0,3} /\s?(\d{1,2})(?!\d)", f)
        if counted and big is not None and sub is not None and sub != big and int(counted.group(1)) == min(big, sub) and not re.search(r"\b(?:il|ils|faut|needed|to make|make up|to cover|couvrir|former?|form|equiv\w*)\b", f):
            a, b = min(big, sub), max(big, sub)
            return S("subnet", lang, q.t(f"**Aucun** : un /{a} est plus grand qu'un /{b}, il n'y tient pas.", f"**None**: a /{a} is bigger than a /{b}, it does not fit in it."),
                     q.t(f"C'est l'inverse : un /{a} contient {w(2 ** (b - a), q)} réseaux /{b}.", f"It is the other way round: a /{a} holds {w(2 ** (b - a), q)} /{b} networks."), value=F(0), method="powers of two")
        if big is not None and sub is not None and sub >= big:
            n, out = 2 ** (sub - big), left_out(f)
            if out is None or out >= n:
                return None  # something is to be left out, and how much is not clear
            lines = [q.t(f"Un /{big} contient **{w(n, q)}** réseaux /{sub} : 2^({sub} − {big}) = {w(n, q)}.", f"A /{big} holds **{w(n, q)}** /{sub} networks: 2^({sub} − {big}) = {w(n, q)}.")]
            if out:
                lines = [q.t(f"**{w(n - out, q)}** : un /{big} contient {w(n, q)} réseaux /{sub} (2^({sub} − {big})), moins {w(out, q)} laissé{'s' if out > 1 else ''} de côté.",
                             f"**{w(n - out, q)}**: a /{big} holds {w(n, q)} /{sub} networks (2^({sub} − {big})), less the {w(out, q)} left out.")]
                n -= out
            if "hosts" in want or "addresses" in want:
                u = usable(sub)
                lines.append(q.t(f"Chacun a {w(u, q)} hôtes utilisables, soit **{w(n * u, q)}** au total.", f"Each has {w(u, q)} usable hosts, **{w(n * u, q)}** in total."))
            if whole and not out:
                net = net_of(*whole)
                import itertools
                first = [str(x) for x in itertools.islice(net.subnets(new_prefix=sub), 3)]
                lines.append(q.t("Les premiers : ", "The first ones: ") + ", ".join(first) + ("…" if n > 3 else "") + ".")
            return S("subnet", lang, *lines, value=F(n), method="powers of two")
        m = re.search(r"(?:en|into|in|de|creer|faire|obtenir|make|create|need) (?:au moins |at least )?(\d+) (?:(?:equal|even|smaller|identical|same[- ]sized?|equally sized|petits) )?(?:sous-reseaux|subnets|reseaux|networks|parts|parties|blocs|blocks)", f) or whole and re.search(r"(?:en|into|in) (\d+)(?: (?:egaux|equal|morceaux|pieces|blocs|blocks))?\s*[.?!]?\s*$", f)
        if m and (big is None and p is not None or whole) and not counts_left(t, m.group(1)):
            k, base = int(m.group(1)), whole[1] if whole else p
            if k < 1:
                return None
            b = math.ceil(math.log2(k)) if k > 1 else 0
            if base + b > 32:
                return S("subnet", lang, q.t(f"**Impossible** : un /{base} ne peut pas être coupé en {k} sous-réseaux.", f"**Impossible**: a /{base} cannot be cut into {k} subnets."), method="powers of two")
            u = usable(base + b)
            listed = ""
            if whole:
                import itertools
                nets = [str(x) for x in itertools.islice(net_of(*whole).subnets(new_prefix=base + b), min(k, 16))]
                listed = ", ".join(nets) + ("…" if k > 16 else "")
            return S("subnet", lang, q.t(f"Des **/{base + b}** : il faut {b} bits, car 2^{b} = {2 ** b} ≥ {k}.", f"**/{base + b}** each: {b} bits are needed, since 2^{b} = {2 ** b} ≥ {k}."), listed, q.t(f"Chacun a **{w(u, q)}** hôtes utilisables.", f"Each has **{w(u, q)}** usable hosts."), value=base + b, method="powers of two")
    m = re.search(r"(?:combien de|how many) bits.*?(?:creer|avoir|faire|obtenir|create|make|for|pour|get) (\d+) (?:sous-reseaux|subnets|reseaux|networks)", f)
    if m:
        k = int(m.group(1))
        b = math.ceil(math.log2(k)) if k > 1 else 0
        return S("subnet", lang, q.t(f"**{b} bits** : 2^{b} = {2 ** b} ≥ {k}.", f"**{b} bits**: 2^{b} = {2 ** b} ≥ {k}."), value=F(b), method="powers of two")
    # size needed for n hosts
    m = re.search(r"(?<![\w./])(\d[\d ]*)\s+(?:\w+ )?(?:hotes?|hosts?|machines?|postes?|equipements?|devices?|ordinateurs?|computers?|adresses?|addresses|clients?|serveurs?|servers?|imprimantes|printers|cameras?|telephones|phones|utilisateurs|users|appareils|tablettes?|tablets?|laptops?|pcs?|tills?|caisses|imprimantes|printers|consoles|capteurs|sensors|eleves|students|employes|employees|bornes)", re.sub(IP + r"(?:\s?/\s?\d+)?", " ", f))
    # "network" alone is no question of size: "two servers ... leave the network out of it"
    about = lambda x: re.search(r"\breseau\b|\bnetwork\b", x) and (re.search(r"\bquel|\bwhat|\bwhich|\bcombien|\bplus petit|\bsmallest|\bfaut|\bneed|how", x) or m and m.group(0) in x)
    if m and not N(r"prefix|masque|\bmask\b|sous-reseau|subnet|/ ?combien|\bcidr\b|slash|\bbits\b") and not any(about(x) for x in re.split(r"[.?!;](?:\s|$)", f)):
        m = None
    if m and p is None and not hosts_ip and N(r"prefix|masque|\bmask\b|sous-reseau|subnet|\breseau\b|\bnetwork\b|/ ?combien|\bcidr\b|slash|\bbits\b") and (N(r"\bquel|\bwhat|\bwhich|\bcombien|\bplus petit|\bsmallest|\bfaut|\bneed|how") or "?" in t and len(t.split()) <= 8):
        n = int(m.group(1).replace(" ", ""))
        if not 1 <= n <= 2 ** 32 - 2:
            return None
        pre = next(x for x in range(32, -1, -1) if usable(x) >= n)
        mask = ipaddress.ip_network(f"0.0.0.0/{pre}").netmask
        less = q.t(f"Un /{pre + 1} n'en offrirait que {w(usable(pre + 1), q)}.", f"A /{pre + 1} would only give {w(usable(pre + 1), q)}.") if pre < 32 else ""
        return S("subnet", lang, q.t(f"Un **/{pre}** (masque {mask}) : {w(usable(pre), q)} hôtes utilisables pour {w(n, q)} machines.", f"A **/{pre}** (mask {mask}): {w(usable(pre), q)} usable hosts for {w(n, q)} machines."), less, value=pre, method="powers of two")
    # a mask to a prefix, and back
    if masks and not hosts_ip and (set(want) & {"prefix", "mask", "wildcard", "hosts", "addresses"} or re.search(r"cidr|convert", f)):
        ip, pre = masks[0]
        wild = ipaddress.ip_network(f"0.0.0.0/{pre}").hostmask
        if "wildcard" in want:
            return S("subnet", lang, f"**{wild}**", q.t(f"On retire {ip} de 255.255.255.255.", f"Subtract {ip} from 255.255.255.255."), value=str(wild), method="ipaddress")
        if "hosts" in want or "addresses" in want:
            u = 2 ** (32 - pre) if "addresses" in want and "hosts" not in want else usable(pre)
            return S("subnet", lang, f"**{w(u, q)}** (/{pre})", value=F(u), method="powers of two")
        return S("subnet", lang, f"{ip} = **/{pre}**", q.t(f"Ce masque a {pre} bits à 1.", f"This mask has {pre} bits set."), value=pre, method="ipaddress")
    if masks and not hosts_ip:
        return None
    wild_in = [(ip, is_wildcard(ip)) for ip, x in ips if x is None and ip.startswith("0.")]
    if wild_in and wild_in[0][1] is not None and set(want) & {"wildcard", "mask", "prefix"}:
        pre = wild_in[0][1]
        return S("subnet", lang, f"{wild_in[0][0]} = **/{pre}** ({ipaddress.ip_network(f'0.0.0.0/{pre}').netmask})", value=pre, method="ipaddress")
    if p is not None and len(bare) == 1 and not hosts_ip and (m := re.search(r"\b(\d+) (?:ou|or) (\d+)\b", f)) and {int(m.group(1)), int(m.group(2))} == {2 ** (32 - p), usable(p)}:  # "un /26, ça fait 62 ou 64 machines ?"
        n, u = 2 ** (32 - p), usable(p)
        return S("subnet", lang, q.t(f"**{w(u, q)} machines** : un /{p} contient 2^(32 − {p}) = {w(n, q)} adresses, moins celle du réseau et celle du broadcast.", f"**{w(u, q)} machines**: a /{p} holds 2^(32 − {p}) = {w(n, q)} addresses, minus the network's and the broadcast."), value=F(u), method="powers of two", checked="recomputed on the bits")
    # a count in the same sentence that nothing above has used: more is asked than this reads, so leave it
    here = next((x for x in re.split(r"(?<=[.?!])\s+(?=[A-ZÀ-Ý])", t) if CIDR.search(x) or PREFIX.search(x)), t)
    if counts_left(here) or re.search(r"\bports?\b|\bscan|\bouverts?\b|\bopen\b|allume|\bturned on\b|en ligne\b|\bonline\b|\bup\b", fold(here)):
        return None
    if p is None:
        if hosts_ip and (set(want) & {"broadcast", "network", "first", "last", "range"} or "hosts" in want and re.search(r"combien|how many", f) and hosts_ip[0][0].endswith(".0")) and N(r"quel|what|which|calcul|donne|find|give|\?") and not N(r"c'est quoi|qu'est-ce|a quoi sert|what is an?\b"):
            return need("subnet", lang, "le masque ou le préfixe (par exemple /24)", "the mask or prefix (for example /24)", "ipaddress", {"address": hosts_ip[0][0]})
        return None
    if not want or not N(r"\?|quel|combien|what|which|how|calcul|donne|find|give|convert|determine"):
        return None
    if not hosts_ip and not re.search(r"masque|mask|hote|host|adresse|address|machine|prefix|cidr|wildcard|poste|equipement|device|\bips?\b|usable|utilisable", f):
        return None
    net = net_of(hosts_ip[0][0], p) if hosts_ip else ipaddress.ip_network(f"0.0.0.0/{p}")
    u = usable(p)
    lines, value = [], None

    def line(fr, en, v):
        nonlocal value
        lines.append(q.t(fr, en))
        value = v if value is None else value

    if hosts_ip:
        if "network" in want:
            line(f"Adresse réseau : **{net.network_address}** (réseau {net})", f"Network address: **{net.network_address}** (network {net})", str(net))
        if "broadcast" in want:
            if p >= 31:
                line(f"Un /{p} n'a **pas d'adresse de broadcast**.", f"A /{p} has **no broadcast address**.", None)
            else:
                line(f"Adresse de broadcast : **{net.broadcast_address}** (réseau {net})", f"Broadcast address: **{net.broadcast_address}** (network {net})", str(net.broadcast_address))
        lo, hi = (net[0], net[-1]) if p >= 31 else (net[1], net[-2])
        if "first" in want and "last" in want or "range" in want:
            line(f"Adresses utilisables : de **{lo}** à **{hi}**", f"Usable addresses: **{lo}** to **{hi}**", str(lo))
        elif "first" in want:
            line(f"Première adresse utilisable : **{lo}** (réseau {net})", f"First usable address: **{lo}** (network {net})", str(lo))
        elif "last" in want:
            line(f"Dernière adresse utilisable : **{hi}** (réseau {net})", f"Last usable address: **{hi}** (network {net})", str(hi))
    if "wildcard" in want:
        line(f"Masque inverse d'un /{p} : **{net.hostmask}**", f"Wildcard mask of a /{p}: **{net.hostmask}**", str(net.hostmask))
    elif "mask" in want and not (bare and hosts_ip) and not (masks and N(r"avec (?:un|le) masque|with (?:a|the) mask")) and not N(r"avec (?:un|le) masque|with (?:a |the )?mask"):
        line(f"Masque d'un /{p} : **{net.netmask}**", f"Mask of a /{p}: **{net.netmask}**", str(net.netmask))
    if "addresses" in want and not N("utilisables|usable|hotes|hosts"):
        line(f"Un /{p} contient 2^(32 − {p}) = **{w(2 ** (32 - p), q)}** adresses", f"A /{p} holds 2^(32 − {p}) = **{w(2 ** (32 - p), q)}** addresses", F(2 ** (32 - p)))
        if p < 31:
            lines.append(q.t(f"dont {w(u, q)} utilisables (sans l'adresse réseau ni le broadcast).", f"{w(u, q)} of them usable (without the network and broadcast addresses)."))
    elif ("hosts" in want or "addresses" in want) and (N(r"combien|how many|nombre|number|utilisables|usable") or not lines):
        if p >= 31:
            line(f"Un /{p} : **{u}** adresse{'s' if u > 1 else ''} utilisable{'s' if u > 1 else ''}" + (" (liaison point à point, RFC 3021)" if p == 31 else " (une seule machine)"), f"A /{p}: **{u}** usable address{'es' if u > 1 else ''}" + (" (point-to-point link, RFC 3021)" if p == 31 else " (a single host)"), F(u))
        else:
            line(f"Un /{p} : 2^(32 − {p}) − 2 = **{w(u, q)}** hôtes utilisables", f"A /{p}: 2^(32 − {p}) − 2 = **{w(u, q)}** usable hosts", F(u))
            lines.append(q.t("On retire 2 adresses : celle du réseau et celle du broadcast.", "2 addresses are taken off: the network's and the broadcast."))
    if not lines:
        return None
    return S("subnet", lang, *lines, value=value, method="ipaddress", checked="recomputed on the bits", data={"network": str(net) if hosts_ip else None, "prefix": p})


def capacity(q, f, p, bare, hosts_ip):
    """"Can I put 30 machines in a /27?", "is a /28 enough for 20 devices?": the usable addresses against the count."""
    if p is None or len(bare) > 1 or len(hosts_ip) > 1 or not re.search(r"\b(?:fit|put|have|connect|plug|enough|hold|room|passe|passer|passent|works?|marche|big enough|tiennent|tenir|rentrent|rentrer|loger|mettre|brancher|suffit|suffisant|suffisants?|assez|avoir|place)\b", f):
        return None
    if not re.search(r"\b(?:can|could|is|will|does|do|est|est-ce|peux|peut|peut-on|puis-je|suffit|passe|marche)\b", f) or re.search(r"\b(?:how many|combien|which|quel\w*|what|split|divid\w*|decoup\w*|subnets|sous-reseaux|each|chacun)\b", f):
        return None
    counts = re.findall(rf"(?<![\w./])(\d+|{'|'.join(SOME)}) (?:[a-z]+ )?(?:{HOSTS[3:-1]}|routers?|routeurs?|switchs?|switches|printers?|imprimantes?|things|gens|people|personnes)\b", f)
    counts = [int(x) if x.isdigit() else SOME[x] for x in counts if x not in ("un", "une", "one")]
    if len(counts) != 1:
        return None
    n, u, lang = counts[0], usable(p), q.lang
    ok = n <= u
    if p >= 31:
        why = q.t("les deux adresses d'un /31 servent sur une liaison point à point (RFC 3021), sans adresse de réseau ni de broadcast à retirer.", "both addresses of a /31 are used on a point-to-point link (RFC 3021): no network or broadcast address is taken off.") if p == 31 else q.t("un /32 est une seule adresse.", "a /32 is a single address.")
    else:
        why = q.t(f"un /{p} a 2^(32 − {p}) − 2 = **{w(u, q)}** adresses utilisables.", f"a /{p} has 2^(32 − {p}) − 2 = **{w(u, q)}** usable addresses.")
    fits = next((x for x in range(30, -1, -1) if usable(x) >= n + 1), None)
    more = (q.t("Le routeur en prend une aussi : il n'en resterait pas pour lui.", "The router takes one too: none would be left for it.") if ok and n == u and p < 31 else
            q.t(f"Il faut au moins un **/{fits}** ({w(usable(fits), q)} adresses, routeur compris).", f"It takes a **/{fits}** at least ({w(usable(fits), q)} addresses, the router included).") if not ok and fits is not None else "")
    return S("subnet", lang, (q.t("**Oui** : ", "**Yes**: ") if ok else q.t("**Non** : ", "**No**: ")) + why, *([more] if more else []), value=ok, method="powers of two", checked="recomputed on the bits")


def two_masks(q, a, b, nets, talk):
    """Two addresses with masks of their own: each one decides with its own whether the other is on its link. "Can they
    talk without a router?" is yes when both do; "are they in the same network?" is about the networks themselves."""
    ab, ba = ipaddress.ip_address(b) in nets[0], ipaddress.ip_address(a) in nets[1]
    direct, lang = ab and ba, q.lang
    why = (q.t(f"{a} cherche {b} sur son lien ({nets[0]} le contient) et {b} fait de même ({nets[1]} contient {a}).", f"{a} looks for {b} on its own link ({nets[0]} holds it) and {b} does the same ({nets[1]} holds {a}).") if direct else
           q.t(f"{a if ab else b} voit l'autre sur son lien, mais {b if ab else a} l'envoie à sa passerelle : cela ne marche pas dans les deux sens.", f"{a if ab else b} sees the other on its link, but {b if ab else a} sends to its gateway: it does not work both ways.") if ab or ba else
           q.t(f"Aucune n'est dans le réseau de l'autre ({nets[0]} et {nets[1]}) : il faut un routeur.", f"Neither is in the other's network ({nets[0]} and {nets[1]}): a router is needed."))
    fix = q.t("Donne-leur le même masque : deux masques différents sur un même lien finissent par couper une partie des machines.", "Give them the same mask: two different masks on one link end up cutting some machines off.") if ab or ba else ""
    if talk:
        first = q.t("**Oui**, si elles sont sur le même lien (même switch, même VLAN).", "**Yes**, if they are on the same link (same switch, same VLAN).") if direct else q.t("**Non**.", "**No**.")
        return S("subnet", lang, first, why, fix, value=direct, method="ipaddress", checked="recomputed on the bits")
    return S("subnet", lang, q.t(f"**Non** : {a} est dans {nets[0]} et {b} est dans {nets[1]}.", f"**No**: {a} is in {nets[0]} and {b} is in {nets[1]}."),
             (q.t("Elles se parlent pourtant sans routeur sur le même lien : ", "They still talk without a router on the same link: ") if direct else "") + why, fix, value=False, method="ipaddress", checked="recomputed on the bits")


SOME = {"un": 1, "une": 1, "one": 1, "deux": 2, "two": 2, "trois": 3, "three": 3, "quatre": 4, "four": 4, "cinq": 5, "five": 5}
LEFT_OUT = r"\b(?:en (?:excluant|retirant|enlevant|otant|ignorant)|sans(?: compter| utiliser)?|sauf|hormis|a part|excluding|without|except|not counting|leaving out|minus|moins)\b"


def left_out(f):
    """How many networks a count leaves aside: "en excluant le premier et le dernier" is 2; 0 when nothing is; None
    when something is, and how much is not said in words this knows."""
    m = re.search(LEFT_OUT, f)
    if not m:
        return 0
    rest = re.sub(r"\bpassant\b.*", "", f[m.end():])
    ends = [SOME.get(x, int(x) if x.isdigit() else 1) for x in re.findall(r"(?:\b(\d+|un|une|one|deux|two|trois|three|quatre|four|cinq|five) )?\b(?:premiere?s?|derniere?s?|first|last)\b", rest)]
    twice = re.findall(r"\b(?:premiere?s?|derniere?s?|first|last)\b(?: (\d+|two|three|four|five|one)\b)", rest)
    if twice:
        ends = [SOME.get(x, int(x) if x.isdigit() else 1) for x in twice]
    return sum(ends) or None


HOSTS = (r"(?:hotes?|hosts?|machines?|postes?|equipements?|devices?|ordinateurs?|computers?|adresses|addresses|clients?|serveurs?|servers?|cameras?|telephones|phones|utilisateurs|users|appareils"
         r"|tablettes?|tablets?|laptops?|pcs?|tills?|caisses|imprimantes|printers|consoles|capteurs|sensors|eleves|students|employes|employees)")


def counts_left(text, used=None):
    """Counts of a text that are neither an address, a prefix, a name ("VLAN 120") nor the one already used."""
    rest = PREFIX.sub(" ", CIDR.sub(" ", text))
    rest = re.sub(r"(?i)\b(?:vlans?|n°|numéro|numero|number|id|salle|room|étage|etage|floor|site|as|rack|baie|port|area|aire|zone) ?\d+", " ", rest)
    return [x for x in re.findall(r"(?<![\w.,/-])(\d+)\+?(?![\w%]|[.,]\d)", rest) if x != used]


VLSM = (r"\bvlsm\b|\b(?:chop|slice|cut)\w* up\b|\bdecoup\w*|\bsubdivis\w*|\bdivis\w*|\bsplit\b|\bdivide\b|\bcarve\b|\balloue?\w*|\ballocate\b|\bplan d'adressage\b|\baddressing plan\b|"
        r"\bfit\b[^?]{0,20}\b(?:lans?|networks?|subnets?)\b|\bsous-reseaux? (?:pour|de|adaptes?)\b|\bsubnets? (?:for|of)\b|\breseaux? (?:pour|de taille)\b"
        r"|\b(?:little|least|less|minimum|minimal|peu|moins)\b[^?.]{0,20}\b(?:waste|wasted|wasting|gaspill\w*|perte|perdre)\b")


def vlsm(q):
    """A network cut into subnets of different sizes ("découpe 10.0.0.0/24 pour 60, 30 et 10 hôtes"): the biggest
    first, each on its own boundary; what is left; or why it does not fit. Checked again: no overlap, each inside,
    each with enough hosts."""
    f, lang, t = q.fold, q.lang, q.text
    if not re.search(VLSM, f):
        return None
    ips = [(m.group(1), int(m.group(2))) for m in CIDR.finditer(t) if m.group(2)]
    if len(ips) != 1 or ips[0][1] > 30:
        return None
    rest = fold(PREFIX.sub(" ", CIDR.sub(" ", t)))
    rest = re.sub(rf"(?<![\w.,/])(\d{{1,2}}) ?(?:x|×|\*|fois|times) ?(\d+)(?=\s*(?:usable |utilisables )?{HOSTS})", lambda m: ", ".join([m[2]] * max(1, int(m[1]))), rest)  # "2 x 100 hosts"
    said = [int(x) for run in re.findall(rf"((?:(?<![\w.,/])\d+\s*(?:,|;|\bet\b|\band\b|\+)\s*)*(?<![\w.,/])\d+)\s*(?:usable |utilisables )?(?:(?!each|chacun|sous|sub|et |and )[a-z]+ )?{HOSTS}\b", rest) for x in re.findall(r"\d+", run)]
    needs = list(said)
    if len(needs) < 2 and "vlsm" in f:  # "réseau A 60 hôtes B 25 C 12"
        needs = [int(x) for x in re.findall(r"\b[a-h] ?[:=(]? ?(\d+)\b", rest)]
    in_it = re.search(r"\b(?:gateways?|passerelles?|routers?|routeurs?) (?:compris\w*|inclus\w*|included)\b|\b(?:includ\w*|y compris) (?:the |la |les )?(?:gateways?|passerelles?|routers?|routeurs?)\b", rest)  # already counted
    room = bool(not in_it and re.search(r"\b(?:gateways?|passerelles?|routers?|routeurs?)\b", rest) and re.search(r"\b(?:room|leave|leaving|count\w*|plus|includ\w*|compris\w*|reserv\w*|prevoi\w*|compte\w*|place)\b", rest) and not re.search(r"\b(?!1 )\d+ (?:gateways?|passerelles?|routers?|routeurs?)\b", rest))
    asked_for, needs = needs, [n + 1 for n in needs] if room else needs  # "and leave room for the gateways"
    if len(needs) < 2 or not all(1 <= n <= 2 ** 30 for n in needs):
        return None
    left = [int(x) for x in re.findall(r"(?<![\w.,/^])\d+(?![\w%]|[.,]\d)", re.sub(r"\b1 (?:gateway|passerelle|router|routeur)\b", " ", rest))]
    for n in asked_for:
        if n in left:
            left.remove(n)
    if any(n != len(needs) for n in left) or not in_it and re.search(r"\b(?!1 )\d+ (?:gateways?|passerelles?|routers?|routeurs?)\b", rest):
        return None  # a number of the question that no subnet answers: better no plan than one with a network missing
    base = net_of(*ips[0])
    order = sorted(range(len(needs)), key=lambda i: -needs[i])
    pres = {i: next(x for x in range(30, -1, -1) if usable(x) >= needs[i]) for i in order}
    total = sum(2 ** (32 - pres[i]) for i in order)
    w_ = lambda v: w(v, q)  # noqa: E731
    if total > base.num_addresses or any(pres[i] < base.prefixlen for i in order):
        blocks = " + ".join(q.t(f"{w_(2 ** (32 - pres[i]))} (un /{pres[i]} pour {w_(needs[i])} hôtes)", f"{w_(2 ** (32 - pres[i]))} (a /{pres[i]} for {w_(needs[i])} hosts)") for i in order)
        return S("subnet", lang, q.t(f"**Non, cela ne tient pas** : il faut {blocks} = **{w_(total)} adresses**, et {base} n'en a que {w_(base.num_addresses)}.",
                                     f"**No, it does not fit**: it takes {blocks} = **{w_(total)} addresses**, and {base} only has {w_(base.num_addresses)}."),
                 value=False, method="VLSM, biggest first")
    cur, got = int(base.network_address), {}
    for i in order:
        got[i] = ipaddress.ip_network((cur, pres[i]))
        cur += 2 ** (32 - pres[i])
    subs = [got[i] for i in order]
    assert all(s.subnet_of(base) for s in subs) and all(not a.overlaps(b) for k, a in enumerate(subs) for b in subs[k + 1:])
    assert all(usable(got[i].prefixlen) >= needs[i] for i in order)
    lines = []
    for i in order:
        s = got[i]
        lines.append(q.t(f"{w_(asked_for[i])} hôtes : **{s}** (masque {s.netmask}) : hôtes {s[1]} à {s[-2]}, broadcast {s.broadcast_address} ; {w_(usable(s.prefixlen))} utilisables",
                         f"{w_(asked_for[i])} hosts: **{s}** (mask {s.netmask}): hosts {s[1]} to {s[-2]}, broadcast {s.broadcast_address}; {w_(usable(s.prefixlen))} usable"))
    if cur <= int(base.broadcast_address):
        free = list(ipaddress.summarize_address_range(ipaddress.ip_address(cur), base.broadcast_address))
        lines.append(q.t(f"Reste libre : {', '.join(str(x) for x in free)} ({w_(int(base.broadcast_address) - cur + 1)} adresses).",
                         f"Left free: {', '.join(str(x) for x in free)} ({w_(int(base.broadcast_address) - cur + 1)} addresses)."))
    else:
        lines.append(q.t("Tout l'espace est utilisé.", "The whole space is used."))
    if room:
        lines.append(q.t("Une adresse de plus a été comptée dans chacun, pour sa passerelle. Le plus grand besoin est placé en premier.",
                         "One more address was counted in each, for its gateway. The biggest need goes first."))
    else:
        lines.append((q.t("Le plus grand besoin est placé en premier, pour que chaque sous-réseau commence sur sa frontière. Chaque sous-réseau perd 2 adresses (réseau et broadcast) : si un routeur prend une adresse dans chacun, comptez-la dans les besoins.",
                          "The biggest need goes first, so each subnet starts on its own boundary. Each subnet loses 2 addresses (network and broadcast): if a router takes one in each, count it in the needs."), "ASSUMPTION"))
    return S("subnet", lang, *lines, value=", ".join(str(got[i]) for i in order), method="VLSM, biggest first", checked="recomputed: inside the network, no overlap, enough hosts each",
             data={"used": [F(len(needs))]})  # "3 networks for 46 tills, 12 PCs and 6 cameras": the 3 is their count


def subnets_with_hosts(q, nets):
    """"6 subnets of at least 25 hosts from 192.168.50.0/24": the prefix, and whether they all fit."""
    f = re.sub(IP + r"(?:\s?/\s?\d+)?", " ", q.fold)
    m = re.search(rf"(?<![\w.,/])(\d+) (?:[a-z'-]+[ ,]+){{1,8}}?(?:de |of |with |avec )?(?:au moins |at least |minimum )?(\d+)\+? (?:usable |utilisables )?{HOSTS}", f)
    if not m or not re.search(r"reseau|subnet|network|\bvlan|masque|\bmask\b|prefix|\bchacun|\beach\b", f):
        return None
    if len(re.findall(r"(?<![\w.,/])\d+(?![\w%])", f)) > 2:  # another number: not only this
        return None
    k, n = int(m.group(1)), int(m.group(2))
    if not 1 <= n <= 2 ** 32 - 2 or not 1 <= k <= 2 ** 24:
        return None
    p, lang = next(x for x in range(30, -1, -1) if usable(x) >= n), q.lang  # a /31 only fits a point-to-point link: not counted on
    mask = ipaddress.ip_network(f"0.0.0.0/{p}").netmask
    lines = [q.t(f"Pour {w(n, q)} hôtes : un **/{p}** (masque {mask}, {w(usable(p), q)} hôtes utilisables{f' ; un /{p + 1} n’en offre que {w(usable(p + 1), q)}' if p < 30 else ''}).".replace("’", "'"),
                 f"For {w(n, q)} hosts: a **/{p}** (mask {mask}, {w(usable(p), q)} usable hosts{f'; a /{p + 1} only has {w(usable(p + 1), q)}' if p < 30 else ''}).")]
    whole = next((x for x in nets if x[1] is not None), None)
    if whole:
        room = 2 ** (p - whole[1]) if p >= whole[1] else 0
        ok = room >= k
        lines.append((q.t("**Oui**", "**Yes**") if ok else q.t("**Non**", "**No**")) + q.t(f", {'cela tient' if ok else 'cela ne tient pas'} : un /{whole[1]} contient {w(room, q)} réseaux /{p}, et il en faut {w(k, q)}.",
                                                                                       f", {'it fits' if ok else 'it does not fit'}: a /{whole[1]} holds {w(room, q)} /{p} networks, and {w(k, q)} are needed."))
        if ok:
            import itertools
            lines.append(", ".join(str(x) for x in itertools.islice(net_of(*whole).subnets(new_prefix=p), min(k, 16))) + ("…" if k > 16 else ""))
        else:
            big = p - math.ceil(math.log2(k)) if k > 1 else p
            if big >= 0:
                lines.append(q.t(f"Il faudrait au moins un /{big}, ou moins de sous-réseaux.", f"It would take at least a /{big}, or fewer subnets."))
    return S("subnet", q.lang, *lines, value=p, method="powers of two")


def ipv6(q):
    f, lang = q.fold, q.lang
    m = IP6.search(q.text)
    bare = [int(x) for x in PREFIX.findall(re.sub(IP6, " ", q.text))]
    if m:
        try:
            a = ipaddress.IPv6Address(m.group(1))
        except ValueError:
            return None
        both = [x.group(1) for x in IP6.finditer(q.text)]
        if len(both) == 2 and q.has(r"\bsame\b|\bequal|\bequivalent|\bidenti\w+|\bmeme (?:adresse|chose)|\bla meme\b|\bpareil"):
            try:
                b = ipaddress.IPv6Address(both[1])
            except ValueError:
                return None
            return S("subnet", lang, q.t(f"**Oui**, c'est la même adresse : {a.exploded}", f"**Yes**, it is the same address: {a.exploded}") if a == b else
                     q.t(f"**Non** : {both[0]} s'écrit {a.exploded} en entier, et {both[1]} s'écrit {b.exploded}.", f"**No**: written in full, {both[0]} is {a.exploded} and {both[1]} is {b.exploded}."),
                     q.t(f"Forme courte : {a.compressed}. `::` remplace une suite de blocs à zéro, une seule fois par adresse.", f"Short form: {a.compressed}. `::` stands for one run of zero blocks, once in an address."),
                     value=a == b, method="ipaddress", checked="compared on the 128 bits")
        if q.has(r"\bbrowser|\bnavigateur|\burl\b|\bhttps?\b") and len(both) == 1 and not m.group(2):
            port = re.search(r"\bport\s*(\d{1,5})\b", f)
            shown = f"http://[{a.compressed}]" + (f":{port.group(1)}" if port else "") + "/"
            return S("subnet", lang, f"**`{shown}`**", q.t("Une adresse IPv6 se met entre crochets dans une URL, pour que ses deux-points ne soient pas pris pour celui du port (RFC 3986). `https://` si le service chiffre.",
                                                           "An IPv6 address goes in square brackets in a URL, so that its colons are not taken for the one of the port (RFC 3986). `https://` if the service encrypts."), value=shown, method="RFC 3986")
        if q.has(r"developp|complete|\bexpand|en entier|full form|forme longue"):
            return S("subnet", lang, f"**{a.exploded}**", value=a.exploded, method="ipaddress")
        if q.has(r"compress|abreg|raccourci|short(?:en|est)?|simplif|(?:supprim|enlev|retir|remov|drop|omit|leave out|cut)\w*[^?]{0,20}\b(?:zeros?|0s?)\b|\bzeros?\b[^?]{0,20}(?:supprim|enlev|retir|remov|drop|omit)"):
            return S("subnet", lang, f"**{a.compressed}**", value=a.compressed, method="ipaddress")
        if m.group(2) and int(m.group(2)) <= 128:
            p = int(m.group(2))
            n = net_of(str(a), p)
            if bare and max(bare) >= p and q.has(r"combien|how many"):
                s = max(bare)
                return S("subnet", lang, q.t(f"**{w(2 ** (s - p), q)}** réseaux /{s} : 2^({s} − {p})", f"**{w(2 ** (s - p), q)}** /{s} networks: 2^({s} − {p})"), value=F(2 ** (s - p)), method="powers of two")
            if q.has(r"reseau|network|prefix"):
                return S("subnet", lang, f"**{n}**", q.t(f"De {n[0]} à {n[-1]}.", f"From {n[0]} to {n[-1]}."), value=str(n), method="ipaddress", checked="recomputed on the bits")
            if q.has(r"combien|how many"):
                return S("subnet", lang, f"2^{128 - p} = **{w(2 ** (128 - p), q)}** adresses" if q.fr else f"2^{128 - p} = **{w(2 ** (128 - p), q)}** addresses", value=F(2 ** (128 - p)), method="powers of two")
        return None
    if len(bare) == 1 and bare[0] <= 128 and q.has(r"combien d'(?:adresses|ip)|how many (?:ip(?:v6)? )?addresses|nombre d'adresses"):
        p = bare[0]
        return S("subnet", lang, f"2^{128 - p} = **{w(2 ** (128 - p), q)}** {'adresses' if q.fr else 'addresses'}", value=F(2 ** (128 - p)), method="powers of two")
    if len(bare) >= 2 and all(x <= 128 for x in bare) and q.has(r"combien|how many"):
        a, b = min(bare[:2]), max(bare[:2])
        return S("subnet", lang, q.t(f"Un /{a} contient **{w(2 ** (b - a), q)}** réseaux /{b} : 2^({b} − {a})", f"A /{a} holds **{w(2 ** (b - a), q)}** /{b} networks: 2^({b} − {a})"), value=F(2 ** (b - a)), method="powers of two")
    return None


def flows(q):
    """ "30 calls at 87 kb/s": the bandwidth they need together."""
    f, lang = q.fold, q.lang
    rates = [x for x in quantities(q.text, lang) if x.dim == "rate"]
    if len(rates) != 1 or not re.search(r"bande passante|\bdebit (?:total|necessaire|faut|minimum)|\bquel debit|\bbandwidth|\bcapacite", f):
        return None
    r = rates[0]
    m = re.search(r"(?<![\w.,/])(\d+) (?:[a-z][\w'-]* ){1,4}?(?:a|de|at|of|consommant|using|utilisant|en)\s*$", f[:r.start])
    if not m or len(re.findall(r"(?<![\w.,/])\d+(?:[.,]\d+)?(?![\w/])", f[:r.start] + f[r.end:])) != 1:
        return None
    n = int(m.group(1))
    v = n * r.value
    return S("transfer", lang, f"{n} × {r.show(lang)} = **{best_rate(v, lang)}**", (q.t("Sans marge : les en-têtes et les pointes de trafic s'y ajoutent.", "Without any margin: headers and traffic peaks come on top."), "ASSUMPTION"), value=v, method="product")


def ospf_cost(q):
    """The cost of a link: reference bandwidth / bandwidth, 1 at least."""
    f, lang = q.fold, q.lang
    if not re.search(r"\bospf", f) or not re.search(r"\bcout|\bcost|\bmetrique|\bmetric", f) or not re.search(r"\breference|\bquel|\bwhat|\bcombien|\bcalcul|\bcomput", f):
        return None
    rates = [x for x in quantities(q.text, lang) if x.dim == "rate"]
    ref = re.search(r"\breference", f)
    if not rates or len(rates) > (2 if ref else 1) or not ref and re.search(r"\bdefault|\bdefaut", f):
        return None
    if ref:
        if len(rates) != 2:
            return None
        near = min(rates, key=lambda x: abs(x.start - ref.start()) + (0 if x.start > ref.start() else 20))
        band = next(x for x in rates if x is not near)
        top = near.value
    else:
        band, top = rates[0], F(10 ** 8)
    if not band.value:
        return None
    v = max(F(1), F(math.floor(top / band.value)))
    show = lambda x: in_unit(x, "Mb/s", lang)  # noqa: E731
    return S("ospf", lang, f"{show(top)} / {show(band.value)} = **{fmt(v, lang)}**",
             None if ref else (q.t("Avec la référence habituelle de 100 Mb/s ; elle se change sur le routeur.", "With the usual reference of 100 Mb/s; it can be changed on the router."), "ASSUMPTION"),
             (q.t("Le coût est un entier, 1 au minimum : au-dessus de la référence, tous les liens coûtent 1.", "The cost is a whole number, 1 at least: above the reference, every link costs 1."), "RETRIEVED_FACT", "OSPF auto-cost"), value=v, method="reference / bandwidth")


# ------------------------------------------------------------------ a link's load, before and after a change
GROWTH = re.compile(r"\b(?:augment\w*|hausse|croi\w*|progress\w*|grow\w*|increas\w*|rises?|goes? up|monte\w*|gagne)\b\D{0,25}?(\d+(?:[.,]\d+)?)\s*%|"
                    r"\+\s*(\d+(?:[.,]\d+)?)\s*%|\b(?:diminu\w*|baiss\w*|recul\w*|drops?|decreas\w*|falls?)\b\D{0,25}?(\d+(?:[.,]\d+)?)\s*%|"
                    r"\b(double|doubles|doubled|doubler|triple|triples|tripled|tripler|quadrupl\w*)\b")


def saturation(q):
    """Will a link be saturated if its traffic grows: the traffic after the change against the capacity, both said,
    with the margin and the growth that would fill it. Average traffic only: its peaks are not given."""
    f, lang = q.fold, q.lang
    if not re.search(r"\bsatur|\bcongest|\bsuffi|\btiendr|\btient|\bcapacit|\benough|\bcope|\bhandle|\bfull\b|\bplein|\bdeborde|\bmarge|\bheadroom|\butilis|\bcharge\b|\bload\b", f):
        return None
    g = GROWTH.search(f)
    if not g:
        return None
    rates = [x for x in quantities(q.text, lang) if x.dim == "rate"]
    if not rates:
        if re.search(r"\blien|\blink|\binterface|\bfibre|\buplink|\bcircuit", f):
            return need("rate", lang, "la capacité du lien et son trafic actuel (en débit, ou en % de la capacité)",
                        "the link's capacity and its current traffic (as a rate, or as a % of the capacity)", "link load")
        return None
    pct = re.search(r"(?:utilise|charge|occupe|used|loaded|utilisation|utilization|load)\D{0,15}?(\d+(?:[.,]\d+)?)\s*%|(\d+(?:[.,]\d+)?)\s*%\s*(?:d'utilisation|de charge|utilise|of (?:its )?capacity|used|load)", f)
    if g.group(1) or g.group(2):
        factor = 1 + F(str(g.group(1) or g.group(2)).replace(",", ".")) / 100
        said = q.t(f"hausse de {fmt(factor * 100 - 100, lang)} %", f"growth of {fmt(factor * 100 - 100, lang)}%")
    elif g.group(3):
        factor = 1 - F(str(g.group(3)).replace(",", ".")) / 100
        said = q.t(f"baisse de {fmt(100 - factor * 100, lang)} %", f"drop of {fmt(100 - factor * 100, lang)}%")
    else:
        word = g.group(4)
        factor = F(2) if word.startswith("doubl") else F(3) if word.startswith("tripl") else F(4)
        said = q.t(f"trafic multiplié par {factor}", f"traffic multiplied by {factor}")
    guess = ""
    if len(rates) >= 2:
        LINK = r"(?:lien|link|capacit\w*|interface|acces|access|connexion|connection|abonnement|fibre|uplink|debit max\w*|bande passante|bandwidth|port|circuit|ligne|line)"
        USE = r"(?:trafic|traffic|carry\w*|transport\w*|utilis\w*|consomm\w*|moyen\w*|average|charge|load\w*|usage|actuel\w*|currently|today|aujourd'hui|passe|use[sd]?|runs?|pointe|peak)"

        def score(x):
            before, after = fold(q.text[max(0, x.start - 32):x.start]), fold(q.text[x.end:x.end + 12])
            cap_ = bool(re.search(LINK + r"\W+(?:(?:de|of|fait|a|at|est|is|en|with|avec|d'un|d'une|un|une)\W+){0,3}$", before) or re.match(r"\W*" + LINK, after))
            use_ = bool(re.search(USE + r"\W+(?:\w+\W+){0,3}$", before))
            return cap_, use_
        scored = [(x, *score(x)) for x in rates[:4]]
        caps = [x for x, c, u in scored if c and not u]
        uses = [x for x, c, u in scored if u and not c]
        cap = caps[0] if len(caps) == 1 else None
        traffic = uses[0] if len(uses) == 1 else None
        if cap is None and traffic is not None:
            cap = next(x for x, _, _ in scored if x is not traffic)
        if traffic is None and cap is not None:
            traffic = next(x for x, _, _ in scored if x is not cap)
        if cap is None or traffic is None:
            cap = max(rates[:2], key=lambda x: x.value)
            traffic = next(x for x in rates[:2] if x is not cap)
            guess = q.t("Le texte ne dit pas clairement lequel des deux débits est la capacité : j'ai pris le plus grand pour la capacité du lien.",
                        "The text does not clearly say which rate is the capacity: I took the larger one as the link's capacity.")
        cap_v, now = cap.value, traffic.value
        unit = cap.unit
    elif pct and (pct.group(1) or pct.group(2)):
        cap_v = rates[0].value
        now = cap_v * F(str(pct.group(1) or pct.group(2)).replace(",", ".")) / 100
        unit = rates[0].unit
    else:
        return need("rate", lang, "le trafic actuel du lien (en débit, ou en % de sa capacité)", "the link's current traffic (as a rate, or as a % of its capacity)", "link load")
    if cap_v <= 0 or now < 0:
        return None
    after = now * factor
    u0, u1 = now / cap_v, after / cap_v
    # computed a second way: the new load from the old one, without the traffic itself
    if u0 * factor != u1:
        return None
    show = lambda v: in_unit(v, {"mbit/s": "Mb/s", "gbit/s": "Gb/s", "kbit/s": "kb/s"}.get(unit, unit), lang)  # noqa: E731
    pc = lambda u: fmt(u * 100, lang)  # noqa: E731
    full = after >= cap_v
    head = (q.t("**Oui, le lien serait saturé**", "**Yes, the link would be saturated**") if full else q.t("**Non, le lien ne serait pas saturé**", "**No, the link would not be saturated**"))
    if now > cap_v:
        head = q.t("**Oui, et le lien est déjà saturé avant ce changement**", "**Yes, and the link is already saturated before this change**")
    lines = [head + q.t(f" : {show(now)} × {fmt(factor, lang)} = **{show(after)}** pour {show(cap_v)}, soit **{pc(u1)} %** de la capacité.",
                        f": {show(now)} × {fmt(factor, lang)} = **{show(after)}** for {show(cap_v)}, that is **{pc(u1)}%** of the capacity."),
             (q.t(f"État initial : {show(now)} sur {show(cap_v)} ({pc(u0)} %). Modification hypothétique : {said}.",
                  f"Initial state: {show(now)} on {show(cap_v)} ({pc(u0)}%). Hypothetical change: {said}."), "USER_INPUT")]
    if full:
        lines.append((q.t(f"Il manquerait {show(after - cap_v)} : ce surplus attendrait dans les files ou serait perdu.",
                          f"{show(after - cap_v)} would be missing: the excess would wait in queues or be lost."), "CALCULATED"))
    else:
        lines.append((q.t(f"Marge restante : {show(cap_v - after)}.", f"Headroom left: {show(cap_v - after)}."), "CALCULATED"))
    if now > 0:
        lines.append((q.t(f"Le lien est plein à partir d'une hausse de {pc(cap_v / now - 1)} % par rapport à aujourd'hui.",
                          f"The link is full from a growth of {pc(cap_v / now - 1)}% over today."), "CALCULATED"))
    if guess:
        lines.append((guess, "ASSUMPTION"))
    lines.append((q.t("Limite : c'est un débit moyen. Les pointes (au 95e centile par exemple) ne sont pas données ; elles peuvent saturer le lien bien "
                      "avant que la moyenne n'atteigne la capacité, et la latence monte dès que le lien approche de la saturation.",
                      "Limit: this is an average rate. Peaks (the 95th percentile, for example) are not given; they can saturate the link long before the "
                      "average reaches the capacity, and latency rises as the link nears saturation."), "ASSUMPTION"))
    return S("rate", lang, *lines, value=u1 * 100, method="traffic × growth / capacity", checked=q.t("charge recalculée à partir de la charge initiale", "load computed again from the initial load"),
             data={"capacity_bps": str(cap_v), "traffic_bps": str(now), "after_bps": str(after), "saturated": full})


# ------------------------------------------------------------------ MTU, MSS, fragments, packets
def sizes(q):
    f, lang = q.fold, q.lang
    if re.search(r"\bpourquoi\b|\bwhy\b", f):
        return None
    mtu = re.search(r"mtu(?: (?:de|of|est|is|=|a|at|d'|:|egal|ethernet|du|lien|sur|le|la|physique))*\s*[=:]?\s*(\d{3,5})|(\d{3,5})[- ]?(?:octets?|bytes?|o\b)?[- ](?:de |d')?mtu|(?:mtu)\D{0,30}?(\d{3,5})", f)
    mtu = int(next(x for x in mtu.groups() if x)) if mtu else None
    # "MTU de 1500... si je la réduis à 1400": the new value is the one to compute with, the old one is said beside it
    was = None
    new = re.search(r"\b(?:redui\w*|reduis|reduire|passe\w*|diminu\w*|baiss\w*|abaiss\w*|augment\w*|change\w*|modifi\w*|regl\w*|met(?:s|tre|tons|tez)?|fixe\w*|"
                    r"reduc\w*|reduce\w*|lower\w*|rais\w*|increas\w*|set\w*|drop\w*|bump\w*)\b[^.?!]{0,30}?\b(?:a|to|en)\s+(\d{3,5})\b|"
                    r"\bnouvel(?:le)? mtu\D{0,12}(\d{3,5})|\bnew mtu\D{0,12}(\d{3,5})", f)
    if mtu and new:
        n = int(next(x for x in new.groups() if x))
        if n != mtu and re.search(r"mtu", f[max(0, new.start() - 40):new.end() + 10]):
            was, mtu = mtu, n
    v6 = bool(re.search(r"ipv6", f))
    sizes_ = [x for x in quantities(q.text, lang) if x.dim == "data"]
    asks_mss = re.search(r"\bmss\b", f)
    heads = [int(x) for x in re.findall(r"(\d{1,3}) (?:octets?|bytes?)[^.,;?]{0,25}?(?:en-tetes?|headers?|overhead|surcout|encapsul|gre|vxlan|tunnel|ipsec|wireguard|pppoe|mpls|vlan)", f)]
    if not heads:  # "GRE adds 24 bytes", "PPPoE takes 8 bytes out of..."
        heads = [int(x) for x in re.findall(r"(?:en-tetes?|headers?|encapsulation|gre|vxlan|geneve|ipsec|wireguard|pppoe|mpls|vlan|802\.1q|tunnel|l2tp|openvpn)(?: [a-z-]+){0,3}? (?:ajoute(?:nt)?|adds?|prend|prennent|takes?|coute|costs?|uses?|consomme|occupe|needs?|fait|mesure|de|of|is|=) (?:un en-tete de |a header of |an overhead of )?(\d{1,3}) ?(?:octets?|bytes?|o\b)", f)]
    # a tunnel named without its size: the usual overheads, the same table as the mss tool
    named = next((t for t in TUNNELS if re.search(rf"\b{t}\b", f)), None) or next((c[0] for x in re.findall(r"[a-z]{5,}", f) for c in [difflib.get_close_matches(x, [t for t in TUNNELS if len(t) > 4], 1, 0.8)] if c), None)
    if not heads and re.search(r"\bipsec\b|\bopenvpn\b", f):
        return None  # it depends on the cipher and options: the tool says how to measure it
    if asks_mss and mtu and named and not heads and not re.search(r"(?:mtu (?:du|de l'interface|dans le|inside|of the|in the) (?:tunnel|wireguard|gre|vxlan|interface|wg)|tunnel mtu|mtu\D{0,12}\d{3,5} (?:inside|in|within|dans|on|sur) (?:the |a |an |le |un |l')?(?:tunnel|wireguard|gre|vxlan|ipip|wg)|\b(?:wireguard|gre|vxlan|ipip|pppoe)(?:'s)? (?:(?:interface|tunnel)(?:'s)? )?(?:(?:with|has|avec|a) (?:an? |un )?)?mtu)", f):
        o = TUNNELS[named][v6]
        tm = mtu - o
        if tm - 60 <= 0:
            return None
        return S("mtu", lang, f"MSS = {mtu} − {o} − 40 = **{tm - 40} {q.t('octets', 'bytes')}** {q.t('en IPv4 dans le tunnel ;', 'for IPv4 inside the tunnel;')} {mtu} − {o} − 60 = **{tm - 60}** {q.t('en IPv6', 'for IPv6')}",
                 (q.t(f"Surcoût usuel de {named} sur {'IPv6' if v6 else 'IPv4'} : {o} octets, donc un MTU de {tm} dans le tunnel.", f"Usual {named} overhead over {'IPv6' if v6 else 'IPv4'}: {o} bytes, so an MTU of {tm} inside the tunnel."), "RETRIEVED_FACT", "vint/tools.py TUNNELS"), value=F(tm - 40), method="MSS")
    # cut or not?
    if re.search(r"fragment|\bdecoupe|\btient|\bpasse(?:-t-il|r)?\b|\bfits?\b", f) and mtu and not re.search(r"combien|how many|nombre|\btailles?\b[^?]{0,20}fragments?|\bsizes?\b[^?]{0,20}fragments?|fragments? sizes?", f) and "?" in q.text:
        big = [int(x.given) for x in sizes_ if x.given.denominator == 1 and int(x.given) != mtu and int(x.given) not in heads] + [int(x) for x in re.findall(r"(\d{2,6})[- ](?:octets?|bytes?)", f) if int(x) != mtu and int(x) not in heads]
        same = not big and len(re.findall(rf"(?<!\d){mtu}(?!\d)", f)) > 1
        if big or same:
            size = (big[0] if big else mtu) + sum(heads)
            ok = size <= mtu
            asks_fit = re.search(r"\btient|\bpasse|\bfits?\b", f) and not re.search("fragment", f)
            yes = ok if asks_fit else not ok
            return S("mtu", lang, (q.t("**Oui**", "**Yes**") if yes else q.t("**Non**", "**No**")) + f" : {w(size, q)} {'≤' if ok else '>'} {w(mtu, q)}.",
                     q.t("Le paquet tient dans le MTU, il passe entier." if ok else "Le paquet dépasse le MTU : en IPv4 il est découpé (ou refusé si l'indicateur « ne pas fragmenter » est mis) ; en IPv6, les routeurs ne découpent jamais.",
                         "The packet fits in the MTU and goes through whole." if ok else "The packet is larger than the MTU: IPv4 cuts it (or drops it when \"don't fragment\" is set); IPv6 routers never cut."), value=not ok, method="size compared with the MTU")
    # fragments
    if re.search(r"fragment", f) and re.search(r"combien|how many|nombre|\btailles?\b[^?]{0,20}fragments?|\bsizes?\b[^?]{0,20}fragments?|fragments? sizes?", f):
        big = [int(x.given) for x in sizes_ if x.given.denominator == 1 and x.unit not in ("bits",) and int(x.given) != mtu and x.given > 100]
        m = re.search(r"(\d{3,6})[- ](?:octets?|bytes?)", f)
        if not big and m and int(m.group(1)) != mtu:
            big = [int(m.group(1))]
        if mtu is None:
            return need("mtu", lang, "le MTU du lien", "the MTU of the link", "fragmentation")
        if not big:
            return need("mtu", lang, "la taille du paquet", "the size of the packet", "fragmentation")
        size, head = big[0], 48 if v6 else 20
        # "4000 bytes of data / payload": the header comes on top
        payload = re.search(r"(?:donnees|charge utile|payload|of data)", f) and not re.search(r"compris|included|total", f)
        data = size if payload else size - (40 if v6 else 20)
        per = (mtu - head) // 8 * 8
        if per <= 0:
            return None
        if data + (40 if v6 else 20) <= mtu:
            return S("mtu", lang, q.t("**1 seul** : le paquet tient dans le MTU, il n'est pas découpé.", "**Just 1**: the packet fits in the MTU, it is not cut."), value=F(1), method="fragmentation")
        n = math.ceil(data / per)
        last = data - per * (n - 1)
        return S("mtu", lang, q.t(f"**{n} fragments** : {w(data, q)} octets de données, {w(per, q)} au plus par fragment.", f"**{n} fragments**: {w(data, q)} bytes of data, at most {w(per, q)} in each."),
                 q.t(f"Taille des paquets, en-têtes compris : {n - 1} de {w(per + head, q)} octets et un de {w(last + head, q)}." if n > 2 else f"Taille des paquets, en-têtes compris : {w(per + head, q)} et {w(last + head, q)} octets.", f"Packet sizes, headers included: {n - 1} of {w(per + head, q)} bytes and one of {w(last + head, q)}." if n > 2 else f"Packet sizes, headers included: {w(per + head, q)} and {w(last + head, q)} bytes."),
                 q.t(f"Par fragment : ({mtu} − {head}) arrondi au multiple de 8 inférieur = {per} octets. {w(data, q)} / {per} = {written(F(data, per), lang)}, arrondi au-dessus. Le dernier porte {last} octets.",
                     f"Per fragment: ({mtu} − {head}) rounded down to a multiple of 8 = {per} bytes. {w(data, q)} / {per} = {written(F(data, per), lang)}, rounded up. The last one carries {last} bytes."),
                 (q.t("En-tête IPv4 de 20 octets, sans option." if not v6 else "En-tête IPv6 de 40 octets et en-tête de fragmentation de 8.", "20-byte IPv4 header, no options." if not v6 else "40-byte IPv6 header plus an 8-byte fragment header."), "ASSUMPTION"), value=F(n), method="fragmentation")
    if asks_mss and re.search(r"quel|what|calcul|combien|how|donne|compute|give|\?", f):
        if mtu is None:
            m = re.search(r"mss\D{0,20}?(\d{3,5})", f)
            if m and re.search(r"quel(?:le)? (?:est le |est la )?mtu|what (?:is the )?mtu", f):
                v = int(m.group(1)) + (60 if v6 else 40)
                return S("mtu", lang, f"MTU = MSS + {60 if v6 else 40} = **{v}**", value=F(v), method="MSS")
            if re.search(r"calcul|combien|valeur|what value|compute|quel est le mss (?:pour|avec|d)|what is the (?:tcp )?mss (?:for|with|over)", f):
                return need("mtu", lang, "le MTU", "the MTU", "MSS")
            return None
        over = sum(heads)
        inner = mtu - over
        h = 60 if v6 else 40
        v = inner - h
        if v <= 0:
            return None
        if was is not None and was - over - h > 0:
            before = was - over - h
            return S("mtu", lang, q.t(f"Avec la nouvelle MTU de {mtu} : MSS = {mtu} − {f'{over} − ' if over else ''}{h} = **{v} octets**",
                                      f"With the new MTU of {mtu}: MSS = {mtu} − {f'{over} − ' if over else ''}{h} = **{v} bytes**"),
                     q.t(f"Avant, avec {was} : MSS = {was} − {f'{over} − ' if over else ''}{h} = {before} octets. Écart : {v - before:+d} octets par segment.".replace(": -", ": −"),
                         f"Before, with {was}: MSS = {was} − {f'{over} − ' if over else ''}{h} = {before} bytes. Difference: {v - before:+d} bytes per segment."),
                     (q.t(f"En-têtes {'IPv6 (40)' if v6 else 'IPv4 (20)'} et TCP (20), sans option.", f"{'IPv6 (40)' if v6 else 'IPv4 (20)'} and TCP (20) headers, without options."), "ASSUMPTION"),
                     value=F(v), method="MSS", checked="each MSS computed again from its MTU", data={"mtu_before": was, "mtu": mtu})
        return S("mtu", lang, f"MSS = {mtu} − {f'{over} − ' if over else ''}{h} = **{v} {q.t('octets', 'bytes')}**", (q.t(f"En-têtes {'IPv6 (40)' if v6 else 'IPv4 (20)'} et TCP (20), sans option.", f"{'IPv6 (40)' if v6 else 'IPv4 (20)'} and TCP (20) headers, without options."), "ASSUMPTION"), value=F(v), method="MSS")
    # MTU inside or outside a tunnel
    if len(heads) == 1 and re.search(r"\b(?:en-tetes?|headers?) tcp\b|\btcp (?:headers?|en-tetes?)\b", f) and not named:
        return None  # the TCP header alone is given: the IP header counts too (figures.mss)
    if heads and (mtu or sizes_) and re.search(r"mtu", f):
        out = re.search(r"minim|besoin|\bneed|require|must|doit|underlay|sous-jacent|physique necessaire|transporter|carry", f) and not re.search(r"reste|\bleft\b|interieur|inside|inner mtu|interne", f)
        inner = [int(x.given) for x in sizes_ if int(x.given) not in heads and x.given >= 500]
        base = mtu or (inner[0] if inner else None)
        if base is None:
            return None
        over = sum(heads)
        v = base + over if out else base - over
        return S("mtu", lang, f"{base} {'+' if out else '−'} {' + '.join(map(str, heads)) if out else ' − '.join(map(str, heads))} = **{v} {q.t('octets', 'bytes')}**", value=F(v), method="encapsulation")
    # how many packets
    m = re.search(r"(?:combien de|how many|nombre de) (?:paquets|trames|segments|packets|frames)", f)
    if m and len(sizes_) == 2 and not re.search(r"par seconde|per second", f):
        a, b = sorted((x.value for x in sizes_), reverse=True)
        n = math.ceil(a / b)
        lang_ = best_data
        return S("mtu", lang, f"{lang_(a, lang)} / {lang_(b, lang)} = **{w(n, q)}** {q.t('paquets', 'packets')}" if a % b == 0 else f"{lang_(a, lang)} / {lang_(b, lang)} = {written(a / b, lang)}, {q.t('soit', 'so')} **{w(n, q)}** {q.t('paquets', 'packets')}", value=F(n), method="division")
    if m and re.search(r"par seconde|per second", f):
        rate = [x for x in quantities(q.text, lang) if x.dim == "rate"]
        if rate and sizes_:
            v = rate[0].value / sizes_[0].value
            return S("mtu", lang, f"{rate[0].show(lang)} / {sizes_[0].show(lang)} = **{w(int(v), q)}** {q.t('paquets par seconde', 'packets per second')}", (q.t("1 octet = 8 bits ; l'espace entre les trames Ethernet n'est pas compté.", "1 byte = 8 bits; the gap between Ethernet frames is not counted."), "ASSUMPTION"), value=v, method="division")
    # payload share
    return None


# ------------------------------------------------------------------ latency
def latency(q):
    f, lang = q.fold, q.lang
    qs = quantities(q.text, lang)
    times = [x for x in qs if x.dim == "time"]
    rate = [x for x in qs if x.dim == "rate"]
    ms = lambda v: in_unit(v, "ms", lang)  # noqa: E731
    bdp = re.search(r"produit (?:debit|delai|bande)|bandwidth[- ]delay|delay[- ]bandwidth|\bbdp\b|fenetre (?:tcp|de reception)|(?:tcp|receive) window|window size|taille de (?:la )?fenetre|"
                    r"\bfenetre (?:de |d'|:\s?)\d|\bwindow (?:of |:\s?)\d|\b\d+\s?(?:[kmg]i?[bo]|[kmg]o|octets|bytes) (?:de |of )?(?:fenetre|window)\b", f)
    if bdp and (rate or times) and re.search(r"quel|what|calcul|combien|how|\?|compute", f):
        win = [x for x in qs if x.dim == "data"]
        if win and times and not rate:  # the rate a window allows
            v = win[0].value / times[0].value
            from vint.solve.num import best_rate
            kib = re.search(r"\d\s?(?:ko|kb|kilo-?octets?|kilobytes?)\b", f) and not re.search(r"\d\s?(?:kio|kib)\b", f)
            alt = (q.t(f"J'ai compté 1 Ko = 1000 octets ; avec 1 Kio = 1024 octets (l'usage courant pour une fenêtre TCP), on obtient {best_rate(v * F(1024, 1000), lang)}.",
                       f"I counted 1 KB = 1000 bytes; with 1 KiB = 1024 bytes (the usual meaning for a TCP window), it is {best_rate(v * F(1024, 1000), lang)}."), "ASSUMPTION") if kib else ()
            return S("latency", lang, f"{win[0].show(lang)} / {times[0].show(lang)} = **{best_rate(v, lang)}**",
                     q.t("Une fenêtre part à chaque aller-retour : c'est le plafond d'une seule connexion TCP sans perte, quel que soit le débit du lien.",
                         "One window is sent per round trip: that is the ceiling of a single TCP connection without loss, whatever the link's rate."), alt, value=v, method="window = rate × RTT")
        if not times:
            return need("latency", lang, "le RTT (délai aller-retour)", "the RTT (round-trip delay)", "bandwidth × delay")
        if not rate:
            return need("latency", lang, "le débit du lien", "the rate of the link", "bandwidth × delay")
        t = times[0].value
        one = re.search(r"latence (?:aller|dans un sens)|one-way", f) and not re.search(r"\brtt\b|aller-retour|round", f)
        t2 = t * 2 if one else t
        v = rate[0].value * t2
        return S("latency", lang, f"{rate[0].show(lang)} × {'2 × ' if one else ''}{times[0].show(lang)} = {in_unit(v, 'Mb', lang) if v >= 10 ** 6 else in_unit(v, 'kb', lang)} = **{best_data(v, lang)}**",
                 q.t("C'est la quantité de données en route sur le lien quand il est plein, donc la fenêtre TCP qu'il faut.", "That is the data in flight when the link is full, so the TCP window it needs."), value=v, method="bandwidth × delay")
    per_hop = re.search(r"(?:chaque|par|each|per) (?:saut|hop|lien|link|routeur|router)|un (?:saut|lien|routeur) ajoute|(?:sauts?|hops?|liens|links) de|adds?\b", f)
    if not re.search(r"latenc|\brtt\b|\bdelai|\bdelay|aller-retour|round[- ]trip|\bping\b", f):
        return None
    if re.search(r"\bgigue|jitter", f) or not re.search(r"quel|combien|what|how|total|calcul|\?", f):
        return None
    if [x for x in qs if x.dim in ("length", "speed")]:
        d = [x for x in qs if x.dim == "length"]
        v = [x for x in qs if x.dim == "speed"]
        if d:
            sp = v[0].value if v else F(200000000)
            t = d[0].value / sp
            both = re.search(r"\brtt\b|aller-retour|round", f)
            note = () if v else (q.t("Je prends 200 000 km/s, la vitesse usuelle de la lumière dans la fibre.", "I take 200,000 km/s, the usual speed of light in fibre."), "ASSUMPTION")
            lines = [f"{in_unit(d[0].value, 'km', lang)} / {in_unit(sp, 'km/s', lang)} = **{ms(t)}** {q.t('à l' + chr(39) + 'aller', 'one way')}"]
            if both:
                lines.append(f"{q.t('Aller-retour', 'Round trip')} : 2 × {ms(t)} = **{ms(2 * t)}**")
            return S("latency", lang, *lines, note, value=2 * t if both else t, method="time = distance / speed")
        return None
    if not times or rate or [x for x in qs if x.dim == "data"]:
        return None
    vals = [x.value for x in times]
    if per_hop and len(vals) == 1:
        m = re.search(r"(?<![\w.,/])(\d+) (?:sauts?|hops?|liens?|links?|routeurs?|routers?)", f)
        if m:
            n = int(m.group(1))
            v = vals[0] * n
            return S("latency", lang, f"{n} × {ms(vals[0])} = **{ms(v)}**", value=v, method="sum")
        return None
    m = re.search(r"(?<![\w.,/])(\d+) (?:[a-z-]+ ){0,3}?(?:requetes|requests|echanges|exchanges|allers-retours|round trips|appels|calls|questions|queries)", f)
    if m and len(vals) == 1 and not re.search(r"en parallele|in parallel|simultane|at the same time|a la fois", f):
        n = int(m.group(1))
        both = 1 if re.search(r"\brtt\b|aller-retour|round", f) else 2
        v = vals[0] * n * both
        return S("latency", lang, f"{n} × {f'{both} × ' if both > 1 else ''}{ms(vals[0])} = **{ms(v)}**" + (f" ({in_unit(v, 's', lang)})" if v >= 1 else ""), (q.t("Une requête attend la réponse de la précédente : chacune coûte un aller-retour.", "Each request waits for the answer to the one before: each costs a round trip."), "INFERRED"), value=v, method="n × RTT")
    rtt_asked = re.search(r"(?:quel|what|et le|and the|calcul)[^.?]*(?:\brtt\b|aller-retour|round)", f)
    way_asked = re.search(r"(?:quel|what|combien)[^.?]*(?:l'aller\b(?!-)|one[- ]way|dans un sens|simple)|latence aller\b(?!-) ?\?", f)
    given_rtt = re.search(r"(?:rtt|aller-retour|round[- ]trip(?: time)?)(?: (?:est|is|de|of|vaut|mesure|=))* ?:? ?\d|\d ?(?:ms|µs|s) (?:d'|en |of |de |in )?(?:rtt|aller-retour|round)", f)
    if len(vals) == 1:
        if way_asked and given_rtt or given_rtt and not rtt_asked and re.search(r"aller\b(?!-)|one[- ]way", f):
            return S("latency", lang, f"{ms(vals[0])} / 2 = **{ms(vals[0] / 2)}**", (q.t("Si le trajet est le même dans les deux sens.", "If the path is the same both ways."), "ASSUMPTION"), value=vals[0] / 2, method="RTT / 2")
        if rtt_asked and not given_rtt:
            return S("latency", lang, f"2 × {ms(vals[0])} = **{ms(2 * vals[0])}**", (q.t("Si le trajet est le même dans les deux sens.", "If the path is the same both ways."), "ASSUMPTION"), value=2 * vals[0], method="2 × one way")
        return None
    if re.search(r"moyenne|average|mean", f):
        v = sum(vals) / len(vals)
        return S("latency", lang, f"({' + '.join(ms(x) for x in vals)}) / {len(vals)} **{ms(v)}**" if ms(v).startswith("≈") else f"({' + '.join(ms(x) for x in vals)}) / {len(vals)} = **{ms(v)}**", value=v, method="mean")
    if re.search(r"\bpasse (?:de|a)\b|\bgoes from\b|\bwent from\b|\bau lieu de\b", f) or not re.search(r"total|somme|\bsum\b|\bliens?\b|\blinks?\b|\bsauts?\b|\bhops?\b|serie|series|segment|troncon|traverse|\bpuis\b|\bthen\b|through|en tout|bout en bout|end[- ]to[- ]end|routeur|router|successi", f):
        return None
    total = sum(vals)
    lines = [f"{' + '.join(ms(x) for x in vals)} = **{ms(total)}**" + (q.t(" à l'aller", " one way") if rtt_asked else "")]
    if rtt_asked:
        lines.append(f"RTT : 2 × {ms(total)} = **{ms(2 * total)}**")
    return S("latency", lang, *lines, (q.t("Si le retour prend le même chemin.", "If the return takes the same path."), "ASSUMPTION") if rtt_asked else (), value=total, method="sum")


# ------------------------------------------------------------------ counting links and devices
def counts(q):
    f, lang = q.fold, q.lang
    kinds = [("mesh", r"maillage complet|full[- ]?mesh|entierement maille|completement maille|chacun relie a tous|maille(?:e|s)? complet"), ("star", r"\betoile|\bstar\b|hub[- ]and[- ]spoke"), ("ring", r"\banneau|\bring\b"), ("line", r"\ben ligne\b|en serie lineaire|\bin a line\b|daisy|chaine de"),
             ("spine", r"spine|leaf")]
    kind = next((k for k, p in kinds if re.search(p, f)), None)
    if not kind and re.search(r"relier (?:tous )?.*(?:deux a deux|chacun)|every pair|toutes les paires", f):
        kind = "mesh"
    ask = re.search(r"combien (?:de |d')(?:liens?|cables?|liaisons?|sessions?|connexions?|tunnels?|adjacences?|voisins?)|how many (?:\w+ ){0,3}?(?:links?|cables?|sessions?|connections?|tunnels?|adjacenc|neighbo)|nombre de (?:liens|cables|sessions)", f)
    if not kind or not ask:
        return None
    node = r"(?:routeurs?|routers?|commutateurs?|switch(?:es|s)?|noeuds?|nodes?|postes?|machines?|sites?|serveurs?|servers?|equipements?|devices?|hosts?|pairs|peers?|agences?|branches|ordinateurs?|computers?|stations?|pops?|datacenters?)"
    if kind == "spine":
        a = re.search(r"(\d+)\s*(?:switch(?:s|es)? |commutateurs? )?spines?", f)
        b = re.search(r"(\d+)\s*(?:switch(?:s|es)? |commutateurs? )?lea(?:f|ves|fs)", f)
        if not a or not b:
            return None
        x, y = int(a.group(1)), int(b.group(1))
        return S("count", lang, f"{x} × {y} = **{x * y}** {q.t('liens', 'links')}", q.t("Chaque leaf est relié à chaque spine.", "Every leaf connects to every spine."), value=F(x * y), method="leaf-spine")
    m = re.search(rf"(?<![\w.,/])(\d+) (?:\w+ ){{0,2}}?{node}", f) or re.search(rf"{node}\D{{0,20}}?(\d+)", f)
    if not m:
        return need("count", lang, "le nombre d'équipements", "the number of devices", "links")
    n = int(m.group(1))
    if n > 10 ** 6:
        return None
    if kind == "mesh":
        v = n * (n - 1) // 2
        if re.search(r"par (?:routeur|commutateur|noeud|equipement)|per (?:router|switch|node|device)|chaque (?:routeur|noeud)|each (?:router|node)|voisin|neighbo", f) and not re.search("en tout|total", f):
            return S("count", lang, f"{n} − 1 = **{n - 1}** {q.t('par équipement', 'per device')}", value=F(n - 1), method="full mesh")
        what = q.t("sessions" if "session" in f else "liens", "sessions" if "session" in f else "links")
        return S("count", lang, f"n × (n − 1) / 2 = {w(n, q)} × {w(n - 1, q)} / 2 = **{w(v, q)}** {what}", q.t("Chaque paire est reliée une seule fois.", "Each pair is connected once."), value=F(v), method="full mesh")
    if kind == "star":
        centre = re.search(r"central|centre|\bcenter|\bhub\b|\bautour\b", f)
        v = n if centre and not re.search(r"y compris|dont (?:le|un) (?:central|centre)|including", f) else n - 1
        return S("count", lang, f"**{v}** {q.t('liens', 'links')}", q.t("Un lien entre le centre et chaque équipement." if v == n else f"Un lien entre le centre et chacun des {v} autres.", "One link from the centre to each device." if v == n else f"One link from the centre to each of the {v} others."), value=F(v), method="star")
    v = n if kind == "ring" else n - 1
    return S("count", lang, f"**{v}** {q.t('liens', 'links')}", q.t("Dans un anneau, il y a autant de liens que d'équipements." if kind == "ring" else "En ligne, il y a un lien de moins que d'équipements.", "A ring has as many links as devices." if kind == "ring" else "A line has one link fewer than devices."), value=F(v), method=kind)


def loss_rate(q):
    f, lang = q.fold, q.lang
    if not re.search(r"taux de perte|loss rate|packet loss|pourcentage de (?:perte|paquets perdus)|pertes? de paquets|taux d'erreur|error rate", f) or not re.search(r"quel|what|calcul|combien|\?", f):
        return None
    ns = [number(x, lang) for x in re.findall(r"(?<![\w.,/])(\d[\d ]*(?:[.,]\d+)?)(?![\w%])", f)]
    if len(ns) != 2 or not max(ns):
        return None
    a, b = min(ns), max(ns)
    got = re.search(r"(?:recus|received|arriv\w+)", f) and not re.search(r"perdu|lost|perte de \d", f)
    lost = b - a if got else a
    left = f"{w(b, q)} − {w(a, q)} = {w(lost, q)} {q.t('perdus', 'lost')}. " if got else ""
    v = lost * 100 / b
    r = written(v, lang)
    return S("latency", lang, f"{left}{w(lost, q)} / {w(b, q)} × 100 {'' if r.startswith('≈') else '= '}**{r} %**", value=v, method="ratio")


def jitter(q):
    """Jitter of a list of delays: the mean of the absolute differences between consecutive delays (IPDV,
    RFC 3393), said as such, with the other usual definitions named, and never the mean delay in its place."""
    from vint.solve import maths
    f, lang = q.fold, q.lang
    if not re.search(r"\bgigue|\bjitter", f) or not re.search(r"quel|combien|what|how|calcul|\?", f):
        return None
    xs = maths.number_list(q)
    if len(xs) < 2:
        if re.search(r"\d", f):
            return need("latency", lang, "au moins deux délais mesurés (la gigue est la variation entre eux)", "at least two measured delays (jitter is how they vary)", "jitter")
        return None
    unit = re.search(r"\d\s*(ms|µs|us|s)\b", q.text)
    u = {"us": "µs"}.get(unit.group(1), unit.group(1)) if unit else "ms"
    diffs = [abs(b - a) for a, b in zip(xs, xs[1:])]
    v = sum(diffs) / len(diffs)
    mean = sum(xs) / len(xs)
    sd = (sum((x - mean) ** 2 for x in xs) / len(xs))
    from vint.solve import expr
    lines = [q.t("Gigue (variation du délai d'un paquet au suivant) : ", "Jitter (how the delay varies from one packet to the next): ")
             + ", ".join(f"|{fmt(b, lang)} − {fmt(a, lang)}| = {fmt(abs(b - a), lang)}" for a, b in zip(xs, xs[1:])) + q.t(" ; moyenne : ", "; mean: ")
             + f"({' + '.join(fmt(d, lang) for d in diffs)}) / {len(diffs)} {'' if written(v, lang).startswith('≈') else '= '}**{written(v, lang)} {u}**",
             (q.t(f"J'ai pris la définition la plus courante : la moyenne des écarts absolus entre délais consécutifs (IPDV, RFC 3393). "
                  f"La gigue de RTP (RFC 3550) est une moyenne lissée et donne une autre valeur ; l'écart-type des délais ({written(expr.root(sd), lang)} {u}) est aussi parfois appelé gigue.",
                  f"I took the most common definition: the mean of the absolute differences between consecutive delays (IPDV, RFC 3393). "
                  f"RTP's jitter (RFC 3550) is a smoothed mean and gives another value; the standard deviation of the delays ({written(expr.root(sd), lang)} {u}) is sometimes called jitter too."), "ASSUMPTION"),
             q.t(f"Le délai moyen, lui, vaut {written(mean, lang)} {u} : ce n'est pas la gigue.", f"The mean delay is {written(mean, lang)} {u}: that is not the jitter.")]
    return S("latency", lang, *lines, value=v, method="jitter (mean |d(i) − d(i−1)|)")


# ------------------------------------------------------------------ a machine's settings, checked against each other
# The diagnosis lives in vint/diag; its readers are still found here under their old names.
MOVED = ("SPECIFIC", "HOST", "CLAUSE", "SYMPTOM", "DIAG", "roles", "special")


def configuration(q):
    from vint.diag import configuration as diagnose  # vint.diag reads with this module's helpers
    return diagnose(q)


def __getattr__(name):
    if name in MOVED:
        from vint.diag import read
        return getattr(read, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
