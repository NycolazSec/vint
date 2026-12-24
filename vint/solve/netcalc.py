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
       "first": r"premiere(?:s)?(?: et (?:la )?derniere(?:s)?)? (?:adresse|ip|machine|hote)|first(?: and (?:the )?last)? (?:usable|host|address|ip)", "last": r"derniere(?:s)?(?: et (?:la )?premiere(?:s)?)? (?:adresse|ip|machine|hote)|last(?: and (?:the )?first)? (?:usable|host|address|ip)", "range": r"\bplage|\brange\b", "wildcard": r"masque inverse|masque generique|wildcard|inverse mask",
       "mask": r"\bmasque\b|\bmask\b|netmask", "hosts": r"\bhotes?\b|\bhosts?\b|\bmachines?\b|\bpostes?\b|adresses? (?:ip )?utilisables?|usable|\bequipements?\b|\bdevices?\b|\bordinateurs?\b|\bclients\b",
       "addresses": r"combien d'adresses|how many (?:ip )?addresses|nombre d'adresses|adresses (?:au total|en tout)|total (?:number of )?addresses", "prefix": r"\bprefixe?\b|notation cidr|\bcidr\b|longueur de prefixe|prefix length|\bslash\b"}


ASKING = r"\?|\b(?:quel(?:le)?s?|combien|calcul\w*|donne\w*|trouve\w*|indique\w*|determine\w*|convert\w*|liste\w*|montre\w*|what|which|how|give|find|compute|calculate|list|show|tell)\b"


def asked(t):
    """The part of the question that asks: its questions and requests, not the values it gives.

    In "- Masque : 255.255.255.0 … Quel est le problème ?" the mask is data, not what is asked;
    "les ordinateurs de mon réseau" in a statement asks for no count of hosts either. A question
    without any such sentence ("broadcast de 10.0.0.0/8") is read whole."""
    parts = [fold(x) for x in re.split(r"(?<=[.?!:;])\s+|\n+", t) if x.strip()]
    ask = [x for x in parts if re.search(ASKING, x)]
    return " ".join(ask) if ask else fold(t)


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
    if len(ips) == 1 and ips[0][1] is None and re.search(r"\bvalid|\bcorrect|\bpossible\b|\bexist", f) and re.search(r"\bmasque|\bmask", f):
        ip, bits = ips[0][0], f"{int(ipaddress.IPv4Address(ips[0][0])):032b}"
        pre = is_mask(ip)
        shown = ".".join(bits[i:i + 8] for i in range(0, 32, 8))
        return S("subnet", lang, (q.t(f"**Oui** : c'est un /{pre}.", f"**Yes**: it is a /{pre}.") if pre is not None else q.t("**Non**.", "**No**.")),
                 q.t(f"En binaire : {shown}. Un masque est une suite de 1 puis une suite de 0{'' if pre is not None else ', ce qui n' + chr(39) + 'est pas le cas ici'}.", f"In binary: {shown}. A mask is a run of 1s then a run of 0s{'' if pre is not None else ', which is not the case here'}."), value=pre, method="bits")
    prefixes = [p for _, p in hosts_ip if p is not None] or [p for _, p in masks] or bare
    p = prefixes[0] if prefixes else None
    N = lambda s: re.search(s, f)  # noqa: E731

    # two addresses: the same network?
    if len(hosts_ip) >= 2 and N(r"meme (?:sous-)?reseau|same (?:sub)?net|meme segment|se (?:voir|joindre|parler) (?:directement|sans routeur)|sans (?:passer par un )?routeur|directly reach|without a router"):
        pre = p if p is not None else None
        if pre is None:
            return need("subnet", lang, "le masque ou le préfixe", "the mask or prefix", "ipaddress")
        ps = [x if x is not None else pre for _, x in hosts_ip[:2]]
        nets = [net_of(ip, x) for (ip, _), x in zip(hosts_ip, ps)]
        same = nets[0] == nets[1]
        a, b = hosts_ip[0][0], hosts_ip[1][0]
        return S("subnet", lang, (q.t("**Oui**", "**Yes**") if same else q.t("**Non**", "**No**")) + q.t(f" : {a} est dans {nets[0]} et {b} est dans {nets[1]}.", f": {a} is in {nets[0]} and {b} is in {nets[1]}."),
                 q.t("Elles se parlent directement, sans routeur.", "They talk directly, without a router.") if same else q.t("Il faut un routeur entre les deux.", "A router is needed between them."), value=same, method="ipaddress", checked="recomputed on the bits")
    # a point in a network
    if len(hosts_ip) >= 2 and N(r"appartient|fait partie|dans le reseau|belong|part of|inside|contient|contains"):
        inside = [x for x in hosts_ip if x[1] is not None]
        single = [x for x in hosts_ip if x[1] is None]
        if len(inside) == 1 and single:
            n = net_of(*inside[0])
            ok = ipaddress.ip_address(single[0][0]) in n
            return S("subnet", lang, (q.t("**Oui**", "**Yes**") if ok else q.t("**Non**", "**No**")) + q.t(f" : {n} va de {n.network_address} à {n.broadcast_address}, et {single[0][0]} est {'dedans' if ok else 'en dehors'}.",
                                                                                                    f": {n} goes from {n.network_address} to {n.broadcast_address}, and {single[0][0]} is {'inside' if ok else 'outside'}."), value=ok, method="ipaddress", checked="recomputed on the bits")
    # two networks: do they overlap?
    if len([1 for _, x in hosts_ip if x is not None]) >= 2 and N(r"chevauch|recouvr|overlap|en conflit"):
        a, b = [net_of(*x) for x in hosts_ip if x[1] is not None][:2]
        ok = a.overlaps(b)
        return S("subnet", lang, (q.t("**Oui**", "**Yes**") if ok else q.t("**Non**", "**No**")) + f" : {a} = {a.network_address} – {a.broadcast_address} ; {b} = {b.network_address} – {b.broadcast_address}.", value=ok, method="ipaddress")
    # summary of several networks
    if len([1 for _, x in hosts_ip if x is not None]) >= 2 and N(r"agreg|resum|summari|supernet|aggregat|super-?reseau|regroup|\bcouvr|\bcover|\benglob|\bcontain(?:s|ing)? (?:all|both|them)|qui contient"):
        nets = [net_of(*x) for x in hosts_ip if x[1] is not None]
        k = nets[0]
        while not all(n.subnet_of(k) for n in nets):
            k = k.supernet()
        exact = sum(n.num_addresses for n in ipaddress.collapse_addresses(nets)) == k.num_addresses
        return S("subnet", lang, f"**{k}**", q.t("Il couvre exactement ces réseaux." if exact else "Il couvre aussi des adresses qui ne sont pas dans ta liste.", "It covers exactly these networks." if exact else "It also covers addresses that are not in your list."), value=str(k), method="ipaddress")

    # cutting a network in /q
    small = [x for x in bare if p is None or True]
    fits = subnets_with_hosts(q, hosts_ip)
    if fits is not None:
        return fits
    cut = N(r"combien de (?:sous-reseaux|/ ?\d+|reseaux)|how many (?:subnets|/ ?\d+|networks)|decoup|divis|\bsplit|\bcut\b|contient-il de /|fit (?:in|into)")
    if cut:
        whole = next((x for x in hosts_ip if x[1] is not None), None)
        if whole and bare:
            big, sub = whole[1], bare[0]
        elif len(bare) >= 2:
            big, sub = min(bare[:2]), max(bare[:2])
        else:
            big = sub = None
        if big is not None and sub is not None and sub >= big:
            n = 2 ** (sub - big)
            lines = [q.t(f"Un /{big} contient **{w(n, q)}** réseaux /{sub} : 2^({sub} − {big}) = {w(n, q)}.", f"A /{big} holds **{w(n, q)}** /{sub} networks: 2^({sub} − {big}) = {w(n, q)}.")]
            if "hosts" in want or "addresses" in want:
                u = usable(sub)
                lines.append(q.t(f"Chacun a {w(u, q)} hôtes utilisables, soit **{w(n * u, q)}** au total.", f"Each has {w(u, q)} usable hosts, **{w(n * u, q)}** in total."))
            if whole:
                net = net_of(*whole)
                import itertools
                first = [str(x) for x in itertools.islice(net.subnets(new_prefix=sub), 3)]
                lines.append(q.t("Les premiers : ", "The first ones: ") + ", ".join(first) + ("…" if n > 3 else "") + ".")
            return S("subnet", lang, *lines, value=F(n), method="powers of two")
        m = re.search(r"(?:en|into|in|de|creer|faire|obtenir|make|create|need) (?:au moins |at least )?(\d+) (?:sous-reseaux|subnets|reseaux|networks|parts|parties)", f)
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
    m = re.search(r"(?<![\w./])(\d[\d ]*)\s+(?:\w+ )?(?:hotes?|hosts?|machines?|postes?|equipements?|devices?|ordinateurs?|computers?|adresses?|addresses|clients?|serveurs?|servers?|imprimantes|printers|cameras?|telephones|phones|utilisateurs|users|appareils)", re.sub(IP + r"(?:\s?/\s?\d+)?", " ", f))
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
    if not hosts_ip and not re.search(r"masque|mask|hote|host|adresse|address|machine|prefix|cidr|wildcard|poste|equipement|device", f):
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


HOSTS = r"(?:hotes?|hosts?|machines?|postes?|equipements?|devices?|ordinateurs?|computers?|adresses|addresses|clients?|serveurs?|servers?|cameras?|telephones|phones|utilisateurs|users|appareils)"


def counts_left(text, used=None):
    """Counts of a text that are neither an address, a prefix, a name ("VLAN 120") nor the one already used."""
    rest = PREFIX.sub(" ", CIDR.sub(" ", text))
    rest = re.sub(r"(?i)\b(?:vlans?|n°|numéro|numero|number|id|salle|room|étage|etage|floor|site|as|rack|baie|port|area|aire|zone) ?\d+", " ", rest)
    return [x for x in re.findall(r"(?<![\w.,/-])(\d+)\+?(?![\w%]|[.,]\d)", rest) if x != used]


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
        if q.has(r"developp|complete|\bexpand|en entier|full form|forme longue"):
            return S("subnet", lang, f"**{a.exploded}**", value=a.exploded, method="ipaddress")
        if q.has(r"compress|abreg|raccourci|short(?:en|est)?|simplif"):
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


# ------------------------------------------------------------------ MTU, MSS, fragments, packets
def sizes(q):
    f, lang = q.fold, q.lang
    if re.search(r"\bpourquoi\b|\bwhy\b", f):
        return None
    mtu = re.search(r"mtu(?: (?:de|of|est|is|=|a|at|d'|:|egal|ethernet|du|lien|sur|le|la|physique))*\s*[=:]?\s*(\d{3,5})|(\d{3,5})[- ]?(?:octets?|bytes?|o\b)?[- ](?:de |d')?mtu|(?:mtu)\D{0,30}?(\d{3,5})", f)
    mtu = int(next(x for x in mtu.groups() if x)) if mtu else None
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
    if asks_mss and mtu and named and not heads and not re.search(r"(?:mtu (?:du|de l'interface|dans le|inside|of the|in the) (?:tunnel|wireguard|gre|vxlan|interface|wg)|tunnel mtu)", f):
        o = TUNNELS[named][v6]
        tm = mtu - o
        if tm - 60 <= 0:
            return None
        return S("mtu", lang, f"MSS = {mtu} − {o} − 40 = **{tm - 40} {q.t('octets', 'bytes')}** {q.t('en IPv4 dans le tunnel', 'for IPv4 inside the tunnel')} ; {mtu} − {o} − 60 = **{tm - 60}** {q.t('en IPv6', 'for IPv6')}",
                 (q.t(f"Surcoût usuel de {named} sur {'IPv6' if v6 else 'IPv4'} : {o} octets, donc un MTU de {tm} dans le tunnel.", f"Usual {named} overhead over {'IPv6' if v6 else 'IPv4'}: {o} bytes, so an MTU of {tm} inside the tunnel."), "RETRIEVED_FACT", "vint/tools.py TUNNELS"), value=F(tm - 40), method="MSS")
    # cut or not?
    if re.search(r"fragment|\bdecoupe|\btient|\bpasse(?:-t-il|r)?\b|\bfits?\b", f) and mtu and not re.search(r"combien|how many|nombre", f) and "?" in q.text:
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
    if re.search(r"fragment", f) and re.search(r"combien|how many|nombre", f):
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
        return S("mtu", lang, f"MSS = {mtu} − {f'{over} − ' if over else ''}{h} = **{v} {q.t('octets', 'bytes')}**", (q.t(f"En-têtes {'IPv6 (40)' if v6 else 'IPv4 (20)'} et TCP (20), sans option.", f"{'IPv6 (40)' if v6 else 'IPv4 (20)'} and TCP (20) headers, without options."), "ASSUMPTION"), value=F(v), method="MSS")
    # MTU inside or outside a tunnel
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
    bdp = re.search(r"produit (?:debit|delai|bande)|bandwidth[- ]delay|delay[- ]bandwidth|\bbdp\b|fenetre (?:tcp|de reception)|(?:tcp|receive) window|window size|taille de (?:la )?fenetre", f)
    if bdp and (rate or times) and re.search(r"quel|what|calcul|combien|how|\?|compute", f):
        win = [x for x in qs if x.dim == "data"]
        if win and times and not rate:  # the rate a window allows
            v = win[0].value / times[0].value
            from vint.solve.num import best_rate
            return S("latency", lang, f"{win[0].show(lang)} / {times[0].show(lang)} = **{best_rate(v, lang)}**", q.t("Une fenêtre part à chaque aller-retour.", "One window is sent per round trip."), value=v, method="window = rate × RTT")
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


# ------------------------------------------------------------------ a machine's settings, checked against each other
SPECIFIC = [("gateway", r"passerelle|gateway|\bgw\b|route par defaut|default route|routeur|router|\bbox\b"),
            ("dns", r"\bdns\b|serveur de noms|resolveur|resolver|name ?server"),
            ("mask", r"masque|\bmask\b|netmask")]
HOST = r"adresse|address|\bip\b|ipv4|\bpc\b|poste|ordinateur|computer|machine|laptop|portable|serveur|server|station"
CLAUSE = r"[,;!?()]|\.\s|\s-\s|\bet\b|\band\b|\bmais\b|\bbut\b"
SYMPTOM = (r"\bprobleme|\bsouci|\bpanne|\berreur|\bn'arrive(?:nt)? pas|\bne (?:marche|fonctionne|passe|repond) (?:pas|plus)|\bpas (?:d'|acces a |a )?internet"
           r"|\bimpossible d|\bdepann|\bconflit|\bse deconnect|\bcoupe|\bwrong\b|\bproblem|\bissues?\b|\bcan(?:'t|not)\b|\bunable\b|\bdoes ?n[o']t work"
           r"|\bnot working|\btroubleshoot|\bconflict|\bdisconnect|\bno internet|\bwon'?t\b")  # something does not work
DIAG = SYMPTOM + (r"|\bpourquoi\b|\bque faire|\bcomment (?:le |la |l'|les )?(?:resoudre|corriger|reparer|regler)|\bdiagnos|\bcorrecte?s?\b|\bbonne config"
                  r"|\bvalides?\b|\bincoheren|\bwhy\b|\bfix\b|\bcorrect\b|\bvalid\b")  # or the settings are to be judged


def roles(q):
    """Each IPv4 address with what the question calls it: ("gateway"|"dns"|"mask"|"host"|None, ip, prefix).

    The name is read in the clause just before the address ("Passerelle : 192.168.2.1", "la passerelle
    a l'adresse 10.0.0.1"); a gateway, a DNS server or a mask named there wins over a mere "adresse"."""
    out, last = [], 0
    for m in CIDR.finditer(q.text):
        clause = re.split(CLAUSE, q.fold[last:m.start()])[-1]
        if not clause.strip(" :=") and last:  # "Passerelle :" then the value
            clause = q.fold[last:m.start()]
        found = [(x.end(), role) for role, p in SPECIFIC for x in re.finditer(p, clause)]
        role = max(found)[1] if found else "host" if re.search(HOST, clause) else None
        # Carry the DNS label only across an explicit list separator: "DNS 8.8.8.8, 1.1.1.1", "… / 1.1.1.1",
        # "… ; 1.1.1.1", "… ou 1.1.1.1"; a name before the next address ("et IP 10.0.0.8") stops it.
        gap = q.fold[last:m.start()].strip()
        if (role is None and m.group(2) is None and out and out[-1][0] == "dns"
                and re.fullmatch(r"(?:[,;/|]|[,;]?\s*(?:et|and|ou|or))", gap)):
            role = "dns"
        if role is None and m.group(2) is None and is_mask(m.group(1)) is not None and m.group(1).startswith("255."):
            role = "mask"
        out.append((role, m.group(1), int(m.group(2)) if m.group(2) else None))
        last = m.end()
    return out


def special(ip, fr):
    """Why an address cannot be a machine's own, or None."""
    a = ipaddress.ip_address(ip)
    if a.is_link_local:
        return ("adresse automatique (APIPA, RFC 3927) : la machine n'a pas reçu d'adresse du serveur DHCP" if fr else
                "automatic address (APIPA, RFC 3927): the machine got no address from the DHCP server")
    if a.is_loopback:
        return "adresse de bouclage : elle ne sort jamais de la machine" if fr else "loopback address: it never leaves the machine"
    if a.is_unspecified:
        return "0.0.0.0 veut dire « pas d'adresse »" if fr else "0.0.0.0 means “no address”"
    if a.is_multicast:
        return "adresse de multidiffusion (224.0.0.0/4) : elle désigne un groupe, pas une machine" if fr else "multicast address (224.0.0.0/4): it names a group, not a machine"
    if int(a) >= int(ipaddress.ip_address("240.0.0.0")):
        return "adresse réservée (240.0.0.0/4 et 255.255.255.255) : aucune machine ne la porte" if fr else "reserved address (240.0.0.0/4 and 255.255.255.255): no machine has it"
    return None


def configuration(q):
    """"IP 192.168.1.50, masque 255.255.255.0, passerelle 192.168.2.1: pas d'Internet, pourquoi ?"

    Checks a machine's settings against each other, on the bits: a gateway outside the network, a mask
    that is not one, an address that is the network's or the broadcast, a conflict, an automatic address.
    Only what follows from the values; whatever cannot be decided from them is said as such."""
    f, fr, lang = q.fold, q.fr, q.lang
    rs = roles(q)
    hosts = [(ip, p) for role, ip, p in rs if role in ("host", None)]
    gws = [(ip, p) for role, ip, p in rs if role == "gateway"]
    dnss = [ip for role, ip, _ in rs if role == "dns"]
    masks = [ip for role, ip, _ in rs if role == "mask"]
    diag = re.search(DIAG, f)
    calc = any(re.search(p, asked(q.text)) for k, p in ASK.items() if k != "mask") or re.search(r"\bcombien|how many|how much", asked(q.text))
    if not hosts or len(gws) > 1 or len(masks) > 1 or len(dnss) > 2 or any(int(x) > 255 for _, ip, _ in rs for x in ip.split(".")):
        return None
    if len(hosts) > 1:  # several machines: only a conflict between them is read here
        seen = [ip for ip, _ in hosts]
        twice = sorted({ip for ip in seen if seen.count(ip) > 1})
        if not (diag and twice):
            return None
        return S("subnet", lang, q.t(f"**Conflit d'adresses : {twice[0]} est donnée à plusieurs machines.**", f"**Address conflict: {twice[0]} is given to several machines.**"),
                 (q.t("Sur un même réseau, deux machines ne peuvent pas avoir la même adresse : les réponses vont tantôt à l'une, tantôt à l'autre, et les deux perdent des connexions.",
                      "On one network two machines cannot share an address: replies go now to one, now to the other, and both lose connections."), "INFERRED"),
                 (q.t("**Solution** : donner à chacune une adresse libre du réseau, ou laisser le DHCP les attribuer.", "**Fix**: give each one a free address of the network, or let DHCP assign them."), "INFERRED"),
                 method="ipaddress", data={"conflict": twice})
    host, hp = hosts[0]
    gw = gws[0][0] if gws else None
    if not (gws or masks or dnss or hp is not None) and not re.search(SYMPTOM, f):
        return None  # one address alone ("pourquoi 127.0.0.1 est spéciale ?") is a question about it, not settings to check
    if not (diag or not calc):
        return None
    problems, items = [], []
    why = special(host, fr)
    if why:
        problems.append(("host_special", q.t(f"**Problème : {host} n'est pas une adresse utilisable** — {why}.", f"**Problem: {host} is not a usable address** — {why}.")))
        if ipaddress.ip_address(host).is_link_local:
            problems[-1] = problems[-1] + (q.t("**Solution** : vérifier le câble ou le Wi-Fi et le serveur DHCP (souvent le routeur ou la box), puis redemander une adresse : `ipconfig /renew` sous Windows, `sudo dhclient` sous Linux.",
                                               "**Fix**: check the cable or Wi-Fi and the DHCP server (often the router), then ask for an address again: `ipconfig /renew` on Windows, `sudo dhclient` on Linux."),)
    mp = None
    if masks:
        mp = is_mask(masks[0])
        if mp is None:
            bits = ".".join(f"{int(x):08b}" for x in masks[0].split("."))
            problems.append(("mask_invalid", q.t(f"**Problème : {masks[0]} n'est pas un masque valide.** En binaire, {bits} : un masque est une suite de 1 puis une suite de 0.",
                                                f"**Problem: {masks[0]} is not a valid mask.** In binary, {bits}: a mask is a run of 1s then a run of 0s.")))
        elif hp is not None and hp != mp:
            problems.append(("mask_mismatch", q.t(f"**Problème : le préfixe /{hp} et le masque {masks[0]} (/{mp}) ne disent pas la même chose.**", f"**Problem: the prefix /{hp} and the mask {masks[0]} (/{mp}) disagree.**")))
    p = hp if hp is not None else mp
    if p is None:
        if problems:
            return S("subnet", lang, *[x for pr in problems for x in pr[1:]], method="ipaddress", value=problems[0][0], data={"problems": [x[0] for x in problems]})
        if diag and (gw or masks):
            return need("subnet", lang, "le masque ou le préfixe de l'adresse (par exemple 255.255.255.0 ou /24)", "the address's mask or prefix (for example 255.255.255.0 or /24)", "ipaddress", {"address": host})
        return None
    if not gw and not problems and not (diag and p < 31 and host in (str(net_of(host, p).network_address), str(net_of(host, p).broadcast_address))):
        return None  # nothing to hold the address against
    net = net_of(host, p)
    mask = net.netmask
    lo, hi = (net[0], net[-1]) if p >= 31 else (net[1], net[-2])
    ends = (net.network_address, net.broadcast_address) if p < 31 else ()
    on_link = lambda ip: (int(ipaddress.ip_address(ip)) & int(mask)) == int(net.network_address)  # noqa: E731  the bits, besides ipaddress
    if ipaddress.ip_address(host) in ends:
        what = q.t("l'adresse du réseau", "the network address") if ipaddress.ip_address(host) == net.network_address else q.t("l'adresse de diffusion (broadcast)", "the broadcast address")
        problems.append(("host_end", q.t(f"**Problème : {host} est {what} de {net}**, pas une adresse de machine.", f"**Problem: {host} is {what} of {net}**, not a machine's address."),
                         q.t(f"**Solution** : choisir une adresse libre entre {lo} et {hi}.", f"**Fix**: pick a free address between {lo} and {hi}.")))
    if p == 32 and gw and not problems and gw != host:
        # A host route gives us no separate on-link address to suggest.
        missing = q.t("la route vers la passerelle", "the route to the gateway")
        return S("subnet", lang,
                 q.t(f"Le préfixe /32 désigne uniquement {host}.", f"The /32 prefix covers only {host}."),
                 (q.t(f"Quelle route est configurée pour joindre la passerelle {gw} sur cette interface ?",
                      f"Which route is configured to reach gateway {gw} on this interface?"), "UNKNOWN"),
                 missing=[missing], method="ipaddress", data={"network": str(net), "prefix": p})
    gw_ok = None
    if gw:
        inside = ipaddress.ip_address(gw) in net
        assert inside == on_link(gw)
        gw_ok = inside and gw != host and ipaddress.ip_address(gw) not in ends and special(gw, fr) is None
        if gw == host:
            problems.append(("gateway_is_host", q.t(f"**Problème : la passerelle {gw} est l'adresse de la machine elle-même.**", f"**Problem: the gateway {gw} is the machine's own address.**"),
                             (q.t("Les paquets pour Internet lui reviennent au lieu d'aller au routeur.", "Packets for the Internet come back to it instead of going to the router."), "INFERRED"),
                             q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")))
        elif not inside:
            fix = [q.t(f"**Solution** : mettre comme passerelle l'adresse du routeur **dans {net}**, donc entre {lo} et {hi}.", f"**Fix**: set as gateway the router's address **in {net}**, so between {lo} and {hi}.")]
            k = net
            while ipaddress.ip_address(gw) not in k:
                k = k.supernet()
            if k.prefixlen >= 16 and ipaddress.ip_address(host) not in (k.network_address, k.broadcast_address):
                fix.append(q.t(f"Autre cas : si tout ton réseau utilise vraiment un masque plus large, le plus petit qui contient les deux adresses est /{k.prefixlen} ({k.netmask}, réseau {k}). À ne changer que si le routeur et les autres machines l'utilisent aussi.",
                               f"Other case: if your whole network really uses a wider mask, the smallest one holding both addresses is /{k.prefixlen} ({k.netmask}, network {k}). Change it only if the router and the other machines use it too."))
            problems.append(("gateway_outside", q.t(f"**Problème : la passerelle {gw} est en dehors du réseau de la machine.**", f"**Problem: the gateway {gw} is outside the machine's network.**"),
                             (q.t(f"La machine parle directement aux adresses de {net}, mais elle ne peut pas joindre sa passerelle : rien ne sort donc vers les autres réseaux ni vers Internet.",
                                  f"The machine talks directly to the addresses of {net}, but it cannot reach its gateway: so nothing goes out to other networks or to the Internet."), "INFERRED"), *fix))
        elif ipaddress.ip_address(gw) in ends:
            problems.append(("gateway_end", q.t(f"**Problème : la passerelle {gw} est l'adresse {'du réseau' if ipaddress.ip_address(gw) == net.network_address else 'de diffusion (broadcast)'} de {net}**, aucun routeur ne peut la porter.",
                                                f"**Problem: the gateway {gw} is the {'network' if ipaddress.ip_address(gw) == net.network_address else 'broadcast'} address of {net}**: no router can have it."),
                             q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")))
        elif special(gw, fr):
            problems.append(("gateway_special", q.t(f"**Problème : la passerelle {gw} n'est pas utilisable** — {special(gw, fr)}.", f"**Problem: the gateway {gw} is not usable** — {special(gw, fr)}.")))
    invalid_dns = set()
    for d in dnss:
        if ipaddress.ip_address(d) in ends or ipaddress.ip_address(d).is_unspecified or ipaddress.ip_address(d).is_multicast:
            invalid_dns.add(d)
            problems.append(("dns_invalid", q.t(f"**Problème : le serveur DNS {d} ne peut pas être une machine** — {special(d, fr) or 'c’est une adresse de bout du réseau ' + str(net)}.".replace("’", "'"), f"**Problem: the DNS server {d} cannot be a machine** — {special(d, fr) or 'it is an end address of ' + str(net)}.")))
    ok, bad = "✅", "❌"
    items.append((q.t(f"- Adresse {host} : {bad if any(c[0] in ('host_special', 'host_end') for c in problems) else ok} ", f"- Address {host}: {bad if any(c[0] in ('host_special', 'host_end') for c in problems) else ok} ")
                  + (q.t(f"dans {net}, ni adresse du réseau ni broadcast", f"in {net}, neither network nor broadcast address") if not any(c[0] in ("host_special", "host_end") for c in problems) else q.t("voir plus haut", "see above")), "USER_INPUT"))
    items.append(q.t(f"- Masque {mask} (/{p}) : {bad if any(c[0].startswith('mask') for c in problems) else ok} réseau {net}, adresses utilisables de {lo} à {hi}",
                     f"- Mask {mask} (/{p}): {bad if any(c[0].startswith('mask') for c in problems) else ok} network {net}, usable addresses {lo} to {hi}"))
    if gw:
        items.append(q.t(f"- Passerelle {gw} : {ok + ' dans ' + str(net) if gw_ok else bad + (' hors de ' + str(net) if not ipaddress.ip_address(gw) in net else ' voir plus haut')}",
                         f"- Gateway {gw}: {ok + ' in ' + str(net) if gw_ok else bad + (' outside ' + str(net) if not ipaddress.ip_address(gw) in net else ' see above')}"))
    for d in dnss:
        if d in invalid_dns:
            items.append(q.t(f"- DNS {d} : {bad} voir plus haut", f"- DNS {d}: {bad} see above"))
        elif ipaddress.ip_address(d) in net:
            items.append(q.t(f"- DNS {d} : {ok} dans le réseau local", f"- DNS {d}: {ok} on the local network"))
        else:
            items.append((q.t(f"- DNS {d} : {ok} valeur possible, hors du réseau local : joignable seulement par la passerelle", f"- DNS {d}: {ok} possible value, off the local network: reachable only through the gateway"), "INFERRED"))
    if not problems:
        if not diag:
            return None
        head = [q.t(f"**Ces réglages sont cohérents entre eux** : la passerelle {gw} est bien dans {net}." if gw else f"**Ces réglages sont cohérents entre eux** : {host} est une adresse de machine de {net}.",
                    f"**These settings agree with each other**: the gateway {gw} is in {net}." if gw else f"**These settings agree with each other**: {host} is a machine address of {net}."),
                (q.t("Ces valeurs seules ne confirment ni l'adresse réelle du routeur ni sa disponibilité.", "These values alone cannot confirm the router's actual address or availability."), "INFERRED")]
    else:
        head = [x for pr in problems for x in pr[1:]]
    # Do not turn a guessed gateway or a rejected resolver into a check.
    target = gw if gw_ok else None
    valid_dns = [d for d in dnss if d not in invalid_dns]
    public = next((d for d in valid_dns if ipaddress.ip_address(d).is_global and d != host), None)
    tests = [f"ping {target}"] if target else []
    tests += [f"ping {public}"] if public else []
    tests += [f"nslookup example.com {valid_dns[0]}"] if valid_dns else []
    check = (q.t("Pour vérifier, une fois corrigé :" if problems else "Pour vérifier :", "To check, once fixed:" if problems else "To check:") + "\n```\n" + "\n".join(tests) + "\n```", "INFERRED") if tests else ""
    return S("subnet", lang, *head, q.t("**Les réglages un par un :**", "**The settings one by one:**"), *items, check,
             method="ipaddress", checked="recomputed on the bits", value=problems[0][0] if problems else "consistent",
             data={"network": str(net), "prefix": p, "problems": [x[0] for x in problems], "used": [F(p)]})
