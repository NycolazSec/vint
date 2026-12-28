"""The checks of a machine's settings against each other, on the bits.

check(q, settings) gives None when the message has no settings to judge, or a Check: the network the
address is in, and the findings. A finding keeps apart what the calculation shows (fact: always true,
computed) from what it breaks (effect) and from the cases where the setting still works (caveats):
"the gateway is outside the network" is a fact; "so nothing goes out" holds unless a route reaches it.

A Check's form says which answer it calls for:

    settings    the address, its mask, its gateway and its DNS servers, checked one by one
    conflict    the same address given to several machines
    no_prefix   no mask nor prefix: only what can be said without one, or a question
    host_route  a /32 with a gateway: the route to the gateway is needed
    routes      several default routes, through several interfaces: the one with the lowest metric wins
"""
import ipaddress
import re
from dataclasses import dataclass, field

from vint.diag import systems
from vint.diag.read import SYMPTOM, special
from vint.solve import netcalc as N

ORDER = ("host_special", "mask_invalid", "mask_mismatch", "host_end", "gateway_is_host", "gateway_special", "gateway_outside", "gateway_end", "dns_invalid")
GATEWAY = ("gateway_is_host", "gateway_outside", "gateway_end", "gateway_special")
EVERYTHING = ("internet_ko", "names_ko")


@dataclass
class Caveat:
    """A case where the setting still works: open until the facts rule it out or show it."""
    code: str  # route, direct_link, which_mask, shared
    text: str  # how it could still work
    settle: str  # what would tell
    state: str = "open"  # open, excluded (ruled out by the facts), holds (shown by the facts)
    because: str = ""  # what showed it or ruled it out
    ask: str = ""  # the check as a key, for a conversation (vint/diag/converse.py): routes, addresses, route_get...

    def __post_init__(self):
        self.ask = self.ask or {"route": "routes", "which_mask": "addresses", "direct_link": "dhcp_expected", "shared": "vip",
                                "which_route": "route_get", "route_ok": "route_get"}.get(self.code, "")


@dataclass
class Finding:
    code: str  # one of ORDER, or a cause found by its symptoms (vint/diag/reason.py)
    title: str  # what is wrong, in one line
    detail: str = ""  # said right after the title
    fact: str = ""  # what the calculation shows: true whatever happens
    effect: str = ""  # what it breaks
    fix: list = field(default_factory=list)
    explains: tuple = EVERYTHING  # the symptoms it accounts for
    caveats: list = field(default_factory=list)
    check: str = ""  # for a cause found by its symptoms: the test that tells
    ask: str = ""  # that test as a key: ping:gateway, neigh:gateway, ping:public, router_status, nslookup...
    # Set by vint/diag/reason.py
    level: str = ""  # certain, probable, possible, excluded
    role: str = ""  # primary, secondary, consequence, excluded
    follows: str = ""  # for a consequence: why it follows from the primary cause
    when: str = ""  # "mask": true only if the machine applies the other mask (mask_mismatch)


@dataclass
class Check:
    form: str
    host: str = None
    prefix: int = None
    network: object = None  # ipaddress.IPv4Network
    first: object = None  # the first and last usable addresses
    last: object = None
    ends: tuple = ()  # the network and broadcast addresses, when the prefix has them
    gateway: str = None
    gateway_ok: bool = None
    dns: list = field(default_factory=list)
    invalid_dns: set = field(default_factory=set)
    findings: list = field(default_factory=list)
    conflict: list = field(default_factory=list)
    other_prefix: int = None  # mask_mismatch: the prefix the mask gives
    settings: object = None  # vint.diag.read.Settings
    hypotheses: list = field(default_factory=list)  # causes found by the symptoms (reason.py)
    consequences: list = field(default_factory=list)  # (text, origin)
    unexplained: list = field(default_factory=list)  # symptoms no finding accounts for


INTERFACES = r"\bethernet\b|\bwi-?fi\b|\bwlan\d*\b|\beth\d\b|\ben\d\b|\binterfaces?\b|\bcarte\b|\badapter\b|\bcable\b|\bvpn\b|\b[45]g\b|\bpartage de connexion\b|\btethering\b"


def check(q, s):
    fr = q.fr
    system = s.system
    defaults = [r for r in s.routes if r.dest == "default" and r.via]
    if len({r.via for r in defaults}) > 1 or (not defaults and len(s.gateways) == 2 and len(s.hosts) == 2 and s.judged and re.search(INTERFACES, q.fold)):
        return _competing(q, s, defaults)
    if not s.hosts or len(s.gateways) > 1 or len(s.masks) > 1 or len(s.dns) > 2 or any(int(x) > 255 for _, ip, _ in s.roles for x in ip.split(".")):
        return None
    if len(s.hosts) > 1:  # several machines: only a conflict between them is read here
        seen = [ip for ip, _ in s.hosts]
        again = re.findall(r"\bsrc (\d+(?:\.\d+){3})\b", q.fold)  # "ip route get" writes the machine's own address again: no second machine
        twice = sorted({ip for ip in seen if seen.count(ip) - again.count(ip) > 1} - {ip for ip, _ in s.gateways} - set(s.dns))
        if not (s.judged and twice):
            return None
        c = Check("conflict", conflict=twice, settings=s)
        cp = next((x for ip, x in s.hosts if ip == twice[0] and x is not None), None)
        cp = cp if cp is not None else N.is_mask(s.masks[0]) if s.masks else None
        gw = s.gateways[0][0] if s.gateways else None
        c.findings.append(Finding(
            "conflict", q.t(f"Conflit d'adresses : {twice[0]} est donnée à plusieurs machines.", f"Address conflict: {twice[0]} is given to several machines."),
            fact=q.t(f"La même adresse {twice[0]} apparaît pour plusieurs machines.", f"The same address {twice[0]} appears for several machines."),
            effect=q.t("Sur un même réseau, deux machines ne peuvent pas avoir la même adresse : les réponses vont tantôt à l'une, tantôt à l'autre, et les deux perdent des connexions.",
                       "On one network two machines cannot share an address: replies go now to one, now to the other, and both lose connections."),
            fix=[q.t("**Solution** : donner à chacune une adresse libre du réseau, ou laisser le DHCP les attribuer.", "**Fix**: give each one a free address of the network, or let DHCP assign them.")],
            explains=("intermittent", "internet_ko", "names_ko"),
            caveats=[Caveat("shared", q.t("une adresse virtuelle de redondance (VRRP, keepalived) est partagée volontairement : une seule machine la porte à la fois",
                                          "a virtual redundancy address (VRRP, keepalived) is shared on purpose: only one machine holds it at a time"),
                            q.t(f"vérifier si {twice[0]} est une adresse virtuelle de ce genre ; sinon, le conflit est confirmé",
                                f"check whether {twice[0]} is such a virtual address; if not, the conflict is confirmed"))] if s.shared else []))
        if gw and cp is not None and cp < 31 and ipaddress.ip_address(gw) not in N.net_of(twice[0], cp):
            net = N.net_of(twice[0], cp)
            c.host, c.prefix, c.network, c.gateway = twice[0], cp, net, gw
            c.findings.append(_outside(q, twice[0], net, gw, system))
        return c
    host, hp = s.hosts[0]
    gw = s.gateways[0][0] if s.gateways else None
    if not (s.gateways or s.masks or s.dns or hp is not None) and not re.search(SYMPTOM, q.fold):
        return None  # one address alone ("pourquoi 127.0.0.1 est spéciale ?") is a question about it, not settings to check
    if not (s.judged or not s.calculation):
        return None
    c = Check("settings", host=host, gateway=gw, dns=list(s.dns), settings=s)
    problems = c.findings
    why = special(host, fr)
    if why:
        a = ipaddress.ip_address(host)
        f = Finding("host_special", q.t(f"{host} n'est pas une adresse utilisable", f"{host} is not a usable address"), detail=why,
                    fact=_in_block(q, host))
        if a.is_link_local:
            f.effect = q.t("Un routeur ne transmet jamais un paquet venant d'une adresse automatique (RFC 3927, section 7) : Internet et les autres réseaux sont hors de portée.",
                           "A router never forwards a packet from an automatic address (RFC 3927, section 7): the Internet and other networks are out of reach.")
            f.fix = [q.t(f"**Solution** : vérifier le câble ou le Wi-Fi et le serveur DHCP (souvent le routeur ou la box), puis redemander une adresse : {systems.per_system(system, 'dhcp', fr)}.",
                         f"**Fix**: check the cable or Wi-Fi and the DHCP server (often the router), then ask for an address again: {systems.per_system(system, 'dhcp', fr)}.")]
            f.caveats = [Caveat("direct_link", q.t("entre deux machines reliées directement, sans serveur DHCP, une adresse automatique est normale",
                                                    "between two machines linked directly, with no DHCP server, an automatic address is normal"),
                                q.t("dire si la machine doit recevoir son adresse d'un serveur DHCP", "say whether the machine should get its address from a DHCP server"))]
        else:
            f.effect = q.t("Aucun paquet ne peut partir de cette adresse vers un autre réseau.", "No packet can leave that address for another network.")
            renew = systems.per_system(system, "dhcp", fr)
            f.fix = [q.t("**Solution** : donner à la machine une adresse libre du réseau de son routeur, ou la laisser en obtenir une par le DHCP" + (f" : {renew}." if renew else "."),
                         "**Fix**: give the machine a free address of its router's network, or let it get one from DHCP" + (f": {renew}." if renew else "."))]
        problems.append(f)
    mp = None
    if s.masks:
        mp = N.is_mask(s.masks[0])
        if mp is None:
            bits = ".".join(f"{int(x):08b}" for x in s.masks[0].split("."))
            problems.append(Finding("mask_invalid", q.t(f"{s.masks[0]} n'est pas un masque valide.", f"{s.masks[0]} is not a valid mask."),
                                    fact=q.t(f"En binaire, {bits} : un masque est une suite de 1 puis une suite de 0.", f"In binary, {bits}: a mask is a run of 1s then a run of 0s."),
                                    fix=[q.t("**Solution** : mettre le vrai masque du réseau, celui du routeur et des autres machines.", "**Fix**: set the network's real mask, the one of the router and the other machines.")]))
        elif hp is not None and hp != mp:
            c.other_prefix = mp
            problems.append(Finding("mask_mismatch", q.t(f"le préfixe /{hp} et le masque {s.masks[0]} (/{mp}) ne disent pas la même chose.", f"the prefix /{hp} and the mask {s.masks[0]} (/{mp}) disagree."),
                                    fact=q.t(f"/{hp} correspond au masque {ipaddress.ip_network(f'0.0.0.0/{hp}').netmask}, et {s.masks[0]} à /{mp}.",
                                             f"/{hp} is the mask {ipaddress.ip_network(f'0.0.0.0/{hp}').netmask}, and {s.masks[0]} is /{mp}."),
                                    caveats=[Caveat("which_mask", q.t("seul le masque que la machine applique vraiment compte : l'une des deux valeurs n'est peut-être qu'une erreur de recopie",
                                                                      "only the mask the machine really applies counts: one of the two values may only be a copying mistake"),
                                                    q.t(f"lire le masque appliqué : {systems.per_system(system, 'addresses', fr)}", f"read the applied mask: {systems.per_system(system, 'addresses', fr)}"))]))
    p = hp if hp is not None else mp
    c.prefix = p
    if p is None:
        if gw and gw == host:
            problems.append(Finding("gateway_is_host", q.t(f"la passerelle {gw} est l'adresse de la machine elle-même.", f"the gateway {gw} is the machine's own address."),
                                    fact=q.t(f"La machine et sa passerelle ont la même adresse, {gw}.", f"The machine and its gateway have the same address, {gw}."),
                                    effect=q.t("Les paquets pour Internet lui reviennent au lieu d'aller au routeur.", "Packets for the Internet come back to it instead of going to the router."),
                                    fix=[q.t("**Solution** : mettre l'adresse du routeur du réseau.", "**Fix**: set the address of the network's router.")]))
        if problems or (s.judged and (gw or s.masks)):
            c.form = "no_prefix"
            return c
        return None
    if not gw and not problems and not (s.judged and p < 31 and host in (str(N.net_of(host, p).network_address), str(N.net_of(host, p).broadcast_address))):
        return None  # nothing to hold the address against
    net = N.net_of(host, p)
    mask = net.netmask
    c.network = net
    c.first, c.last = (net[0], net[-1]) if p >= 31 else (net[1], net[-2])
    lo, hi = c.first, c.last
    ends = c.ends = (net.network_address, net.broadcast_address) if p < 31 else ()
    on_link = lambda ip: (int(ipaddress.ip_address(ip)) & int(mask)) == int(net.network_address)  # noqa: E731  the bits, besides ipaddress
    span = q.t(f"{net} va de {net.network_address} à {net.broadcast_address}", f"{net} runs from {net.network_address} to {net.broadcast_address}")
    if ipaddress.ip_address(host) in ends:
        first = ipaddress.ip_address(host) == net.network_address
        what = q.t("l'adresse du réseau", "the network address") if first else q.t("l'adresse de diffusion (broadcast)", "the broadcast address")
        problems.append(Finding("host_end", q.t(f"{host} est {what} de {net}", f"{host} is {what} of {net}"), detail=q.t("pas une adresse de machine", "not a machine's address"),
                                fact=q.t(f"{span} ; {host} en est la {'première' if first else 'dernière'} adresse.", f"{span}; {host} is its {'first' if first else 'last'} address."),
                                effect=q.t("Ces deux adresses sont réservées (RFC 1122) : aucune machine ne doit les porter.", "Those two addresses are reserved (RFC 1122): no machine may hold them."),
                                fix=[q.t(f"**Solution** : choisir une adresse libre entre {lo} et {hi}.", f"**Fix**: pick a free address between {lo} and {hi}.")]))
    if p == 32 and gw and not problems and gw != host:
        c.form = "host_route"
        return c
    if gw:
        inside = ipaddress.ip_address(gw) in net
        assert inside == on_link(gw)
        c.gateway_ok = inside and gw != host and ipaddress.ip_address(gw) not in ends and special(gw, fr) is None
        if gw == host:
            problems.append(Finding("gateway_is_host", q.t(f"la passerelle {gw} est l'adresse de la machine elle-même.", f"the gateway {gw} is the machine's own address."),
                                    fact=q.t(f"La machine et sa passerelle ont la même adresse, {gw}.", f"The machine and its gateway have the same address, {gw}."),
                                    effect=q.t("Les paquets pour Internet lui reviennent au lieu d'aller au routeur.", "Packets for the Internet come back to it instead of going to the router."),
                                    fix=[q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")]))
        elif special(gw, fr):
            problems.append(Finding("gateway_special", q.t(f"la passerelle {gw} n'est pas utilisable", f"the gateway {gw} is not usable"), detail=special(gw, fr),
                                    fact=_in_block(q, gw),
                                    fix=[q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")]))
        elif not inside:
            problems.append(_outside(q, host, net, gw, system))
        elif ipaddress.ip_address(gw) in ends:
            problems.append(Finding("gateway_end", q.t(f"la passerelle {gw} est l'adresse {'du réseau' if ipaddress.ip_address(gw) == net.network_address else 'de diffusion (broadcast)'} de {net}", f"the gateway {gw} is the {'network' if ipaddress.ip_address(gw) == net.network_address else 'broadcast'} address of {net}"),
                                    detail=q.t("aucun routeur ne peut la porter", "no router can have it"),
                                    fact=q.t(f"{span}.", f"{span}."),
                                    effect=q.t("Aucun routeur ne répond à cette adresse : rien ne sort vers les autres réseaux ni vers Internet.", "No router answers at that address: nothing goes out to other networks or to the Internet."),
                                    fix=[q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")]))
        if c.other_prefix is not None and inside and gw != host:
            other = N.net_of(host, c.other_prefix)
            if ipaddress.ip_address(gw) not in other:  # inside with the prefix, outside with the mask
                problems.append(Finding("gateway_outside", q.t(f"avec le masque {s.masks[0]}, la passerelle {gw} serait en dehors de {other}", f"with the mask {s.masks[0]}, the gateway {gw} would be outside {other}"),
                                        fact=q.t(f"{other} va de {other.network_address} à {other.broadcast_address} ; {gw} n'y est pas.", f"{other} runs from {other.network_address} to {other.broadcast_address}; {gw} is not in it."),
                                        effect=q.t("Si la machine applique ce masque, elle ne peut pas joindre sa passerelle : rien ne sort vers Internet.",
                                                   "If the machine applies that mask, it cannot reach its gateway: nothing goes out to the Internet."), when="mask"))
    for d in s.dns:
        a = ipaddress.ip_address(d)
        if a in ends or a.is_unspecified or a.is_multicast:
            c.invalid_dns.add(d)
            problems.append(Finding("dns_invalid", q.t(f"le serveur DNS {d} ne peut pas être une machine", f"the DNS server {d} cannot be a machine"),
                                    detail=(special(d, fr) or q.t(f"c'est une adresse de bout du réseau {net}", f"it is an end address of {net}")),
                                    fact=_in_block(q, d) if special(d, fr) else q.t(f"{span} ; {d} en est une extrémité.", f"{span}; {d} is one of its ends."),
                                    effect=q.t("Aucun serveur ne répond à cette adresse : les noms (example.com) ne peuvent pas être traduits en adresses par lui.",
                                               "No server answers at that address: names (example.com) cannot be turned into addresses by it."),
                                    fix=[q.t("**Solution** : mettre l'adresse d'un vrai serveur DNS, souvent celle du routeur ou de la box.", "**Fix**: set the address of a real DNS server, often the router's.")],
                                    explains=("names_ko", "internet_ko")))
    if not problems and not s.judged:
        return None
    return c


def _competing(q, s, defaults):
    """Several default routes, through several interfaces: all the traffic for other networks takes the one
    with the lowest metric. When that network has no way out, nothing goes out, even if the other has."""
    fr, system = q.fr, s.system
    c = Check("routes", host=s.hosts[0][0] if s.hosts else None, settings=s)
    get = systems.per_system(system, "route_get", fr, target="1.1.1.1")
    if defaults:
        ranked = sorted(defaults, key=lambda r: r.metric or 0)
        win, other = ranked[0], next(r for r in ranked if r.via != ranked[0].via)
        c.gateway = win.via
        on = lambda r: f" ({r.dev})" if r.dev and not re.fullmatch(r"[\d.]+", r.dev) else ""  # noqa: E731
        metric = lambda r: q.t(f", métrique {r.metric}", f", metric {r.metric}") if r.metric else ""  # noqa: E731
        tie = (win.metric or 0) == (other.metric or 0)
        f = Finding("competing_routes", q.t(f"deux routes par défaut se font concurrence : le trafic vers Internet part par {win.via}{on(win)}", f"two default routes compete: the traffic for the Internet leaves through {win.via}{on(win)}"),
                    detail=q.t(f"et non par {other.via}{on(other)}", f"not through {other.via}{on(other)}"),
                    fact=(q.t(f"deux routes par défaut, via {win.via}{metric(win)}, et via {other.via}{metric(other)} ; ", f"two default routes, via {win.via}{metric(win)}, and via {other.via}{metric(other)}; ")
                          + (q.t("à métrique égale, le système en choisit une, et rien ne dit laquelle.", "with equal metrics the system picks one, and nothing says which.") if tie else
                             q.t(f"la plus petite métrique l'emporte, donc {win.via}.", f"the lowest metric wins, so {win.via}."))))
    else:
        (h1, _), (h2, _) = s.hosts
        (g1, _), (g2, _) = s.gateways
        win = other = None
        f = Finding("competing_routes", q.t(f"deux interfaces ont chacune une passerelle ({g1} et {g2}) : une seule route par défaut sert à la fois", f"two interfaces each have a gateway ({g1} and {g2}): only one default route is used at a time"),
                    fact=q.t("Chaque interface avec une passerelle ajoute une route par défaut ; le système prend celle de plus petite métrique.", "Each interface with a gateway adds a default route; the system takes the one with the lowest metric."))
        f.caveats.append(Caveat("which_route", q.t("je ne sais pas laquelle l'emporte ici", "I do not know which one wins here"),
                                q.t(f"voir la route vraiment utilisée : {get}, ou afficher la table : {systems.per_system(system, 'routes', fr)}", f"see the route really used: {get}, or show the table: {systems.per_system(system, 'routes', fr)}")))
    f.effect = q.t(f"Tout le trafic vers les autres réseaux et Internet passe par {win.via if win else 'cette route'} : si ce réseau n'a pas accès à Internet, plus rien ne sort, même si l'autre interface y a accès.",
                   f"All the traffic for other networks and the Internet goes through {win.via if win else 'that route'}: if that network has no Internet access, nothing goes out, even if the other interface has.")
    if win:
        f.caveats.append(Caveat("route_ok", q.t(f"si le réseau de {win.via} a lui aussi accès à Internet, cette route marche et la cause est ailleurs", f"if the network of {win.via} has Internet access too, that route works and the cause is elsewhere"),
                                q.t(f"voir la route vraiment utilisée : {get}", f"see the route really used: {get}")))
    remove = systems.per_system(system, "default_del", fr, gw=win.via if win else q.t("<passerelle sans Internet>", "<gateway without Internet>"))
    lasting = systems.per_system(system, "metric", fr)
    which = q.t(f"celle qui passe par {win.via}", f"the one through {win.via}") if win else q.t("celle du réseau sans Internet", "the one of the network without Internet")
    f.fix = [q.t(f"**Solution**, si c'est bien le réseau sans Internet : ne garder qu'une route par défaut, celle du réseau qui a Internet. Retirer {which}" + (f" ({remove} ; elle peut revenir au prochain branchement)" if remove else "")
                 + ", ou donner à son interface une métrique plus grande que l'autre" + (f", ce qui dure : {lasting}" if lasting else "") + ". Le réseau local de cette interface reste joignable : seule la route par défaut change.",
                 f"**Fix**, if it is indeed the network without Internet: keep one default route only, the one of the network with Internet access. Remove {which}" + (f" ({remove}; it may come back at the next connection)" if remove else "")
                 + ", or give its interface a higher metric than the other" + (f", which lasts: {lasting}" if lasting else "") + ". That interface's local network stays reachable: only the default route changes.")]
    f.explains = ("internet_ko", "names_ko", "intermittent")
    c.findings.append(f)
    return c


def _outside(q, host, net, gw, system):
    """The gateway outside the machine's network: computed, and probable until a route to it is ruled out."""
    fr, mask = q.fr, net.netmask
    lo, hi = (net[0], net[-1]) if net.prefixlen >= 31 else (net[1], net[-2])
    span = q.t(f"{net} va de {net.network_address} à {net.broadcast_address}", f"{net} runs from {net.network_address} to {net.broadcast_address}")
    fix = [q.t(f"**Solution** : mettre comme passerelle l'adresse du routeur **dans {net}**, donc entre {lo} et {hi}.", f"**Fix**: set as gateway the router's address **in {net}**, so between {lo} and {hi}.")]
    k = net
    while ipaddress.ip_address(gw) not in k:
        k = k.supernet()
    if k.prefixlen >= 16 and ipaddress.ip_address(host) not in (k.network_address, k.broadcast_address):
        fix.append(q.t(f"Autre cas : si tout ton réseau utilise vraiment un masque plus large, le plus petit qui contient les deux adresses est /{k.prefixlen} ({k.netmask}, réseau {k}). À ne changer que si le routeur et les autres machines l'utilisent aussi.",
                       f"Other case: if your whole network really uses a wider mask, the smallest one holding both addresses is /{k.prefixlen} ({k.netmask}, network {k}). Change it only if the router and the other machines use it too."))
    gnet = ipaddress.ip_address(int(ipaddress.ip_address(gw)) & int(mask))
    return Finding("gateway_outside", q.t(f"la passerelle {gw} est en dehors du réseau de la machine.", f"the gateway {gw} is outside the machine's network."),
                   fact=q.t(f"{span} ; {gw} ET {mask} = {gnet}, et non {net.network_address}.", f"{span}; {gw} AND {mask} = {gnet}, not {net.network_address}."),
                   effect=q.t(f"La machine parle directement aux adresses de {net}, mais elle ne peut pas joindre sa passerelle : rien ne sort donc vers les autres réseaux ni vers Internet.",
                              f"The machine talks directly to the addresses of {net}, but it cannot reach its gateway: so nothing goes out to other networks or to the Internet."),
                   fix=fix,
                   caveats=[Caveat("route", q.t(f"une route explicite vers {gw} sur l'interface (route « on-link ») rend joignable une passerelle hors du réseau ; c'est rare, certains hébergeurs le font",
                                                f"an explicit route to {gw} on the interface (an on-link route) makes a gateway outside the network reachable; it is rare, some hosting providers do it"),
                                   q.t(f"afficher la table de routage : {systems.per_system(system, 'routes', fr)}. Sans route vers {gw}, l'erreur est confirmée",
                                       f"show the routing table: {systems.per_system(system, 'routes', fr)}. With no route to {gw}, the error is confirmed"))])


def _in_block(q, ip):
    """"169.254.12.7 est dans 169.254.0.0/16."; nothing for a block of one address, which the detail names."""
    b = block_of(ipaddress.ip_address(ip))
    return "" if b.endswith("/32") else q.t(f"{ip} est dans {b}.", f"{ip} is in {b}.")


def block_of(a):
    """The reserved block an address is in, as said in the answer."""
    for b in ("169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/32", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"):
        if a in ipaddress.ip_network(b):
            return b
    return str(a)
