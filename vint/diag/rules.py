"""The checks of a machine's settings against each other, on the bits.

check(q, settings) gives None when the message has no settings to judge, or a Check: the network the
address is in, the findings (each one a code and what to say about it), and which gateway and DNS
servers can be tested. A Check's form says which answer it calls for:

    settings    the address, its mask, its gateway and its DNS servers, checked one by one
    conflict    the same address given to several machines
    no_prefix   no mask nor prefix: only what can be said without one, or a question
    host_route  a /32 with a gateway: the route to the gateway is needed
"""
import ipaddress
import re
from dataclasses import dataclass, field

from vint.solve import netcalc as N
from vint.diag.read import SYMPTOM, special


@dataclass
class Finding:
    code: str  # host_special, mask_invalid, mask_mismatch, host_end, gateway_is_host, gateway_outside, gateway_end, gateway_special, dns_invalid
    statements: list  # what to say: text, or (text, origin)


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


def check(q, s):
    fr = q.fr
    if not s.hosts or len(s.gateways) > 1 or len(s.masks) > 1 or len(s.dns) > 2 or any(int(x) > 255 for _, ip, _ in s.roles for x in ip.split(".")):
        return None
    if len(s.hosts) > 1:  # several machines: only a conflict between them is read here
        seen = [ip for ip, _ in s.hosts]
        twice = sorted({ip for ip in seen if seen.count(ip) > 1})
        if not (s.judged and twice):
            return None
        return Check("conflict", conflict=twice)
    host, hp = s.hosts[0]
    gw = s.gateways[0][0] if s.gateways else None
    if not (s.gateways or s.masks or s.dns or hp is not None) and not re.search(SYMPTOM, q.fold):
        return None  # one address alone ("pourquoi 127.0.0.1 est spéciale ?") is a question about it, not settings to check
    if not (s.judged or not s.calculation):
        return None
    c = Check("settings", host=host, gateway=gw, dns=list(s.dns))
    problems = c.findings
    why = special(host, fr)
    if why:
        problems.append(Finding("host_special", [q.t(f"**Problème : {host} n'est pas une adresse utilisable** — {why}.", f"**Problem: {host} is not a usable address** — {why}.")]))
        if ipaddress.ip_address(host).is_link_local:
            problems[-1].statements.append(q.t("**Solution** : vérifier le câble ou le Wi-Fi et le serveur DHCP (souvent le routeur ou la box), puis redemander une adresse : `ipconfig /renew` sous Windows, `sudo dhclient` sous Linux.",
                                               "**Fix**: check the cable or Wi-Fi and the DHCP server (often the router), then ask for an address again: `ipconfig /renew` on Windows, `sudo dhclient` on Linux."))
    mp = None
    if s.masks:
        mp = N.is_mask(s.masks[0])
        if mp is None:
            bits = ".".join(f"{int(x):08b}" for x in s.masks[0].split("."))
            problems.append(Finding("mask_invalid", [q.t(f"**Problème : {s.masks[0]} n'est pas un masque valide.** En binaire, {bits} : un masque est une suite de 1 puis une suite de 0.",
                                                         f"**Problem: {s.masks[0]} is not a valid mask.** In binary, {bits}: a mask is a run of 1s then a run of 0s.")]))
        elif hp is not None and hp != mp:
            problems.append(Finding("mask_mismatch", [q.t(f"**Problème : le préfixe /{hp} et le masque {s.masks[0]} (/{mp}) ne disent pas la même chose.**", f"**Problem: the prefix /{hp} and the mask {s.masks[0]} (/{mp}) disagree.**")]))
    p = hp if hp is not None else mp
    c.prefix = p
    if p is None:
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
    if ipaddress.ip_address(host) in ends:
        what = q.t("l'adresse du réseau", "the network address") if ipaddress.ip_address(host) == net.network_address else q.t("l'adresse de diffusion (broadcast)", "the broadcast address")
        problems.append(Finding("host_end", [q.t(f"**Problème : {host} est {what} de {net}**, pas une adresse de machine.", f"**Problem: {host} is {what} of {net}**, not a machine's address."),
                                             q.t(f"**Solution** : choisir une adresse libre entre {lo} et {hi}.", f"**Fix**: pick a free address between {lo} and {hi}.")]))
    if p == 32 and gw and not problems and gw != host:
        c.form = "host_route"
        return c
    if gw:
        inside = ipaddress.ip_address(gw) in net
        assert inside == on_link(gw)
        c.gateway_ok = inside and gw != host and ipaddress.ip_address(gw) not in ends and special(gw, fr) is None
        if gw == host:
            problems.append(Finding("gateway_is_host", [q.t(f"**Problème : la passerelle {gw} est l'adresse de la machine elle-même.**", f"**Problem: the gateway {gw} is the machine's own address.**"),
                                                        (q.t("Les paquets pour Internet lui reviennent au lieu d'aller au routeur.", "Packets for the Internet come back to it instead of going to the router."), "INFERRED"),
                                                        q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")]))
        elif not inside:
            fix = [q.t(f"**Solution** : mettre comme passerelle l'adresse du routeur **dans {net}**, donc entre {lo} et {hi}.", f"**Fix**: set as gateway the router's address **in {net}**, so between {lo} and {hi}.")]
            k = net
            while ipaddress.ip_address(gw) not in k:
                k = k.supernet()
            if k.prefixlen >= 16 and ipaddress.ip_address(host) not in (k.network_address, k.broadcast_address):
                fix.append(q.t(f"Autre cas : si tout ton réseau utilise vraiment un masque plus large, le plus petit qui contient les deux adresses est /{k.prefixlen} ({k.netmask}, réseau {k}). À ne changer que si le routeur et les autres machines l'utilisent aussi.",
                               f"Other case: if your whole network really uses a wider mask, the smallest one holding both addresses is /{k.prefixlen} ({k.netmask}, network {k}). Change it only if the router and the other machines use it too."))
            problems.append(Finding("gateway_outside", [q.t(f"**Problème : la passerelle {gw} est en dehors du réseau de la machine.**", f"**Problem: the gateway {gw} is outside the machine's network.**"),
                                                        (q.t(f"La machine parle directement aux adresses de {net}, mais elle ne peut pas joindre sa passerelle : rien ne sort donc vers les autres réseaux ni vers Internet.",
                                                             f"The machine talks directly to the addresses of {net}, but it cannot reach its gateway: so nothing goes out to other networks or to the Internet."), "INFERRED"), *fix]))
        elif ipaddress.ip_address(gw) in ends:
            problems.append(Finding("gateway_end", [q.t(f"**Problème : la passerelle {gw} est l'adresse {'du réseau' if ipaddress.ip_address(gw) == net.network_address else 'de diffusion (broadcast)'} de {net}**, aucun routeur ne peut la porter.",
                                                        f"**Problem: the gateway {gw} is the {'network' if ipaddress.ip_address(gw) == net.network_address else 'broadcast'} address of {net}**: no router can have it."),
                                                    q.t(f"**Solution** : mettre l'adresse du routeur, entre {lo} et {hi}.", f"**Fix**: set the router's address, between {lo} and {hi}.")]))
        elif special(gw, fr):
            problems.append(Finding("gateway_special", [q.t(f"**Problème : la passerelle {gw} n'est pas utilisable** — {special(gw, fr)}.", f"**Problem: the gateway {gw} is not usable** — {special(gw, fr)}.")]))
    for d in s.dns:
        if ipaddress.ip_address(d) in ends or ipaddress.ip_address(d).is_unspecified or ipaddress.ip_address(d).is_multicast:
            c.invalid_dns.add(d)
            problems.append(Finding("dns_invalid", [q.t(f"**Problème : le serveur DNS {d} ne peut pas être une machine** — {special(d, fr) or 'c’est une adresse de bout du réseau ' + str(net)}.".replace("’", "'"),
                                                        f"**Problem: the DNS server {d} cannot be a machine** — {special(d, fr) or 'it is an end address of ' + str(net)}.")]))
    if not problems and not s.judged:
        return None
    return c
