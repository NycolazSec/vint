"""Who reaches a program, from the address it listens on: `0.0.0.0:3306`, `127.0.0.1:5432`, `[::]:80`, `*:22`.

The address says which side of the machine is open, not who gets that far: a firewall or a router may still stop them.
`ss` writes `*` for a socket that takes both IPv6 and IPv4, and `[::]` for one kept to IPv6; other tools write `:::` for
both, and Linux takes IPv4 too unless it is told otherwise."""
import ipaddress
import re

ANY = "https://man7.org/linux/man-pages/man7/ip.7.html"
SIX = "https://man7.org/linux/man-pages/man2/IPV6_V6ONLY.2const.html"
AT = re.compile(r"(?<![\w.:/\[\]>-])(\d{1,3}(?:\.\d{1,3}){3}|\*|\[[0-9a-f:]*\]|::(?=:\d))(?::(\d{1,5}|\*)(?![\d.:/]|->)|(?![\w.:/\]]))")
LISTENS = r"\b(?:listen\w*|bind\w*|bound|ecout\w*|lie a|liee a|ss|netstat|lsof|local address|adresse locale)\b"
WHO = (r"\b(?:who|qui)\b[^.?!]{0,40}\b(?:reach|see|access|connect|get|voi[rt]|acced\w*|atteindre|joindre|connecter)\b"
       r"|\b(?:can|could|does|is|are|peu(?:t|vent)|est|sont)\b[^.?!]{0,60}\b(?:reach\w*|access\w*|expos\w*|visible|public|accept\w*|includ\w*|joignable|accessible|joindre|acced\w*)\b")
MEANS = r"\bwhat(?:'s| is|s| does| do)?\b[^.?!]{0,40}\b(?:mean\w*|difference)\b|\bdifference\b|\b(?:veut|veulent) dire\b|\bsignifie\w*\b|\bc'est quoi\b|\b(?:mean|means|veut dire)\b[^.?!]{0,40}\?"


def read(f):
    """[(address, port)] in the order written, or None when the message does not ask what listening there means."""
    if "\n" in f or re.search(r"\b(?:docker|podman)\b", f):
        return None
    found = [(m.group(1), m.group(2) or "") for m in AT.finditer(f)]
    found = [(a.strip("[]") or a, p) for a, p in found if a != "*" or p]
    wide = [x for x in found if x[0] in ("0.0.0.0", "*", "::")]
    if not found or len(found) > 3 or not wide and not re.search(LISTENS, f):
        return None
    if not any(p for _, p in found) and not re.search(LISTENS, f):
        return None  # "a route to 0.0.0.0": no one listens there
    if not re.search(WHO, f) and not re.search(MEANS, f):
        return None
    if re.search(r"\b(?:route|routage|routing|gateway|passerelle)\b", f):
        return None
    out = []
    for a, p in dict.fromkeys(found):
        if a != "*":
            try:
                ipaddress.ip_address(a)
            except ValueError:
                return None
        out.append((a, p))
    return out


def _line(a, p, fr, tool):
    """What one address lets in: (text, source)."""
    shown = f"{f'[{a}]' if ':' in a else a}{':' + p if p else ''}"
    port = (f" au port {p}" if fr else f" to port {p}") if p and p != "*" else ""
    if a == "0.0.0.0":
        return (f"**`{shown}`** : sur toutes les adresses IPv4 de la machine. Tout appareil qui la joint par le réseau peut se connecter{port}, si aucun pare-feu ne le refuse." if fr else
                f"**`{shown}`**: on every IPv4 address of the machine. Any device that reaches it over the network can connect{port}, unless a firewall refuses it."), ANY
    if a == "*" and tool == "lsof":
        return (f"**`{shown}`** dans `lsof` : sur toutes les adresses de la machine, mais dans une seule famille, celle que dit la colonne TYPE (`IPv4` ou `IPv6`). Une ligne `IPv6` prend aussi l'IPv4 sous Linux, sauf réglage contraire." if fr else
                f"**`{shown}`** in `lsof`: on every address of the machine, but of one family, the one its TYPE column gives (`IPv4` or `IPv6`). An `IPv6` line takes IPv4 too on Linux, unless told otherwise."), SIX
    if a == "*":
        return (f"**`{shown}`** : sur toutes les adresses de la machine, en IPv6 et en IPv4 (c'est ainsi que `ss` l'écrit)." if fr else
                f"**`{shown}`**: on every address of the machine, IPv6 and IPv4 (this is how `ss` writes it)."), SIX
    if a == "::" and tool == "ss":
        return (f"**`{shown}`** dans `ss` : sur toutes les adresses IPv6, et **IPv6 seulement**. Quand l'IPv4 est prise aussi, `ss` écrit `*{':' + p if p else ''}`." if fr else
                f"**`{shown}`** in `ss`: on every IPv6 address, and **IPv6 only**. When IPv4 is taken too, `ss` writes `*{':' + p if p else ''}`."), SIX
    if a == "::":
        return (f"**`{shown}`** : sur toutes les adresses IPv6. Sous Linux, **l'IPv4 est prise aussi, sauf réglage contraire** du programme ou de `/proc/sys/net/ipv6/bindv6only` (0 par défaut). Pour trancher : `ss -tlnp` écrit `*{':' + p if p else ''}` quand les deux sont prises, `{shown}` pour l'IPv6 seule." if fr else
                f"**`{shown}`**: on every IPv6 address. On Linux, **IPv4 is taken too, unless told otherwise** by the program or by `/proc/sys/net/ipv6/bindv6only` (0 by default). To settle it: `ss -tlnp` writes `*{':' + p if p else ''}` when both are taken, `{shown}` for IPv6 alone."), SIX
    if ipaddress.ip_address(a).is_loopback:
        return (f"**`{shown}`** : la machine elle-même seulement. Rien ne peut s'y connecter depuis le réseau." if fr else
                f"**`{shown}`**: the machine itself only. Nothing can connect from the network."), ANY
    return (f"**`{shown}`** : par cette adresse seulement. Les appareils qui la joignent peuvent se connecter{port}, si aucun pare-feu ne le refuse." if fr else
            f"**`{shown}`**: through this address only. Devices that reach it can connect{port}, unless a firewall refuses it."), ANY


def lines(f, fr):
    """[(text, origin, source)], or None."""
    got = read(f)
    if got is None:
        return None
    tool = "ss" if re.search(r"\bss\b", f) else "lsof" if re.search(r"\blsof\b", f) else ""
    out = [(text, "RETRIEVED_FACT", source) for text, source in (_line(a, p, fr, tool) for a, p in got)]
    if any(a in ("0.0.0.0", "*", "::") for a, _ in got):
        out.append((("Depuis Internet : pas en IPv4 derrière une box, tant qu'aucun port n'est redirigé. Une machine qui porte elle-même une adresse publique (un serveur loué, ou une adresse IPv6 globale) n'a que le pare-feu devant elle." if fr else
                     "From the internet: not over IPv4 behind a home router, as long as no port is forwarded. A machine that has a public address of its own (a rented server, or a global IPv6 address) only has the firewall in front of it."), "INFERRED", ANY))
    sources = ", ".join(dict.fromkeys(s for _, _, s in out))
    return out + [(("Source : " if fr else "Source: ") + sources, "RETRIEVED_FACT", ANY)]
