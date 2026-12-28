"""A line of `ss` or `netstat` pasted with a question on it: who reaches this program, is it IPv6 only, what is it for,
why is that port "open". The line says it all: its state, the address it listens on, the port, the program."""
import ipaddress
import re

IP7 = "https://man7.org/linux/man-pages/man7/ip.7.html"
SIX = "https://man7.org/linux/man-pages/man2/IPV6_V6ONLY.2const.html"
SS = "https://man7.org/linux/man-pages/man8/ss.8.html"
PORTS = "https://www.rfc-editor.org/rfc/rfc6335#section-6"
LINE = re.compile(rf"(?im)^[ \t]*(?:[^\n]*?(?=\b(?:LISTEN|UNCONN|ESTAB)\s+\d))?(?:(tcp6?|udp6?)\s+)?(?:\d+\s+\d+\s+)?(?:(LISTEN|UNCONN|ESTAB(?:LISHED)?|TIME[-_]WAIT|CLOSE[-_]WAIT)\s+)?(?:\d+\s+\d+\s+)?((?:\*|\[[0-9a-f:.]*\]|::|\d{{1,3}}(?:\.\d{{1,3}}){{3}})(?:%[\w.-]+)?):(\d{{1,5}})\s+"
                  rf"((?:\*|\[[0-9a-f:.]*\]|::|\d{{1,3}}(?:\.\d{{1,3}}){{3}})):(\d{{1,5}}|\*)[ \t]*(LISTEN|ESTABLISHED|TIME_WAIT|CLOSE_WAIT)?[ \t]*(.*)$")
WHO = (r"\b(?:why|pourquoi|can'?t|cannot|not|can|peut|peuvent|peux|pas|reach\w*|connect\w*|access\w*|acced\w*|joindre|expos\w*|public|internet|another|other|autre|outside|exterieur|visible|safe|danger\w*)\b")


def _program(rest):
    m = re.search(r'users:\(\("([^"]+)"', rest) or re.search(r"\b\d+/([\w.-]+)", rest)
    return m.group(1) if m else ""


def read(question):
    """(what the lines say, the question around them), or None when there is no such line or no question."""
    lines = [m for m in LINE.finditer(question) if m.group(2) or m.group(7) or m.group(8).startswith("users:")]
    if not 1 <= len(lines) <= 3:
        return None
    ask = LINE.sub(lambda m: " " if m.group(8).startswith("users:") or re.match(r"\d+/", m.group(8)) else " " + m.group(8), question)
    out = []
    for m in lines:
        state = (m.group(2) or m.group(7) or "").upper().replace("_", "-").replace("ESTABLISHED", "ESTAB")
        proto = (m.group(1) or "").lower()[:3] or ("udp" if state == "UNCONN" or re.search(r"\bss -[a-z]*u", question) else "tcp")
        out.append({"state": state or ("UNCONN" if proto == "udp" else "LISTEN"), "proto": proto, "at": m.group(3).split("%")[0].strip("[]") or "::", "port": int(m.group(4)),
                    "peer": m.group(5).strip("[]"), "to": m.group(6), "program": _program(m.group(8)), "ss": m.group(2) is not None})
    if any(x["port"] > 65535 for x in out):
        return None
    return out, ask


def _shown(x):
    return f"`{'[' + x['at'] + ']' if ':' in x['at'] else x['at']}:{x['port']}`"


def _who(x, fr):
    """Who reaches it, in one sentence."""
    if x["at"] == "*" or x["at"] in ("0.0.0.0", "::"):
        return "toutes les machines qui joignent celle-ci par le réseau, si aucun pare-feu ne les arrête" if fr else "every machine that reaches this one over the network, unless a firewall stops it"
    if ipaddress.ip_address(x["at"]).is_loopback:
        return "cette machine seulement" if fr else "this machine only"
    return f"celles qui joignent l'adresse {x['at']}" if fr else f"those that reach the address {x['at']}"


def lines(question, f, fr, tools=None):
    """[(text, origin, source)], or None. `f` is the folded question."""
    got = read(question)
    if got is None:
        return None
    rows, ask = got
    from vint.family import fold
    a, x = fold(ask), rows[0]
    if len(rows) > 1 and len({(r["port"], r["proto"]) for r in rows}) > 1:
        return None  # several services: a list to read (vint/solve/scan.py)
    p, src = x["port"], ("Source : " if fr else "Source: ")
    named = f" ({x['program']})" if x["program"] else ""
    if x["state"] in ("ESTAB", "TIME-WAIT", "CLOSE-WAIT"):
        far = int(x["to"]) if x["to"].isdigit() else 0
        if x["state"] != "ESTAB" or p < 1024 or not far or not re.search(r"\b(?:why|what|open|pourquoi|quoi|ouvert|mean\w*|veut dire|danger\w*|worr\w*|listening)\b", a):
            return None
        mine = p >= 32768 or p > far
        if not mine:
            return None
        return [((f"**Ce port n'est pas ouvert aux autres : c'est ton bout d'une connexion que ta machine a ouverte elle-même**, vers {x['peer']} port {far}{named}." if fr else
                  f"**That port is not open to others: it is your end of a connection your own machine opened**, to {x['peer']} port {far}{named}."), "INFERRED", SS),
                ((f"- `ESTAB` veut dire « connexion établie ». Un port qui attend des visiteurs s'affiche `LISTEN`.\n- Pour chaque connexion qui sort, le système prend un numéro libre au hasard dans une plage haute, ici {p}, et le rend à la fin.\n- Personne d'autre que {x['peer']} ne peut s'en servir pour te parler." if fr else
                  f"- `ESTAB` means \"established\". A port that waits for visitors is shown as `LISTEN`.\n- For each connection that goes out, the system takes a free number in a high range, {p} here, and gives it back at the end.\n- Nobody but {x['peer']} can use it to talk to you."), "RETRIEVED_FACT", PORTS),
                (("Pour voir ce qui attend vraiment des connexions : `sudo ss -ltnup`." if fr else "To see what really waits for connections: `sudo ss -ltnup`."), "RETRIEVED_FACT", SS), (src + PORTS, "RETRIEVED_FACT", PORTS)]
    if re.search(r"\bipv[46]\b[^.?!]{0,20}\b(?:only|seulement|uniquement|alone)\b|\bonly\b[^.?!]{0,20}\bipv[46]\b|\b(?:que|just)\b[^.?!]{0,20}\bipv[46]\b", a):
        ats = {r["at"] for r in rows}
        four = bool(ats & {"0.0.0.0", "*"})
        if "::" in ats and not four and x["ss"]:
            return [((f"**Cette ligne-là, oui : {_shown(x)} dans `ss`, c'est l'IPv6 seule.** Quand un même socket prend aussi l'IPv4, `ss` écrit `*:{p}`." if fr else
                      f"**That line, yes: {_shown(x)} in `ss` is IPv6 alone.** When one socket takes IPv4 too, `ss` writes `*:{p}`."), "RETRIEVED_FACT", SIX),
                    ((f"Mais le programme peut avoir un second socket pour l'IPv4, sur sa propre ligne, `0.0.0.0:{p}` ; SSH fait ainsi. Regarde toutes les lignes :\n```bash\nsudo ss -ltnp 'sport = :{p}'\n```\nSi seule celle-ci s'affiche, l'IPv4 n'est pas servie." if fr else
                      f"But the program may have a second socket for IPv4, on a line of its own, `0.0.0.0:{p}`; SSH does it that way. Look at every line:\n```bash\nsudo ss -ltnp 'sport = :{p}'\n```\nIf this is the only one, IPv4 is not served."), "INFERRED", SS), (src + SIX, "RETRIEVED_FACT", SIX)]
        if four:
            return [((f"**Non** : {_shown(next(r for r in rows if r['at'] in ('0.0.0.0', '*')))} prend l'IPv4." if fr else f"**No**: {_shown(next(r for r in rows if r['at'] in ('0.0.0.0', '*')))} takes IPv4."), "RETRIEVED_FACT", SIX), (src + SIX, "RETRIEVED_FACT", SIX)]
        return None
    if re.search(r"\b(?:what(?:'s| is|s)?|c'est quoi|a quoi|quoi)\b[^.?!]{0,30}\b(?:this|that|it|for|ca|sert|quoi)\b|\bc'est quoi\b", a) and not re.search(r"\bwhy\b|\bpourquoi\b", a):
        from vint.host import subject
        known = next((s for s in subject.services(f"port {p}") if s.entry is not None), None)
        usual = (known.name("fr" if fr else "en"), known.entry["What"]["FR" if fr else "EN"]) if known is not None and p in (known.entry["Ports"] or []) + (known.entry["UDP"] or []) else MORE.get((p, x["proto"]), ({}, {}))["FR" if fr else "EN"] if (p, x["proto"]) in MORE else None
        if usual is None:
            return None
        who = _who(x, fr)
        return [((f"**{x['program'] or 'Un programme'}** attend sur le port {p}/{x['proto']}, d'habitude celui de **{usual[0]}** : {usual[1]}" if fr else f"**{x['program'] or 'A program'}** waits on port {p}/{x['proto']}, usually **{usual[0]}**: {usual[1]}"), "RETRIEVED_FACT", PORTS),
                ((f"- Sur {_shown(x)}, il reçoit de : {who}." if fr else f"- On {_shown(x)}, it hears from: {who}.") + ((" `UNCONN` est normal en UDP, qui n'a pas de connexion." if fr else " `UNCONN` is normal for UDP, which has no connections.") if x["state"] == "UNCONN" else ""), "INFERRED", IP7)]
    if x["state"] == "LISTEN" and re.search(WHO, a):
        inside = x["at"] not in ("*", "0.0.0.0", "::") and ipaddress.ip_address(x["at"]).is_loopback
        blocked = re.search(r"\b(?:why|pourquoi|can'?t|cannot|not|n't|pas)\b", a)
        if inside:
            return [((f"**Parce que le programme{named} n'écoute que sur {_shown(x)}** : cette adresse ne répond qu'à la machine elle-même. Le pare-feu n'y est pour rien." if fr else
                      f"**Because the program{named} listens on {_shown(x)} only**: that address answers the machine itself and nobody else. The firewall has no part in it.") if blocked else
                     (f"**Cette machine seulement** : le programme{named} écoute sur {_shown(x)}, qui ne répond qu'à elle-même." if fr else f"**This machine only**: the program{named} listens on {_shown(x)}, which answers only itself."), "INFERRED", IP7),
                    ((f"Pour le réseau local, fais-le écouter sur `0.0.0.0:{p}`, ou mieux, sur l'adresse de la machine. C'est un réglage du programme, souvent `host`, `bind` ou `listen` (`python3 -m http.server {p} --bind 0.0.0.0`, `flask run --host 0.0.0.0`). Relance-le, vérifie avec `sudo ss -ltnp 'sport = :{p}'`, puis laisse entrer le port dans le pare-feu, depuis ton réseau seulement." if fr else
                      f"For the local network, have it listen on `0.0.0.0:{p}`, or better, on the machine's own address. It is a setting of the program, often `host`, `bind` or `listen` (`python3 -m http.server {p} --bind 0.0.0.0`, `flask run --host 0.0.0.0`). Start it again, check with `sudo ss -ltnp 'sport = :{p}'`, then let the port in through the firewall, from your network only."), "INFERRED", IP7),
                    (("Si personne d'autre n'en a besoin, laisse-le ainsi : c'est le réglage le plus sûr. Pour toi seul, à distance : " if fr else "If nobody else needs it, leave it so: it is the safest setting. For yourself, from afar: ") + f"`ssh -L {p}:127.0.0.1:{p} {'utilisateur@MACHINE' if fr else 'user@MACHINE'}`.", "INFERRED", IP7), (src + IP7, "RETRIEVED_FACT", IP7)]
        if x["at"] in ("*", "0.0.0.0", "::"):
            if blocked:
                return [((f"**Le programme{named} écoute bien sur le réseau** ({_shown(x)}) : ce n'est donc pas lui qui refuse." if fr else f"**The program{named} does listen on the network** ({_shown(x)}), so it is not the one that refuses."), "INFERRED", IP7),
                        ((f"Dans cet ordre, depuis l'autre machine :\n1. la bonne adresse : `ip -4 addr` sur celle-ci ;\n2. `tcpcat ADRESSE -p {p}` : « filtré », un pare-feu la jette (`sudo ufw status verbose` ici) ; « fermé », un pare-feu la rejette ou ce n'est pas la bonne machine ;\n3. un Wi-Fi invité ou une « isolation des clients » sépare les appareils ;\n4. depuis Internet, il faut aussi une redirection sur la box, ou une règle chez l'hébergeur." if fr else
                          f"In this order, from the other machine:\n1. the right address: `ip -4 addr` on this one;\n2. `tcpcat ADDRESS -p {p}`: \"filtered\", a firewall drops it (`sudo ufw status verbose` here); \"closed\", a firewall rejects it or it is not the right machine;\n3. a guest Wi-Fi or \"client isolation\" keeps devices apart;\n4. from the internet, it also takes a port forward on the router, or a rule at the hosting provider."), "INFERRED", IP7), (src + IP7, "RETRIEVED_FACT", IP7)]
            return [((f"**{_who(x, fr)[0].upper() + _who(x, fr)[1:]}.** {_shown(x)}{named} écoute sur toutes ses adresses." if fr else f"**{_who(x, fr)[0].upper() + _who(x, fr)[1:]}.** {_shown(x)}{named} listens on all its addresses."), "INFERRED", IP7),
                    (("Derrière une box, Internet ne l'atteint pas en IPv4 tant qu'aucun port n'est redirigé ; un serveur loué, si, sauf pare-feu. Pour vérifier de l'extérieur : " if fr else "Behind a home router, the internet does not reach it over IPv4 as long as no port is forwarded; on a rented server it does, unless a firewall stops it. To check from outside: ") + f"`tcpcat {'MACHINE' if fr else 'HOST'} -p {p}`.", "INFERRED", IP7), (src + IP7, "RETRIEVED_FACT", IP7)]
    return None


# usual ports that no card of the dictionary holds
MORE = {(5353, "udp"): {"EN": ("mDNS", "it finds printers, TVs and machines by name on the local network (`name.local`), without a DNS server. Its messages do not leave the local network. Turn it off if nothing at home uses it: `sudo systemctl disable --now avahi-daemon.socket avahi-daemon`."),
                        "FR": ("mDNS", "il trouve les imprimantes, les TV et les machines par leur nom sur le réseau local (`nom.local`), sans serveur DNS. Ses messages ne sortent pas du réseau local. Coupe-le si rien ne s'en sert chez toi : `sudo systemctl disable --now avahi-daemon.socket avahi-daemon`.")},
        (68, "udp"): {"EN": ("the DHCP client", "it asks the router for the machine's address and keeps it up to date. Normal on a machine whose address is given by DHCP."), "FR": ("client DHCP", "il demande l'adresse de la machine à la box et la garde à jour. Normal sur une machine dont l'adresse vient du DHCP.")},
        (53, "udp"): {"EN": ("DNS", "it answers questions on names. On `127.0.0.53` it is systemd-resolved, for this machine alone."), "FR": ("DNS", "il répond aux questions sur les noms. Sur `127.0.0.53`, c'est systemd-resolved, pour cette machine seule.")},
        (123, "udp"): {"EN": ("NTP", "it keeps the clock right."), "FR": ("NTP", "il tient l'horloge à l'heure.")},
        (631, "tcp"): {"EN": ("printing (CUPS, IPP)", "the print service. On `127.0.0.1`, for this machine alone."), "FR": ("impression (CUPS, IPP)", "le service d'impression. Sur `127.0.0.1`, pour cette machine seule.")}}
