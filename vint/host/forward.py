"""How to forward a port on a home router: "how do I forward port 25565 to 192.168.1.20?", "comment rediriger les ports
de Valheim ?". The ports and their protocol come from the message or from the service's card, the address is checked
(a private one, of a machine), and a service that must stay off the internet is not forwarded: a tunnel is given instead."""
import ipaddress
import re

WHAT = re.compile(r"\bport[- ]?forward\w*|\bforward(?:ing)?\b[^.?!]{0,30}(?:\bports?\b|\b\d{2,5}\b)|\bredirig\w+\b[^.?!]{0,30}(?:\bports?\b|\b\d{2,5}\b)|\bredirections? (?:de |d'un |du |des )?ports?\b"
                  r"|\b(?:open|ouvr\w+)\b[^.?!]{0,40}\bports?\b[^.?!]{0,40}\b(?:router|box|livebox|freebox|bbox|sfr box)\b")
ASKED = re.compile(r"\b(?:how|comment|set ?up|configur\w+|steps?|etapes?|tuto\w*|guide|help|aide|i (?:want|need|would like) to|je (?:veux|voudrais|dois))\b|^(?:please )?(?:port[- ]?forward|forward|redirige[rz]?|ouvr\w+|open)\b")
# another subject, a fault to find, or a tool named: other readers
NOT_THIS = re.compile(r"\b(?:why|pourquoi|still|toujours|doesn't|does not|don't|not working|marche pas|fonctionne pas|closed|fermee?s?|blocked|timeout|ssh -|ssh (?:port[- ]?)?forward\w*|tunnel|vpn|iptables|nft\w*|netsh|docker|container|conteneur|compose|kubernetes|k8s"
                      r"|proxy|haproxy|traefik|caddy|dhcp|e-?mails?|agent|x11|domain|domaine|https? to https|two|both|deux|same|meme|without|sans|remove|delete|stop|supprim\w+|enlev\w+|instead|cisco|mikrotik|openwrt|pfsense|opnsense|aws|azure)\b|\bcgn"
                      # the contrary, or a warning asked for
                      r"|\b(?:never|jamais|disabl\w*|desactiv\w*|turn(?:ing)? (?:it )?off|block\w*|bloqu\w*|prevent\w*|empech\w*|interdi\w*|undo|cancel|annul\w*|clos(?:e|ing)|fermer|coup(?:er|e))\b"
                      # who may come in is limited, or nobody from outside: not a plain forward
                      r"|\b(?:only|just|uniquement|seulement|que) (?:from|for|to|on|in|depuis|pour|sur|dans|a)\b|\b(?:from|depuis)(?: only| uniquement| seulement)? \d|\b(?:lan|local|locale|localhost|locally|localement|inside|interieur) (?:only|uniquement|seulement|network|port)\b|\breseau local\b|\ben local\b|\blocal(?: port)?[- ]forward\w*"
                      r"|\b(?:clients?|outbound|outgoing|egress|sortie|sortants?|ipv6|crossplay|cross-play|relay|passive|passif)\b")
# what must not be published, whatever its port
KEEP_IN = re.compile(r"\b(?:admin\w*|management|dashboard|tableau de bord|(?:control )?panel|panneau|router'?s? (?:page|interface)|page (?:de la |du )(?:box|routeur)|databases?|bases? de donnees|no password|without a password|unauthenticated|sans mot de passe)\b")
LABEL = {"out": r"(?:external|externe|exterieur|outside|public|wan)", "in": r"(?:internal|interne|interieur|inside|private|prive)"}
PAIR = re.compile(r"(?<![\w.])(\d{1,5})(?:/(?:tcp|udp))?\b[^.?!]{0,45}?(?:\b(?:to|vers|sur|on|a)\b|->)[^.?!]{0,40}?(?:(?<=x0:)|\bport |(?<=to )|(?<=vers )|(?<=-> ))(\d{1,5})(?![\w.])")
RANGE = re.compile(r"\bports?\s+(\d{1,5})\s?(?:-|–)\s?(\d{1,5})(?!\w)|\bports\s+(\d{1,5}) (?:to|a|through|thru|jusqu'a|au) (\d{1,5})(?!\w)")
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?![\d.])")
SHARED = ("Si tout reste fermé, compare l'adresse IPv4 que la box montre côté Internet avec celle qu'affiche un site « quelle est mon IP » : si elles diffèrent, il y a un autre routeur devant, le tien ou celui de l'opérateur (CGNAT), et cette redirection seule ne suffira pas.",
          "If it stays closed, compare the IPv4 address the router shows on its internet side with the one a \"what is my IP\" page displays: if they differ, another router stands in front, yours or the provider's (CGNAT), and this forward alone will not be enough.")
# the transport or the address family that is used by default, when the dictionary lists the alternatives together
USUAL = {"openvpn": [(1194, "udp")], "minecraft-bedrock": [(19132, "udp")]}
# asked with no port and no program known: the steps alone
PLAIN = re.compile(r"\b(?:how|comment|set ?up|configur\w+|steps?|etapes?|tuto\w*|guide)\b[^.?!]{0,40}\b(?:port[- ]?forward\w*|redirections? (?:de |d'un |des )?ports?|rediriger (?:un|des|mes|les) ports?|forward (?:a |my |some )?ports?)\b")


def _inside(q):
    """(the address to forward to, what is wrong with it): "", "public", "shared", "special" or "invalid"."""
    found = ADDRESS.findall(q)
    if len(found) != 1:
        return ("", "") if not found else (None, "")
    said, prefix = found[0]
    try:
        ip = ipaddress.ip_address(said)
        net = ipaddress.ip_network(said + prefix, strict=False) if prefix else None
    except ValueError:
        return said, "invalid"
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or net is not None and net.prefixlen < 31 and ip in (net[0], net[-1]):
        return said, "special"
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return said, "shared"
    return said, "" if any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) else "public"


def _map(f):
    """(external ports, internal port or None, transports said) of the ports written in the message; None when a number
    is left that no part of the rule explains: half a rule would be worse than none."""
    from vint.host.subject import without_versions
    t = without_versions(ADDRESS.sub("x0", f))
    proto = [x for x in ("tcp", "udp") if re.search(rf"\b{x}\b", t)]
    numbers = [int(x) for x in re.findall(r"(?<![\w.])\d{1,5}(?![\w.])(?! ?%)", t.replace("x0:", "x0: "))]
    m = RANGE.search(t)
    if m:
        lo, hi = (int(x) for x in m.groups() if x)
        return (None if sorted(numbers) != sorted([lo, hi]) or not 0 < lo < hi < 65536 else ([(lo, hi)], None, proto))
    one = {k: re.search(rf"\b{w} port (\d{{1,5}})(?!\w)|\bport {w} (\d{{1,5}})(?!\w)|\bport (\d{{1,5}}) (?:is |est )?{w}\w*\b", t) for k, w in LABEL.items()}
    pair = PAIR.search(t)
    if one["out"] and one["in"]:
        out, inner = (int(next(x for x in one[k].groups() if x)) for k in ("out", "in"))
    elif pair and not one["in"]:
        out, inner = int(pair[1]), int(pair[2])
    elif one["in"]:
        return None if len(set(numbers)) != 1 else ([numbers[0]], None, proto)
    else:
        return (list(dict.fromkeys(numbers)), None, proto) if all(0 < n < 65536 for n in numbers) else None
    if not (0 < out < 65536 and 0 < inner < 65536) or set(numbers) != {out, inner}:
        return None
    return [out], inner if inner != out else None, proto


def _any(to, fr):
    """The same steps when no port was given: where to find it, and what to put in each column."""
    if fr:
        return [("**Il te faut trois choses : le port du programme, son protocole (TCP ou UDP), et l'adresse privée de la machine.** Les deux premières sont dans la documentation du programme.", "INFERRED", ""),
                (f"1. Ouvre la page de la box : c'est l'adresse de ta passerelle (`ip route | grep default`, ou `ipconfig` sous Windows).\n2. Dans les réglages DHCP, réserve {to or 'une adresse'} {'pour cette' if to else 'à cette'} machine : sinon elle peut changer, et la redirection mènerait ailleurs.\n3. Dans « Redirection de ports », « NAT/PAT » ou « Serveurs virtuels », ajoute une ligne : port externe, protocole, {to or 'adresse de la machine'}, port interne (le même, en général).\n4. Laisse entrer ce port dans le pare-feu de la machine.\n5. Le programme étant lancé, teste depuis l'extérieur, un téléphone en 4G par exemple.", "INFERRED", ""),
                (SHARED[0], "INFERRED", "RFC 6598"),
                ("Ne redirige jamais une base de données, un bureau à distance ou une page d'administration : un VPN les garde joignables pour toi seul. Donne-moi le programme ou le port, et j'écris la ligne et les commandes.", "INFERRED", "")]
    return [("**You need three things: the program's port, its protocol (TCP or UDP), and the private address of the machine.** The first two are in the program's documentation.", "INFERRED", ""),
            (f"1. Open the router's page: it is the address of your gateway (`ip route | grep default`, or `ipconfig` on Windows).\n2. In its DHCP settings, reserve {to or 'an address'} for that machine: otherwise it can change, and the forward would lead elsewhere.\n3. In \"Port forwarding\", \"NAT\" or \"Virtual servers\", add a line: external port, protocol, {to or 'address of the machine'}, internal port (the same one, as a rule).\n4. Let that port in through the machine's own firewall.\n5. With the program running, test from outside, a phone on mobile data for instance.", "INFERRED", ""),
            (SHARED[1], "INFERRED", "RFC 6598"),
            ("Never forward a database, a remote desktop or an administration page: a VPN keeps them reachable for you alone. Give me the program or the port, and I write the line and the commands.", "INFERRED", "")]


def _protos(p, said, named):
    """The transports of a port: those the message says, else those of the service that uses it."""
    from vint.host.subject import by_port
    if said:
        return said
    for e in [x.entry for x in named] + [by_port(p, "tcp"), by_port(p, "udp")]:
        if e:
            own = [x for x, has in (("tcp", e["Ports"]), ("udp", e["UDP"])) if p in (has or [])]
            if e["ID"] in USUAL:
                own = [x for q, x in USUAL[e["ID"]] if q == p] or own
            if own:
                return own
    return ["tcp"]


def _refused(e, name, ports, inner, to, fr):
    """A service that stays off the internet: why, and the way in that opens nothing to everyone."""
    k = "FR" if fr else "EN"
    listed = ", ".join(f"{p}/{x}" for p, x in ports)
    p = inner or next((q for q, _ in ports if q in (e["Ports"] or []) + (e["UDP"] or [])), None) or (e["Ports"] or e["UDP"] or [ports[0][0]])[0]
    here = p if p >= 1024 else 10000 + p
    out = [((f"**Ne redirige pas {listed}** vers {name} : ce service ne doit pas être joignable depuis Internet. {e['Why'][k]}" if fr else
             f"**Do not forward {listed}** to {name}: it must not be reachable from the internet. {e['Why'][k]}"), "RETRIEVED_FACT", e["ID"]),
           (("Pour t'en servir d'ailleurs, passe par un VPN : WireGuard sur la box si elle le propose (rien à rediriger), ou sur une machine derrière elle, avec un seul port UDP à rediriger, 51820 d'habitude." if fr else
             "To use it from elsewhere, go through a VPN: WireGuard on the router if it offers it (nothing to forward), or on a machine behind it, with a single UDP port to forward, usually 51820."), "INFERRED", "")]
    if p in (e["Ports"] or []) or inner:
        where = to or ("ADRESSE-PRIVÉE" if fr else "PRIVATE-ADDRESS")
        way = f"```bash\nssh -N -L 127.0.0.1:{here}:127.0.0.1:{p} {'utilisateur' if fr else 'user'}@{where}\n```"
        out.append(((f"Sur ton réseau, ou une fois dans le VPN, si cette machine accepte SSH, un tunnel évite même de l'ouvrir aux autres appareils. Le programme répond ensuite sur `127.0.0.1:{here}` :\n{way}" if fr else
                     f"On your network, or once in the VPN, if that machine accepts SSH, a tunnel even saves opening it to the other devices. The program then answers on `127.0.0.1:{here}`:\n{way}"), "INFERRED", ""))
    return out


def lines(q, f, subj, fr):
    """[(text, origin, basis)] or None."""
    if not WHAT.search(f) or not ASKED.search(f) or NOT_THIS.search(f):
        return None
    to, wrong = _inside(q)
    if to is None:
        return None
    if not subj.services:
        return _any(to, fr) if not wrong and len(f.split()) <= 14 and PLAIN.search(f) and not re.search(r"\b(?:works?|marche|means?|useful|sert)\b|\d", ADDRESS.sub("", f)) else None
    from vint.host.subject import by_port
    lang, k, got = "fr" if fr else "en", "FR" if fr else "EN", _map(f)
    if got is None:
        return None
    outer, inner, said = got
    named = [x for x in subj.services if x.entry and not x.guessed]
    if len(named) > 1 or any(x.id == "tailscale" for x in named):
        return None
    if outer:
        ports = [(p, x) for p in outer for x in _protos(p[0] if isinstance(p, tuple) else inner or p, said, named)]
    else:
        e = named[0].entry
        ports = USUAL.get(e["ID"]) or [(p, "tcp") for p in e["Ports"] or []] + [(p, "udp") for p in e["UDP"] or []]
        ports = [x for x in ports if not said or x[1] in said]
    if not ports or len(ports) > 8:
        return None
    guess = [e for p in ([inner] if inner else [p for p in outer if not isinstance(p, tuple)]) if (e := by_port(p, (said or ["tcp"])[0]) or by_port(p, "udp"))] if not named else []
    known = [x.entry for x in named] + guess  # what will be reached: the program named, else what usually listens on that port
    e = next((e for e in known if e["Exposure"] == "private"), None)
    if e is None and KEEP_IN.search(f):
        return [(("**Ne le redirige pas** : une page d'administration ou une base de données ne doit pas être joignable depuis Internet, quel que soit son port." if fr else
                  "**Do not forward it**: an administration page or a database must not be reachable from the internet, whatever its port."), "INFERRED", ""),
                (("Pour l'ouvrir d'ailleurs : un VPN, WireGuard sur la box si elle le propose, ou sur une machine derrière elle, avec un seul port UDP à rediriger (51820 d'habitude)." if fr else
                  "To open it from elsewhere: a VPN, WireGuard on the router if it offers it, or on a machine behind it, with a single UDP port to forward (usually 51820)."), "INFERRED", "")]
    if e is not None:
        return _refused(e, (e["NameFR"] if fr else e["Name"]) or e["Name"], ports, inner, "" if wrong else to, fr)
    show = lambda p: f"{p[0]}-{p[1]}" if isinstance(p, tuple) else str(p)  # noqa: E731
    listed, out = ", ".join(f"{show(p)}/{x}" for p, x in ports), []
    if wrong:
        why = {"public": ("c'est une adresse publique : la box redirige vers l'adresse **privée** d'une machine de ton réseau, comme 192.168.1.20", "it is a public address: the router forwards to the **private** address of a machine of your network, such as 192.168.1.20"),
               "shared": ("cette adresse est celle que des opérateurs (CGNAT) ou Tailscale partagent, pas celle d'une machine de ton réseau local", "that address is one that providers (CGNAT) or Tailscale share, not one of a machine on your local network"),
               "special": ("cette adresse ne désigne pas une machine de ton réseau", "that address is not one of a machine on your network"),
               "invalid": ("ce n'est pas une adresse IPv4 : chaque nombre va de 0 à 255", "it is not an IPv4 address: each number goes from 0 to 255")}[wrong][0 if fr else 1]
        out.append((f"**Pas vers {to}** : {why}." if fr else f"**Not to {to}**: {why}.", "INFERRED", "RFC 1918"))
        to = ""
    target = to or ("l'adresse privée de la machine" if fr else "the machine's private address")
    usual = ""
    if len(guess) == 1 and not inner:
        n = (guess[0]["NameFR"] if fr else guess[0]["Name"]) or guess[0]["Name"]
        usual = f" C'est d'habitude le port de : {n}." if fr else f" It is usually the port of: {n}."
    out.append(((f"**Sur la box, redirige {listed} vers {target}{f', port {inner}' if inner else ''}.**{usual}" if fr else f"**On the router, forward {listed} to {target}{f', port {inner}' if inner else ''}.**{usual}"), "INFERRED", known[0]["ID"] if known else ""))
    rows = "\n".join(f"| {show(p)} | {x.upper()} | {to or ('adresse de la machine' if fr else 'address of the machine')} | {inner or show(p)} |" for p, x in ports)
    head = "| Port externe | Protocole | Adresse interne | Port interne |" if fr else "| External port | Protocol | Internal address | Internal port |"
    ufw = "\n".join(f"sudo ufw allow {inner or show(p).replace('-', ':')}/{x}" for p, x in ports)
    win = "\n".join(f'New-NetFirewallRule -DisplayName "Port {inner or show(p)} {x}" -Direction Inbound -Protocol {x.upper()} -LocalPort {inner or show(p)} -Action Allow' for p, x in ports)
    keep = (f"réserve {to} pour cette machine" if fr else f"reserve {to} for that machine") if to else ("réserve une adresse à cette machine" if fr else "reserve an address for that machine")
    out.append(((f"1. Ouvre la page de la box : c'est l'adresse de ta passerelle (`ip route | grep default`, ou `ipconfig` sous Windows).\n2. Dans les réglages DHCP, {keep} : sinon elle peut changer, et la redirection mènerait ailleurs.\n3. Dans « Redirection de ports », « NAT/PAT » ou « Serveurs virtuels » :" if fr else
                 f"1. Open the router's page: it is the address of your gateway (`ip route | grep default`, or `ipconfig` on Windows).\n2. In its DHCP settings, {keep}: otherwise it can change, and the forward would lead elsewhere.\n3. In \"Port forwarding\", \"NAT\" or \"Virtual servers\":"), "INFERRED", ""))
    out.append((f"{head}\n|---|---|---|---|\n{rows}", "INFERRED", ""))
    if outer and not said and not known:
        out.append((("Le protocole est dans la documentation du programme : si elle dit UDP, écris la même ligne en UDP." if fr else "The protocol is in the program's documentation: if it says UDP, write the same line with UDP."), "ASSUMPTION", ""))
    out.append(((f"4. Laisse entrer {'ce port' if len(ports) == 1 else 'ces ports'} dans le pare-feu de la machine. Linux avec ufw :\n```bash\n{ufw}\n```\nWindows (PowerShell en administrateur) :\n```powershell\n{win}\n```\nCes règles laissent entrer tout le monde, comme la redirection. Pour des personnes connues seulement, donne leur adresse : `sudo ufw allow from ADRESSE to any port {inner or show(ports[0][0]).replace('-', ':')} proto {ports[0][1]}`." if fr else
                 f"4. Let {'it' if len(ports) == 1 else 'them'} in through the machine's own firewall. Linux with ufw:\n```bash\n{ufw}\n```\nWindows (PowerShell as administrator):\n```powershell\n{win}\n```\nThese rules let everyone in, as the forward does. For known people only, give their address: `sudo ufw allow from ADDRESS to any port {inner or show(ports[0][0]).replace('-', ':')} proto {ports[0][1]}`."), "INFERRED", ""))
    p, x = ports[0]
    if x == "tcp":
        p = p[0] if isinstance(p, tuple) else p
        out.append(((f"5. Le programme étant lancé, teste depuis l'extérieur, un téléphone en 4G par exemple : `nc -vz TON-ADRESSE-PUBLIQUE {p}`." if fr else f"5. With the program running, test from outside, a phone on mobile data for instance: `nc -vz YOUR-PUBLIC-ADDRESS {p}`."), "INFERRED", ""))
    else:
        out.append((("5. Le programme étant lancé, teste depuis l'extérieur avec son propre client : en UDP, les testeurs de ports en ligne se trompent souvent." if fr else "5. With the program running, test from outside with its own client: for UDP, online port checkers are often wrong."), "INFERRED", ""))
    out.append((SHARED[0 if fr else 1], "INFERRED", "RFC 6598"))
    for e in {e["ID"]: e for e in known if e["Exposure"] == "restricted" and e["Why"].get(k)}.values():
        n = ((e["NameFR"] if fr else e["Name"]) or e["Name"]) if len(known) > 1 else ""
        out.append(((f"Avant de l'ouvrir{f' ({n})' if n else ''} : {e['Why'][k]}" if fr else f"Before you open it{f' ({n})' if n else ''}: {e['Why'][k]}") + (" " + e["Hint"][k] if (e["Hint"] or {}).get(k) else ""), "RETRIEVED_FACT", e["ID"]))
    return out
