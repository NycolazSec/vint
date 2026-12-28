"""How to forward a port on a home router: "how do I forward port 25565 to 192.168.1.20?", "comment rediriger les ports
de Valheim ?". The ports and their protocol come from the message or from the service's card, the address is checked
(a private one, of a machine), and a service that must stay off the internet is not forwarded: a tunnel is given instead."""
import ipaddress
import re

WHAT = re.compile(r"\bport[- ]?forward\w*|\bforward(?:ing)?\b[^.?!]{0,30}(?:\bports?\b|\b\d{2,5}\b)|\bredirig\w+\b[^.?!]{0,30}(?:\bports?\b|\b\d{2,5}\b)|\bredirections? (?:de |d'un |du |des )?ports?\b"
                  r"|\b(?:open|ouvr\w+)\b[^.?!]{0,40}\bports?\b[^.?!]{0,40}\b(?:router|box|livebox|freebox|bbox|sfr box)\b")
ASKED = re.compile(r"\b(?:how|comment|set ?up|configur\w+|steps?|etapes?|tuto\w*|guide|help|aide|i (?:want|need|would like) to|je (?:veux|voudrais|dois))\b|^(?:please )?(?:port[- ]?forward|forward|redirige[rz]?|ouvr\w+|open)\b")
# another subject, a fault to find, or a tool named: other readers
NOT_THIS = re.compile(r"\b(?:why|pourquoi|still|toujours|doesn't|does not|don't|not working|marche pas|fonctionne pas|closed|fermee?s?|blocked|timeout|ssh -|tunnel|vpn|iptables|nft\w*|netsh|docker|container|conteneur|compose|kubernetes|k8s"
                      r"|proxy|haproxy|traefik|caddy|dhcp|e-?mails?|agent|x11|domain|domaine|https? to https|two|both|deux|same|meme|without|sans|remove|delete|stop|supprim\w+|enlev\w+|instead|cisco|mikrotik|openwrt|pfsense|opnsense|aws|azure)\b|\bcgn")
PAIR = re.compile(r"\b(\d{2,5})\b[^.?!]{0,45}?\b(?:to|vers|sur|->|on)\b[^.?!]{0,40}?(?:(?<=\d):|\b(?:internal |interne )?port (?:interne |internal )?)(\d{2,5})\b")
# asked with no port and no program known: the steps alone
PLAIN = re.compile(r"\b(?:how|comment|set ?up|configur\w+|steps?|etapes?|tuto\w*|guide)\b[^.?!]{0,40}\b(?:port[- ]?forward\w*|redirections? (?:de |d'un |des )?ports?|rediriger (?:un|des|mes|les) ports?|forward (?:a |my |some )?ports?)\b")
ADDRESS = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def _inside(q):
    """(the address to forward to, what is wrong with it): "", "public", "special" or "invalid"."""
    found = ADDRESS.findall(q)
    if len(found) != 1:
        return ("", "") if not found else (None, "")
    try:
        ip = ipaddress.ip_address(found[0])
    except ValueError:
        return found[0], "invalid"
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return found[0], "special"
    home = any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    return found[0], "" if home else "public"


def _any(to, fr):
    """The same steps when no port was given: where to find it, and what to put in each column."""
    if fr:
        return [("**Il te faut trois choses : le port du programme, son protocole (TCP ou UDP), et l'adresse privée de la machine.** Les deux premières sont dans la documentation du programme.", "INFERRED", ""),
                (f"1. Ouvre la page de la box : c'est l'adresse de ta passerelle (`ip route | grep default`, ou `ipconfig` sous Windows).\n2. Dans les réglages DHCP, réserve {to or 'une adresse'} {'pour cette' if to else 'à cette'} machine : sinon elle peut changer, et la redirection mènerait ailleurs.\n3. Dans « Redirection de ports », « NAT/PAT » ou « Serveurs virtuels », ajoute une ligne : port externe, protocole, {to or 'adresse de la machine'}, port interne (le même, en général).\n4. Laisse entrer ce port dans le pare-feu de la machine.\n5. Le programme étant lancé, teste depuis l'extérieur, un téléphone en 4G par exemple.", "INFERRED", ""),
                ("Si tout reste fermé, compare l'adresse Internet que montre la box avec celle qu'affiche un site « quelle est mon IP » : si elles diffèrent, l'opérateur partage la sienne (CGNAT), et aucune redirection ne suffira.", "INFERRED", "RFC 6598"),
                ("Ne redirige jamais une base de données, un bureau à distance ou une page d'administration : un VPN les garde joignables pour toi seul. Donne-moi le programme ou le port, et j'écris la ligne et les commandes.", "INFERRED", "")]
    return [("**You need three things: the program's port, its protocol (TCP or UDP), and the private address of the machine.** The first two are in the program's documentation.", "INFERRED", ""),
            (f"1. Open the router's page: it is the address of your gateway (`ip route | grep default`, or `ipconfig` on Windows).\n2. In its DHCP settings, reserve {to or 'an address'} for that machine: otherwise it can change, and the forward would lead elsewhere.\n3. In \"Port forwarding\", \"NAT\" or \"Virtual servers\", add a line: external port, protocol, {to or 'address of the machine'}, internal port (the same one, as a rule).\n4. Let that port in through the machine's own firewall.\n5. With the program running, test from outside, a phone on mobile data for instance.", "INFERRED", ""),
            ("If it stays closed, compare the internet address the router shows with the one a \"what is my IP\" page displays: if they differ, the provider shares its own (CGNAT), and no forward will be enough.", "INFERRED", "RFC 6598"),
            ("Never forward a database, a remote desktop or an administration page: a VPN keeps them reachable for you alone. Give me the program or the port, and I write the line and the commands.", "INFERRED", "")]


def lines(q, f, subj, fr):
    """[(text, origin, basis)] or None."""
    if not WHAT.search(f) or not ASKED.search(f) or NOT_THIS.search(f):
        return None
    to, wrong = _inside(q)
    if to is None:
        return None
    if not subj.services:
        return _any(to, fr) if not wrong and len(f.split()) <= 14 and PLAIN.search(f) and not re.search(r"\b(?:works?|marche|means?|useful|sert)\b", f) else None
    k, lang = "FR" if fr else "EN", "fr" if fr else "en"
    pair = PAIR.search(ADDRESS.sub("x0", f))
    s, inner = subj.services[0], None
    if pair and pair.group(1) != pair.group(2):
        outer, inner = int(pair.group(1)), int(pair.group(2))
        s = next((x for x in subj.services if x.port == inner), s)
        ports = [(outer, s.proto)]
    elif len(subj.services) != 1:
        if not all(x.said_port for x in subj.services) or len(subj.services) > 6 or any(x.entry and x.entry["Exposure"] == "private" for x in subj.services):
            return None
        ports = [(x.port, x.proto) for x in subj.services]
    elif s.said_port and s.entry:
        e = s.entry
        ports = [(s.port, x) for x, own in (("tcp", e["Ports"]), ("udp", e["UDP"])) if s.port in (own or [])] or [(s.port, s.proto)]
    elif s.said_port:
        ports = [(s.port, s.proto)]
    else:
        ports = [(p, "tcp") for p in s.entry["Ports"] or []] + [(p, "udp") for p in s.entry["UDP"] or []]
    if not ports or len(ports) > 8 or any(not 0 < p < 65536 for p, _ in ports):
        return None
    listed, e = ", ".join(f"{p}/{x}" for p, x in ports), s.entry if len(subj.services) == 1 or inner else None
    out = []
    if wrong:
        why = {"public": ("c'est une adresse publique : la box redirige vers l'adresse **privée** d'une machine de ton réseau, comme 192.168.1.20", "it is a public address: the router forwards to the **private** address of a machine of your network, such as 192.168.1.20"),
               "special": ("cette adresse ne désigne pas une machine de ton réseau", "that address is not one of a machine on your network"),
               "invalid": ("ce n'est pas une adresse IPv4 : chaque nombre va de 0 à 255", "it is not an IPv4 address: each number goes from 0 to 255")}[wrong][0 if fr else 1]
        out.append((f"**Pas vers {to}** : {why}." if fr else f"**Not to {to}**: {why}.", "INFERRED", "RFC 1918"))
        to = ""
    if e is not None and e["Exposure"] == "private":
        p = ports[0][0]
        name = s.name(lang)
        out.append(((f"**Ne redirige pas {listed}** : c'est d'habitude {name}, qui ne doit pas être joignable depuis Internet. {e['Why'][k]}" if fr else
                     f"**Do not forward {listed}**: it is usually {name}, which must not be reachable from the internet. {e['Why'][k]}"), "RETRIEVED_FACT", e["ID"]))
        where = to or ("ADRESSE-PRIVÉE" if fr else "PRIVATE-ADDRESS")
        way = f"```bash\nssh -N -L {p}:127.0.0.1:{p} {'utilisateur' if fr else 'user'}@{where}\n```" if ports[0][1] == "tcp" else ""
        out.append(((f"Pour t'en servir d'ailleurs, passe par un VPN : WireGuard sur la box ou sur une machine, et un seul port à rediriger, 51820/udp. " + (f"Sur ton réseau, ou une fois dans le VPN, un tunnel SSH évite même de l'ouvrir aux autres appareils :\n{way}" if way else "") if fr else
                     f"To use it from elsewhere, go through a VPN: WireGuard on the router or on a machine, and a single port to forward, 51820/udp. " + (f"On your network, or once in the VPN, an SSH tunnel even saves opening it to the other devices:\n{way}" if way else "")).strip(), "INFERRED", ""))
        return out
    target = to or ("l'adresse privée de la machine" if fr else "the machine's private address")
    usual = ""
    if e is not None and s.guessed and not inner:
        usual = f" C'est d'habitude le port de : {s.name(lang)}." if fr else f" It is usually the port of: {s.name(lang)}."
    out.append(((f"**Sur la box, redirige {listed} vers {target}{f', port {inner}' if inner else ''}.**{usual}" if fr else f"**On the router, forward {listed} to {target}{f', port {inner}' if inner else ''}.**{usual}"), "INFERRED", e["ID"] if e else ""))
    rows = "\n".join(f"| {p} | {x.upper()} | {to or ('adresse de la machine' if fr else 'address of the machine')} | {inner or p} |" for p, x in ports)
    head = "| Port externe | Protocole | Adresse interne | Port interne |" if fr else "| External port | Protocol | Internal address | Internal port |"
    ufw = "\n".join(f"sudo ufw allow {inner or p}/{x}" for p, x in ports)
    win = "\n".join(f'New-NetFirewallRule -DisplayName "Port {inner or p} {x}" -Direction Inbound -Protocol {x.upper()} -LocalPort {inner or p} -Action Allow' for p, x in ports)
    keep = (f"réserve {to} pour cette machine" if fr else f"reserve {to} for that machine") if to else ("réserve une adresse à cette machine" if fr else "reserve an address for that machine")
    out.append(((f"1. Ouvre la page de la box : c'est l'adresse de ta passerelle (`ip route | grep default`, ou `ipconfig` sous Windows).\n2. Dans les réglages DHCP, {keep} : sinon elle peut changer, et la redirection mènerait ailleurs.\n3. Dans « Redirection de ports », « NAT/PAT » ou « Serveurs virtuels » :" if fr else
                 f"1. Open the router's page: it is the address of your gateway (`ip route | grep default`, or `ipconfig` on Windows).\n2. In its DHCP settings, {keep}: otherwise it can change, and the forward would lead elsewhere.\n3. In \"Port forwarding\", \"NAT\" or \"Virtual servers\":"), "INFERRED", ""))
    out.append((f"{head}\n|---|---|---|---|\n{rows}", "INFERRED", ""))
    out.append(((f"4. Laisse entrer {'ce port' if len(ports) == 1 else 'ces ports'} dans le pare-feu de la machine. Linux avec ufw :\n```bash\n{ufw}\n```\nWindows (PowerShell en administrateur) :\n```powershell\n{win}\n```" if fr else
                 f"4. Let {'it' if len(ports) == 1 else 'them'} in through the machine's own firewall. Linux with ufw:\n```bash\n{ufw}\n```\nWindows (PowerShell as administrator):\n```powershell\n{win}\n```"), "INFERRED", ""))
    p, x = ports[0]
    if x == "tcp":
        out.append(((f"5. Le programme étant lancé, teste depuis l'extérieur, un téléphone en 4G par exemple : `nc -vz TON-ADRESSE-PUBLIQUE {p}`." if fr else f"5. With the program running, test from outside, a phone on mobile data for instance: `nc -vz YOUR-PUBLIC-ADDRESS {p}`."), "INFERRED", ""))
    else:
        out.append((("5. Le programme étant lancé, teste depuis l'extérieur avec son propre client : en UDP, les testeurs de ports en ligne se trompent souvent." if fr else "5. With the program running, test from outside with its own client: for UDP, online port checkers are often wrong."), "INFERRED", ""))
    out.append((("Si tout reste fermé, compare l'adresse Internet que montre la box avec celle qu'affiche un site « quelle est mon IP » : si elles diffèrent, l'opérateur partage la sienne (CGNAT), et aucune redirection ne suffira." if fr else
                 "If it stays closed, compare the internet address the router shows with the one a \"what is my IP\" page displays: if they differ, the provider shares its own (CGNAT), and no forward will be enough."), "INFERRED", "RFC 6598"))
    if e is not None and e["Exposure"] == "restricted" and e["Why"].get(k):
        out.append(((f"Avant de l'ouvrir : {e['Why'][k]}" if fr else f"Before you open it: {e['Why'][k]}") + (" " + e["Hint"][k] if (e["Hint"] or {}).get(k) else ""), "RETRIEVED_FACT", e["ID"]))
    return out
