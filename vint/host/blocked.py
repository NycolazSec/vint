"""One line ufw wrote in the kernel's log, pasted with a question: `[UFW BLOCK] IN=eth0 SRC=... DPT=631 SYN`.
It says who tried, which port was wanted, and whether the packet was coming in, going out or passing through. SPT, the
number people take for the port to open, is drawn at random by the caller: no rule should name it."""
import ipaddress
import re

LOG = "https://help.ubuntu.com/community/UFW"
MAN = "https://manpages.ubuntu.com/manpages/noble/en/man8/ufw.8.html"
PORTS = "https://www.rfc-editor.org/rfc/rfc6335#section-6"
FIELD = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT)=(\S*)")
TAG = re.compile(r"\[(UFW [A-Z ]+)\]")
HOME = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]
PROTOS = {"6": "tcp", "17": "udp", "1": "icmp", "2": "igmp", "58": "icmpv6"}


def read(question):
    """{field: value} of the only log line of a question, and the question around it, or None."""
    rows = [x for x in question.split("\n") if re.search(r"\bSRC=\S+", x) and re.search(r"\bDST=\S+", x) and re.search(r"\bPROTO=\S+", x)]
    if len(rows) != 1:
        return None  # several: a log to count (vint/solve/observe.py)
    got = {}
    for k, v in FIELD.findall(rows[0]):
        got.setdefault(k, v)
    tag = TAG.search(rows[0])
    m = re.search(r"\s(?:\[UFW|\bIN=).*", rows[0])
    tail = re.split(r"\b(?:URGP|LEN|WINDOW|RES|DPT)=\S+(?: (?:0x\w+|SYN|ACK|FIN|RST|PSH|URG|DF|CWR|ECE|\w+=\S*))*", rows[0])[-1]
    around = question.replace(rows[0], " ") + " " + tail + " " + (rows[0][:m.start()] if m else "")
    return {**got, "tag": tag.group(1).strip() if tag else ""}, around


def lines(question, f, fr):
    """[(text, origin, source)], or None."""
    got = read(question)
    if got is None:
        return None
    x, _ = got
    proto = PROTOS.get(x["PROTO"], x["PROTO"].lower())
    src, dst = ipaddress.ip_address(x["SRC"]), ipaddress.ip_address(x["DST"])
    if "BLOCK" not in x["tag"]:
        return None  # ALLOW and AUDIT were let through, and another firewall has other commands
    way = "through" if x.get("IN") and x.get("OUT") else "in" if x.get("IN") else "out" if x.get("OUT") else ""
    if not way:
        return None
    port, spt = int(x["DPT"]) if x.get("DPT", "").isdigit() else 0, int(x["SPT"]) if x.get("SPT", "").isdigit() else 0
    out = []
    if dst.is_multicast or str(dst).endswith(".255"):
        out.append(((f"**Rien de grave : ufw a ignoré une annonce de {src} à tout le réseau** ({dst}{f', port {port}/{proto}' if port else f', {proto}'})." if fr else
                     f"**Nothing serious: ufw ignored an announcement from {src} to the whole network** ({dst}{f', port {port}/{proto}' if port else f', {proto}'})."), "INFERRED", LOG))
        out.append((("- Box, télévisions, téléphones et imprimantes en envoient sans arrêt pour se trouver.\n- Il n'y a de règle à écrire que si un appareil ne se trouve plus." if fr else
                     "- Routers, TVs, phones and printers send them all the time to find each other.\n- A rule is only needed when a device can no longer be found."), "INFERRED", MAN))
        return out + [(("Source : " if fr else "Source: ") + MAN, "RETRIEVED_FACT", MAN)]
    if not port or proto not in ("tcp", "udp"):
        return None
    from vint.host import subject
    e = subject.by_port(port, proto)
    ok = e is not None and port in ((e["UDP"] if proto == "udp" else e["Ports"]) or [])
    name = (e["NameFR"] or e["Name"]) if ok and fr else e["Name"] if ok else ""
    named = f", {name}," if name else ""
    verb = {"in": ("a voulu entrer sur le port", "tried to come in on port"), "out": ("a voulu sortir vers le port", "tried to go out to port"), "through": ("a voulu traverser cette machine vers le port", "tried to pass through this machine to port")}[way][0 if fr else 1]
    whom = f"{src} {verb} {port}/{proto}{named}" + ("" if way == "in" else (f" de {dst}" if fr else f" of {dst}"))
    out.append((f"**{whom.rstrip(',')}, " + ("et ufw l'a refusé.**" if fr else "and ufw refused it.**"), "INFERRED", LOG))
    if spt:
        out.append(((f"- Le port qui compte est **{port}** (`DPT`, la destination). {spt} (`SPT`) est le bout de l'appelant, un numéro pris au hasard : aucune règle ne doit le nommer." if fr else
                     f"- The port that matters is **{port}** (`DPT`, the destination). {spt} (`SPT`) is the caller's end, a number taken at random: no rule should name it."), "RETRIEVED_FACT", PORTS))
    inside = any(src in n for n in HOME if n.version == src.version)
    if way == "in":
        rule = f"sudo ufw allow from {src} to any port {port} proto {proto}"
        if inside:
            out.append(((f"- {src} est une adresse privée : une machine de ton réseau. Si tu la connais et qu'elle doit y accéder :\n```bash\n{rule}\n```\n- Sinon, laisse ainsi : le pare-feu fait son travail." if fr else
                         f"- {src} is a private address: a machine of your own network. If you know it and it should have access:\n```bash\n{rule}\n```\n- If not, leave it so: the firewall does its job."), "INFERRED", MAN))
        else:
            out.append(((f"- {src} n'est pas une adresse de ton réseau. Une machine reliée à Internet en reçoit toute la journée, de robots qui essaient tout le monde : c'est bloqué, il n'y a rien à faire.\n- Si c'est quelqu'un que tu attends, et seulement alors :\n```bash\n{rule}\n```" if fr else
                         f"- {src} is not an address of your own network. A machine on the internet gets these all day, from robots that try everyone: it is blocked, there is nothing to do.\n- If it is someone you expect, and only then:\n```bash\n{rule}\n```"), "INFERRED", MAN))
    elif way == "out":
        out.append(((f"- C'est cette machine qui voulait joindre {dst}. Si c'est voulu :\n```bash\nsudo ufw allow out to {dst} port {port} proto {proto}\n```\n- Si tu ne sais pas quel programme le demande, cherche-le avant d'ouvrir : `sudo ss -tunp`." if fr else
                     f"- It is this machine that wanted to reach {dst}. If that is intended:\n```bash\nsudo ufw allow out to {dst} port {port} proto {proto}\n```\n- If you do not know which program asks for it, find it before opening: `sudo ss -tunp`."), "INFERRED", MAN))
    else:
        out.append(((f"- `IN` et `OUT` sont remplis tous les deux : le paquet ne faisait que passer (routeur, VPN, conteneur). `ufw allow` n'y change rien, il faut une règle de passage :\n```bash\nsudo ufw route allow from {src} to {dst} port {port} proto {proto}\n```" if fr else
                     f"- `IN` and `OUT` are both filled in: the packet was only passing through (router, VPN, container). `ufw allow` changes nothing there, it takes a route rule:\n```bash\nsudo ufw route allow from {src} to {dst} port {port} proto {proto}\n```"), "INFERRED", MAN))
    return out + [(("Source : " if fr else "Source: ") + MAN, "RETRIEVED_FACT", MAN)]
