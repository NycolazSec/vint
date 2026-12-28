"""One page for each service of the dictionary that has a usual port: "Port 6379 (Redis): is it safe to open to the internet?"

The verdict is the program's own (vint/host/verdict.py), so that the page and Vint never disagree; the commands are
those of its firewall engine, for the port and the protocol of the service.
"""
import re

from vint.host import verdict
from vint.tools import Tools

TCPCAT = "https://github.com/NycolazSec/tcpcat"
UPSTREAM = TCPCAT + "/blob/main/internal/ai/kb/services.yaml"
OWN = "https://github.com/NycolazSec/vint/blob/main/vint/data/dictionary_more.json"
DOCKER = "https://docs.docker.com/engine/network/packet-filtering-firewalls/"
WORDS = {
    "EN": {"title": "Port {port} ({name}): is it safe to open to the internet?", "asked": "Is it safe to open {name} (port {port}) to the internet?", "usual": ("Its usual port is {}.", "Its usual ports are {}."),
           "number": "The number alone proves nothing: any program can listen there.", "why": "**Why:** ", "do": "**What to do:** ", "lan": "**On the local network:** ",
           "tunnel": "Use it from elsewhere without opening it", "limit": "Let in only the addresses you know", "open": "Open it", "see": "See what the internet sees",
           "tunnel_text": "While this runs, `127.0.0.1:{p}` on your computer leads to the server's.\n\nWith Docker, publish it for the machine alone, `-p 127.0.0.1:{p}:{p}`: a port published without an address goes around ufw.",
           "udp_text": "Leave it closed in the firewall, and reach it through a VPN. With Docker, do not publish it: a published port goes around ufw.",
           "limit_text": "Put your own address in place of `192.0.2.10`. If an older rule opens the port to everyone, this one changes nothing until you remove it: `sudo ufw status numbered` shows them.",
           "open_text": "At home, also forward {ports} on the router to this machine.",
           "see_tcp": "From a machine outside your network:\n```bash\nnc -vz SERVER {p}\n```\n[tcpcat]({t}) goes further: it recognises the service, says whether it should be there, and how to fix it.\n```bash\nsudo tcpcat -sV --ai -p {p} SERVER\n```\nOnly scan machines you are in charge of.",
           "see_udp": "UDP gives no sign when a port is open and quiet: the sure test is the service's own client, from another network. [tcpcat]({t}) also scans UDP:\n```bash\nsudo tcpcat -sU -p {p} SERVER\n```\nOnly scan machines you are in charge of."},
    "FR": {"title": "Port {port} ({name}) : peut-on l'ouvrir sur Internet ?", "asked": "Est-ce risqué d'ouvrir {name} (port {port}) sur Internet ?", "usual": ("Son port habituel est {}.", "Ses ports habituels sont {}."),
           "number": "Le numéro seul ne prouve rien : n'importe quel programme peut écouter là.", "why": "**Pourquoi :** ", "do": "**À faire :** ", "lan": "**Sur le réseau local :** ",
           "tunnel": "S'en servir d'ailleurs sans l'ouvrir", "limit": "Ne laisser entrer que les adresses connues", "open": "L'ouvrir", "see": "Voir ce que voit Internet",
           "tunnel_text": "Tant que cette commande tourne, `127.0.0.1:{p}` sur l'ordinateur mène à celui du serveur.\n\nAvec Docker, le publier pour la machine seule, `-p 127.0.0.1:{p}:{p}` : un port publié sans adresse contourne ufw.",
           "udp_text": "Le laisser fermé dans le pare-feu, et le rejoindre par un VPN. Avec Docker, ne pas le publier : un port publié contourne ufw.",
           "limit_text": "Remplacer `192.0.2.10` par l'adresse à laisser entrer. Si une règle plus ancienne ouvre le port à tous, celle-ci ne change rien tant que l'autre n'est pas retirée : `sudo ufw status numbered` les montre.",
           "open_text": "À la maison, rediriger aussi {ports} dans la box vers cette machine.",
           "see_tcp": "Depuis une machine hors du réseau :\n```bash\nnc -vz SERVEUR {p}\n```\n[tcpcat]({t}) va plus loin : il reconnaît le service, dit s'il a sa place ici, et comment corriger.\n```bash\nsudo tcpcat -sV --ai -p {p} SERVEUR\n```\nNe scanner que des machines dont on a la charge.",
           "see_udp": "En UDP, rien ne distingue un port ouvert et muet : le test sûr est le client du service lui-même, depuis un autre réseau. [tcpcat]({t}) scanne aussi l'UDP :\n```bash\nsudo tcpcat -sU -p {p} SERVEUR\n```\nNe scanner que des machines dont on a la charge."},
}


def ports(e):
    return [(p, "tcp") for p in e["Ports"] or []] + [(p, "udp") for p in e["UDP"] or []]


def main(e):
    """The port the page is about: the first TCP one, or the first UDP one."""
    return ports(e)[0]


def entries():
    """[card] in the shape of the other pages, sorted by port."""
    out = []
    for e in Tools(fmt=2).dict:
        if ports(e) and e["What"].get("EN"):
            own = "Source" in e
            source = e.get("Source") if own else UPSTREAM
            out.append({"id": f"{main(e)[0]}-{e['ID']}", "name": {"EN": e["Name"], "FR": e["NameFR"] or e["Name"]}, "service": [e], "source": source or OWN,
                        "file": (OWN if own else UPSTREAM).replace("/blob/", "/edit/")})
    return sorted(out, key=lambda c: (main(c["service"][0])[0], c["id"]))


def judged(e, lang, place="internet"):
    """(state, the first words, the sentence) the program gives for this service."""
    fr = lang == "FR"
    state = verdict.of(e, place, set())
    return state, verdict.OPENING[(state, "fine")][0 if fr else 1], verdict._state(state, (e["NameFR"] if fr else "") or e["Name"], place, e, set(), fr)


def text(card, lang):
    """(title, question to open in Vint, start, [(heading, text)])"""
    e, w, k = card["service"][0], WORDS[lang], lang
    p, proto = main(e)
    name = card["name"][k]
    state, first, said = judged(e, k)
    listed = ", ".join(f"`{n}/{x}`" for n, x in ports(e))
    top = [f"**{first}{' :' if k == 'FR' else ':'}** {said}", f"{e['What'][k]} {w['usual'][len(ports(e)) > 1].format(listed)} {w['number']}"]
    if state != "yes" or e["Exposure"] != "public":
        top += [w["why"] + e["Why"][k]] if e["Why"].get(k) else []
    top += [w["do"] + e["Hint"][k]] if (e["Hint"] or {}).get(k) else []
    if e["Exposure"] != "public":
        lan = judged(e, k, "lan")[2]
        top.append(w["lan"] + lan[0].lower() + lan[1:] if lan.startswith(("Even", "Même")) else w["lan"] + lan)
    if state == "no" and proto == "tcp":
        how = (w["tunnel"], f"```bash\nssh -N -L {p}:127.0.0.1:{p} {'utilisateur' if k == 'FR' else 'user'}@{'SERVEUR' if k == 'FR' else 'SERVER'}\n```\n" + w["tunnel_text"].format(p=p))
    elif state == "no":
        how = (w["tunnel"], w["udp_text"])
    elif state == "limit":
        how = (w["limit"], "```bash\n" + "\n".join(f"sudo ufw allow from 192.0.2.10 to any port {n} proto {x}" for n, x in ports(e)) + "\n```\n" + w["limit_text"])
    else:
        how = (w["open"], "```bash\n" + "\n".join(f"sudo ufw allow {n}/{x}" for n, x in ports(e)) + "\n```\n" + w["open_text"].format(ports=listed))
    see = (w["see"], w["see_tcp" if proto == "tcp" else "see_udp"].format(p=p, t=TCPCAT))
    return w["title"].format(port=p, name=name), w["asked"].format(port=p, name=name), re.sub(r"\*\*", "", top[0]) + " " + e["What"][k], [("", "\n\n".join(top)), how, see]
