"""What people do with a firewall beside opening and closing ports: remove a rule, keep it after a reboot, count what it
matched, see what was refused. The commands come from vint/data/firewall.json, each with its manual; the number of the
rule and the interface come from the question. The tool has to be named: a command for another one helps nobody."""
import functools
import json
import os
import re

from vint.host import ask

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "firewall.json")
RULE = r"(?:rules?|regles?|lines?|lignes?|entr(?:y|ies|ees?)|one|it|une|numbers?|numeros?|handles?)"
ORDER = (r"\b(?:rules?|regles?|line|ligne|lines|lignes|allow\w*|deny|drop|block\w*|autoris\w*|bloqu\w*|commande)\b[^?!]{0,120}\b(?:which (?:one |rule )?(?:wins?|goes first|applies|comes first|is read first)|(?:who|what) wins|wins|first match|laquelle (?:gagne|passe|l'emporte|s'applique|est lue)|lequel (?:gagne|passe)|(?:qui|que) (?:gagne|l'emporte)|passe en premier|l'emporte|est prioritaire|takes? (?:precedence|priority)|prioritaire)\b"
         r"|\b(?:which|laquelle|quelle)\b[^.?!]{0,40}\b(?:rule|regle|commande|command)\b[^.?!]{0,30}\b(?:wins?|first|gagne|en premier|l'emporte|prioritaire|applies)\b|\b(?:top to bottom|de haut en bas|(?:does|do) (?:the )?(?:rules? )?order (?:of (?:the )?rules )?matter|ordre des regles|rules? order|order of (?:the )?rules|priorite (?:des|entre les?) regles)\b"
         r"|\b(?:did|does|do|is doing|changes?) nothing\b[^!]{0,80}\b(?:drop|deny|reject|block)\b[^.!]{0,30}\b(?:up|above|before|earlier|first|higher|over|avant|dessus|plus haut)\b")
ACTS = [
    ("order", ORDER),
    ("v6", r"(?:\(v6\)|\bv6\b)[^!]{0,80}\b(?:twice|two|2|double\w*|duplicat\w*|same|again|pareil|deux|fois|why|pourquoi|en trop|meme)\b|\b(?:twice|two|2|double\w*|duplicat\w*|same|again|pareil|deux|why|pourquoi|en trop|meme)\b[^!]{0,80}(?:\(v6\)|\bv6\b)"),
    ("keep", r"\b(?:work\w*|fine|ok|there|marchai\w*|marche|fonctionnai\w*|la|tenu)\b[^.?!]{0,25}\b(?:until|till|jusqu'au|jusqu'a ce que)\b[^.?!]{0,20}\b(?:re-?boot\w*|restart\w*|redemarr\w*)\b|\b(?:persist\w*|surviv\w*|runtime|permanent\w*|definitive\w*)\b|\b(?:after|on|at|apres|au|a chaque|un|every|each) (?:a |an |the |un |le |chaque )?(?:re-?boot\w*|restart\w*|redemarr\w*|reload|boot)\b|\b(?:keep|save|sauv\w+|garder|enregistrer|conserver)\b[^.?!]{0,30}\b(?:rules?|regles?|config\w*)\b"),
    ("count", r"\b(?:count\w*|compte[rz]?) (?:the |my |les |mes )?(?:packets?|paquets?|bytes|octets)\b|\b(?:counters?|compteurs?)\b|\b(?:how many|combien de) (?:packets?|paquets?)\b|\bhit counts?\b"),
    ("log", r"\b(?:logs?|logging|journal\w*|journaux|trace[sr]?)\b|\b(?:see|show|voir|list\w*|affich\w*) (?:what |les |the |ce qu\w* )?[^.?!]{0,20}\b(?:blocked|refused|denied|dropped|bloque\w*|refuse\w*)\b"),
    ("zone", r"\b(?:which|what|quelle?s?|check|in|dans|belong\w*|appart\w*|active|assign\w*)\b[^.?!]{0,30}\bzones?\b|\bzones?\b[^.?!]{0,30}\b(?:interface|belong\w*|appart\w*|eth\d|en[ospx]\w+|wl\w+)\b"),
    ("delete", rf"\b(?:delet\w*|remov\w*|get rid of|undo|annul\w*|supprim\w*|enlev\w*|retir\w*|effac\w*|vir(?:e|er))\b[^.?!]{{0,30}}\b{RULE}\b|\b{RULE}\b[^.?!]{{0,40}}\b(?:delet\w*|remov\w*|supprim\w*|enlev\w*|retir\w*|effac\w*)\b"),
    ("numbers", r"\b(?:with|avec|and|et|print|show|see|list|voir|affich\w*|get|find|trouv\w*|how|comment)\b[^.?!]{0,50}\b(?:numbers?|numeros?|numbered|numerotees?|handles?|line-numbers)\b"),
]
# a rule wanted for a while only: the contrary of keeping it
BRIEFLY = r"\b(?:only|just|seulement|uniquement|juste)\b[^.?!]{0,20}\b(?:until|till|jusqu\w*)\b|\btempora\w*\b|\bnot (?:be )?(?:permanent\w*|keep|kept)\b|\b(?:without|sans)\b[^.?!]{0,20}\b(?:permanent\w*|keep\w*|gard\w*)\b"
CHAIN = re.compile(r"\b(input|output|forward|prerouting|postrouting|docker-user)\b")
ASKED = r"\?|\b(?:miss(?:ed|ing)?|manque\w*)\b|\b(?:how|comment|command\w*|commande\w*|why|pourquoi|can i|puis-je|je peux|can you|show|montre\w*|want|veux|need|besoin|forgot|oublie|gone|saute\w*|lost|perdu\w*|disappear\w*|disparu\w*|disparai\w*)\b"
INTERFACE = re.compile(r"\b(eth\d+|en[ospx][a-z0-9]+|wl[ospx][a-z0-9]+|wlan\d+|wg\d+|tun\d+|br-?[a-z0-9]+|docker0|lo)\b")
NUMBER = re.compile(r"\b(?:rules?|regles?|number|numero|handle|line|ligne|no?\.?|n°|#)\s*(?:number |numero |n° ?|no\.? |#)?(\d{1,5})\b")
SAYS = {"delete": ("Supprimer une règle", "Remove a rule"), "keep": ("Garder les règles après un redémarrage", "Keep the rules after a reboot"), "count": ("Ce que chaque règle a vu passer", "What each rule has matched"),
        "zone": ("La zone d'une interface", "The zone of an interface"), "numbers": ("Les règles avec leur numéro", "The rules with their number"), "log": ("Voir ce qui est refusé", "See what is refused"),
        "order": ("Quelle règle décide", "Which rule decides"), "v6": ("Les lignes marquées (v6)", "The lines marked (v6)")}
SYSTEM = {"windows": "powershell"}


@functools.lru_cache(maxsize=1)
def table():
    with open(DATA, encoding="utf-8") as f:
        return {k: v for k, v in json.load(f).items() if not k.startswith("_")}


ZONES = {"public": "public", "publique": "public", "internal": "internal", "interne": "internal", "home": "home", "work": "work", "dmz": "dmz", "external": "external", "externe": "external", "trusted": "trusted", "drop": "drop", "block": "block"}
REFUSES = r"\b(?:deny|denied|den(?:y|ies)ing|refus\w*|block\w*|bloqu\w*|reject\w*|drop\w*|clos\w*|ferm\w*|shut|remov\w*|retir\w*|except\w*|sauf|without|sans|not|n't|ne|pas|but|mais|instead|plutot)\b"
IN_ZONE = rf"\b(?:zones?\s+({'|'.join(ZONES)})|({'|'.join(ZONES)})\s+zones?)\b"
FIREWALLD = "https://firewalld.org/documentation/man-pages/firewall-cmd.html"


PUT = r"\b(?:put|move|assign|add|attach|change|bind|set|mets?|mettre|passer|passe|place[rz]?|ajoute[rz]?|assigne\w*|affecte\w*|bascule[rz]?)\b"
CARD = r"\b(?:interface|adapter|card|nic|carte|adaptateur|ethernet|eth\d|en[ospx]\w+|wl\w+|usb|wifi|wi-fi)\b"


def card_in_zone(f, fr):
    """"put my USB adapter in the internal zone", with firewalld."""
    t, said = ask.tool(f)
    m = re.search(IN_ZONE, f)
    if not said or t != "firewalld" or not m or not re.search(PUT, f) or not re.search(CARD, f) or len(f) > 200:
        return None
    zone, i = ZONES[m.group(1) or m.group(2)], INTERFACE.search(f)
    i = i.group(1) if i else "INTERFACE"
    return [((f"**Mettre une interface dans la zone `{zone}`** (firewalld) :" if fr else f"**Put an interface in the zone `{zone}`** (firewalld):") +
             f"\n```bash\nip -br link\nsudo firewall-cmd --permanent --zone={zone} --change-interface={i}\nsudo firewall-cmd --reload\nsudo firewall-cmd --get-active-zones\n```", "RETRIEVED_FACT", FIREWALLD),
            (("La première commande donne le nom des interfaces, la dernière la zone de chacune. Si NetworkManager gère l'interface, firewalld change la zone dans la connexion elle-même." if fr else
              "The first command gives the names of the interfaces, the last one the zone of each. When NetworkManager manages the interface, firewalld changes the zone in the connection itself."), "RETRIEVED_FACT", FIREWALLD),
            (("Source : " if fr else "Source: ") + FIREWALLD, "RETRIEVED_FACT", FIREWALLD)]


def order(f, fr):
    """Which of two rules wins, when no firewall is named: it depends on which one, and that is the answer."""
    if ask.tool(f)[1] or not re.search(ORDER, f) or not re.search(r"\b(?:rules?|regles?)\b", f) or len(f) > 260:
        return None
    e = table()["order"]
    return [(("**Ça dépend du pare-feu :**\n- ufw, iptables, nftables : les règles sont lues de haut en bas, et la première qui correspond décide.\n- Pare-feu Windows : pas d'ordre. Une règle qui bloque l'emporte sur une règle qui autorise." if fr else
              "**It depends on the firewall:**\n- ufw, iptables, nftables: rules are read from top to bottom, and the first one that matches decides.\n- Windows Firewall: no order. A rule that blocks wins over a rule that allows."), "RETRIEVED_FACT", e["windows"]["source"]),
            (("Sources : " if fr else "Sources: ") + ", ".join(dict.fromkeys(e[t]["source"] for t in ("ufw", "iptables", "nftables", "windows"))), "RETRIEVED_FACT", e["ufw"]["source"])]


def in_zone(f, services, fr):
    """"allow http only in the internal zone", with firewalld: the port opened there, and how to take it out of the others."""
    t, said = ask.tool(f)
    m = re.search(IN_ZONE, f)
    ports = [(s.port, s.proto or "tcp") for s in services if s.port]
    if not said or t != "firewalld" or not m or not ports or not re.search(ask.OPEN, f) or re.search(REFUSES, f) or re.search(r"\d\.\d+\.\d|[0-9a-f]*::|\b(?:from|depuis)\b", f) or len(f) > 200:
        return None
    zone = ZONES[m.group(1) or m.group(2)]
    ports = list(dict.fromkeys(ports))
    cmds = [f"sudo firewall-cmd --permanent --zone={zone} --add-port={p}/{proto}" for p, proto in ports] + ["sudo firewall-cmd --reload", "sudo firewall-cmd --list-all-zones"]
    names = ", ".join(f"{p}/{proto}" for p, proto in ports)
    return [((f"**Ouvrir {names} dans la zone `{zone}`** (firewalld) :" if fr else f"**Open {names} in the zone `{zone}`** (firewalld):") + "\n```bash\n" + "\n".join(cmds) + "\n```", "RETRIEVED_FACT", FIREWALLD),
            (("Une zone ne vaut que pour les interfaces et les adresses qu'on lui a données : `sudo firewall-cmd --get-active-zones` les montre. La dernière commande dit si le port est déjà ouvert dans une autre zone ; `--remove-port` ou `--remove-service` l'y retire." if fr else
              "A zone only applies to the interfaces and addresses given to it: `sudo firewall-cmd --get-active-zones` shows them. The last command says whether the port is already open in another zone; `--remove-port` or `--remove-service` takes it out there."), "RETRIEVED_FACT", FIREWALLD),
            (("Source : " if fr else "Source: ") + FIREWALLD, "RETRIEVED_FACT", FIREWALLD)]


def read(f, ports):
    """(action, tool, the question's rule number, its interface), or None."""
    t, said = ask.tool(f)
    if not said or not re.search(ASKED, f) or len(f) > 260:
        return None
    if t == "nftables" and re.search(r"\biptables\b", f):
        return None  # from one to the other
    act = next((a for a, p in ACTS if re.search(p, f)), "")
    if not act or t not in table()[act]:
        return None
    if act == "zone" and (ports or re.search(ask.OPEN, f)):
        return None  # something to open in a zone, not the zone of an interface
    if act == "keep" and ports and re.search(r"\b(?:how (?:to|do i|can i)|comment)\b[^.?!]{0,20}\b(?:open|allow|ouvr\w*|autoris\w*)\b", f) and not re.search(r"\bre-?boot\w*|\brestart\w*|\bredemarr\w*|\breload\w*|\bgone\b|\bdisparu\w*", f):
        return None  # "how to open 8080 permanently": the rule itself, which is written to stay (vint/host/ask.py)
    if act == "delete" and re.search(r"\b(?:insert\w*|inser\w*|add\w*|ajout\w*|append\w*)\b", f) or act == "keep" and re.search(BRIEFLY, f):
        return None
    n = NUMBER.search(f)
    if ports and act in ("delete", "log") and not n:
        return None  # "remove the rule for port 80": which one is said, vint/host/ask.py writes it
    i = INTERFACE.search(f)
    return act, t, n.group(1) if n else "", i.group(1) if i else ""


def lines(f, ports, fr):
    got = read(f, ports)
    if got is None:
        return None
    act, t, n, i = got
    from vint.host import wall
    e = table()[act][t]
    k = "FR" if fr else "EN"
    c = CHAIN.search(f)
    chain = c.group(1).upper() if c else "INPUT"
    cmds = [c.replace("{c}", chain).replace("{n}", n or ("NUMÉRO" if fr else "NUMBER")).replace("{i}", i or "INTERFACE") for c in e["commands"]]
    return [(f"**{SAYS[act][0 if fr else 1]}** ({wall.SHOWN[t]}){' :' if fr else ':'}\n```{SYSTEM.get(t, 'bash')}\n" + "\n".join(cmds) + "\n```", "RETRIEVED_FACT", e["source"]),
            (e["read"][k], "RETRIEVED_FACT", e["source"]), (("Source : " if fr else "Source: ") + e["source"], "RETRIEVED_FACT", e["source"])]
