"""A setting of a known service: its port, the address it listens on, a password, keys only for SSH, no root login.

What to write and where comes from vint/data/settings.json (each entry names the documentation it was taken from);
the values come from the question. The order never changes, because it is what keeps a user from locking themselves
out: save the file, let the new port in, change the setting, test the file, restart, look, and only then close the
old door."""
import ipaddress
import json
import os
import re

from vint.family import fold
from vint.host import subject as sub
from vint.host import ask, wall

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "settings.json")
ASKS = r"\b(?:comment|how (?:do|to|can|would)|commandes?|commands?|je (?:veux|voudrais|souhaite|dois|cherche a)|i (?:just )?(?:want|need|would like)|peux-tu|tu peux|can you|aide|help|montre|show me|donne|give me|faire pour|procedure|etapes|steps)\b|\bhow\s*\?"
ORDER = r"^\s*(?:please |s'il te plait |stp )?(?:change|chang(?:er|ez)|move|switch|set|put|pass(?:e|er|ez)|mets|mettre|mettez|deplac(?:e|er|ez)|bascul(?:e|er|ez)|migr(?:e|er|ez|ate)|disable|turn off|forbid|desactiv(?:e|er|ez)|interdi(?:s|re|sez))\b"  # "Move SSH from 22 to 2222"
WHAT = [
    ("keyonly", r"\b(?:que|uniquement|seulement|only|just) (?:par |avec |des |les |with |by |via )?(?:cles?|keys?)\b|\b(?:desactiv\w+|interdi\w+|enlev\w+|bloqu\w+|disabl\w+|turn off|forbid)\b[^.?!]{0,30}\b(?:mots? de passe|mdp|passwords?)\b|\bkey[- ]only\b|\b(?:cles?|keys?) (?:only|uniquement|seulement)\b"),
    ("noroot", r"\b(?:desactiv\w+|interdi\w+|empech\w+|bloqu\w+|disabl\w+|forbid|block|prevent|deny)\b[^.?!]{0,30}\broot\b|\broot login\b|\bconnexion (?:en )?root\b"),
    ("port", r"\b(?:chang\w+|modifi\w+|deplac\w+|remet\w*|repass\w*|reven\w+|chang(?:e|ing)|move|set|run|mettre|passer|utiliser|configur\w+)\b[^.?!]{0,40}\bports?\b|\b(?:autre|different|other|another) port\b"
             r"|\b(?:chang\w+|deplac\w+|move|switch|mettre|mets|pass(?:e|er|ez)|bascul(?:e|er|ez)|bouge[rz]?|migr(?:e|er|ez|ate))\b[^.?!]{0,30}\b(?:du|de|from) (?:port )?\d{2,5} (?:au|a|vers|to|sur) (?:le )?(?:port )?\d{2,5}\b"),
    ("password", r"\b(?:met\w*|ajout\w+|defini\w+|chang\w+|activ\w+|cre\w+|configur\w+|protege\w* (?:par|avec)|set|add|enable|require|change|put)\b[^.?!]{0,30}\b(?:mots? de passe|mdp|passwords?|authentifi\w+|authentication)\b"),
    ("bind", r"\b(?:ecout\w+|listen\w*|bind\w*|joignable|accessible|repond\w*|reachable)\b[^.?!]{0,40}\b(?:local\w*|localhost|127\.0\.0\.1|loopback|machine)\b|\b(?:bind|lier|limiter|limit|restreindre)\b[^.?!]{0,30}\b(?:localhost|127\.0\.0\.1|loopback)\b"),
]
NO = r"\b(?:pourquoi|why|c'est quoi|what is|difference|est-ce (?:utile|necessaire|que ca sert)|is it (?:useful|worth|necessary)|a quoi (?:ca )?sert|faut-il|dois-je|should i)\b"


def table():
    with open(DATA, encoding="utf-8") as f:
        return {k: v for k, v in json.load(f).items() if not k.startswith("_")}


def entry(service):
    t = table()
    e = service.entry or {}
    return t.get(service.id) or t.get({"openssh": "ssh", "mqtt-tls": "mqtt"}.get(service.id, "")) or t.get(e.get("Protocol") or "")


LEAVE_WALL = (r"\b(?:without|sans|don'?t|do not|ne|n'|pas)\b[^.?!]{0,40}\b(?:firewall\w*|pare-?feu\w*|ufw|nft\w*|iptables)\b"
              r"|\b(?:firewall\w*|pare-?feu\w*|ufw)\b[^.?!]{0,20}\b(?:alone|tranquille|tel quel|untouched|as is|as it is)\b")


def wants(question, subject):
    """(what to set, service, its settings) or None."""
    f = fold(question)
    if not (re.search(ASKS, f) or re.search(ORDER, f)) or re.search(NO, f) or subject.system in ("windows", "macos") or re.search(r"\b(?:docker|conteneurs?|containers?|compose|kubernetes|k8s)\b", f):
        return None  # files and commands of a Linux machine: elsewhere they are others
    what = next((k for k, p in WHAT if re.search(p, f)), "")
    if what == "port" and re.search(r"\bforward\w*|\bredirig\w*|\bredirections?\b|\btunnel\w*", f):
        return None  # "set up SSH port forwarding": SSH stays where it is
    s = subject.one
    if what in ("keyonly", "noroot") and re.search(r"\bssh\b", f) and (s is None or s.id != "ssh"):
        s = sub.services("ssh")[0]  # "la connexion root en ssh", "les clés ssh": SSH is what is to be set, not a way in
    if s is None:
        return None
    known = entry(s)
    if not what or known is None:
        return None
    if what in ("keyonly", "noroot") and "keyonly" not in known:
        what = "password" if what == "keyonly" and re.search(r"\b(?:met\w*|ajout\w+|add|set)\b", f) else ""
    if not what or what == "password" and s.id in ("ssh", "openssh") or what != "password" and what not in known:
        return None
    if what == "password" and "password" not in known and "password_commands" not in known:
        return None
    if what == "port" and known.get("remote") and sources(question) is None:
        return None  # a limit on who may enter that is not understood: no command opens the port to everyone
    return what, s, known


def _by(system, v):
    return v.get("rhel" if system == "rhel" else "debian") if isinstance(v, dict) else v


# the account a password is for: "le mot de passe de paul", "alice's password", "un mot de passe pour paul"
ACCOUNT = [r"\b(?:utilisat(?:eur|rice)|user|compte|account|role) (?:named |called |nomme |appele )?([a-z_][\w.-]{1,30})\b", r"\b(?:mots? de passe|mdp) (?:de |d'|du |pour |a )(?:l'utilisateur |le role |user )?([a-z_][\w.-]{1,30})\b",
           r"\b([a-z_][\w.-]{1,30})'s (?:password|account)\b", r"\bpassword (?:of|for) (?:the )?(?:user |role |account )?([a-z_][\w.-]{1,30})\b"]
NOT_ACCOUNTS = set("mon ma mes my the le la les l un une des du de a an this that ce cette notre our your ton ta tes son sa admin_ mot passe password sur on in for pour avec with sans without et and ou or is est serveur server service base database data instance".split())


def account(question):
    f = fold(question).replace("’", "'")
    for p in ACCOUNT:
        for m in re.finditer(p, f):
            name = m.group(1)
            if name not in NOT_ACCOUNTS and not sub.services(name) and not name.isdigit():
                at = re.search(rf"(?i)(?<!\w){re.escape(name)}(?!\w)", question)
                return at.group(0) if at else name
    return ""


PAIR = re.compile(r"\b(?:du|de|from) (?:le |the )?(?:port )?(\d{2,5}) (?:au|a|vers|to|sur|pour) (?:le |the )?(?:port )?(\d{2,5})(?!\d|\.\d)")
BACK = r"\b(?:remet\w*|remis|revenir|reviens|retour\w*|repass\w*|back|restore|reset)\b"


def move(question, service):
    """(the port it leaves, the port it goes to), None for what is not said. "du 2228 au 22" goes back to the usual one."""
    f = sub.without_versions(fold(question))
    if m := PAIR.search(f):
        a, b = int(m.group(1)), int(m.group(2))
        return (a, b) if a != b and 0 < a < 65536 and 0 < b < 65536 else (None, None)
    new = new_port(question, service)
    if new is None and re.search(BACK, f) and re.search(rf"\b(?:sur|vers|a|au|to|on|in|pour) (?:le |the )?(?:port )?(?:{service.usual}\b|(?:port )?(?:par defaut|habituel|normal|standard|default|usual))", f):
        new = service.usual
    rest = {int(x) for x in re.findall(r"(?<![\d.:/])(\d{2,5})(?![\d/]|\.\d)", f)} - {new}
    old = rest.pop() if len(rest) == 1 else service.usual if new != service.usual else None
    return old, new


TO = r"(?: (?:a|to|for|from|depuis|pour|par|by|de|l'adresse|l'ip|the|address|ip|le|reseau|network|les|adresses|aux?))*[ ,]*$"
SOURCE = r"\b(?:depuis|from|venant de|coming from|que|only|just|juste|uniquement|seulement|pour|for|par|by|et|and|(?:limit|restr|reserv|autoris|allow|accept|ouver|open)\w*)" + TO
MACHINE = r"(?:@|\b(?:sur|on|of|at|de|du|serveur|server|machine|host|hote|vps|pc|le|la|the|my|mon|ma)) ?$"
STRICT = r"\b(?:limit\w*|restr\w+|reserv\w+|whitelist\w*|allow ?list\w*|liste blanche|trusted|de confiance)\b|\b(?:uniquement|seulement|exclusivement|only|just|rien que) (?:depuis|from|pour|for|par|by|a|to)\b|\b(?:depuis|from) [^.?!,;]{1,40} (?:uniquement|seulement|only)\b"


def sources(question):
    """Who the new port is for: [] for anyone, the addresses and networks said; None when a limit is said and cannot be
    read here ("only from my address", "sauf 192.0.2.9"), or an address whose part in the request is not clear."""
    f = ask.SIX.sub(" ::1 ", fold(question))
    if "::1" in f or re.search(ask.EXCEPT, f) or re.search(ask.MY_OWN, f) or re.search(f"{ask.HERE}|{ask.LOCALLY}", f) or re.search(r"127\.0\.0\.1|\b(?:only|seulement|uniquement|exclusivement)\s*[?.!]*$", f):
        return None  # "localhost only" too: a port let in at the firewall would be open to everyone
    out = []
    for m in ask.ADDRESS.finditer(f):
        try:
            ipaddress.ip_network(m.group(1), strict=False)
        except ValueError:
            return None
        if re.search(SOURCE, f[:m.start()]):
            out.append(m.group(1))
        elif not re.search(MACHINE, f[:m.start()]):
            return None
    if re.search(ask.MY_LAN, f):
        out.append(wall.EXAMPLE_LAN)
    return None if re.search(STRICT, f) and not out else list(dict.fromkeys(out))


def new_port(question, service):
    """The port asked for: "sur le 2222", "vers 2222", "from 22 to 2222"; None when the user names none. The number of
    an operating system ("debian 12") is no port."""
    f = sub.without_versions(fold(question))
    towards = re.findall(r"\b(?:vers|pour|to|en|a|sur|par|on|into|be|=)\s+(?:le |the |port |le port |the port )?(\d{2,5})(?!\d|\.\d)", f)
    nums = [int(x) for x in towards or re.findall(r"(?<![\d.:/])(\d{2,5})(?!\d|\.\d)", f)]
    nums = [n for n in nums if 0 < n < 65536 and n != service.usual]
    return nums[-1] if nums else None


def steps(what, s, known, question, subject, fr):
    """[(words, commands or None)] and what is assumed."""
    system = subject.system if subject.system in ("debian", "ubuntu", "rhel") else "debian"
    unit, path = _by(system, known["unit"]), _by(system, known["file"])
    out, notes = [], []
    f = fold(question)
    who = account(question) or known.get("user") or "USER"
    filled = lambda cmds: [c.format(user=who) for c in cmds]
    here = f"-p {s.port} " if known.get("remote") and s.port and s.port != s.usual and what != "port" else ""  # SSH answers there now
    port = s.port or s.usual
    old, target = move(question, s) if what == "port" else (None, port)
    if what == "port" and target is None:
        target = {22: 2222}.get(s.usual, (s.usual or 8000) + 1)
        notes.append(f"{target} est un exemple : prends le port libre que tu veux, au-dessus de 1024." if fr else f"{target} is an example: take any free port above 1024.")
    values = {"port": target, "address": "127.0.0.1", "file": path}
    if path.startswith("/"):
        out.append(("Garder une copie du réglage actuel :" if fr else "Keep a copy of the current settings:", [f"sudo cp {path} {path}.bak"]))
    if what == "port" and known.get("remote") and re.search(LEAVE_WALL, f):
        notes.append(f"Le pare-feu n'est pas touché, comme demandé : s'il ne laisse pas déjà entrer {target}, la nouvelle connexion n'aboutira pas. L'ancien port reste ouvert en attendant." if fr else
                     f"The firewall is left alone, as asked: if it does not let {target} in already, the new connection will not get through. The old port stays open meanwhile.")
    elif what == "port" and known.get("remote"):
        t, _ = ask.tool(f, system)  # the firewall the user named, else the usual one
        may = sources(question) or [""]
        p = wall.Policy([wall.Rule(True, target, "tcp", src) for src in may], tool=t)
        if wall.EXAMPLE_LAN in may and wall.EXAMPLE_LAN not in question:
            notes.append(f"`{wall.EXAMPLE_LAN}` est un exemple : mets l'adresse de ton réseau." if fr else f"`{wall.EXAMPLE_LAN}` is an example: put your own network's address.")
        out.append((f"Laisser d'abord entrer le nouveau port au pare-feu ({wall.SHOWN[t]}), avant de toucher au service :" if fr else f"Let the new port in at the firewall first ({wall.SHOWN[t]}), before touching the service:", wall.compile(p).split("\n")[:len(may) + (t == "firewalld")]))
        if system == "rhel" and target != s.usual:
            out.append(("Dire à SELinux que ce port est pour SSH :" if fr else "Tell SELinux this port is for SSH:", [f"sudo semanage port -a -t ssh_port_t -p tcp {target}"]))
    if what == "password" and "password_commands" in known:
        out = [((f"Définir le mot de passe de `{who}` :" if fr else f"Set `{who}`'s password:") if who != "USER" else ("Définir le mot de passe (`USER` : le compte à changer) :" if fr else "Set the password (`USER`: the account to change):"), filled(known["password_commands"]))]
        return out, notes, known, None
    if what == "password" and known.get("before_password"):
        out.append(((f"Créer le compte `{who}`, ou changer son mot de passe ; les autres comptes restent :" if fr else f"Create the account `{who}`, or change its password; the other accounts stay:"), filled(known["before_password"])))
        if known.get("package"):
            notes.append(f"`htpasswd` vient du paquet `{_by(system, known['package'])}`." if fr else f"`htpasswd` comes with the package `{_by(system, known['package'])}`.")
    if what == "noroot":
        alone = re.search(r"\b(?:que|seulement|uniquement|only|just)\b[^.?!]{0,20}\broot\b|\bpas d'autre compte\b|\bno other (?:account|user)\b", f)
        make = ["sudo adduser NAME", f"sudo usermod -aG {'wheel' if system == 'rhel' else 'sudo'} NAME"] + (["sudo install -d -m 700 -o NAME -g NAME /home/NAME/.ssh", "sudo install -m 600 -o NAME -g NAME /root/.ssh/authorized_keys /home/NAME/.ssh/authorized_keys"] if alone else [])
        if alone:
            out.append(("**Crée d'abord un autre compte administrateur**, avec les clés publiques qui entrent aujourd'hui (jamais les clés privées de root) : sans lui, tu ne pourras plus entrer." if fr else "**First create another administrator account**, with the public keys that get in today (never root's private keys): without it you could not get back in.", make))
        out.append(("Vérifier qu'un autre compte que root entre et passe administrateur, sinon tu te fermes la porte :" if fr else "Check that an account other than root gets in and can become administrator, or you lock yourself out:", [f"ssh {here}-t NAME@SERVER sudo -v"]))
    if what == "keyonly":
        out.append(("Vérifier d'abord que la connexion par clé marche, sinon tu te fermes la porte :" if fr else "First check that logging in with a key works, or you lock yourself out:", [f"ssh {here}-o PreferredAuthentications=publickey USER@SERVER"]))
    where = f"`{path}`" + (f", {'dans' if fr else 'in'} `{known['section']}`" if known.get("section") else "")
    lines = [x.format(**values) for x in _by(system, known[what])]
    both = what == "port" and known.get("remote") and target != old  # SSH answers on the two ports until the new one is known to work
    if both and old:
        lines = [x.format(**{**values, "port": old}) for x in _by(system, known[what])] + lines
        out.append((f"Mettre les deux ports dans {where}, l'ancien et le nouveau, pour ne jamais te fermer la porte :" if fr else f"Put both ports in {where}, the old one and the new one, so that you are never locked out:", lines))
    else:
        out.append((f"Mettre dans {where} :" if fr else f"Put in {where}:", lines))
        if both:
            notes.append("Laisse la ligne `Port` qui s'y trouve déjà tant que la nouvelle connexion n'a pas marché." if fr else "Leave the `Port` line that is already there until the new connection has worked.")
    if known.get("test"):
        out.append(("Tester le fichier (rien ne s'affiche quand il est bon) :" if fr else "Test the file (nothing is printed when it is right):", [known["test"]]) if s.id in ("ssh", "openssh") else ("Tester le fichier :" if fr else "Test the file:", [known["test"]]))
    go = [f"sudo systemctl {known['restart']} {unit}"]
    if s.id in ("ssh", "openssh") and what == "port" and system == "ubuntu":
        go = ["sudo systemctl daemon-reload", "sudo systemctl restart ssh.socket ssh.service"]
        notes.append("Sur Ubuntu 24.04 et après, c'est `ssh.socket` qui tient le port : il relit `sshd_config` au `daemon-reload`. Avant la 22.10, `ssh.socket` ne sert pas : redémarre seulement `ssh`." if fr else
                     "On Ubuntu 24.04 and later, `ssh.socket` holds the port: it reads `sshd_config` again at `daemon-reload`. Before 22.10 `ssh.socket` is not used: restart `ssh` only.")
    out.append(("Appliquer :" if fr else "Apply:", go))
    if what == "password" and known.get("after_password"):
        out.append(("Choisir le mot de passe :" if fr else "Choose the password:", [known["after_password"]]))
    if known.get("effective") and what in ("port", "keyonly", "noroot"):
        out.append(("Lire ce que le service applique vraiment (un fichier de `sshd_config.d` peut l'emporter) :" if fr else "Read what the service really applies (a file in `sshd_config.d` can win):", [known["effective"]]))
    if what in ("port", "bind"):
        out.append(("Vérifier l'adresse et le port en écoute :" if fr else "Check the address and port it listens on:", [f"sudo ss -ltnp | grep :{target}"]))
    if known.get("remote"):
        out.append(("Sans fermer ta session actuelle, en ouvrir une autre :" if fr else "Without closing your current session, open another one:", [known["try"].format(port=target)]))
    elif what == "password" and known.get("try"):
        out.append((f"Vérifier que l'accès sans mot de passe est refusé (réponse attendue : `{known['expect']}`) :" if fr else f"Check that access without a password is refused (expected answer: `{known['expect']}`):", [known["try"]]))
    if what == "port" and known.get("remote"):
        notes.append(f"Quand la nouvelle connexion marche, et seulement là, retire l'ancien port{f' ({old})' if old else ''} : sa ligne dans le fichier, le même redémarrage, puis sa règle au pare-feu." if fr else f"Once the new connection works, and only then, take the old port{f' ({old})' if old else ''} away: its line in the file, the same restart, then its rule at the firewall.")
        if target != s.usual:
            notes.append("Changer de port réduit le bruit des robots, pas le risque : la vraie protection est la connexion par clé." if fr else "Another port cuts the bots' noise, not the risk: what protects is logging in with a key.")
    return out, notes, known, target
