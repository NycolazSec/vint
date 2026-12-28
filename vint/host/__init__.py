"""The user's own machine and services: what they can do, see, or leave open.

answer(question, history, lang) reads five kinds of message and returns a Solution (vint/solve/base.py), or None and
the usual pipeline goes on:

    firewall rules     "bloquer tout sauf ssh et https": compiled, read back and simulated (wall.py)      calculated
    a setting          "changer le port de ssh", "mettre un mot de passe à redis" (conf.py)              guided
    a look             "quel programme écoute sur le port 3000 ?" (look.py)                              guided
    what Vint cannot   "quelle version tourne sur mon serveur ?", "combien d'attaques demain ?"
    know               (knowable.py): said first, then how to see it                                     unseen
    a verdict          "VNC ouvert sur Internet, c'est grave ?" (verdict.py)                             judged

The service of a short follow-up ("c'est risqué ?", "comment je le protège ?") is the one the user spoke of before
(subject.py). No model, no network, nothing run: the commands are for the user to read and launch."""
import re

from vint.family import fold
from vint.host import ask, blocked, conf, docker, forward, knowable, listening, look, manage, names, overlap, sockets, spans, subject, tunnel, unread, verdict, wall, wan
from vint.solve.base import Solution, Statement
from vint.without import error_of

MAX = 600
SYSTEM_TITLE = {"linux": "Linux", "macos": "macOS", "windows": "Windows", "any": ("Depuis une autre machine", "From another machine"), "outside": ("Depuis une autre machine", "From another machine")}
PROTECT = r"\b(?:proteg\w*|securis\w*|durcir|blinder|protect\w*|secure|harden\w*|lock (?:it )?down)\b"
HOW = r"\b(?:comment|how|que faire|quoi faire|what (?:do|should|can) i|aide|help|je (?:veux|voudrais|dois)|i (?:want|need)|conseils?|tips)\b"
TELLS = r"^\s*(?:(?:salut|bonjour|hello|hi|hey|coucou|bon|alors|ok|donc|so)[ ,!.]+)*(?:j'ai|on a|nous avons|chez moi j'ai|j'heberge|je fais tourner|j'utilise|je gere|mon (?:serveur|vps|nas|pc|raspberry)[^.?!]{0,30}\b(?:a|fait tourner|heberge|utilise)|i have|i(?:'ve| have) got|we have|i run|i(?:'m| am) running|i host|i use|my (?:server|vps|nas|pc)[^.?!]{0,30}\b(?:has|runs?|hosts?))\b"
TROUBLE = r"\b(?:marche|fonctionne|plante|erreur|panne|lent|lente|impossible|bloque|probleme|souci|bug|refuse|coupe|perdu|n'arrive|peux pas|works?|working|error|slow|fails?|broken|down|can'?t|cannot|won'?t|issue|problem|refused|timeout|drops?|lost)\b"
SETTINGS_GIVEN = r"\b\d{1,3}(?:\.\d{1,3}){3}\b[^?]*\b(?:passerelle|gateway|masque|mask)\b|\b(?:passerelle|gateway|masque|mask)\b[^?]*\b\d{1,3}(?:\.\d{1,3}){3}\b"
ANYTHING_ASKED = r"\?|\b(?:comment|pourquoi|quel\w*|combien|est-ce|c'est quoi|how|why|what|which|can|should|is it|explique|explain|donne|montre|give|show|calcul\w*|dessine|draw|scan\w*|liste|list|veux|voudrais|want|need|dois|must|help|aide)\b"


def read(question, history=(), lang="fr"):
    """answer() on the user's own words (what they paste is set aside), with what the answer rests on. Never raises."""
    from vint import informal, provenance
    history = list(history or [])
    parts = provenance.split(question, history)
    if not parts.declared.strip():
        return None
    try:
        r = answer(parts.declared, history, lang)
        if r is None:
            again, changed = informal.normalize(parts.declared)  # "cmt ouvrir le port 443 stp"
            r = answer(again, history, lang) if changed else None
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, AssertionError):
        return None
    if r is not None:
        r.knowledge, r.ignored = "", []
        r.provenance = provenance.ledger(r, parts, ["the service named earlier in the conversation"] if r.data.get("inherited") else None)
    return r


def pasted(question, lang="fr"):
    """A line of ss or netstat (sockets.py), or of a firewall's log (blocked.py), with a question on it, or None. Never raises."""
    if len(question) > 900:
        return None
    try:
        got = sockets.lines(question, fold(question), lang == "fr") or blocked.lines(question, fold(question), lang == "fr")
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None
    if got is None:
        return None
    r = _solution("guided", got, method="pasted line")
    r.lang, r.reader, r.kind, r.knowledge, r.ignored, r.data = lang, "host", "host", "", [], {"used": []}
    return r


ONE_PORT = re.compile(r"\bport \d{2,5} (?:is |est )?(?:open|ouvert)\b")


def comes_first(question):
    """Whether a reader of this package has to see the question before the calculations and the troubleshooting do: the
    ranges of two networks, a port mapping and a listening address are written like the settings of one machine."""
    f = fold(question.strip())
    if not f or len(f) > 260 or "\n" in f or re.search(SETTINGS_GIVEN, f):
        return False
    if ONE_PORT.search(f) and len(re.findall(r"\d{2,}", f)) == 1:
        return verdict.asks(question, subject.read(question, inherit=False))  # "jellyfin port 8096 open to the internet, is that ok?" is no scan of one line
    return overlap.read(f) is not None or overlap.two(f, True) is not None or listening.read(f) is not None or tunnel.lines(f, True) is not None or (docker.read(f) or ("",))[0] in ("sides", "expose", "inside", "outside", "address", "udp")


def answer(question, history=(), lang="fr"):
    q = question.strip()
    if not q or len(q) > MAX or q.count("\n") > 3:
        return None  # a pasted output, a long case: other readers
    fr, f = lang == "fr", fold(q)
    if re.search(SETTINGS_GIVEN, f):
        return None  # an address with its gateway or its mask: a configuration to check (vint/diag)
    alone = subject.read(q, history, inherit=False)
    subj = subject.read(q, history) if len(f.split()) <= 14 else alone
    for reader in (_nobody, _proved, _ports_of, _forward, _look, _spans, _rules, _setting, _unknowable, _verdict, _protect, _told):
        r = reader(q, f, subj, history, fr)
        if r is not None and reader is _rules and r.status == "clarify" and verdict.asks(q, subj) and verdict.turned(f) == "bad":
            continue  # "ouvrir le port 32400 de plex, c'est risqué ?": an opinion is asked, not a rule
        if r is not None:
            r.lang, r.reader, r.kind = lang, "host", "host"
            r.data = {"services": [s.id for s in subj.services], "place": subj.place, "inherited": subj.earlier, **r.data, "used": []}
            if r.method in ("look", "verdict") and not r.data.get("firm") or r.method == "firewall request" and not re.search(ask.WALL, f) and not ask.tool(f)[1]:
                r.data["unread"] = unread.unread(q)  # what an open model has to read for itself (vint/neural/route.py)
            return r
    return None


def _code(lines, lang="bash"):
    return f"```{lang}\n" + "\n".join(lines) + "\n```"


def _solution(status, statements, **kw):
    s = Solution("host", [Statement(*x) if isinstance(x, tuple) else x for x in statements if x], **kw)
    s.status = status
    return s


# ------------------------------------------------------------------ the ports of a service
WHICH_PORTS = (r"\b(?:what|which|whats|quels?|quelles?)\b[^.?!]{0,12}\bports?\b[^?!]{0,60}\b(?:forward\w*|open\w*|need\w*|require\w*|ouvr\w*|redirig\w*|faut|besoin)\b"
               r"|\b(?:forward\w*|open\w*|ouvr\w*|redirig\w*)\b[^.?!]{0,30}\b(?:what|which|quels?)\b[^.?!]{0,10}\bports?\b|\bports?\b[^.?!]{0,20}\b(?:to forward|to open|a ouvrir|a rediriger)\b"
               r"|\b(?:what|which|quels?)\b ports? (?:for|pour|does|do|is|are|utilise)\b[^?!]{0,50}\b(?:servers?|serveurs?|hosting|host|heberg\w+)\b"
               r"|\bwhat (?:do|should|must) i (?:need to |have to )?(?:open|forward)\b|\b(?:ouvrir|rediriger) quoi\b|\bqu'est-ce que je dois (?:ouvrir|rediriger)\b|\bque dois-je (?:ouvrir|rediriger)\b")


# a warning asked for, a client that calls out, a network of one's own, a mode whose ports the card does not hold
NOT_A_LIST = re.compile(r"\b(?:never|jamais|shouldn't|should not|ne (?:pas|dois|doit|faut)|avoid|eviter|clients?|outbound|outgoing|egress|sortie|sortants?|crossplay|cross-play|relay|passive|passif)\b"
                        r"|\b(?:lan|local|locale?ment|locally|localhost) (?:only|uniquement|seulement|network)\b|\breseau local\b|\ben local\b")


NO_OTHER = re.compile(r"\b(?:and )?(?:no other (?:service|port)s?|nothing else|nothing more)\b|\b(?:et )?(?:rien d'autre|aucun autre (?:service|port)|rien de plus)\b")


def _ports_of(q, f, subj, history, fr):
    """"Hosting a Valheim server, which ports do I forward?": the ports of its card, with their protocol, and where to open them."""
    s = subj.one
    if s is None or s.entry is None or s.said_port or subj.earlier or not re.search(WHICH_PORTS, f) or NOT_A_LIST.search(f) or s.id == "tailscale" or re.search(r"\b(?:mail server|e-?mail server|serveur (?:de )?(?:mails?|messagerie))\b", f) or len(subj.services) != 1 or ask.tool(f)[1] or re.search(r"\bclos\w*|\bferm\w*|\bblock\w*|\bbloqu\w*|\bdocker\b|\bcontainers?\b|\bconteneurs?\b", f):
        return None
    e, lang, k = s.entry, "fr" if fr else "en", "FR" if fr else "EN"
    ports = forward.USUAL.get(e["ID"]) or [(p, "tcp") for p in e["Ports"] or []] + [(p, "udp") for p in e["UDP"] or []]
    web = e["ID"] in ("http", "https")
    if s.own_proto:
        ports = [(s.port, s.proto)]  # "imaps" is on the card of pop3s, and is not pop3s
    spoken = set(re.findall(r"\b(tcp|udp)\b", f))
    if web:
        ports = [(443, "tcp")] if NO_OTHER.search(f) or re.search(r"\bhttps\b[^.?!]{0,20}\b(?:only|uniquement|seulement)\b|\b(?:only|uniquement|seulement|que) (?:the |le |du )?https\b", f) else [(80, "tcp"), (443, "tcp")]
    ports = [x for x in ports if not spoken or x[1] in spoken]
    if not ports or len(ports) > 8:
        return None
    limits = ask.ADDRESS.findall(f) + ask.SIX.findall(f)
    limited = limits or re.search(f"{ask.MY_LAN}|{ask.EXCEPT}|{ask.ME}|{ask.AT_HOME}", f) or re.search(ask.ONLY, NO_OTHER.sub(" ", f)) and not web
    name, listed = s.name(lang), ", ".join(f"{p}/{x}" for p, x in ports)
    away = e["Exposure"] == "private"
    opening = re.search(r"\b(?:forward|open|ouvr|redirig)\w*", f)  # "which port is the SSH server on?" does not ask to open it
    hint = (e.get("Hint") or {}).get(k) or ""
    out = [(f"**{name}** : **{listed}**." if fr else f"**{name}**: **{listed}**.", "RETRIEVED_FACT", e["ID"])]
    if away:
        out.append(((f"**Mais n'en redirige aucun depuis Internet** : {e['Why'][k]} " if fr else f"**But forward none of them from the internet**: {e['Why'][k]} ") + hint, "RETRIEVED_FACT", e["ID"]))
    elif not opening and e["Exposure"] != "public":
        out.append(((f"Sur ton réseau, c'est l'usage normal. Depuis Internet, seulement pour des adresses connues : {e['Why'][k]} " if fr else f"On your own network, that is its normal use. From the internet, only for known addresses: {e['Why'][k]} ") + hint, "RETRIEVED_FACT", e["ID"]))
    elif limited:  # who may come in was said too: a rule for everyone is not what is asked
        n = " et ".join(f"{p}/{x}" for p, x in ports[:3]) if fr else " and ".join(f"{p}/{x}" for p, x in ports[:3])
        at = limits[0] if limits else "192.168.1.0/24"
        out.append(((f"Tu précises aussi qui peut entrer : dis-le-moi comme une demande, et j'écris les règles. Par exemple : « autorise {n} seulement depuis {at} »." if fr else
                     f"You also say who may come in: put it as a request, and I will write the rules. For instance: \"allow {n} only from {at}\"."), "INFERRED"))
    else:
        rules = "\n".join(f"sudo ufw allow {p}/{x}" for p, x in ports)
        out.append(((f"1. Sur la box, redirige ces ports, avec ce protocole, vers l'adresse privée de la machine (réserve-la pour qu'elle ne change pas).\n2. Dans le pare-feu de la machine, par exemple avec ufw :\n" if fr else
                     f"1. On the router, forward these ports, with this protocol, to the machine's private address (reserve it so that it does not change).\n2. In the machine's own firewall, with ufw for instance:\n") + _code(rules.split("\n")), "INFERRED"))
        if web:
            out.append((("Le site passe par 443 ; 80 ne sert qu'à y envoyer les visiteurs, et à certaines demandes de certificat (HTTP-01)." if fr else "The site goes through 443; 80 only sends visitors there, and serves some certificate requests (HTTP-01)."), "INFERRED", ""))
        out.append(((f"Ce sont les ports par défaut : si tu les as changés dans les réglages, prends les tiens. {hint}" if fr else f"These are the default ports: if you changed them in the settings, use yours. {hint}").strip(), "RETRIEVED_FACT", e["ID"]))
    r = _solution("guided", out, method="ports of a service")
    r.data = {"ports": e["ID"]}
    return r


# ------------------------------------------------------------------ firewall rules
# where "everything but" adds to what is there: how to see it, how to remove it. A chain of its own (nftables) needs none
STILL_THERE = {"ufw": ("sudo ufw status numbered", ("sudo ufw delete NUMÉRO", "sudo ufw delete NUMBER")), "firewalld": ("sudo firewall-cmd --list-all", ("sudo firewall-cmd --permanent --remove-service=NOM", "sudo firewall-cmd --permanent --remove-service=NAME")),
               "iptables": ("sudo iptables -L INPUT -n --line-numbers", ("sudo iptables -D INPUT NUMÉRO", "sudo iptables -D INPUT NUMBER")), "windows": ("Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True", ("Disable-NetFirewallRule -DisplayName \"NOM\"", "Disable-NetFirewallRule -DisplayName \"NAME\""))}


def _forward(q, f, subj, history, fr):
    if subj.earlier or ask.tool(f)[1]:
        return None
    got = forward.lines(q, f, subj, fr)
    return _solution("guided", got, method="port forwarding") if got else None


def _spans(q, f, subj, history, fr):
    """A range of ports, or what goes out: "ufw allow 8000:8100/tcp", "bloque le port 25 en sortie"."""
    got = spans.lines(q, fr, subj.system)
    if got is None:
        return None
    status, said, cmds = got
    r = _solution(status, said, value="\n".join(cmds), method="firewall request" if status else "firewall compiler", checked="" if status else "the whole sentence fits")
    if status:
        r.missing = ["protocol"]
    return r


def _rules(q, f, subj, history, fr):
    p = ask.read(q, subj, "fr" if fr else "en")
    if p is None:
        return None
    if isinstance(p, ask.Unclear):
        w = conf.wants(q, subj)
        if w and w[0] == "port" and conf.PAIR.search(f):
            return None  # "passer SSH du 22 au 2244, réservé à 192.0.2.5": a move, whose rule is one of the steps
        if error_of(q, "fr" if fr else "en"):
            return None  # "connection refused, is that the firewall?": a message to read, not a rule to write
        return _not_sure(p, fr)
    if history:  # "i use ssh on port 2222", said earlier: each service on the port the user gave it
        moved = {s.usual: s.port for s in subject.read(q, history).services if s.told}
        for r in p.rules:
            r.port = moved.get(r.port, r.port) if r.name and not r.name.startswith("port ") else r.port
        at = next((s.port for s in subject.read("ssh", history).services if s.told), 0)
        for r in p.rules:
            if r.port and r.port == at:
                r.name, p.ssh = "SSH", at  # "tout sauf 2222", once SSH is known to be there
        p.ssh = moved.get(p.ssh, p.ssh)
        p.lockout = ask.locks_out(p, at)
        p.ssh = p.ssh or (at if p.lockout else 0)
    text = wall.compile(p)
    wrong, tried = wall.proved(p, text)
    if wrong:
        return None  # the commands would not do what is asked: never shown
    lines = text.split("\n")
    shell = "powershell" if p.tool == "windows" else "bash"
    out = []
    if p.lockout:
        at = p.ssh or 22
        if ask.shuts_ssh(p, at):
            out.append((_closes_ssh(at, fr), "INFERRED"))
        else:
            out.append(((f"**Attention avant de lancer quoi que ce soit : SSH ({at}) n'est pas dans ta liste.** Si tu administres cette machine à distance, ces règles te coupent l'accès. Ajoute SSH, ou garde un accès direct." if fr else
                         f"**Before you run anything: SSH ({at}) is not in your list.** If you manage this machine remotely, these rules cut you off. Add SSH, or keep direct access."), "INFERRED"))
    if (bare := _bare(p)) is not None:
        why = bare["Why"]["FR" if fr else "EN"]
        out.append(((f"**À savoir avant : tous ceux qui joignent cette machine atteindront {bare['NameFR'] or bare['Name']}.** {why} Pour le garder à ton réseau, demande-moi « seulement depuis mon réseau local »." if fr else
                     f"**Before you do: everyone who can reach this machine will reach {bare['Name']}.** {why} To keep it to your network, ask me for \"only from my local network\"."), "RETRIEVED_FACT", bare["ID"]))
    if re.search(LASTING, f) and p.tool in ("iptables", "nftables"):
        out.append(((f"**Pour que ça dure** : ces commandes seules s'effacent au redémarrage. Lance aussi celle qui les garde, donnée sous les règles." if fr else
                     f"**To make it last**: these commands alone are lost on reboot. Run the one that keeps them too, given under the rules."), "INFERRED"))
    does = _does(p, fr)
    out.append((does + (f" ({wall.SHOWN[p.tool]}{'' if p.said_tool else ', le plus courant sur Debian et Ubuntu' if fr and p.tool == 'ufw' else ', the most common on Debian and Ubuntu' if p.tool == 'ufw' else ''}) :" if fr else f" ({wall.SHOWN[p.tool]}{'' if p.said_tool else ', the most common on Debian and Ubuntu' if p.tool == 'ufw' else ''}):"), "USER_INPUT"))
    out.append((_code(lines, shell), "CALCULATED", "vint/host/wall.py"))
    notes = []
    if ask.PURPOSE.search(f) and any(r.allow and not r.source for r in p.rules):  # people who come from elsewhere
        notes.append("Si cette machine est chez toi, la box doit aussi rediriger ce port vers elle : la règle ci-dessus n'ouvre que la machine." if fr else "If this machine is at home, the router also has to forward this port to it: the rule above only opens the machine.")
    if p.assumed_lan:
        notes.append(f"`{wall.EXAMPLE_LAN}` est un exemple : mets l'adresse de ton réseau." if fr else f"`{wall.EXAMPLE_LAN}` is an example: put your own network's address.")
    if p.untouched:
        names = ", ".join(f"{s.name('fr' if fr else 'en')} ({s.port})" for s in p.untouched)
        notes.append(f"{names} : pas touché. S'il est déjà ouvert, il le reste ; demande-moi de le fermer si c'est ce que tu veux." if fr else f"{names}: left alone. If it is open already, it stays open; ask me to close it if that is what you want.")
    limited = any(r.allow and r.source for r in p.rules)
    if p.refuse_rest and p.ssh and not p.lockout:
        notes.append(f"SSH est supposé écouter sur le port {p.ssh} : s'il est ailleurs, change ce numéro avant de lancer, sinon tu te fermes la porte." if fr else f"SSH is taken to listen on port {p.ssh}: if it is elsewhere, change that number before you run this, or you lock yourself out.")
    if p.refuse_rest and p.tool in STILL_THERE:
        look, drop = STILL_THERE[p.tool]
        notes.append(f"Ce que la machine autorise déjà reste autorisé : regarde avec `{look}`, et retire ce que tu ne veux plus avec `{drop[0]}`." if fr else f"What the machine already allows stays allowed: look with `{look}`, and remove what you no longer want with `{drop[1]}`.")
    if p.tool == "ufw" and not p.refuse_rest and any(not r.allow and not r.source for r in p.rules):
        notes.append("ufw refuse d'office ce qu'aucune règle n'autorise : la dernière commande doit afficher `Default: deny (incoming)`. Sinon, commence par `sudo ufw default deny incoming`, SSH autorisé d'abord." if fr else
                     "ufw refuses by default what no rule allows: the last command has to print `Default: deny (incoming)`. If not, start with `sudo ufw default deny incoming`, with SSH allowed first.")
    if p.tool == "firewalld":
        notes.append("Ces commandes touchent la zone par défaut (`sudo firewall-cmd --get-default-zone`) : ajoute `--zone=NOM` si ton interface est dans une autre." if fr else "These commands change the default zone (`sudo firewall-cmd --get-default-zone`): add `--zone=NAME` if your interface is in another one.")
    if p.tool == "nftables" and not p.refuse_rest and all(r.allow for r in p.rules):
        notes.append("Si la table `inet filter` n'existe pas, rien ne refuse ce port ici. Et un `drop` dans une autre table l'emporte : `sudo nft -a list ruleset` montre où." if fr else "If the table `inet filter` does not exist, nothing refuses this port here. And a `drop` in another table wins: `sudo nft -a list ruleset` shows where.")
    if p.tool == "windows" and any(r.allow for r in p.rules):
        notes.append("Une règle de blocage l'emporte toujours, même la mienne : retire-la d'abord si tu as bloqué ce port (" + ", ".join(f'`Remove-NetFirewallRule -DisplayName "Vint block {x}"`' for x in sorted({r.port for r in p.rules if r.allow})[:3]) + ")." if fr else
                     "A blocking rule always wins, mine included: remove it first if you blocked this port (" + ", ".join(f'`Remove-NetFirewallRule -DisplayName "Vint block {x}"`' for x in sorted({r.port for r in p.rules if r.allow})[:3]) + ").")
    if limited and any(r.port == 22 for r in p.rules):
        notes.append("Vérifie que tu te connectes bien depuis cette adresse avant de lancer : sinon tu te fermes la porte." if fr else "Check that you do connect from that address before you run this, or you lock yourself out.")
    shut = limited or any(not r.allow and not r.source for r in p.rules)  # a port not for everyone; "all but one address" leaves it open
    if p.tool == "ufw" and not p.refuse_rest:
        notes.append("Si la dernière commande montre encore une ligne `ALLOW … Anywhere` pour ce port, ou plus large (une plage de ports, un réseau), elle laisse entrer : retire-la avec `sudo ufw status numbered` puis `sudo ufw delete NUMÉRO`." if fr and shut else
                     "If the last command still shows an `ALLOW … Anywhere` line for this port, or a wider one (a range of ports, a network), that line lets in: remove it with `sudo ufw status numbered`, then `sudo ufw delete NUMBER`." if shut else "")
    if p.tool in ("firewalld", "windows") and not p.refuse_rest and shut:
        look, drop = STILL_THERE[p.tool]
        notes.append(f"Une règle plus large déjà en place (une plage de ports, un réseau, un programme) laisse encore entrer : regarde avec `{look}`, et retire-la si elle couvre ce port." if fr else
                     f"A wider rule already there (a range of ports, a network, a program) still lets in: look with `{look}`, and remove it if it covers this port.")
    if p.tool == "nftables" and shut and any(r.allow for r in p.rules):
        notes.append("Si une autre table refuse d'office (`policy drop`), l'ouverture doit y être ajoutée aussi : `sudo nft list ruleset` la montre." if fr else "If another table refuses by default (`policy drop`), the opening has to be added there too: `sudo nft list ruleset` shows it.")
    if re.search(r"\binternet\b|\bexterieur\b|\boutside\b", f) and any(not r.allow and not r.source for r in p.rules) and not limited and not p.refuse_rest:
        notes.append("Ce port est refusé à tous, ton réseau local compris. Pour le garder chez toi : « seulement depuis mon réseau local »." if fr else "This port is refused to everyone, your local network included. To keep it at home: \"only from my local network\".")
    if p.tool == "iptables":
        notes.append(("En IPv6, ce port reste comme avant : `iptables` ne couvre que l'IPv4, refais-le avec `ip6tables`. Il" if shut else "`iptables` ne couvre que l'IPv4 (refais-le avec `ip6tables`) et") + " oublie tout au redémarrage : garde les règles avec `iptables-persistent`." if fr else ("Over IPv6, this port stays as it was: `iptables` covers IPv4 only, so do the same with `ip6tables`. It" if shut else "`iptables` covers IPv4 only (do the same with `ip6tables`) and") + " forgets everything on reboot: keep the rules with `iptables-persistent`.")
    if any(r.port == 1723 for r in p.rules):
        notes.append("PPTP passe aussi par le protocole GRE (47), qui n'a pas de port : ces règles n'y touchent pas." if fr else "PPTP also goes through the GRE protocol (47), which has no port: these rules do not touch it.")
    if p.tool == "nftables":
        notes.append("Ces règles tiennent jusqu'au redémarrage : pour les garder, `sudo nft list ruleset` dans `/etc/nftables.conf`." if fr else "These rules last until the next reboot: to keep them, put `sudo nft list ruleset` in `/etc/nftables.conf`.")
    if re.search(r"\bdocker\b|\bconteneurs?\b|\bcontainers?\b", f) and p.tool in ("ufw", "iptables", "firewalld", "nftables"):
        notes.append("Un port publié par Docker ne passe pas par ces règles : publie-le sur la machine seulement, `-p 127.0.0.1:PORT:PORT`." if fr else "A port published by Docker does not go through these rules: publish it on the machine only, `-p 127.0.0.1:PORT:PORT`.")
    notes = [n for n in notes if n]
    if notes:
        out.append(("\n".join(f"- {n}" for n in notes), "INFERRED"))
    if tried > 1:
        out.append((f"Simulé avant de te le donner : {tried} connexions essayées sur ces règles, toutes comme demandé. Tes règles déjà en place, je ne les vois pas." if fr else f"Simulated before giving it to you: {tried} connections tried on these rules, all as asked. The rules you already have are not in it.", "SIMULATION", "vint/host/wall.py"))
    r = _solution("", out, value=text, method="firewall compiler", checked="rules read back and simulated")
    r.data = {"tool": p.tool, "rules": len(p.rules), "refuse_rest": p.refuse_rest, "tried": tried, "careful": p.lockout}
    return r


LASTING = r"\b(?:permanently|for good|definitivement|permanente?s?)\b"


def _bare(p):
    """The card of a service that should not face everyone, when these rules open it to all; None otherwise."""
    from vint.host.subject import dictionary
    named = {r.name for r in p.rules if r.allow and not r.source}
    return next((e for e in dictionary().values() if e["Exposure"] == "private" and (e["Name"] in named or e["NameFR"] in named)), None)


def _closes_ssh(at, fr):
    return (f"**Attention avant de lancer : tu fermes SSH ({at}).** Si tu administres cette machine à distance, tu perds l'accès. Garde un accès direct, ou demande-moi « seulement depuis » ton adresse." if fr else
            f"**Before you run this: it closes SSH ({at}).** If you manage this machine remotely, you lose your way in. Keep direct access, or ask me for \"only from\" your address.")


def _not_sure(u, fr):
    """A firewall request of which one word was not understood: it is named, and no command is given."""
    if u.address:
        out = [(("**Quelle est cette adresse ?** Je ne la vois pas d'ici. Pour la lire : `dig +short myip.opendns.com @resolver1.opendns.com` (l'adresse vue d'Internet), ou `ip -brief address` (sur ton réseau)." if fr else
                "**What is that address?** I cannot see it from here. To read it: `dig +short myip.opendns.com @resolver1.opendns.com` (as the internet sees it), or `ip -brief address` (on your network)."), "UNKNOWN"),
               (("Redonne-moi la phrase avec l'adresse, et j'écris les règles." if fr else "Say it again with the address, and I will write the rules."), "INFERRED")]
    elif u.no_port:
        n = ", ".join(u.no_port)
        out = [((f"**Le port {n} n'existe pas** : un port va de 1 à 65535 (16 bits), et le 0 est réservé." if fr else f"**There is no port {n}**: a port goes from 1 to 65535 (16 bits), and 0 is reserved."), "CALCULATED"),
               (("Je n'écris pas la règle à moitié : redis-moi la phrase avec le bon numéro." if fr else "I will not write half of the rule: say it again with the right number."), "INFERRED")]
    elif u.local:
        out = _locally(u, fr)
    elif u.several:
        some = re.findall(r"\d+/\w+", u.several)[:2]
        out = [((f"**Plusieurs ports sous un seul nom : {u.several}.** Une règle écrite pour un seul ne suffirait pas, ou ouvrirait le mauvais." if fr else
                 f"**Several ports under one name: {u.several}.** A rule for one of them would not be enough, or would open the wrong one."), "RETRIEVED_FACT"),
               ((f"Redis-moi la même phrase avec les ports voulus à la place du nom, par exemple « {' et '.join(some)} »." if fr else f"Say the same sentence again with the ports you want in place of the name, for instance \"{' and '.join(some)}\"."), "INFERRED")]
    elif u.apart:
        names = " et ".join(f"« {x} »" for x in u.apart.split(", ")) if fr else " and ".join(f"“{x}”" for x in u.apart.split(", "))
        out = [((f"**Une machine à la fois : je lis {names}.** Mes commandes sont écrites pour une seule, et mettraient toutes les règles au même endroit." if fr else
                 f"**One machine at a time: I read {names}.** My commands are written for a single one, and would put every rule in the same place."), "UNKNOWN"),
               (("Fais une phrase pour chacune. Si c'est la même machine, nomme-la une seule fois." if fr else "Write one sentence for each. If it is the same machine, name it only once."), "INFERRED")]
    elif u.outside:
        names = (" et " if fr else " and ").join(dict.fromkeys(s.name("fr" if fr else "en") for s in u.outside))
        ports = " ".join(dict.fromkeys(str(s.port) for s in u.outside))
        out = [((f"**Refuser {names} de l'extérieur, c'est le garder pour ton réseau local : dis-moi lequel.** Un pare-feu ne connaît pas « l'extérieur », il connaît des adresses." if fr else
                 f"**Refusing {names} from outside means keeping it for your local network: tell me which one.** A firewall does not know \"outside\", it knows addresses."), "UNKNOWN"),
               ((f"- Pour le garder chez toi : « autorise {ports} seulement depuis 192.168.1.0/24 », avec ton réseau (`ip -brief address` le montre).\n- Pour le fermer à tous, ton réseau compris : « ferme {ports} »." if fr else
                 f"- To keep it at home: \"allow {ports} only from 192.168.1.0/24\", with your own network (`ip -brief address` shows it).\n- To close it to everyone, your network included: \"close {ports}\"."), "INFERRED")]
    else:
        words = ", ".join(f"« {w} »" if fr else f"“{w}”" for w in u.words[:4])
        out = [((f"**Je n'ai pas tout compris : {words}.** Une règle de pare-feu à moitié juste peut ouvrir trop, ou te couper l'accès : je préfère te demander." if fr else
                 f"**I did not understand all of it: {words}.** A firewall rule that is half right can open too much, or cut you off: I would rather ask."), "UNKNOWN"),
               (("Redis-le simplement : les ports à ouvrir, ceux à fermer, et l'adresse autorisée s'il y en a une. Par exemple : « autorise ssh seulement depuis 192.0.2.10, et ferme le port 3306 »." if fr else
                 "Say it plainly: the ports to open, those to close, and the address allowed in if there is one. For instance: \"allow ssh only from 192.0.2.10, and close port 3306\"."), "INFERRED")]
    r = _solution("guided" if u.here else "clarify", out, method="firewall request")
    r.missing = ["address"] if u.address else ["place"] if u.local or u.outside else ["port"] if u.several else ["machine"] if u.apart else list(u.words) + list(u.no_port)
    r.data = {"tool": u.tool, "not_understood": u.words, "careful": u.here and any(s.port == 22 or s.id in ("ssh", "openssh") for s in u.local)}
    return r


def _locally(u, fr):
    """"En local" is said of two things: from this machine, where a firewall has nothing to open, or from the network.
    Both are answered, neither opens the port to everyone."""
    lang = "fr" if fr else "en"
    names = " et ".join(dict.fromkeys(s.name(lang) for s in u.local)) if fr else " and ".join(dict.fromkeys(s.name(lang) for s in u.local))
    ssh = next((s.port for s in u.local if s.proto == "tcp" and (s.port == 22 or s.id in ("ssh", "openssh"))), 0)
    look = _code([f"sudo ss -tulnp | grep -E ':({'|'.join(str(x) for x in sorted({s.port for s in u.local}))}) '"])
    if u.here:
        shut = wall.compile(wall.Policy([wall.Rule(False, s.port, s.proto, "", s.name(lang)) for s in u.local], tool=u.tool))
        return ([(_closes_ssh(ssh, fr), "INFERRED")] if ssh else []) + [((f"**Rien à ouvrir pour {names}** : le pare-feu laisse passer ce qui reste sur la machine. Pour que personne d'autre n'y accède, le port reste fermé aux autres :" if fr else
                  f"**Nothing to open for {names}**: the firewall lets through what stays on the machine. So that nobody else reaches it, the port stays closed to the others:") + "\n" + _code(shut.split("\n"), "powershell" if u.tool == "windows" else "bash"), "CALCULATED", "vint/host/wall.py"),
                (("Et vérifie que le service n'écoute que sur `127.0.0.1` :" if fr else "And check that the service listens on `127.0.0.1` only:") + "\n" + look, "RETRIEVED_FACT", "vint/host/look.py")]
    p = wall.Policy([x for s in u.local for x in (wall.Rule(True, s.port, s.proto, wall.EXAMPLE_LAN, s.name(lang)), wall.Rule(False, s.port, s.proto, "", s.name(lang)))], tool=u.tool, assumed_lan=True)
    text = wall.compile(p)
    out = [((f"**« En local » veut dire deux choses, et la règle n'est pas la même pour {names} :**" if fr else f"**\"Locally\" means two things, and the rule for {names} is not the same:**"), "UNKNOWN"),
           (((f"1. **Depuis cette machine seulement** : rien à ouvrir, le pare-feu laisse passer ce qui reste sur la machine. Vérifie que le service n'écoute que sur `127.0.0.1` :" if fr else
              f"1. **From this machine only**: nothing to open, the firewall lets through what stays on the machine. Check that the service listens on `127.0.0.1` only:") + "\n" + look), "RETRIEVED_FACT", "vint/host/look.py")]
    if u.tool != "windows" and not wall.proved(p, text)[0]:
        out.append(((f"2. **Depuis ton réseau** (`{wall.EXAMPLE_LAN}` est un exemple, mets le tien) :" if fr else f"2. **From your network** (`{wall.EXAMPLE_LAN}` is an example, put your own):") + "\n" + _code(text.split("\n")), "CALCULATED", "vint/host/wall.py"))
    if ssh:
        out.append(((f"SSH ({ssh}) en fait partie : si tu administres cette machine depuis l'extérieur, ces règles te coupent l'accès." if fr else f"SSH ({ssh}) is one of them: if you manage this machine from outside, these rules cut you off."), "INFERRED"))
    out.append((("Dans les deux cas, rien n'est ouvert à Internet." if fr else "Either way, nothing is open to the internet."), "INFERRED"))
    return out


def _short(name):
    """"Serveur web (HTTPS)" -> "HTTPS": the acronym the name gives, when it gives one."""
    m = re.search(r"\(([A-Z][A-Z0-9+/-]{1,8})\)", name)
    return m.group(1) if m else name


def _does(p, fr):
    barred = [r for r in p.rules if not r.allow and r.source]
    others = lambda r: (" pour tous les autres" if fr else " for everyone else") if r.allow and not r.source and any(b.port == r.port for b in barred) else ""
    def names(rs):
        if any(not r.port for r in rs):
            return "tout" if fr else "everything"
        seen = list(dict.fromkeys(f"{_short(r.name)} ({r.port}/{r.proto})" if r.name and not r.name.startswith("port ") else f"{r.port}/{r.proto}" for r in rs))
        return ", ".join(seen)
    allow, deny = [r for r in p.rules if r.allow], [r for r in p.rules if not r.allow and not r.source]
    if len({(r.source, bool(r.allow)) for r in p.rules}) > 2 or barred or allow and deny and {r.port for r in allow} != {r.port for r in deny} and any(r.source for r in allow):
        said = []  # several things of several ports: one by one
        for key in dict.fromkeys((r.allow, r.source) for r in p.rules if r.allow or r.source or r.port not in {a.port for a in allow}):
            rs = [r for r in p.rules if (r.allow, r.source) == key and (r.allow or r.source or r.port not in {a.port for a in allow})]
            only = key[0] and key[1] and any(not d.allow and not d.source and d.port == rs[0].port for d in p.rules)
            said.append((("laisser entrer " if key[0] else "refuser ") + names(rs) + (f" depuis {key[1]}" if key[1] else others(rs[0])) + (" seulement" if only else "")) if fr else
                        (("let in " if key[0] else "refuse ") + names(rs) + (f" from {key[1]}" if key[1] else others(rs[0])) + (" only" if only else "")))
        text = " ; ".join(said) if fr else "; ".join(said)
        return f"**{text[0].upper()}{text[1:]}{(' ; refuser tout le reste' if fr else '; refuse everything else') if p.refuse_rest else ''}**"
    src = ", ".join(dict.fromkeys(r.source for r in allow if r.source))
    if p.refuse_rest:
        return (f"**Tout refuser sauf {names(allow)}**" if fr else f"**Refuse everything except {names(allow)}**") + ((f", depuis {src}" if fr else f", from {src}") if src else "")
    if src:
        only = bool(deny)
        return f"**Laisser entrer {names(allow)} depuis {src}{' seulement' if only else ''}**" if fr else f"**Let {names(allow)} in from {src}{' only' if only else ''}**"
    if allow and deny:
        return f"**Ouvrir {names(allow)}, fermer {names(deny)}**" if fr else f"**Open {names(allow)}, close {names(deny)}**"
    return (f"**Ouvrir {names(allow)}**" if fr else f"**Open {names(allow)}**") if allow else (f"**Fermer {names(deny)}**" if fr else f"**Close {names(deny)}**")


# ------------------------------------------------------------------ a setting
TITLES = {"port": ("Changer le port de {n}", "Change {n}'s port"), "bind": ("Garder {n} pour la machine seulement", "Keep {n} to the machine only"), "password": ("Mettre un mot de passe à {n}", "Set a password on {n}"),
          "keyonly": ("N'accepter que les clés sur {n}", "Accept keys only on {n}"), "noroot": ("Interdire la connexion root sur {n}", "Forbid root logins on {n}")}


def _setting(q, f, subj, history, fr):
    w = conf.wants(q, subj)
    if w is None:
        return None
    what, s, known = w
    steps, notes, known, target = conf.steps(what, s, known, q, subj, fr)
    n = s.name("fr" if fr else "en")
    title = TITLES[what][0 if fr else 1].format(n=n) + (f" ({target})" if what == "port" else "")
    out = [(f"**{title}**" + (" (Debian ou Ubuntu)" if fr and not subj.system else " (Debian or Ubuntu)" if not subj.system else "") + (" :" if fr else ":"), "USER_INPUT")]
    for i, (words, cmds) in enumerate(steps, 1):
        config = any(not c.startswith(("sudo ", "ssh ", "redis-cli", "mongosh", "New-Net", "Get-Net")) for c in cmds)
        out.append((f"{i}. {words}\n" + _code(cmds, "text" if config else "bash"), "RETRIEVED_FACT", known["source"]))
    if notes:
        out.append(("\n".join(f"- {x}" for x in notes), "INFERRED"))
    if any("A_LONG_RANDOM_PASSWORD" in c for _, cs in steps for c in cs):
        out.append(("Un bon mot de passe s'obtient avec `openssl rand -base64 24`." if fr else "`openssl rand -base64 24` makes a good password.", "INFERRED"))
    out.append(((f"Source : " if fr else "Source: ") + known["source"], "RETRIEVED_FACT", known["source"]))
    r = _solution("guided", out, method="settings table")
    r.data = {"setting": what, "target": target}
    return r


# ------------------------------------------------------------------ a look, and what cannot be known
def _show(v, subj, fr):
    k = 0 if fr else 1
    out = [(f"**{v.lead[k]}** :" if fr and v.by else f"**{v.lead[k]}**:" if v.by else f"**{v.lead[k]}**.", "INFERRED")]
    system = {"debian": "linux", "ubuntu": "linux", "rhel": "linux"}.get(subj.system, subj.system)
    kept = {s: c for s, c in v.by.items() if s in ("any", "outside") or not system or s == system} or v.by
    kept = sorted(kept.items(), key=lambda x: {"linux": 0, "macos": 1, "windows": 2}.get(x[0], 3))
    if len(kept) == 1:  # the user's system is known: a block to copy
        out.append((_code(kept[0][1], "powershell" if kept[0][0] == "windows" else "bash"), "RETRIEVED_FACT", "vint/host/look.py"))
    elif kept:
        title = lambda s: SYSTEM_TITLE[s] if isinstance(SYSTEM_TITLE[s], str) else SYSTEM_TITLE[s][k]
        out.append(("\n".join(f"- {title(s)}{' :' if fr else ':'} " + (" puis " if fr else " then ").join(f"`{c}`" for c in cmds) for s, cmds in kept), "RETRIEVED_FACT", "vint/host/look.py"))
    if v.read[k]:
        out.append((v.read[k], "INFERRED"))
    return out


def _proved(q, f, subj, history, fr):
    """What a manual says of a firewall already there, and what two facts of the message prove together: a port that Docker publishes and who asks for it, a router whose own
    address is not public, a machine that answers by its address and not by its name."""
    if (got := docker.lines(f, fr)) is not None:
        return _solution("guided", got, method="docker's documentation")
    if (got := manage.card_in_zone(f, fr) or manage.order(f, fr) or manage.in_zone(f, subj.services if not subj.earlier else [], fr)) is not None:
        return _solution("guided", got, method="firewall manual")
    if (got := manage.lines(f, bool(subj.services and not subj.earlier and any(s.said_port for s in subj.services)), fr)) is not None:
        return _solution("guided", got, method="firewall manual")
    if (got := listening.lines(f, fr)) is not None:
        return _solution("guided", got, method="listening address")
    if (got := tunnel.lines(f, fr)) is not None:
        return _solution("guided", got, method="wg's manual")
    if (got := overlap.lines(f, fr)) is not None:
        return _solution("guided", got, method="one range at both ends")
    if (got := names.lines(f, fr)) is not None:
        return _solution("guided", got, method="address against name")
    if (got := wan.lines(f, fr)) is not None:
        return _solution("guided", got, method="NAT loopback") if wan.hairpin(f) else _solution("", got, method="class of the address", checked="ranges of RFC 1918 and RFC 6598")
    return None


def _look(q, f, subj, history, fr):
    v = look.find(q, subj)
    if v is not None and (ask.tool(f)[1] or re.search(ask.WALL, f)) and ask.WISH.search(f):
        return None  # "with ufw, mysql is open, close it": a change is asked, not a look
    if v is None or v.key in ("rules", "devices", "connected", "ports", "path") and (re.search(r"\b(?:why|pourquoi)\b", f) or error_of(q, "fr" if fr else "en")) or v.key == "listener" and re.search(r"\bpermission denied\b|\bpublickey\b|\bpermission refusee\b", f):
        return None  # a reason, or a message that says what failed: neither is seen by listing rules or machines
    told = _already_told(f, v, subj, history, fr)
    if told is not None:
        return told
    k = knowable.kind(q)
    asked_how = re.search(r"\b(?:comment|how|commande|command)\b", f)
    lead = [(knowable.say(k or "state", fr), "UNKNOWN")] if k or not asked_how and v.key not in ("path", "resolve", "rules", "wifi_key", "flush") else []
    s = subj.one
    if v.key == "listener" and s is not None and s.entry is not None and s.port in (s.entry["Ports"] or []) + (s.entry["UDP"] or []):  # what it is on most machines, before how to see this one
        name, what = s.name("fr" if fr else "en"), s.entry["What"]["FR" if fr else "EN"]
        lead = [(f"**Le port {s.port} est d'habitude celui de {name}** : {what}" if fr else f"**Port {s.port} is usually {name}**: {what}", "RETRIEVED_FACT", s.entry["ID"])] + lead
    r = _solution("unseen" if lead else "guided", lead + _show(v, subj, fr), method="look")
    r.data = {"look": v.key, "unseen": k or ("state" if lead else "")}
    return r


DEVICES = r"\b(?:imprimante|tele(?!phone)\w*|camera|nas|box|raspberry|telephone|pc|ordinateur|portable|tablette|console|serveur|switch|routeur|printer|tv|phone|computer|laptop|tablet|server|router)\b"


def _given(fs, names, value, others):
    """The value a sentence gives to one of the things it names: "mon PC est en .5 et mon imprimante en .42" gives each
    its own. With several things or several values, only what stands right after the name, before the next one, or right
    before it, after the previous one, with nothing between that starts something else. "" when it is not sure."""
    ours = [(m.start(), m.end()) for n in names for m in re.finditer(rf"(?<!\w){re.escape(n)}(?!\w)", fs)]
    values = [(m.start(), m.end(), m.group(0)) for m in re.finditer(value, fs)]
    if not ours or not values:
        return ""
    a, b = max(ours, key=lambda x: x[1] - x[0])
    rest = [(x, y) for x, y in others(fs) if y <= a or x >= b]
    if not rest and len(values) == 1:
        return values[0][2]
    end, start = min([x for x, _ in rest if x >= b] + [len(fs)]), max([y for _, y in rest if y <= a] + [0])
    apart = r"[;,]|\b(?:et|and|mais|but|avec|with)\b"
    after = next((v for x, y, v in values if x >= b and y <= end and not re.search(apart, fs[b:x])), "")
    return after or next((v for x, y, v in reversed(values) if y <= a and x >= start and not re.search(apart, fs[y:a])), "")


def _already_told(f, v, subj, history, fr):
    """The value asked for, when the user gave it earlier: their own sentence, quoted."""
    if v.key not in ("version", "devices") or not history:
        return None
    from vint.provenance import user_turns
    if v.key == "version":
        if subj.one is None:
            return None
        names = [n for n in {fold(subj.one.name("fr")), fold(subj.one.name("en")), subj.one.id.split("-")[0]} if n]
        value = r"(?<![\d.])(?!\d{1,3}(?:\.\d{1,3}){3}(?![\d.]))\d+\.\d+(?:\.\d+)*\w*"  # a version, not an address
        others = subject.named
    else:
        m = re.search(DEVICES, f)
        if m is None:
            return None
        names, value = [m.group(0)], r"\d{1,3}(?:\.\d{1,3}){3}"
        others = lambda fs: [(x.start(), x.end()) for x in re.finditer(DEVICES, fs)]
    for told in reversed(user_turns(history)[-10:]):
        for s in re.split(r"(?<=[.!?])\s+|\n", told):
            if len(s) < 200 and "?" not in s and (given := _given(fold(s), names, value, others)):
                r = _solution("", [((f"**{given}** : tu me l'as dit plus haut, « {s.strip()} »." if fr else f"**{given}**: you told me earlier, “{s.strip()}”."), "USER_INPUT")], method="told earlier", checked="read as such in the conversation")
                r.data = {"told": True}
                return r
    return None


def _nobody(q, f, subj, history, fr):
    """What no command would show either, before the way to look takes the question for its own."""
    return _unknowable(q, f, subj, history, fr, ("ahead", "person"))


def _unknowable(q, f, subj, history, fr, kinds=("other", "secret", "state")):
    k = knowable.kind(q)
    if k not in kinds:
        return None
    out = [(knowable.say(k, fr), "UNKNOWN")]
    if k in ("ahead", "person"):
        for v in ([look._open_ports("ports ouverts sur ma machine", None, "", q)] if k == "ahead" else []) + [look._attempts("qui m'a attaque", None, "", q)]:
            out += _show(v, subj, fr)
    elif k == "other":
        h = look.host_in(q) or "SITE"
        out.append((("Pour trancher :" if fr else "To find out:") + "\n" + _code([f"curl -sSI -m 10 https://{h} | head -1"]), "RETRIEVED_FACT", "vint/host/look.py"))
        out.append(("Une ligne `HTTP/… 200` ou `30x` : le site répond, le souci est de ton côté. Une erreur ou rien : essaie depuis ton téléphone, hors Wi-Fi ; si c'est pareil, la panne est chez eux." if fr else
                    "A line `HTTP/… 200` or `30x`: the site answers, the trouble is on your side. An error or nothing: try from your phone, off Wi-Fi; if it is the same, the fault is theirs.", "INFERRED"))
    elif k == "state":
        out.append(("Dis-moi ce que tu vois (la sortie d'une commande, un scan tcpcat, un message d'erreur) et je le lis avec toi." if fr else "Tell me what you see (a command's output, a tcpcat scan, an error message) and I will read it with you.", "INFERRED"))
    r = _solution("unseen", out, method="knowable")
    r.data = {"unseen": k}
    return r


# ------------------------------------------------------------------ a verdict, a protection, something told
def _elsewhere(f, subj, history):
    """"Et derrière un VPN ?" after "c'est risqué ?": the same question asked of another place. The earlier question."""
    if not (subj.place or subj.guards) or not re.match(r"\s*(?:et|meme|and|what (?:if|about)|even|ou|or|avec|with|si|if)\b", f) or len(f.split()) > 9 or not history:
        return ""
    from vint.provenance import user_turns
    before = [t for t in user_turns(history)[-3:] if t.strip()]
    return next((t for t in reversed(before) if verdict.turned(fold(t)) and re.search(verdict.ASKED, fold(t))), "")


def _verdict(q, f, subj, history, fr):
    if not verdict.asks(q, subj):
        earlier = _elsewhere(f, subject.read(q, inherit=False), history)
        if not earlier or not subj.services:
            return None
        said = subject.read(q, inherit=False)
        subj.place, subj.guards = said.place or subj.place, said.guards
        q = earlier
    if not subj.place and not any(subj.places.values()) and verdict.OUTSIDE.search(fold(q)):
        subj.place, subj.places = "internet", {}
    got = verdict.lines(subj, q, "fr" if fr else "en")
    if got is None:
        s = subj.one
        if s is None or not s.said_port:
            return None
        got = [((f"**Je ne peux pas trancher sans savoir ce qui tourne derrière** : le port {s.port} n'appartient à aucun service que je connais." if fr else f"**I cannot decide without knowing what runs behind it**: port {s.port} belongs to no service I know."), "UNKNOWN", "")]
        v = look._listener(f"quel programme ecoute sur le port {s.port}", s, "", q)
        r = _solution("unseen", got + _show(v, subj, fr), method="verdict")
        r.data = {"look": "listener"}
        return r
    r = _solution("judged", got, method="verdict")
    r.data = {"verdict": True, "firm": verdict.firm(subj), "guards": sorted(subj.guards)}
    return r


def _protect(q, f, subj, history, fr):
    s = subj.one
    if s is None or s.entry is None or not re.search(PROTECT, f) or not re.search(HOW, f) or len(f.split()) > 16:
        return None
    e, k, lang = s.entry, 0 if fr else 1, "FR" if fr else "EN"
    name = s.name("fr" if fr else "en")
    hint = (e.get("Hint") or {}).get(lang) or ""
    out = [((f"**Protéger {name}** : {hint}" if fr else f"**Protect {name}**: {hint}") if hint else (f"**Protéger {name}**" if fr else f"**Protect {name}**"), "RETRIEVED_FACT", e["ID"]),
           ((("Pourquoi : " if fr else "Why: ") + e["Why"][lang]), "RETRIEVED_FACT", e["ID"])]
    if e["Exposure"] != "public" and s.port:
        t, _ = ask.tool("", subj.system)
        p = wall.Policy([wall.Rule(True, s.port, s.proto, wall.EXAMPLE_LAN, name), wall.Rule(False, s.port, s.proto, "", name)], tool=t, assumed_lan=True)
        text = wall.compile(p)
        if not wall.proved(p, text)[0]:
            out.append(((f"Et ne laisser entrer que ton réseau ({wall.SHOWN[t]} ; `{wall.EXAMPLE_LAN}` est un exemple) :" if fr else f"And let only your network in ({wall.SHOWN[t]}; `{wall.EXAMPLE_LAN}` is an example):") + "\n" + _code(text.split("\n"), "powershell" if t == "windows" else "bash"), "CALCULATED", "vint/host/wall.py"))
        out.append(((f"Puis vérifier depuis l'extérieur :" if fr else "Then check from outside:") + "\n" + _code([f"tcpcat SERVER -p {s.port}"]), "RETRIEVED_FACT", "vint/host/look.py"))
    r = _solution("guided", out, method="protect")
    r.data = {"protect": e["ID"]}
    return r


def _told(q, f, subj, history, fr):
    """Something told and nothing asked: "j'ai un serveur avec grafana sur le port 3000"."""
    s = subj.one
    if s is None or subj.earlier or s.entry is None or not re.search(TELLS, f) or re.search(ANYTHING_ASKED, f) or re.search(TROUBLE, f) or len(f.split()) > 25 or len(subj.services) > 6:
        return None
    lang = "fr" if fr else "en"
    known = [x for x in subj.services if x.entry is not None]
    items = "\n".join(f"- **{x.name(lang)}** ({x.port}/{x.proto}) : {x.entry['What']['FR']}" if fr else f"- **{x.name(lang)}** ({x.port}/{x.proto}): {x.entry['What']['EN']}" for x in known)
    out = [("C'est noté pour cette conversation :" if fr else "Noted for this conversation:", "USER_INPUT"), (items, "RETRIEVED_FACT", known[0].id),
           ("Tu veux savoir si c'est risqué, comment le protéger, ou comment vérifier ce qui est visible d'Internet ?" if fr else "Do you want to know whether it is risky, how to protect it, or how to check what the internet sees?", "INFERRED")]
    r = _solution("guided", out, method="told")
    r.data = {"told": True}
    return r
