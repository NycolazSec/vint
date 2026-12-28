"""Whether a service may stay reachable: the first word of the answer is worked out, never written by the model.

Vint's own model used to open with "Yes" on "MySQL open to everyone with a strong password, is it fine?", because
its sentence went on with "a high risk": right about the risk, and the opposite of what was asked. Here the verdict
comes from the dictionary's card (what exposure the service bears, how bad it is) and from where the user says it is
reachable; yes or no then follows from the way the question is turned ("is it bad?" and "is it fine?" want opposite
words for the same verdict)."""
import re

from vint.family import fold

FINE = (r"\b(?:ca|c'|cela|ce) ?(?:passe|suffit|va(?! (?:se |s'|le |la |les |en |tout |me |lui )?\w+(?:er|ir|re|oir)\b)|le fait)\b|\bc'est (?:ok|bon|sur(?! (?:quel|le|la|un|une|mon|ma|mes|les|ton|son|internet|port|ce|cette|\d))|safe|acceptable|normal|suffisant|securise|bien)\b|\best[- ]ce (?:que c'est )?(?:ok|sur(?! (?:quel|le|la|un|une|mon|ma|mes|les|ton|son|internet|port|ce|cette|\d))|normal|acceptable|raisonnable|suffisant|securise|safe|bien)\b|\b(?:puis-je|je peux|on peut|peut-on|j'ai le droit de)\b"
        r"|\bsans (?:danger|risque|probleme|crainte)\b|\bpas (?:grave|dangereux|risque|de danger|de risque)\b|\bis (?:it|this|that) (?:\w+ )?(?:safe|ok|okay|fine|secure|alright|all right|normal|enough|acceptable|reasonable|good)\b|\b(?:can|should|do) i (?:safely |need to |have to )?(?:leave|expose|open|keep|put|run|just|forward|port forward)\b"
        r"|\b(?:dois-je|faut-il|je dois|il faut) (?:exposer|ouvrir|laisser|rediriger)\b"
        r"|\b(?:safe|ok|okay|fine|alright) (?:to|if|like that)\b|\benough\b|\bsuffi\w+\b|\bnot (?:dangerous|bad|a problem|risky)\b|\b(?:ok|normal|safe) ?\?|\b(?:laisser|exposer|garder) [^.?!]{0,40}\bok\b")
BAD = (r"\bgraves?\b|\bdangere\w+|\brisque\w*\b|\binquiet\w*|\b(?:un|le|pose|poser|aucun|de) (?:probleme|souci)\b|\bfaut-il (?:le |la |l'|les )?(?:fermer|bloquer|couper|cacher|proteger)\b|\b(?:dois-je|je dois|faut que je|il faut)\b[^.?!]{0,20}\b(?:fermer|bloquer|couper|cacher|proteger|m'inquieter)\b"
       r"|\bca craint\b|\bcraignos\b|\bc.est chaud\b|\bdanger\w*\b|\brisk\w*\b|\bsketchy\b|\bdodgy\b|\bbad\b|\bworr\w+|\ba problem\b|\bshould i (?:close|block|hide|worry|protect|shut)\b|\bunsafe\b|\binsecure\b|\bserious\b")
# other questions with the words of a verdict: what is not a service (a key, a password, an agent), what is taken away, the
# size of a machine, a page whose port says nothing of it
OTHER = re.compile(r"\b(?:private keys?|cles? privees?|api keys?|tokens?|jetons?|secrets?|credentials|identifiants|ssh[- ]agent|agent forward\w*|x11 forward\w*|cgnat|cg-nat|no public ip|without a public ip|sans ip publique|private subnet)\b"
                   r"|\b(?:disabl\w*|desactiv\w*|turn\w* off|remov\w*|supprim\w*|enlev\w*|retir\w*)\b|\b(?:ram|cpus?|memory|memoire|disks?|disques?|cores?|coeurs?)\b")
UNSAID = re.compile(r"\b(?:admin\w*|management|dashboard|tableau de bord|panel|panneau|unauthenticated|no password|without (?:a )?password|sans mot de passe|sans authentification)\b")
ASKED = r"\?|\best-ce\b|\bis it\b|\bis this\b|\bshould i\b|\bcan i\b|\bdois-je\b|\bpuis-je\b|\bpeut-on\b|\bfaut-il\b|\bc'est (?:grave|dangereux|risque|ok|bon|normal|sur|safe)\b|\bca (?:passe|craint)\b"
# "vaultwarden, expose or vpn", "expose jellyfin without vpn": a choice said without asking
CHOICE = re.compile(r"\bexpos\w+\b.*\b(?:or|ou|vs|versus|without|sans) (?:an? |un |use (?:a )?)?(?:vpn|tailscale|wireguard|tunnel)\b|\b(?:vpn|tailscale|wireguard|tunnel) (?:or|ou|vs|versus) .*\bexpos\w+\b")
# what a router forwards and what is said "exposed" can be reached from the internet, with no need to say so
OUTSIDE = re.compile(r"\b(?:port[- ]?)?forward(?:ed|ing|s)?\b|\bredirig\w+|\bredirections? de ports?\b|\bexpos(?:e|ed|es|ing|er|ee|ees)\b|\b(?:azure|aws|ec2|droplet|hetzner|ovh|linode)\b")
NOT_THIS = r"\b(?:pourquoi|why|comment|how|c'est quoi|qu'est-ce que|what is|what are|difference|lequel|which|versions?|cve|vulnerab\w+|failles?|exploits?|quel(?:le)?s?\b[^.?!]{0,30}\b(?:risques?|problemes?|soucis?)|what(?:'s| is| are)\b[^.?!]{0,30}\b(?:risks?|problems?|wrong))\b|\bv?\d+\.\d+(?:p\d+)?\b(?!\.)"

RISK = {"critical": ("critique", "critical"), "high": ("élevé", "high"), "medium": ("moyen", "medium"), "low": ("faible", "low"), "info": ("faible", "low")}
PLACE = {"internet": ("depuis Internet", "from the internet"), "lan": ("sur un réseau local", "on a local network"), "vpn": ("derrière un VPN ou un tunnel", "behind a VPN or a tunnel"), "local": ("en local seulement", "on the machine only")}


ALLOWED = r"\b(?:can|may|could) (?:i|we)\b|\bpuis-je\b|\bpeut-on\b|\b(?:est-ce que )?(?:je peux|on peut)\b|\bsafe to\b|\bok to\b"

TO_SEE = f"(?:{ALLOWED})" + r"(?=[^.?!,;]{0,14}\b(?:savoir|know|voir|see|verifier|check|tester|test|trouver|find|lister|list|consulter|regarder|look)\b)"  # "je peux voir qui est connecté ?" asks how


def turned(f):
    """"fine", "bad" or "": which way the question is turned."""
    f = re.sub(TO_SEE + r"|\bbad (?:gateway|request)\b", " ", f)  # "502 Bad Gateway" is a name, not an opinion
    if (m := re.search(ALLOWED, f)) and not re.search(r"\b(?:worry|m'inquieter|fermer|close|block|bloquer|savoir|know|voir|see)\b", f[m.end():]):
        return "fine"  # "can I risk leaving it open?": what is asked is a permission, whatever words follow
    good = [m.start() for m in re.finditer(FINE, f)]
    bad = [m.start() for m in re.finditer(BAD, f) if not re.search(r"\b(?:pas|sans|not|aucun|no) (?:de |un |a |very |si |vraiment )?$", f[:m.start()])]
    if not good and not bad:
        return ""
    return "fine" if good and (not bad or max(good) >= max(bad)) else "bad"


def asks(question, subject):
    f = fold(question)
    if OTHER.search(f) and not subject.taken or UNSAID.search(f) and subject.services and all(s.id in ("http", "https", "http-alt") or s.entry is None for s in subject.services):
        return False
    if subject.services and len(f) < 160 and CHOICE.search(f):
        return True
    if re.search(r"\bforward\w*|\bredirig\w*|\bredirections?\b", f) and not (len(subject.services) == 1 and re.search(r"^(?:can|should|may|dois-je|puis-je|peut-on|faut-il|est-ce que je peux|je peux)\b", f) and not re.search(r"\b(?:two|both|same|deux|meme|another|autre|to|vers|instead)\b", f)) and not re.search(r"\b(?:safe\w*|risk\w*|risque\w*|danger\w*|secur\w*|bad|grave|craint|ok|unsafe)\b", f):
        return False  # "can I forward two ports to 443 on two machines?": whether it can be done, not whether it is wise
    return bool(subject.services and len(f) < 320 and re.search(ASKED, f) and not re.search(NOT_THIS, f) and turned(f))


def _places(subject):
    """The service and its place, for each: two services of one message may not be in the same one."""
    return [(s, subject.place_of(s)) for s in subject.services if s.entry is not None][:3]


SHARED = {"smb", "netbios"}  # critical on the internet, and made for the local network: a NAS shares its files this way


def of(entry, place, guards, weak=False):
    """The state of one service in one place: "no" (must not stay), "limit" (bearable, better narrowed), "yes". `weak`:
    said to be open without a password, with one others know, or in the clear: what is bearable no longer is."""
    if weak and place == "internet" and entry["Exposure"] != "public" and "source" not in guards:
        return "no"
    exposure, risk = entry["Exposure"], entry["Risk"]
    if keyed(entry, guards):
        return "yes"
    if place in ("vpn", "local"):
        return "yes"
    if place == "internet":
        if "source" in guards:
            return "limit" if exposure == "private" else "yes"
        return {"private": "no", "restricted": "limit", "public": "yes"}[exposure]
    if place == "lan" and entry["ID"] in SHARED and not weak:
        return "limit"
    if place == "lan":
        return "no" if risk == "critical" and exposure == "private" and not guards & {"password", "source"} else "limit" if exposure == "private" else "yes"
    return ""


def keyed(entry, guards):
    """SSH that only takes keys: what its card asks for is done."""
    return entry.get("Protocol") == "ssh" and "key" in guards and "password" not in guards


OPENING = {  # (state, the way the question is turned): the first words
    ("no", "bad"): ("Oui", "Yes"), ("no", "fine"): ("Non", "No"),
    ("limit", "bad"): ("Pas forcément, mais à limiter", "Not necessarily, but narrow it"), ("limit", "fine"): ("Oui, à condition de limiter qui peut l'atteindre", "Yes, provided you limit who can reach it"),
    ("yes", "bad"): ("Non", "No"), ("yes", "fine"): ("Oui", "Yes"),
}


def _state(state, name, place, entry, guards, fr, weak=False):
    k = 0 if fr else 1
    where, risk = PLACE[place][k], RISK[entry["Risk"]][k]
    if state == "no" and place == "internet":
        if weak and entry["Exposure"] != "private":
            return f"{name} ne doit pas rester joignable depuis Internet dans ces conditions (risque {risk})." if fr else f"{name} must not stay reachable from the internet as it is ({risk} risk)."
        kept = ("Un mot de passe fort aide, mais ne suffit pas : " if fr else "A strong password helps, but is not enough: ") if "password" in guards and not weak else ""
        return kept + (f"{name} ne doit pas être joignable depuis Internet (risque {risk})." if fr else f"{name} must not be reachable from the internet ({risk} risk).")
    if state == "no":
        return f"même sur un réseau local, chaque appareil qui atteint {name} en prend le contrôle (risque {risk})." if fr else f"even on a local network, every device that reaches {name} takes control of it ({risk} risk)."
    if state == "limit" and place == "lan":
        return f"{name} est acceptable sur un réseau dont tu connais tous les appareils, pas sur un Wi-Fi d'invités." if fr else f"{name} is acceptable on a network whose devices you all know, not on a guest Wi-Fi."
    if state == "limit":
        return f"{name} peut être joignable {where}, mais seulement depuis des adresses connues (risque {risk} sinon)." if fr else f"{name} may be reachable {where}, but only from known addresses ({risk} risk otherwise)."
    if keyed(entry, guards) and place in ("internet", "lan"):
        return f"avec la connexion par clé, {name} peut rester joignable {where}. Vérifie que les mots de passe sont bien refusés (`PasswordAuthentication no`)." if fr else f"with key logins, {name} may stay reachable {where}. Check that passwords are refused (`PasswordAuthentication no`)."
    if place == "vpn":
        return f"c'est la bonne façon de joindre {name} : rien n'est ouvert à tous." if fr else f"that is the right way to reach {name}: nothing is open to everyone."
    if place == "local":
        return f"{name} n'est joignable que par les programmes de la machine." if fr else f"only the machine's own programs reach {name}."
    if entry["Exposure"] == "public":
        return f"{name} est fait pour être joignable {where} ; ce qui compte est de le tenir à jour." if fr else f"{name} is meant to be reachable {where}; what matters is keeping it up to date."
    return f"{name} est acceptable {where}." if fr else f"{name} is acceptable {where}."


def firm(subject):
    """Whether the verdict is a plain no: every service named must not stay where the user says it is. What else the
    message tells does not change it."""
    known = _places(subject)
    return bool(known) and all(place and of(s.entry, place, subject.guards, subject.weak) == "no" for s, place in known)


def lines(subject, question, lang):
    """[(text, origin, basis)] of the verdict on each service named, or None when the dictionary knows none."""
    fr, k = lang == "fr", 0 if lang == "fr" else 1
    way = turned(fold(question)) or "fine"
    known = _places(subject)
    if not known:
        return None
    out = []
    several = len(known) > 1
    for s, place in known:
        e, name = s.entry, s.name(lang)
        if not re.search(r"\d", name) and s.said_port and s.port != s.usual:
            name += f" (port {s.port})"
        head = f"**{name}** — " if several else ""
        if place:
            st = of(e, place, subject.guards, subject.weak)
            said = f"{head}**{OPENING[(st, way)][k]}** : " if fr else f"{head}**{OPENING[(st, way)][k]}**: "
            state = _state(st, name, place, e, subject.guards, fr, subject.weak)
            if subject.taken:  # the risk of the card is that of a service nobody holds the key of
                state = re.sub(r" \((?:risque \w+|\w+ risk)\)", "", state)
            out.append((said + state, "INFERRED", e["ID"]))
        else:  # nobody said from where: the answer depends on it, so both are given
            net, lan = of(e, "internet", subject.guards, subject.weak), of(e, "lan", subject.guards)
            said = "**Ça dépend d'où il est joignable.**" if fr else "**It depends on where it can be reached from.**"
            net_fr = {"no": "à fermer", "limit": "à limiter à des adresses connues", "yes": "normal"}[net]
            net_en = {"no": "close it", "limit": "limit it to known addresses", "yes": "normal"}[net]
            lan_fr = {"no": "à fermer aussi, sauf pour la machine elle-même", "limit": "acceptable si tu connais tous les appareils", "yes": "acceptable"}[lan]
            lan_en = {"no": "close it too, except for the machine itself", "limit": "acceptable if you know every device", "yes": "acceptable"}[lan]
            risk = RISK[e["Risk"]][k]
            both = (f"- Depuis Internet : {net_fr} (risque {risk}).\n- Sur ton réseau local : {lan_fr}." if fr else f"- From the internet: {net_en} ({risk} risk).\n- On your local network: {lan_en}.")
            out.append((f"{head}{said}\n{both}", "INFERRED", e["ID"]))
        if subject.taken == "key" and e.get("Protocol") == "ssh":
            out.append((("**D'abord la clé** : qui l'a entre avec, et rien d'autre ne l'arrête. Retire-la de `~/.ssh/authorized_keys` sur chaque serveur, crées-en une autre (`ssh-keygen -t ed25519`), puis regarde les connexions passées (`last`)." if fr else
                         "**The key first**: whoever holds it gets in with it, and nothing else stops them. Remove it from `~/.ssh/authorized_keys` on every server, make another one (`ssh-keygen -t ed25519`), then look at past logins (`last`)."), "INFERRED", e["ID"]))
        elif subject.taken == "password":
            out.append((("**D'abord le mot de passe** : change-le maintenant, partout où il sert, puis regarde les connexions passées." if fr else
                         "**The password first**: change it now, everywhere it is used, then look at past logins."), "INFERRED", e["ID"]))
        if "key" in subject.lost and e.get("Protocol") == "ssh":
            out.append((("Sans les clés, il ne reste que le mot de passe, la protection la plus faible des deux. Pour voir ce que le serveur accepte : `sudo sshd -T | grep -E 'pubkeyauthentication|passwordauthentication'`." if fr else
                         "Without the keys, only the password is left, the weaker of the two. To see what the server accepts: `sudo sshd -T | grep -E 'pubkeyauthentication|passwordauthentication'`."), "INFERRED", e["ID"]))
        worst = of(e, place or "internet", subject.guards, subject.weak)
        if worst != "yes":
            out.append(((("Pourquoi : " if fr else "Why: ") + e["Why"]["FR" if fr else "EN"]), "RETRIEVED_FACT", e["ID"]))
            hint = (e.get("Hint") or {}).get("FR" if fr else "EN")
            if hint:
                out.append((("À faire : " if fr else "What to do: ") + hint, "RETRIEVED_FACT", e["ID"]))
            elif s.port:
                out.append(((f"À faire : ne laisser entrer que tes adresses sur le port {s.port} (demande-moi la règle de pare-feu), ou passer par un VPN." if fr else
                             f"What to do: let only your own addresses in on port {s.port} (ask me for the firewall rule), or go through a VPN."), "INFERRED", e["ID"]))
    return out
