"""The second reader of a firewall request. ask.py reads freely and passes over the words it thinks change nothing; three
rounds of review showed that such a list of harmless words is never right: "allow ssh if mysql is blocked" opened both.

This one is the opposite. A request is turned into a row of signs (OPEN, S, ONLY, FROM, A...); a word without a sign
stops it, and so does a row that is not written below with its meaning. When a row can be cut into requests in two ways
that do not give the same rules, it stops too. Commands are given only when both readers find exactly the same rules."""
import functools
import ipaddress
import re

from vint.family import fold
from vint.host import subject as sub

A = r"(?<![\w.:])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\w/]|\.\d)"
N = r"\d{1,5}(?![\w./:-]|\.\d)"
WALLS = (r"(?:(?:the |le |mon |my )?(?:ufw|iptables|nftables|nft|firewalld|firewall-cmd|netsh|powershell)(?: firewall| pare-?feu)?|(?:the |le |mon |my )?windows (?:defender )?firewall|windows defender|windows"
         r"|(?:the |le |mon |my )?pare-?feu(?: (?:de |sous )?windows| ufw)?|(?:the |my )?firewall(?: ufw)?)")

# why, or for whom, when it limits nothing: "so my friends can join my minecraft server"
PURPOSE = re.compile(r"\b(?:so(?: that)?|pour que|afin que) (?:my |our |the |mes |nos |les |des )?(?:friends?|players?|people|amis?|potes?|copains|joueurs|gens) (?:can|could|puissent|peuvent) (?:join|play|connect|come|rejoindre|jouer|se connecter|venir)\b"
                     r"(?:(?!\b(?:but|not|only|except|and|from|via|over|through|home|this|mais|pas|sauf|seulement|uniquement|et|depuis|par|chez|maison|cette|ce)\b)[^,.;!?\d])*(?=[,.;!?]|\s*$)")
SYSTEM = r"(?:debian|ubuntu|linux|centos|rhel|fedora|raspbian|proxmox|rocky(?: linux)?|alma(?: linux|linux)?|arch(?: linux)?)(?: \d+(?:\.\d+)?)?"
# said around a request, and no part of it; each is whole, never a word at a time
FRAMES = [
    (rf"\b(?:with|using|via|on|in|avec|sous|sur|dans|en utilisant|for|pour) {WALLS}(?![\w-])", " "),
    (rf"\b(?:on|sur) (?:my |the |this |mon |le |ce |un |a |an )?{SYSTEM} (?=(?:web ?server|server|vps|nas|box|pi)\b)", " on my "),
    (rf"\b(serveur|vps|nas) {SYSTEM}\b", r"\1"),
    (rf"\b(?:on|sur|sous) (?:my |mon |un |a |an )?{SYSTEM}\b", " "),
    (r"\b(?:permanently|for good|definitivement|(?:de (?:facon|maniere) )?permanente?)\b", " "),
    (r"\bports? web (?=(?:80|443)\b)|\bweb ports? (?=(?:80|443)\b)", "ports "),
    (r"\b(?:on|sur) (?:my |the |this |mon |le |ce |un |a )(?:web ?server|serveur web|server|serveur|vps|nas|box|pi|raspberry pi)\b(?! *\d| (?:ip|address|adresse|is|est|only|seulement))", " "),
    (r"\binto (?:my |the |this )(?:server|vps|nas|box|pi|raspberry pi)\b", " "),
    (r"\b(?:please|pls|thanks|thank you|merci(?: d'avance)?|stp|svp|s'il (?:te|vous) plait)\b", " "),
    (r"\bweb traffic (?=(?:on|to) (?:ports? )?(?:80|443)\b(?!\s*(?:,|and|&)\s*(?!(?:80|443)\b)\d))", " "),
    (r"(?<=, )(?:comment|how (?:do i|to|can i))\b", " "),
    (rf"(?<=commande ){WALLS} (?=pour\b)|(?<=command ){WALLS} (?=to\b)", " "),
    (rf"\b{WALLS} (?=rules?\b|comm?ands?\b|regles?\b|commandes?\b)", " "),
    (r"[ ,]*\b(?:donne|donnez|give)(?:[- ](?:moi|me))? (?:les|the) comm?andes?s?\s*(?=$|[.?!])", " "),
]
START = re.compile(
    r"^[\s,.:;!?]*(?:(?:hi|hello|hey|salut|bonjour|bonsoir|ok|okay|alors|so|now|maintenant|first|d'abord|sur|on)\b(?=[ ,:!])"
    r"|how (?:do|can|would|should) (?:i|we|you) (?:write (?:a |the )?(?:rules?|comm?ands?) (?:to|that|for)\b)?|how to\b"
    r"|what(?:'s|s| is| are) (?:the )?(?:rules?|comm?ands?) (?:to|for|that)\b|(?:i (?:want|need|would like)|i'd like) (?:you )?to\b|(?:can|could) you\b"
    r"|(?:(?:give|show|write)(?: me)? )?(?:the |a )?(?:rules?|comm?ands?) (?:for (?:my|the|this) (?:server|vps|machine)(?= *[:,])|to\b|for\b|that\b)"
    r"|comment(?: (?:faire pour|je peux|puis-je|on peut|je fais pour))?\b|(?:quelles? (?:est la |sont les )?)?(?:commandes?|regles?) pour\b"
    r"|(?:donne|montre|ecris)(?:[- ]moi)? (?:la |les |une )?(?:commandes?|regles?) pour\b"
    r"|je (?:veux|voudrais|souhaite|dois|cherche a)(?: maintenant)?(?: que tu)?(?= (?:tout |que tu )?(?:\w*(?:er|ir|re|es)|STOP|NOT)\b)|(?:(?:est-ce que )?tu peux|peux-tu|pourrais-tu|il faut)\b|que tu\b)[\s,:!]*")
START_WALL = re.compile(rf"^[\s,.:;]*{WALLS}(?![\w-])[\s,.:]*")
END_WALL = re.compile(rf"[\s,(]*{WALLS}(?![\w-])[\s,.:;!?)]*$")

BEFORE = [  # French negations have two halves around the verb: made one sign ahead of it
    (r"\bje ne veux plus (?=\w+(?:er|ir|re)\b)", " STOP "), (r"\bje ne veux pas (?=\w+(?:er|ir|re)\b)", " NOT "),
    (r"\bje ne veux plus (?:que )?", " STOP veux "), (r"\bje ne veux pas (?:que )?", " NOT veux "),
    (r"\bi (?=(?:do ?n'?t|do not|no longer) want)", " "),
    (r"\b(?:personne|nul|rien|aucune? (?:machine|appareil|adresse|ip)) ((?:a part|sauf|hormis|excepte) (?:[^,;!?]{1,90}?) )?(?:ne |n')", r" NOBODY \1"),
    (r"\b(?:ne |n')(?=\w+ (?:[^,;.!?]{0,60} )?(?:personne|rien|ni)\b)", " "),
    (r"\b(?:ne |n')(\w+)(?: plus)?(?: passer)? que ", r" \1 ONLY "),
    (r"\b(?:ne |n')(\w+) (?:pas|jamais)\b", r" NOT \1 "),
    (r"\b(?:ne |n')(\w+) plus\b", r" STOP \1 "),
    (r"\b(?:ne |n')(\w+ [^;.!?]{1,90}?) que ", r" \1 ONLY "),
    (r"\b(?:ne |n')(\w+ (?:[^;.!?]{1,90}? )?)qu'aux? ", r" \1 ONLY FROM "),
    (r"\b(?:ne |n')(\w+ (?:[^;.!?]{1,90}? )?)qu'a ", r" \1 ONLY FROM "),
    (r"\bne (?:pas|jamais)\b", " NOT "), (r"\bne plus\b", " STOP "),
    (r"\b(?:can|must|should|may|could)(?: not|n't)\b|\bcannot\b|\bmustnt\b|\bcant\b|\bshouldnt\b", " NOT may "),
    (r"\b(?:can|may|must|should) no longer\b", " STOP may "),
    (r"\b(?:only|just|seulement|uniquement|juste) (?=(?:tcp|udp) (?:on|sur) )", " "),
]

OUT = r"d'autre|else"
WORDS = [(sign, re.compile(rx)) for sign, rx in [
    ("SAID", r"(?:NOBODY|ONLY|FROM|NOT|STOP)\b"),
    (",", r"[,;.:!?]+"),
    ("NOTHING_ELSE", rf"(?:nothing|rien) (?:{OUT}|more|de plus)\b"),
    ("NOBODY_ELSE", rf"(?:nobody|no ?one|personne) (?:{OUT})\b"),
    ("OTHERS", r"(?:every(?:one|body) else|(?:all )?(?:the )?others|les autres|tous les autres|the rest of the world|le reste du monde)\b"),
    ("REST", r"(?:everything else|(?:tout |all )?(?:the rest|le reste)|everything|tout(?! le monde)|all (?:incoming |inbound )?(?:connections|traffic) by default|(?:all |the |les |toutes les )?(?:incoming|inbound|connexions entrantes|trafic entrant)(?: (?:connections|traffic))? (?:by default|par defaut)"
             r"|(?:all|tous) (?:the |les )?ports)\b"),
    ("BUT_ONE", r"(?:nothing|rien) (?:but|except|other than|sauf|a part)\b"),
    ("BUT_NOT", r"(?:but|mais) (?:not|pas)\b"),
    ("YET", r"(?:but|mais)\b"),
    ("BUT", r"(?:except(?: for)?|other than|apart from|sauf|excepte|hormis|a part)\b"),
    ("AND", r"(?:and|et|&|\+|plus|as well as|ainsi que)(?= )"),
    ("OR", r"(?:or|ou)\b"),
    ("THEN", r"(?:then|puis|ensuite|also|aussi)\b"),
    ("NEITHER", r"ni\b"),
    ("ANYONE", r"(?:every(?:one|body)|any(?:one|body)|any ?where|every ?where|any (?:ip(?: address)?|address|source|machine)|the (?:whole )?world|tout le monde|n'importe (?:qui|ou)|partout|n'importe quelle (?:adresse|ip))\b"),
    ("NOBODY", r"(?:nobody|no ?one|no machine|personne|rien|nothing)\b"),
    ("WORLD", r"(?:from (?:the )?(?:outside|internet)|to the (?:whole )?(?:internet|world|public)|(?:sur|a) (?:tout )?(?:l')?internet|depuis (?:l'exterieur|internet|l'internet))\b"),
    ("HOME", r"(?:chez (?:moi|nous)|at home|a la maison)\b"),
    ("STOP", r"(?:no longer|stop|arrete(?:r|z)? (?:de |d'))"),
    ("NOT", r"(?:do ?n'?t|do not|never|jamais|not|pas|no)\b"),
    ("ONLY", r"(?:only|just|exclusively|seulement|uniquement|juste|exclusivement|seule?s?)\b"),
    ("PASS", r"(?:through|passer)\b"),
    ("OPEN", r"(?:open(?:ing)?|allow(?:ing)?|let(?:ting|s)?|accept(?:ing|e|er|es|ez)?|permit(?:s|ting)?|unblock(?:ing)?|ouvr(?:e|es|ez|ir)|autoris(?:e|es|ez|er)|laiss(?:e|es|ez|er)|permet(?:s|tre)?|debloqu(?:e|es|ez|er)|gard(?:e|er|ez) l'acces)\b"),
    ("SHUT", r"(?:clos(?:e|ing)|block(?:ing)?|den(?:y|ying)|drop(?:ping)?|reject(?:ing)?|refuse|shut|ferm(?:e|es|ez|er)|bloqu(?:e|es|ez|er)|interdi(?:s|t|re|sez)|refus(?:e|es|ez|er)|coup(?:e|es|ez|er))\b"),
    ("LIMIT", r"(?:limit(?:e|es|ez|er)?|restrict|restrein(?:s|dre))\b"),
    ("RESERVE", r"reserv(?:e|es|ez|er)\b"),
    ("KEEP", r"(?:keep|leave|i want|je veux(?: que)?|veux(?: que)?|want)\b"),
    ("AWAY", r"(?:away from|out of)\b"),
    ("MAY", r"(?:may|can|should|must|peut|peuvent|doit|doivent|puisse)\b"),
    ("BE", r"(?:be|etre|soit|soient)\b"),
    ("OPEN_NOW", r"(?:open|opened|reachable|accessible|allowed|ouverte?s?|accessibles?|joignables?|autorisee?s?)\b"),
    ("SHUT_NOW", r"(?:closed|blocked|fermee?s?|bloquee?s?|interdite?s?|refusee?s?)\b"),
    ("REACH", r"(?:to )?(?:reach(?:ing)?|access(?:ing)?(?: to)?|us(?:e|ing)|connect(?:ing)? to|get(?:ting)? to)\b|(?:d'|de |a )?(?:acceder|se connecter|joindre|atteindre|utiliser|acces)(?: (?:a|au|aux))?\b"
              r"|(?:all |any |the |incoming |inbound |les |toutes les )*(?:access|connections?|traffic|connexions?(?: entrantes?)?|trafic)(?: (?:to|on|for|a|au|aux|sur|vers))?\b"),
    ("IT", r"(?:it|that|-?le|-?la)(?= (?:for|from|to|pour|depuis|a)\b)"),
    ("IF_NOT", r"unless it (?:comes|is) from\b"),
    ("IN", r"in\b"),
    ("ALL", r"(?:all|tous)\b"),
    ("", r"both(?= )"),
    ("FROM", r"(?:coming from|comes from|from|(?:venant|en provenance) (?:de |d')|depuis|for|pour)(?:\b|(?<= )|(?<='))"),
    ("OF", r"(?:de |d'|of )"),
    ("AT", r"(?:a|au|aux)(?= )"),
    ("TO", r"to(?= )"),
    ("ON", r"(?:on|sur)\b"),
    ("", r"(?:the|le|la|les|l')(?= |(?<='))"),
]]
PROTO = r"(?:tcp|udp)"
LIST = r"(?:\s*(?:,|&|\+)\s*|\s+(?:and|et)\s+)(?:le )?"
PORTS = [re.compile(x) for x in (  # each one read alone, so that a protocol never goes to the port next to it
    rf"(?:both )?{PROTO} (?:and|et) {PROTO} (?:on |sur )?(?:the |le |les )?(?:ports? )?{N}(?! ?(?:/|in |en |over |for |pour )?{PROTO}\b)",
    rf"(?:the |le |les )?(?:ports? )?{PROTO}(?: ports?| (?:on|sur) (?:the |le )?port)? {N}(?:{LIST}{N}(?! ?(?:/|in |en |over )?{PROTO}\b))*(?! ?{PROTO}\b)",
    rf"(?:the |le |les )?ports? {PROTO} {N}(?:{LIST}{N}(?! ?(?:/|in |en |over )?{PROTO}\b))*(?! ?{PROTO}\b)",
    rf"(?:the |le |les )?(?:ports? )?\d{{1,5}}\s*/\s*{PROTO}\b(?:\s*/\s*{PROTO}\b)?",
    rf"(?:the |le |les )?(?:ports? )?\d{{1,5}}(?:{LIST}\d{{1,5}})* (?:in|en|over|for|pour) (?:both )?{PROTO}(?: (?:and|et) {PROTO})?\b(?! ?(?:port |le port )?\d)",
    rf"(?:the |le |les )?(?:ports? )?\d{{1,5}} (?:both )?{PROTO}(?: (?:and|et) {PROTO})?\b(?! ?(?:port |le port )?\d)",
    rf"(?:the |le |les )?ports? {N}",
    rf"(?:le )?{N}")]
SOURCE = re.compile(rf"(?:(?:my|the|our|mon|ma|le|la|notre) (?:own |work |home )?(?:pc|computer|laptop|phone|desktop|workstation|machine|ordinateur|portable|telephone|poste)(?: (?:at|a|with (?:the )?(?:ip|address)|which is|qui est|avec l'(?:ip|adresse)))? ?\(?|"
                    rf"(?:the |my |mon |le |la |l')?(?:ip address|address|adresse ip|adresse|ip|network|subnet|reseau|sous-reseau|lan) )?({A})")
FAMILY = r"(?:the |le |la |les |my |mon )?(?:(?:inbound|incoming) )?(?:ports? (?:(?:of|de) (?:the |my |mon )?)?)?(?:server |serveur )?"
# the first port of their card is what people mean by these; any other service with several ports is asked about
FIRST = {"http-alt", "smtp-submission", "mssql", "mongodb", "elasticsearch", "rabbitmq", "sip", "global-catalog", "minecraft-bedrock", "radius", "stun-turn", "xmpp", "irc", "jellyfin", "winbox", "unifi", "dhcp",
         "telnet", "vnc", "snmp", "rtsp", "etcd", "cassandra", "influxdb", "emby", "qdrant", "coap", "x11"}


# products whose card holds one port, and that need others
MORE = {"minio": "9000/tcp, 9001/tcp", "adguard-home": "53/tcp, 53/udp, 3000/tcp", "docker-swarm": "2377/tcp, 7946/tcp, 7946/udp, 4789/udp", "mail server": "25/tcp, 465/tcp, 587/tcp, 993/tcp", "serveur de mail": "25/tcp, 465/tcp, 587/tcp, 993/tcp"}


class Several(str):
    """What stopped the reading: a name that stands for several ports."""


class Apart(str):
    """What stopped the reading: two machines, or two firewalls, that one list of commands cannot serve."""


def _several(name, sid, number, proto, closing):
    """The ports a name stands for, when no one of them can be chosen: "valheim (2456/udp, 2457/udp)"."""
    e = sub.dictionary().get(sid) or {}
    tcp, udp = e.get("Ports") or [], e.get("UDP") or []
    if name in sub.OF_ITS_OWN:
        return ""
    from vint.host import ask
    if number:  # on another port than its own, in which protocol?
        return f"{name} ({number}/tcp, {number}/udp)" if not proto and int(number) not in tcp + udp and tcp and udp and tcp[0] in udp else ""
    if name == "quic" or name in MORE or sid in MORE:
        return f"{name} ({'443/udp, 853/udp' if name == 'quic' else MORE.get(name) or MORE[sid]})"
    tcp, udp = tcp if proto != "udp" or not udp else [], udp if proto != "tcp" or not tcp else []
    if len(set(tcp + udp)) < 2 or closing and sid in ask.WHOLE or sid in ask.TOGETHER or sid in FIRST and not re.search(r" (?:and|et) ", name):
        return ""
    return f"{name} (" + ", ".join([f"{p}/tcp" for p in tcp] + [f"{p}/udp" for p in udp]) + ")"


def _service(text, at, closing=False):
    """(end, piece, its ports when they are several to choose from, its card) of what is named at this place, or None."""
    for rx in PORTS:
        if m := rx.match(text, at):
            return m.end(), m.group(0), "", ""
    lead = re.compile(FAMILY).match(text, at).end()
    for start in dict.fromkeys((at, lead)):
        for name, sid, rx in sub._patterns():
            if text.startswith(name, start) and (m := rx.match(text, start)):
                more = re.compile(r"(?: (?:server|service|port|serveur))?(?: (?:is |est )?(?:on|sur) (?:port |le port )?(\d{2,5})(?!\s*/|[\w.:-]))?(?P<proto> (?:tcp|udp)\b)?").match(text, m.end())
                end = re.compile(r"(?: (?:traffic|connections|access|trafic))?").match(text, more.end()).end()
                return end, text[start:more.end()], _several(name, sid, more.group(1), (more["proto"] or "").strip(), closing), sid
    return None


def _belong(ports, sid):
    e = sub.dictionary().get(sid) or {}
    return all(p in ((e.get("Ports") if k == "tcp" else e.get("UDP")) or []) for p, k in ports)


def _signs(f, lan):
    """([(sign, value)], "") of a request, or ([], the words that have no sign)."""
    from vint.host import ask
    out, at = [], 0
    while at < len(f):
        if f[at] in " ()\"“”«»":
            at += 1
            continue
        if m := SOURCE.match(f, at):
            out.append(("A", (str(m.group(1)),)))
            at = m.end()
            continue
        if m := re.compile(ask.MY_LAN).match(f, at):
            if m.group(0) not in f[:at] and any(v == (lan,) for _, v in out):
                return [], m.group(0)  # "my home network and my office network": two, and one example for both
            out.append(("A", (lan,)))
            at = m.end()
            continue
        hit = next(((sign, m) for sign, rx in WORDS if (m := rx.match(f, at)) and m.end() > at), None)
        verbs = [s for s, _ in out if s in ("OPEN", "SHUT", "NOT", "STOP", "NOBODY", "LIMIT", "RESERVE")]
        closing = verbs[-1] in ("SHUT", "NOBODY") or verbs[-2:] in (["NOT", "OPEN"], ["STOP", "OPEN"]) if verbs else bool(re.search(ask.SHUT, f))
        named = _service(f, at, closing)
        if named and len(out) > 1 and out[-1][0] == "FROM" and out[-2][0] == "S" and named[3] and _belong(out[-2][1], named[3]):
            out.pop()  # "ports udp 2456 et 2457 pour valheim": the ports, then what they are for
            at = named[0]
            continue
        if named and (hit is None or hit[0] in ("", "ALL", "FROM", "TO", "AT") and named[0] > hit[1].end()):
            if named[2]:
                return [], Several(named[2])
            found = ask._ports(named[1], closing)
            if not found:
                return [], named[1]
            out.append(("S", tuple((s.port, s.proto) for s in found)))
            at = named[0]
            continue
        if hit is None:
            return [], re.match(r"(?:my|our|mon|ma|mes|notre|nos)(?: [\w-]+){1,2}|[^\s,;:!?]+|.", f[at:]).group(0)
        sign, m = hit
        sign = m.group(0) if sign == "SAID" else sign
        if sign == "HOME":
            out += [("FROM", ()), ("A", (lan,))]
        elif sign:
            out.append((sign, ()))
        at = m.end()
    return out, ""


def _tidy(row):
    """Several spellings of one thing made one: lists joined, "access to" in front of a service, "to everyone"."""
    out = []
    for i, (sign, v) in enumerate(row):
        after = row[i + 1][0] if i + 1 < len(row) else ""
        if sign == "ALL":
            sign = "ANYONE" if out and out[-1][0] == "FROM" else "?"
        if sign == "YET" and out and out[-1][0] in ("ANYONE", "NOBODY") and after in ("A", "FROM"):
            sign = "BUT"  # "everyone but 10.0.0.5"; anywhere else, "but" only joins
        if sign in ("SHUT", "OPEN") and out and (out[-1][0] == "BE" or out[-1][0] == "S" and len(out) > 1 and out[-2][0] in ("OPEN", "KEEP") and after not in ("S", "A", "FROM", "ANYONE", "REST", "ONLY")):
            sign += "_NOW"  # "laisse le 3306 ferme": a state, once the accent is gone
        if sign == "OF" and after in ("ANYONE", "NOBODY"):
            sign = "FROM"  # "le port 22 de 10.0.0.5" is a port of that machine, not a client: OF stays, and no row holds it
        if sign == "AT":
            sign = "TO" if after == "A" and any(x[0] in ("LIMIT", "RESERVE") for x in out) else "FROM" if after in ("A", "ANYONE", "OTHERS", "NOBODY", "NOBODY_ELSE") else "TO"  # "interdis ssh a 10.0.0.5"
        if sign == "TO" and after in ("ANYONE", "ALL", "OTHERS", "NOBODY"):
            sign = "FROM"
        if sign == "IN" and after in ("ON", "TO", ",", "", "AND"):
            continue
        if sign in ("REACH", "TO", "ON", "PASS") and after in ("S", "REACH") and out and out[-1][0] in ("OPEN", "SHUT", "A", "ANYONE", "NOBODY", "MAY", "OTHERS", "ALL", "PASS"):
            continue
        out.append((sign, v))
    done = []
    for sign, v in out:
        joined = [x[0] for x in done[-2:]]
        if len(done) > 1 and joined[-1] == "OR" and done[-2][0] == sign and (sign == "A" or sign == "S" and any(x[0] in ("NOT", "STOP", "NOBODY") for x in done)):
            joined[-1] = "AND"  # "never open ssh or https" is both; "open ssh or https" is not known
        if sign == "S" and done and (joined[-1] == "NEITHER" and len(done) > 1 and done[-2][0] == "S" or len(done) > 1 and joined[-1] in ("AND", ",") and done[-2][0] == "S"):
            done.pop()
            done[-1] = ("S", done[-1][1] + v)
        elif sign == "S" and len(done) > 1 and joined == ["S", "FROM"] and {p for p, _ in done[-2][1]} == {p for p, _ in v}:
            done.pop()  # "port 1194 en udp pour openvpn": the port, then what it is for
        elif sign == "A" and len(done) > 1 and joined[-1] in ("AND", ",") and done[-2][0] == "A":
            done.pop()
            done[-1] = ("A", done[-1][1] + v)
        elif sign == "A" and len(done) > 2 and joined[-1] == "FROM" and done[-2][0] in ("AND", ",") and done[-3][0] == "A":
            del done[-2:]
            done[-1] = ("A", done[-1][1] + v)
        else:
            done.append((sign, v))
    return done


# the rows whose meaning is known. S: services, A: addresses. Nothing else is ever turned into a rule
MEANS = {
    "open": """OPEN S; OPEN S FROM ANYONE; OPEN ANYONE S; OPEN S PASS; OPEN PASS S; OPEN S OPEN_NOW; KEEP S OPEN; KEEP S OPEN_NOW; KEEP S BE OPEN_NOW; OPEN S WORLD; S MAY BE OPEN; S MAY BE OPEN_NOW; ANYONE MAY S;
        STOP SHUT S; SHUT S OPEN""",
    "close": """SHUT S; SHUT S FROM ANYONE; SHUT ANYONE S; SHUT ANYONE FROM S; SHUT FROM ANYONE S; NOT OPEN S; STOP OPEN S; NOT OPEN PASS S; NOT OPEN S PASS; NOT OPEN ANYONE S; OPEN NOBODY S; OPEN NOBODY PASS S; OPEN S FROM NOBODY;
        NOBODY MAY S; S MAY BE SHUT_NOW; S NOT MAY BE OPEN; S NOT MAY BE OPEN_NOW; NOT KEEP S OPEN; NOT KEEP S OPEN_NOW; STOP KEEP S BE OPEN_NOW; NOT KEEP S BE OPEN_NOW; OPEN S SHUT_NOW; KEEP S SHUT_NOW; KEEP S BE SHUT_NOW;
        OPEN NEITHER S; STOP KEEP S OPEN_NOW; STOP KEEP S OPEN""",
    "only": """OPEN S ONLY FROM A; OPEN S FROM A ONLY; ONLY OPEN S FROM A; OPEN ONLY A S; ONLY OPEN A S; ONLY A MAY S; A ONLY MAY S; S ONLY FROM A; LIMIT S TO A; RESERVE S TO A; RESERVE S FROM A; SHUT S BUT FROM A; SHUT S BUT A;
        SHUT S FROM ANYONE BUT A; SHUT S FROM ANYONE BUT FROM A; SHUT ANYONE BUT A S; SHUT ANYONE BUT A FROM S; NOT OPEN ANYONE BUT A S; OPEN NOBODY BUT A S; NOBODY BUT A MAY S; NOBODY MAY S BUT A; NOBODY MAY S BUT FROM A;
        OPEN S FROM NOBODY BUT A; OPEN S FROM NOBODY BUT FROM A; S MAY ONLY BE OPEN_NOW FROM A; S MAY BE OPEN_NOW ONLY FROM A; S MAY ONLY BE OPEN FROM A; S MAY BE OPEN ONLY FROM A; OPEN S PASS ONLY FROM A""",
    "except": """OPEN S FROM ANYONE BUT A; OPEN S FROM ANYONE BUT FROM A; OPEN S FROM ANYONE BUT_NOT FROM A; OPEN ANYONE BUT A S; OPEN S BUT FROM A; OPEN S BUT A; OPEN S BUT_NOT FROM A; OPEN S , BUT_NOT FROM A; OPEN S , BUT FROM A;
        ANYONE BUT A MAY S; OPEN S IF_NOT A""",
    "from": "OPEN S FROM A; OPEN A S; A MAY S; STOP SHUT S FROM A; STOP SHUT A S; OPEN S PASS FROM A; KEEP S OPEN FROM A; KEEP S OPEN_NOW FROM A",
    "deny": """SHUT S FROM A; SHUT A FROM S; SHUT A S; SHUT FROM A S; NOT OPEN S FROM A; STOP OPEN S FROM A; NOT OPEN A S; STOP OPEN A S; STOP A FROM S; STOP A FROM REACH S; A NOT MAY S; A STOP MAY S; KEEP A AWAY S; NOT OPEN S PASS FROM A; NOT OPEN PASS S FROM A""",
    "deny_all": "SHUT A",
    "hole": "OPEN S FROM A BUT A; OPEN S FROM A BUT FROM A; OPEN S FROM A BUT_NOT FROM A; OPEN A BUT A S",
    "alone": "REST SHUT BUT S; SHUT REST BUT S; ONLY OPEN S; OPEN ONLY S; OPEN BUT_ONE S; STOP OPEN BUT_ONE S; OPEN NOBODY BUT S; OPEN NOTHING BUT S; OPEN S AND NOTHING_ELSE; OPEN S , NOTHING_ELSE",
    "alone_from": "SHUT REST BUT S FROM A; REST SHUT BUT S FROM A",
    "rest": "SHUT REST; REST SHUT",
    "others": "SHUT OTHERS; SHUT IT FROM OTHERS; SHUT FROM OTHERS; SHUT S FROM OTHERS; NOBODY_ELSE; FROM NOBODY_ELSE; NOT OTHERS; NOT FROM OTHERS",
    "aside": "NOT S; BUT_NOT S",
}
ROWS = {tuple(row.split()): kind for kind, rows in MEANS.items() for row in rows.split(";")}
FOLLOWS = {("S", "FROM", "A"): {"from": "from", "only": "from", "open": "from", "except": "from", "deny": "deny"}, ("S", "FROM", "ANYONE"): {"from": "open", "only": "open", "open": "open", "except": "open"},
           ("S", "FROM", "A", "ONLY"): {"from": "only", "only": "only", "open": "only", "except": "only"}, ("S", "ONLY", "FROM", "A"): {"from": "only", "only": "only", "open": "only", "except": "only"}}
BETWEEN = ("AND", ",", "THEN", "YET")
LONGEST = max(map(len, ROWS))


def _rules(kind, services, places):
    each = [(p, k) for p, k in services]
    here, there = lambda ok: {(ok, p, k, a) for p, k in each for a in places}, lambda ok: {(ok, p, k, "") for p, k in each}  # noqa: E731
    return {"open": lambda: there(True), "close": lambda: there(False), "only": lambda: here(True) | there(False), "hole": lambda: {(ok, p, k, a) for p, k in each for ok, a in places}, "except": lambda: here(False) | there(True), "from": lambda: here(True), "deny": lambda: here(False),
            "deny_all": lambda: {(False, 0, "any", a) for a in places}, "alone": lambda: there(True), "alone_from": lambda: here(True)}[kind]()


def _cut(row, at, before):
    """Every way to cut what is left of a row into requests: [[(kind, services, places)]]."""
    if at >= len(row):
        return [[]]
    ways = []
    for end in range(at + 1, min(len(row), at + LONGEST) + 1):
        part = row[at:end]
        signs = tuple(s for s, _ in part)
        kinds = [ROWS[signs]] if signs in ROWS else []
        if before and before[1] and signs in FOLLOWS and before[0] in FOLLOWS[signs]:
            kinds.append(FOLLOWS[signs][before[0]])  # "allow ssh from A and https from anywhere": the same verb, each with its own place
        if not kinds:
            continue
        next_at = end
        while next_at < len(row) and row[next_at][0] in BETWEEN:
            next_at += 1
        if next_at == end and end < len(row) and row[end][0] not in ("BUT_NOT", "NOBODY_ELSE", "NOT"):
            continue
        services, places = [x for s, v in part if s == "S" for x in v], [x for s, v in part if s == "A" for x in v]
        if kinds == ["hole"]:
            (inside, taken_out) = [v for s, v in part if s == "A"]
            if any(not any(_net(a) != _net(b) and ipaddress.ip_network(b, strict=False).subnet_of(ipaddress.ip_network(a, strict=False)) for a in inside) for b in taken_out):
                continue  # "from 10.0.0.5 except 192.0.2.9": one is not in the other
            places = [(True, a) for a in inside] + [(False, b) for b in taken_out]
        for kind in kinds:
            for more in _cut(row, next_at, (kind, bool(places) or "ANYONE" in signs)):
                ways.append([(kind, services, places)] + more)
    return ways


def _meaning(way):
    """(rules, the rest refused, ports set aside) of one way to cut, or None when its parts do not hold together."""
    rules, rest, aside, last = set(), False, set(), None
    for kind, services, places in way:
        if kind == "rest":
            rest = True
        elif kind == "aside":
            aside |= {p for p, _ in services}
        elif kind == "others":
            if last is None or last[0] != "from" or services and set(services) != set(last[1]):
                return None
            rules |= {(False, p, k, "") for p, k in last[1]}
        else:
            if kind == "alone" and any(k in ("open", "from", "only") for k, *_ in way):
                pass  # "block all but ssh, and open https": both stay open
            rules |= _rules(kind, services, places)
            rest = rest or kind in ("alone", "alone_from")
        last = (kind, services, places)
    if not rules or any((not ok, p, k, a) in rules for ok, p, k, a in rules) or aside & {p for _, p, _, _ in rules} or rest and aside:
        return None  # said both ways; or "close all but http, not ssh": closed with the rest, or left alone?
    if any(ok and not no and a and b and p in (q, q or p) and l in (k, "any") and _inside(a, b) for ok, p, k, a in rules for no, q, l, b in rules):
        return None  # let in from an address of a network that is refused: which of the two wins depends on the order
    return frozenset(rules), rest, frozenset(aside)


def _inside(a, b):
    a, b = ipaddress.ip_network(a, strict=False), ipaddress.ip_network(b, strict=False)
    return a.version == b.version and a.subnet_of(b)


def _targets(f):
    """The firewalls and the machines a request names, when they are more than one: commands are written for one."""
    linux, windows = r"\b(ufw|iptables|nft|firewalld|firewall-cmd)", r"\bwindows\b|\bnetsh\b|\bpowershell\b"
    walls = sorted({"firewalld" if m == "firewall-cmd" else m for m in re.findall(linux, f)} | ({"windows"} if re.search(windows, f) else set()))
    systems = sorted(set(re.findall(r"\b(debian|ubuntu|centos|rhel|fedora|raspbian|proxmox|rocky|alma|arch|macos)", f)))
    versions = sorted(set(re.findall(r"\b((?:debian|ubuntu|centos|rhel|fedora|proxmox|windows(?: server)?) \d+(?:\.\d+)?)\b", f)))  # two versions, two machines
    if "windows" in walls and (systems or re.search(r"\blinux\b", f)):
        walls.append(systems[0] if systems else "linux")
    machines, end = [], -9
    for m in re.finditer(rf"\b(?:on|sur|sous|under|into) ((?:(?:my|the|this|mon|ma|le|la|ce|cette|un|une|an|a) )?(?:(?:{SYSTEM}|\w+) )?(?:server|serveur|vps|nas|box|pi|laptop|desktop|pc|homelab|machine|host|hote|poste)\b|{SYSTEM}\b)", f):
        if m.start() - 1 > end:  # "sur mon serveur sous debian" is one machine, said twice
            machines.append(m[1])
        end = m.end()
    return next((", ".join(x) for x in (walls, systems, versions, sorted(set(machines))) if len(x) > 1), "")


def _net(a):
    return a and str(ipaddress.ip_network(a, strict=False))


def _plain(question):
    from vint.host import ask
    f = " " + re.sub(r"\s+", " ", sub.without_versions(fold(question))) + " "
    f = ask.ASSUMED.sub(" ", f)
    f = re.sub(r"\b(rules?|comm?ands?) that (?:lets|allows)\b", r"\1 to allow", ask.THIS_BOX.sub(" ", f))
    f = PURPOSE.sub(" ", f)
    f = ask.TOWARDS.sub(" ", ask.NETWORK_IS.sub(" ", f))
    f = re.sub(rf"\b{WALLS} {ask.IN_PLACE}", " , ", f) if re.search(rf"\b{WALLS} {ask.IN_PLACE}", f) else f
    for rx, to in FRAMES:
        f = re.sub(rx, to, f)
    f = re.sub(r"\s+", " ", f)
    for rx, to in BEFORE:
        f = re.sub(rx, to, f)
    f = END_WALL.sub(" ", f)
    while (g := START.sub(" ", START_WALL.sub(" ", f))) != f:
        f = g
    return re.sub(r"\s+", " ", f).strip()


@functools.lru_cache(maxsize=256)
def meanings(question):
    """(the set of meanings a request has, the words that stopped the reading)."""
    from vint.host.wall import EXAMPLE_LAN
    f = _plain(question)
    row, unknown = _signs(f, EXAMPLE_LAN)
    if unknown:
        return frozenset(), unknown
    while row and row[-1][0] in (",", "THEN", "IN"):
        row.pop()
    while row and row[0][0] == ",":
        row.pop(0)
    row = _tidy(row)
    if len(row) > 40:
        return frozenset(), f
    return frozenset(m for way in _cut(row, 0, None) if way and (m := _meaning(way))), f


def doubt(question, policy):
    """"" when this reader finds the rules of the policy and no others; what to ask about otherwise."""
    if more := _targets(fold(question)):
        return Apart(more)
    found, words = meanings(question)
    if len(found) != 1:
        return words
    rules, rest, aside = next(iter(found))
    same = ({(ok, p, k, _net(a)) for ok, p, k, a in rules} == {(r.allow, r.port, r.proto, _net(r.source)) for r in policy.rules} and rest == policy.refuse_rest
            and aside == {s.port for s in policy.untouched})
    return "" if same else words


SSH_ON = r"(?:ssh|sshd) (?:is |est |runs |listens |tourne |ecoute )?(?:on|sur) (?:port |le port )?(\d{1,5})"
SAFE = (r"(?:without|sans) (?:locking (?:me|myself) (?:out|off)|losing|getting locked out|being locked out|cutting (?:me|myself) off|cutting|(?:me )?couper|perdre|me bloquer|m'enfermer)"
        r"(?: (?:of|from|de))?(?: (?:my |the |mon |l'|le )?(?:ssh(?: access)?|acces ssh|access|acces|connection))?(?: (?:on|sur) (?:port |le port )(\d{1,5}))?")
TURNED_ON = re.compile(
    rf"(?:if i |si je )?(?:ON)(?:,? (?:over|via|through|en|par) ssh)?(?:,? {SAFE})?(?:(?: (?:with|avec|and allow|et autorise)) (?:ssh)(?: (?:only|seulement))?(?: (?:from|depuis) ({A}))?(?:,? {SAFE.replace('(?P', '(?:')})?)?"
    rf"(?:,? (?:and |et |my |mon )?{SSH_ON})?(?:,? (?:am i (?:gonna |going to )?|will i |will it |je vais |vais-je )(?:lock|cut|me couper|me bloquer|m'enfermer)(?: (?:myself|me))?(?: (?:out|off))?)?[\s.?!]*")


def doubt_turning_on(question, policy):
    """The same for "enable ufw", which closes all but SSH: nothing else may be said there."""
    from vint.host import ask
    f = _plain_on(question, ask)
    m = TURNED_ON.fullmatch(f)
    if not m:
        return f.replace("ON", "").strip() or question
    ports = {int(g) for g in (m.group(1), m.group(3), m.group(4)) if g}
    want = {(True, ports.pop() if ports else 22, "tcp", m.group(2) or "")}
    return "" if not ports and want == {(r.allow, r.port, r.proto, r.source) for r in policy.rules} else f.replace("ON", "").strip()


def _plain_on(question, ask):
    f = re.sub(r"\s+", " ", sub.without_versions(fold(question)))
    f = ask.TURN_ON.sub(" ON ", f)
    for rx, to in FRAMES:
        f = re.sub(rx, to, f)
    while (g := START.sub(" ", f)) != f:
        f = g
    return re.sub(r"\s+", " ", f).replace(" ,", ",").strip(" ,.?!")
