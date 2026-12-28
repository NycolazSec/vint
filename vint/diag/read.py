"""What a message says about a machine's network settings: each address and what it is, and the rest.

roles() names each IPv4 address by the words just before it: the machine, its gateway, a DNS server or a
mask. settings() gathers them, with whether the settings are to be judged ("pas d'Internet, pourquoi ?")
and whether another calculation is asked instead ("quelle est l'adresse de broadcast ?"), and with what
else the message tells: the symptoms ("je joins le réseau local, pas Internet"), the tests already run
and their result (a pasted ping or nslookup, "la passerelle ne répond pas au ping"), the routes (a pasted
`ip route` or `route print`), the system when it is said or shown. The tests' and the tables' addresses
are taken out before the roles are read, so that they are never mistaken for the machine's own.
"""
import ipaddress
import re
from dataclasses import dataclass, field

from vint.diag import systems
from vint.family import fold
from vint.solve import netcalc as N
from vint.solve.base import Q

SPECIFIC = [("gateway", r"passerelle|gateway|\bgw\b|route par defaut|default route|routeur|router|\bbox\b"),
            ("dns", r"\bdns\b|serveur de noms|resolveur|resolver|name ?server"),
            ("mask", r"masque|\bmask\b|netmask"),
            ("other", r"\bbrd\b|\bbroadcast\b|serveur dhcp|dhcp server|serveur wins|wins server")]  # in an output: not the machine's own
HOST = r"adresse|address|\bip\b|ipv4|\bpc\b|poste|ordinateur|computer|machine|laptop|portable|serveur|server|station"
CLAUSE = r"[,;!?()]|\.\s|\s-\s|\bet\b|\band\b|\bmais\b|\bbut\b"
SYMPTOM = (r"\bprobleme|\brien ne (?:marche|fonctionne|passe)\b|\bnothing works|\bsouci|\bpanne|\berreur|\bn'arriv(?:e|ent|ons|ez) pas|\bne (?:marche|fonctionne|passe|repond) (?:pas|plus)|\bpas (?:d'|acces a |a )?internet"
           r"|\bimpossible d|\bdepann|\bconflit|\bse deconnect|\bcoupe|\bwrong\b|\bproblem|\bissues?\b|\bcan(?:'t|not)\b|\bunable\b|\bdoes ?n[o']t work"
           r"|\bnot working|\btroubleshoot|\bconflict|\bdisconnect|\bno internet|\bwon'?t\b")  # something does not work
DIAG = SYMPTOM + (r"|\bpourquoi\b|\bque faire|\bcomment (?:je |on |puis-je |peut-on |dois-je |faire pour )?(?:le |la |l'|les )?(?:resou|corrig|repar|regl)\w*|\bdiagnos"
                  r"|\bcorrecte?s?\b|\bbonne config|\bc'est bon\b|\best-ce (?:bon|normal|juste)\b|\bnormal\s*\?|\bvalides?\b|\bincoheren|\bquel est le (?:probleme|souci)"
                  r"|\bwhy\b|\bfix\b|\bcorrect\b|\bvalid\b|\bis (?:this|it|that|my [\w ]{1,20}) (?:right|ok|okay|fine|normal)\b|\bwhat(?:'s| is) wrong\b")  # or the settings are to be judged


SPECIFIC_GATEWAY = r"passerelle|\bgateway\b"


def roles(q):
    """Each IPv4 address with what the question calls it: ("gateway"|"dns"|"mask"|"host"|None, ip, prefix).

    The name is read in the clause just before the address ("Passerelle : 192.168.2.1", "la passerelle
    a l'adresse 10.0.0.1"); a gateway, a DNS server or a mask named there wins over a mere "adresse"."""
    out, last = [], 0
    for m in N.CIDR.finditer(q.text):
        if m.group(1) == "0.0.0.0" and m.group(2) == "0" and not re.search(HOST + r"\W*$", q.fold[last:m.start()]):
            continue  # every address there is, or the default route: no machine's own
        clause = re.split(CLAUSE, q.fold[last:m.start()])[-1]
        if not clause.strip(" :=") and last:  # "Passerelle :" then the value
            clause = q.fold[last:m.start()]
        found = [(x.end(), role) for role, p in SPECIFIC for x in re.finditer(p, clause)]
        role = max(found)[1] if found else "host" if re.search(HOST, clause) else None
        if role == "mask" and m.group(2) is None and not m.group(1).startswith("255.") and re.search(r"(?:masque|\bmask|netmask)\W*(?:(?:en|de|of|is|est|a)\W+)?/\s?\d{1,2}(?!\d)", clause):
            role = None  # "avec un masque /23 est-ce que 192.168.1.250...": the mask is given, this is an address
        if re.search(r"\binterfaces?\s*(?:[\w/.-]+\s*)?[:=]?\s*$", clause):
            role = "host"  # "Routeur Cisco : interface Gi0/0 10.0.0.2/30": the device's own address
        # Carry the DNS label only across an explicit list separator: "DNS 8.8.8.8, 1.1.1.1", "… / 1.1.1.1",
        # "… ; 1.1.1.1", "… ou 1.1.1.1"; a name before the next address ("et IP 10.0.0.8") stops it.
        gap = q.fold[last:m.start()].strip()
        if (role is None and m.group(2) is None and out and out[-1][0] == "dns"
                and (re.fullmatch(r"(?:[,;/|]|[,;]?\s*(?:et|and|ou|or))", gap) or not gap)):  # or nothing between: ipconfig's next line, "DNS 8.8.8.8 8.8.4.4"
            role = "dns"
        if role is None and m.group(2) is None and out and out[-1][0] == "gateway" and re.fullmatch(r"(?:ou|or)", gap):
            role = "gateway"  # "passerelle 192.168.1.1 ou 192.168.1.254": two candidates, not a second machine
        if role in (None, "host"):
            after = re.match(r"\s*(?:comme|en|as|en tant que|pour)\s+(?:(?:le|la|l'|un|une|the|a)\s*)?(serveur dns|dns|passerelle|gateway|routeur par defaut|default gateway)\b", q.fold[m.end():m.end() + 40])
            if after:
                role = "dns" if "dns" in after.group(1) else "gateway"
        if role is None and m.group(2) is None and N.is_mask(m.group(1)) is not None and m.group(1).startswith("255."):
            role = "mask"
        if role is None and m.group(2) and int(m.group(2)) < 31 and re.search(r"\b(?:reseaux?|sous-reseaux?|networks?|subnets?|plages?|ranges?|lans?|blocs?|blocks?|(?:de)?coup(?:e|er|ez|es)|divis\w*|split|cut)\W*(?:(?:en|de|of|is|est)\W*)?$", clause) \
                and str(N.net_of(m.group(1), int(m.group(2))).network_address) == m.group(1):
            role = "network"  # "le réseau 10.0.0.0/24 est lent": a network, no machine's address
        if role is None and m.group(2) and int(m.group(2)) < 31 and not re.search(SPECIFIC_GATEWAY, q.fold) and str(N.net_of(m.group(1), int(m.group(2))).network_address) == m.group(1):
            role = "network"  # "docker created a 172.17.0.0/16", "work pushed 192.168.48.0/20 over the vpn": written as networks are, and no gateway beside
        out.append((role, m.group(1), int(m.group(2)) if m.group(2) else None))
        last = m.end()
    return out


def special(ip, fr):
    """Why an address cannot be a machine's own, or None."""
    a = ipaddress.ip_address(ip)
    if a.is_link_local:
        return ("adresse automatique (APIPA, RFC 3927) : la machine n'a pas reçu d'adresse du serveur DHCP" if fr else
                "automatic address (APIPA, RFC 3927): the machine got no address from the DHCP server")
    if a.is_loopback:
        return "adresse de bouclage : elle ne sort jamais de la machine" if fr else "loopback address: it never leaves the machine"
    if a.is_unspecified:
        return "0.0.0.0 veut dire « pas d'adresse »" if fr else "0.0.0.0 means “no address”"
    if a.is_multicast:
        return "adresse de multidiffusion (224.0.0.0/4) : elle désigne un groupe, pas une machine" if fr else "multicast address (224.0.0.0/4): it names a group, not a machine"
    if int(a) >= int(ipaddress.ip_address("240.0.0.0")):
        return "adresse réservée (240.0.0.0/4 et 255.255.255.255) : aucune machine ne la porte" if fr else "reserved address (240.0.0.0/4 and 255.255.255.255): no machine has it"
    return None


@dataclass
class Route:
    dest: str  # "default", or an address the route leads to
    via: str = None  # the next hop
    onlink: bool = False  # the destination is reached on the interface, without being in its network
    dev: str = None  # the interface (Linux, macOS) or the machine's address on it (Windows)
    metric: int = None  # the lower wins between two routes to the same destination


@dataclass
class Observation:
    test: str  # "ping" or "dns"
    target: str  # an address, or "gateway" when the message names the device and not its address
    ok: bool  # it answered
    unreachable: bool = False  # "Network is unreachable": the system has no route to the target at all
    # ping, dns, arp (the target's physical address is known), trace (hops: the addresses that answered, None
    # for "* * *"), port (a TCP connection: detail "refused" or "timeout"), router (the box's own status lights)
    no_arp: bool = False  # "Destination Host Unreachable": the target does not answer on the link (ARP)...
    by: str = None  # ...said by this address: the machine itself when it is its own link (vint/diag/reason.py)
    hops: list = None
    port: int = None
    detail: str = ""


@dataclass
class Settings:
    roles: list  # what roles() read
    hosts: list  # [(ip, prefix)]: the machine first
    gateways: list  # [(ip, prefix)]
    dns: list  # [ip]
    masks: list  # [ip]
    judged: bool  # a symptom, "pourquoi", "est-ce correct"...: the settings are to be judged
    symptom: bool  # something does not work
    calculation: bool  # another calculation is asked: a broadcast address, a count of hosts
    symptoms: dict = field(default_factory=dict)  # internet_ko, lan_ok, names_ko, intermittent -> the words used
    routes: list = field(default_factory=list)  # what a routing table or a sentence shows
    routes_known: bool = False  # a complete IPv4 table, required for negative evidence
    routes_table: bool = False  # at least a fragment of routing information
    observations: list = field(default_factory=list)  # the tests the user ran, with their result
    system: str = None  # vint/diag/systems.py: only when the message says it or shows its output
    shared: bool = False  # VRRP, keepalived, a virtual address: one address may be shared on purpose
    no_gateway_route: bool = False  # explicit statement about this destination alone

    @property
    def routes_state(self):
        return "complete" if self.routes_known else "partial" if self.routes_table else "unknown"

    @property
    def missing_default(self):
        return self.routes_known and not any(r.dest == "default" for r in self.routes)


SYMPTOMS = {
    "intermittent": r"\bse deconnect\w*|\bdeconnexions?\b|\bcoupures?\b|\bintermittent\w*|\bpar moments\b|\bde temps en temps\b|\bsans arret\b|\bdisconnect\w*|\bdrops? out\b",
    "slow": r"\blent(?:e|es|s|eur)?\b|\b(?:met|mettent|prend|prennent) (?:du|un temps|beaucoup de|longtemps)\b|\bslow\w*|\btakes? (?:a long time|ages|forever|long)\b|\bsluggish",
}
WORKING = ("lan_ok", "internet_ok", "names_ok")
SHARED = r"\bvrrp\b|\bhsrp\b|\bcarp\b|\bkeepalived\b|adresse (?:ip )?virtuelle|virtual (?:ip|address)|\bvip\b|\bcluster\b|haute disponibilite|high availability|\banycast\b"

IPX = r"\d{1,3}(?:\.\d{1,3}){3}"
UNREACHABLE = r"network is unreachable|reseau (?:est )?inaccessible|general failure|defaillance generale|transmit failed|echec de la transmission"
TIMEOUT = (r"request timed out|request timeout|delai d'attente de la demande depasse|100(?:[.,]0)?\s?% (?:packet )?loss|perte 100|\(perte 100|recus = 0|received = 0|\b0 received|\b0 packets received"
           r"|destination host unreachable|hote de destination inaccessible|impossible de joindre|could not find host|host is down")
# The machine itself says the target is not on its link: no answer to its ARP requests ("From <the machine>
# icmp_seq=1 Destination Host Unreachable", macOS "sendto: Host is down")
NO_ARP = rf"(?:^|\n)\s*(?:from|reply from|reponse de) ({IPX})\s*:?\s*(?:icmp_seq=\d+ )?(?:destination host unreachable|impossible de joindre l'hote de destination|hote de destination inaccessible)|sendto: host is down"
SAID_KO = (r"\bne (?:repond|marche|passe|fonctionne)\w* (?:pas|plus)|\bn'(?:aboutit|arrive) pas|\bechou\w*|\btime ?out\b|\bexpire\w*|\baucune reponse|\bpas de reponse|\bperdu\w*"
           r"|\bdoes ?n.t (?:work|reply|respond|answer|go through)|\bfails?\b|\bfailed\b|\bno (?:reply|response|answer)\b|\bnot (?:reply|respond|answer)\w*")
SAID_OK = r"\brepond\w*|\bmarche\b|\bpasse\b|\bfonctionne\b|\breussi\w*|\bok\b|\bworks?\b|\breplies\b|\banswers\b|\bresponds?\b|\bsucceed\w*|\bgoes through\b"
PING = r"\bping(?:s|e|es|ent|er|ue|ues|uent|uer|ing|ed)?\b"
OTHER_COMMAND = (r"\b(?:nslookup|dig|traceroute|tracert|tracepath|mtr|curl|wget|telnet|ssh|route print|netstat|ipconfig|ifconfig|test-netconnection)\b"
                 r"|\bnc -|\bip (?:neigh|route|addr|a|r)\b|\barp -a\b")
DEVICE = r"(?:la |le |ma |mon |sa |the |my )?(passerelle|gateway|routeur|router|box)\b"
MODAL = r"(?:peux|peut|pouvons|pouvez|peuvent|parvien[st]|parviennent|parvenons|parvenez)"
CANNOT = (rf"\b(?:(?:n')?arriv(?:e|ent|ons|ez)|(?:ne )?{MODAL}) (?:toujours )?(?:pas|plus|jamais)(?: a)?\s*$"
          r"|\bwhy (?:can't|couldn't) (?:i|we)\s*$"
          r"|\b(?:impossible d[e']|can(?:'t|not| not| no longer)|(?:unable|not able) to|could(?:n't| not)|fail(?:s|ed)? to)\s*$")
CAN = rf"\b(?:arriv(?:e|ent|ons|ez) a|{MODAL}(?: a)?|can|(?:am|is|are) able to)\s*$"

# Only match a modal immediately before its verb, or a status immediately after its subject.
ACTIONS = {
    "internet": r"\b(?:(?:acceder|aller|(?:me |se |nous )?connecter|sortir|naviguer) (?:a |sur |vers )?(?:l')?internet|sortir du reseau"
                r"|(?:reach|access|get to|get on|connect to|browse) (?:the )?internet|browse|naviguer)\b",
    "names": r"\b(?:resoudre (?:les |des |un )?noms?|resolve)\b",
    "lan": r"\b(?:reach|ping|see|access|joindre|atteindre|pinguer) (?:the |my |les |le )?(?:other |autres )?"
           r"(?:lan|local network|computers|machines|pcs|devices|reseau local|postes)\b",
}
SUBJECT = r"\b(internet(?: access| connection)?|(?:la )?navigation|browsing|lan|reseau local|local network|dns|(?:name )?resolution(?: des noms)?|noms?(?: de domaine)?|names?|(?:web ?)?sites?|(?:web )?pages?)\b"
PREDICATE = (r"(?:se )?(?:resolv\w*|resout|charg\w*|s'ouvr\w*|s'affich\w*|fonctionne\w*|marche\w*|passe|repond\w*)"
             r"|(?:work|load|open|resolve|respond|show)(?:s|ing)?")
NEGATIVE = (rf"(?:{SAID_KO})|(?:ne )?(?:{PREDICATE})(?:-(?:t-)?(?:il|elle)s?)? (?:toujours |encore )?(?:pas|plus|jamais)\b"
            rf"|(?:do(?:es)? ?n[o']t|won'?t|will not|isn'?t|is not|not|stopped|no longer) (?:{PREDICATE})\b"
            r"|(?:est |is )?(?:ko|down|inaccessible|indisponible|en panne|coupee?|introuvables?)\b")
POSITIVE = rf"(?:{SAID_OK})|(?:est |is |are )?(?:{PREDICATE}|ok|up|available|disponible)\b"
NO_INTERNET = (r"\b(?:pas|plus|sans|aucun) (?:d'|d |de connexion a |d'acces a |acces a |a |sur )?(?:l')?internet\b"
               r"|\b(?:no(?: more)?|not|lost|without) (?:access to |to )?(?:the )?internet\b")
LAN = (r"\b(?:joins|joint|joignent|atteins|atteint|communique(?:nt)?|pingue(?:nt)?|vois|accede(?:nt)?) (?:bien |toujours )?"
       r"(?:les |mes |aux |a mes |a d'autres |d'autres |avec les |avec mes )?(?:autres )?"
       r"(?:machines|ordinateurs|postes|appareils|pc|imprimantes?|nas|serveurs|reseau local)\b")


def assertions(g):
    """Keep the premise of a request for help, preserving offsets for pasted results."""
    quoted = r'«[^»]*»|“[^”]*”|"[^"]*"|(?<!\w)[\x27‘](?!\w+[\x27’]\s+\d)[^\n]*?[\x27’](?!\w)'
    # "Si, ..." is an answer. After "si ...," the main clause can report a result.
    conditional = r"\b(?:si(?=[ \t]+[^\s,;.!?])|if)\b(?:[^,;.!?\n]|\.(?=\d))*"
    uncertain = r"\b(?:whether|supposons que|imaginons que|imagine that|suppose that|hypothese|hypothetically|peut-etre que|maybe)\b(?:[^.!?\n]|\.(?=\d))*"
    start = r"(?:^|(?<=[,;!?])|(?<=\.)(?!\d))"  # never restart inside an address
    closed = rf"{start}[ \t]*(?:est-ce que|est-il|y a-t-il|is|does|do|can|could)\b(?:[^;.!?\n]|\.(?=\d))*\?"
    premise = r"(?:pourquoi|comment|que faire quand|why|how come|how do i fix|what (?:should i do|do i do|to do) when)\b[ \t]+[^\s?]"
    question = rf"{start}(?![ \t]*{premise})(?:[^,;.!?\n]|\.(?=\d))+\?"
    # "je veux que les caméras n'accèdent pas à Internet": what is wanted, not what happens
    wish = r"\b(?:(?:je|on|nous) (?:veux|veut|voulons|voudrais|voudrait|voudrions|souhaite|souhaitons)|j'aimerais|il faut|il faudrait|(?:i|we) (?:want|need|would like)|i'd like)\b(?= (?:que\b|qu'|[^.;!?\n]{0,40}?\bto\b))(?:[^,;.!?\n]|\.(?=\d))*"
    masks = (r"(?m)^[ \t]*>[^\n]*", quoted, wish, conditional, uncertain, closed, question)
    return re.sub("|".join(masks), lambda m: " " * len(m[0]), g)


RULED_OUT = (r"\b(?:ce n'est|c'est|ce n'etait|n'est|it'?s|it is|that'?s|this is|it was) (?:donc |surement |deja |clairement |definitely |surely )?(?:pas|not) (?:un (?:probleme|souci) (?:de |du )|la faute (?:de |du )|(?:a |the )?)?(?:le |the |a )?dns\b"
             r"|\b(?:it )?isn'?t (?:a |the )?dns\b|\bdns (?:est |is )?(?:deja )?(?:ecarte|exclu|elimine|hors de cause|ruled out)\b")


def symptoms(g):
    """Read each predicate independently. A bare infinitive reports no outcome."""
    found = {}
    web_failure = None

    def add(kind, ok, words):
        if kind == "lan" and not ok:
            return  # no LAN failure category
        found[kind + ("_ok" if ok else "_ko")] = words.strip()

    for clause in re.split(CLAUSE + r"|\n|\b(?:however|pourtant|alors que|whereas)\b", g):
        clause = " ".join(clause.split())
        for code, rx in SYMPTOMS.items():
            if m := re.search(rx, clause):
                found[code] = m[0]
        if m := re.search(NO_INTERNET, clause):
            add("internet", False, m[0])
        if m := re.search(r"\b(?:je navigue|j'accede a internet|je vais sur internet|j'ai (?:acces a )?internet|(?:i|we) have (?:internet|access to the internet))\b", clause):
            add("internet", not re.match(r" (?:pas|plus)\b", clause[m.end():]), m[0])
        if m := re.search(RULED_OUT, clause):
            add("names", True, m[0])  # "ce n'est pas le DNS": the user sets it aside, and reports no fault there
        elif m := re.search(r"\b(?:ne navigue (?:pas|plus)|(?:pas|plus|not|no) (?:de |le |the )?dns)\b", clause):
            add("names" if "dns" in m[0] else "internet", False, m[0])
        if m := re.search(LAN, clause):
            add("lan", True, m[0])
        for kind, rx in ACTIONS.items():
            for m in re.finditer(rx, clause):
                before = clause[max(0, m.start() - 60):m.start()]
                neg = re.search(CANNOT + r"|\b(?:pas|not|plus)(?: a)?\s*$", before)
                modal = neg or re.search(CAN, before)
                if modal:
                    add(kind, not neg, before[modal.start():] + m[0])
        for m in re.finditer(SUBJECT, clause):
            tail = clause[m.end():m.end() + 80].lstrip(" :")
            tail = re.sub(r"^(?:still|toujours) ", "", tail)
            negative_subject = re.search(r"\b(?:no|aucune?|why (?:do|does)n't(?: the| my)?) $", clause[max(0, m.start() - 24):m.start()])
            status = re.match(NEGATIVE, tail)
            neg = bool(status or negative_subject)
            status = status or re.match(POSITIVE, tail)
            if not status:
                continue
            subject = m[0]
            if subject.startswith("internet") or subject == "browsing" or "navigation" in subject:
                kind = "internet"
            elif subject in ("lan", "local network", "reseau local"):
                kind = "lan"
            elif "site" in subject or "page" in subject:
                if neg:
                    web_failure = clause
                    continue
                kind = "internet"
            else:
                kind = "names"
            add(kind, not neg, (negative_subject[0] if negative_subject else "") + subject + " " + status[0])
    # Failed page loads are a clue about DNS only in the absence of a direct result.
    if web_failure and "names_ok" not in found:
        found.setdefault("names_ko", web_failure)
    return found


def _same(text):
    """The text folded, at the same positions."""
    g = fold(text)
    return g if len(g) == len(text) else text.lower()


def _complete_table(g, rows):
    """Require a full-list command or IPv4 section, followed by recognized rows.
    A filtered command, a header alone or a visibly shortened paste cannot prove absence.
    """
    headers = {
        "linux": r"\bip (?:-4 )?route(?: show| list)?(?: donne)?\s*:?$",
        "windows": r"^(?:active routes|itineraires actifs)\s*:$",
        "macos": r"^internet:$",
    }
    if re.search(r"\.{3}|…|\b(?:extrait|partiel\w*|tronqu\w*|excerpt|partial|truncated|omitted)\b", g):
        return False
    system, seen = None, False
    offset = 0
    for raw in g.splitlines(keepends=True):
        line = raw.strip()
        if seen and (not line or re.match(rf"{PING}|{OTHER_COMMAND}", line)):
            break
        if offset in rows:
            if rows[offset] != system:
                return False
            seen = True
        elif header := next((name for name, rx in headers.items() if re.search(rx, line)), None):
            system = header
        elif system and line and not re.match(r"^(?:=+|destination\b|network destination\b|adresse reseau\b)", line):
            if re.match(r"^(?:[$#>]|internet6:|ipv6 route table|persistent routes|itineraires persistants)", line):
                break
            return False  # unrecognized row
        offset += len(raw)
    return seen


def _routes(g, s, blank):
    """What a routing table (ip route, route print, netstat -rn) or a sentence says of the routes."""
    rows = {}
    for m in re.finditer(rf"^[ \t]*(?:default|0\.0\.0\.0/0) (?:via ({IPX})|(?=dev \S))([^\n]*)$", g, re.M):
        dev, metric = re.search(r"\bdev (\S+)", m.group(2)), re.search(r"\bmetric (\d+)", m.group(2))
        s.routes.append(Route("default", m.group(1), not m.group(1) or "onlink" in m.group(2), dev.group(1) if dev else None, int(metric.group(1)) if metric else 0))
        rows[m.start()] = "linux"
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*({IPX})(/\d{{1,2}})?[ \t]+(?:via ({IPX}) )?dev \S+(?=[ \t]|$)(?![^\n]*\b(?:lladdr|reachable|stale|delay|probe|failed|incomplete|permanent|noarp)\b)[^\n]*$", g, re.M):
        if m.group(2) in (None, "/32") and m.group(3) is None:
            s.routes.append(Route(m.group(1), None, True))  # a route to one address, on the link
        rows[m.start()] = "linux"
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*({IPX})[ \t]+({IPX})[ \t]+({IPX}|on-link|sur la liaison)[ \t]+({IPX})[ \t]+(\d+)[ \t]*$", g, re.M):  # route print
        if m.group(1) == "0.0.0.0" and m.group(2) == "0.0.0.0":
            via = m.group(3) if re.fullmatch(IPX, m.group(3)) else None
            s.routes.append(Route("default", via, not via, m.group(4), int(m.group(5))))
        elif m.group(2) == "255.255.255.255" and m.group(3) in ("on-link", "sur la liaison"):
            s.routes.append(Route(m.group(1), None, True))
        rows[m.start()] = "windows"
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*(default|{IPX}(?:/\d{{1,2}})?|\d{{1,3}}(?:\.\d{{1,3}}){{0,2}}(?:/\d{{1,2}})?)[ \t]+({IPX}|link#\d+|[0-9a-f]{{1,2}}(?::[0-9a-f]{{1,2}}){{5}})[ \t]+u[a-z]*\b[^\n]*$", g, re.M):  # netstat -rn
        if m.group(1) == "default":
            via = m.group(2) if re.fullmatch(IPX, m.group(2)) else None
            columns = m[0].split()
            dev = columns[3] if len(columns) > 3 else None
            s.routes.append(Route("default", via, not via, dev or m.group(2)))
        elif re.fullmatch(IPX, m.group(1)) and m.group(2).startswith("link#"):
            s.routes.append(Route(m.group(1), None, True))
        rows[m.start()] = "macos"
        blank.append(m.span())
    s.routes_table = bool(rows or re.search(r"kernel ip routing table|table de routage ipv4|ipv4 route table|itineraires actifs|active routes:|routing tables\s+internet:", g))
    s.routes_known = bool(rows and _complete_table(g, rows))
    for m in re.finditer(rf"\broute (?:explicite |statique |static |onlink |on-link |directe |de lien )?(?:vers |to |pour |towards )(?:la passerelle |the gateway |le routeur |the router )?({IPX})", g):
        s.routes.append(Route(m.group(1), None, True))
        s.routes_table = True
    if re.search(r"\b(?:pas de|aucune|sans|no) routes? (?:explicite |statique |static |onlink |on-link )?(?:vers|to|pour|towards) (?:la passerelle|the gateway|le routeur|the router)\b", g):
        s.no_gateway_route = s.routes_table = True


OUTPUT = (r"bytes from|octets de|reply from|reponse de|icmp_seq|ttl=|statisti|packets transmitted|paquets|request timed out|delai d'attente|unreachable|inaccessible"
          r"|rtt min|minimum =|round trip|duree approximative|^\s*(?:server|serveur|address|adresse|name|nom|non-authoritative|reponse ne faisant pas autorite)\b")


LINE = (r"^[ \t]*(?:\d+ bytes from|reply from|reponse de|from \S+ icmp_seq|pinging \S+ (?:\[\S+\] )?with|envoi d'une requete|ping statistics|statistiques ping|---.*statistics"
        rf"|ping \S+ \({IPX}\)|request timeout for|ping: sendto|ping: connect)")  # lines only a test prints


def _ips(g, a, b, blank, only=None):
    """Blank the addresses between a and b: they are a test's, not the machine's settings."""
    for x in re.finditer(rf"(?<![\d.]){IPX}(?![\d])", g[a:b]):
        if only is None or x.group(0) == only:
            blank.append((a + x.start(), a + x.end()))


def _observations(g, s, blank):
    """The tests the user ran: a pasted ping or nslookup, or "la passerelle ne répond pas au ping"."""
    marks = list(re.finditer(rf"{PING}\s+(?:-\S+\s+\d+\s+)*(?:vers |de |du |sur |to |l'adresse |address )*\(?({IPX})\)?|envoi d'une requete '?ping'?\s+(?:sur |a )?({IPX})", g))
    for i, m in enumerate(marks):
        target = m.group(1) or m.group(2)
        start, end = m.end(), min(marks[i + 1].start() if i + 1 < len(marks) else len(g), m.end() + 700)
        other = re.search(OTHER_COMMAND, g[start:end])
        end = start + other.start() if other else end  # the ping's output stops where another command starts
        window = g[start:end]
        said = re.split(CLAUSE + r"|\n|\.(?!\d)", window)[0][:90]  # not at the dots of an address
        before = g[max(0, m.start() - 40):m.start()]
        blank.append(m.span(1) if m.group(1) else m.span(2))
        _ips(g, start, start + len(said), blank, only=target)
        pos = start
        for line in window.split("\n"):
            if re.search(OUTPUT, line):
                _ips(g, pos, pos + len(line), blank)
            pos += len(line) + 1
        arp = re.search(NO_ARP, window)
        if re.search(UNREACHABLE, window):
            o = Observation("ping", target, False, True)
        elif arp and arp.group(1) != target:
            o = Observation("ping", target, False, no_arp=True, by=arp.group(1))
        elif re.search(rf"(?:bytes from|octets de) {re.escape(target)}\b|(?:reply from|reponse de) {re.escape(target)}\s?:\s?(?:bytes|octets)", window):
            o = Observation("ping", target, True)
        elif re.search(TIMEOUT, window) or re.search(SAID_KO, said) or re.search(CANNOT, before):
            o = Observation("ping", target, False)
        elif re.search(SAID_OK, said) or re.search(CAN, before):
            o = Observation("ping", target, True)
        else:
            continue
        s.observations.append(o)
        but = re.search(rf"^[^.;!?\n]{{0,90}}?\b(?:mais pas|but not)\s+(?:vers |a |sur |to )?({IPX})", window)
        if but:
            s.observations.append(Observation("ping", but.group(1), not o.ok))
            blank.append((start + but.start(1), start + but.end(1)))
    for m in re.finditer(rf"{PING}\s+(?:vers |de |du |sur |to )?{DEVICE}([^.;!?\n]{{0,60}})", g):
        before = g[max(0, m.start() - 40):m.start()]
        said = re.split(CLAUSE, m.group(2))[0]
        if re.search(SAID_KO, said) or re.search(CANNOT, before):
            s.observations.append(Observation("ping", "gateway", False))
        elif re.search(SAID_OK, said) or re.search(CAN, before):
            s.observations.append(Observation("ping", "gateway", True))
    for m in re.finditer(rf"{DEVICE}(?:\s*\(?{IPX}\)?)?\s+(ne |n')?(?:repond|answers|replies|responds|does ?n.t (?:answer|reply|respond))\w*(?: pas| plus)?\s+(?:au |aux |to )(?:pings?|ping)", g):
        s.observations.append(Observation("ping", "gateway", not (m.group(2) or "does" in m.group(0))))
    for line in re.finditer(LINE + r".*", g, re.M):
        _ips(g, line.start(), line.end(), blank)
    starts = [m.start() for m in re.finditer(r"\bnslookup\b", g)]
    for i, a in enumerate(starts):  # each nslookup with its output, up to the next one
        w = "\n".join(g[a:starts[i + 1] if i + 1 < len(starts) else len(g)].split("\n")[:8])
        cmd = re.match(rf"nslookup\s+\S+\s+({IPX})", w)
        _ips(g, a, a + len(w.split("\n")[0]), blank)
        pos = a
        for line in w.split("\n"):
            if re.search(OUTPUT, line):
                _ips(g, pos, pos + len(line), blank)
            pos += len(line) + 1
        target = cmd.group(1) if cmd else "dns"
        if re.search(r"can't find|server can.t find|servfail|no servers could be reached|timed out|time ?out|nxdomain|\bechou\w*|ne repond (?:pas|plus)|\bfails?\b|\bfailed\b", w):
            s.observations.append(Observation("dns", target, False))
        elif re.search(r"\bname:\s|\bnom\s?:\s|\baddress(?:es)?:\s+\d|\brepond\w*|\bmarche\b|\bfonctionne\b|\bworks?\b|\bok\b", w):
            s.observations.append(Observation("dns", target, True))


def _blank(text, spans):
    out = list(text)
    for a, b in spans:
        out[a:b] = " " * (b - a)
    return "".join(out)


HEXMASK = re.compile(r"\bnetmask 0x([0-9a-fA-F]{8})\b")
OTHER_IFACE = rf"^[ \t]*inet ({IPX})(?:/\d+)?[^\n]*\b(?:lo|docker\d*|br-\w+|virbr\d*|veth\w*|cni\d*|flannel[.\w]*)[ \t]*$"  # ip addr: not the machine's link


def _outputs(g, s, blank):
    """Other outputs: arp tables, traceroute, a TCP port test, a Cisco ping or routing table, the box's lights."""
    for m in re.finditer(OTHER_IFACE, g, re.M):
        blank.append(m.span(1))
    for m in re.finditer(rf"^[ \t]*inet ({IPX})\b[^\n]*$", g, re.M):
        if ipaddress.ip_address(m.group(1)).is_loopback:
            _ips(g, m.start(), m.end(), blank)  # ifconfig's lo0, its netmask with it
    # neighbours: Windows and macOS arp -a, Linux ip neigh, Cisco show ip arp
    arp = [(m, bool(m.group(2))) for m in re.finditer(rf"^[ \t]*({IPX})[ \t]+((?:[0-9a-f]{{2}}-){{5}}[0-9a-f]{{2}})?[ \t]*(?:dynamique|statique|dynamic|static)?[ \t]*$", g, re.M)
           if m.group(2) or re.search(r"dynami|stati", m.group(0))]
    arp += [(m, m.group(2) is not None) for m in re.finditer(rf"\(({IPX})\) at (?:([0-9a-f]{{1,2}}(?::[0-9a-f]{{1,2}}){{5}})|\(incomplete\))", g)]
    arp += [(m, m.group(2) is not None and m.group(3) not in ("failed", "incomplete")) for m in re.finditer(
        rf"^[ \t]*({IPX}) dev \S+(?: lladdr ([0-9a-f:]{{17}}))?(?: router)? (reachable|stale|delay|probe|failed|incomplete|permanent|noarp)\b", g, re.M)]
    arp += [(m, m.group(2) != "incomplete") for m in re.finditer(rf"^[ \t]*internet[ \t]+({IPX})[ \t]+\S+[ \t]+([0-9a-f]{{4}}\.[0-9a-f]{{4}}\.[0-9a-f]{{4}}|incomplete)", g, re.M)]
    for m, ok in arp:
        s.observations.append(Observation("arp", m.group(1), ok))
        blank.append(m.span(1))
    # traceroute, tracert
    for m in re.finditer(rf"(?:traceroute to \S+ \(({IPX})\)|tracing route to (?:\S+ \[)?({IPX})|determination de l'itineraire vers (?:\S+ \[)?({IPX})|tracert(?: -d)? ({IPX})|traceroute(?: -n)? ({IPX}))", g):
        target = next(x for x in m.groups() if x)
        hops = []
        for h in re.finditer(rf"^[ \t]*(\d{{1,2}})[ \t]+(.*)$", g[m.end():m.end() + 3000], re.M):
            if int(h.group(1)) != len(hops) + 1:
                break
            ip = re.search(rf"({IPX})", h.group(2))
            hops.append(ip.group(1) if ip and not re.fullmatch(r"[\s*]*(?:request timed out\.?|delai d'attente de la demande depasse\.?)?\s*", h.group(2)) else None)
            if ip:
                blank.append((m.end() + h.start(2) + ip.start(1), m.end() + h.start(2) + ip.end(1)))
        if hops and not any(o.test == "trace" and o.target == target and o.hops == hops for o in s.observations):
            s.observations.append(Observation("trace", target, target in hops, hops=hops))
        _ips(g, m.start(), m.end(), blank)
    # a TCP port: Test-NetConnection, nc, telnet
    for m in re.finditer(rf"(?:computername\s*:\s*\S+\s*)?remoteaddress\s*:\s*({IPX})[\s\S]{{0,400}}?remoteport\s*:\s*(\d+)[\s\S]{{0,400}}?tcptestsucceeded\s*:\s*(true|false)", g):
        s.observations.append(Observation("port", m.group(1), m.group(3) == "true", port=int(m.group(2)), detail="" if m.group(3) == "true" else "failed"))
        _ips(g, m.start(), m.end(), blank)
    for m in re.finditer(rf"connect(?:x)? to ({IPX}) port (\d+) \(tcp\) failed: (connection refused|connection timed out|operation timed out|no route to host)", g):
        s.observations.append(Observation("port", m.group(1), False, port=int(m.group(2)), detail="refused" if "refused" in m.group(3) else "timeout"))
        blank.append(m.span(1))
    for m in re.finditer(rf"(?:ssh|telnet|curl|nc)?:?\s*(?:\(\d+\) )?(?:failed to )?connect(?: to host)? (?:to )?({IPX}) port (\d+)(?: after \d+ ms)?:\s*(connection refused|connection timed out|operation timed out|no route to host|couldn't connect to server)", g):
        if not any(o.test == "port" and o.target == m.group(1) for o in s.observations):  # ssh, curl: the same facts as nc
            s.observations.append(Observation("port", m.group(1), False, port=int(m.group(2)), detail="refused" if "refused" in m.group(3) else "timeout" if "timed out" in m.group(3) else "unreachable"))
        blank.append(m.span(1))
    for m in re.finditer(rf"connection to ({IPX}) (?:port )?(\d+) (?:port )?\[?[^\n]*?succeeded", g):
        s.observations.append(Observation("port", m.group(1), True, port=int(m.group(2))))
        blank.append(m.span(1))
    # Cisco: ping, the default route
    for m in re.finditer(rf"sending \d+, \d+-byte icmp echos to ({IPX})[^\n]*\n[^\n]*\n?\s*success rate is (\d+) percent", g):
        s.observations.append(Observation("ping", m.group(1), int(m.group(2)) > 0))
        _ips(g, m.start(), m.end(), blank)
    for m in re.finditer(rf"gateway of last resort is (?:({IPX}) to network 0\.0\.0\.0|not set)", g):
        if m.group(1):
            s.routes.append(Route("default", m.group(1)))
            blank.append(m.span(1))
        s.routes_table = True
    for m in re.finditer(rf"^[ \t]*s\*[ \t]+0\.0\.0\.0/0 \[\d+/\d+\] via ({IPX})", g, re.M):
        if not any(r.dest == "default" and r.via == m.group(1) for r in s.routes):
            s.routes.append(Route("default", m.group(1)))
        s.routes_table = True
        blank.append(m.span(1))
    # the box's lights or status page, as the user reads them
    if re.search(r"voyants? (?:internet|wan|dsl|adsl|fibre|@|du globe)[^.\n]{0,20}(?:est |sont )?(?:rouges?|eteints?|clignot\w*|orange)|(?:internet|wan|dsl) light[^.\n]{0,15}(?:is )?(?:red|off|blinking|amber)"
                 r"|pas de synchro|no sync|\bwan\b[^.\n]{0,15}\b(?:down|deconnecte|disconnected)|connexion internet[^.\n]{0,20}(?:coupee|interrompue|indisponible)|(?:pppoe|ppp)[^.\n]{0,15}(?:down|failed|echec)", g):
        s.observations.append(Observation("router", "wan", False))
    elif re.search(r"(?:tous les |les )?voyants? (?:sont |est )?(?:verts?|allumes? normalement|normaux)|tout est (?:vert|normal) sur la box|all (?:the )?lights (?:are )?(?:green|normal)|(?:the )?internet light is (?:on|green|white)|wan[^.\n]{0,15}\b(?:up|connecte|connected)\b", g):
        s.observations.append(Observation("router", "wan", True))


def _read_outputs(g, blank):
    found = Settings([], [], [], [], [], False, False, False)
    _routes(g, found, blank)
    _outputs(g, found, blank)
    _observations(g, found, blank)
    return found


def mentions_check(q):
    """A symptom or test mentioned in a follow-up, even if its outcome is hypothetical."""
    if any(q.has(rx) for rx in ACTIONS.values()) or symptoms(q.fold):
        return True
    raw = _same(q.raw)
    if assertions(raw) == raw:
        return False  # settings() has already read all the output
    mentioned = _read_outputs(raw, [])
    return bool(mentioned.observations or mentioned.routes_table)


def settings(q):
    """What the message says, the tests and routing tables taken out first so that their addresses are not
    read as the machine's own settings."""
    raw = HEXMASK.sub(lambda m: "netmask " + ".".join(str(int(m.group(1)[i:i + 2], 16)) for i in (0, 2, 4, 6)), q.raw)  # macOS ifconfig
    q = Q(raw, q.lang) if raw != q.raw else q
    original = _same(raw)
    g = assertions(original)
    blank = []
    found = _read_outputs(g, blank)
    if original != g and any(g[m.start()] == " " for m in re.finditer(IPX, original)):
        # A question or quotation can hide a test target or an entire output line.
        # Exclude its addresses from settings without adopting the result as evidence.
        _read_outputs(original, blank)
    if blank:
        q = Q(_blank(raw, blank), q.lang)
    rs = roles(q)
    found.roles = rs
    found.hosts = [(ip, p) for role, ip, p in rs if role in ("host", None)]
    if len(found.hosts) > 1 and any(not ipaddress.ip_address(ip).is_loopback for ip, _ in found.hosts):
        found.hosts = [(ip, p) for ip, p in found.hosts if not ipaddress.ip_address(ip).is_loopback]  # an output's lo
    found.gateways = [(ip, p) for role, ip, p in rs if role == "gateway"]
    found.dns = [ip for role, ip, _ in rs if role == "dns"]
    found.masks = [ip for role, ip, _ in rs if role == "mask"]
    found.judged = bool(re.search(DIAG, q.fold))
    observed = assertions(_same(q.raw))
    found.symptom = bool(re.search(SYMPTOM, observed))
    found.calculation = bool(any(re.search(p, N.asked(q.text)) for k, p in N.ASK.items() if k != "mask")
                             or re.search(r"\bcombien|how many|how much", N.asked(q.text)))
    found.symptoms = symptoms(observed)
    found.judged = found.judged or bool(set(found.symptoms) - {"lan_ok"})
    found.system = systems.detect(raw)
    found.shared = bool(re.search(SHARED, q.fold))
    return found, q
