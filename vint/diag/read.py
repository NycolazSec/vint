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
            ("mask", r"masque|\bmask\b|netmask")]
HOST = r"adresse|address|\bip\b|ipv4|\bpc\b|poste|ordinateur|computer|machine|laptop|portable|serveur|server|station"
CLAUSE = r"[,;!?()]|\.\s|\s-\s|\bet\b|\band\b|\bmais\b|\bbut\b"
SYMPTOM = (r"\bprobleme|\brien ne (?:marche|fonctionne|passe)\b|\bnothing works|\bsouci|\bpanne|\berreur|\bn'arrive(?:nt)? pas|\bne (?:marche|fonctionne|passe|repond) (?:pas|plus)|\bpas (?:d'|acces a |a )?internet"
           r"|\bimpossible d|\bdepann|\bconflit|\bse deconnect|\bcoupe|\bwrong\b|\bproblem|\bissues?\b|\bcan(?:'t|not)\b|\bunable\b|\bdoes ?n[o']t work"
           r"|\bnot working|\btroubleshoot|\bconflict|\bdisconnect|\bno internet|\bwon'?t\b")  # something does not work
DIAG = SYMPTOM + (r"|\bpourquoi\b|\bque faire|\bcomment (?:le |la |l'|les )?(?:resoudre|corriger|reparer|regler)|\bdiagnos|\bcorrecte?s?\b|\bbonne config"
                  r"|\bvalides?\b|\bincoheren|\bwhy\b|\bfix\b|\bcorrect\b|\bvalid\b")  # or the settings are to be judged


def roles(q):
    """Each IPv4 address with what the question calls it: ("gateway"|"dns"|"mask"|"host"|None, ip, prefix).

    The name is read in the clause just before the address ("Passerelle : 192.168.2.1", "la passerelle
    a l'adresse 10.0.0.1"); a gateway, a DNS server or a mask named there wins over a mere "adresse"."""
    out, last = [], 0
    for m in N.CIDR.finditer(q.text):
        clause = re.split(CLAUSE, q.fold[last:m.start()])[-1]
        if not clause.strip(" :=") and last:  # "Passerelle :" then the value
            clause = q.fold[last:m.start()]
        found = [(x.end(), role) for role, p in SPECIFIC for x in re.finditer(p, clause)]
        role = max(found)[1] if found else "host" if re.search(HOST, clause) else None
        if re.search(r"\binterfaces?\s*(?:[\w/.-]+\s*)?[:=]?\s*$", clause):
            role = "host"  # "Routeur Cisco : interface Gi0/0 10.0.0.2/30": the device's own address
        # Carry the DNS label only across an explicit list separator: "DNS 8.8.8.8, 1.1.1.1", "… / 1.1.1.1",
        # "… ; 1.1.1.1", "… ou 1.1.1.1"; a name before the next address ("et IP 10.0.0.8") stops it.
        gap = q.fold[last:m.start()].strip()
        if (role is None and m.group(2) is None and out and out[-1][0] == "dns"
                and re.fullmatch(r"(?:[,;/|]|[,;]?\s*(?:et|and|ou|or))", gap)):
            role = "dns"
        if role is None and m.group(2) is None and N.is_mask(m.group(1)) is not None and m.group(1).startswith("255."):
            role = "mask"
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


@dataclass
class Observation:
    test: str  # "ping" or "dns"
    target: str  # an address, or "gateway" when the message names the device and not its address
    ok: bool  # it answered
    unreachable: bool = False  # "Network is unreachable": the system has no route to the target at all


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
    routes_known: bool = False  # a routing table was given, or "pas de route vers la passerelle"
    observations: list = field(default_factory=list)  # the tests the user ran, with their result
    system: str = None  # vint/diag/systems.py: only when the message says it or shows its output
    shared: bool = False  # VRRP, keepalived, a virtual address: one address may be shared on purpose


SYMPTOMS = {
    "internet_ko": r"\bpas (?:d'|d |acces a |a |sur )?internet\b|\b(?:acceder|aller|me connecter|sortir) (?:a |sur |vers )?internet\b|\binternet ne (?:marche|fonctionne|passe)"
                   r"|\bsortir du reseau\b|\bno internet\b|\bnot (?:the |to the )?internet\b|\bcan(?:'t|not) (?:reach|access|get to|get on) the internet|\binternet (?:does ?n.t|is not|isn.t) work",
    "lan_ok": r"\b(?:je |j'|on )?(?:joins|joint|joignent|atteins|atteint|communique|pingue|vois|accede)\w* (?:bien |toujours )?(?:les |mes |aux |a mes |a d'autres |d'autres |avec les |avec mes )?"
              r"(?:machines|ordinateurs|postes|appareils|pc|imprimantes?|nas|serveurs)\b[^.?!]{0,30}|\breseau local (?:marche|fonctionne)|\ble lan (?:marche|fonctionne)"
              r"|\bcan (?:reach|ping|see|access) (?:the |my |other )?(?:lan|local network|computers|machines|pcs|devices)\b|\b(?:lan|local network) works",
    "names_ko": r"\b(?:les noms|noms de domaine|les sites|la resolution|le dns)\b[^.?!]{0,30}\b(?:ne (?:se )?(?:resolv|resou|marche|repond|charge|s'affich|s'ouvr)\w*|echou\w*|introuvable)"
                r"|\bnames? (?:do ?n.t|does ?n.t|fail to|won'?t) resolve|\bcan(?:'t|not) resolve|\bdns (?:does ?n.t|is not|isn.t) work",
    "intermittent": r"\bse deconnect\w*|\bdeconnexions?\b|\bcoupures?\b|\bintermittent\w*|\bpar moments\b|\bde temps en temps\b|\bsans arret\b|\bdisconnect\w*|\bdrops? out\b",
}
SHARED = r"\bvrrp\b|\bhsrp\b|\bcarp\b|\bkeepalived\b|adresse (?:ip )?virtuelle|virtual (?:ip|address)|\bvip\b|\bcluster\b|haute disponibilite|high availability|\banycast\b"

IPX = r"\d{1,3}(?:\.\d{1,3}){3}"
UNREACHABLE = r"network is unreachable|reseau (?:est )?inaccessible|general failure|defaillance generale|transmit failed|echec de la transmission"
TIMEOUT = (r"request timed out|delai d'attente de la demande depasse|100(?:[.,]0)?\s?% (?:packet )?loss|perte 100|\(perte 100|recus = 0|received = 0|\b0 received|\b0 packets received"
           r"|destination host unreachable|hote de destination inaccessible|impossible de joindre|could not find host")
SAID_KO = (r"\bne (?:repond|marche|passe|fonctionne)\w* (?:pas|plus)|\bn'(?:aboutit|arrive) pas|\bechou\w*|\btime ?out\b|\bexpire\w*|\baucune reponse|\bpas de reponse|\bperdu\w*"
           r"|\bdoes ?n.t (?:work|reply|respond|answer|go through)|\bfails?\b|\bfailed\b|\bno (?:reply|response|answer)\b|\bnot (?:reply|respond|answer)\w*")
SAID_OK = r"\brepond\w*|\bmarche\b|\bpasse\b|\bfonctionne\b|\breussi\w*|\bok\b|\bworks?\b|\breplies\b|\banswers\b|\bresponds?\b|\bsucceed\w*|\bgoes through\b"
PING = r"\bping(?:s|e|es|ent|er|ue|ues|uent|uer|ing|ed)?\b"
DEVICE = r"(?:la |le |ma |mon |sa |the |my )?(passerelle|gateway|routeur|router|box)\b"
CANNOT = r"(?:je |j'|on )?(?:n'arrive (?:pas|plus) a|ne (?:peux|peut|parviens) (?:pas|plus)(?: a)?|impossible de)\s*$|\bcan(?:'t|not)\s*$|\bunable to\s*$|\bcouldn'?t\s*$"
CAN = r"(?:je |j'|on )?(?:arrive a|peux|peut|parviens a)\s*$|\bcan\s*$|\bi am able to\s*$"


def _same(text):
    """The text folded, at the same positions."""
    g = fold(text)
    return g if len(g) == len(text) else text.lower()


def _routes(g, s, blank):
    """What a routing table (ip route, route print, netstat -rn) or a sentence says of the routes."""
    for m in re.finditer(rf"^[ \t]*default via ({IPX})([^\n]*)$", g, re.M):  # ip route
        s.routes.append(Route("default", m.group(1), "onlink" in m.group(2)))
        s.routes_known = True
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*({IPX})(/\d{{1,2}})?[ \t]+(?:via ({IPX}) )?dev \S+[^\n]*$", g, re.M):
        if m.group(2) in (None, "/32") and m.group(3) is None:
            s.routes.append(Route(m.group(1), None, True))  # a route to one address, on the link
        s.routes_known = True
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*({IPX})[ \t]+({IPX})[ \t]+({IPX}|on-link|sur la liaison)[ \t]+({IPX})[ \t]+\d+[ \t]*$", g, re.M):  # route print
        if m.group(1) == "0.0.0.0" and m.group(2) == "0.0.0.0":
            s.routes.append(Route("default", m.group(3)))
        elif m.group(2) == "255.255.255.255" and m.group(3) in ("on-link", "sur la liaison"):
            s.routes.append(Route(m.group(1), None, True))
        s.routes_known = True
        blank.append(m.span())
    for m in re.finditer(rf"^[ \t]*(default|{IPX}(?:/\d{{1,2}})?|\d{{1,3}}(?:\.\d{{1,3}}){{0,2}}(?:/\d{{1,2}})?)[ \t]+({IPX}|link#\d+|[0-9a-f]{{1,2}}(?::[0-9a-f]{{1,2}}){{5}})[ \t]+[A-Za-z]+\b[^\n]*$", g, re.M):  # netstat -rn
        if m.group(1) == "default" and re.fullmatch(IPX, m.group(2)):
            s.routes.append(Route("default", m.group(2)))
        elif re.fullmatch(IPX, m.group(1)) and m.group(2).startswith("link#"):
            s.routes.append(Route(m.group(1), None, True))
        s.routes_known = True
        blank.append(m.span())
    if re.search(r"kernel ip routing table|table de routage ipv4|ipv4 route table|itineraires actifs|active routes:|routing tables\s+internet:", g):
        s.routes_known = True
    for m in re.finditer(rf"\broute (?:explicite |statique |static |onlink |on-link |directe |de lien )?(?:vers |to |pour |towards )(?:la passerelle |the gateway |le routeur |the router )?({IPX})", g):
        s.routes.append(Route(m.group(1), None, True))
        s.routes_known = True
    if re.search(r"\b(?:pas de|aucune|sans|no) routes? (?:explicite |statique |static |onlink |on-link )?(?:vers|to|pour|towards) (?:la passerelle|the gateway|le routeur|the router)\b", g):
        s.routes_known = True


OUTPUT = (r"bytes from|octets de|reply from|reponse de|icmp_seq|ttl=|statisti|packets transmitted|paquets|request timed out|delai d'attente|unreachable|inaccessible"
          r"|rtt min|minimum =|round trip|duree approximative|^\s*(?:server|serveur|address|adresse|name|nom|non-authoritative|reponse ne faisant pas autorite)\b")


def _ips(g, a, b, blank, only=None):
    """Blank the addresses between a and b: they are a test's, not the machine's settings."""
    for x in re.finditer(rf"(?<![\d.]){IPX}(?![\d])", g[a:b]):
        if only is None or x.group(0) == only:
            blank.append((a + x.start(), a + x.end()))


def _observations(g, s, blank):
    """The tests the user ran: a pasted ping or nslookup, or "la passerelle ne répond pas au ping"."""
    marks = list(re.finditer(rf"{PING}\s+(?:-[a-z]+\s+\d+\s+)*(?:vers |de |du |sur |to |l'adresse |address )*\(?({IPX})\)?|envoi d'une requete '?ping'? (?:sur |a )?({IPX})", g))
    for i, m in enumerate(marks):
        target = m.group(1) or m.group(2)
        start, end = m.end(), min(marks[i + 1].start() if i + 1 < len(marks) else len(g), m.end() + 700)
        window = g[start:end]
        said = re.split(r"[.;!?\n]|\bmais\b|\bbut\b|\bet (?:le|la|un|aussi)\b", window)[0][:90]
        before = g[max(0, m.start() - 40):m.start()]
        blank.append(m.span(1) if m.group(1) else m.span(2))
        _ips(g, start, start + len(said), blank, only=target)
        pos = start
        for line in window.split("\n"):
            if re.search(OUTPUT, line):
                _ips(g, pos, pos + len(line), blank)
            pos += len(line) + 1
        if re.search(UNREACHABLE, window):
            o = Observation("ping", target, False, True)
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
        if re.search(SAID_KO, m.group(2)) or re.search(CANNOT, before):
            s.observations.append(Observation("ping", "gateway", False))
        elif re.search(SAID_OK, m.group(2)) or re.search(CAN, before):
            s.observations.append(Observation("ping", "gateway", True))
    for m in re.finditer(rf"{DEVICE}(?:\s*\(?{IPX}\)?)?\s+(ne |n')?(?:repond|answers|replies|responds|does ?n.t (?:answer|reply|respond))\w*(?: pas| plus)?\s+(?:au |aux |to )(?:pings?|ping)", g):
        s.observations.append(Observation("ping", "gateway", not (m.group(2) or "does" in m.group(0))))
    for m in re.finditer(r"\bnslookup\b[^\n]*(?:\n[^\n]*){0,7}", g):
        w = m.group(0)
        cmd = re.match(rf"nslookup\s+\S+\s+({IPX})", w)
        _ips(g, m.start(), m.start() + len(w.split("\n")[0]), blank)
        pos = m.start()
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


def settings(q):
    """What the message says, the tests and routing tables taken out first so that their addresses are not
    read as the machine's own settings."""
    raw = q.raw
    g = _same(raw)
    found = Settings([], [], [], [], [], False, False, False)
    blank = []
    _routes(g, found, blank)
    _observations(g, found, blank)
    if blank:
        q = Q(_blank(raw, blank), q.lang)
    rs = roles(q)
    found.roles = rs
    found.hosts = [(ip, p) for role, ip, p in rs if role in ("host", None)]
    found.gateways = [(ip, p) for role, ip, p in rs if role == "gateway"]
    found.dns = [ip for role, ip, _ in rs if role == "dns"]
    found.masks = [ip for role, ip, _ in rs if role == "mask"]
    found.judged = bool(re.search(DIAG, q.fold))
    found.symptom = bool(re.search(SYMPTOM, q.fold))
    found.calculation = bool(any(re.search(p, N.asked(q.text)) for k, p in N.ASK.items() if k != "mask")
                             or re.search(r"\bcombien|how many|how much", N.asked(q.text)))
    found.symptoms = {code: m.group(0) for code, rx in SYMPTOMS.items() for m in [re.search(rx, q.fold)] if m}
    found.system = systems.detect(raw)
    found.shared = bool(re.search(SHARED, q.fold))
    return found, q
