"""Vint Atlas, the reading part: a network described in words becomes a vint.topology.Topology,
and later messages change it ("ajoute un routeur D", "coupe B-C", "A-C costs 15 now").

read() applies one message to a topology (a new one, or the one the
conversation already has) and says what the message asks. answer() computes
with vint/topology.py and words the result. The page uses the same answer()
after a click, so the drawing, the numbers and the text never differ.
"""
import re
from dataclasses import dataclass, field

from vint.family import fold
from vint.solve.base import Q, S, Solution, Statement, need
from vint.solve import wiring
from vint.solve.num import fmt
from vint.topology import PROTOCOLS, Topology, TopologyError, natural

# device words → type of the drawing
DEVICES = [
    ("l3switch", r"(?:switch(?:s|es)?|commutateurs?) (?:de )?(?:niveau|couche|layer|l) ?3|(?:layer|l)[- ]?3 switch(?:es)?"), ("switch", r"switch(?:s|es)?(?: (?:de )?(?:niveau|couche|layer|l) ?2)?|commutateurs?|spines?|leaf(?:s)?|leaves"),
    ("vpn", r"(?:passerelles?|concentrateurs?|gateways?) vpn|vpn (?:gateways?|concentrators?)"), ("firewall", r"pare-feux?|firewalls?|parefeux?"), ("loadbalancer", r"load[- ]?balancers?|repartiteurs? de charge|equilibreurs? de charge"),
    ("dns", r"serveurs? dns|dns servers?"), ("dhcp", r"serveurs? dhcp|dhcp servers?"), ("proxy", r"(?:serveurs? )?prox(?:y|ys|ies)(?: servers?)?"), ("vm", r"machines? virtuelles?|serveurs? virtuels?|virtual (?:machines?|servers?)|vms?"),
    ("nas", r"nas"), ("server", r"serveurs?(?: (?:web|physiques?|mail|de fichiers))?|(?:web |physical |mail |file )?servers?|bases? de donnees|databases?|bdd"), ("ap", r"points? d'acces(?: wi-?fi)?|bornes? wi-?fi|(?:wi-?fi )?access points?"), ("box", r"box(?: internet)?|livebox|freebox"),
    ("modem", r"modems?"), ("phone", r"smartphones?|telephones?|phones?"), ("computer", r"ordinateurs?|pcs?|postes?(?: de travail)?|clients?|computers?|laptops?|workstations?|hosts?|imprimantes?|printers?"),
    ("datacenter", r"data ?-?centers?|centres? de donnees|datacentres?"), ("pop", r"points? de presence|pops?"), ("as", r"fournisseurs?(?: d'acces)?(?: a internet)?|operateurs?|isps?|fai|(?:internet |service )*providers?|systemes? autonomes?|autonomous systems?|as"), ("internet", r"internet"), ("cloud", r"clouds?"), ("lan", r"v?lans?|dmz|reseaux? loca(?:l|ux)|local networks?"),
    ("router", r"routeurs?|routers?|sieges?(?: social)?|headquarters|hq|sites?|villes?|cities|noeuds?|nodes?|equipements?|devices?|agences?|offices?|succursales?|(?<=\d )branches|(?<=\d )spokes"),
]
DEVICE = "|".join(f"(?:{p})" for _, p in DEVICES)
NAMED = {"internet": "Internet", "cloud": "Cloud", "lan": "LAN"}
PREFIX = {"router": "R", "switch": "SW", "l3switch": "SW", "firewall": "FW", "server": "SRV", "vm": "VM", "computer": "PC", "ap": "AP", "box": "Box", "modem": "Modem", "loadbalancer": "LB", "proxy": "Proxy", "vpn": "VPN", "dns": "DNS",
          "dhcp": "DHCP", "nas": "NAS", "phone": "Tel", "datacenter": "DC", "pop": "POP", "as": "AS", "internet": "Internet", "cloud": "Cloud", "lan": "LAN"}
CALLED = {"dmz": "DMZ", "vlan": "VLAN", "vlans": "VLAN", "base de donnees": "BDD", "bases de donnees": "BDD", "bdd": "BDD", "database": "DB", "databases": "DB", "siege": "Siège", "siege social": "Siège", "headquarters": "HQ", "hq": "HQ", **dict.fromkeys(("fournisseur", "fournisseurs", "fournisseur d'acces", "fournisseurs d'acces", "operateur", "operateurs", "fai"), "FAI"), **dict.fromkeys(("isp", "isps", "provider", "providers"), "ISP")}
ONCE = ("DMZ", "Siège", "HQ")  # a word that names the device better than its type
RANK = {"internet": 0, "cloud": 0, "as": 0, "pop": 1, "datacenter": 1, "modem": 1, "box": 1, "vpn": 2, "firewall": 2, "router": 3, "loadbalancer": 4, "l3switch": 4, "proxy": 5, "switch": 5, "lan": 5, "ap": 6}

NAME = r"(?:[A-Z][A-Za-zÀ-ÿ]*\d*[A-Za-z]?\d*|[a-z]{1,8}\d{1,3})(?:_\w+)?"
NOT_NAMES = set("""le la les un une des du de et ou si on il elle je tu nous vous que quel quelle quels quelles quoi comment combien pourquoi mon ma mes ton ta ce cet cette ces dans sur sous
avec sans pour par vers entre lien liens liaison liaisons cout couts metrique reseau reseaux chemin chemins trafic routeur routeurs commutateur switch switches serveur serveurs topologie exercice calcule donne trouve montre dessine cree
ajoute supprime coupe retablis relie relier renomme compare explique imagine soit soient voici alors donc puis ensuite maintenant trois quatre cinq deux six
the a an and or if in on at of to from by with without for is are what which who how when where why links link cost costs metric router routers server servers path paths traffic best find compute draw show create add remove
delete cut restore connect rename explain imagine given there now then all each every shortest lowest calculate three four five two six network my our
ospf isis is bgp rip eigrp mpls vxlan evpn vlan vlans tcp udp ip ipv4 ipv6 area aire zone synoptique schema diagramme diagram map tous toutes chaque voisin voisins cisco juniper quatrieme cinquieme premier dernier
between apres after avant before while pendant during lorsque depuis since both either neither some several plusieurs quelques certains autre other also aussi ainsi thus please combined total
utilise utilisent bonjour salut merci hello hi please assume suppose supposons consider""".split())

SEP = r"\s*(?:<-+>|<=+>|-+>|↔|⇔|→|—|–|-|=>)\s*"
UNIT_AFTER = r"(?!\s*(?:ms\b|[kmgt]?i?(?:bits?|b|o|octets?)(?:/s|ps)\b|km\b|m\b|metres?|meters?|%|µs|us\b|s\b|kg|ans\b|mois|routeurs?|routers?|sites?|noeuds?|nodes?|switch|euros?|€|hops?|sauts?|liens|links|heures?|h\b)|[.,]?\d|\s*/)"
FILL = (r"(?:\s|[:=(,]|\b(?:ne|coutent|coute|couterait|costs?|costing|vaut|valent|vaudra|is|are|est|sont|has|have|a|ont|avec|with|at|de|des|d'un|of|un|une|an|the|le|la|son|its|au|to|plus|que|only|seulement|now|maintenant|desormais|passe|passent|monte|descend|baisse|augmente|rises?|drops?|"
        r"becomes?|devient|goes|changes?|set|cout|couts|cost|metrique|metric|poids|weight|igp|lien|link|direct|directement|directly|total|egal|equal|chacun|chacune|each|both|tous|les|deux)\b)*")
COST = re.compile(FILL + r"(\d{1,10})" + UNIT_AFTER)
DOWN = r"\ben maintenance|\bunder maintenance|\bfor maintenance|\bredemarr|\breboot|\brestarting|\bcasse|\bsaute(?:nt)?\b|\bmeurt|\bmort\b|\bsectionn|\barrach|\brompu|\brupture|\bk\.?o\b|\bne (?:marche|fonctionne|repond)(?:nt)? plus|\bn'est plus|\bstops? (?:working|responding)|\bis lost\b|\bwe lose\b|\bon perd\b|\bsevered|\bgone\b|tomb(?:e|ent|ait|er|erait|é|e)\b|coup(?:e|ee|es|ees|er|é|ée)\b|\ben panne\b|hors service|\bhs\b|\b(?:is|are|goes|go|went|comes?) (?:down|offline)\b|\bdown\b|\bfail(?:s|ed|ure)?\b|\bcuts?\b|\bbreaks?\b|\bbroken?\b|\bcrash(?:es|e|ed)?\b|\blache\b|\bromp|\bdebranch|\beteint|\barret|\bpowered off|\bswitched off|\bunplugged|\bdisparai|\bindisponible|\bunavailable|\bdies\b|\bdead\b|\bdesactiv|\bdisabled?\b|\bperd(?:s|ons)? (?:le|la|l')\b|\bcede\b|\bplante"
UP = r"\bretabli|\bremet|\bremis|\brestaur|\brestore|\bback (?:up|online)|\brepar|\brepair|\bfix(?:ed|es)?\b|\breactiv|\brevient|\brebranch|\brallum|\bre-?enable|\bcomes? back|\bbring .* (?:up|back)|\bfonctionne (?:de nouveau|a nouveau)"
REMOVE = r"\bsupprim|\bretir|\benlev|\bremove|\bdelete|\beffac"
ADD = r"\bajout|\badd\b|\brajout|\bplace\b|\bmet(?:s|tre)?\b (?:un|une|deux)|\binsere|\binsert"
RENAME = rf"\b(?:renomm\w*|rename|appel\w*|call)\b"
PATH = r"\bchemin|\bcombien de sauts|\bhow many hops|\bpath|\broute\b|\btrafic|\btraffic|\bpasse(?:nt|ra|r)?\b|\bpar ou\b|\bjoindre|\batteindre|\breach|\bitineraire|\btrajet|\bpaquets?\b|\bpackets?\b|\bplus court|\bshortest|\bmoins couteux|\bmoins cher|\blowest[- ]cost|\bcheapest|\bva de\b|\baller (?:de|a|vers)\b|\bcomment aller|\bget from\b|\bget to\b|\bmeilleur|\b(?:in)?joignable|\b(?:un)?reachable|\baccessible"
TUNNEL = r"\btunnels?\b|\bvpn (?:site|ipsec)|\b(?:en|par|via|over|by|through|un|a) (?:un |le |a )?vpn\b|\bliens? vpn"
THROUGH_NET = r"\b(?:passe(?:nt)?|passant|a travers|traverse(?:nt)?|via|over|through|across|sur|par)\s+(?:par |sur |over |through )?(?:l'|the )?internet\b"
DRAW = r"\bsynoptique|\bschema|\bdessin|\bdiagramme?|\bdraw\b|\bcarte (?:du |de mon )?reseau|\bnetwork (?:map|diagram)|\btopologie\b.*\b(?:avec|de)\b|\brepresente[rz]?(?:-moi)? (?:le |un |mon |ce )?(?:reseau|schema|lien)|\bcartographi|\bvisualis|\bplan (?:du |de mon )?reseau|\bmaquette"
MAKE = r"\bcree|\bcreer|\bconstrui|\bgenere|\bfais[- ]moi|\bmake\b|\bcreate\b|\bbuild\b|\bgenerate\b|\bdessine|\bdraw\b|\bmontre|\bshow\b|\bimagin|\bconcoi|\bdesign\b|\btrace[rz]?\b|\bschematis|\bmodelis|\brepresente|\bje v(?:eux|oudrais)\b|\bi want\b|\bprepare"
WEAK = r"points? (?:uniques?|unitaires?) de (?:defaillance|panne)|single points? of failure|\bspof\b|point faible|weak point|maillon faible"
SHAPES = [("triangle", r"\btriangle"), ("mesh", r"maillage complet|full[- ]?mesh|entierement maille|completement maille|tous relies entre eux|\bmaille(?:e|s|es)?\b"), ("spine", r"\bspines?\b.*\blea(?:f|ves)|\blea(?:f|ves)\b.*\bspines?\b|spine[- ]leaf|leaf[- ]spine"),
          ("ring", r"\banneau|\bring\b|\ben carre\b|\bcarre\b|\bin a square\b|\ben boucle\b|\ben losange|\ben cercle"), ("star", r"\betoile|\bstar\b|hub[- ](?:and|et|&)[- ]spoke"), ("line", r"\ben ligne\b|\ben serie\b|\ben chaine\b|\bin a (?:line|row|chain)\b|\ba la suite|\bin series\b")]


@dataclass
class Turn:
    """What one message changes and asks."""
    changes: list = field(default_factory=list)  # (what, detail) in order: add_node, add_link, cost, down, up, remove, rename...
    asks: set = field(default_factory=set)  # path, compare, weak, draw, isolated, redundancy
    assumptions: list = field(default_factory=list)
    new_down: list = field(default_factory=list)
    new: bool = False  # a new topology was described
    yesno: str = ""  # "reach" (can A reach C?) or "change" (does the path change?): the answer starts with yes or no


def dtype(word):
    for t, p in DEVICES:
        if re.fullmatch(p, word):
            return t
    return "router"


def mask_protocols(text):
    """ "IS-IS" is no link between IS and IS, nor "Wi-Fi" one between Wi and Fi."""
    return re.sub(r"\bwi[- ]?fi\b", "wifi", re.sub(r"\bIS[- ]?IS(?:v6)?\b", "ISIS", text, flags=re.I), flags=re.I)


def protocol_in(f):
    for name, p in (("IS-IS", r"\bis-?is\b"), ("OSPF", r"\bospf(?:v[23])?\b"), ("BGP", r"\b[ie]?bgp\b"), ("EIGRP", r"\beigrp\b"), ("RIP", r"\brip(?:v2|ng)?\b"), ("STATIC", r"\brout(?:age|es?) statiques?\b|\bstatic rout")):
        if re.search(p, f):
            return name
    for p in ("MPLS", "VXLAN", "EVPN", "STP", "RSTP", "LACP", "VRRP", "HSRP", "GRE", "VLAN"):
        if re.search(rf"\b{p.lower()}s?\b", f):
            return p
    return None


def lower_letters(text):
    """ "a-b coute 10, b-c coute 10 ... de a vers c": single small letters used as names."""
    pairs = [m for m in re.findall(r"(?<![\w'-])([a-z])-([a-z])(?![\w'-])", text) if m not in (("a", "t"), ("t", "a"))]
    names = {x for p in pairs for x in p}
    if len(pairs) < 2 or re.search(r"(?<![\w'])[A-Z]-[A-Z](?!\w)", text):
        return text
    text = re.sub(r"(?<![\w'-])([a-z])-([a-z])(?![\w'-])", lambda m: m.group(0).upper(), text)
    k = "".join(sorted(names))
    text = re.sub(rf"\b(de|from|entre|between) ([{k}]) (vers|a|à|to|et|and|jusqu'a) ([{k}])\b", lambda m: f"{m.group(1)} {m.group(2).upper()} {m.group(3)} {m.group(4).upper()}", text)
    return re.sub(rf"\b((?:routeur|router|noeud|nœud|node|switch) )([{k}])\b", lambda m: m.group(1) + m.group(2).upper(), text)


def find(top, name):
    """The device a word names, whatever its case or accents; None when there is none."""
    if name in top.nodes:
        return name
    k = fold(name)
    return next((n for n in top.nodes if fold(n) == k or fold(top.nodes[n].label) == k), None)


def is_name(w):
    return bool(re.fullmatch(NAME, w)) and (len(w) == 1 and w.isupper() or fold(w) not in NOT_NAMES)


# "A router", "I have", "Y a-t-il": a capital letter that starts a sentence and is a word, not a device
_DEVICE_VERB = r"(?!to\b|vers\b|and\b|et\b|is\b|est\b|peut\b|co[uû]te|costs?\b|fails?\b|tombe|goes\b|doit\b|veut\b|joint\b|connects?\b|links?\b|with\b|avec\b|à\b)"
ARTICLE = re.compile(rf"(?:(?<=^)|(?<=[.?!:;] ))(?:A(?= {_DEVICE_VERB}[a-z0-9])|Y(?= a\b| a-t-il))|(?:(?<=^)|(?<=[ ,(]))I(?= {_DEVICE_VERB}[a-z]|')")


# ------------------------------------------------------------------ pairs of devices in a text
D = rf"(?:(?:le |la |l'|les |the |un |une |a |an |au |aux |du |des )?(?:{DEVICE})\s+)?(?:(?:le |la |the |l')?)"


ROLE_WORD = re.compile(r"\b(?:(?:serveurs?|servers?) (?:DNS|DHCP|Web|WEB|FTP|SMTP|NTP)|(?:DNS|DHCP|Web|WEB) servers?|(?:switch(?:s|es)?|commutateurs?) L[23]|L[23] switch(?:es)?|(?:passerelles?|gateways?|concentrateurs?) VPN|VPN gateways?)\b", re.I)
_LINKED = r"(?:reli[ée][es]*|connect[ée][es]*|raccord[ée][es]*|branch[ée][es]*|linked|connected|attached)"
# the Internet as one end of a link that is described ("FW1 relié à Internet"), not the word in passing
THE_NET = re.compile(rf"(?<!\w)internet(?= (?:est |is )?{_LINKED}|{SEP}[A-Z])|(?P<link>{_LINKED} (?:à |a |to |with |avec )?(?:the |l')?|[A-Za-z]\w*{SEP})internet(?!\w)", re.I)


def _the_net(m):
    return (m.group("link") or "") + "Internet"


def devices_folded(text):
    """The text with accents gone and device words in small letters, names kept as typed (same length)."""
    text = ARTICLE.sub(lambda m: m.group(0).lower(), text)
    text = ROLE_WORD.sub(lambda m: m.group(0).lower(), text)  # "serveur DNS", "switch L3": what it does, not its name
    text = THE_NET.sub(_the_net, re.sub(r"\bInternet\b", "internet", text))
    out = []
    for w in re.split(r"(\w+)", text):
        f = fold(w)
        keep = is_name(w) and (w == "Internet" or not re.fullmatch(DEVICE, f))
        out.append("".join(c for c in w) if keep else f if len(f) == len(w) else w.lower())
    return "".join(out)


PAIRS = [
    ("chain", re.compile(rf"(?<![\w-])({NAME}(?:{SEP}{NAME})+)(?![\w])")),
    ("between", re.compile(rf"\b(?:entre|between) {D}({NAME})(?:\s*(?:,|\([^)]*\)))? (?:et|and) {D}({NAME})(?!\w)")),
    ("joined", re.compile(rf"(?<!\w)({NAME})\s*(?:,\s*)?(?:(?:est|sont|is|are|and|et|se)\s+)?(?:(?:directement|directly|aussi|also)\s+)?(?:relie[es]*|connecte[es]*|raccorde[es]*|branche[es]*|linked|connected|connects|links|joined|attached|cable[es]*|rejoint|joins)\s+(?:(?:directement|directly|aussi|also)\s+)?(?:a|au|aux|to|with|avec|sur)?\s*{D}({NAME})(?!\w)")),
    ("to", re.compile(rf"(?<!\w)({NAME})\s+(?:directement |directly )?(?:vers|a|to|et|and|with|avec)\s+{D}({NAME})(?!\w)")),
]


LINKED_BEFORE = r"\brelie|\bconnect|\braccord|\bbranch|\blinked|\battached|\bjoin"
CONTINUES = re.compile(rf"(?:\s*\([^)]*\)|\s*(?:avec |with |au |at )?(?:un |une |a |an |le )?(?:cout|cost|metrique|metric|poids)[^.;?,]{{0,14}}?\d+)?\s*(?:,|,? ?et|,? ?and|,? ?puis)\s+(a |au |aux |to |with |avec )?{D}({NAME})(?!\w)")


@dataclass
class Pair:
    a: str
    b: str
    start: int
    end: int
    how: str
    more: list = field(default_factory=list)  # for a chain R1-R2-R3: the links


def pairs_in(t):
    out, taken = [], []
    for how, p in PAIRS:
        for m in p.finditer(t):
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            if how == "chain":
                names = re.split(SEP, m.group(1))
                if not all(is_name(n) for n in names) or len(set(names)) < 2:
                    continue
                for a, b in zip(names, names[1:]):
                    if a != b:
                        out.append(Pair(a, b, m.start(), m.end(), "chain"))
            else:
                a, b = m.group(1), m.group(2)
                if not is_name(a) or not is_name(b) or a == b:
                    continue
                if how == "to":  # "de A vers C" and "from A to C" are the ends of a path
                    before = t[max(0, m.start() - 12):m.start()]
                    if re.search(r"\b(?:de|du|from|depuis|d')\s*$|\b(?:routeur|router)\s*$", before) and not COST.match(t, m.end()):
                        continue
                out.append(Pair(a, b, m.start(), m.end(), how))
            taken.append((m.start(), m.end()))
    # "A est relié à B (coût 3) et à C (coût 9)", "S relié à A, B, C et D": the same first device goes on
    for p in [x for x in out if x.how == "joined"]:
        at = p.end
        while True:
            m = CONTINUES.match(t, at)
            if not m or not is_name(m.group(2)) or m.group(2) in (p.a, p.b) or any(a < m.end(2) and m.start(2) < b for a, b in taken):
                break
            if not m.group(1) and re.match(rf"\s*(?:est|sont|is|are|{SEP}|a |relie|connecte|linked)", t[m.end():]):
                break  # "... et C est relié à D": another subject
            out.append(Pair(p.a, m.group(2), m.start(2), m.end(), "joined"))
            taken.append((m.start(2), m.end()))
            at = m.end()
    out.sort(key=lambda x: (x.start, x.end))
    # "PC1 est relié à SW1, SW1 à R1, R1 à R2": the verb is said once
    for before, x in zip(out, out[1:]):
        if x.how == "to" and before.how == "joined" and re.fullmatch(rf"\s*(?:,|;|et|and|puis|then|,\s*(?:et|and|puis|then))\s*{D}", t[before.end:x.start]):
            x.how = "joined"
    return out


ENDS = [re.compile(rf"\b(?:de|du|from|depuis|d')\s*{D}({NAME})\s+(?:vers|a|au|to|jusqu'a|jusqu'au|et|and|pour (?:aller|atteindre|joindre)(?: a| au)?)\s+{D}({NAME})(?!\w)"),
        re.compile(rf"\b(?:entre|between)\s+{D}({NAME})\s+(?:et|and)\s+{D}({NAME})(?!\w)"),
        re.compile(rf"(?<!\w)({NAME})\s*(?:->|→|vers|to|jusqu'a)\s*{D}({NAME})(?!\w)")]
REACH = re.compile(rf"\b(?:joindre|atteindre|reach|get to|va a|aller a)\s+{D}({NAME}).{{0,30}}?\b(?:depuis|from|de)\s+{D}({NAME})(?!\w)")
REACH4 = re.compile(rf"(?<!\w)({NAME})(?: est| is|,)?(?:-(?:il|elle))? ?(?:encore |toujours |still |alors )*(?:est-(?:il|elle) )?(?:in|un)?(?:joignable|accessible|reachable|atteignable) (?:depuis|from|de|a partir de) {D}({NAME})(?!\w)")
REACH5 = re.compile(rf"(?<!\w)({NAME})\s+(?:[a-z'-]+ ){{0,4}}?(?:pour|to|afin de) (?:joindre|atteindre|rejoindre|reach|get to|join|aller (?:a|vers|jusqu'a)|contacter|contact) {D}({NAME})(?!\w)")
REACH3 = re.compile(rf"\b(?:can|could|will|does|do|est-ce que|si) {D}({NAME}) (?:still |encore |toujours |peut |now )*(?:reach|joindre|atteindre|talk to|get to|send (?:traffic|packets|data) to|communicate with|joint|atteint|communique avec|parle a)\s+{D}({NAME})(?!\w)")
REACH2 = re.compile(rf"(?<!\w)({NAME})\s+(?:peut-(?:il|elle)|can|pour|to|doit|veut|must|wants to|arrive-t-il a|joint|atteint|parle a)\s*(?:encore |still )?(?:joindre|atteindre|reach|talk to|envoyer(?: des paquets| du trafic)? a|send (?:traffic|packets) to|parler a)?\s*{D}({NAME})(?!\w)")


def ends_in(t, top, loose=False):
    """(source, destination) asked for: known devices, in a sentence about a path (or, loose, in a short follow-up)."""
    for sentence in reversed(re.split(r"(?<=[.?!;])\s+", t)):
        f = fold(sentence)
        if not re.search(PATH + r"|\bva\b|\bgoes?\b|\bcout\b|\bcost\b|\bpeut\b|\bcan\b|\blatenc|\bmontre|\bshow|\bcompare", f) and not loose:
            continue
        # what a failing link or a link's cost names is no path end
        s = sentence
        for m in re.finditer(rf"\b(?:lien|liaison|link|cable|connexion|connection|tunnel|vpn|GRE|gre|IPsec|ipsec|WireGuard|wireguard)s?\s+(?:directe? )?(?:entre|between)\s+{D}{NAME}\s+(?:et|and)\s+{D}{NAME}", s):
            s = s[:m.start()] + " " * (m.end() - m.start()) + s[m.end():]
        for k, p in enumerate(ENDS):
            for m in p.finditer(s):
                a, b = find(top, m.group(1)), find(top, m.group(2))
                if a and b and a != b and not COST.match(s, m.end()):
                    return a, b
        m = REACH.search(s)
        if m and find(top, m.group(1)) and find(top, m.group(2)):
            return find(top, m.group(2)), find(top, m.group(1))
        m = REACH4.search(s)
        if m and find(top, m.group(1)) and find(top, m.group(2)) and m.group(1) != m.group(2):
            return find(top, m.group(2)), find(top, m.group(1))
        m = next((m for p in (REACH3, REACH2, REACH5) for m in p.finditer(s) if find(top, m.group(1)) and find(top, m.group(2))), None)
        if m and find(top, m.group(1)) and find(top, m.group(2)) and m.group(1) != m.group(2):
            return find(top, m.group(1)), find(top, m.group(2))
    return None


# ------------------------------------------------------------------ reading a message
def read(text, top=None, lang="fr"):
    """(topology, Turn), or (None, None) when the message describes no network and there is none yet."""
    from vint.solve.num import words_to_digits
    src = lower_letters(mask_protocols(text.replace("’", "'").replace("\u00a0", " ")))
    src = re.sub(r"\s+", " ", words_to_digits(src))
    t = devices_folded(src)
    if len(t) != len(src):
        t = src
    f = fold(t)
    fr = lang == "fr"
    turn = Turn()
    turn.unknown, turn.left = [], []
    turn.r_names = bool(re.search(r"\bR\d+\b", src))  # "un anneau de 6 routeurs ... de R1 vers R4"
    turn.tunnel = bool(re.search(TUNNEL, f))
    old = top
    top = top.copy() if top is not None else Topology()
    proto = protocol_in(fold(text))
    pairs = pairs_in(t)
    fresh = old is None or bool(re.search(rf"(?:{MAKE}).{{0,40}}(?:nouveau|new|autre|another|{DRAW[:-2]}|reseau|network)", f)) and not re.search(r"\bajout|\badd\b|\bcoupe|\bchemin", f)

    sentences = sentence_spans(t)

    def sentence_of(i):
        return next(((a, b) for a, b in sentences if a <= i < b), (0, len(t)))

    # --- what each pair is: a link (with a cost), a failure, the ends of a path
    links, fails, ups, removed, i = [], [], [], [], 0
    group = []
    for k, p in enumerate(pairs):
        a, b = sentence_of(p.start)
        nxt = pairs[k + 1].start if k + 1 < len(pairs) and pairs[k + 1].start >= p.end else b
        after = t[p.end:max(p.end, min(nxt, b))]
        clause_a, clause_b = clause_span(t, a, b, p.start, p.end)
        clause = f[clause_a:clause_b]
        m = COST.match(t, p.end)
        cost = int(m.group(1)) if m and m.end() <= b else None
        if cost is None:
            m = re.match(r"[^.;?]{0,40}?\b(?:cout|cost|metrique|metric|poids|weight)\b\D{0,14}?(\d{1,10})" + UNIT_AFTER, fold(after))
            cost = int(m.group(1)) if m else None
        lat = re.search(r"(\d+(?:[.,]\d+)?) ?ms\b", after)
        lat = float(lat.group(1).replace(",", ".")) if lat else None
        path_words = re.search(PATH, clause)
        if re.search(UP, clause) and cost is None and not re.search(DOWN.replace(r"\bdown\b|", ""), clause):
            ups.append(p)
        elif re.search(REMOVE, clause) and cost is None:
            removed.append(p)
        elif re.search(DOWN, clause) and cost is None and p.how in ("chain", "between", "joined"):
            if p.how == "between" and path_words and not re.search(r"\blien|\bliaison|\blink|\bcable|\bconnexion", f[max(0, p.start - 25):p.start]):
                continue
            fails.append(p)
        elif p.how in ("between", "to") and cost is None and path_words and not re.search(r"\btunnel|\blien|\bliaison|\blink\b|\brelie|\bconnect", clause):
            continue  # the ends of a path
        elif p.how == "joined" and k and re.search(LINKED_BEFORE, f[a:p.start]) and not re.search(r"\?", f[p.start:clause_b]) and not path_words:
            group.append((p, cost, lat))
            links += spread(group, t, f)
            group = []
        elif p.how == "to" and cost is None and lat is None and not re.search(r"\brelie|\bconnect|\blink", clause):
            continue
        else:
            if p.how == "chain" and cost is None and re.search(r"\?", t[a:b]) and re.search(PATH, clause) and p.a in top.nodes and p.b in top.nodes and not top.link(p.a, p.b) and not re.search(r"\blien|\blink", clause):
                continue
            known = top.link(p.a, p.b) if p.a in top.nodes and p.b in top.nodes else any({p.a, p.b} == {x.a, x.b} for x, _, _ in links)
            if known and cost is None and lat is None and "?" not in t[a:b] and re.search(r"\w", re.sub(rf"{NAME}|\b(?:le|la|les|lien|liens|liaison|link|links|the|et|and|a|l)\b", "", t[clause_a:clause_b])) and re.search(r"\blien|\bliaison|\blink", clause):
                turn.unknown.append((p.a, p.b))  # something is said about a known link, in words not understood
                continue
            group.append((p, cost, lat))
            between = f[p.end:nxt] if k + 1 < len(pairs) else ""
            joined = k + 1 < len(pairs) and re.fullmatch(r"\s*(?:,|et|and|,\s*et|,\s*and|&|;)?\s*(?:le |la |the )?(?:lien |link |liaison )?", between) and cost is None and lat is None
            same = k + 1 < len(pairs) and pairs[k + 1].start == p.start  # the same chain
            if not joined and not same:
                links += spread(group, t, f)
                group = []
    links += spread(group, t, f)
    if turn.unknown and not re.search(r"\bdirecte?ment\b|\bdirect\b", f):
        return None, None  # better no answer than one that skips what was said

    # --- all links the same: "tous les liens coûtent 10", "all links cost 1"
    m = re.search(r"\b(?:tous les (?:autres )?liens|toutes les liaisons|chaque lien|all (?:the )?(?:other )?links|each link|every link|tous les couts|all (?:the )?costs|every cost|chaque cout|les (?:autres|trois|quatre|\d+) (?:autres )?liens)\b" + r"[^.;?]{0,30}?(\d{1,10})" + UNIT_AFTER, f)
    m = m or re.search(r"\b(?:cout|cost|metrique|metric)s? (?:de |of |=|: ?)?(\d{1,10}) (?:partout|chacun|pour (?:tous|chaque)|everywhere|each|for (?:all|each|every)|sur (?:tous|chaque|toutes))\b", f)
    everywhere = int(m.group(1)) if m else None
    if everywhere is None and not links and any(re.search(p, f) for _, p in SHAPES):  # "un maillage de 4 routeurs avec un coût de 10": one cost, no link named
        m = re.findall(r"\b(?:cout|cost|metrique|metric|poids|weight)s?\b\D{0,12}?(\d{1,10})" + UNIT_AFTER, f)
        everywhere = int(m[0]) if len(m) == 1 else None

    edits = re.search("|".join((ADD, DOWN, UP, REMOVE)) + r"|\bde plus\b|\bsupplementaires?\b|\bencore\b|\bmore\b|\bextra\b", f)
    told = not links and not edits and wiring.told(t, f, src)
    if old is not None and not fresh and not links and not edits and re.search(MAKE + "|" + DRAW, f) and not any(find(top, x) for x in re.findall(NAME, t) if is_name(x)) and wiring.whole(t, f, src):
        fresh = True  # "dessine une architecture spine-leaf...": another network, not a change to this one
    ends = {n for p, _, _ in links for n in (p.a, p.b)}
    if old is not None and not fresh and len(links) >= 2 and not re.search(ADD, f) and not any(find(top, n) for n in ends):
        fresh = True  # "R1-R2 coûte 5, R2-R3 coûte 5...": links between devices this network does not have
    if told:
        fresh, top, old = True, Topology(), None
        turn.asks.add("draw")
    if fresh and (told or links or re.search(DRAW + "|" + "|".join(p for _, p in SHAPES), f) or re.search(rf"\b\d+ (?:{DEVICE})\b", f) and re.search(MAKE, f)):
        if old is not None and (len(links) >= 2 or re.search(MAKE + "|" + DRAW, f)):
            top, old = Topology(), None
        turn.new = old is None
    if old is None and not links and not turn.new:
        return None, None
    if old is None and links and not any(c is not None or l is not None for _, c, l in links) and not re.search(rf"\btunnel|\blien|\bliaison|\blinks?\b|\brelie|\bconnect|\breseau\b|\bnetwork\b|\btopolog|\bsegments?\b(?! rout)|(?<![\w-])(?:{DEVICE}) (?:{NAME})", t):
        ends = [n for p, _, _ in links for n in (p.a, p.b)]
        if len(links) < 2 or len(set(ends)) == len(ends) or not re.search(PATH, f):
            return None, None  # "RSVP-TE", "MP-BGP": hyphenated names, no links
    if turn.new and not links and not re.search(rf"\b(?:{DEVICE})\b|\btriangle|\betoile|\bstar\b|\banneau|\bring\b|\bspine", f):
        return None, None

    # --- a new network: its devices, then its shape
    if turn.new and proto:
        top.protocol = proto
    wired = turn.new and not links and wiring.wire(t, f, src, top, turn, everywhere, lang)
    if not turn.new and not links and re.search(ADD, f):
        wired = wiring.per_each(f, top, turn, everywhere, lang)
    described = named_devices(t, f, top, links, turn, lang, old) if not wired else []
    for p, cost, lat in links:
        a, b = device(top, p.a, t), device(top, p.b, t)
        x = top.link(a, b)
        try:
            if x is None:
                inside = clause_span(t, *sentence_of(p.start), p.start, p.end)
                x = top.add_link(a, b, cost if cost is not None else everywhere, latency_ms=lat, kind="tunnel" if re.search(TUNNEL, f[inside[0]:inside[1]]) else "physical")
                turn.changes.append(("add_link", (a, b, x.cost)))
            else:
                if cost is not None and (cost != x.cost or old is not None):
                    turn.changes.append(("cost", (x.source, x.target, x.cost, cost)))
                    x.cost = cost
                if lat is not None:
                    x.latency_ms = lat
        except TopologyError:
            continue
    if turn.new:
        through_the_net(top, f, turn)
        shape(top, f, described, turn, everywhere, lang)
        if not wired and not links:
            wiring.per_each(f, top, turn, everywhere, lang)
        turn.left = wiring.left(t, f, top, bool(links))
        turn.unknown = wiring.unknown(t, f) if re.search(DRAW, f) and not links else []
        heads = {re.sub(r"\d+$", "", n) for n in top.nodes} | {x for x in PREFIX.values() if len(x) > 1}
        lost = [n for n in dict.fromkeys(re.findall(r"(?<![\w.-])[A-Z][A-Za-z]*\d+(?![\w.])", t)) if find(top, n) is None and re.sub(r"\d+$", "", n) in heads and len(top.nodes) > 1]
        turn.left += lost[:8]  # a device that is named and is not in the drawing
    elif everywhere is not None:
        for x in top.links:
            if re.search(r"autres", f) and x.cost is not None:
                continue
            if x.cost != everywhere:
                turn.changes.append(("cost", (x.source, x.target, x.cost, everywhere)))
                x.cost = everywhere
    if proto and proto != top.protocol and not turn.new:
        if top.protocol:
            turn.changes.append(("protocol", proto))
        top.protocol = proto

    # --- failures, repairs, removals
    for p in removed:
        a, b = find(top, p.a), find(top, p.b)
        x = a and b and top.link(a, b)
        if x:
            top.links.remove(x)
            turn.changes.append(("remove_link", (a, b)))
    for p in ups:
        a, b = find(top, p.a), find(top, p.b)
        x = a and b and top.link(a, b)
        if x and x.status == "down":
            x.status = "up"
            turn.changes.append(("up", (a, b)))
    for p in fails:
        a, b = find(top, p.a), find(top, p.b)
        x = a and b and top.link(a, b)
        if x is None and a and b:
            turn.changes.append(("no_link", (a, b)))
        elif x and x.status == "up":
            x.status = "down"
            turn.changes.append(("down", (x.source, x.target)))
            turn.new_down.append((x.source, x.target))
    node_events(t, f, top, turn, fails, ups, pairs)
    rename(t, top, turn)

    # --- what is asked
    e = ends_in(t, top, loose=old is not None and len(t.split()) <= 8)
    if not e and turn.new and not (top.source and top.target):  # "entre A-B-D et A-C-D, lequel": two ways between the same ends
        ways = {(c[0], c[-1]) for c in (re.split(SEP, m.group(1)) for m in PAIRS[0][1].finditer(t)) if len(c) > 2}
        ends = ways.pop() if len(ways) == 1 and len([m for m in PAIRS[0][1].finditer(t)]) > 1 else None
        e = tuple(find(top, x) for x in ends) if ends and all(find(top, x) for x in ends) else None
    if e:
        top.source, top.target = e
    if re.search(PATH, f) or e:
        turn.asks.add("path")
    if re.search(r"\bque se passe|\bwhat happens|\bque devien|\bwhat changes|\bquel(?:le)?s? consequence|\bimpact|\bwhat about|\bet maintenant|\band now|\bet si\b|\bwhat if\b", f):
        turn.asks.add("path")
    if "?" in text and (re.search(r"\bpeut-(?:on|il|elle)\b|\bpeut (?:encore|toujours|joindre)|\bpeuvent|\bpouvons|\bcan\b|\bpossible\b|\bexiste-t-il\b|\by a-t-il (?:encore |toujours )?un chemin|\bis there (?:still )?a (?:path|route|way)|\breste-t-il un chemin|\bjoint-(?:il|elle)|\bstill (?:reach|get|talk)", f)
                        and re.search(r"joindre|joint\b|atteindre|reach|chemin|path|route|aller|get (?:to|from)|communi|talk|parler|envoyer|send|joignable|accessible", f)) or "?" in text and re.search(r"(?:est-(?:il|elle)|\bis\b)[^?.]*(?:joignable|accessible|reachable|atteignable)|(?:joignable|accessible|reachable)[^?.]*\?", f):
        turn.yesno = "reach"
    elif "?" in text and re.search(r"\bchange(?:-t-(?:il|elle)|nt-ils)\b|\b(?:does|will|would) [^?.]*\bchange\b|\best-(?:il|elle) (?:affecte|touche|modifie)|\bis [^?.]*\baffected\b", f):
        turn.yesno = "change"
    if re.search(r"\bcompar|\bavant et apres|\bbefore and after|\bdifference entre les deux", f):
        turn.asks.add("compare")
    if re.search(WEAK, f):
        turn.asks.add("weak")
    if re.search(r"\bredondan|\bredundan", f):
        turn.asks.add("weak")
    if re.search(r"\bisole|\bisolated|\bpartition|\bcoupe en deux|\binaccessible|\bunreachable|\binjoignable", f):
        turn.asks.add("isolated")
    if re.search(DRAW, f) or re.search(rf"(?:{MAKE}).{{0,40}}(?:tunnel|reseau|network|{DEVICE})", f) and (turn.tunnel or not re.search(PATH, f)):
        turn.asks.add("draw")
    if re.search(r"\bcout\b|\bcost\b", f) and "?" in text and top.source and top.target:
        turn.asks.add("path")
    return top, turn


def sentence_spans(t):
    out, a = [], 0
    for m in re.finditer(r"[.?!;](?=\s|$)|\n", t):
        out.append((a, m.end()))
        a = m.end()
    return out + [(a, len(t))] if a < len(t) else out or [(0, len(t))]


def clause_span(t, a, b, start, end):
    """The clause of a sentence around a pair: "A-B costs 1, A-C fails" are two."""
    left = max([a] + [m.end() for m in re.finditer(r",\s|\b(?:si|if|when|quand|lorsque|puis|then|mais|but)\b", t[a:start]) for m in [_shift(m, a)]])
    right = min([b] + [end + m.start() for m in re.finditer(r",\s(?!et\b|and\b)|\b(?:puis|then|mais|but)\b", t[end:b])])
    return left, right


class _shift:
    def __init__(self, m, k):
        self.m, self.k = m, k

    def end(self):
        return self.m.end() + self.k


def spread(group, t, f):
    """ "A-B et B-C coûtent 10": the cost said once is for the whole group; "10 et 20" are given in order."""
    if len(group) < 2:
        return group
    known = [c for _, c, _ in group if c is not None]
    chain = len({p.start for p, _, _ in group}) == 1  # "A-C-D avec 4 et 7"
    if (len(known) == 1 or chain and len(set(known)) == 1) and group[-1][1] is not None:
        end = group[-1][0].end
        m = COST.match(t, end)
        more = re.match(r"(?:\s*(?:,|et|and|puis)\s*(\d{1,10})" + UNIT_AFTER + ")+", f[m.end():]) if m else None
        if more:
            xs = [known[0]] + [int(x) for x in re.findall(r"\d+", more.group(0))]
            if len(xs) == len(group):
                return [(p, c, l) for (p, _, l), c in zip(group, xs)]
        return [(p, known[0], l if l is not None else group[-1][2]) for p, _, l in group]
    return group


def device(top, name, t):
    """The device called `name`, added when it is new, with the type the text gives it."""
    n = find(top, name)
    if n:
        return n
    m = re.search(rf"(?<!\w)({DEVICE})\s+{re.escape(name)}(?!\w)", t)
    typ = dtype(m.group(1)) if m else guess_type(name)
    top.add_node(name, typ, label_of(name, typ))
    return name


def guess_type(name):
    f = fold(re.sub(r"\d+$", "", name))
    return {"sw": "switch", "switch": "switch", "fw": "firewall", "srv": "server", "serveur": "server", "server": "server", "pc": "computer", "internet": "internet", "cloud": "cloud", "lan": "lan", "nas": "nas", "ap": "ap",
            "vm": "vm", "dc": "datacenter", "as": "as", "pop": "pop", "leaf": "switch", "spine": "l3switch", "lb": "loadbalancer", "proxy": "proxy", "dns": "dns", "dhcp": "dhcp", "modem": "modem", "box": "box"}.get(f, "router")


def label_of(name, typ):
    return name


ORDINAL = r"(?:nouveau |nouvelle |new |autre |another |(?:deux|trois|quatr|cinqu|six|sept|huit)i?eme |\d+(?:e|eme|th|nd|rd) |second(?:e)? |third |fourth |fifth )?"


def named_devices(t, f, top, links, turn, lang, old):
    """Devices counted or named: "3 routeurs A, B et C", "un serveur", "ajoute un routeur D". Returns the new ones."""
    new = []
    if not turn.new and not re.search(ADD, f):
        return new
    fr = lang == "fr"
    where = t if turn.new else t[re.search(ADD, f).start():]
    fw = fold(where)
    in_links = {n for p, _, _ in links for n in (p.a, p.b)}
    listed = rf"\s*(?::|nommes?|nommees?|appeles?|named|called)?\s*((?:{NAME})(?:\s*(?:,|et|and|&)\s*(?:{NAME}))*)"
    for m in re.finditer(rf"(?<![\w-])(?:(\d+|un|une|an?|one|le|la|the|l'|des)\s*)?{ORDINAL}({DEVICE})(?![\w-])", where):
        typ, count = dtype(m.group(2)), m.group(1)
        n = int(count) if count and count.isdigit() else 1
        rest = where[m.end():]
        names = re.match(listed, rest)
        ids = [x for x in re.findall(NAME, names.group(1)) if is_name(x)] if names else []
        if ids and n > 1 and len(ids) > n:
            ids = ids[:n]
        called = CALLED.get(m.group(2))
        if called == "VLAN" and typ == "lan":
            numbers = re.match(r"\s*(\d+)((?:\s*(?:,|et|and|&)\s*(?:vlan )?\d+)*)(?![\w.])", fold(rest))
            if numbers:
                ids = [f"VLAN{x}" for x in re.findall(r"\d+", numbers.group(0))]
            elif n < 2 and top.protocol == "VLAN" and count is None:
                continue  # "en VLAN": the technique, not a device
        if ids:
            for x in ids:
                if find(top, x) is None:
                    top.add_node(x, typ, x)
                    new.append(x)
                    turn.changes.append(("add_node", (x, typ)))
                elif turn.new:
                    top.nodes[find(top, x)].type = typ
            continue
        if called == "DMZ" and find(top, "DMZ"):
            continue
        item = turn.new and not count and re.search(r"[:,]\s*(?:et |and )?$|[:,][^.:;?]*\b(?:et|and)\s+$", where[:m.start()]) and re.match(r"\s*(?:[,.;]|et\b|and\b|$)", rest)  # "un bureau : box, switch, 4 PC"
        if count in ("le", "la", "the", "l'", "des") or not count and typ not in NAMED and not item:
            continue
        if typ == "router" and re.fullmatch(r"sites?|villes?|cities|noeuds?|nodes?|equipements?|devices?|agences?", m.group(2)) and (links or in_links):
            continue
        if turn.new and in_links and not re.search(rf"\b(?:derriere|behind|relie|connect)", fw) and typ == "router":
            continue  # "I have 4 routers": the links name them
        if n > 200:
            turn.assumptions.append(("Je m'arrête à 200 équipements par message." if fr else "I stop at 200 devices per message."))
            n = 200
        for _ in range(n):
            x = called if called == "DMZ" else free_name(top, typ, n, turn.new and not turn.r_names, called)
            if x is None:
                continue
            top.add_node(x, typ, x)
            new.append(x)
            turn.changes.append(("add_node", (x, typ)))
    # where they go: "derrière le routeur C", "entre A et B", "relié à C", "sur le switch SW1"
    if not turn.new:
        attach(where, fw, top, new, links, turn, lang)
    return new


def free_name(top, typ, n, fresh, called=None):
    base = called or PREFIX[typ]
    if called in ONCE and find(top, called) is None:
        return called
    if called is None and typ in NAMED and find(top, NAMED[typ]) is None:
        return NAMED[typ]
    if typ == "router" and (fresh and n <= 8 or top.nodes and all(len(x) == 1 for x in top.nodes if top.nodes[x].type == "router")):
        return next((c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if find(top, c) is None), None) or next(f"R{i}" for i in range(1, 2000) if find(top, f"R{i}") is None)
    return next(f"{base}{i}" for i in range(1, 2000) if find(top, f"{base}{i}") is None)


def attach(where, fw, top, new, links, turn, lang):
    linked = {n for p, _, _ in links for n in (p.a, p.b)}
    todo = [n for n in new if n not in linked]
    if not todo:
        return
    m = re.search(rf"\b(?:entre|between) {D}({NAME}) (?:et|and) {D}({NAME})", where)
    anchors = [find(top, x) for x in m.groups()] if m else []
    if not anchors:
        m = re.search(rf"\b(?:derriere|behind|relie[es]* (?:a|au|aux)|connecte[es]* (?:a|au|to)|connected to|linked to|sur|on|a cote de|apres|after|under|sous|to|attached to|branche[es]* (?:a|sur))\s+{D}({NAME})(?!\w)", where)
        anchors = [find(top, m.group(1))] if m else []
        if not anchors:
            m = re.search(rf"\b(?:derriere|behind|relie[es]* (?:a|au|aux)|connecte[es]* (?:a|au)|connected to|sur)\s+(?:le |la |the |l')?({DEVICE})(?!\w)", fw)
            if m:
                same = [n for n in top.nodes if top.nodes[n].type == dtype(m.group(1)) and n not in new]
                anchors = same[:1] if len(same) == 1 else []
    anchors = [a for a in anchors if a and a not in todo]
    cost = re.search(r"\b(?:cout|cost|metrique|metric)\D{0,12}?(\d{1,10})", fw)
    for n in todo:
        for a in anchors:
            x = top.add_link(a, n, int(cost.group(1)) if cost else None)
            turn.changes.append(("add_link", (a, n, x.cost)))


def shape(top, f, new, turn, cost, lang):
    """The links that a described shape implies, when they are not all given."""
    fr = lang == "fr"
    names = list(top.nodes)
    kind = next((k for k, p in SHAPES if re.search(p, f)), None)
    given = {x.ends for x in top.links}

    def link(a, b, kind_="physical"):
        if a != b and frozenset((a, b)) not in given:
            given.add(frozenset((a, b)))
            top.add_link(a, b, cost, kind=kind_)
            turn.changes.append(("add_link", (a, b, cost)))

    if kind == "spine":
        top.nodes = {n: x for n, x in top.nodes.items() if any(n in y.ends for y in top.links)}
        s = re.search(r"(\d+) (?:switch(?:s|es)? |commutateurs? )?spines?", f)
        l_ = re.search(r"(\d+) (?:switch(?:s|es)? |commutateurs? )?lea(?:f|fs|ves)", f)
        ns, nl = min(int(s.group(1)) if s else 2, 40), min(int(l_.group(1)) if l_ else 4, 200)
        if not s or not l_:
            turn.assumptions.append(f"J'ai pris {ns} spines et {nl} leafs." if fr else f"I took {ns} spines and {nl} leaves.")
        turn.changes = [c for c in turn.changes if c[0] != "add_node"]
        spines = [f"Spine{i}" for i in range(1, ns + 1)]
        leaves = [f"Leaf{i}" for i in range(1, nl + 1)]
        for n in spines:
            top.add_node(n, "l3switch", n)
        for n in leaves:
            top.add_node(n, "switch", n)
        for a in leaves:
            for b in spines:
                link(a, b)
        return
    if kind == "triangle" and len(names) == 0:
        for c in "ABC":
            top.add_node(c, "router", c)
        names = list("ABC")
    if kind == "star" and re.search(r"\bhub\b", f) and names and not any(fold(n).startswith("hub") for n in names):
        top.add_node("Hub", "router", "Hub")
        top.nodes = {"Hub": top.nodes.pop("Hub"), **top.nodes}
        names = list(top.nodes)
    core = [n for n in names if top.nodes[n].type in ("router", "switch", "l3switch", "datacenter", "pop", "as")] or names
    if kind in ("triangle", "ring", "mesh", "star", "line") and len(core) >= 2 and not (top.links and kind not in ("triangle", "mesh") and len(top.links) >= len(core) - 1):
        if kind == "mesh" and len(core) <= 60:
            for i, a in enumerate(core):
                for b in core[i + 1:]:
                    link(a, b)
        elif kind in ("ring", "triangle") and len(core) >= 3:
            for a, b in zip(core, core[1:] + core[:1]):
                link(a, b)
        elif kind == "star":
            for b in core[1:]:
                link(core[0], b)
            if core[0] != "Hub":
                turn.assumptions.append(f"{core[0]} est au centre de l'étoile." if fr else f"{core[0]} is at the centre of the star.")
        else:
            for a, b in zip(core, core[1:]):
                link(a, b)
    alone = [n for n in top.nodes if not any(n in x.ends for x in top.links)]
    if not alone or len(top.nodes) < 2:
        return
    if not top.links and all(top.nodes[n].type == top.nodes[names[0]].type for n in names) and re.search(MAKE + "|" + DRAW, f):
        ring = len(names) >= 3
        for a, b in zip(names, names[1:] + (names[:1] if ring else [])):
            link(a, b, "tunnel" if turn.tunnel else "physical")
        if len(names) == 2 and re.search(r"\brelie|\bconnect|\blink|\bjoin|\btunnel", f):
            return  # said: "deux sites reliés par un tunnel"
        how = ("en triangle" if len(names) == 3 else "en anneau") if ring else "directement"
        en = ("in a triangle" if len(names) == 3 else "in a ring") if ring else "directly"
        turn.assumptions.append(f"Tu n'as pas dit comment ils sont reliés : je les ai reliés {how}." if fr else f"You did not say how they are linked: I linked them {en}.")
        return
    if re.search(MAKE + "|" + DRAW, f):
        # from the Internet to the machines: each device hangs from the closest layer above it
        rank = lambda n: RANK.get(top.nodes[n].type, 7)  # noqa: E731
        done = 0
        for n in sorted(alone, key=rank):
            above = [x for x in top.nodes if rank(x) < rank(n) and (top.nodes[x].type != "ap" or top.nodes[n].type == "phone")]  # machines hang from the switch, phones from the Wi-Fi
            if not above:
                peers = [x for x in top.nodes if x != n and rank(x) == rank(n) and any(x in y.ends for y in top.links)]
                above = peers
            if above:
                best = max(rank(x) for x in above)
                layer = [x for x in above if rank(x) == best]
                # a redundant pair (VRRP, HSRP): each device under it hangs from both
                for x in layer if top.protocol in ("VRRP", "HSRP") or re.search(r"\bredondan|\bredundan", f) else [layer[done % len(layer)]]:
                    link(x, n)
                done += 1
        for n in sorted(top.nodes, key=rank):  # what had nothing above it, and nothing under it yet
            if any(n in x.ends for x in top.links):
                continue
            under = [x for x in top.nodes if rank(x) > rank(n)]
            if under:
                link(n, min(under, key=rank))
        turn.assumptions.append("Tu n'as pas précisé toutes les liaisons : je les ai placées dans l'ordre habituel, d'Internet vers les machines." if fr else
                                "You did not give every link: I placed them in the usual order, from the Internet to the machines.")


def through_the_net(top, f, turn):
    """"un tunnel entre R1 et R2 qui passe par Internet": the tunnel is drawn above the links it uses."""
    ends = [x for x in top.links if x.kind == "tunnel"]
    if not ends or not re.search(THROUGH_NET, f):
        return
    top.add_node("Internet", "internet", "Internet")
    for x in ends:
        for n in (x.source, x.target):
            if not top.link(n, "Internet") and n != "Internet":
                top.add_link(n, "Internet")
                turn.changes.append(("add_link", (n, "Internet", None)))


def node_events(t, f, top, turn, fails, ups, pairs):
    """A device that fails, comes back, or is removed: "le routeur B tombe", "supprime D"."""
    used = {n for p in pairs for n in (p.a, p.b)}
    for a, b in sentence_spans(t):
        for part in re.split(r",\s|(?<=\w)\s+(?=(?:si|if|when|quand|lorsque|et si)\s)", t[a:b]):
            fp = fold(part)
            down, up, rem = re.search(DOWN, fp), re.search(UP, fp), re.search(REMOVE, fp)
            if not (down or up or rem):
                continue
            s = part
            for p in PAIRS[:3]:  # links named in the clause are links, not devices
                s = p[1].sub(lambda m: " " * len(m.group(0)), s)
            for p in ENDS:
                s = p.sub(lambda m: " " * len(m.group(0)), s)
            hits = [n for n in dict.fromkeys(find(top, x) for x in re.findall(rf"(?<![\w-]){NAME}(?![\w-])", s) if is_name(x)) if n]
            if not hits and up and not ups:  # "rétablis la liaison": the ones that are down
                for x in top.links:
                    if x.status == "down":
                        x.status = "up"
                        turn.changes.append(("up", (x.source, x.target)))
                for n in sorted(top.node_down):
                    turn.changes.append(("node_up", n))
                top.node_down.clear()
                continue
            for n in hits:
                if rem and not down:
                    top.remove_node(n)
                    turn.changes.append(("remove_node", n))
                elif up:
                    if n in top.node_down:
                        top.node_down.discard(n)
                        turn.changes.append(("node_up", n))
                elif down and n not in top.node_down:
                    top.node_down.add(n)
                    turn.changes.append(("node_down", n))
                    turn.new_down.append(n)


def rename(t, top, turn):
    for m in re.finditer(rf"\b(?:renomm\w*|rename)\s+{D}({NAME})\s+(?:en|to|as|par)\s+(?:\"|«\s*)?([\wÀ-ÿ.-]+)", t):
        n, new = find(top, m.group(1)), m.group(2).strip(".")
        if n and new and find(top, new) is None:
            node = top.nodes[n]
            node.id, node.label = new, new
            top.nodes = {(new if k == n else k): v for k, v in top.nodes.items()}
            for x in top.links:
                x.source, x.target = (new if x.source == n else x.source), (new if x.target == n else x.target)
            top.source, top.target = (new if top.source == n else top.source), (new if top.target == n else top.target)
            top.node_down = {new if k == n else k for k in top.node_down}
            turn.changes.append(("rename", (n, new)))


# ------------------------------------------------------------------ wording the results
RULES = {  # how each protocol chooses, said when it is used; the document that defines it
    "OSPF": ("OSPF est un protocole à état de liens : chaque routeur connaît la carte de la zone et garde le chemin dont la somme des coûts est la plus petite (algorithme de Dijkstra).",
             "OSPF is a link-state protocol: every router knows the map of its area and keeps the path with the smallest sum of costs (Dijkstra's algorithm).", "RFC 2328"),
    "IS-IS": ("IS-IS est un protocole à état de liens : chaque routeur annonce ses liens à tous les autres, chacun reconstruit la même carte et garde le chemin dont la somme des métriques est la plus petite (algorithme de Dijkstra).",
              "IS-IS is a link-state protocol: every router tells all the others about its links, each one rebuilds the same map and keeps the path with the smallest sum of metrics (Dijkstra's algorithm).", "ISO 10589, RFC 1195"),
    "RIP": ("RIP compte les sauts (les liens traversés), pas les coûts ; à 16 sauts, une destination est jugée inaccessible.", "RIP counts hops (links crossed), not costs; at 16 hops a destination is unreachable.", "RFC 2453"),
    "BGP": ("BGP ne choisit pas le plus court chemin : il compare d'abord les préférences locales, puis la longueur de l'AS-path, l'origine, le MED… Un calcul de plus court chemin donnerait un résultat faux.",
            "BGP does not choose the shortest path: it first compares local preferences, then the AS path length, the origin, the MED... A shortest-path calculation would give a wrong result.", "RFC 4271"),
    "EIGRP": ("EIGRP combine la bande passante et le délai des liens dans sa métrique : la somme des coûts ne suffit pas à le simuler.", "EIGRP combines link bandwidth and delay in its metric: a sum of costs is not enough to simulate it.", "RFC 7868"),
    "STATIC": ("En routage statique, c'est toi qui écris chaque route : il n'y a pas de calcul de chemin.", "With static routing, you write each route yourself: no path is computed.", ""),
}


def arrow(p):
    return " → ".join(p)


def pair(a, b):
    return f"{a}-{b}"


def cost_words(top, path, metric):
    adj = top.edges(metric)
    return " + ".join(str(adj[a][b]) for a, b in zip(path, path[1:]))


def unit_of(metric, n, lang):
    if metric == "hops":
        return f"{fmt(n, lang)} " + (("saut" if n < 2 else "sauts") if lang == "fr" else ("hop" if n == 1 else "hops"))
    return fmt(n, lang)


def path_lines(top, best, lang, before=None):
    """[(text, origin)]: the path kept, why, and the others."""
    fr = lang == "fr"
    out = []
    s, d = best.source, best.target
    if not best.reachable:
        far = top.too_far(s, d)
        if far:
            out.append((f"**{d} est injoignable depuis {s}** avec {top.protocol} : le chemin le plus court traverse {far} liens, au-delà de la limite de 15 sauts." if fr else
                        f"**{d} is unreachable from {s}** with {top.protocol}: the shortest path crosses {far} links, over the limit of 15 hops.", "CALCULATED"))
            return out
        parts = [p for p in top.parts() if s in p]
        with_s = sorted((n for n in (parts[0] if parts else []) if n != s), key=natural)
        out.append((f"**{d} est injoignable depuis {s}** : il ne reste aucun chemin." if fr else f"**{d} is unreachable from {s}**: no path is left.", "CALCULATED"))
        if s in top.node_down or d in top.node_down:
            x = s if s in top.node_down else d
            out.append((f"{x} lui-même est en panne." if fr else f"{x} itself is down.", "USER_INPUT"))
        else:
            out.append(((f"{s} ne joint plus que {', '.join(with_s)}." if with_s else f"{s} est isolé.") if fr else (f"{s} can only reach {', '.join(with_s)}." if with_s else f"{s} is isolated."), "INFERRED"))
        return out
    total = unit_of(best.metric, best.cost, lang)
    c = (f"pour un coût total de **{total}**" if best.metric == "cost" else f"en **{total}**") if fr else (f"for a total cost of **{total}**" if best.metric == "cost" else f"in **{total}**")
    if len(best.paths) == 1:
        out.append((f"Le trafic de {s} vers {d} prend **{arrow(best.paths[0])}**, {c}." if fr else f"Traffic from {s} to {d} takes **{arrow(best.paths[0])}**, {c}.", "CALCULATED"))
    else:
        ps = " ; ".join(f"**{arrow(p)}**" for p in best.paths)
        more = (" (et d'autres)" if fr else " (and others)") if best.more else ""
        out.append((f"{len(best.paths)} chemins à égalité de {s} vers {d}, {c} chacun : {ps}{more}. Le trafic peut se répartir sur tous (ECMP)." if fr else
                    f"{len(best.paths)} equal paths from {s} to {d}, {c} each: {ps}{more}. Traffic can be shared between them (ECMP).", "CALCULATED"))
    if best.metric == "cost":
        calc = [f"{arrow(p)} : {cost_words(top, p, 'cost')} = {fmt(best.cost, lang)}" if len(p) > 2 else f"{arrow(p)} : {fmt(best.cost, lang)}" for p in best.paths[:2]]
        others = top.runners_up(best, 2)
        for cost, p in others:
            calc.append((f"{arrow(p)} : {cost_words(top, p, 'cost')} = {fmt(cost, lang)}" if len(p) > 2 else f"{arrow(p)} : {fmt(cost, lang)}") + (", plus cher" if fr else ", more expensive"))
        out.append((("Calcul : " if fr else "Calculation: ") + " ; ".join(calc) + ".", "CALCULATED"))
        lat = path_latency(top, best.paths[0])
        if lat is not None:
            v, how = lat
            out.append((f"Latence de ce chemin : {how} = **{v:g} ms**".replace(".", ",") + "." if fr else f"Latency of that path: {how} = **{v:g} ms**.", "CALCULATED"))
    return out


def path_latency(top, path):
    xs = [top.link(a, b).latency_ms for a, b in zip(path, path[1:])]
    if any(x is None for x in xs):
        return None
    return sum(xs), " + ".join(f"{x:g}" for x in xs)


def down_words(top, lang, only=None):
    fr = lang == "fr"
    links = [pair(x.source, x.target) for x in top.links if x.status == "down" and (only is None or (x.source, x.target) in only)]
    nodes = [n for n in sorted(top.node_down) if only is None or n in only]
    out = []
    if links:
        out.append((("le lien " if len(links) == 1 else "les liens ") if fr else ("link " if len(links) == 1 else "links ")) + (" et " if fr else " and ").join(links))
    if nodes:
        out.append(" et ".join(nodes) if fr else " and ".join(nodes))
    return (" et " if fr else " and ").join(out)


def all_up(top):
    t = top.copy()
    for x in t.links:
        x.status = "up"
    t.node_down.clear()
    return t


def weak_lines(top, lang):
    fr = lang == "fr"
    a = top.analyse()
    out = []
    if len(a["parts"]) > 1:
        out.append((f"**Le réseau est coupé en {len(a['parts'])} parties** : " + " | ".join(", ".join(p[:12]) + ("…" if len(p) > 12 else "") for p in a["parts"][:6]) + "." if fr else
                    f"**The network is split into {len(a['parts'])} parts**: " + " | ".join(", ".join(p[:12]) + ("…" if len(p) > 12 else "") for p in a["parts"][:6]) + ".", "CALCULATED"))
    if a["isolated"]:
        out.append((("Isolé : " if fr else "Isolated: ") + ", ".join(a["isolated"]) + ".", "CALCULATED"))
    if a["weak_nodes"] or a["weak_links"]:
        items = ", ".join(f"**{n}**" for n in a["weak_nodes"][:12])
        links = ", ".join(f"**{pair(*x)}**" for x in a["weak_links"][:12])
        if items:
            out.append(((f"Points uniques de défaillance (leur panne coupe le réseau) : {items}." if fr else f"Single points of failure (losing one splits the network): {items}."), "CALCULATED"))
        if links:
            out.append((f"Liens sans secours : {links}." if fr else f"Links with no backup: {links}.", "CALCULATED"))
    elif a["redundant"]:
        out.append(("**Aucun point unique de défaillance** : le réseau reste entier si un équipement ou un lien tombe." if fr else "**No single point of failure**: the network stays whole if one device or one link fails.", "CALCULATED"))
    return out


def simulation(top):
    """What the drawing shows: the kept paths, the state before the failures, the weak points."""
    works, _ = top.service()
    out = {"analysis": top.analyse(), "metric": top.metric}
    dead = [i for i, x in enumerate(top.links) if x.status == "up" and not works(x)]
    if dead:
        out["dead"] = dead  # not cut themselves: an end or what carries them has failed
    if top.source and top.target:
        best = top.best()
        out["best"] = best.as_dict() if best else None
        if best and best.reachable:
            out["others"] = [{"cost": c, "path": p} for c, p in top.runners_up(best, 3)]
        if any(x.status == "down" for x in top.links) or top.node_down:
            b = all_up(top).best()
            out["before"] = b.as_dict() if b else None
    return out


def missing_of(top, lang):
    """What stops the calculation: an unlinked end, a cost that is not given."""
    fr = lang == "fr"
    s, t = top.source, top.target
    linked = {n for x in top.links for n in x.ends}
    for n in (t, s):
        if n not in linked:
            return (f"les liens de {n} et leur coût ({n} n'est relié à rien dans ta description)" if fr else f"the links of {n} and their cost ({n} is not linked to anything in your description)")
    lack = top.missing_costs()
    if lack:
        names = (" et " if fr else " and ").join(pair(x.source, x.target) for x in lack[:4])
        return (f"le coût du lien {names}" if len(lack) == 1 else f"le coût des liens {names}") if fr else (f"the cost of link {names}" if len(lack) == 1 else f"the cost of links {names}")
    return None


def explain_state(top, lang, new_down=(), asks=("path",), changes=()):
    """Statements about the network as it is now: used for a message and for a click on the drawing."""
    fr = lang == "fr"
    out, missing = [], []
    if top.protocol in RULES:
        a, b, ref = RULES[top.protocol]
        out.append(Statement(a if fr else b, "RETRIEVED_FACT", ref))
    if not (top.source and top.target):
        return out, missing
    if top.metric is None:
        out.append(Statement((f"Je peux dessiner ce réseau et tester ses pannes, mais je ne simule pas le choix de {top.protocol}." if fr else f"I can draw this network and test failures, but I do not simulate how {top.protocol} chooses."), "UNKNOWN"))
        return out, missing
    lack = missing_of(top, lang)
    if lack:
        out.append(Statement((f"Il me manque une donnée pour calculer : **{lack}**." if fr else f"One thing is missing to compute this: **{lack}**."), "UNKNOWN"))
        rest = top.copy()
        rest.links = [x for x in rest.links if x.cost is not None or rest.metric != "cost"]
        b = rest.best() if rest.links and top.missing_costs() else None
        if b is not None and b.reachable:
            out.append(Statement((f"Avec ce que tu donnes, le meilleur chemin connu est {arrow(b.paths[0])}, coût {fmt(b.cost, lang)} ; un lien direct moins cher que {fmt(b.cost, lang)} le remplacerait." if fr else
                                  f"With what you give, the best known path is {arrow(b.paths[0])}, cost {fmt(b.cost, lang)}; a direct link cheaper than {fmt(b.cost, lang)} would replace it."), "INFERRED"))
        return out, [lack]
    now = top.best()
    broken = any(x.status == "down" for x in top.links) or top.node_down
    if broken:
        was = all_up(top).best()
        out += [Statement(t, o) for t, o in path_lines(all_up(top), was, lang)]
        what = down_words(top, lang)
        out.append(Statement((f"**Si {what} tombe{'nt' if len(top.node_down) + sum(x.status == 'down' for x in top.links) > 1 else ''}**, le protocole recalcule sans {'eux' if len(top.node_down) + sum(x.status == 'down' for x in top.links) > 1 else 'lui'} :" if fr else
                              f"**If {what} fail{'' if len(top.node_down) + sum(x.status == 'down' for x in top.links) > 1 else 's'}**, the protocol computes again without {'them' if len(top.node_down) + sum(x.status == 'down' for x in top.links) > 1 else 'it'}:"), "USER_INPUT"))
        same = now.reachable and was.reachable and now.paths == was.paths
        if same:
            out.append(Statement((f"rien ne change pour {top.source} → {top.target} : **{arrow(now.paths[0])}**, coût **{fmt(now.cost, lang)}**, n'y passait pas." if fr else
                                  f"nothing changes for {top.source} → {top.target}: **{arrow(now.paths[0])}**, cost **{fmt(now.cost, lang)}**, did not use it."), "CALCULATED"))
        else:
            out += [Statement(t, o) for t, o in path_lines(top, now, lang)]
            if now.reachable and was.reachable:
                d = now.cost - was.cost
                if d:
                    out.append(Statement((f"C'est {unit_of(now.metric, d, lang)} de plus qu'avant la panne. Entre la panne et la fin du recalcul (la convergence), des paquets peuvent se perdre." if fr else
                                          f"That is {unit_of(now.metric, d, lang)} more than before. Between the failure and the end of the recalculation (convergence), packets can be lost."), "INFERRED"))
    else:
        out += [Statement(t, o) for t, o in path_lines(top, now, lang)]
    if top.protocol is None and now.metric == "cost":
        out.append(Statement("Je suppose un protocole qui additionne les coûts des liens, comme OSPF ou IS-IS." if fr else "I assume a protocol that adds up link costs, like OSPF or IS-IS.", "ASSUMPTION"))
    elif now.metric == "hops" and top.protocol != "RIP":
        out.append(Statement("Aucun coût n'est donné : je compte donc les liens traversés (les sauts)." if fr else "No cost is given, so I count the links crossed (hops).", "ASSUMPTION"))
    return out, missing


CHANGE = {
    "add_node": ("{0} ajouté", "{0} added"), "remove_node": ("{0} supprimé", "{0} removed"), "remove_link": ("lien {0}-{1} supprimé", "link {0}-{1} removed"), "down": ("lien {0}-{1} coupé", "link {0}-{1} down"), "up": ("lien {0}-{1} rétabli", "link {0}-{1} restored"),
    "node_down": ("{0} en panne", "{0} down"), "node_up": ("{0} rétabli", "{0} restored"), "rename": ("{0} s'appelle maintenant {1}", "{0} is now called {1}"), "protocol": ("protocole : {0}", "protocol: {0}"),
}


def change_words(changes, lang):
    fr = lang == "fr"
    out = []
    for k, d in changes:
        d = d if isinstance(d, tuple) else (d,)
        if k == "add_link":
            out.append((f"lien {d[0]}-{d[1]} ajouté" if fr else f"link {d[0]}-{d[1]} added") + (f" ({'coût' if fr else 'cost'} {d[2]})" if d[2] is not None else ""))
        elif k == "cost":
            out.append(f"{d[0]}-{d[1]} : {'coût' if fr else 'cost'} {d[2] if d[2] is not None else '?'} → {d[3]}")
        elif k in CHANGE:
            out.append(CHANGE[k][not fr].format(*d))
    return out


def summary(top, lang):
    fr = lang == "fr"
    n, m = len(top.nodes), len(top.links)
    return f"{n} équipement{'s' if n > 1 else ''} et {m} lien{'s' if m > 1 else ''}" if fr else f"{n} device{'s' if n != 1 else ''} and {m} link{'s' if m != 1 else ''}"


def answer(top, turn, lang, had=False):
    """The Solution of a message about a network."""
    fr = lang == "fr"
    st, missing = [], []
    changed = [c for c in turn.changes if c[0] != "no_link"]
    if had and changed and not turn.new:
        w = change_words(changed, lang)
        s = " ; ".join(w[:6]) + ("…" if len(w) > 6 else "")
        st.append(Statement((("C'est fait : " if fr else "Done: ") + s + "."), "USER_INPUT"))
    for k, d in turn.changes:
        if k == "no_link":
            st.append(Statement((f"Il n'y a pas de lien {pair(*d)} dans ce réseau." if fr else f"There is no link {pair(*d)} in this network."), "UNKNOWN"))
    if turn.new and "draw" in turn.asks:
        st.append(Statement((f"Voici le synoptique : {summary(top, lang)}{', protocole ' + top.protocol if top.protocol else ''}." if fr else f"Here is the diagram: {summary(top, lang)}{', protocol ' + top.protocol if top.protocol else ''}."), "USER_INPUT"))
    st += [Statement(a, "ASSUMPTION") for a in turn.assumptions]
    if turn.unknown:
        what = ", ".join(turn.unknown)
        st.append(Statement((f"Je n'ai pas d'équipement de ce genre à dessiner : **{what}**." if fr else f"I have no such device to draw: **{what}**."), "UNKNOWN"))
    if turn.left:
        what = ", ".join(turn.left)
        st.append(Statement((f"Je n'ai pas su placer : **{what}**. Dis-moi à quoi les relier." if fr else f"I could not place: **{what}**. Tell me what they are linked to."), "UNKNOWN"))
    wants = turn.asks & {"path", "compare"} or (had and top.source and top.target and changed)
    if wants and not (top.source and top.target):
        if turn.asks & {"path", "compare"} and not (turn.new and "draw" in turn.asks and not re_path(turn)):
            what = "le départ et l'arrivée du trafic (par exemple « de A vers C »)" if fr else "where the traffic starts and ends (for example \"from A to C\")"
            if turn.new_down or not (had and changed) or "compare" in turn.asks:
                if turn.new_down:
                    st += [Statement(t, o) for t, o in weak_lines(top, lang)]
                else:
                    st.append(Statement((f"Il me manque une donnée pour calculer un chemin : **{what}**." if fr else f"One thing is missing to compute a path: **{what}**."), "UNKNOWN"))
                    missing.append(what)
    elif wants:
        if "compare" in turn.asks and not (any(x.status == "down" for x in top.links) or top.node_down):
            a = [Statement("Rien n'est en panne : il n'y a qu'une situation à montrer." if fr else "Nothing is down: there is only one situation to show.", "USER_INPUT")]
            st += a
        more, lack = explain_state(top, lang)
        if had and not turn.new and top.metric is not None and not any(k == "protocol" for k, _ in turn.changes):
            more = [s for s in more if s.origin != "RETRIEVED_FACT"]  # how the protocol chooses was said already
        if turn.yesno and not lack and top.metric is not None:
            now, was = top.best(), all_up(top).best()
            yes = now.reachable if turn.yesno == "reach" else now.paths != was.paths
            st.append(Statement(("**Oui**." if yes else "**Non**.") if fr else ("**Yes**." if yes else "**No**."), "CALCULATED"))
        st += more
        missing += lack
    if turn.asks & {"weak", "isolated"}:
        st += [Statement(t, o) for t, o in weak_lines(top, lang)] or [Statement("Tous les équipements sont reliés entre eux." if fr else "All devices are connected.", "CALCULATED")]
    if not st:
        st.append(Statement(f"Le réseau compte {summary(top, lang)}." if fr else f"The network has {summary(top, lang)}.", "USER_INPUT"))
    data = {"links": [[x.source, x.target, x.cost] for x in top.links], "from": top.source, "to": top.target,
            "down": [[x.source, x.target] for x in top.links if x.status == "down"] + sorted(top.node_down), "protocol": top.protocol}
    sim = None if missing else safe_simulation(top)
    best = (sim or {}).get("best") or {}
    return Solution("graph", st, value=best.get("cost"), data=data, missing=missing, topology=top, simulation=sim, method="Dijkstra (vint/topology.py)",
                    checked="Bellman-Ford, and each path added up again" if best else "", lang=lang)


def re_path(turn):
    return bool(turn.asks & {"compare"})


def safe_simulation(top):
    try:
        return simulation(top)
    except TopologyError:
        return None
