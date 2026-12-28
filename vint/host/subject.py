"""What a message is about, for the readers of vint/host: which service or port, reachable from where, on which
system. Read from the user's own words, then from their earlier messages when the question names nothing
("c'est risqué ?" after "j'ai un serveur avec grafana").

Services come from tcpcat's dictionary (vint/data/dictionary.json): their names, their aliases and their ports.
Nothing here is guessed by a model."""
import re
from dataclasses import dataclass, field

from vint.family import fold

LOOK_BACK = 6  # earlier messages of the user read for the subject of a short question

PLACES = [  # the first that matches wins: a tunnel or a loopback is said of a service that is not open to all
    ("vpn", r"\b(?:derriere|via|par|a travers|dans|sur|through|behind|over|inside) (?:un |une |le |mon |notre |a |an |the |my |our )?(?:vpn|wireguard|openvpn|tailscale|zerotier|tunnel)\b|\btunnel ssh\b|\bssh tunnel\b"),
    ("local", r"\b127\.0\.0\.1\b|\blocalhost\b|\bloopback\b|\ben local (?:seulement|uniquement)\b|\bseulement en local\b|\blocal only\b|\bsur ma (?:propre )?machine uniquement\b"),
    ("internet", r"\binternet\b|\bdepuis l'exterieur\b|\bde l'exterieur\b|\bsur le net\b|\ben ligne\b|\ba tout le monde\b|\btout le monde\b|\bau public\b|\bpublique?ment\b|\bip publique\b|\bvps\b|\bserveur dedie\b"
                 r"|\bcloud\b|\ba tous\b(?! (?:les|mes|nos|ces)\b)|\bmonde entier\b|\bn'importe (?:qui|ou)\b|\bfrom any ?where\b|\bfrom (?:the )?outside\b|\bto the world\b|\bworld\b|\bpublicly\b|\bpublic ip\b|\banyone\b|\beveryone\b|\b0\.0\.0\.0\b|\bdehors\b"),
    ("lan", r"\blan\b|\breseau (?:local|interne|prive|de la maison|de l'entreprise|d'entreprise|du bureau)\b|\ben interne\b|\bchez moi\b|\ba la maison\b|\bau bureau\b|\bma maison\b|\blocal network\b|\bhome network\b|\bprivate network\b"
            r"|\binternal(?:ly)?\b|\boffice network\b|\bat home\b|\bat the office\b|\bmon wifi\b|\bmy wi-?fi\b|\ben local\b"),
]
HOSTS = r"vps|serveur dedie|cloud"  # where a machine is, not who reaches it
SYSTEMS = [("windows", r"\bwindows\b|\bpowershell\b|\bwin ?1[01]\b|\bcmd\b"), ("macos", r"\bmac\s?os\b|\bmacbook\b|\bimac\b|\bmon mac\b|\bmy mac\b|\bsur mac\b|\bon (?:a )?mac\b|\bosx\b"),
           ("rhel", r"\bcentos\b|\brhel\b|\bred ?hat\b|\bfedora\b|\balma(?:linux)?\b|\brocky\b"), ("ubuntu", r"\bubuntu\b"), ("debian", r"\bdebian\b|\braspbian\b|\braspberry\b|\bproxmox\b|\bmint\b"),
           ("linux", r"\blinux\b|\barch\b|\balpine\b|\bopensuse\b")]
GUARDS = {  # what the user says already protects the service
    "password": r"\bmots? de passe\b|\bmdp\b|\bpasswords?\b|\bauthentifi\w+|\bauthenticat\w+|\bidentifiants?\b",
    "key": r"\bcles? ssh\b|\bcle (?:publique|privee)\b|\bpar cle\b|\bavec (?:une |des )?cles?\b|\bssh keys?\b|\bkey[- ]based\b|\bkeys? only\b",
    "tls": r"\btls\b|\bssl\b|\bhttps\b|\bcertificats?\b|\bcertificates?\b|\bchiffre(?:e|es|s)?\b|\bencrypted\b",
    "source": r"\b(?:limite|limitee|restreint|restreinte|filtre|filtree|reserve|reservee|autorise|autorisee|accessible) (?:seulement |uniquement )?(?:a|aux|par|depuis|pour) (?:mon |mes |une |des |certaines |quelques |l'|la |les )?(?:ip|adresses?)\b"
              r"|\bwhitelist\w*|\bliste blanche\b|\ballow ?list\w*|\b(?:restricted|limited|filtered) (?:to|by) (?:my |a few |some |known |trusted )?(?:ips?|address\w*)\b",
}
# what makes it worse than its card says: nothing to prove who one is, a password others know or a key they hold, nothing encrypted
TAKEN = r"(?:vole\w*|stolen|derobe\w*|fuite\w*|leaked|compromis\w*|compromised|pirate\w*|hacked|publie\w*)"
SECRET = r"(?:cles?(?: privees?| ssh)*|(?:private |ssh )*keys?|mots? de passe|mdp|passwords?|identifiants?|credentials)"
COMPROMISED = re.compile(rf"\b({SECRET})\b[^.?!,;]{{0,25}}\b{TAKEN}\b|\b{TAKEN} (?:\w+ )?({SECRET})\b")
WEAK = (r"\b(?:sans|aucune?|pas de|no|without|with no|without any) (?:\w+ )?(?:mots? de passe|mdp|passwords?|authentification|authentication|login|identifiants?|tls|ssl|chiffrement|encryption)\b|\banonym\w+\b"
        r"|\b(?:mots? de passe|mdp|passwords?|identifiants?|login|credentials)\b[^.?!,;]{0,25}\b(?:partage\w*|shared|faibles?|weak|par defaut|default|habituels?|usual|reutilis\w+|reused|connu\w*)\b"
        r"|\b(?:default|shared|weak|usual|reused|old|vieux|vieil|ancien) (?:\w+ )?(?:mots? de passe|mdp|passwords?|credentials|login)\b|\blets? (?:anyone|everyone|anybody)\b|\blaisse (?:n'importe qui|tout le monde)\b")
# words of the dictionary's names that name something else in a sentence
NOT_NAMES = {"web interface", "bittorrent client", "client bittorrent", "ethernet", "clear text", "en clair", "federation", "interface web", "video streams", "flux video", "turn", "web", "server", "serveur", "api", "game", "source", "mail", "http server", "secure", "files", "remote", "consul", "vault", "nomad", "rust", "spegel", "agent", "proxy", "socks", "monitoring", "service", "database", "base de donnees",
             "tcp", "udp", "tls", "ssl", "domain", "www", "submission", "submissions", "ordonnanceur", "oracle",
             "windows", "tunnel", "vpn", "ai", "ia", "node", "queue", "cluster", "printer", "imprimante", "camera", "routeur", "router", "smart home", "caddy", "courier"}
KNOWN_AS = {"turn server": "stun-turn", "serveur turn": "stun-turn", "docker": "docker-api", "postgres": "postgresql", "mongo": "mongodb", "mosquitto": "mqtt", "samba": "smb", "bureau a distance": "rdp", "remote desktop": "rdp", "sql server": "mssql", "k8s": "kube-apiserver", "kubernetes": "kube-apiserver",
            "elastic": "elasticsearch", "apache2": "apache", "httpd": "apache", "sshd": "ssh", "wireguard": "wireguard", "openvpn": "openvpn", "maria db": "mariadb", "open webui": "open-webui", "home page": "http",
            "minecraft bedrock": "minecraft-bedrock", "minecraft pe": "minecraft-bedrock", "minecraft pocket edition": "minecraft-bedrock", "bedrock edition": "minecraft-bedrock", "bedrock server": "minecraft-bedrock", "serveur bedrock": "minecraft-bedrock"}
PORT = re.compile(r"\b(?:ports?|port n[o°]?)\s*(?:tcp|udp)?\s*(?:n[o°]\s*)?(\d{1,5})\b|(?<![\d.:/])(\d{1,5})\s*/\s*(tcp|udp)\b|(?:(?<=[a-z\]])|(?<=\.\d)|(?<=\.\d\d)|(?<=\.\d\d\d)):(\d{2,5})\b"
                  r"|\b(?:le|du|au|mon|son|the|my)\s+(\d{2,5})\b(?!\s*(?:%|megas?\b|m[eé]gas?|gigas?\b|mbps|mb/s|mbit\w*|mbits?/s|gbps|gbit\w*|kbps|ms\b|euros?|h\b|heures?|hours?|jours?|days?|ans?|years?|go\b|gb\b|mo\b|mb\b|ko\b|kb\b|ghz|mhz|g\b|metres?|m\b|personnes|people|machines|clients|postes|janvier|fevrier|mars|avril|mai|juin|juillet|aout|septembre|octobre|novembre|decembre)\b)")


# "udp 5353", "is it bad to have 5432 open"
COUNTED = frozenset("file fichier socket tab onglet connexion connection session machine account compte minute hour heure jour day euro".split())  # "opening 3000 connections" is no port
PORT_TOO = re.compile(r"()\b(?:opening|exposing|closing|forwarding|leaving|expose|open|leave|port forward|forward|exposer|ouvrir|fermer|rediriger|laisser) (?:up )?(\d{3,5})\b(?![\d.:/])(?! ?%)|\b(tcp|udp)\s+(\d{1,5})\b(?![\d.:/])|(?<![\d.:/-])()(\d{3,5})\s+(?:(?:est|is|was|left)\s+)?(?:open|ouverte?)\b(?!\s+source)")

# "debian 12", "windows 11", "ubuntu 24.04 lts": a system, never a port
VERSIONED = re.compile(r"\b(debian|ubuntu|windows(?: server)?|win|centos(?: stream)?|rhel|red ?hat|fedora|alma(?:linux)?|rocky(?: linux)?|mac ?os|proxmox(?: ve)?|raspbian|mint|opensuse|alpine|python|php|java)( ?\d+(?:\.\d+)*(?: lts)?)(?![\d/])")
# what is denied right before a word: "pas derrière un VPN", "sans mot de passe", "not behind a VPN"
DENIED = re.compile(r"\b(?:pas|sans|aucune?|jamais|plus|not|no|without|never|isn't|aren't)(?: (?:de|d'|du|un|une|le|la|les|des|encore|vraiment|any|a|an|the|yet|really|protege|protected"
                    r"|ouverte?s?|exposee?s?|accessibles?|visibles?|joignables?|directement|connexions?|logins?|sur|depuis|open|exposed|reachable|visible|directly|connections?|accept\w*|to|on|from))*\s*$")


def without_versions(f):
    """The text with the number of its operating system blanked, at the same length: positions stay right."""
    return VERSIONED.sub(lambda m: m.group(1) + " " * len(m.group(2)), f)


# the way that is not taken: "au lieu de le garder derrière un VPN", "instead of behind a VPN"
ASIDE = re.compile(r"\b(?:au lieu|plutot qu|a la place d|instead of|rather than)[^,.;:!?]*")


def kept(f):
    """The text without the alternatives it sets aside, at the same length."""
    return ASIDE.sub(lambda m: " " * len(m.group(0)), f)


def said(pattern, f):
    """Whether a text says something, and not that it is not so."""
    return any(not DENIED.search(f[:m.start()]) for m in re.finditer(pattern, f))


@dataclass
class Service:
    id: str
    port: int = None  # the port the user gives it, else its usual one
    proto: str = "tcp"
    entry: dict = None  # its card in the dictionary; None for a port nothing known uses
    said_port: bool = False
    pos: int = 0
    told: bool = False  # its port was said earlier in the conversation
    guessed: bool = False  # only a port was said: this is what usually listens there
    own_proto: bool = False  # its name says the protocol too: "dns over tls" is TCP, whatever its card holds

    def name(self, lang="fr"):
        if self.entry is None:
            return f"port {self.port}"
        return (self.entry["NameFR"] if lang == "fr" else self.entry["Name"]) or self.entry["Name"]

    @property
    def usual(self):
        return _usual(self.entry)[0] if self.entry else None


@dataclass
class Subject:
    services: list = field(default_factory=list)
    place: str = ""  # internet, lan, vpn, local, or "" when nothing says it
    guards: set = field(default_factory=set)
    system: str = ""
    earlier: bool = False  # the services come from an earlier message
    places: dict = field(default_factory=dict)  # position of a service: its own place, when the message says several
    weak: bool = False  # open without a password, with one that others know, or in the clear
    taken: str = ""  # "key" or "password": what others hold, stolen or leaked
    lost: set = field(default_factory=set)  # what protected it and no longer does: "n'accepte plus les connexions par clé"

    def place_of(self, service):
        return self.places.get(service.pos, self.place) if self.place or any(self.places.values()) else ""

    @property
    def one(self):
        return self.services[0] if self.services else None


_CACHE = {}


def dictionary():
    if "d" not in _CACHE:
        from vint.tools import Tools
        _CACHE["d"] = {e["ID"]: e for e in Tools("en", fmt=2).dict}
    return _CACHE["d"]


def _names():
    """[(name, id)], the longest first: "docker api" before "docker"."""
    if "n" not in _CACHE:
        out = dict(KNOWN_AS)
        for e in dictionary().values():
            for n in [e["Name"], e["NameFR"], e["ID"]] + (e["Aliases"] or []):
                for part in re.split(r"\s*[/(),]\s*", n or ""):
                    f = fold(part).strip()
                    if len(f) >= 3 and not f.isdigit() and f not in NOT_NAMES:
                        out.setdefault(f, e["ID"])
        _CACHE["n"] = sorted(out.items(), key=lambda x: -len(x[0]))
    return _CACHE["n"]


# "docker run -p 80:80 nginx": the command, not the API that answers on port 2375
COMMAND = r"(?! (?:run|compose|ps|exec|pull|push|build|logs|inspect|images?|containers?|networks?|volumes?|desktop|start|stop|restart|swarm|stack|hub|file)\b)"
# "dynamic dns", "a public dns record": a name kept up to date, not a DNS server of one's own
AFTER_NAME = {"docker": COMMAND, "dns": r"(?<!dynamic dns)(?<!dyn dns)(?<!public dns)(?! (?:dynamique|dyn|public|records?|entr(?:y|ies|ee|ees)|provider|panel|zone|cache)\b)"}


def _patterns():
    """[(name, id, compiled)]: several hundred names, more than the re module keeps compiled."""
    if "p" not in _CACHE:
        _CACHE["p"] = [(name, sid, re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-]){AFTER_NAME.get(name, '')}")) for name, sid in _names()]
    return _CACHE["p"]


# names that share a card with others, each with a port, or a protocol, of its own
OF_ITS_OWN = {"imaps": (993, "tcp"), "pop3s": (995, "tcp"), "smtps": (465, "tcp"), "rexec": (512, "tcp"), "rlogin": (513, "tcp"), "rlogind": (513, "tcp"), "rsh": (514, "tcp"), "https-alt": (8443, "tcp"),
              "whm": (2087, "tcp"), "kubernetes scheduler": (10259, "tcp"), "controller manager": (10257, "tcp"), "deluged": (58846, "tcp"), "guacd": (4822, "tcp"), "cldap": (389, "udp"),
              "dns over tls": (853, "tcp"), "dns-over-tls": (853, "tcp"), "dns sur tls": (853, "tcp")}


def _usual(e, name=""):
    """(port, protocol) an entry answers on; a product with none of its own (nginx) has its protocol's (HTTP)."""
    if name in OF_ITS_OWN:
        return OF_ITS_OWN[name]
    for x in (e, dictionary().get(e.get("Protocol") or "")):
        if x and (x["Ports"] or x["UDP"]):
            return (x["Ports"] or x["UDP"])[0], "tcp" if x["Ports"] else "udp"
    return None, "tcp"


def by_port(port, proto="tcp"):
    for e in dictionary().values():
        if port in ((e["UDP"] if proto == "udp" else e["Ports"]) or []):
            return e
    if proto == "tcp":
        return next((e for e in dictionary().values() if port in (e["UDP"] or [])), None)
    return None


def _sibling(entry, port, proto):
    """The other service of the same product that has this port: "Minecraft, port 25575" is its remote console (RCON),
    which must stay closed, and not the game, which may be open."""
    own = entry and (entry["Ports"] or []) + (entry["UDP"] or [])
    if not own or port in own:
        return None
    e = by_port(port, proto or "tcp")
    return e if e and e["ID"].split("-")[0] == entry["ID"].split("-")[0] else None


def named(f):
    """[(start, end)] of every service or operating system a text names."""
    out = [(m.start(), m.end()) for name, _, rx in _patterns() if name in f for m in rx.finditer(f)]
    return out + [(m.start(1), m.end(1)) for m in VERSIONED.finditer(f)]


def without_names(f):
    """A text without the names of the services it holds."""
    for name, _, rx in _patterns():
        if name in f:
            f = rx.sub(" ", f)
    return f


def ports(f):
    """[(port, proto or "", position)] a message calls ports, in order."""
    f = without_versions(f)
    out = []
    for m in PORT.finditer(f):
        p = next((int(g) for g in (m.group(1), m.group(2), m.group(4), m.group(5)) if g), 0)
        if 0 < p < 65536 and p not in [x[0] for x in out]:
            out.append((p, m.group(3) or "", m.start()))
    for m in PORT_TOO.finditer(f):
        if (w := re.match(r" ?([a-z]+)", f[m.end():])) and w.group(1).rstrip("s") in COUNTED:
            continue
        p = int(m.group(2) or m.group(4) or m.group(6))
        if 0 < p < 65536 and p not in [x[0] for x in out]:
            out.append((p, m.group(3) or "", m.start()))
    for m in re.finditer(r"\bports?\s+(\d{1,5}(?:\s*(?:,|et|and|&|ou|or)\s*\d{1,5})+)", f):  # "les ports 80, 443 et 22"
        for n in re.finditer(r"\d{1,5}", m.group(1)):
            p = int(n.group())
            if 0 < p < 65536 and p not in [x[0] for x in out]:
                out.append((p, "", m.start(1) + n.start()))
    return sorted(out, key=lambda x: x[2])


# "postgres on 5433", "ssh is on port 4822": what comes right after a name is that service's own port
OWN_PORT = re.compile(r"(?: (?:server|service|daemon|serveur))?(?: (?:is|est|runs?|running|tourne|listens?|listening|ecoute))* (?:on|sur) (?:port |le port |le )?(\d{2,5})\b(?![.:/\d-])(?! ?(?:%|mbps|gbps|mb|gb|go|mo|ms|minutes?|hours?|heures?|jours?|days?|machines?|pcs?|serveurs?|servers?|vms?)\b)")


def services(text):
    """The services and ports a message names, in its order. A name and a port side by side are one service
    ("grafana sur le port 3000"); a tunnel or a VPN named as the way in is none."""
    f = fold(text)
    found, taken, own = [], [], {}
    for name, sid, rx in _patterns():
        for m in rx.finditer(f) if name in f else ():
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            taken.append((m.start(), m.end()))
            if name == "bonjour" and not re.search(r"\w", f[:m.start()]) and not re.match(r" (?:est|ecoute|tourne|is|runs|listens|sur le port)\b", f[m.end():]):
                continue  # a greeting, not Apple's service
            if re.search(r"\b(?:tunnel|cles?|via|over|through|par|en) $", f[:m.start()]) and sid in ("ssh", "openvpn", "wireguard") or re.match(r" (?:tunnel|keys?)\b", f[m.end():]):
                continue  # "à travers un tunnel SSH": a way to reach a service
            e = dictionary().get(sid)
            port, proto = _usual(e, name) if e else (None, "tcp")
            if e and (sid not in [s.id for s in found] or name in OF_ITS_OWN and port not in [s.port for s in found if s.id == sid]):
                found.append(Service(sid, port, proto, e, pos=m.start(), own_proto=name in OF_ITS_OWN))
                if (x := OWN_PORT.match(f, m.end())) and 0 < int(x.group(1)) < 65536:
                    own[int(x.group(1))] = (found[-1], x.start(1))
    said = ports(f)
    said += [(p, "", at) for p, (_, at) in own.items() if p not in [x[0] for x in said]]
    for p, proto, pos in said:
        owner = own[p][0] if p in own else next((s for s in found if s.entry and p in (s.entry["Ports"] or []) + (s.entry["UDP"] or [])), None)
        if owner is None and len(found) == 1 and len(said) == 1:
            a, b = sorted((found[0].pos, pos))
            owner = None if re.search(r",|;|\+|&|\b(?:et|and|ou|or|puis|then|mais|but|plus|ainsi que|as well as|also|aussi)\b", f[a:b]) else found[0]  # "ssh sur le port 2222", not "grafana et le port 25565"
        if owner is not None and (e := _sibling(owner.entry, p, proto)):
            owner.id, owner.entry = e["ID"], e
        if owner is not None:
            owner.port, owner.said_port = p, True
            owner.proto = proto or ("udp" if owner.entry and p in (owner.entry["UDP"] or []) and p not in (owner.entry["Ports"] or []) else owner.proto)
            continue
        e = by_port(p, proto or "tcp")
        found.append(Service(e["ID"] if e else f"port-{p}", p, proto or ("udp" if e and p not in (e["Ports"] or []) else "tcp"), e, True, pos, guessed=e is not None))
    return sorted(found, key=lambda s: s.pos)


# between two places, says that both are true: "derrière un VPN mais aussi ouvert sur Internet"
BOTH = re.compile(r"[,;]| (?:et|and|mais|but|aussi|also|egalement|plus|ainsi que|as well as) ")


def place(f):
    """Where it can be reached from. A tunnel wins over the internet it goes through ("depuis Internet par un VPN"), not
    over an opening said beside it: one door open to all is enough."""
    f = kept(f)
    first = next((k for k, p in PLACES if said(p, f)), "")
    if first in ("vpn", "local"):
        at = {k: [m for m in re.finditer(p, f) if not DENIED.search(f[:m.start()])] for k, p in PLACES if k in (first, "internet")}
        for a in at[first]:
            for b in at["internet"]:
                between = f[min(a.end(), b.end()):max(a.start(), b.start())]
                if not re.search(HOSTS, b.group(0)) and BOTH.search(between):
                    return "internet"
    return first


def guards(f):
    f = kept(f)
    return {k for k, p in GUARDS.items() if said(p, f)}


def taken(f):
    """What others hold: "key", "password" or "" ("my key was not stolen")."""
    m = COMPROMISED.search(f)
    if not m or DENIED.search(f[:m.start()]) or re.search(r"\b(?:pas|jamais|not|never|sans|without)\b|n't\b", m.group(0)):
        return ""
    return "key" if re.search("cle|key", m.group(1) or m.group(2)) else "password"


def lost(f):
    """The protections a message says are gone."""
    gone = re.compile(r"\b(?:plus|no longer|any ?more|stopped)\b")
    return {k for k, p in GUARDS.items() for m in re.finditer(p, f) if DENIED.search(f[:m.start()]) and gone.search(DENIED.search(f[:m.start()]).group(0)) or re.search(r"\bno longer (?:\w+ ){0,3}$", f[:m.start()])}


def system(f):
    return next((k for k, p in SYSTEMS if re.search(p, f)), "")


def places(question, found, whole):
    """The place of each service, by its position: "redis derrière un VPN et mysql ouvert sur Internet" says two
    things of two services. One place in the message is said of all of them."""
    f = fold(question)
    parts, at = [], 0
    for m in re.finditer(r"[,;]| (?:et|and|mais|but|while|alors que|tandis que|contrairement a) ", f):
        parts.append((at, m.start()))
        at = m.end()
    parts.append((at, len(f)))
    said_in = [(a, b, place(f[a:b])) for a, b in parts]
    if len({x for _, _, x in said_in if x}) < 2:
        return {s.pos: whole for s in found}
    out = {}
    for s in found:
        i = next(i for i, (a, b, _) in enumerate(said_in) if a <= s.pos < b or i == len(said_in) - 1)
        own = [said_in[i][2]]
        for a, b, x in said_in[i + 1:]:  # what follows and names no other service goes on about this one
            if any(a <= o.pos < b for o in found):
                break
            own.append(x)
        out[s.pos] = "internet" if "internet" in own else next((x for x in own if x), "")
    return out


def read(question, history=(), inherit=True):
    """The Subject of a message; what it leaves out is taken from the user's last messages, the latest first: "it is
    open to the internet now" takes the place of an earlier "behind a VPN"."""
    f = fold(question)
    s = Subject(services(question), place(f), guards(f), system(f), weak=bool(re.search(WEAK, f) or taken(f)), taken=taken(f), lost=lost(f))
    s.places = places(question, s.services, s.place)
    if not inherit or not history:
        return s
    from vint.provenance import user_turns
    named = bool(s.services)
    for told in reversed(user_turns([t for t in history if not (isinstance(t, dict) and t.get("memory"))])[-LOOK_BACK:]):
        ft = fold(told)
        s.system = s.system or system(ft)
        before = services(told)
        for x in s.services:  # "i use ssh on port 2222", said earlier: its port from now on
            if not x.said_port and x.entry is not None and (y := next((y for y in before if y.id == x.id and y.said_port), None)):
                x.port, x.proto, x.told = y.port, y.proto, True
        if named or s.services:
            continue
        s.place = s.place or place(ft)
        s.guards |= guards(ft)
        s.taken = s.taken or taken(ft)
        s.weak = s.weak or bool(re.search(WEAK, ft) or s.taken)
        if before:
            s.services, s.earlier = before, True
            s.places = places(told, before, s.place)
            if any(v != s.place for v in s.places.values()) and place(f):
                s.places = {k: s.place for k in s.places}
    return s
