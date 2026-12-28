"""How to see something on one's own machine or network: the commands, for the system the user has.

Vint sees nothing of the user's machine: when a question asks for its state (which program listens, which version runs,
who is connected), the honest answer is the command that shows it. Each entry reads one kind of question and gives the
commands by system; a value of the question (a port, a host) is put in, never invented: SERVER, NAME stand for what the
user did not say."""
import re
from dataclasses import dataclass, field

from vint.family import fold
from vint.host import verdict

HOST = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))(?![\w-])|(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", re.I)
FILES = re.compile(r"\.(?:conf|cfg|ini|json|ya?ml|txt|log|py|sh|js|html?|service|d|cnf|key|pem|crt|xml|csv|exe)$", re.I)


@dataclass
class View:
    key: str
    lead: tuple  # (fr, en): what the commands show
    by: dict = field(default_factory=dict)  # system: [commands]; "any" when they are the same everywhere
    read: tuple = ("", "")  # how to read what they print
    outside: bool = False  # to be run from another network


def host_in(question):
    m = next((m for m in HOST.finditer(question) if not FILES.search(m.group(0))), None)
    return m.group(0) if m else ""


SEE = r"\b(?:voir|savoir|connaitre|trouver|verifier|tester|regarder|lister|afficher|identifier|reperer|surveiller|consulter|check|see|find|know|tell|test|list|show|verify|look up|monitor|quel(?:le)?s?|qui|combien|est-ce que|which|what|who|how many|is|are|does)\b"
VERSIONED = {"nginx": "nginx -v", "apache": "apachectl -v", "ssh": "ssh -V", "openssh": "ssh -V", "mysql": "mysql --version", "mariadb": "mariadb --version", "postgresql": "psql --version", "redis": "redis-server --version",
             "docker-api": "docker version", "mongodb": "mongod --version", "ollama": "ollama --version", "grafana": "grafana-server -v", "openvpn": "openvpn --version", "wireguard": "wg --version", "memcached": "memcached -V", "mqtt": "mosquitto -h | head -1"}


def _listener(f, s, h, q):
    if not re.search(r"\b(?:process|program|programme|processus|app|application|pid)\b[^.?!]{0,20}\b(?:owns?|holds?|has|is on|is using|uses|behind|tient|detient|occupe|utilise|derriere)\b[^.?!]{0,20}\bport\b|\b(?:quel(?:le)?|qui|which|what|who)\b[^.?!]{0,40}\b(?:programme|process\w*|logiciel|application|appli|service|truc|chose|program|software|app)?\b[^.?!]{0,40}\b(?:ecoute|utilise|occupe|tourne|prend|bloque|se cache|listen\w*|us(?:es|ing)|runs?|running|hold\w*|tak\w+|bound|behind|derriere)\b", f):
        return None
    if s is None or not s.said_port or re.search(r"\b(?:habituel\w*|generalement|normalement|par defaut|d'habitude|usual\w*|typical\w*|normally|by default|standard)\b", f):
        return None  # "quel service écoute habituellement sur le port 22 ?": a fact, not this machine
    p = s.port
    return View("listener", (f"Le programme qui tient le port {p}", f"The program that holds port {p}"),
                {"linux": [f"sudo ss -ltnup 'sport = :{p}'"], "macos": [f"sudo lsof -nP -i :{p}"], "windows": [f"Get-Process -Id (Get-Net{'UDPEndpoint' if s.proto == 'udp' else 'TCPConnection -State Listen'} -LocalPort {p}).OwningProcess"]},
                ("Rien d'affiché : aucun programme n'écoute sur ce port.", "Nothing printed: no program listens on this port."))


def _open_ports(f, s, h, q):
    if s is not None and s.said_port or not re.search(r"\b(?:quels?|liste\w*|voir|savoir|connaitre|afficher|which|what|list|see|show|find)\b[^.?!]{0,30}\bports?\b[^.?!]{0,30}\b(?:ouverts?|en ecoute|ecoutent|exposes?|open|listening|exposed)\b|\bports? (?:ouverts?|open)\b[^.?!]{0,20}\b(?:sur|on) (?:ma|mon|my)\b|\b(?:see|show|list|find|check|voir|lister|liste\w*|trouver|afficher|affiche\w*)\b[^.?!]{0,20}\b(?:(?:open|listening) ports|ports (?:ouverts|en ecoute))\b", f):
        return None
    if re.search(r"\b(?:devrai\w*|doit|doivent|faut|should|must|laisser|normal\w*|grave)\b", f):
        return None
    return View("ports", ("Les ports en écoute sur la machine, avec leur programme", "The ports the machine listens on, with their program"),
                {"linux": ["sudo ss -ltnup"], "macos": ["sudo lsof -nP -iTCP -sTCP:LISTEN"], "windows": ["Get-NetTCPConnection -State Listen | Sort-Object LocalPort"], "outside": [f"tcpcat {h or 'SERVER'} -p -"]},
                ("`127.0.0.1` ou `::1` : visible de la machine seulement. `0.0.0.0`, `*` ou `[::]` : visible du réseau.", "`127.0.0.1` or `::1`: seen from the machine only. `0.0.0.0`, `*` or `[::]`: seen from the network."))


def _reachable(f, s, h, q):
    if s is None or not s.port or not re.search(r"\b(?:est|soit|is|be|si|if|whether|verifier|tester|savoir|check|test|voir|see|tell)\b[^.?!]{0,50}\b(?:ouverte?|joignable|accessible|repond|ferme|open|reachable|closed|answering)\b", f):
        return None
    if re.search(r"\b(?:grave|dangereu\w+|risque\w*|safe|ok|normal|pourquoi|why|dangerous|devrai\w*|should|passe)\b", f) or not re.search(r"\b(?:comment|how|verifier|tester|savoir|check|test|voir|see|tell|est-ce que|is|est)\b", f):
        return None
    if re.search(r"\b(?:j'ai|mon serveur a|i have|my server has)\b", f):
        return None  # says that it is open
    if verdict.turned(f):
        return None  # "grafana est accessible de dehors, je peux garder ça ?": an opinion on what is known to be open
    udp = s.proto == "udp"
    return View("reachable", (f"Si le port {s.port} répond, vu d'une autre machine", f"Whether port {s.port} answers, seen from another machine"),
                {"any": [f"tcpcat {h or 'SERVER'} -p {s.port}" + (" -sU" if udp else "")], "linux": [f"nc -{'u' if udp else ''}zv {h or 'SERVER'} {s.port}"], "macos": [f"nc -{'u' if udp else ''}zv {h or 'SERVER'} {s.port}"], "windows": [f"Test-NetConnection {h or 'SERVER'} -Port {s.port}"]},
                ("À lancer hors du réseau à tester (partage de connexion d'un téléphone, par exemple) : de l'intérieur, la box et le pare-feu ne se voient pas.", "Run it from outside the network to test (a phone's hotspot, for instance): from inside, the router and the firewall do not show."), True)


def _version(f, s, h, q):
    if not re.search(r"\bversions?\b", f) or s is None or s.entry is None or re.search(r"\bversion (?:de |d')?(?:tls|ssl|http|ip|snmp|smb)\b|\b(?:difference|derniere|latest|vulnerab\w+|cve)\b|\d+\.\d+", f):
        return None
    name = s.name("fr" if s else "en")
    cmd = VERSIONED.get(s.id)
    return View("version", (f"La version de {name}", f"The version of {s.name('en')}"),
                {"linux": ([cmd] if cmd else []) + [f"dpkg -l | grep -i {s.id.split('-')[0]}"], "any": [f"tcpcat {h or 'SERVER'} -p {s.port} -sV"]},
                ("La deuxième commande lit la bannière à distance ; un service peut la cacher ou la fausser.", "The second command reads the banner from afar; a service can hide it or change it."))


def _connected(f, s, h, q):
    if not re.search(r"\b(?:qui|combien|who|how many|quelles? (?:personnes|machines|connexions?)|which (?:users|connections))\b[^.?!]{0,60}\b(?:connect\w*|en ligne|online|logged)\b|\b(?:utilisateurs|personnes|users|people)\b[^.?!]{0,20}\b(?:connect\w*|logged)\b", f) or re.search(r"\bwi-?fi\b|\bbox\b|\breseau\b|\bnetwork\b", f):
        return None
    only = f" '( sport = :{s.port} )'" if s and s.port else ""
    return View("connected", ("Les connexions ouvertes à cet instant", "The connections open right now"),
                {"linux": ["who", f"ss -tn state established{only}"], "macos": ["who", "netstat -an | grep ESTABLISHED"], "windows": ["query user", "Get-NetTCPConnection -State Established"]},
                ("`who` donne les sessions ouvertes ; la suite, les machines connectées, une par ligne.", "`who` lists the open sessions; the next one, the connected machines, one per line."))


def _devices(f, s, h, q):
    if not re.search(r"\b(?:qui|quels? (?:appareils?|machines?)|combien d'appareils|appareils? connectes?|machines? connectees?|voisins?|intrus|quelqu'un|who|which devices|what devices|devices|neighbou?rs?|someone|anyone)\b[^.?!]{0,60}\b(?:wi-?fi|box|reseau|lan|network|router)\b"
                     r"|\b(?:adresse )?ip (?:de|du|of) (?:mon |ma |my |l'|la |le |the )?(?:imprimante|tele\w*|camera|nas|box|raspberry|telephone|pc|ordinateur|printer|tv|phone|computer|router)\b|\b(?:printer|camera|nas|tv|phone|raspberry(?: pi)?)'?s? (?:ip|address)\b", f):
        return None
    if re.search(r"\b(?:pourquoi|why|bloquer|block|empecher|prevent|changer|change|configurer|configure|fixer|statique|static)\b", f):
        return None
    if re.search(r"\b(?:can|could|peut|pourrai\w*|est-ce que) (?:quelqu'un|someone|anyone|somebody|anybody|qui que ce soit)\b", f) and re.search(r"\b(?:see|reach|access|open|voir|acceder|atteindre|joindre)\b", f):
        return None  # "can anyone on my network see the site?": what they can reach, not who they are
    return View("devices", ("Les appareils présents sur ton réseau, avec leur adresse", "The devices on your network, with their address"),
                {"linux": ["ip neigh"], "macos": ["arp -a"], "windows": ["arp -a"], "any": ["tcpcat 192.168.1.0/24 --top-ports 20"]},
                ("La page de la box, rubrique « appareils connectés », est la plus complète : elle garde aussi les noms. Remplace `192.168.1.0/24` par ton réseau.", "The router's page, under \"connected devices\", is the most complete: it keeps the names too. Replace `192.168.1.0/24` with your network."))


def _address(f, s, h, q):
    if re.search(r"\b(?:which|what|quels?)\b[^.?!]{0,15}\bdns(?: servers?)?\b[^.?!]{0,40}\b(?:ask\w*|us(?:e|es|ing)|query\w*|interroge\w*|utilise\w*)\b", f) and re.search(r"\b(?:my|mon|ma|i|je|j'|this|ce|cette)\b", f):
        return View("dns", ("Le serveur DNS que ta machine utilise", "The DNS server your machine uses"), {"linux": ["resolvectl status"], "macos": ["scutil --dns | grep nameserver"], "windows": ["Get-DnsClientServerAddress"]})
    if re.search(r"\b(?:quelle est|c'est quoi|connaitre|trouver|voir|savoir|what(?:'s| is)|find|see|know|check)\b[^.?!]{0,20}\b(?:mon|ma|my)\b[^.?!]{0,12}\b(?:(?:adresse )?ip|address)\b", f) and not re.search(r"\b(?:my|mon|ma) (?:\w+ )?(?:router|box|routeur|gateway|passerelle)\b", f):
        public = re.search(r"\bpubli\w+\b", f)
        return View("address", ("Ton adresse publique, vue d'Internet" if public else "L'adresse de ta machine sur ton réseau", "Your public address, as the Internet sees it" if public else "Your machine's address on your network"),
                    {"any": ["dig +short myip.opendns.com @resolver1.opendns.com"]} if public else {"linux": ["ip -brief address"], "macos": ["ipconfig getifaddr en0"], "windows": ["ipconfig"]})
    if re.search(r"\b(?:quel(?:le)?|connaitre|trouver|voir|savoir|what|find|which|see)\b[^.?!]{0,30}\b(?:passerelle|gateway|adresse (?:ip )?de (?:ma |la )?(?:box|routeur)|(?:ip|address) of (?:my|the) router|router'?s? (?:ip|address))\b", f) and re.search(r"\b(?:ma|mon|my|la box|the)\b", f):
        return View("gateway", ("L'adresse de ta box (la passerelle)", "The address of your router (the gateway)"), {"linux": ["ip route show default"], "macos": ["route -n get default"], "windows": ["Get-NetRoute -DestinationPrefix 0.0.0.0/0"]})
    if re.search(r"\b(?:quels?|connaitre|voir|savoir|which|what|see|find)\b[^.?!]{0,20}\b(?:serveurs? )?dns\b[^.?!]{0,20}\b(?:j'utilise|utilise mon|mon pc|ma machine|i use|am i using|my (?:pc|computer|machine)|(?:is|does) my [^.?!]{0,20}(?:ask\w*|us(?:e|ing)|query\w*))\b", f):
        return View("dns", ("Le serveur DNS que ta machine utilise", "The DNS server your machine uses"), {"linux": ["resolvectl status"], "macos": ["scutil --dns | grep nameserver"], "windows": ["Get-DnsClientServerAddress"]})
    return None


def _flush(f, s, h, q):
    if not re.search(r"\b(?:flush\w*|clear\w*|empty\w*|purge\w*|reset\w*|vid(?:e|er|ez)|effac\w+|renouvel\w+)\b[^.?!]{0,25}\b(?:dns|resolver)\b", f) or re.search(r"\b(?:pourquoi|why|what is|c'est quoi)\b", f):
        return None
    return View("flush", ("Vider le cache DNS de la machine", "Clear the machine's DNS cache"), {"linux": ["sudo resolvectl flush-caches"], "macos": ["sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"], "windows": ["Clear-DnsClientCache"]},
                ("Sous Linux, la commande vaut pour systemd-resolved. Le navigateur a son propre cache, et la box aussi : redémarre-les si l'ancienne adresse revient.", "On Linux, the command is for systemd-resolved. The browser has a cache of its own, and so does the router: restart them if the old address comes back."))


def _certificate(f, s, h, q):
    if not re.search(r"\bcertificats?\b|\bcertificates?\b|\bcert\b", f) or not re.search(r"\b(?:expir\w+|perim\w+|date|valide|valable|fin|valid\w*|run out|renew\w*|quand|when)\b", f) or re.search(r"\b(?:renouvel\w+|pourquoi|why)\b", f):
        return None
    where = h or "SITE"
    return View("certificate", ("La date de fin du certificat", "The end date of the certificate"), {"linux": [f"openssl s_client -connect {where}:443 -servername {where} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates"],
                "macos": [f"openssl s_client -connect {where}:443 -servername {where} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates"]}, ("`notAfter` est la date de fin.", "`notAfter` is the end date."))


def _attempts(f, s, h, q):
    if not re.search(r"\b(?:attaqu\w+|tentatives?|essaye? de|intrusions?|pirat\w+|hack\w+|attack\w*|attempts?|brute\W?force|break in|connexions? (?:echouees?|ratees?|suspectes?)|failed logins?|logs?|journaux)\b", f):
        return None
    if not re.search(r"\b(?:qui|combien|voir|savoir|comment|m'a|m'ont|hier|cette nuit|who|how many|see|know|how|last night|yesterday|check|find out|quelqu'un|someone)\b", f) or re.search(r"\b(?:comment (?:attaquer|pirater|hacker)|how to (?:hack|attack)|empecher|prevent|stop|bloquer|block|c'est quoi|what is|marche|works?|fonctionne)\b", f):
        return None
    return View("attempts", ("Les connexions SSH refusées, avec l'adresse d'où elles viennent", "The refused SSH logins, with the address they come from"),
                {"linux": ["sudo journalctl -u ssh -u sshd --since yesterday | grep -Ei 'failed|invalid'", "last -20"], "windows": ["Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20"]},
                ("Une adresse n'est pas une personne : c'est souvent une machine piratée ou louée.", "An address is not a person: it is often a hacked or rented machine."))


def _rules(f, s, h, q):
    if re.fullmatch(r"\W*(?:what(?:'s| is| are)|c'est quoi|qu'est-ce qu\w*(?: est)?(?: c'est)?|explain|explique\w*)(?: (?:a|an|the|un|une|le|les))? (?:firewalls?|pare-?feux?)\W*", f):
        return None  # the word itself, not the rules of this machine
    if (not re.search(r"\b(?:voir|lister|afficher|connaitre|verifier|savoir|etat|see|list|show|check|status|is|does|tell)\b[^.?!]{0,40}\b(?:pare-?feu|firewall|ufw|firewalld|iptables|nftables)\b", f) or re.search(r"\b(?:configur\w+|activer|enable|desactiver|disable|installer|install)\b", f)
            or re.search(r"\b(?:ouvr\w+|ferm\w+|bloqu\w+|autoris\w+|allow\w*|block\w*|open|close)\b", f) and not re.search(r"\b(?:si|if|whether|quels?|which|ce que|what|is|does)\b", f)):
        return None
    from vint.host.ask import TOOLS
    t = next((k for k, p in TOOLS if re.search(p, f)), "")
    own = {"ufw": ["sudo ufw status verbose"], "firewalld": ["sudo firewall-cmd --list-all"], "nftables": ["sudo nft list ruleset"], "iptables": ["sudo iptables -L -n -v --line-numbers"]}
    return View("rules", ("Les règles de pare-feu en place", "The firewall rules in place"), {"linux": own.get(t, ["sudo ufw status verbose", "sudo nft list ruleset"]), "macos": ["/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"], "windows": ["Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction"]})


def _wifi_key(f, s, h, q):
    if not re.search(r"\b(?:mots? de passe|mdp|cle|code|password|key)\b[^.?!]{0,25}\b(?:wi-?fi|box|livebox|freebox|bbox|routeur|router)\b|\b(?:wi-?fi|router|box)(?:'s)? (?:password|key)\b", f) or re.search(r"\b(?:chang\w+|modifi\w+|voisin\w*|neighbou?r\w*|pirat\w+|hack\w*|crack\w*|craqu\w+|defaut|default|meilleur|best|fort|strong|choisir|choose|pourquoi|why)\b", f):
        return None
    if re.search(r"\badmin\w*\b|\binterface\b|\bpage\b", f):
        return View("box_admin", ("Le mot de passe d'administration est sur l'étiquette de la box, ou celui que tu as choisi", "The administration password is on the router's label, or the one you chose"), {},
                    ("S'il est perdu, une remise à zéro de la box (petit bouton, 10 secondes) remet celui de l'étiquette ; elle efface aussi tes réglages.", "If it is lost, a factory reset (small button, 10 seconds) brings back the label's one; it also erases your settings."))
    return View("wifi_key", ("La clé Wi-Fi est sur l'étiquette de la box ; un ordinateur déjà connecté la connaît aussi", "The Wi-Fi key is on the router's label; a computer already connected knows it too"),
                {"linux": ["nmcli device wifi show-password"], "macos": ["security find-generic-password -wa NETWORK_NAME"], "windows": ["netsh wlan show profile name=\"NETWORK_NAME\" key=clear"]})


def _path(f, s, h, q):
    if not re.search(r"\b(?:par ou pass\w+|chemin|trajet|route|traceroute|which way|path)\b[^.?!]{0,60}\b(?:paquets?|jusqu'a|vers|packets?|to)\b", f) or not h or not re.search(r"\b(?:comment|voir|savoir|how|see|find)\b", f):
        return None
    return View("path", (f"Les routeurs traversés jusqu'à {h}", f"The routers crossed on the way to {h}"), {"linux": [f"mtr -rwc 10 {h}"], "macos": [f"traceroute {h}"], "windows": [f"tracert {h}"]},
                ("Une ligne d'étoiles n'est pas une panne : ce routeur ne répond simplement pas.", "A line of stars is no fault: that router simply does not answer."))


def _resolve(f, s, h, q):
    if not h or h[0].isdigit() and h.count(".") == 3 or not re.search(r"\b(?:adresse ip|ip|address|resou\w+|resolve\w*|enregistrements?|records?|mx|txt|ns)\b", f) or not re.search(r"\b(?:quelle?s?|trouver|voir|connaitre|savoir|comment|what|find|see|how|which|look)\b", f):
        return None
    kind = next((k for k in ("mx", "txt", "ns", "aaaa") if re.search(rf"\b{k}\b", f)), "")
    return View("resolve", (f"Ce que le DNS répond pour {h}", f"What the DNS answers for {h}"), {"linux": [f"dig +short {h}{' ' + kind.upper() if kind else ''}"], "macos": [f"dig +short {h}{' ' + kind.upper() if kind else ''}"], "windows": [f"Resolve-DnsName {h}{' -Type ' + kind.upper() if kind else ''}"]})


VIEWS = [_wifi_key, _flush, _listener, _certificate, _version, _reachable, _open_ports, _connected, _devices, _address, _rules, _path, _resolve, _attempts]


def find(question, subject):
    """The View a message asks for, or None."""
    f = fold(question)
    if len(f) > 240 or re.search(r"\b(?:mieux|better|vaut|choisir|choose|compar\w+|conseill\w*|recommand\w*|recommend\w*)\b", f):
        return None  # an opinion or a choice, not something to go and look at
    serves = re.search(r"\bwhat(?:'s| is|s)\b[^?.!]{0,25}\bfor\b|\b(?:a quoi (?:ca |il |elle )?sert|(?:ca )?sert a quoi)\b", f)
    for v in VIEWS:
        if serves and v in (_reachable, _listener):
            continue  # "631/tcp open ipp, what's ipp for?": what it is, not whether it answers
        r = v(f, subject.one, host_in(question), question)
        if r is not None:
            return r
    return None
