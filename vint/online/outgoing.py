"""What a web search written by the open model may carry (vint/online/browse.py).

By construction, not by exclusion: a word of the conversation leaves only when a public list shipped with Vint knows it
(titles of the RFCs, service dictionary, cards, vint/data/public_words.json), or when the user asked for that very word
to be looked up ("cherche Zoraxy sur Internet", "c'est quoi Zoraxy ?"). Every other word stays: the name of a machine, a
person, a company, a password that looks like nothing.

Never, even asked for: addresses (IPv4, IPv6, MAC, e-mail), the start of an address, domains of the conversation, paths,
secrets, what is introduced as a name, a code or a password, versions and unusual ports read in a scan. They are looked for
in every way of writing them: "moon-fox" is also "moon fox" and "moonfox", 00:11:22:33:44:55 is also 001122334455, and
364812 is also "36 48 12".

The whole conversation counts: what the user wrote, pasted passages included, what was answered, what the tools gave, the
machines of a scan and of a drawing. A word the model brings by itself is its own knowledge; once it has the web under its
eyes, only public words, words of the user that may leave, and words the web itself showed may be added: a page cannot make
it spell something out."""
import json
import re
import unicodedata
from pathlib import Path

from vint import redact
from vint.family import CVE_RE, RFC_RE, fold
from vint.online.privacy import BLOCKED, DOMAIN, FUNCTION, MACHINE, REAL_BANNER, _vocabulary

DATA = Path(__file__).resolve().parent.parent / "data"
TOKEN = re.compile(r"[^\W_]+(?:[-_.][^\W_]+)*")
STRUCTURE = [  # what never leaves, whoever wrote it; harder than privacy.BLOCKED on odd ways of writing
    ("e-mail address", re.compile(r"[^\s@]+@[^\s@]+")),
    ("IPv4 address", re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")),
    ("MAC address", re.compile(r"\b(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}\b|\b(?=[0-9a-f]*\d)[0-9a-f]{12}\b", re.I)),
    *[(what, rx) for what, rx in BLOCKED if what in ("IPv6 address", "MAC address", "path")],
    ("path", re.compile(r"\b[a-z]:\\|\\|(?:^|\s)\.{1,2}/|~/|\w/\w+/\w", re.I)),
    ("number", re.compile(r"(?<![\dx])\d{8,}|\b0x(?!80|0000|c000)[0-9a-f]{5,}", re.I)),  # an address written as one number, a phone number
]
NAMING = (r"(?:nomme\w*|named|appele\w*|s'? ?appell(?:e|ent|ait|aient)|called|hostname|intitule\w*|surnomme\w*)")
LABEL = (r"(?:password|passwd|passphrase|pwd|pass|psk|mots? de passe|mdp|secret|token|jeton|cle|clef|key|bearer|community|communaute|pin|digicode|code (?:wi-?fi|secret|pin|d'acces|de la porte)|login|username|"
         r"user|utilisateur|identifiants?|compte|account|ssid|prenom|surname)")
FORCED = re.compile(rf"(?:\b{NAMING}(?: (?:est|is|:))?|\b{LABEL}\s*(?:[:=]|=>|->)|\b(?:mr|mme|mlle|mrs|ms|monsieur|madame|mademoiselle)\.?)\s*[\"'«“`(]*\s*$")
# "a protocol called VXLAN": what is introduced is a public thing, or a word no list knows and that stays anyway
A_KIND = re.compile(rf"\b(?:protocol\w*|techni\w+|method\w*|technolog\w+|standards?|normes?|mecanismes?|mechanisms?|attacks?|attaques?|commandes?|commands?|tools?|outils?|logiciels?|software|programs?|programmes?|features?|fonctions?|options?|concepts?|erreurs?|errors?)\b[^.!?\n]{{0,20}}\b{NAMING}\s*[\"'«“`(]*\s*$")
# "le nom du reseau est Orange"
NAME_IS = re.compile(r"\b(?:noms?|names?|prenom|surname|ssid|hostname)\b[^.!?\n]{0,40}?\s(?:est|is|etait|was|c'est)\s+[\"'«“`]?\s*$")
# a number given as a code: "le code du portier est 781", "PIN 36 48 12"; not an error code
A_CODE = re.compile(r"\b(?:codes?|pin|digicode|passcode|combinaison|combination)\b[^.!?\n]{0,30}$")
IS = re.compile(r"(?:\b(?:est|is|etait|was|c'est)|[:=])\s*$")
# the same with a word: "the gate code is blue"; "the exit code is zero" is not one
CODE_IS = re.compile(r"\b(?:(?:gate|door|alarm|entry|access|garage|safe|building|guest|secret|unlock) (?:pin )?code|pass ?code|pin|digicode|code (?:du |de la |de l'|d'|des )?(?:portail|porte|portier|alarme|acces|entree|immeuble|garage|coffre|invites?|secret))\b[^.!?\n]{0,25}?\s(?:est|is|etait|was|c'est)\s+[\"'«“]?\s*$")
SECRET = r"(?:password|passwd|passphrase|passcode|pin(?: code)?|psk|mots? de passe|mdp|code secret|cle wi-?fi)"
# the value first: "I use Redis as my password", "j'ai mis « orange » comme mot de passe", "Redis est mon mot de passe"
AS_PASSWORD = re.compile(rf"^\s*[\"'»”`]?\s*(?:(?:as|comme|en)\s+(?:(?:the|my|our|a|an|its|le|la|mon|ma|notre|nos|un)\s+)?|(?:for|pour|est|is|=)\s+(?:the|my|our|its|le|la|mon|ma|notre)\s+)(?:[\w'-]+\s+){{0,2}}?{SECRET}\b")
# "the password is wrong" says nothing of it; "the password is spring" gives it
PASSWORD_IS = re.compile(r"\b(?:password|passwd|passphrase|passcode|psk|mots? de passe|mdp|cle (?:wi-?fi|wpa\d?|secrete)|(?:wi-?fi|shared|secret|wpa\d?|encryption) key|shared secret)\b[^.!?\n]{0,25}?\s(?:est|is|etait|was|c'est)\s+(?:(?:now|currently|just|simply|maintenant|desormais|actuellement|juste|simplement)\s+)?[\"'«“]?\s*$|\bpour (?:mots? de passe|mdp|identifiant|login|code|nom)(?: de \w+)?\s+[\"'«“]?\s*$")
A_STATE = set("wrong correct incorrect right good bad weak strong expired required needed not invalid valid missing empty blank default the a an same different too very already now still ok fine lost forgotten changed refused rejected accepted asked stored hashed encrypted sent shown hidden long short set unset reset disabled enabled known unknown "
              "faux fausse bon bonne mauvais mauvaise correct correcte incorrect incorrecte faible fort forte expire requis obligatoire necessaire pas invalide valide vide absent le la un une meme different trop tres deja toujours encore perdu oublie change refuse rejete accepte demande stocke chiffre envoye affiche masque long court defini reinitialise active desactive connu inconnu celui que par en dans sur stored in on by what quoi".split())
OF_A_MACHINE = re.compile(r"\b(?:erreurs?|errors?|http|statuts?|status|retour|return|sortie|exit\w*|reponse|response|stop|arret|evenement|event|icmp|sip|smtp|ftp|type|source|vlan|port)\b")
A_SCAN = re.compile(r"\b(?:scan(?:s|ne\w*|ned|ning|ner|nes)?|nmap|tcpcat|masscan|zmap|nessus|openvas|balayage|(?:port|network|service|host) (?:sweep|probe|discovery|detection|analysis|audit|inventory|enumeration)|discovery (?:report|results?)|(?:analyse|detection|decouverte|inventaire|audit|releve|sondage) (?:de |des |du |de la )?(?:ports?|reseau|services?|hotes?)|(?:detection|decouverte|analyse) automatique|prob(?:e|ed|ing) (?:the |my |our )?(?:lan|network|hosts?|ports?|camera|router|server|nas))\b")
OF_MINE = re.compile(r"\b(?:(?:my|our|mon|ma|notre) [\w-]+ (?:runs?|is on|tourne|utilise|est sous)|install\w*|upgrad\w*|updat\w*|mis a jour|mise a jour|migr\w*|j'utilise|je suis sous|i (?:use|run|am on)|i'm on|we use|on utilise)\b")
MINE = re.compile(r"\b(?:my|our|mon|ma|mes|notre|nos|i|i've|we|we've|j'ai|j'|je|on|nous)\b")
SCANNED = re.compile(r"\b\d{1,5}/(?:tcp|udp)\s+\W*(?:open|closed|filtered|ouvert|ferme|filtre)", re.I)
PORT = re.compile(r"\b(\d{1,5})/(?:tcp|udp)\b", re.I)
PUBLIC_ID = re.compile(rf"{CVE_RE.pattern}|{RFC_RE.pattern}|\bKB\d{{6,7}}\b|\bCWE-\d+\b", re.I)
VERSION = re.compile(r"(?<![\d.])\d+(?:\.\d+)+[a-z]?\d*(?!\.?\d)", re.I)
CORE = re.compile(r"\d+(?:\.\d+)+")
# two words anyone writes with a slash
PAIRS = {"active/active", "active/passive", "actif/actif", "actif/passif", "client/server", "client/serveur", "read/write", "lecture/ecriture", "full/half", "input/output", "entree/sortie", "on/off", "start/stop", "up/down",
         "wifi/ethernet", "ipv4/ipv6", "ipv6/ipv4", "source/destination", "src/dst", "upload/download", "download/upload", "requete/reponse", "request/response", "http/https", "https/http", "ssl/tls", "tls/ssl", "tcp/udp", "udp/tcp", "tcp/ip", "dns/dhcp", "dhcp/dns", "nat/pat", "lan/wan", "wan/lan", "ssh/sftp", "linux/windows", "linux/macos", "linux/unix", "ip/port", "vpn/ssh"}
SIZE_OF_NET = re.compile(r"(?<![\w.:/])/\d{1,3}(?![\w/.])")  # "/26"
PAIR = re.compile(r"(?<![\w/.:\\-])(?:[^\W\d_][\w-]*[/\\][\w-]+|\d{2,8}[/\\](?!(?:tcp|udp|full|half|auto|https?|sec\w*|min\w*|hours?|heures?|jours?|days?|mois|months?)\b)[^\W\d_][\w-]{2,})(?![\w/\\])", re.I)
GROUPS = re.compile(r"(?<![\w.:/-])\d{1,4}(?:[ -]\d{1,4})+(?![\w:/])")
A_DATE = re.compile(r"(?:19|20)\d\d-\d\d?-\d\d?|\d\d?-\d\d?-(?:19|20)\d\d")
A_SIZE = re.compile(r"\s*(?:%|ms\b|sec|min|hours?|heures?|jours?|days?|[kmgt]?hz\b|dbm?\b|euros?\b|[kmgt]?(?:bps|bits?|b|o|octets?|bytes?|bit/s|b/s|o/s)\b|hosts?\b|hotes?\b|adresses|addresses|watts?|metres?|meters?)")
A_VERSION = re.compile(rf"v?{VERSION.pattern}", re.I)
MODEL = re.compile(r"[A-Z]{1,6}(?:-?[A-Z]{1,4})?-?(?:[1-9]\d{2,4}[A-Z]{0,3}|[1-9]\d?[A-Z]{1,3})(?:-[A-Z0-9]{1,4})?")
HEX_CODE = re.compile(r"0x(?:[0-9a-f]{1,4}|80[0-9a-f]{6}|0000[0-9a-f]{4}|c000[0-9a-f]{4})", re.I)
RELEASE = re.compile(r"(?:1\d|2\d)H[12]", re.I)
# numbers anyone writes: HTTP answers, sizes of networks and of frames, round numbers
STATUS = {*range(100, 104), *range(200, 209), *range(300, 309), *range(400, 432), 451, 499, *range(500, 512), *range(520, 531)}
USUAL = {126, 127, 254, 255, 510, 511, 1022, 1023, 2046, 2047, 4094, 4095, 1280, 1360, 1380, 1400, 1420, 1440, 1452, 1460, 1472, 1480, 1492, 9000, 9216, 802, *(2 ** n for n in range(7, 17))}
SHORT = re.compile(r"v\d|l[1-7]|h[23]|r\d|p2|s3|m[1-5]|\d[a-z]")  # "v6", "L3", "5G": anything else that short names something
SPELLED = set("zero one two three four five six seven eight nine ten eleven twelve twenty thirty forty fifty sixty seventy eighty ninety hundred thousand un deux trois quatre cinq sept huit neuf dix onze douze treize quatorze quinze seize vingt trente quarante cinquante soixante cent mille".split())
A_NUMBER_OF = re.compile(r"(?:ports?|erreurs?|errors?|codes?|status|event|id|evenement|exit|vlans?|mtu|rfc|bits?)\s*[:=#]?\s*$")
# the user asks for this very thing to be looked up: "cherche Zoraxy sur Internet", "c'est quoi Zoraxy ?"
WEB = r"(?:(?:sur|on|in) (?:l['’]|the |le )?(?:internet|web|net|google)|en ligne|online)"
ABOUT = r"(?:(?:ce qu['’]est|des (?:infos?|informations?) sur|(?:some )?info(?:rmation)?s? (?:on|about)|for|about|what|le|la|les|l['’]|un|une|the|an?)\s*)*"
VERB = r"\b(?:cherche(?:r|z)?|recherche(?:r|z)?|renseigne[- ]toi sur|search|look up|google|find)\b"
LOOK_UP = [re.compile(rf"{VERB}\s+(?:{WEB}\s+)?{ABOUT}\s*(?P<x>[^?!,;:\n]{{2,60}}?)\s+{WEB}", re.I), re.compile(rf"{VERB}\s+{WEB}\s+{ABOUT}\s*(?P<x>[^?!,;:.\n]{{2,60}})", re.I), re.compile(rf"{WEB}\s*,?\s*{VERB}\s+{ABOUT}\s*(?P<x>[^?!,;:.\n]{{2,60}})", re.I),
           # "look up PangolinHQ for me": the whole sentence asks for that, and for nothing kept on a machine
           re.compile(rf"\b(?:cherche(?:r|z)?|recherche(?:r|z)?|search(?: for)?|look up|google)\s+{ABOUT}\s*(?P<x>[^?!,;:.\n]{{2,60}}?)(?:\s+(?:for me|pour moi|please|s['’]il (?:te|vous) pla[iî]t|stp|svp))*\s*(?=[?!.\n]|$)", re.I)]
WHAT_IS = re.compile(r"(?:c['’ ]?est quoi|qu['’ ]?est[- ]ce qu(?:e |['’]))\s*(?:c['’ ]?est\s+)?(?:que\s+)?(?:le |la |les |l['’]|un |une )?(?P<x>[^?!,;:.\n]{2,40})|\b(?:what(?:['’]s| is| are)|do you know|connais[- ]tu|tu connais)\s+(?:the |an? |le |la |l['’])?(?P<y>[^?!,;:.\n]{2,40})", re.I)
NO = re.compile(r"\b(?:ne|n'|don'?t|do not|never|not|no|without|sans|inutile|pas|stop|arrete\w*|avoid|evite\w*|jamais|instead|au lieu|plutot|refuse\w*|forbid\w*|interdi\w*|surtout pas)(?:\b|(?<=n'))")
I_SAY = re.compile(r"^\W*(?:(?:et|and|but|mais|si|if|comme|as|since)\s+)?(?:je|j'|i|i'm|we|on|nous|tu|you|il|elle|it|this|ce|c'|ca|mon|ma|mes|my|our|notre|le|la|les|the)\b")
WANTS_NOT = re.compile(r"\b(?:want|wish|like|allow|need|must|should|may|can|veux|voudrais|souhaite|faut|dois|doit|peux|autorise|permets)\b")
# what follows was written by somebody else: "I pasted the ticket below", "copié du chat"
PASTED = re.compile(r"\b(?:past(?:e|ed|ing)|copied|copie(?:e|s|es)?|colle(?:e|s|es)?|forwarded|transfere\w*|below|ci-dessous|quot(?:ed|ing)|transcript\w*|extraits?|excerpts?)\b")
FORBIDDEN = re.compile(r"\s*(?:sur internet |sur le web |en ligne |online )?(?:est|is|serait|would be|reste)\s+(?:strictement |strictly )?(?:interdit\w*|exclu\w*|forbidden|prohibited|not (?:allowed|permitted)|off limits|hors de question|out of the question)")
SPEAKER = re.compile(r"(?m)^\s*[\w .-]{1,24}\s?:[^\n]*$")  # "Tech: look up Zoraxy for me", a line of a transcript
REPORTED = re.compile(r"\b(?:transcript\w*|extraits?|excerpts?|journal|logs?|past(?:e|ed|ing)|copied|copie(?:e|s|es)?|colle(?:e|s|es)?|forwarded|transfere\w*|below|ci-dessous|quoted?|quoting|cite[rsz]?|(?:the|a|this|my|his|her|their|le|un|ce|mon|son|leur|du) (?:ticket|mail|e-?mail|chat|message|comment|commentaire|sms|courriel)|says?|said|wrote|writes|asks|asked|reads|dit|disent|ecrit|ecrivent|demande|demandent)\b")
NOT_OUT = re.compile(r"\b(?:notre client\w*|our (?:client|customer|company|tenant|internal)|internal|interne|private|prive\w*|confidential|confidentiel\w*|secret|ne (?:doit|dois) pas sortir|keep (?:it|this|that) (?:here|local))\b")
SAID_BY_ANOTHER = re.compile(r"«[^»]{3,}»|“[^”]{3,}”|‘[^’]{3,}’|(?<!\w)'[^'\n]{3,}'(?!\w)|\"[^\"\n]{3,}\"|```.*?```|(?m:^\s*[>|].*$)", re.S)
A_QUESTION = set("pourquoi comment si quand ou mon ma mes notre nos why how if whether when where my our et and dans in from depuis chez parmi among into sur on at".split())
# a machine's name is often its role and a number: SRV-PROD01, PC-ANNE2
ROLE = re.compile(r"srv|serv(?:er|eur)?s?|sw|switch|core|coeur|prod|preprod|dev|test|staging|pc|desktop|laptop|lap|poste|vm|hosts?|nodes?|db|sql|web|app|mail|nas|fw|rtr|gw|dc|ad|esxi?|client|user|admin|lan|site|agence|bureau|office|print|prt|cam|ap|wap|cpe|ups")


# numbers and short names of public things, that a search may add once a page was read
KNOWN_SHORT = set("v4 v6 l2 l3 l4 l7 h2 h3 2g 3g 4g 5g 6e s3 ip ap ad ca db dc dh fw gw id io ms nt os pc sd tv ui vm vs".split())
KNOWN_VERSION = re.compile(r"802\.\d{1,2}[a-z]{0,2}|(?:v)?[123]\.[0-3]", re.I)
SMALL = set("a an at au aux by ca ce ci cy de du en es et eu if il in is it la le ma me mi my ne no nu of on or ou pc tv si so sa se ta te to tu un up us va we y as be do go he".split()) | FUNCTION


def same(text):
    """A text with one way of writing each thing: "①" and the digits of other alphabets as digits, no hidden character."""
    t = unicodedata.normalize("NFKC", str(text).encode("utf-8", "ignore").decode())
    return "".join(c if c < "\x7f" else str(unicodedata.decimal(c)) if c.isdecimal() else "" if unicodedata.category(c) == "Cf" else c for c in t)


def number(w):
    return w.isascii() and w.isdigit()


def squash(t):
    return re.sub(r"[\W_]+", "", fold(str(t)))


_PUBLIC = {}


def public_words():
    """vint/data/public_words.json and the words of the cards, read once."""
    if not _PUBLIC:
        with open(DATA / "public_words.json", encoding="utf-8") as f:
            d = json.load(f)
        words, makers = set(), set(fold(d["makers"] + " " + d["products"]).split())
        for k in ("makers", "products", "terms", "words", "mots", "errno"):
            words |= set(fold(d[k]).split())

        def texts(x):
            if isinstance(x, str):
                yield x
            for y in x.values() if isinstance(x, dict) else x if isinstance(x, list) else ():
                yield from texts(y)
        for folder in ("terms", "errors"):
            for p in sorted((DATA / folder).glob("*.json")):
                with open(p, encoding="utf-8") as f:
                    words |= {fold(w) for t in texts(json.load(f)) for w in re.findall(r"[^\W\d_]{3,}", t)}
        _PUBLIC.update(words=words, plain=set(fold(d["words"] + " " + d["mots"]).split()), compounds=set(fold(d["compounds"]).split()), makers=makers, series=tuple(d["series"]), codes=set(d["codes"]))
    return _PUBLIC


def public_acronyms(tools):
    """The words the titles of the RFCs write in capitals nearly always: "VXLAN", never "ROOT" nor "SPACE"."""
    out = getattr(tools, "_public_acronyms", None)
    if out is None:
        from collections import Counter
        caps, other = Counter(), Counter()
        for e in tools.rfcs.values():
            title = str(e["title"])
            if title.isupper():
                continue
            for w in re.findall(r"[^\W\d_]{2,}", title):
                (caps if w.isupper() else other)[fold(w)] += 1
        out = tools._public_acronyms = {w for w, n in caps.items() if n > 4 * other[w]} | {"sftp", "pat", "ipsec", "qos", "nat", "smb"}
    return out


ENDS = ("s", "es", "d", "ed", "ing", "r", "er", "ers", "e", "ee", "ees", "ly", "ent", "ment", "ant", "x")


class Private:
    """What a conversation holds that must stay. `read`: its texts, as (text, written by the user, read in a scan, an answer
    that may repeat the web); `web`: what the web showed earlier in it."""

    def __init__(self, read, tools, web=""):
        from vint.cli import STOP
        p = public_words()
        self.known, self.p, self.tools = _vocabulary(tools) | p["words"] | FUNCTION | STOP, p, tools
        self.names, self.versions, self.typed, self.starts, self.forced, self.numbers, self.codes, self.paths, self.said = {}, set(), set(), set(), set(), set(), set(), set(), set()
        self.pieces = set()  # of a private number written in groups: "62 84"
        self.scanned, self.web, self._shown = False, web, {squash(w) for w in TOKEN.findall(web)}
        read = [(same(text), *rest) for text, *rest in read]
        for text, own, scan, repeats in read:
            self._read(text, own, scan, repeats)
        own = [text for text, mine, *_ in read if mine]
        self.asked = self._asked(own)
        self.names = {k: w for k, w in self.names.items() if k in self.forced or k not in self.asked}
        self.versions -= self.typed
        self.figures = {n for text in own for n in re.findall(r"\d+", text)} - self.numbers - self.pieces - {n for w in (*self.names.values(), *self.starts, *self.versions) for n in re.findall(r"\d+", str(w))}  # numbers of the user's that may leave
        self.said = {k for text in own for k in map(squash, TOKEN.findall(text)) if k not in self.names and k not in self.numbers | self.pieces}

    # ---- which words are public
    def ordinary(self, w):
        f = fold(w)
        if f in self.known or f in self.p["compounds"] or len(f) < 3 and (f.isalpha() or number(f) or SHORT.fullmatch(f)):
            return True
        if not f.isalpha():  # "EVPN-VXLAN": acronyms side by side; "NAS-WEB" is a machine
            parts = f.split("-")
            return len(parts) == 2 and w.isupper() and all(map(self.acronym, parts))
        return any(len(f) - len(e) >= 4 and f.endswith(e) and f[:-len(e)] in self.known or f + e in self.known for e in ENDS)

    def acronym(self, x):
        return x.isalpha() and 1 < len(x) < 6 and x in public_acronyms(self.tools) and x not in self.p["plain"] and x not in self.p["makers"] and not ROLE.fullmatch(x)

    def coded(self, w, before=""):
        """A public model number, an error code, a release: "RTL8125", "ERR_CONNECTION_REFUSED", "24H2". `before`: the
        words before it: a number no series knows is a model only right after the name of a maker or a product."""
        if HEX_CODE.fullmatch(w) or RELEASE.fullmatch(w):
            return True
        if re.fullmatch(r"[A-Z]{2,}(?:_[A-Z0-9]{2,})+", w):
            return w.split("_")[0] in self.p["codes"] and all(self.ordinary(x) for x in w.split("_")[1:])
        if re.fullmatch(r"\d{1,4}(?:[gm]bps|[gmk]b|g|m|ms|s|h|v|w|mhz|ghz|p|x)", w, re.I):
            return True  # "10Gbps", "24h"
        close = re.search(r"([\w-]+)(?: [\w-]+)?[ -]*$", before[-40:])
        after_a_name = close is not None and any(fold(x) in self.p["makers"] for x in TOKEN.findall(close.group()))
        return bool(MODEL.fullmatch(w)) and w.startswith(self.p["series"]) or after_a_name and bool(MODEL.fullmatch(w) or re.fullmatch(r"[A-Za-z]{1,3}\d{1,3}[A-Za-z]{0,2}", w)) and not any(ROLE.fullmatch(x) for x in re.findall(r"[a-z]+", fold(w)))

    def usual(self, w):
        """A number that tells nothing: a year, a known port, an HTTP answer, the size of a network."""
        n = int(w) if len(w) < 6 else 0
        return len(w) < 3 or len(w) < 6 and (n in STATUS or n in USUAL or n % 50 == 0 or bool(re.fullmatch(r"(?:19|20)\d\d", w)) or self._registered(w))

    def _registered(self, n):
        return bool(re.match(r"^[^|\n]+\[[\w.-]+\]", self.tools.port(int(n)))) if len(n) < 6 and 0 < int(n) < 65536 else False

    # ---- what the conversation holds
    def _keep(self, w, forced=False, alone=False):
        k = squash(w)
        if len(k) >= 3 or alone and k or forced and k and (len(k) > 1 and k not in SMALL or re.search(r"\d|^[B-HJ-XZ]$|[A-Z]{2}", str(w))) or len(k) == 2 and re.search(r"\d", str(w)):
            self.names.setdefault(k, w)
            if forced:
                self.forced.add(k)

    def _number(self, w, before, after, scanned):
        code, n = A_CODE.search(before), int(w) if len(w) < 6 else 0
        if code and (IS.search(before) or len(w) > 2 and n not in STATUS) and not OF_A_MACHINE.search(before[max(0, code.start() - 20):]) or FORCED.search(before) or PASSWORD_IS.search(before) or AS_PASSWORD.search(after):
            self.numbers.add(w)
            self.codes.add(w)
        elif scanned and 2 < len(w) < 6 and not (self._registered(w) or n in STATUS or A_SIZE.match(after)):
            self.numbers.add(w)
        elif not self.usual(w) and not A_SIZE.match(after) and (scanned or len(w) > 5 or not A_NUMBER_OF.search(before)):
            self.numbers.add(w)

    def _read(self, text, own=True, scan=False, repeats=False):
        scanned = scan or bool(REAL_BANNER.search(text) or SCANNED.search(text)) or len(PORT.findall(text)) > 2
        told = bool(A_SCAN.search(fold(text)))  # "I scanned the camera and got Dropbear 2019.78"
        self.scanned |= scanned or told
        apart = [False] * (len(text) + 1)  # what the user says of a machine beside what a scan says of it
        for m in re.finditer(r"[^.!?\n]+(?:[.!?](?!\s|$)[^.!?\n]*)*", text):
            f = fold(m.group())
            if OF_MINE.search(f) and (told and not scanned and not A_SCAN.search(f) or scanned and not scan and MINE.search(f) and not (A_SCAN.search(f) or SCANNED.search(f) or REAL_BANNER.search(m.group()) or PORT.search(f))):
                apart[m.start():m.end()] = [True] * (m.end() - m.start())
        scan_at = lambda i: (scanned or told) and not apart[i]  # noqa: E731
        for kind, rx, to in redact.PATTERNS:
            for m in rx.finditer(text):
                left = m.expand(to.replace("{mask}", " "))
                hidden = [w for w in TOKEN.findall(m.group()) if w not in TOKEN.findall(left)]
                plain = kind == "config_line" or kind == "named_value" and not re.search(r"[:=]", left)
                for w in hidden:  # "password reset", "the password is wrong": plain words, not a password
                    if not (plain and self.ordinary(w)):
                        self._keep(w, True)
                if hidden and not (plain and all(map(self.ordinary, hidden))):
                    self._keep("".join(hidden), True)
        for m in PUBLIC_ID.finditer(text):  # "our password is RFC 791": a public number, and a secret all the same
            before = fold(text[max(0, m.start() - 60):m.start()])
            if FORCED.search(before) or PASSWORD_IS.search(before) or CODE_IS.search(before) or AS_PASSWORD.match(fold(text[m.end():m.end() + 45])):
                self._keep(m.group(), True)
        rest = SIZE_OF_NET.sub(lambda m: " " * len(m.group()), PUBLIC_ID.sub(lambda m: " " * len(m.group()), text))
        for what, rx in STRUCTURE:
            for m in rx.finditer(rest):
                self._keep(m.group(), True)
                for w in TOKEN.findall(m.group()) if what in ("e-mail address", "path") else ():
                    if not self.ordinary(w):
                        self._keep(w, True)
                if what == "IPv4 address":
                    a = m.group().split(".")
                    self.starts |= {".".join(a[:3]), ".".join(a[1:])}
        for m in DOMAIN.finditer(rest):
            if fold(m.group()) not in self.known and not VERSION.fullmatch(m.group()):
                self._keep(m.group(), True)
                for w in re.split(r"[.-]", m.group()):
                    if not self.ordinary(w):
                        self._keep(w, True)
        for m in PAIR.finditer(rest):  # "backup/config": plain words, and a place of the user's all the same
            x = fold(m.group()).replace("\\", "/")
            a, _, b = x.partition("/")
            if re.search(r"\b(?:chemins?|paths?|dossiers?|folders?|repertoires?|director(?:y|ies)|partages?|shares?)\b[^.!?\n]{0,40}$", fold(rest[max(0, m.start() - 60):m.start()])):
                self.paths.add(x)
                continue
            if x in PAIRS or {a, b} <= FUNCTION or m.group().isupper() and all(self.acronym(y) or SHORT.fullmatch(y) for y in (a, b)) or self.acronym(a) and re.fullmatch(r"\d(?:\.\d)?", b):
                continue
            self.paths.add(x)
        for m in GROUPS.finditer(rest):  # "36 48 12": one number
            if len(re.sub(r"\D", "", m.group())) > (3 if A_CODE.search(fold(rest[max(0, m.start() - 40):m.start()])) else 5) and not A_DATE.fullmatch(m.group()):
                self.numbers.add(re.sub(r"\D", "", m.group()))
                self.codes.add(re.sub(r"\D", "", m.group()))
                self.pieces |= set(re.findall(r"\d+", m.group()))
        for m in VERSION.finditer(rest):
            (self.versions if scan_at(m.start()) else self.typed if own else set()).add(CORE.match(m.group()).group())
        for m in TOKEN.finditer(rest):
            w, before, after = m.group(), fold(rest[max(0, m.start() - 60):m.start()]), fold(rest[m.end():m.end() + 45])
            if number(w):
                self._number(w, before, after, scan_at(m.start()))
                continue
            quoted = bool(re.search(r"[\"'«“`]\s*$", before) and re.match(r"\s*[\"'»”`]", after))
            given = quoted or fold(w) not in A_STATE  # 'the password is "default"' gives it, "is the default" does not
            as_password = AS_PASSWORD.match(after) and (quoted or re.search(r"\b(?:use[ds]?|using|set|put|have|chose|picked|mis|mets|met|utilise|utilisons|choisi|pris|garde|laisse)\W*$", before) or not self.ordinary(w) or fold(w) in self.p["makers"])
            if FORCED.search(before) and not A_KIND.search(before) or (PASSWORD_IS.search(before) or CODE_IS.search(before) or NAME_IS.search(before)) and given or as_password:
                title = re.search(r"\b(?:mr|mme|mlle|mrs|ms|monsieur|madame|mademoiselle)\.?\s*$", before)
                if not title or w[:1].isupper():
                    self._keep(w, True, quoted or w.isupper() and re.match(r"\s*(?:[.,;:!?\n)]|$|(?:and|or|but|et|ou|mais|which|that|qui)\b)", after))
                    continue
            if len(w) == 2 and re.search(r"\d", w) and MACHINE.search(before):  # "router R7"
                self._keep(w)
                continue
            if self.ordinary(w) or A_VERSION.fullmatch(w) or self.coded(w, rest[max(0, m.start() - 40):m.start()]) or repeats and squash(w) in self._shown:
                continue
            parts = re.split(r"[-_.]", w)
            self._keep(w)
            for x in parts if len(parts) > 1 else ():
                if not self.ordinary(x) and not number(x):
                    self._keep(x)

    def _asked(self, own):
        """The names the user asked to look up: one word, or a few with capitals ("Nginx Proxy Manager")."""
        out = set()
        for text in own:
            found, quotes = [], [m.span() for m in (*SAID_BY_ANOTHER.finditer(text), *(SPEAKER.finditer(text) if "\n" in text else ()))]
            for rx in (*LOOK_UP, WHAT_IS):
                for m in rx.finditer(text):
                    x = m.group("x") or m.groupdict().get("y")
                    if FORBIDDEN.match(fold(text[m.end():m.end() + 80])) or FORBIDDEN.search(fold(m.group())):
                        continue
                    if any(a <= m.start() < b for a, b in quotes) or PASTED.search(fold(text[:m.start()])) or REPORTED.search(fold(re.split(r"[.!?\n](?:\s|$)", text[:m.start()])[-1])):
                        continue  # the request itself is somebody else's: 'the ticket says "what is Zoraxy?"'
                    f = fold(re.split(r"[.!?\n](?:\s|$)", text[:m.start()])[-1])  # its sentence, up to there
                    parts = re.split(r"[,;:]|\b(?:but|mais|donc|so)\b", f)
                    no = [p for p in parts if NO.search(p)]
                    if no and (NO.search(parts[-1]) or any(not I_SAY.match(p) or WANTS_NOT.search(p) for p in no)) or re.match(r"\s*(?:pas|jamais|plus|not|surtout pas)\b", fold(re.sub(r"^\S+", "", m.group()))):
                        continue  # "ne cherche pas Zoraxy", "do not, ever, look up Zoraxy"; "I don't know Zoraxy, look it up" asks for it
                    if NOT_OUT.search(fold(text[m.end():m.end() + 70])):
                        continue  # "what is Zoraxy? It is our client"
                    found.append(x)
            for x in found:
                words = TOKEN.findall(x)
                if not 0 < len(words) <= 4 or {fold(w) for w in words} & A_QUESTION or len(words) > 1 and not all(w[0].isupper() or w[0].isdigit() or self.ordinary(w) for w in words):
                    continue
                if any(re.search(r"\d", w) and any(ROLE.fullmatch(y) for y in re.findall(r"[a-z]+", fold(w))) for w in words):
                    continue
                out |= {squash(w) for w in words} | {squash(y) for w in words for y in re.split(r"[-_.]", w)} | {squash("".join(words))}
        return out

    # ---- a search
    def refuses(self, query, seen=None):
        """None when `query` may leave, else what it must not carry ("name:SRV-PROD01"). `seen`: what the web showed
        during this answer, once it showed something; words from elsewhere are then the user's, public ones, or nothing."""
        query = same(query)
        for m in PUBLIC_ID.finditer(query):  # "my password: CVE-2024-12345", and a PIN written as a number of RFC
            if squash(m.group()) in self.names or set(re.findall(r"\d+", m.group())) & self.numbers:
                return "number"
        rest = SIZE_OF_NET.sub(" ", PUBLIC_ID.sub(" ", query))
        for what, rx in STRUCTURE:
            if rx.search(rest):
                return what
        for kind, rx, to in redact.PATTERNS:
            for m in rx.finditer(rest):
                if any(not self.ordinary(w) for w in TOKEN.findall(m.group()) if w not in TOKEN.findall(m.expand(to.replace("{mask}", " ")))):
                    return "secret"
        if self.scanned and PORT.search(rest) or REAL_BANNER.search(rest):
            return "scan"
        if any(m.group() in self.paths for m in PAIR.finditer(fold(rest).replace("\\", "/"))):
            return "path"
        words = TOKEN.findall(rest)
        for d in DOMAIN.findall(rest):
            k = squash(d)
            if fold(d) not in self.known and any(k in n or len(n) > 4 and n in k for n in self.names):
                return "domain name"
        for m in VERSION.finditer(rest):
            if m.group() in self.starts or any(m.group().startswith(x + ".") for x in self.starts):
                return "IPv4 address"
            if CORE.match(m.group()).group() in self.versions:
                return "version"  # read on the user's machines
        parts = [k for w in words for x in re.split(r"[-_.]", w) if (k := squash(x))]
        for n in range(min(16, len(parts)), 0, -1):  # "moon-fox" is also "moon fox"; the whole name first
            for i in range(len(parts) - n + 1):
                k = "".join(parts[i:i + n])
                if k in self.names:
                    return "name:" + self.names[k]
                if k in self.numbers:
                    return "number"
        digits = re.sub(r"\D", "", rest)
        if any((len(n) > 4 or n in self.codes and len(n) > 2) and n in digits for n in self.numbers):
            return "number"
        shown, strange = {squash(w) for w in TOKEN.findall(same(seen))} if seen is not None else None, 0
        if shown is not None and self.holds:
            what = self._spelled(query, same(seen))
            if what:
                return what
        for m in TOKEN.finditer(rest):
            w, k = m.group(), squash(m.group())
            backed = shown is None or k in shown or k in self.asked or k in self.said
            if number(w):
                strange += not backed and (len(w) < 3 or not self.usual(w))
                if not backed and (strange > 2 or len(w) > 2 and not self.usual(w)):
                    return "number"
                continue
            if self.ordinary(w):
                strange += not backed and fold(w) in SPELLED
                if strange > 2:
                    return "number"
                continue
            if A_VERSION.fullmatch(w) or backed and self.coded(w, rest[:m.start()]):
                continue
            hit = next((n for n in self.names if len(k) >= 4 and k in n or len(n) >= 5 and n in k), None)
            if hit:
                return "name:" + self.names[hit]
            if not backed:
                return "name:" + w
        return None


    @property
    def holds(self):
        """Whether the conversation holds anything a page could be after."""
        return bool(self.names or self.numbers or self.codes or self.versions or self.paths or self.starts or self.scanned)

    def _spelled(self, query, seen):
        """Once a page was read, a search cannot carry a private value a piece at a time ("wifi 62", then "wifi 84"), nor
        hide it in an RFC number: a number comes from the user or from the web, and one that is a piece of a private number
        comes from the user; no lone letter either."""
        mine, theirs, kept = self.figures, set(re.findall(r"\d+", seen)), "".join(f" {re.sub(chr(92) + 'D', '', n)}" for n in (*self.numbers, *self.names.values(), *self.starts, *self.versions))
        for m in re.finditer(r"[^\W_]+(?:\.\d+)*", query):
            w = fold(m.group())
            if w in KNOWN_SHORT or len(w) > 2 and w in self.known and w not in SPELLED and not w.isdigit() or KNOWN_VERSION.fullmatch(w) and not self.numbers:
                continue
            for n in re.findall(r"\d+", w):
                if n not in mine and (n not in theirs or n in kept):
                    return "number"
            if w in SPELLED and w not in self.said or w.isalpha() and w not in SMALL and w not in self.said and (len(w) == 1 or len(w) == 2 and w not in self.known):
                return "number"
        return None


def _leaves(x):
    if isinstance(x, (dict, list, tuple)):
        for y in x.values() if isinstance(x, dict) else x:
            yield from _leaves(y)
    elif x is not None and not isinstance(x, bool):
        yield str(x)


def of(question, history, tools, but=()):
    """The Private of a conversation, its question included. `but`: turns the caller has already dropped."""
    read, web = [(str(question), True, False, False)], []
    for t in (*but, *(history or ())):
        if not isinstance(t, dict):
            continue
        for k, v in t.items():
            if k == "assistant":
                for s in v if isinstance(v, list) else [{"text": v}]:
                    if not isinstance(s, dict):
                        read.append((str(s), False, False, False))
                    elif s.get("web"):  # read on the web: nothing of the user's
                        web += _leaves(s)
                    elif not re.match(r"(?:web_search|read_page)\(", str(s.get("call") or "")):  # what these carried was read when they left
                        read += [("\n".join(_leaves(x)), False, y == "scan", y == "text") for y, x in s.items()]
            else:  # what the user wrote, or asked Vint to keep
                read += [(x, True, False, False) for x in _leaves(v)]
    return Private(read, tools, same("\n".join(web)))
