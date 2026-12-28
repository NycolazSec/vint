"""Sums people meet while they set up a network: the tenth usable address, what a full queue adds to a ping, whether
24 cameras fit on one link, which inner port a range of forwards leads to, how long an old DNS answer stays.

Each reader answers only when every number of the question has been used and every word of it is one it knows (WORDS):
"in reverse order", "with the gateway included", "each stream is sent twice" change the sum, and a list of the words that
do can never be complete. What is passed over is how a right sum becomes the answer to another question."""
import functools
import ipaddress
import math
import re
from fractions import Fraction

from vint.family import fold
from vint.solve.figures import _given, _hosts, _n, _say
from vint.solve.netcalc import IP6, usable
from vint.solve.num import duration, in_unit, number, quantities
from vint.solve.sums import NUM, _each, _left, _num

ADDRESS = r"\d{1,3}(?:\.\d{1,3}){3}(?: ?/ ?\d{1,2})?"


# what the plain sum does not count: something left out, taken, shared, or there twice
MORE = re.compile(r"\b(?:already|deja|except\w*|exclu\w*|sauf|hors|hormis|a part|apart from|other than|but|mais|reserv\w*|taken|occup\w*|pris|prise|prises|in use|used by|utilisee? par|instead|au lieu|plutot|"
                  r"without|sans|unless|besides|en plus|free|libres?|both|another|second|two|three|four|deux|trois|quatre|half|moitie|split\w*|across|share\w*|partag\w*|reparti\w*|(?<=\S )(?:if my|si mon|si ma|si le|si la))\b")


COMMON = """a an the my our your this that these it its is are was be does do did can could will would should i we you me us what whats which how much many long
to of in on at for from with and or by as please thanks thank hi hello hey ok so then need want give get tell know say says one ones if just exactly theory
un une le la les des du de d l avec mon ma mes notre nos ton ta ce cette ces c est sont etre je j nous on il elle y a ai au aux en dans pour par sur et ou qui que qu quel quelle quels quelles lequel laquelle
combien comment comme si s donc peut peux puis veux voudrais faut dois doit stp svp merci bonjour bonsoir salut fais fait faire donne donner moi me m te ca t sous bien alors theorie aimerais savoir"""
WORDS = {
    "nth_address": """assign usable valid available assignable host address ip adresse hote utilisable valide disponible router gateway server machine device network subnet block lab sheet
        attribuer attribue routeur passerelle serveur reseau sous bloc plage range""",
    "queue_delay": """router box has have upload uplink link line connection queued queue buffered buffer waiting backlog ahead before packet extra more added add latency delay wait lag unit decimal megabyte megabit gigabit already
        file attente tampon devant lien ligne connexion envoi montant retard latence delai ajoute paquet routeur unite decimale plus temps pendant when while""",
    "pings": "ping mean average median result time value moyenne mediane temps resultat valeur mesure latency latence compute calcule calcul",
    "streams_fit": """camera stream video recorder nvr nas each single link port uplink line connection network fit handle enough suffice saturate too much ethernet gigabit through over ok go all together at once
        flux enregistreur vers chacun chacune seul lien ligne connexion reseau passe passent tient tiennent suffit suffisant suffisante sature trop pas meme temps ensemble tout toute tous toutes total not""",
    "port_of_a_range": """router box map maps mapped forward forwarded forwards go goes sent redirect redirected external internal outside inside port range arrive land order same tcp udp where number public private game server machine
        mappe redirige redirigee envoie externe interne exterieur interieur plage va vont arrive sort meme ordre numero routeur serveur vers tombe""",
    "ttl_left": """dns resolver record cache cached old new address ip still give gives show shows return returns answer say ttl changed change ago but authoritative authority expire until when keep more left domain name
        resolveur enregistrement ancien ancienne nouveau nouvelle adresse encore toujours renvoie donne affiche montre autorite mais change il y a depuis temps garder jusqu quand reste expire domaine nom minute min normalement""",
    "link_addresses": """link between router address ip side each interface use put give assign point end two set both connect network subnet
        lien liaison entre routeur adresse chaque cote interface mettre utiliser attribuer point bout extremite deux reseau relier prendre""",
    "gateway_choice": """gateway router box have must always end be use take pick choose set network lan address ip required
        passerelle routeur forcement toujours finir terminer finit prendre utiliser mettre choisir reseau adresse oblige obligatoire obligatoirement""",
    "one_six": """ipv address short shortest shorten compress compressed abbreviate form way write writing valid canonical rule first group tie equal equality network prefix subnet belong belongs correct
        adresse court courte plus forme ecriture ecrire abrege abregee compresser compresse simplifier simplifie valide canonique regle suivant premier groupe cas egalite reseau prefixe appartient notation""",
    "room_and_gateway": """machine host pc computer laptop device phone camera subnet network ipv ipv4 smallest minimum min size mask prefix plus gateway router box room wifi office home fit hold holds
        poste appareil ordinateur telephone hote reseau sous plus petit petite taille masque prefixe passerelle routeur minimal minimale bureau maison tenir""",
    "after_the_gateway": """reserve first last usable address ip gateway router box left remain remaining use used device machine pc computer host keep give take still there have network
        premiere derniere utilisable adresse passerelle routeur reste restent rester prend prends garde poste appareil machine ordinateur hote reseau encore disponible""",
    "uptime": """uptime availability available sla target downtime down offline allow allowed mean means represent minute hour second day week month year yearly annual annually daily monthly weekly unavailable server site website service little small time per each host hosting
        disponibilite disponible objectif indisponibilite indisponible coupure arret panne represente permet autorise minute heure seconde jour semaine mois an annee annuel annuelle serveur petit petite hebergement hebergeur temps cela hors ligne max maximum""",
    "last_of_many": "subnet network block fit make split into last first there out get prefix sous reseau bloc dernier derniere premier faire tenir decouper dedans",
    "equal_and_biggest": """equal even identical same size sized subnet network block part out biggest largest possible fit make split lab
        egaux egal egale egales identique meme taille reseau sous bloc plus grand grande gros grosse possible decouper couper faire labo""",
    "why_1472": """why ping pass passes work works go goes through but not limit mtu size maximum max biggest largest fragment fragmented fragmentation set needs must packet byte windows linux only up f l s m c do
        pourquoi passe marche fonctionne mais n pas limite taille maximale plus grand grande doit etre fragmente paquet octet windows linux seulement parametre df jusqu""",
}
WORDS = {k: {fold(w) for w in (COMMON + " " + v).split()} for k, v in WORDS.items()}


def _known(q, name):
    """Whether every word of the question is one this reader reads: another may change the sum."""
    f = q.fold
    for v in quantities(q.text, q.lang):
        f = f[:v.start] + " " * (v.end - v.start) + f[v.end:]
    f = re.sub(r"[0-9a-f]*:[0-9a-f:]+(?![a-z])|\b[\w-]+(?:\.[\w-]+)+\b|\d+(?:st|nd|rd|th|e|eme|er|ere)?s?\b|\b(?:mega|giga|kilo)?(?:bits?|bytes?|octets?)\b", " ", f)
    if re.search(r"[<>≤≥±~]", q.text):
        return False  # a bound is no value
    return all(w in WORDS[name] or w.rstrip("s") in WORDS[name] for w in re.findall(r"[^\W\d_]+", f))


def _strict(reader):
    @functools.wraps(reader)
    def read(q):
        got = reader(q)
        return got if got is not None and _known(q, reader.__name__) else None
    return read


def _plain(net):
    """Whether the machines of a home or an office can have these addresses."""
    return not (net.is_multicast or net.is_loopback or net.is_reserved or net.is_unspecified)


def _bare(f, short=False):
    """The question without its addresses and prefixes. `short`: without ".254" either, for a reader that uses it."""
    return re.sub(rf"{ADDRESS}|(?<![\w.])/ ?\d{{1,2}}\b" + (r"|(?<![\w.])\.\d{1,3}\b" if short else ""), lambda m: " " * len(m[0]), f)


def _about(s, shown):
    """≈ before a duration that had to be rounded."""
    return shown if (s * (10 if s >= 1 else 10 ** 4)).denominator == 1 else "≈ " + shown.replace("≈ ", "")


def nth_address(q):
    """"the 10th usable address in 172.20.6.128/26": the first one plus nine."""
    f = q.fold
    g = _given(q)
    m = re.search(r"\b(\d{1,5})(?:st|nd|rd|th|e|eme|er|ere) (?:usable |valid |available |host |assignable )*(?:address|ip|host|adresse|hote)(?: (?:utilisable|valide|disponible))?\b", f)
    asked = re.sub(r"\b(?:is (?:that|it)|est-ce|c'est|soit) \.\d{1,3} (?:or|ou) \.\d{1,3}\b", " ", f)  # "is that .137 or .138?"
    if not g or not m or len(g[0]) != 1 or g[0][0][1] is None or not g[0][0][1] <= 30 or MORE.search(f) or _left(_bare(asked)):
        return None  # "10th" is no number of its own here
    n, net = int(m[1]), ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if not _plain(net):
        return None
    if not 1 <= n <= usable(net.prefixlen):
        return _say(q, [q.t(f"**Il n'y en a pas** : {net} n'a que {_n(usable(net.prefixlen), q)} adresses pour des machines.", f"**There is none**: {net} only has {_n(usable(net.prefixlen), q)} addresses for machines.")], None, "ipaddress")
    return _say(q, [f"**{net[n]}**", q.t(f"- La première est {net[1]} ({net[0]} désigne le réseau) : la {n}e est donc {net[0]} + {n}.", f"- The first one is {net[1]} ({net[0]} names the network), so number {n} is {net[0]} + {n}."),
                    q.t(f"- Machines : {_hosts(net, q)}.", f"- Machines: {_hosts(net, q)}.")], str(net[n]), "ipaddress")


def queue_delay(q):
    """"5 megabytes queued ahead on a 20 megabit upload, how much extra latency": 40 Mb / 20 Mb/s = 2 s."""
    f = q.fold
    m = re.search(r"(?<![\d.,])\b(\d+(?:[.,]\d+)?) ?(mega|giga|kilo)?bits? (?:upload|download|link|line|connection|uplink)\b", f)
    x = quantities(q.text, q.lang)
    d, r = [v for v in x if v.dim == "data" and not (m and m.start() <= v.start < m.end())], [v for v in x if v.dim == "rate"]
    if not re.search(r"\b(?:queued|waiting|ahead|backlog|buffered|en attente|devant|in (?:the|its|my|a) (?:queue|buffer)|dans (?:la file|le tampon|sa file))\b", f) or MORE.search(f) or re.search(r"\b(?:each|chacune?|chaque|per|par|empty|vide|capacity|capacite|up to|jusqu'a|size|taille|max\w*)\b", f):
        return None
    if not re.search(r"\b(?:latency|delay|wait|latence|delai|attente|retard|lag)\b", f) or len(d) != 1 or len(r) + bool(m) != 1:
        return None
    if _left(f, (d[0].start, d[0].end), *[(v.start, v.end) for v in r], *([m.span()] if m else [])):
        return None
    rate = r[0].value if r else number(m[1], q.lang) * {"kilo": 10 ** 3, "mega": 10 ** 6, "giga": 10 ** 9, None: 1}[m[2]]
    if not rate:
        return None
    s = d[0].value / rate
    shown = f"{_n(s * 1000, q)} ms" if s < 1 and (s * 1000).denominator == 1 else _about(s, duration(s, q.lang))
    return _say(q, [q.t(f"**{shown} de plus** : {in_unit(d[0].value, 'Mb', q.lang)} à écouler à {in_unit(rate, 'Mb/s', q.lang)}.", f"**{shown} more**: {in_unit(d[0].value, 'Mb', q.lang)} to send at {in_unit(rate, 'Mb/s', q.lang)}."),
                    q.t("- C'est ce qui fait bondir le ping pendant un envoi. Une limite de débit un peu sous le débit réel, avec SQM (`cake`, `fq_codel`), empêche cette file de se remplir.",
                        "- That is what makes a ping jump during an upload. A rate limit a little under the real rate, with SQM (`cake`, `fq_codel`), keeps that queue from filling.")], s, "division")


def pings(q):
    """"12 ms 18 ms 15 ms 43 ms 12 ms, mean and median?"."""
    f = q.fold
    want = [k for k, w in (("mean", r"\b(?:mean|average|moyenne)\b"), ("median", r"\b(?:median|mediane)\b")) if re.search(w, f)]
    x = [v for v in quantities(q.text, q.lang) if v.dim == "time"]
    if "median" not in want or len(x) < 3 or not re.search(r"\bpings?\b|\blaten\w*\b|\bms\b", f) or MORE.search(f) or re.search(r"\b(?:ignor\w*|drop\w*|remov\w*|enlev\w*|retir\w*|first|last|premiere?s?|derniere?s?|worst|best|pire|meilleur)\b", f):
        return None
    rest = _left(f, *[(v.start, v.end) for v in x])
    if any(n != str(len(x)) for n in rest) or any(v.unit != "ms" for v in x):
        return None  # "5 pings" is their count
    ms = sorted(v.value * 1000 for v in x)
    k = len(ms)
    med = ms[k // 2] if k % 2 else (ms[k // 2 - 1] + ms[k // 2]) / 2
    mean = sum(ms) / k
    show = lambda v: f"{_n(v, q)} ms" if v.denominator in (1, 2, 5, 10) else f"≈ {float(v):.2f} ms".replace(".", "," if q.fr else ".")  # noqa: E731
    head = [q.t(f"moyenne **{show(mean)}**", f"mean **{show(mean)}**")] if "mean" in want else []
    head.append(q.t(f"médiane **{show(med)}**", f"median **{show(med)}**"))
    line = ", ".join(head)
    middle = q.t("celle du milieu, une fois rangées", "the one in the middle once sorted") if k % 2 else q.t("entre les deux du milieu, une fois rangées", "halfway between the two in the middle once sorted")
    return _say(q, [line[0].upper() + line[1:] + ".", q.t(f"- Moyenne : {' + '.join(_n(v, q) for v in ms)} = {_n(sum(ms), q)}, divisé par {k}.", f"- Mean: {' + '.join(_n(v, q) for v in ms)} = {_n(sum(ms), q)}, divided by {k}.") if "mean" in want else "",
                    q.t(f"- Médiane : {middle} : {', '.join(_n(v, q) for v in ms)}. Un ping isolé très long la change peu, alors qu'il tire la moyenne vers le haut.",
                        f"- Median: {middle}: {', '.join(_n(v, q) for v in ms)}. One very long ping hardly moves it, while it pulls the mean up.")], med, "mean and median")


def streams_fit(q):
    """"24 cameras at 6 Mbit/s each on one 100 Mbit/s link, does it fit"."""
    f = q.fold
    r = [v for v in quantities(q.text, q.lang) if v.dim == "rate"]
    if len(r) != 2 or not re.search(r"\b(?:passe|passent|tient|tiennent|fits?|suffi\w*|enough|handle|ok|sature\w*|too much|trop)\b", f) or re.search(r"\b(?:hours?|heures?|days?|jours?)\b", f):
        return None
    if MORE.search(f) or re.search(r"\b(?:links|liens|ports|lines|lignes|headers?|en-tetes?|overhead|surcout)\b", f):
        return None
    pipe = [v for v in r if re.match(r"[ -]*(?:ethernet |fiber |wan |uplink )?(?:link|lien|uplink|port|line|ligne|connection|connexion|upload|switch)\b", f[v.end:]) or re.search(r"\b(?:link|lien|uplink|port|line|ligne|connection|connexion|upload)(?: (?:of|de|a|at|is|en|fait))? $", f[:v.start])]
    if len(pipe) != 1:
        return None  # which one is the link?
    flow = next(v for v in r if v is not pipe[0])
    each = _each(f, flow)
    if each is None or _left(f, each[1], *[(v.start, v.end) for v in r]):
        return None
    n, (one, link) = each[0], (flow.value, pipe[0].value)
    total, u = n * one, lambda v: in_unit(v, "Gb/s" if v >= 10 ** 9 else "Mb/s", q.lang)
    ok = total <= link
    tight = ok and total * 10 > link * 9
    turned = re.search(r"\b(?:sature\w*|too much|trop)\b", f)  # "does it saturate?": yes would mean the opposite
    fr, en = (("Ça passe", "It fits") if ok else ("Ça ne passe pas", "It does not fit")) if turned else (("Oui", "Yes") if ok else ("Non", "No"))
    return _say(q, [q.t(f"**{fr}{', mais tout juste' if tight else ''}** : {n} × {u(one)} = {u(total)}, pour un lien de {u(link)}.", f"**{en}{', but only just' if tight else ''}**: {n} × {u(one)} = {u(total)}, for a {u(link)} link."),
                    q.t("- Les en-têtes ajoutent environ 6 %, et une image qui bouge beaucoup dépasse souvent le débit moyen : reste sous 70 à 80 % du lien.", "- Headers add about 6%, and a busy picture often goes over the average rate: stay under 70 to 80% of the link."),
                    "" if ok else q.t(f"- Il faut un lien plus rapide jusqu'à l'enregistreur, ou des flux de {u(link * Fraction(8, 10) / n)} au plus.", f"- It takes a faster link to the recorder, or streams of {u(link * Fraction(8, 10) / n)} at most.")], ok, "multiplication")


def port_of_a_range(q):
    """"30000 to 30009 go to 25000 to 25009 in order, where does 30007 arrive": the same distance from the start."""
    f = q.fold
    pair = r"(\d{2,5}) ?(?:-|–|to|a|:|through|jusqu'a) ?(\d{2,5})"
    got = list(re.finditer(rf"(?<![\d.:/]){pair}(?![\d.:/])", f))
    if len(got) != 2 or not re.search(r"\bports?\b", f) or not re.search(r"\b(?:which|what|where|quel|ou|lequel)\b", f):
        return None
    rest = _left(f, *[m.span() for m in got])
    if len(rest) != 1 or MORE.search(f) or "tcp" in f and "udp" in f:
        return None
    (a, b), (c, d), x = map(int, got[0].groups()), map(int, got[1].groups()), int(rest[0])
    if not (0 < a < b < 65536 and 0 < c < d < 65536 and b - a == d - c) or max(a, c) <= min(b, d):
        return None  # two ranges that overlap: a port may be on either side
    if a <= x <= b:
        y, back = c + x - a, False
    elif c <= x <= d:
        y, back = a + x - c, True
    else:
        return None
    return _say(q, [q.t(f"**{y}** : {x} est à {x - (c if back else a)} du début de sa plage, et {y} aussi.", f"**{y}**: {x} is {x - (c if back else a)} away from the start of its range, and so is {y}."),
                    q.t("- Cela vaut si l'ordre est gardé, ce que font la plupart des box. Certaines n'acceptent que la même plage des deux côtés.", "- That holds if the order is kept, as most routers do. Some only accept the same range on both sides.")], y, "subtraction")


def ttl_left(q):
    """"my resolver still gives the old address with TTL 1320, how much longer": 22 minutes."""
    f = q.fold
    t = list(re.finditer(r"\bttl\b[^.?!\d]{0,12}(\d{1,6})\b(?! ?(?:m|h|d|j|min\w*|hours?|heures?|days?|jours?)\b)(?: ?(?:s|seconds?|secondes?)\b)?", f))
    if len(t) != 1 or not re.search(r"\b(?:old|ancien\w*|still|encore|toujours|cache\w*)\b", f) or not re.search(r"\b(?:how (?:much )?long\w*|combien de temps|more|encore combien|until when|jusqu'a quand)\b", f) or re.search(r"\bping|\bttl=|\binitial\w*\b|\boriginal\w*\b|\bstart\w*\b|\bi cached\b|\bmis en cache\b", f) or MORE.search(re.sub(r"\b(?:but|mais)\b", " ", f)):  # "the authority has the new one, but my resolver…"
        return None
    since = re.search(r"\b(?:il y a|depuis) \d+ (?:min\w*|heures?|h|s|secondes?)\b|\b\d+ (?:min\w*|hours?|seconds?) ago\b", f)
    if _left(f, t[0].span(), *([since.span()] if since else [])):
        return None
    s = int(t[0][1])
    return _say(q, [q.t(f"**Encore {duration(Fraction(s), q.lang)} au plus** : le TTL montré par un résolveur est ce qui reste, en secondes.", f"**{duration(Fraction(s), q.lang)} more at most**: the TTL a resolver shows is what is left, in seconds."),
                    q.t("- Redemande-lui : le nombre doit baisser. S'il repart toujours du même, tu interroges sans doute le serveur qui fait autorité : c'est alors là qu'il faut corriger l'adresse.", "- Ask it again: the number should go down. If it always starts from the same one, you are probably asking the authoritative server: that is then where the address has to be changed."),
                    q.t("- Le navigateur et la machine peuvent garder la leur un peu plus.", "- The browser and the machine may keep theirs a little longer.")], s, "seconds", "https://www.rfc-editor.org/rfc/rfc1035#section-3.2.1")


def link_addresses(q):
    """"lien entre 2 routeurs en 10.14.2.252/30, quelles adresses je donne": the two in the middle."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 1 or g[0][0][1] not in (30, 31) or g[1] or not re.search(r"\b(?:which|what|quelles?)\b[^?]{0,40}\b(?:address\w*|ips?|adresses?)\b", f) or not re.search(r"\b(?:link|between|lien|liaison|entre|point|side|cote|ends?|bouts?)\b", f):
        return None
    if MORE.search(re.sub(r"\b(?:between|entre|link|lien|liaison)(?: (?:the|my|mes|les|le|la|de|of))? (?:two|deux)\b", " ", f)) or re.search(r"\b(?:other|autre|far|remote|en face|broadcast|diffusion|my side is|mon cote est)\b", f) or any(x != "2" for x in _left(_bare(f))):
        return None
    net = ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if not _plain(net):
        return None
    a, b = list(net.hosts())
    return _say(q, [q.t(f"**{a} d'un côté, {b} de l'autre**, avec le masque {net.netmask} des deux.", f"**{a} on one side, {b} on the other**, with the mask {net.netmask} on both."),
                    q.t(f"- {net} va de {net[0]} (le réseau) à {net[-1]} (la diffusion) : il reste ces deux-là.", f"- {net} goes from {net[0]} (the network) to {net[-1]} (the broadcast): these two are left.") if net.prefixlen == 30 else
                    q.t("- Un /31 n'a que deux adresses, et les deux servent (RFC 3021).", "- A /31 only has two addresses, and both are used (RFC 3021).")], [str(a), str(b)], "ipaddress")


def gateway_choice(q):
    """"La passerelle doit forcément finir en .1 ou je peux prendre .254 sur mon 192.168.30.0/24 ?"."""
    f = q.fold
    g = _given(q)
    m = re.findall(r"(?<![\w.])\.(\d{1,3})\b", f)
    pick = re.search(r"\b(?:can i|could i|may i|je peux|puis-je|on peut|peut-on)(?: \w+){0,2} \.(\d{1,3})\b|\b(?:or|ou) \.(\d{1,3})\b", f)
    if not g or len(g[0]) != 1 or g[0][0][1] is None or not 24 <= g[0][0][1] <= 30 or not re.search(r"\b(?:gateway|passerelle|router|routeur|box)\b", f) or not re.search(r"\b(?:have to|must|always|need to|can i|forcement|oblige\w*|toujours|doit|puis-je|peux)\b", f) or len(m) != 2 or m[0] == m[1] or not pick or (pick[1] or pick[2]) != m[1] or MORE.search(f) or re.search(r"\b(?:if|si|uses?|using|utilise|has|a pris)\b", f) or _left(_bare(f, True)):
        return None
    net = ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if int(m[1]) > 255:
        return None
    want = ipaddress.ip_address(str(net[0]).rsplit(".", 1)[0] + "." + m[1])
    if want not in net or want in (net[0], net[-1]) or not _plain(net):
        return None
    return _say(q, [q.t(f"**Oui, {want} convient** : n'importe quelle adresse de {net[1]} à {net[-2]} peut être la passerelle. Le .1 et le .254 ne sont que des habitudes.", f"**Yes, {want} is fine**: any address from {net[1]} to {net[-2]} can be the gateway. The .1 and the .254 are only habits."),
                    q.t("- Donne-la au routeur, sors-la de la plage du DHCP, et fais-la annoncer par lui comme passerelle.", "- Give it to the router, keep it out of the DHCP range, and have DHCP hand it out as the gateway."),
                    q.t("- Si tu la changes sur un réseau qui tourne, les appareils réglés à la main gardent l'ancienne.", "- If you change it on a running network, devices set by hand keep the old one.")], str(want), "ipaddress")


def one_six(q):
    """The shortest writing of an IPv6 address, or the /64 it is in."""
    f = q.fold
    got = re.findall(r"(?<![\w:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:]|\.\d)", f)
    if len(got) != 1:
        return None
    try:
        a = ipaddress.IPv6Address(got[0])
    except ValueError:
        return None
    p = re.findall(r"(?<![\w:])/ ?(\d{1,3})\b|(?<=[0-9a-f:])/(\d{1,3})\b", f)
    p = [int(x or y) for x, y in p]
    block = len(p) == 1 and re.search(r"\b(?:network|prefix\w*|reseau|prefixe|subnet)\b", f)
    if len(p) > 1 or p and p[0] > 128 or re.search(rf"{re.escape(got[0])}\s?%", f) or MORE.search(f):
        return None
    if not block and re.search(r"\b(?:short\w*|compress\w*|court\w*|abreg\w*|simplif\w*|canonical|canonique)\b", f):
        zeros = max((len(z) for z in re.findall(r"(?:0(?: |$))+", " ".join(str(int(x, 16)) if int(x, 16) else "0" for x in a.exploded.split(":")) + " ")), default=0) // 2
        return _say(q, [f"**{a}{f'/{p[0]}' if p else ''}**", q.t("- Les zéros en tête de chaque groupe tombent.", "- The zeros at the head of each group go."),
                        q.t("- `::` remplace la plus longue suite de groupes nuls, une seule fois ; à égalité, la première.", "- `::` stands for the longest run of zero groups, once only; when two are as long, the first.") if zeros > 1 else ""], str(a), "ipaddress", "https://www.rfc-editor.org/rfc/rfc5952#section-4")
    if block and 1 <= p[0] <= 127 and not re.search(r"\b(?:how many|combien|last|dernier|split|decoup\w*)\b", f) and not IP6.search(re.sub(re.escape(got[0]), " ", f)):
        net = ipaddress.ip_network(f"{a}/{p[0]}", strict=False)
        n = p[0]
        return _say(q, [f"**{net}**", q.t(f"- Les {n // 16} premiers groupes, de 16 bits chacun, sont le réseau ; le reste désigne la machine.", f"- The first {n // 16} groups, of 16 bits each, are the network; the rest names the machine.") if n % 16 == 0 else ""], str(net), "ipaddress")
    return None


def room_and_gateway(q):
    """"500 laptops on one subnet plus the gateway, minimum subnet size?"."""
    f = q.fold
    m = re.search(r"\b(\d{1,5}) (?:[a-z]+ )?(?:machines?|hosts?|hotes?|pcs?|computers?|laptops?|devices?|postes?|appareils?|ordinateurs?|phones?|telephones?|cameras?)\b", f)
    g = re.search(r"(?:\+|\bplus|\band|\bet|\bavec|\bwith) (?:(?:the|a|its|one|la|le|une?|sa|1) )?(?:gateway|passerelle|router|routeur|box)\b", f)
    if not m or not g or g.start() < m.end() or re.search(r"\b(?:\d{1,3}\.){3}\d|/ ?\d", f):
        return None
    if re.search(r"\+|,|\b(?:plus|and|et|avec|with)\b", f[m.end():g.start()]):  # "28 cameras plus the recorder and a gateway": vint/solve/plan.py counts them all
        return None
    if re.search(r"(?:[,+]|\b(?:and|et|plus|avec|with)\b) (?:an?|the|one|une?|le|la|two|deux|\d+|my|mon|ma) (?!small\w*|min\w*|plus petit|mask|masque|size|taille|subnet|sous)", f[g.end():]) or MORE.search(f):
        return None
    if not re.search(r"\b(?:min\w*|smallest|size|plus petit|taille|mask|masque|prefix\w*|prefixe)\b", f) or re.search(r"\b(?:each|chacune?|per|par|subnets|sous-reseaux|networks|printers?|imprimantes?|nas)\b", f) or _left(re.sub(r"\bipv4\b", " " * 4, f), m.span()):
        return None
    n = int(m[1]) + 1
    p = next(x for x in range(30, -1, -1) if usable(x) >= n)
    mask = ipaddress.ip_network(f"0.0.0.0/{p}").netmask
    return _say(q, [f"**/{p}**, " + q.t(f"masque {mask} : {_n(usable(p), q)} adresses pour des machines, et il en faut {_n(n - 1, q)} + 1 = {_n(n, q)}.", f"mask {mask}: {_n(usable(p), q)} addresses for machines, and it takes {_n(n - 1, q)} + 1 = {_n(n, q)}."),
                    q.t(f"- Un /{p + 1} n'en a que {_n(usable(p + 1), q)}.", f"- A /{p + 1} only has {_n(usable(p + 1), q)}.") if p < 30 else "",
                    q.t("- Avec tant de machines dans un seul réseau, les diffusions pèsent, surtout en Wi-Fi : plusieurs VLAN de 100 à 200 machines sont plus sûrs et plus calmes.", "- With so many machines in one network, broadcasts weigh, on Wi-Fi above all: several VLANs of 100 to 200 machines are safer and quieter.") if n > 254 else ""], p, "powers of two")


def after_the_gateway(q):
    """"si je réserve la première ip utilisable à la passerelle, il me reste combien d'adresses": one less."""
    f = q.fold
    g = _given(q)
    if not g or len(g[0]) != 1 or g[0][0][1] is None or not g[0][0][1] <= 30 or g[1] or _left(_bare(f)):
        return None
    if len(re.findall(r"\b(?:first|last|premiere|derniere)\b", f)) > 1 or re.search(r"\b(?:nas|printers?|imprimantes?|servers?|serveurs?|dhcp|each|chaque)\b", f) or MORE.search(re.sub(r"\breserv\w*\b|\b(?:si|if) (?=je|i |la premiere|le routeur|the)", " ", f, count=2)):
        return None
    if not re.search(r"\b(?:reserv\w*|keep|give|gard\w*|donn\w*|used?|prend\w*|takes?)\b[^.?!]{0,50}\b(?:gateway|passerelle|router|routeur|box)\b|\b(?:gateway|passerelle|router|routeur|box)\b[^.?!]{0,30}\b(?:takes?|uses?|prend|utilise)\b", f) or not re.search(r"\b(?:combien|how many)\b", f) or not re.search(r"\b(?:rest\w*|left|remain\w*)\b", f):
        return None
    net = ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if not _plain(net):
        return None
    n = usable(net.prefixlen)
    last = bool(re.search(r"\b(?:last|derniere)\b", f))
    ends = (net[1], net[-3]) if last else (net[2], net[-2])
    return _say(q, [q.t(f"**{_n(n - 1, q)}** : {net} a {_n(n, q)} adresses pour des machines, et la passerelle en prend une.", f"**{_n(n - 1, q)}**: {net} has {_n(n, q)} addresses for machines, and the gateway takes one."),
                    q.t(f"- Elles vont de {ends[0]} à {ends[1]}.", f"- They go from {ends[0]} to {ends[1]}.") if re.search(r"\b(?:first|premiere|last|derniere)\b", f) and n > 2 else ""], n - 1, "powers of two")


def uptime(q):
    """"99.9% uptime, how many minutes can it be down in a 30 day month": 0.1% of the month."""
    f = q.fold
    m = re.search(rf"\b{NUM} ?(?:%|percent\b|pour ?cents?\b)", f)
    t = [v for v in quantities(q.text, q.lang) if v.dim == "time"]
    if not m or not re.search(r"\b(?:uptime|availab\w*|dispo\w*|sla)\b", f) or not re.search(r"\b(?:down\w*|offline|coup\w*|panne|arret\w*|indispo\w*|hors ligne|unavailable)\b", f) or len(t) > 1:
        return None
    if _left(f, m.span(), *[(v.start, v.end) for v in t]):
        return None
    if MORE.search(f) or re.search(r"\b(?:servers|serveurs|redundan\w*|redondan\w*|(?:what|which|quelle?) (?:uptime|availability|disponibilite)|meet|respecte\w*|tiens|tenu)\b", f):
        return None
    spans = {"day": 1, "week": 7, "month": 30, "year": 365}
    said = {k for k, w in (("day", r"(?:per|a|each) day|daily" if not q.fr else r"par jour|quotidien\w*"), ("week", r"(?:per|a|each) week|weekly" if not q.fr else r"par semaine"),
                           ("month", r"(?:per|a|each) month|monthly" if not q.fr else r"par mois"), ("year", r"years?|yearly|annual\w*" if not q.fr else r"an|annee|annuel\w*")) if re.search(rf"\b(?:{w})\b", f)}
    if t and (said or re.match(r"\s*(?:of |de |d')?(?:down\w*|outages?|coupures?|pannes?|arrets?|indispo\w*)\b", f[t[0].end:])) or len(said) > 1:
        return None  # a duration that was measured, or two periods
    whole = t[0].value if t else Fraction(spans[said.pop()] * 86400) if said else None
    p = _num(m[1])
    if re.match(r"\s*(?:of |de |d')?(?:down\w*|unavail\w*|outages?|coupures?|pannes?|arrets?|indispo\w*)\b", f[m.end():]) or p < 50:
        return None  # already the share of time lost
    if whole is None or not 0 < p < 100 or whole < 60:
        return None
    down = whole * (100 - p) / 100
    minutes = down / 60
    said = _about(down, duration(down, q.lang))
    unit, count = (q.t("minutes", "minutes"), minutes) if re.search(r"\bminutes?\b", f) else (q.t("heures", "hours"), minutes / 60) if re.search(r"\b(?:hours?|heures?)\b", f) else ("", None)
    more = f" ({_n(count, q)} {unit})" if unit and count >= 1 and 1000 % count.denominator == 0 else ""  # in the unit asked for, when it is written exactly
    return _say(q, [f"**{said}**{more}" + q.t(f" : {_n(100 - p, q)} % de {duration(whole, q.lang)}.", f": {_n(100 - p, q)}% of {duration(whole, q.lang)}."),
                    q.t("- Compte dedans les redémarrages pour mise à jour, sauf si l'engagement dit le contraire.", "- Restarts for updates count too, unless the commitment says otherwise.")], down, "percentage")


def last_of_many(q):
    """"how many /24s can I get from 172.16.0.0/20 and what is the last one"."""
    f = q.fold
    g = _given(q)
    m = re.search(r"\b(?:how many|combien de) ?/ ?(\d{1,2})s?\b", f)
    if not g or not m or len(g[0]) != 1 or g[0][0][1] is None or not re.search(r"\b(?:last|dernier|derniere)\b", f) or MORE.search(f) or _left(_bare(re.sub(r"(/ ?\d{1,2})s\b", r"\1 ", f))):
        return None
    if len(re.findall(r"/ ?\d{1,2}(?!\d)", f)) != 2:
        return None  # "how many /28 in each /27 of this /26"
    base, p = ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False), int(m[1])
    if not base.prefixlen < p <= 32:
        return None
    n = 2 ** (p - base.prefixlen)
    net = ipaddress.ip_network((int(base[0]) + (n - 1) * 2 ** (32 - p), p))
    assert net.subnet_of(base) and net[-1] == base[-1]
    return _say(q, [q.t(f"**{_n(n, q)}**, et le dernier est **{net}**.", f"**{_n(n, q)}**, and the last one is **{net}**."),
                    f"- 2^({p} − {base.prefixlen}) = {_n(n, q)}. " + q.t(f"Le premier est {base[0]}/{p}.", f"The first one is {base[0]}/{p}.")], str(net), "ipaddress")


def equal_and_biggest(q):
    """"Need 7 equal subnets out of 10.10.8.0/24, biggest ones that fit"."""
    f = q.fold
    g = _given(q)
    m = re.search(r"\b(\d{1,4}) (?:equal|even|identical|same[- ]size\w*) (?:subnets?|networks?|blocks?|parts)\b|\b(\d{1,4}) (?:sous[- ]reseaux|reseaux|blocs|parts) (?:egaux|egales|identiques|de (?:la )?meme taille)\b", f)
    if not g or not m or len(g[0]) != 1 or g[0][0][1] is None or g[1] or not re.search(r"\b(?:biggest|largest|need|want|plus grands?|plus gros|faut|veux)\b", f) or MORE.search(f) or _left(_bare(f), m.span()):
        return None
    n, base = int(m[1] or m[2]), ipaddress.ip_network(f"{g[0][0][0]}/{g[0][0][1]}", strict=False)
    if n < 2 or n & (n - 1) == 0 and not re.search(r"\b(?:biggest|largest|plus grands?|plus gros)\b", f):  # 2, 4, 8…: the usual split answers
        return None
    p = base.prefixlen + math.ceil(math.log2(n))
    if p > 30:
        return None
    cut = 2 ** (p - base.prefixlen)
    nets = [ipaddress.ip_network((int(base[0]) + k * 2 ** (32 - p), p)) for k in range(min(cut, 16))]
    return _say(q, [q.t(f"**Des /{p}** (masque {nets[0].netmask}) : {base} en donne {cut}, avec {_n(usable(p), q)} adresses pour des machines dans chacun.", f"**/{p}s** (mask {nets[0].netmask}): {base} makes {cut} of them, with {_n(usable(p), q)} addresses for machines in each."),
                    "- " + ", ".join(map(str, nets)) + ("…" if cut > 16 else "."),
                    q.t(f"- Un /{p - 1} n'en donnerait que {cut // 2}. Des blocs égaux vont par puissances de deux : {cut - n} {'reste libre' if cut - n == 1 else 'restent libres'}.", f"- A /{p - 1} would only make {cut // 2}. Equal blocks come in powers of two: {cut - n} {'stays' if cut - n == 1 else 'stay'} free.") if cut > n else ""], p, "powers of two")


def why_1472(q):
    """"ping -f -l 1472 passes, 1473 must be fragmented, why is the limit not 1500": the two headers."""
    f = q.fold
    if not re.search(r"\bping\b", f) or not re.search(r"\b1472\b", f) or not re.search(r"\b1500\b", f) or not re.search(r"\b(?:why|pourquoi)\b", f) or re.search(r"\bipv6\b|\bmss\b|\btunnel\b", f):
        return None
    if set(_left(_bare(f))) - {"1472", "1473", "1500"} or re.search(r"\b1472\b[^.?!,;]{0,25}\b(?:fail\w*|refus\w*|echou\w*|ne|doesn't|does not|lost|perdu\w*|needs?|time\w*)\b", f):
        return None
    if not re.search(r"\b1472\b[^.?!]{0,25}\b(?:pass\w*|works?|ok|goes|through|marche|fonctionne|max\w*|limit\w*|largest|biggest)\b|\b(?:max\w*|limit\w*|largest|biggest|up to|jusqu'a|only|seulement|que)\b[^.?!]{0,25}\b1472\b", f):
        return None  # said to go through, not only tried
    return _say(q, [q.t("**Elle l'est bien : 1472 + 8 + 20 = 1500.** Le nombre donné à `ping` ne compte que les données. S'y ajoutent l'en-tête ICMP (8 octets) et l'en-tête IPv4 (20 octets).", "**It is: 1472 + 8 + 20 = 1500.** The number given to `ping` only counts the data. The ICMP header (8 bytes) and the IPv4 header (20 bytes) come on top."),
                    q.t("- Si 1472 passe jusqu'au bout, le chemin accepte des paquets de 1500 octets, la MTU habituelle d'Ethernet : rien à régler de ce côté.", "- If 1472 goes all the way, the path takes packets of 1500 bytes, Ethernet's usual MTU: nothing to set there."),
                    q.t("- En TCP sans option, il reste 1500 − 20 − 20 = 1460 octets de données par paquet.", "- In TCP without options, 1500 − 20 − 20 = 1460 bytes of data are left in each packet.")], 1500, "addition", "https://www.rfc-editor.org/rfc/rfc792")


READERS = tuple(map(_strict, (nth_address, queue_delay, pings, streams_fit, port_of_a_range, ttl_left, link_addresses, gateway_choice, one_six, room_and_gateway, after_the_gateway, uptime, last_of_many, equal_and_biggest, why_1472)))
