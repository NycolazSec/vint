"""Whether a port forwarded on a router can be reached from the internet, from the address its internet side has.

A private address there (RFC 1918), or one of the block kept for providers (100.64.0.0/10, RFC 6598), says that another
machine translates addresses in front of this router: the provider, or a second router. A forward on this one alone
receives nothing."""
import ipaddress
import re

SIDE = r"\bwan\b|\b(?:adresse|ip)s? (?:ip )?(?:publique|externe|internet)s?\b|\b(?:public|external|internet) (?:ip|address)\b|\bcote internet\b|\binternet side\b"
FORWARD = r"\bport[ -]?forward\w*\b|\bforward\w*\b|\bredirections?\b|\bredirig\w+\b|\bnat\b|\bheberg\w+\b|\bjoin\w*\b|\brejoin\w+\b|\bhost(?:ing)?\b|\bdepuis (?:internet|l'exterieur)\b|\bfrom (?:the )?(?:internet|outside)\b|\b(?:open|ouvr\w+)\b[^.?!]{0,20}\bports?\b"
SHARED = ipaddress.ip_network("100.64.0.0/10")
PRIVATE = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


STARTS = re.compile(r"\b(?:starts? (?:with|by)|begins? with|commence\w* par|debute par|en|is|est)\s+(10|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))(?:\.[\dx.*]*)?(?=$|[\s?!,;.])")
TWICE = r"\bdouble nat\b|\bbehind (?:another|a second|two)\b|\bcg-?nat\b|\bderriere (?:une? autre|deux|une? deuxieme)\b"
# from inside, the private address answers and the public one does not
WITHIN = (r"\b(?:private|local|internal|lan|privee?|locale?|interne)\b[^.?!]{0,20}\b(?:ip|address|adresse|one)?\b[^.?!]{0,30}\b(?:not|n't|pas|cant|cannot|but)\b[^.?!]{0,30}\b(?:public|publique|external|externe|wan|domain|domaine)\b"
          r"|\b(?:public|publique|external|externe|domain|domaine)\b[^.?!]{0,60}\b(?:only|seulement|que) (?:works? )?(?:from (?:the )?outside|depuis l'exterieur|de l'exterieur)\b")
# "it works from outside the house but fails when I use the public address from my wifi"
OUTSIDE_ONLY = (r"\b(?:works?|marche|fonctionne|connect\w*|reach\w*|joignable|accessible)\b[^.?!]{0,40}\b(?:from (?:the )?(?:outside|internet)|outside|depuis (?:l'exterieur|internet|dehors)|de l'exterieur|en 4g)\b[^.?!]{0,60}"
                r"\b(?:but|mais|fail\w*|not|n't|pas)\b[^.?!]{0,60}\b(?:public|publique|external|externe|domain|domaine)\b")
FRIENDS_ONLY = (r"\b(?:friends?|others|people|everyone else|mates|amis?|potes?|copains|les autres)\b[^.?!]{0,40}\b(?:can|could|join\w*|connect\w*|play|arrivent|peuvent|rejoignent|se connectent|jouent)\b[^.?!]{0,60}\b(?:but|mais|yet)\b[^.?!]{0,40}"
                r"\b(?:i can'?t|i cannot|not me|moi je (?:ne )?(?:peux|arrive)|je (?:ne )?(?:peux|arrive) pas|j'arrive pas|moi non)\b[^.?!]{0,60}\b(?:address|adresse|ip|domain|domaine|name|nom)\b")
AT_HOME = r"\b(?:at home|from home|inside|same network|my own network|my wi-?fi|chez moi|a la maison|de l'interieur|depuis l'interieur|meme reseau|en wifi|on the lan|en local)\b"


def hairpin(f):
    if re.search(FRIENDS_ONLY, f):
        return True
    return bool(re.search(WITHIN + "|" + OUTSIDE_ONLY, f) and re.search(AT_HOME, f) and re.search(r"\b(?:works?|marche\w*|fonctionne\w*|repond\w*|reach\w*|connect\w*|access\w*|joindre|acced\w*|server|serveur|site)\b", f))


def read(f):
    """The address of the internet side when it is not one the internet can reach, and the question is about being reached."""
    if not re.search(SIDE, f) or not re.search(FORWARD + "|" + TWICE, f):
        return None
    found = re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d./])", f)
    if not found and (m := STARTS.search(f)):  # "my WAN address starts with 10."
        return ipaddress.ip_address(".".join((m.group(1).split(".") + ["0", "0", "1"])[:4]) if "." in m.group(1) else f"{m.group(1)}.0.0.1")
    if len(found) == 2 and (m := re.search(r"\bwan\b[^.?!\d]{0,40}?(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])", f)):
        found = [m.group(1)]  # "WAN address on the mesh router is 192.168.0.24 and my gaming pc is 192.168.68.112"
    if len(found) != 1 or re.search(rf"\b(?:to|vers|towards?|onto|sur|at|a)\s+(?:my |mon |ma |the |le |la )?(?:\w+ )?(?:at |en |a )?{re.escape(found[0])}(?!\d)", f):
        return None  # "forward a port to 192.168.1.50": where it goes, not the address of the internet side
    try:
        a = ipaddress.ip_address(found[0])
    except ValueError:
        return None
    return a if a in SHARED or any(a in n for n in PRIVATE) else None


HAIRPIN = "https://www.rfc-editor.org/rfc/rfc4787#section-6"


def lines(f, fr):
    if hairpin(f):
        return [(("**Sans doute que ta box ne ramène pas chez toi ce qui part vers ta propre adresse publique** (NAT loopback, ou « hairpinning »). Le serveur et la redirection peuvent être bons : ce test-là, depuis chez toi, ne le dit pas." if fr else
                  "**Most likely, your router does not bring back home what leaves for your own public address** (NAT loopback, or \"hairpinning\"). The server and the port forward may be fine: this test, from home, does not tell."), "INFERRED", HAIRPIN),
                (("- Pour savoir si le serveur est joignable, essaie depuis un téléphone hors Wi-Fi.\n- Chez toi, garde l'adresse privée, ou fais répondre l'adresse privée à ton nom de domaine par le DNS de la box ou `/etc/hosts`.\n- Certaines box ont une option « NAT loopback » à activer." if fr else
                  "- To know whether the server can be reached, try from a phone off Wi-Fi.\n- At home, use the private address, or have your domain name answer with it, in the router's DNS or in `/etc/hosts`.\n- Some routers have a \"NAT loopback\" option to turn on."), "INFERRED"),
                (("Source : " if fr else "Source: ") + HAIRPIN, "RETRIEVED_FACT", HAIRPIN)]
    a = read(f)
    if a is None:
        return None
    said = a if str(a) in f else ("192.168.x.x" if str(a).startswith("192.168.") else ".".join(str(a).split(".")[:2]) + ".x.x" if str(a).startswith("172.") else f"{str(a).split('.')[0]}.x.x.x")
    shared = a in SHARED
    kind = ("une adresse partagée par le fournisseur (100.64.0.0/10, RFC 6598)" if fr else "an address the provider shares between customers (100.64.0.0/10, RFC 6598)") if shared else ("une adresse privée (RFC 1918)" if fr else "a private address (RFC 1918)")
    front = (("ton fournisseur traduit les adresses devant ta box (CGNAT)" if fr else "your provider translates addresses in front of your router (CGNAT)") if shared else
             ("un autre appareil traduit les adresses devant ta box : une deuxième box chez toi, ou ton fournisseur (CGNAT)" if fr else "another device translates addresses in front of your router: a second router at home, or your provider (CGNAT)"))
    todo = [] if shared else [("Si c'est une deuxième box chez toi : redirige le port sur les deux, ou passe la première en mode pont (bridge)." if fr else "If it is a second router at home: forward the port on both, or put the first one in bridge mode.")]
    todo += [("Demande une adresse IPv4 publique à ton fournisseur." if fr else "Ask your provider for a public IPv4 address."),
             ("Ou passe par IPv6 si les deux côtés l'ont, ou par un tunnel vers un serveur qui a une adresse publique." if fr else "Or use IPv6 if both sides have it, or a tunnel to a server that has a public address.")]
    asks = re.search(TWICE, f) and not re.search(FORWARD, f)  # is there another one in front? against: will a forward work?
    head = ("**Oui, il y a un autre NAT devant**" if fr else "**Yes, there is another NAT in front**") if asks else ("**Non, pas avec cette seule box**" if fr else "**No, not on this router alone**")
    return [(f"{head} : {said} est {kind}, qu'Internet ne sait pas joindre. Donc {front}." if fr else f"{head}: {said} is {kind}, which the internet cannot reach. So {front}.", "CALCULATED", "vint/host/wan.py"),
            ("\n".join(f"- {x}" for x in todo), "INFERRED")]
