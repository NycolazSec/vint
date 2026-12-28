"""Who reaches a port that Docker publishes: read from the `-p` of the question, and from Docker's documentation.

Three things surprise nearly everyone. `-p 8080:80` opens the port on every address of the machine, not on the machine
alone; ufw does not hold it back, since Docker's own rules are read before those ufw writes; and on the default network
containers have no names for each other."""
import ipaddress
import re

SOURCE = "https://docs.docker.com/engine/network/port-publishing/"
WALLS = "https://docs.docker.com/engine/network/packet-filtering-firewalls/"
MAP = re.compile(r"(?:(?<=[\s`'\"(])-p|--publish)[ =]?(?:(\d{1,3}(?:\.\d{1,3}){3}|\[::1?\]|localhost):)?(\d{1,5}):(\d{1,5})(?:/(tcp|udp))?(?![\d.:])")
SHOWN = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}|\[::1?\]|:::?):?(\d{1,5})->(\d{1,5})/(tcp|udp)")
ARROW = re.compile(r"(?<![\w.:])()(\d{2,5})\s*(?:→|->|=>)\s*(\d{1,5})(?:/(tcp|udp))?")  # as Docker Desktop shows it  # as `docker ps` prints it
WHO = (r"\b(?:can|could|will|would|is|does|peu(?:t|vent)|pourra\w*|est|risque\w*)\b[^.?!]{0,60}\b(?:see|reach\w*|access\w*|connect|open|visible|expos\w*|public|voir|voient|acced\w*|atteindre|joindre|joignable|accessible|ouvert|hit|get to|connecter)\b"
       r"|\b(?:who|qui)\b[^.?!]{0,30}\b(?:reach|see|access|connect|voi[rt]|acced\w*|atteindre|joindre)\b")
WALL = r"\b(?:ufw|pare-?feu|firewall|firewalld|iptables|nftables)\b"
PUBLISHED = r"\bpubli(?:sh|e)\w*\b|\bports?\b|\bcontainers?\b|\bconteneurs?\b|\bapps?\b|\bapplis?\b|\bservices?\b|\bsites?\b|\b\d{2,5}\b"
ONLY_HERE = (r"\b(?:publi(?:sh|e)\w*|expos\w*|bind\w*|open|ouvr\w*|port)\b[^.?!]{0,50}\b(?:localhost|127\.0\.0\.1|loopback|(?:this|my|the|cette|ma|la) (?:machine|host|computer|pc)|locally|en local|local)\b(?: (?:only|alone|seulement|uniquement))?"
             r"|\bonly\b[^.?!]{0,30}\blocalhost\b")
ANYWAY = (r"\b(?:even though|even if|although|despite|still|anyway|bypass\w*|ignor\w*|go(?:es|ing)? around|malgre|alors que|quand meme|contourn\w*|passe outre|meme (?:si|avec)|pourtant)\b"
          r"|\b(?:does ?n[o']t|not|ne|n')\b[^.?!]{0,30}\b(?:block\w*|stop\w*|filter\w*|work\w*|bloque\w*|arrete\w*|filtre\w*|marche\w*)\b")


NAMES = "https://docs.docker.com/engine/network/drivers/bridge/"
BY_NAME = (r"\b(?:containers?|conteneurs?)\b[^.?!]{0,60}\b(?:resolve\w*|reach\w*|ping\w*|find\w*|see|talk|connect\w*|resou\w*|joindre|joint|joign\w*|trouve\w*|voi[rt]|parler)\b[^.?!]{0,60}\b(?:by (?:its |their )?(?:host)?names?|(?:host)?names?|(?:par|avec) (?:son|leur|le) nom|noms?)\b")


DOCKERFILE = "https://docs.docker.com/reference/dockerfile/#expose"
PAIR = re.compile(r"(?<![\w.:/-])(\d{2,5}):(\d{2,5})(?:/(tcp|udp))?(?![\w.:/])")
WHICH = (r"\b(?:which|what|quel|quelle|lequel|laquelle)\b[^.?!]{0,30}\b(?:port|number|side|numero|nombre|cote|one|first|premier)\b|\b(?:browser|navigateur|left|right|gauche|droite)\b|\b(?:which|what|quelle?)\b[^.?!]{0,30}\b(?:url|address|adresse|link|lien)\b"
         r"|\b(?:mean\w*|veut dire|signifie|difference|order|ordre|sens)\b|\b(?:not|n't|ne|pas|nothing|rien|refus\w*)\b[^.?!]{0,40}\b(?:on|sur|at|to)\b[^.?!]{0,20}\b\d{2,5}\b")
EXPOSES = r"\bexpose (?:\d{2,5}|instruction|line|ligne)|\bexpose\b[^.?!]{0,40}\bdockerfile\b|\bdockerfile\b[^.?!]{0,40}\bexpose\b"


COMPOSE = "https://docs.docker.com/compose/how-tos/networking/"
# UDP games and tunnels people publish without "/udp"
UDP_ONLY = {19132: "Minecraft Bedrock", 51820: "WireGuard", 2456: "Valheim", 34197: "Factorio", 3478: "STUN"}
BETWEEN = r"\b(?:another|other|between|same|autres?|entre|meme|deux|two|both)\b[^.?!]{0,40}\b(?:containers?|conteneurs?|compose|network|reseau|services?)\b|\b(?:containers?|conteneurs?)\b[^.?!]{0,30}\b(?:talk\w*|communi\w*|parl\w*|each other|entre eux)\b"
FROM_HOST = r"\b(?:from|on|depuis|sur|de)\s+(?:my |the |mon |ma |l')?(?:mac|host|hote|laptop|pc|machine|computer|ordinateur|windows|desktop)\b"
ONE_ADDRESS = re.compile(r"\b(?:only|uniquement|seulement|just|juste|que)\b[^?!]{0,30}?(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])|(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])[^?!]{0,15}\b(?:only|uniquement|seulement)\b")


HOME = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24")]  # RFC 1918, and the range of examples


def private(a):
    """Whether these four numbers are the address of a machine at home."""
    try:
        x = ipaddress.ip_address(a)
    except ValueError:
        return False
    return any(x in n for n in HOME) and not a.endswith((".0", ".255"))


def read(f):
    """("published", address, port, inside, proto), ("firewall", ...), ("names", ...) or None."""
    if re.search(r"\bpodman\b", f) or not re.search(r"(?:^|\s|`)-p \d{2,5}:\d{2,5}\b", f) and not re.search(r"\bdocker(?:file)?\b", f) and not re.search(r"\bcontainers?\b|\bconteneurs?\b|\bcompose\b", f):
        return None
    m = MAP.search(" " + f) or SHOWN.search(f) or ARROW.search(f)
    if re.search(r"\bexpose\b", f) and re.search(BETWEEN, f) and not m:
        return "inside", None, None, None, None
    if re.search(EXPOSES, f) and re.search(r"\?|\b(?:does|do|is|est-ce|what|quoi|suffi\w*|enough)\b", f) and not m:
        n = re.search(r"\bexpose\s+(\d{2,5})\b", f)
        return "expose", None, n.group(1) if n else None, None, None
    if re.search(WALL, f) and re.search(PUBLISHED, f) and re.search(ANYWAY, f):
        return ("firewall",) + (m.groups() if m else (None, None, None, None))
    if not m and re.search(ONLY_HERE, f) and re.search(r"\b(?:how|comment|command\w*|commande\w*|want|veux|voudrais|can i|puis-je)\b", f) and re.search(r"\bpubli|\bport|\bexpos", f):
        return "here", None, None, None, None
    if re.search(r"\bcould not resolve host\b|\bname (?:or service not known|does not resolve)\b", f) and re.search(r"\b(?:containers?|conteneurs?)\b", f):
        return "names", None, None, None, None
    if re.search(r"\b(?:containers?|conteneurs?)\b", f) and re.search(r"\b(?:names?|noms?|hostname)\b", f) and re.search(rf"\b(?:but|mais|not|n't|pas|why|pourquoi)\b[^.?!]{{0,40}}{FROM_HOST}|{FROM_HOST}[^.?!]{{0,40}}\b(?:not|n't|pas|cannot|fail\w*|unknown|inconnu)\b", f):
        return "outside", None, None, None, None
    if not m and re.search(r"\bpubli|\bexpos|\bbind", f) and (x := ONE_ADDRESS.search(f)) and re.search(r"\bport", f):
        return "address", x.group(1) or x.group(2), None, None, None
    if m and m.group(4) != "udp" and (int(m.group(3)) in UDP_ONLY or re.search(r"\budp\b", f)) and re.search(r"\b(?:udp|not|n't|no ?(?:one|body)|personne|pas|rien|nothing|fail\w*|why|pourquoi|missing|manque\w*)\b", f):
        return ("udp",) + m.groups()
    if re.search(BY_NAME, f) and re.search(r"\b(?:can'?t|cannot|not|unable|fail\w*|doesn'?t|why|pas|plus|impossible|pourquoi|n'arrive\w*)\b", f):
        return "names", None, None, None, None
    if m and all(0 < int(x) < 65536 for x in m.group(2, 3)) and re.search(WHO, f):
        return ("published",) + m.groups()
    if m and re.search(r"\b(?:which|lequel|laquelle|quel)\b[^.?!]{0,30}\b(?:open|ouvrir|forward|rediriger)\b", f):
        return ("sides", None) + tuple(m.group(2, 3, 4))
    pair = (m.group(2, 3, 4) if m else None) or ((x := PAIR.search(f)) and x.groups())
    if pair and all(0 < int(x) < 65536 for x in pair[:2]) and re.search(WHICH, f):
        return ("sides", None) + tuple(pair)
    return None


def OLD(fr):  # noqa: N802
    return (("Avec un Docker plus ancien que 28.0.0, les machines du même réseau local pouvaient quand même l'atteindre : `docker version` dit le tien." if fr else
             "With a Docker older than 28.0.0, machines of the same local network could still reach it: `docker version` tells yours."), "RETRIEVED_FACT", SOURCE)


def _page(web, at, p, fr, bound=""):
    """Where to open the page: the address given in the question, or how to put it together. `bound`: the only address
    the port is published on."""
    if bound.startswith("127."):
        host = "localhost" if bound == "127.0.0.1" else bound
        return (f"Dans le navigateur, si c'est un site : `{web}://{host}:{p}`, sur la machine elle-même seulement : `{bound}` devant le port le réserve à elle (avec un Docker plus ancien que 28.0.0, une machine du même réseau local pouvait quand même l'atteindre)." if fr else
                f"In the browser, if it is a website: `{web}://{host}:{p}`, on the machine itself only: `{bound}` in front of the port keeps it for that machine (with a Docker older than 28.0.0, a machine of the same local network could still reach it).")
    if bound and bound != "0.0.0.0":
        return (f"Dans le navigateur, si c'est un site : `{web}://{bound}:{p}`, la seule adresse où ce port est publié (pas `localhost`)." if fr else
                f"In the browser, if it is a website: `{web}://{bound}:{p}`, the only address this port is published on (not `localhost`).")
    if at:
        return (f"Dans le navigateur, si c'est un site : `{web}://{at}:{p}` depuis un autre appareil de ce réseau, `{web}://localhost:{p}` sur la machine elle-même." if fr else
                f"In the browser, if it is a website: `{web}://{at}:{p}` from another device of that network, `{web}://localhost:{p}` on the machine itself.")
    return (f"Dans le navigateur, si c'est un site : `{web}://localhost:{p}`, ou l'adresse de la machine à la place de `localhost` depuis un autre appareil." if fr else
            f"In the browser, if it is a website: `{web}://localhost:{p}`, or the machine's address in place of `localhost` from another device.")


def lines(f, fr):
    """[(text, origin, source)], or None when the message asks neither."""
    got = read(f)
    if got is None:
        return None
    kind, address, port, inside, proto = got
    end = (("Source : " if fr else "Source: ") + SOURCE, "RETRIEVED_FACT", SOURCE)
    p, i = port or "8080", inside or "80"
    udp = f"/{proto}" if proto == "udp" else ""
    only = f"`-p 127.0.0.1:{p}:{i}{udp}`"
    if kind == "inside":
        return [(("**Entre conteneurs d'un même réseau Docker, aucun port n'est à publier**, et `EXPOSE` n'y change rien : c'est une note, pas une ouverture. Ils se joignent par le nom du service et le port sur lequel le programme écoute." if fr else
                  "**Between containers of one Docker network, no port has to be published**, and `EXPOSE` makes no difference: it is a note, not an opening. They reach each other by the name of the service and the port the program listens on."), "RETRIEVED_FACT", COMPOSE),
                (("Les services d'un même fichier Compose partagent déjà un tel réseau. Exemple : `mqtt://broker:1883`, si le service s'appelle `broker`. Sans `ports:`, rien n'est ouvert au reste du réseau." if fr else
                  "The services of one Compose file already share such a network. For example `mqtt://broker:1883`, if the service is called `broker`. Without `ports:`, nothing is open to the rest of the network."), "RETRIEVED_FACT", COMPOSE),
                (("Source : " if fr else "Source: ") + COMPOSE, "RETRIEVED_FACT", COMPOSE)]
    if kind == "outside":
        return [(("**Normal** : ce nom n'existe que dans le réseau Docker, où Docker répond lui-même aux conteneurs. Ta machine ne lui pose pas la question." if fr else
                  "**That is normal**: the name only exists inside the Docker network, where Docker itself answers the containers. Your machine does not ask it."), "RETRIEVED_FACT", COMPOSE),
                (("Depuis la machine, passe par le port publié : `ports: [\"127.0.0.1:5432:5432\"]`, puis `localhost:5432` (à la place de 5432, le port de ton service)." if fr else
                  "From the machine, go through the published port: `ports: [\"127.0.0.1:5432:5432\"]`, then `localhost:5432` (your service's port in place of 5432)."), "RETRIEVED_FACT", SOURCE),
                (("Source : " if fr else "Source: ") + COMPOSE, "RETRIEVED_FACT", COMPOSE)]
    if kind == "address":
        return [((f"**Mets l'adresse devant les ports** : `docker run -p {address}:8080:80 IMAGE`, ou `ports: [\"{address}:8080:80\"]` dans un fichier Compose." if fr else
                  f"**Put the address in front of the ports**: `docker run -p {address}:8080:80 IMAGE`, or `ports: [\"{address}:8080:80\"]` in a Compose file."), "RETRIEVED_FACT", SOURCE),
                ((f"Docker n'écoute alors que sur {address}, qui doit être une adresse de cette machine. Le premier port est celui de la machine, le second celui du conteneur." if fr else
                  f"Docker then only listens on {address}, which has to be an address of this machine. The first port is the machine's, the second the container's."), "RETRIEVED_FACT", SOURCE), end]
    if kind == "udp":
        game = UDP_ONLY.get(int(i))
        return [((f"**Oui, il manque `/udp`** : sans rien préciser, Docker ne publie que le TCP{f', et {game} passe par UDP' if game else ''}." if fr else
                  f"**Yes, `/udp` is missing**: unless told otherwise, Docker publishes TCP only{f', and {game} uses UDP' if game else ''}."), "RETRIEVED_FACT", SOURCE),
                (f"```bash\ndocker run -p {p}:{i}/udp IMAGE\n```", "RETRIEVED_FACT", SOURCE),
                ((f"Dans un fichier Compose : `ports: [\"{p}:{i}/udp\"]`. Sur la box et dans le pare-feu, c'est l'UDP aussi qu'il faut ouvrir." if fr else
                  f"In a Compose file: `ports: [\"{p}:{i}/udp\"]`. On the router and in the firewall, it is UDP too that has to be opened."), "RETRIEVED_FACT", SOURCE), end]
    if kind == "expose":
        e = port or "3000"
        return [(("**Non** : `EXPOSE` dit sur quel port le conteneur écoute, il ne le publie pas. C'est une note pour qui lance l'image." if fr else
                  "**No**: `EXPOSE` says which port the container listens on, it does not publish it. It is a note for whoever runs the image."), "RETRIEVED_FACT", DOCKERFILE),
                ((f"Pour ouvrir le port sur ta machine : `docker run -p {e}:{e} IMAGE`, ou `-p 127.0.0.1:{e}:{e}` pour elle seule. Le premier nombre est celui de la machine." if fr else
                  f"To open the port on your machine: `docker run -p {e}:{e} IMAGE`, or `-p 127.0.0.1:{e}:{e}` for that machine alone. The first number is the machine's."), "RETRIEVED_FACT", SOURCE),
                (("Source : " if fr else "Source: ") + DOCKERFILE, "RETRIEVED_FACT", DOCKERFILE)]
    if kind == "sides":
        same = p == i
        web = "https" if i in ("443", "8443") else "http"
        bound = re.search(rf"(?<![\d.])(\d{{1,3}}(?:\.\d{{1,3}}){{3}}):{p}:{i}\b", f)
        at = next((a for a in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])", f) if private(a)), None)
        return [((f"**Sur la machine, c'est le port {p}** : dans `{p}:{i}`, le premier nombre est celui de la machine, le second celui du conteneur{' (ici, le même)' if same else ''}." if fr else
                  f"**On the machine, it is port {p}**: in `{p}:{i}`, the first number is the machine's, the second the container's{' (the same one here)' if same else ''}."), "RETRIEVED_FACT", SOURCE),
                (_page(web, at, p, fr, bound[1] if bound else ""), "INFERRED", SOURCE) if proto != "udp" else end,
                ((f"Si le port {p} ne répond pas non plus : le programme du conteneur doit écouter sur le port {i}, et sur `0.0.0.0`, pas sur `127.0.0.1`. `docker ps` montre le port publié, `docker logs CONTENEUR` ce que dit le programme." if fr else
                  f"If port {p} does not answer either: the program in the container has to listen on port {i}, and on `0.0.0.0`, not on `127.0.0.1`. `docker ps` shows the published port, `docker logs CONTAINER` what the program says."), "INFERRED", SOURCE)] + ([end] if proto != "udp" else [])
    if kind == "here":
        return [(("**Publie sur l'adresse locale** : sans adresse, Docker publie sur toutes celles de la machine." if fr else "**Publish on the local address**: without one, Docker publishes on every address of the machine."), "RETRIEVED_FACT", SOURCE),
                ("```bash\ndocker run -p 127.0.0.1:8080:80 IMAGE\n```", "RETRIEVED_FACT", SOURCE),
                OLD(fr), (("Dans un fichier Compose : `ports: [\"127.0.0.1:8080:80\"]`. Le premier nombre est le port de la machine, le second celui du conteneur." if fr else
                  "In a Compose file: `ports: [\"127.0.0.1:8080:80\"]`. The first number is the machine's port, the second the container's."), "RETRIEVED_FACT", SOURCE), end]
    if kind == "names":
        return [(("**Sur le réseau par défaut de Docker (`bridge`), les conteneurs ne se trouvent pas par leur nom.** Sur un réseau que tu crées, si." if fr else
                  "**On Docker's default network (`bridge`), containers cannot find each other by name.** On a network you create, they can."), "RETRIEVED_FACT", NAMES),
                (("```bash\ndocker network create NETWORK\ndocker network connect NETWORK CONTAINER_A\ndocker network connect NETWORK CONTAINER_B\ndocker exec CONTAINER_A getent hosts CONTAINER_B\n```"), "RETRIEVED_FACT", NAMES),
                (("La dernière commande doit afficher une adresse (si l'image contient `getent`). Avec Docker Compose, les services d'un même fichier partagent déjà un tel réseau : utilise le nom du service." if fr else
                  "The last command should print an address (if the image has `getent`). With Docker Compose, the services of one file already share such a network: use the service's name."), "RETRIEVED_FACT", NAMES),
                (("Source : " if fr else "Source: ") + NAMES, "RETRIEVED_FACT", NAMES)]
    if kind == "firewall":
        return [((f"**Les ports publiés par Docker ne passent pas par ufw.** Docker écrit ses propres règles, et le trafic d'un conteneur est détourné avant les chaînes INPUT et OUTPUT, celles qu'ufw remplit : ton « deny incoming » ne le voit jamais." if fr else
                  f"**Ports that Docker publishes do not go through ufw.** Docker writes its own rules, and a container's traffic is diverted before the INPUT and OUTPUT chains, the ones ufw fills: your \"deny incoming\" never sees it."), "RETRIEVED_FACT", WALLS),
                ((f"À faire :\n- pour cette machine seulement, publie sur l'adresse locale : {only}\n- pour filtrer par adresse, mets la règle dans la chaîne `DOCKER-USER`, lue avant celles de Docker\n- si seuls d'autres conteneurs s'en servent, ne publie pas le port : mets-les sur le même réseau Docker" if fr else
                  f"What to do:\n- for this machine only, publish on the local address: {only}\n- to filter by address, put the rule in the `DOCKER-USER` chain, read before Docker's own\n- if only other containers use it, do not publish the port: put them on the same Docker network"), "RETRIEVED_FACT", WALLS),
                (("Vérifie depuis une autre machine :" if fr else "Check from another machine:") + f"\n```bash\ntcpcat SERVER -p {port or 'PORT'}\n```", "RETRIEVED_FACT", "vint/host/look.py"),
                (("Source : " if fr else "Source: ") + WALLS, "RETRIEVED_FACT", WALLS)]
    yes, no = ("", "") if re.search(r"\b(?:who|qui)\b", f) else ("**Oui** : ", "**Non** : ") if fr else ("**Yes**: ", "**No**: ")
    if address in ("127.0.0.1", "[::1]", "localhost"):
        return [(f"{no}publié sur `{address}`, le port {p} ne répond qu'à la machine elle-même." if fr else f"{no}published on `{address}`, port {p} answers the machine itself only.", "INFERRED", SOURCE), OLD(fr), end]
    where = (f"sur l'adresse {address}" if fr else f"on the address {address}") if address and address not in ("0.0.0.0", "[::]", ":::", "::") else ("sur toutes les adresses de la machine" if fr else "on every address of the machine")
    return [(f"{yes}`-p {p}:{i}{udp}` ouvre le port {p} {where}. Toute machine qui la joint sur le réseau arrive au port {i} du conteneur." if fr else
             f"{yes}`-p {p}:{i}{udp}` opens port {p} {where}. Any machine that reaches it over the network gets to port {i} of the container.", "INFERRED", SOURCE),
            ((f"- Depuis Internet aussi, si la machine a une adresse publique ou si la box redirige ce port.\n- ufw ne le retient pas : les règles de Docker sont lues avant les siennes.\n- Pour cette machine seulement : {only}" if fr else
              f"- From the internet too, if the machine has a public address or the router forwards this port.\n- ufw does not hold it back: Docker's rules are read before its own.\n- For this machine only: {only}"), "RETRIEVED_FACT", WALLS),
            end]
