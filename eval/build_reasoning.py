"""Write eval/reasoning.jsonl: 164 exercises to solve, not facts to look up.

    .venv/bin/python eval/build_reasoning.py

Written by an AI (Claude) for evaluation only: never train on them. Written
before the solver (vint/solve/) existed. The expected results were worked out
by hand; every shortest path is checked here by trying all the paths, with no
code of vint/. A fact is a path (its nodes in order), a number (with a
tolerance), or one of several wordings.
"""
import itertools
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = []
YES, NO = {"any": ["oui", "yes"]}, {"any": ["non", "no"]}


def P(*nodes):
    return {"path": list(nodes)}


def N(x, tol=0.006):
    return {"num": x, "tol": tol}


def W(*words):
    return {"any": list(words)}


def add(cat, lang, turns, facts, kind, data=None, unsolved=None):
    n = sum(1 for x in OUT if x["category"] == cat) + 1
    OUT.append({"id": f"{cat}-{n:02d}", "category": cat, "lang": lang, "turns": [turns] if isinstance(turns, str) else turns,
                "kind": kind, "data": data, "facts": facts, "unsolved": unsolved})


def graph(cat, lang, turns, links, src, dst, facts, down=(), before=None, after=None):
    """before / after: the cost the text must give; checked against every possible path."""
    for removed, cost in (((), before), (down, after)):
        if cost is not None:
            got = cheapest(links, src, dst, removed)
            assert got == (None if cost == "none" else cost), (turns, removed, got, cost)
    add(cat, lang, turns, facts, "graph", {"links": [[a, b, c] for a, b, c in links], "from": src, "to": dst, "down": list(down)})


def cheapest(links, src, dst, down=()):
    down = {d if isinstance(d, str) else frozenset(d) for d in down}
    w = {frozenset((a, b)): (1 if c is None else c) for a, b, c in links if frozenset((a, b)) not in down}
    nodes = {n for e in w for n in e} - {d for d in down if isinstance(d, str)}
    best = None
    if src not in nodes or dst not in nodes:
        return None
    rest = sorted(nodes - {src, dst})
    for k in range(len(rest) + 1):
        for mid in itertools.permutations(rest, k):
            p = (src, *mid, dst)
            es = [frozenset(x) for x in zip(p, p[1:])]
            if all(e in w for e in es):
                c = sum(w[e] for e in es)
                best = c if best is None or c < best else best
    return best


L = lambda *x: [tuple(x[i:i + 3]) for i in range(0, len(x), 3)]  # noqa: E731

# ---------------------------------------------------------------- least-cost paths
c = "paths"
graph(c, "fr", "J'ai quatre routeurs R1, R2, R3 et R4. R1-R2 coûte 5, R2-R4 coûte 5, R1-R3 coûte 3 et R3-R4 coûte 20. Par où passe le trafic de R1 vers R4 ?",
      L("R1", "R2", 5, "R2", "R4", 5, "R1", "R3", 3, "R3", "R4", 20), "R1", "R4", [P("R1", "R2", "R4"), N(10)], before=10)
graph(c, "en", "Routers A, B, C and D: A-B costs 1, B-C costs 2, C-D costs 1 and A-D costs 10. Which path does traffic take from A to D?",
      L("A", "B", 1, "B", "C", 2, "C", "D", 1, "A", "D", 10), "A", "D", [P("A", "B", "C", "D"), N(4)], before=4)
graph(c, "fr", "Paris est relié à Lyon avec un coût de 4, Lyon à Marseille avec un coût de 3, et Paris à Marseille directement avec un coût de 9. Quel est le chemin le moins coûteux de Paris à Marseille ?",
      L("Paris", "Lyon", 4, "Lyon", "Marseille", 3, "Paris", "Marseille", 9), "Paris", "Marseille", [P("Paris", "Lyon", "Marseille"), N(7)], before=7)
graph(c, "en", "In an OSPF area, R1 connects to R2 (cost 10), R2 to R3 (cost 10), R1 to R3 (cost 15). What is the best path from R1 to R3 and its cost?",
      L("R1", "R2", 10, "R2", "R3", 10, "R1", "R3", 15), "R1", "R3", [P("R1", "R3"), N(15)], before=15)
graph(c, "fr", "Réseau OSPF : X-Y = 10, Y-Z = 10, X-W = 10, W-Z = 10. Quels chemins OSPF utilise-t-il de X à Z ?",
      L("X", "Y", 10, "Y", "Z", 10, "X", "W", 10, "W", "Z", 10), "X", "Z", [P("X", "Y", "Z"), P("X", "W", "Z"), N(20)], before=20)
graph(c, "fr", "SW1 vers SW2 : 4. SW2 vers SW3 : 4. SW3 vers SW4 : 4. SW1 vers SW4 : 13. Donne le plus court chemin entre SW1 et SW4.",
      L("SW1", "SW2", 4, "SW2", "SW3", 4, "SW3", "SW4", 4, "SW1", "SW4", 13), "SW1", "SW4", [P("SW1", "SW2", "SW3", "SW4"), N(12)], before=12)
graph(c, "en", "The link between core1 and core2 has a metric of 20, core2-edge1 has a metric of 5, core1-edge1 has a metric of 30. How does traffic go from core1 to edge1?",
      L("core1", "core2", 20, "core2", "edge1", 5, "core1", "edge1", 30), "core1", "edge1", [P("core1", "core2", "edge1"), N(25)], before=25)
graph(c, "fr", "Cinq sites : Nantes-Rennes 2, Rennes-Brest 4, Nantes-Vannes 3, Vannes-Quimper 2, Quimper-Brest 2. Quel trajet est le plus court de Nantes à Brest ?",
      L("Nantes", "Rennes", 2, "Rennes", "Brest", 4, "Nantes", "Vannes", 3, "Vannes", "Quimper", 2, "Quimper", "Brest", 2), "Nantes", "Brest", [P("Nantes", "Rennes", "Brest"), N(6)], before=6)
graph(c, "en", "Find the lowest-cost route from S to T given these links: S-A 7, S-B 2, B-A 3, A-T 4, B-T 8.",
      L("S", "A", 7, "S", "B", 2, "B", "A", 3, "A", "T", 4, "B", "T", 8), "S", "T", [P("S", "B", "A", "T"), N(9)], before=9)
graph(c, "fr", "Avec IS-IS, les métriques sont : PE1-P1 = 10, P1-P2 = 10, P2-PE2 = 10, PE1-PE2 = 40. Quel est le coût total du meilleur chemin de PE1 à PE2 ?",
      L("PE1", "P1", 10, "P1", "P2", 10, "P2", "PE2", 10, "PE1", "PE2", 40), "PE1", "PE2", [P("PE1", "P1", "P2", "PE2"), N(30)], before=30)
graph(c, "en", "A to B is 3, B to C is 3, C to D is 3, D to E is 3 and A to E is 11. What is the shortest path from A to E?",
      L("A", "B", 3, "B", "C", 3, "C", "D", 3, "D", "E", 3, "A", "E", 11), "A", "E", [P("A", "E"), N(11)], before=11)
graph(c, "fr", "Le lien entre Alpha et Bravo a un poids de 8, celui entre Bravo et Charlie un poids de 1, et celui entre Alpha et Charlie un poids de 10. Quel chemin est choisi pour aller d'Alpha à Charlie ?",
      L("Alpha", "Bravo", 8, "Bravo", "Charlie", 1, "Alpha", "Charlie", 10), "Alpha", "Charlie", [P("Alpha", "Bravo", "Charlie"), N(9)], before=9)

# ---------------------------------------------------------------- topologies
c = "topology"
add(c, "fr", "Combien de liens faut-il pour relier 6 routeurs en maillage complet ?", [N(15)], "count")
add(c, "en", "How many links does a full mesh of 10 routers need?", [N(45)], "count")
add(c, "fr", "Une topologie en étoile a un commutateur central et 12 postes. Combien de câbles faut-il ?", [N(12)], "count")
add(c, "en", "Eight routers are connected in a ring. How many links are there?", [N(8)], "count")
add(c, "fr", "Combien de sessions iBGP faut-il en maillage complet (full mesh) entre 8 routeurs ?", [N(28)], "count")
graph(c, "fr", "Dans le réseau A-B, B-C, C-D, D-A, existe-t-il un chemin de A vers C ? Combien de sauts au minimum ?",
      L("A", "B", None, "B", "C", None, "C", "D", None, "D", "A", None), "A", "C", [YES, N(2)], before=2)
graph(c, "en", "Links: R1-R2, R2-R3, R3-R4, R4-R5, R1-R5. How many hops is the shortest path from R1 to R4?",
      L("R1", "R2", None, "R2", "R3", None, "R3", "R4", None, "R4", "R5", None, "R1", "R5", None), "R1", "R4", [P("R1", "R5", "R4"), N(2)], before=2)
graph(c, "fr", "Les liens sont A-B, B-C, D-E. Peut-on aller de A à E ?", L("A", "B", None, "B", "C", None, "D", "E", None), "A", "E", [NO], before="none")
graph(c, "en", "Links: A-B, A-C, A-D. If A goes down, can B still reach C?", L("A", "B", None, "A", "C", None, "A", "D", None), "B", "C", [NO], down=["A"], after="none")
graph(c, "fr", "Les liens sont A-B, B-C, C-D, D-B. Si le routeur B tombe en panne, A peut-il encore joindre D ?",
      L("A", "B", None, "B", "C", None, "C", "D", None, "D", "B", None), "A", "D", [NO], down=["B"], after="none")

# ---------------------------------------------------------------- failures and convergence
c = "failure"
CUT = W("aucun chemin", "plus de chemin", "injoignable", "no path", "unreachable", "cannot reach", "ne peut plus", "n'est plus joignable", "plus aucun")
graph(c, "fr", "Explique-moi avec tes propres mots comment fonctionne IS-IS. Imagine que je possède trois routeurs A, B et C reliés en triangle. Le lien A-B coûte 10, B-C coûte 10 et A-C coûte 50. Quel chemin prendra le trafic de A vers C ? Que se passe-t-il si le lien B-C tombe ? Justifie tes calculs.",
      L("A", "B", 10, "B", "C", 10, "A", "C", 50), "A", "C", [P("A", "B", "C"), N(20), P("A", "C"), N(50)], down=[("B", "C")], before=20, after=50)
graph(c, "en", "R1-R2 cost 1, R2-R3 cost 1, R1-R3 cost 5. What happens to traffic from R1 to R3 when the link R1-R2 fails?",
      L("R1", "R2", 1, "R2", "R3", 1, "R1", "R3", 5), "R1", "R3", [P("R1", "R3"), N(5)], down=[("R1", "R2")], before=2, after=5)
graph(c, "fr", "Quatre routeurs en carré : A-B 10, B-C 10, C-D 10, D-A 10. Le lien A-B tombe. Quel chemin le trafic de A vers B emprunte-t-il après convergence ?",
      L("A", "B", 10, "B", "C", 10, "C", "D", 10, "D", "A", 10), "A", "B", [P("A", "D", "C", "B"), N(30)], down=[("A", "B")], after=30)
graph(c, "fr", "Trois routeurs en ligne : R1-R2 coûte 10 et R2-R3 coûte 10. Que devient le trafic de R1 vers R3 si le lien R2-R3 est coupé ?",
      L("R1", "R2", 10, "R2", "R3", 10), "R1", "R3", [CUT], down=[("R2", "R3")], before=20, after="none")
graph(c, "en", "Links: A-B 5, B-D 5, A-C 8, C-D 8. Router B crashes. Which path is used from A to D, and at what cost?",
      L("A", "B", 5, "B", "D", 5, "A", "C", 8, "C", "D", 8), "A", "D", [P("A", "C", "D"), N(16)], down=["B"], before=10, after=16)
graph(c, "fr", "A-B 1, B-C 1, A-D 2, D-C 2, A-C 10. Les liens A-B et D-C tombent en même temps. Quel chemin de A à C ?",
      L("A", "B", 1, "B", "C", 1, "A", "D", 2, "D", "C", 2, "A", "C", 10), "A", "C", [P("A", "C"), N(10)], down=[("A", "B"), ("D", "C")], before=2, after=10)
graph(c, "en", "S1-S2 10, S2-S4 10, S1-S3 10, S3-S4 10. The link S2-S4 goes down: what path is left from S1 to S4?",
      L("S1", "S2", 10, "S2", "S4", 10, "S1", "S3", 10, "S3", "S4", 10), "S1", "S4", [P("S1", "S3", "S4"), N(20)], down=[("S2", "S4")], before=20, after=20)
graph(c, "fr", "R1-R2 5, R2-R3 5, R1-R3 30. La liaison R1-R3 est en panne. Le trafic de R1 vers R3 change-t-il ?",
      L("R1", "R2", 5, "R2", "R3", 5, "R1", "R3", 30), "R1", "R3", [NO, P("R1", "R2", "R3"), N(10)], down=[("R1", "R3")], before=10, after=10)
graph(c, "fr", "Londres-Paris 10, Paris-Madrid 15, Londres-Madrid 40. Si la liaison Paris-Madrid est coupée, quel est le nouveau coût de Londres à Madrid ?",
      L("Londres", "Paris", 10, "Paris", "Madrid", 15, "Londres", "Madrid", 40), "Londres", "Madrid", [P("Londres", "Madrid"), N(40)], down=[("Paris", "Madrid")], before=25, after=40)
graph(c, "en", "Between DC1 and DC3, traffic uses DC1-DC2 (cost 10) and DC2-DC3 (cost 10). There is also a direct link DC1-DC3 of cost 100. DC2 is powered off for maintenance. What path does the traffic take?",
      L("DC1", "DC2", 10, "DC2", "DC3", 10, "DC1", "DC3", 100), "DC1", "DC3", [P("DC1", "DC3"), N(100)], down=["DC2"], before=20, after=100)
graph(c, "fr", "A-B = 2, B-C = 2, C-D = 2, A-C = 5, B-D = 5. Quel est le meilleur chemin de A à D, puis celui après la perte du lien B-C ?",
      L("A", "B", 2, "B", "C", 2, "C", "D", 2, "A", "C", 5, "B", "D", 5), "A", "D", [P("A", "B", "C", "D"), N(6), P("A", "C", "D"), P("A", "B", "D"), N(7)], down=[("B", "C")], before=6, after=7)
graph(c, "en", "X-Y 3, Y-Z 3. Link X-Y fails. Can X still reach Z?", L("X", "Y", 3, "Y", "Z", 3), "X", "Z", [NO], down=[("X", "Y")], before=6, after="none")

# ---------------------------------------------------------------- subnets
c = "subnet"
add(c, "fr", "Combien d'hôtes utilisables dans un /26 ?", [N(62)], "subnet")
add(c, "en", "How many usable addresses are there in 10.0.0.0/22?", [N(1022)], "subnet")
add(c, "fr", "Quelle est l'adresse de broadcast du réseau de 192.168.10.77/27 ?", [W("192.168.10.95")], "subnet")
add(c, "en", "What network does 172.16.45.200/20 belong to?", [W("172.16.32.0")], "subnet")
add(c, "fr", "192.168.1.130 et 192.168.1.190 sont-elles dans le même sous-réseau avec un masque /26 ?", [YES, W("192.168.1.128")], "subnet")
add(c, "en", "Are 10.1.1.10/25 and 10.1.1.140/25 in the same subnet?", [NO], "subnet")
add(c, "fr", "Je dois découper 10.20.0.0/16 en sous-réseaux /24. Combien en obtient-on ?", [N(256)], "subnet")
add(c, "en", "Which prefix length do I need for 500 hosts?", [W("/23")], "subnet")
add(c, "fr", "Quelles sont la première et la dernière adresse utilisable de 192.168.5.64/28 ?", [W("192.168.5.65"), W("192.168.5.78")], "subnet")
add(c, "fr", "Découpe 192.168.0.0/24 en 4 sous-réseaux égaux.", [W("/26"), W("192.168.0.64"), W("192.168.0.128"), W("192.168.0.192")], "subnet")
add(c, "en", "Does 10.0.5.20 belong to 10.0.4.0/23?", [YES], "subnet")
add(c, "fr", "Combien de sous-réseaux /64 y a-t-il dans un /56 IPv6 ?", [N(256)], "subnet")

# ---------------------------------------------------------------- masks
c = "cidr"
add(c, "fr", "Quel est le masque décimal d'un /19 ?", [W("255.255.224.0")], "subnet")
add(c, "en", "What prefix length is 255.255.255.240?", [W("/28")], "subnet")
add(c, "fr", "Convertis 255.255.252.0 en notation CIDR.", [W("/22")], "subnet")
add(c, "en", "What is the wildcard mask for a /21?", [W("0.0.7.255")], "subnet")
add(c, "fr", "Quel masque inverse correspond à 255.255.255.192 ?", [W("0.0.0.63")], "subnet")
add(c, "en", "Can 192.168.4.0/24 and 192.168.5.0/24 be summarised in a single prefix? Which one?", [W("192.168.4.0/23")], "subnet")
add(c, "fr", "Quel est le plus petit préfixe qui regroupe 10.0.0.0/24, 10.0.1.0/24, 10.0.2.0/24 et 10.0.3.0/24 ?", [W("10.0.0.0/22")], "subnet")
add(c, "en", "Is 255.255.0.255 a valid subnet mask?", [NO], "subnet")
add(c, "fr", "Combien d'adresses au total dans un /12 ?", [N(1048576)], "subnet")
add(c, "en", "Do 10.0.0.0/8 and 10.5.0.0/16 overlap?", [YES], "subnet")

# ---------------------------------------------------------------- rates and transfer times
c = "transfer"
add(c, "fr", "Combien de temps faut-il pour transférer 10 Go à 1 Gb/s ?", [N(80)], "transfer")
add(c, "en", "How long does it take to download a 700 MB file at 100 Mbps?", [N(56)], "transfer")
add(c, "fr", "Un fichier de 4 Go met 80 secondes à passer. Quel est le débit moyen en Mb/s ?", [N(400)], "transfer")
add(c, "en", "How much data does a 10 Mbps link carry in one hour?", [N(4.5)], "transfer")
add(c, "fr", "Je sauvegarde 2 To chaque nuit sur un lien à 500 Mb/s. Combien d'heures cela prend-il ?", [N(8.89, .02)], "transfer")
add(c, "en", "A 1 GiB image over an 8 Mb/s line: how many seconds?", [N(1073.74, .3)], "transfer")
add(c, "fr", "Mon lien fait 200 Mb/s mais seulement 80 % sont utilisables. Temps pour envoyer 5 Go ?", [N(250)], "transfer")
add(c, "en", "Which is faster: sending 50 GB at 1 Gb/s or at 100 MB/s?", [N(400), N(500)], "transfer")
add(c, "fr", "Quel débit faut-il pour transférer 9 Go en 2 minutes ?", [N(600)], "transfer")
add(c, "fr", "Dix postes téléchargent chacun un fichier de 300 Mo en même temps sur un lien de 1 Gb/s. En combien de temps tout est-il fini ?", [N(24)], "transfer")
add(c, "en", "A video stream uses 5 Mbps. How many GB does it use in 2 hours?", [N(4.5)], "transfer")
add(c, "fr", "Envoyer 1,5 Go à 12 Mo/s prend combien de temps ?", [N(125)], "transfer")

# ---------------------------------------------------------------- latency
c = "latency"
add(c, "fr", "Un paquet traverse trois liens de 5 ms, 12 ms et 8 ms. Quelle est la latence totale à l'aller, et le RTT ?", [N(25), N(50)], "latency")
add(c, "en", "Four hops with 2 ms, 3 ms, 10 ms and 1 ms of delay. What is the one-way latency?", [N(16)], "latency")
add(c, "fr", "La lumière parcourt environ 200 000 km/s dans la fibre. Quel est le délai de propagation sur 1 000 km ?", [N(5)], "latency")
add(c, "en", "The RTT is 80 ms. What is the one-way delay, assuming a symmetric path?", [N(40)], "latency")
add(c, "fr", "Quel est le produit débit-délai d'un lien de 100 Mb/s avec un RTT de 40 ms ?", [N(500)], "latency")
add(c, "en", "With a 64 KB TCP window and a 100 ms RTT, what is the maximum throughput?", [N(5.18, .07)], "latency")
add(c, "fr", "Combien de temps faut-il pour sérialiser une trame de 1500 octets sur un lien à 10 Mb/s ?", [N(1.2)], "latency")
add(c, "en", "Signal speed in fibre is 200,000 km/s. What is the round-trip time over 3,000 km of fibre?", [N(30)], "latency")
add(c, "fr", "Chaque routeur ajoute 0,5 ms. Quel délai ajoutent 14 routeurs ?", [N(7)], "latency")
add(c, "en", "An application makes 20 sequential requests over a link with a 50 ms RTT. How long do they take at least?", [{"nums": [1, 1000]}], "latency")

# ---------------------------------------------------------------- units
c = "units"
add(c, "fr", "Convertis 1 Gb/s en Mo/s.", [N(125)], "convert")
add(c, "en", "Convert 250 MB/s to Gbps.", [N(2)], "convert")
add(c, "fr", "Combien d'octets dans 4096 bits ?", [N(512)], "convert")
add(c, "en", "How many bits are in 1500 bytes?", [N(12000)], "convert")
add(c, "fr", "Convertis 2,5 Gio en octets.", [N(2684354560)], "convert")
add(c, "en", "How many milliseconds is 0.25 s?", [N(250)], "convert")
add(c, "fr", "5 To, ça fait combien de Go ?", [N(5000)], "convert")
add(c, "en", "Convert 3 TiB to GiB.", [N(3072)], "convert")
add(c, "fr", "Convertis 90 minutes en secondes.", [N(5400)], "convert")
add(c, "en", "What is 11000000 in binary converted to decimal?", [N(192)], "convert")
add(c, "fr", "Convertis 0xFF en décimal.", [N(255)], "convert")
add(c, "fr", "Combien font 17 × 24 + 8 ?", [N(416)], "arithmetic")

# ---------------------------------------------------------------- MTU
c = "mtu"
add(c, "fr", "Quel est le MSS TCP en IPv4 avec un MTU de 1500 ?", [N(1460)], "mtu")
add(c, "en", "What is the TCP MSS over IPv6 with a 1500-byte MTU?", [N(1440)], "mtu")
add(c, "fr", "Avec un MTU de 1500 et 50 octets d'en-tête VXLAN, quel MTU reste-t-il à l'intérieur ?", [N(1450)], "mtu")
add(c, "en", "My underlay must carry 1500-byte inner packets plus 50 bytes of VXLAN overhead. What minimum MTU does it need?", [N(1550)], "mtu")
add(c, "fr", "Un paquet IPv4 de 4000 octets (en-tête de 20 octets compris) traverse un lien dont le MTU est 1500. En combien de fragments est-il découpé ?", [N(3)], "mtu")
add(c, "en", "How many fragments does a 3000-byte IPv4 packet (including its 20-byte header) need on a link with a 1500-byte MTU?", [N(3)], "mtu")
add(c, "fr", "Un tunnel GRE ajoute 24 octets. Quel est le MTU du tunnel sur un lien à 1500 octets ?", [N(1476)], "mtu")
add(c, "en", "PPPoE takes 8 bytes out of a 1500-byte MTU. What MSS should I set for IPv4?", [N(1452)], "mtu")
add(c, "fr", "Combien de paquets de 1460 octets de données faut-il pour envoyer 1 Mo ?", [N(685)], "mtu")
add(c, "en", "A 1400-byte packet crosses a link with a 1500-byte MTU. Is it fragmented?", [NO], "mtu")

# ---------------------------------------------------------------- simple probabilities
c = "probability"
add(c, "fr", "Deux liens en série ont chacun une disponibilité de 99 %. Quelle est la disponibilité totale ?", [N(98.01)], "probability")
add(c, "en", "Two redundant links each have 99% availability. What is the combined availability?", [N(99.99, .0011)], "probability")
add(c, "fr", "Un lien perd 1 % des paquets. Quelle est la probabilité que 10 paquets de suite arrivent tous ?", [N(90.44, .01)], "probability")
add(c, "en", "Each of three servers fails with probability 0.1, independently. What is the probability that all three fail?", [{"nums": [0.001, 0.1], "tol": 0.00001}], "probability")
add(c, "fr", "Un service est disponible à 99,9 %. Combien d'heures d'indisponibilité par an ?", [N(8.76, .02)], "probability")
add(c, "en", "Packet loss is 2% per hop over 3 hops. What is the probability that a packet gets through?", [N(94.12, .01)], "probability")
add(c, "fr", "Sur 5000 paquets envoyés, 4900 arrivent. Quel est le taux de perte ?", [N(2)], "probability")
add(c, "en", "I roll a fair six-sided die twice. What is the probability of getting two sixes?", [W("1/36", "2.78", "2,78")], "probability")
add(c, "fr", "Un composant tombe en panne avec une probabilité de 5 %. Avec deux composants redondants et indépendants, quelle est la probabilité que le service reste debout ?", [N(99.75)], "probability")
add(c, "en", "What is the probability that at least one of two links works if each works 90% of the time, independently?", [N(99)], "probability")

# ---------------------------------------------------------------- logic
c = "logic"
UNSURE = W("ne peut pas", "ne permet", "impossible", "on ne sait pas", "pas assez", "cannot", "can't", "not enough", "indetermine", "indéterminé", "undetermined")
add(c, "fr", "Alice est plus rapide que Bob. Bob est plus rapide que Chloé. Qui est la personne la plus lente ?", [W("Chloé")], "logic")
add(c, "en", "Server X is older than server Y, and server Z is older than server X. Which server is the oldest?", [W("Z is the oldest", "oldest: Z", "oldest is Z", "oldest is server Z", "server Z is the oldest")], "logic")
add(c, "fr", "Si le pare-feu est actif, alors le port 22 est bloqué. Le pare-feu est actif. Le port 22 est-il bloqué ?", [YES], "logic")
add(c, "en", "If the link is up, then the ping works. The ping does not work. Is the link up?", [NO], "logic")
add(c, "fr", "Si le serveur est arrêté, alors le site est inaccessible. Le site est inaccessible. Peut-on en conclure que le serveur est arrêté ?", [NO], "logic")
add(c, "en", "All core routers run IS-IS. R7 is a core router. Does R7 run IS-IS?", [YES], "logic")
add(c, "fr", "Tous les commutateurs de l'étage 2 sont supervisés. SW9 n'est pas supervisé. SW9 peut-il être à l'étage 2 ?", [NO], "logic")
add(c, "fr", "R1 démarre avant R2. R3 démarre après R2. Dans quel ordre démarrent-ils ?", [P("R1", "R2", "R3")], "logic")
add(c, "en", "If A is true then B is true. If B is true then C is true. A is true. Is C true?", [YES], "logic")
add(c, "fr", "SW1 a plus de ports que SW2. SW3 a plus de ports que SW2. Qui a le plus de ports entre SW1 et SW3 ?", [UNSURE], "logic")

# ---------------------------------------------------------------- useless information
c = "noise"
graph(c, "fr", "Mon réseau a 3 routeurs Cisco achetés en 2019. Le lien R1-R2 coûte 10, R2-R3 coûte 10 et R1-R3 coûte 25. Le routeur R2 pèse 12 kg. Quel chemin prend le trafic de R1 à R3 ?",
      L("R1", "R2", 10, "R2", "R3", 10, "R1", "R3", 25), "R1", "R3", [P("R1", "R2", "R3"), N(20)], before=20)
add(c, "en", "My office is on the 4th floor and has 35 employees. I transfer a 2 GB file at 400 Mb/s. How long does it take?", [N(40)], "transfer")
add(c, "fr", "Le switch a 48 ports et consomme 90 W. Combien d'hôtes utilisables dans 192.168.8.0/23 ?", [N(510)], "subnet")
graph(c, "en", "The cable is blue and 30 metres long. Links: A-B cost 4, B-C cost 4, A-C cost 9. The temperature is 21 degrees. Best path from A to C?",
      L("A", "B", 4, "B", "C", 4, "A", "C", 9), "A", "C", [P("A", "B", "C"), N(8)], before=8)
add(c, "fr", "Nous avons un contrat de 36 mois à 90 euros par mois. Le lien fait 1 Gb/s. Combien de temps pour envoyer 25 Go ?", [N(200)], "transfer")
add(c, "en", "The router was rebooted 3 times last week. Its MTU is 1500 and it has 8 GB of RAM. What is the TCP MSS over IPv4?", [N(1460)], "mtu")
graph(c, "fr", "Le câble Paris-Lyon mesure 465 km et a coûté 2 millions d'euros. Les métriques OSPF sont Paris-Lyon 10, Lyon-Nice 10, Paris-Nice 30. Quel chemin OSPF choisit-il de Paris à Nice ?",
      L("Paris", "Lyon", 10, "Lyon", "Nice", 10, "Paris", "Nice", 30), "Paris", "Nice", [P("Paris", "Lyon", "Nice"), N(20)], before=20)
add(c, "en", "Three links of 10 ms, 20 ms and 5 ms, installed in 2021 by 4 technicians. What is the total one-way latency?", [N(35)], "latency")
add(c, "fr", "Notre VLAN 120 utilise 10.12.0.0/25 et la passerelle s'appelle gw-7. Quelle est l'adresse de broadcast ?", [W("10.12.0.127")], "subnet")
add(c, "en", "I have 12 servers, 3 racks and 2 links. The 2 links are redundant and each has 95% availability. What is the combined availability?", [N(99.75)], "probability")

# ---------------------------------------------------------------- missing data: say what is missing
c = "missing"
M = W("manque", "missing", "need", "precise", "précise", "pas indiqu", "pas donn", "not given", "did not give", "sans connaitre", "sans connaître", "without")
add(c, "fr", "Trois routeurs A, B et C. Le lien A-B coûte 10. Quel chemin prendra le trafic de A vers C ?", [M, W("C")], "graph", unsolved="link to C")
add(c, "en", "How long does it take to transfer a 10 GB file?", [M, W("rate", "speed", "throughput", "bandwidth")], "transfer", unsolved="rate")
add(c, "fr", "A-B coûte 10, B-C coûte 10, et il y a aussi un lien direct A-C. Quel chemin est le plus court de A à C ?", [M, W("A-C", "A – C", "A et C")], "graph", unsolved="cost of A-C")
add(c, "en", "What is the broadcast address of 192.168.1.50?", [M, W("mask", "prefix")], "subnet", unsolved="prefix")
add(c, "fr", "Quel est le produit débit-délai d'un lien de 1 Gb/s ?", [M, W("RTT", "délai", "latence", "aller-retour")], "latency", unsolved="RTT")
add(c, "en", "Links A-B cost 5, B-C cost 5. Which path is best?", [M, W("destination", "from", "between which", "source")], "graph", unsolved="source and destination")
add(c, "fr", "Combien de temps pour envoyer un fichier à 100 Mb/s ?", [M, W("taille", "volume")], "transfer", unsolved="size")
add(c, "en", "Two servers are redundant. What is their combined availability?", [M, W("availability of each", "each server", "each one")], "probability", unsolved="availability of each")
add(c, "fr", "Combien de fragments pour un paquet IPv4 de 4000 octets ?", [M, W("MTU")], "mtu", unsolved="MTU")
add(c, "en", "How many links does a full mesh network need?", [M, W("how many", "number of")], "count", unsolved="number of nodes")

# ---------------------------------------------------------------- several steps
c = "steps"
add(c, "fr", "Je découpe 10.0.0.0/16 en /24. Combien de sous-réseaux, et combien d'hôtes utilisables au total dans ces sous-réseaux ?", [N(256), N(65024)], "subnet")
add(c, "en", "A 3 GB backup goes over a 100 Mb/s link, then over a 50 Mb/s link, one after the other. What is the total transfer time?", [N(240), N(480), {"nums": [720, 12]}], "transfer")
graph(c, "fr", "A-B coûte 10 et a une latence de 5 ms, B-C coûte 10 et a une latence de 7 ms, A-C coûte 30 et a une latence de 3 ms. Quel chemin OSPF choisit-il de A à C, et quelle est sa latence totale ?",
      L("A", "B", 10, "B", "C", 10, "A", "C", 30), "A", "C", [P("A", "B", "C"), N(20), N(12)], before=20)
graph(c, "en", "Explain what Dijkstra's algorithm does, then find the shortest path from A to D with A-B 2, B-D 2, A-C 1, C-D 5.",
      L("A", "B", 2, "B", "D", 2, "A", "C", 1, "C", "D", 5), "A", "D", [P("A", "B", "D"), N(4)], before=4)
add(c, "fr", "C'est quoi le MSS ? Calcule-le en IPv4 pour un MTU de 1400.", [N(1360)], "mtu")
add(c, "en", "How many hosts fit in a /27, and which mask does it use?", [N(30), W("255.255.255.224")], "subnet")
add(c, "fr", "Un fichier de 6 Go passe sur un lien de 300 Mb/s. Combien de temps cela prend-il ? Et si le débit double ?", [N(160), N(80)], "transfer")
add(c, "en", "R1-R2 10, R2-R3 10, R1-R3 50. Which path from R1 to R3? What if the cost of R2-R3 becomes 60?",
    [P("R1", "R2", "R3"), N(20), P("R1", "R3"), N(50)], "graph")
graph(c, "fr", "Explique la différence entre IS-IS et OSPF. Ensuite, avec E1-E2 = 3, E2-E3 = 3 et E1-E3 = 7, quel chemin est choisi de E1 à E3 ?",
      L("E1", "E2", 3, "E2", "E3", 3, "E1", "E3", 7), "E1", "E3", [P("E1", "E2", "E3"), N(6)], before=6)
add(c, "en", "What is VXLAN, and what inner MTU is left if the underlay MTU is 9000 and VXLAN adds 50 bytes?", [N(8950)], "mtu")
add(c, "fr", "Deux liens en série disponibles à 99,5 % chacun : quelle disponibilité totale, et combien d'heures d'arrêt par an ?", [N(99.0025, .003), N(87.38, .1)], "probability")
add(c, "en", "I need 6 subnets of at least 25 hosts each from 192.168.50.0/24. Which prefix should I use and does it fit?", [W("/27"), YES], "subnet")

# ---------------------------------------------------------------- conversations: a datum changes (the last answer is graded)
c = "talk"
graph(c, "fr", ["A-B coûte 10, B-C coûte 10 et A-C coûte 50. Quel chemin de A vers C ?", "Et si le lien A-C ne coûte plus que 15 ?"],
      L("A", "B", 10, "B", "C", 10, "A", "C", 15), "A", "C", [P("A", "C"), N(15)], before=15)
graph(c, "en", ["R1-R2 5, R2-R3 5, R1-R3 20. Best path from R1 to R3?", "Now the link R2-R3 goes down. What changes?"],
      L("R1", "R2", 5, "R2", "R3", 5, "R1", "R3", 20), "R1", "R3", [P("R1", "R3"), N(20)], down=[("R2", "R3")], after=20)
add(c, "fr", ["Combien de temps pour transférer 10 Go à 1 Gb/s ?", "Et à 100 Mb/s ?"], [N(800)], "transfer")
add(c, "en", ["How long to send 5 GB at 200 Mbps?", "What if the file is 20 GB?"], [N(800)], "transfer")
add(c, "fr", ["Combien d'hôtes dans 10.0.0.0/26 ?", "Et avec un /27 ?"], [N(30)], "subnet")
add(c, "en", ["What is the TCP MSS over IPv4 with an MTU of 1500?", "And with an MTU of 9000?"], [N(8960)], "mtu")
graph(c, "fr", ["X-Y = 4, Y-Z = 4, X-Z = 10. Quel chemin de X à Z ?", "Ajoute un routeur W : X-W = 1 et W-Z = 2. Et maintenant ?"],
      L("X", "Y", 4, "Y", "Z", 4, "X", "Z", 10, "X", "W", 1, "W", "Z", 2), "X", "Z", [P("X", "W", "Z"), N(3)], before=3)
graph(c, "en", ["A-B 10, B-C 10, A-C 50. Path from A to C if B-C fails?", "B-C is repaired. And now?"],
      L("A", "B", 10, "B", "C", 10, "A", "C", 50), "A", "C", [P("A", "B", "C"), N(20)], before=20)
add(c, "fr", ["Trois liens de 5 ms, 10 ms et 15 ms en série. Quelle latence totale ?", "Le deuxième lien passe à 40 ms. Et maintenant ?"], [N(60)], "latency")
add(c, "en", ["Two redundant links have 99% availability each. Combined availability?", "And with three links?"], [N(99.9999, .00001)], "probability")
graph(c, "fr", ["Le lien R1-R2 coûte 10, R2-R3 coûte 10, R1-R3 coûte 50. Quel chemin de R1 à R3 ?", "Et de R3 à R1 ?"],
      L("R1", "R2", 10, "R2", "R3", 10, "R1", "R3", 50), "R3", "R1", [P("R3", "R2", "R1"), N(20)], before=20)
graph(c, "en", ["A-B 1, B-C 1, C-D 1, A-D 5. Shortest path from A to D?", "What if router C fails?"],
      L("A", "B", 1, "B", "C", 1, "C", "D", 1, "A", "D", 5), "A", "D", [P("A", "D"), N(5)], down=["C"], after=5)

if __name__ == "__main__":
    with open(os.path.join(HERE, "reasoning.jsonl"), "w", encoding="utf-8") as f:
        for x in OUT:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    cats = {}
    for x in OUT:
        cats[x["category"]] = cats.get(x["category"], 0) + 1
    print(len(OUT), "exercises", cats)
