"""Second set of held-out exercises, written after the solver was frozen (runs/calcul/solveur-avant-neuf2.sha256), in other wordings.

Only the first pass counts as a measure of generalisation: once a failure has been looked at, this set is a
regression set like the others. NEVER train on it. "none": a question that is no exercise; the solver must leave it.

    python eval/build_heldout2.py > eval/heldout2.jsonl
"""
import json

R = []


def ex(cat, q, *facts, lang="fr"):
    R.append({"id": f"k{len(R) + 1:03d}", "category": cat, "lang": lang, "turns": q if isinstance(q, list) else [q], "facts": list(facts)})


def n(v, tol=0.0005):
    return {"num": v, "tol": tol}


def a(*w):
    return {"any": list(w)}


ex("arith", "9 x 9", n(81)); ex("arith", "calcule moi 7,5 + 2,75", n(10.25)); ex("arith", "Combien vaut 3 au carré plus 4 au carré ?", n(25)); ex("arith", "1000 - 1 =", n(999)); ex("arith", "Peux-tu calculer 48 / 6 ?", n(8)); ex("arith", "12% de 350", n(42)); ex("arith", "(-3) x (-8)", n(24)); ex("arith", "2 + 3 x 4", n(14))
ex("arith", "add 15 and 27", n(42), lang="en"); ex("arith", "What is 25 squared?", n(625), lang="en"); ex("arith", "Quelle est la moitié de 78 ?", n(39)); ex("arith", "Le triple de 17", n(51)); ex("arith", "multiplie 13 par 7", n(91)); ex("arith", "1/2 + 1/3 + 1/6", n(1)); ex("arith", "5!", n(120)); ex("arith", "soustrais 45 de 100", n(55)); ex("arith", "Combien de fois 7 dans 91 ?", n(13)); ex("arith", "√144 + 5", n(17)); ex("arith", "2^-3", a("1/8", "0,125", "0.125")); ex("arith", "3,14 x 10²", n(314))
ex("words", "Le bus transporte 45 passagers. Au premier arrêt, 12 descendent et 7 montent. Combien sont-ils maintenant ?", n(40)); ex("words", "Un paquet de 6 yaourts coûte 2,40 €. Quel est le prix d'un yaourt ?", n(0.4)); ex("words", "Une recette pour 4 personnes demande 300 g de farine. Quelle quantité faut-il pour 6 personnes ?", n(450)); ex("words", "Je cours 5 km en 25 minutes. À quelle vitesse je cours ?", n(12))
ex("words", "Tom has 24 marbles. He loses 9 and then wins 5. How many marbles does he have?", n(20), lang="en"); ex("words", "Un film commence à 20 h 45 et dure 1 h 50. À quelle heure finit-il ?", a("22 h 35")); ex("words", "Une voiture consomme 6,5 L aux 100 km. Combien consomme-t-elle pour 400 km ?", n(26)); ex("words", "Le salaire de Paul est de 2000 €. Il est augmenté de 3 %. Quel est son nouveau salaire ?", n(2060))
ex("words", "Dans un parking de 350 places, 80 % sont occupées. Combien de places sont libres ?", n(70)); ex("words", "Trois amis se partagent une addition de 72 €. Combien paie chacun ?", n(24)); ex("words", "Un rectangle a une aire de 48 cm² et une largeur de 6 cm. Quelle est sa longueur ?", n(8)); ex("words", "Quel est le volume d'un cube de 5 cm d'arête ?", n(125)); ex("words", "Quelle est l'aire d'un disque de rayon 3 cm ?", n(28.27, 0.01)); ex("words", "J'achète 3 baguettes à 1,10 € et un gâteau à 12 €. Combien je paie ?", n(15.3))
ex("words", "Un robinet fuit de 2 litres par heure. Combien d'eau perd-il en une journée ?", n(48)); ex("words", "Anna a 12 ans. Son frère a 5 ans de plus qu'elle. Quel âge a son frère ?", n(17)); ex("words", "La somme de deux nombres est 50 et leur différence est 12. Quels sont ces nombres ?", n(31), n(19)); ex("words", "Un escalier a 15 marches de 17 cm. Quelle est sa hauteur ?", n(2.55)); ex("words", "Il faut 4 œufs pour un gâteau. Combien d'œufs pour 7 gâteaux ?", n(28)); ex("words", "A baker makes 144 rolls and packs them in bags of 6. How many bags?", n(24), lang="en")
ex("algebra", "5x - 3 = 2x + 9", n(4)); ex("algebra", "Résous l'inéquation 2x + 1 > 9", a("x > 4")); ex("algebra", "x² - 5x = 0", n(0), n(5)); ex("algebra", "Trouve x : x/4 = 7", n(28)); ex("algebra", "Résous x² + x + 1 = 0 dans R", a("aucune solution", "pas de solution")); ex("algebra", "ln(e^3)", n(3)); ex("algebra", "Quelle est la dérivée de x² + 3x ?", a("2x + 3")); ex("algebra", "u(n+1) = 2 u(n) avec u0 = 3. Calcule u5.", n(96)); ex("algebra", "Décompose 360 en facteurs premiers", a("2³ × 3² × 5")); ex("algebra", "PPCM de 12 et 18", n(36)); ex("algebra", "Combien font 3 modulo 2 ?", n(1)); ex("algebra", "Convertis 45 en hexadécimal", a("2D", "0x2D")); ex("algebra", "Écart-type de 2, 4, 4, 4, 5, 5, 7, 9", n(2)); ex("algebra", "Quelle est la probabilité d'obtenir un 6 avec un dé ?", a("1/6")); ex("algebra", "limite de (3x² + 1)/(x² - 2) en +∞", n(3))
ex("graph", "Site1 est connecté à Site2 (coût 20) et à Site3 (coût 5). Site3 est connecté à Site2 (coût 10). Chemin optimal de Site1 vers Site2 ?", {"path": ["Site1", "Site3", "Site2"]}, n(15)); ex("graph", "R1-R2:10, R2-R4:10, R1-R3:5, R3-R4:20. De R1 à R4 par où ?", {"path": ["R1", "R2", "R4"]}, n(20)); ex("graph", "Path cost from A to D: A-B 4, B-D 4, A-C 3, C-D 6?", {"path": ["A", "B", "D"]}, n(8), lang="en")
ex("graph", ["Crée un réseau avec trois routeurs A, B et C en triangle, tous les coûts à 10.", "Ajoute un routeur D relié à C avec un coût de 5.", "Quel chemin de A à D ?"], {"path": ["A", "C", "D"]}, n(15)); ex("graph", ["E-F 2, F-G 2, E-G 5. Chemin E vers G ?", "Le routeur F est en maintenance."], {"path": ["E", "G"]}, n(5)); ex("graph", "Si le lien Paris-Lyon est coupé, comment aller de Paris à Lyon ? Liens : Paris-Lyon 5, Paris-Dijon 4, Dijon-Lyon 4.", {"path": ["Paris", "Dijon", "Lyon"]}, n(8))
ex("graph", "Avec OSPF, A-B vaut 1, B-C vaut 1 et A-C vaut 2. Quel chemin de A à C ?", a("ECMP", "égalité"), n(2)); ex("graph", "En étoile : S relié à A, B, C et D. Si S tombe, que se passe-t-il ?", a("coupé", "isolé", "Isolé")); ex("graph", "A-B 3, B-C 4. Combien coûte le chemin de C à A ?", n(7)); ex("graph", "Le lien R1-R2 a un coût de 10 mais R1-R2 est en panne. R1-R3 5, R3-R2 6. Trajet de R1 à R2 ?", {"path": ["R1", "R3", "R2"]}, n(11))
ex("net", "Combien d'adresses dans un /25 ?", n(128)); ex("net", "172.16.5.130/26 broadcast ?", a("172.16.5.191")); ex("net", "Masque pour 500 hôtes ?", a("/23", "255.255.254.0")); ex("net", "quelle est la passerelle possible (première adresse) de 10.20.30.0/24", a("10.20.30.1")); ex("net", "Est-ce que 192.168.1.130 appartient à 192.168.1.0/25 ?", a("non")); ex("net", "Combien de temps pour sauvegarder 1 To sur un lien 1 Gb/s ?", n(8000)); ex("net", "Envoyer 200 Mo en 16 secondes demande quel débit ?", n(100)); ex("net", "Combien de Go par jour pour un flux de 2 Mb/s ?", n(21.6))
ex("net", "Trois commutateurs en série avec 99,9 % de disponibilité chacun, disponibilité totale ?", n(99.7, 0.01)); ex("net", "Convertis 1 Gio en Mio", n(1024)); ex("net", "Latence Paris-New York sur 6000 km de fibre ?", n(30)); ex("net", "Produit bande passante délai pour 100 Mb/s et 50 ms de RTT ?", a("625 ko", "0,625 Mo", "5 Mb")); ex("net", "Nombre de sessions iBGP full mesh avec 8 routeurs ?", n(28)); ex("net", "Un paquet de 3000 octets sur un MTU de 1500 : combien de fragments ?", n(3)); ex("net", "How many /30 in a /24?", n(64), lang="en"); ex("net", "10 Mo à 10 Mb/s ?", n(8))
ex("missing", "Combien y a-t-il d'hôtes dans 10.0.0.0 ?", a("manque"), a("masque", "préfixe")); ex("missing", "Quelle est l'aire d'un rectangle de 5 cm de long ?", a("manque"), a("largeur")); ex("missing", "A-B 10, B-C 10. Quel est le plus court chemin ?", a("manque"), a("départ")); ex("missing", "Je télécharge à 50 Mb/s, combien de temps ?", a("manque"), a("taille"))
for q in ["Peux-tu me donner 5 conseils pour sécuriser mon réseau ?", "Quelle est la portée d'un Wi-Fi 5 GHz ?", "Le 192.168.1.1 c'est quoi ?", "J'ai une erreur 404 sur 3 pages, comment faire ?", "Pourquoi 8.8.8.8 est connu ?", "Quelle est la différence entre le Cat 5e et le Cat 6 ?", "Quel port pour RDP ?", "Mon débit est tombé à 10 Mb/s au lieu de 100, une idée ?", "Cite 4 protocoles de routage", "C'est quoi un /24 ?", "À quoi sert un VLAN 1 ?", "Que penses-tu de Debian 12 ?", "Comment passer de 1 Gb/s à 10 Gb/s ?",
          "Quelle est la date de sortie de TLS 1.3 ?", "Faut-il désactiver SMBv1 ?", "Combien coûte un switch 48 ports ?", "Est-ce que 2 pare-feu valent mieux qu'un ?", "Mon script renvoie le code 137", "Que signifie un TTL de 64 ?", "Explique-moi le Spanning Tree en 10 lignes", "Quel est le numéro de protocole d'OSPF ?", "Combien d'AS existe-t-il dans le monde ?", "Est-ce que 100 ms de latence c'est beaucoup ?", "Quel RAID choisir avec 4 disques ?", "SHA-256 ou SHA-512 ?", "Comment calculer un masque de sous-réseau ?", "C'est quoi l'algorithme de Dijkstra ?", "Comment fonctionne une équation différentielle ?"]:
    ex("none", q, {"none": True})
for q in ["Can you list 3 VPN protocols?", "Is 10.0.0.1 a private address?", "What is the max length of a Cat6 cable?", "How many ports are there in TCP?", "Should I use a /24 at home?", "Why does port 25 get blocked?", "What changed between HTTP/1.1 and HTTP/2?", "Which RFC defines IPv6?", "Do I need 2 DNS servers?"]:
    ex("none", q, {"none": True}, lang="en")

for r in R:
    print(json.dumps(r, ensure_ascii=False))
