"""Held-out exercises, written after the solver was frozen (runs/calcul/solveur-avant-neuf.sha256), in other wordings.

Only the first pass counts as a measure of generalisation: once a failure has been looked at, this set is a
regression set like the others. NEVER train on it. "none": a question that is no exercise; the solver must leave it.

    python eval/build_heldout.py > eval/heldout.jsonl
"""
import json

R = []


def ex(cat, q, *facts, lang="fr"):
    R.append({"id": f"h{len(R) + 1:03d}", "category": cat, "lang": lang, "turns": q if isinstance(q, list) else [q], "facts": list(facts)})


def n(v, tol=0.0005):
    return {"num": v, "tol": tol}


def a(*w):
    return {"any": list(w)}


# --- arithmetic, as people type it
ex("arith", "1+1", n(2)); ex("arith", "1 + 1", n(2)); ex("arith", "combien font 1 et 1", n(2)); ex("arith", "un plus un ?", n(2)); ex("arith", "Dis-moi combien ça fait, 1 + 1", n(2))
ex("arith", "what's 1 plus 1", n(2), lang="en"); ex("arith", "1 + 1 = ?", n(2)); ex("arith", "c'est quoi le résultat de 45 fois 12 ?", n(540)); ex("arith", "tu peux me faire 1250 - 387 stp", n(863))
ex("arith", "Trois cent douze plus quarante-neuf", n(361)); ex("arith", "calc 15*(3+4)-20/5", n(101)); ex("arith", "2 puissance 10 ça donne quoi", n(1024)); ex("arith", "racine carrée de 1764 svp", n(42))
ex("arith", "how much is 17% of 2500?", n(425), lang="en"); ex("arith", "15 % de 80 €", n(12)); ex("arith", "3/4 + 1/6", a("11/12", "0,9167", "0.9167")); ex("arith", "0.1 + 0.2", n(0.3)); ex("arith", "-7 - (-12)", n(5)); ex("arith", "100 divisé par 8", n(12.5))
ex("arith", "Le reste de la division de 100 par 7", n(2)); ex("arith", "what is 144 divided by 12", n(12), lang="en"); ex("arith", "(2+3)²", n(25)); ex("arith", "8 au cube", n(512)); ex("arith", "12 000 x 3", n(36000)); ex("arith", "5 / 0", a("zéro", "zero"))
# --- school problems
ex("words", "J'avais 50 euros, j'ai dépensé 18,50 euros à la boulangerie. Il me reste combien ?", n(31.5)); ex("words", "Une boîte contient 24 crayons. L'école commande 15 boîtes. Ça fait combien de crayons ?", n(360))
ex("words", "On partage équitablement 96 bonbons entre 8 enfants. Quelle est la part de chacun ?", n(12)); ex("words", "Marie est née en 1987. Quel âge aura-t-elle en 2030 ?", n(43)); ex("words", "Un livre de 280 pages : j'en ai lu 165. Combien de pages me reste-t-il à lire ?", n(115))
ex("words", "Un train part à 14 h 20 et arrive à 17 h 05. Combien de temps dure le trajet ?", a("2 h 45", "165 min")); ex("words", "Un cycliste parcourt 45 km en 2 h 30. Quelle est sa vitesse moyenne ?", n(18)); ex("words", "Si 3 kg de pommes coûtent 7,50 €, combien coûtent 5 kg ?", n(12.5))
ex("words", "A shirt costs $40 and is 25% off. What do I pay?", n(30), lang="en"); ex("words", "Le loyer passe de 600 € à 630 €. De quel pourcentage a-t-il augmenté ?", n(5)); ex("words", "Une piscine de 50 m³ se remplit à 2,5 m³ par heure. En combien d'heures est-elle pleine ?", n(20))
ex("words", "Quel est le périmètre d'un terrain rectangulaire de 60 m sur 25 m ?", n(170)); ex("words", "Un triangle rectangle a des côtés de 9 cm et 12 cm. Quelle est la longueur de l'hypoténuse ?", n(15)); ex("words", "Moyenne de 12, 15, 9 et 14 ?", n(12.5))
ex("words", "Il y a 28 élèves dans une classe, 3/7 portent des lunettes. Combien d'élèves portent des lunettes ?", n(12)); ex("words", "Un prix HT de 250 € avec une TVA à 20 %, ça fait combien TTC ?", n(300)); ex("words", "A car uses 6 litres per 100 km. How many litres for 350 km?", n(21), lang="en")
ex("words", "Paul a 3 fois plus de billes que Léa. Léa a 14 billes. Combien Paul en a-t-il ?", n(42)); ex("words", "Une corde de 18 m est coupée en morceaux de 1,5 m. Combien de morceaux obtient-on ?", n(12)); ex("words", "Le prix d'un article a baissé de 30 % et vaut maintenant 84 €. Quel était son prix initial ?", n(120))
# --- secondary school and beyond
ex("algebra", "Résous 4x + 7 = 31", n(6)); ex("algebra", "Solve for x: 3(x - 2) = 2x + 5", n(11), lang="en"); ex("algebra", "Quelles sont les racines de x² - 7x + 12 ?", n(3), n(4)); ex("algebra", "x² = 81, x = ?", n(9), n(-9)); ex("algebra", "Développe (x + 5)(x - 3)", a("x² + 2x − 15", "x² + 2x - 15"))
ex("algebra", "Dérive f(x) = 5x³ - 2x + 8", a("15x² − 2", "15x² - 2")); ex("algebra", "Calcule l'intégrale de 3x² entre 0 et 2", n(8)); ex("algebra", "x + y = 10 et x - y = 4, trouve x et y", n(7), n(3)); ex("algebra", "Factorise x² - 49", a("(x − 7)(x + 7)", "(x + 7)(x − 7)", "(x - 7)(x + 7)", "(x + 7)(x - 7)"))
ex("algebra", "Une suite arithmétique a pour premier terme u0 = 3 et pour raison 5. Combien vaut u12 ?", n(63)); ex("algebra", "Quel est le PGCD de 84 et 126 ?", n(42)); ex("algebra", "Est-ce que 221 est premier ?", a("non")); ex("algebra", "log base 2 de 4096", n(12)); ex("algebra", "Convertis 0xFF en décimal", n(255))
ex("algebra", "10110 en base 10 ?", n(22)); ex("algebra", "Écris 200 en binaire", a("11001000", "1100 1000")); ex("algebra", "Si f(x) = 2x² - 3, combien vaut f(4) ?", n(29)); ex("algebra", "limite de 1/x quand x tend vers l'infini", n(0)); ex("algebra", "Combien de mains de 5 cartes dans un jeu de 32 ?", n(201376)); ex("algebra", "cos(60°)", a("0,5", "1/2", "0.5"))
# --- networks: paths and failures
ex("graph", "J'ai 4 routeurs : Nantes, Rennes, Brest et Quimper. Nantes-Rennes 8, Rennes-Brest 12, Nantes-Quimper 15, Quimper-Brest 4. Par où passe un paquet de Nantes à Brest ?", {"path": ["Nantes", "Quimper", "Brest"]}, n(19))
ex("graph", "In OSPF, core1-core2 has cost 5, core2-core3 cost 5, core1-core3 cost 12. Which route from core1 to core3?", {"path": ["core1", "core2", "core3"]}, n(10), lang="en")
ex("graph", "Le routeur P est relié à Q (coût 3) et à R (coût 9). Q est relié à R avec un coût de 4. Quel est le meilleur chemin de P à R ?", {"path": ["P", "Q", "R"]}, n(7))
ex("graph", "Topologie : R1—R2 (10), R2—R3 (10), R3—R4 (10), R4—R1 (10). Le trafic de R1 vers R3 passe où ?", n(20), {"path": ["R1", "R2", "R3"]}, {"path": ["R1", "R4", "R3"]})
ex("graph", "Liens : S1-S2 coût 7, S2-S3 coût 2, S1-S3 coût 20. Si S2 tombe en panne, quel est le chemin de S1 à S3 et son coût ?", {"path": ["S1", "S3"]}, n(20))
ex("graph", "Three routers X, Y, Z. X-Y is 10, Y-Z is 10, X-Z is 15. Which path does X use to reach Z, and why?", {"path": ["X", "Z"]}, n(15), lang="en")
ex("graph", "On a A-B=1, B-C=1, C-D=1, D-E=1. Le lien C-D casse. E est-il encore joignable depuis A ?", a("non")); ex("graph", "Avec RIP, les liens sont A-B, B-C, C-D et A-D. Quel chemin de A à D ?", {"path": ["A", "D"]}, n(1))
ex("graph", ["Lyon-Paris coûte 4, Paris-Lille coûte 3, Lyon-Lille coûte 9. Meilleur chemin de Lyon à Lille ?", "Et si Paris-Lille passe à 8 ?"], {"path": ["Lyon", "Lille"]}, n(9)); ex("graph", ["A-B 5, B-C 5, A-C 11. Chemin de A à C ?", "Coupe A-B.", "Remets A-B."], {"path": ["A", "B", "C"]}, n(10))
ex("graph", "Quels sont les points uniques de défaillance dans ce réseau : A-B, B-C, C-D ?", a("B"), a("C")); ex("graph", "Deux chemins de même coût existent entre R1 et R4 : R1-R2 10, R2-R4 10, R1-R3 10, R3-R4 10. Que fait OSPF ?", a("ECMP", "répartir", "égalité"), n(20))
# --- network numbers
ex("net", "192.168.10.77/27, c'est quoi son adresse de réseau ?", a("192.168.10.64")); ex("net", "Il me faut un sous-réseau pour 60 machines, je prends quoi comme masque ?", a("/26", "255.255.255.192")); ex("net", "nombre d'hôtes d'un /22 ?", n(1022)); ex("net", "10.1.1.10 et 10.1.1.200 en /25, ils sont dans le même réseau ?", a("non"))
ex("net", "Convertis 255.255.240.0 en notation CIDR", a("/20")); ex("net", "Temps de téléchargement d'un jeu de 90 Go avec une fibre à 500 Mb/s ?", a("24 min", "1440 s", "1 440 s")); ex("net", "How long would a 700 MB ISO take on a 56 Mbps line?", n(100), lang="en"); ex("net", "100 Mb/s, ça fait combien en Mo/s ?", n(12.5))
ex("net", "Quelle taille fait une vidéo de 2 heures à 8 Mb/s ?", n(7.2)); ex("net", "Combien de liaisons pour relier 10 routeurs en full mesh ?", n(45)); ex("net", "Un ping de 24 ms aller-retour, ça fait combien à l'aller ?", n(12)); ex("net", "MSS avec un MTU de 1492 ?", n(1452)); ex("net", "3 serveurs redondants à 90 % de disponibilité chacun, quelle disponibilité globale ?", n(99.9))
ex("net", "99,99 % de disponibilité, c'est combien de minutes d'arrêt par an ?", n(52.56)); ex("net", "Débit nécessaire pour envoyer 45 Go en 1 heure ?", n(100)); ex("net", "20 téléphones IP à 87,2 kb/s chacun : quel débit total ?", n(1.744)); ex("net", "un signal passe de 100 mW à 1 mW, quelle perte en dB ?", n(20)); ex("net", "0 dBm en mW ?", n(1))
# --- missing data
ex("missing", "Combien de temps pour télécharger un fichier de 4 Go ?", a("manque", "missing"), a("débit")); ex("missing", "Une voiture roule à 90 km/h. Quelle distance parcourt-elle ?", a("manque"), a("durée", "temps")); ex("missing", "Quel est le prix TTC d'un article à 100 € HT ?", a("manque"), a("TVA")); ex("missing", "R1-R2 coûte 10, R2-R3 coûte 5. Quel chemin de R1 à R9 ?", a("manque", "R9"))
# --- no exercise at all: the solver must leave these to the rest of Vint
for q in ["Quelles sont les 7 couches du modèle OSI ?", "Explique OSPF en 3 phrases.", "Le port 443 est ouvert sur mon serveur, est-ce grave ?", "Quelle est la différence entre TCP et UDP ?", "Pourquoi l'adresse 127.0.0.1 est-elle spéciale ?", "Combien de couches a le modèle TCP/IP ?", "C'est quoi le port 8080 ?", "Que veut dire l'erreur 502 ?",
          "J'ai 3 routeurs Cisco, lequel dois-je mettre à jour en premier ?", "Comment sécuriser SSH sur Debian 12 ?", "Quelle est la taille maximale d'un paquet IPv4 ?", "TLS 1.2 ou TLS 1.3 : que choisir ?", "Qu'est-ce que la RFC 1918 ?", "Mon ping passe de 20 ms à 300 ms le soir, pourquoi ?", "Quels ports utilise FTP ?", "802.1X et RADIUS, comment ça marche ?",
          "Le bug de l'an 2000, c'était quoi ?", "Qui a inventé Ethernet ?", "Combien de temps faut-il pour apprendre le réseau ?", "Bonjour", "Merci beaucoup !", "Quelle version d'OpenSSH corrige CVE-2024-6387 ?", "Combien d'adresses IPv4 existe-t-il ?", "Est-ce que le Wi-Fi 6 est plus rapide que le Wi-Fi 5 ?", "Quel est le TTL par défaut sous Linux ?", "Comment ouvrir les ports 80 et 443 avec ufw ?",
          "Mon serveur 192.168.1.10 ne répond plus depuis 2 jours, que faire ?", "Combien de bits dans une adresse IPv6 ?", "Quel est le meilleur protocole de routage ?", "Mon switch a 24 ports dont 2 en panne, faut-il le changer ?", "Comment fonctionne le chemin AS-PATH dans BGP ?", "SSH-2 est-il plus sûr que SSH-1 ?", "Le service MySQL écoute sur 3306, dois-je le fermer ?"]:
    ex("none", q, {"none": True})
for q in ["What are the 3 steps of the TCP handshake?", "Is port 23 dangerous?", "How many layers does the OSI model have?", "Which is better: IPv4 or IPv6?", "What does HTTP 404 mean?", "Why is my link flapping every 5 minutes?", "How do I block 10.0.0.5 with iptables?", "What is the default cost of a 100 Mbps link in OSPF?", "Does TLS 1.3 support 0-RTT?", "How long does a DNS record stay in cache?"]:
    ex("none", q, {"none": True}, lang="en")

for r in R:
    print(json.dumps(r, ensure_ascii=False))
