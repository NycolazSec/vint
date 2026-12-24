"""Third set of held-out exercises, written after the solver was frozen (runs/calcul/solveur-avant-neuf3.sha256), in other wordings.

Only the first pass counts as a measure of generalisation: once a failure has been looked at, this set is a
regression set like the others. NEVER train on it. "none": a question that is no exercise; the solver must leave it.

    python eval/build_heldout3.py > eval/heldout3.jsonl
"""
import json

R = []


def ex(cat, q, *facts, lang="fr"):
    R.append({"id": f"m{len(R) + 1:03d}", "category": cat, "lang": lang, "turns": q if isinstance(q, list) else [q], "facts": list(facts)})


def n(v, tol=0.0005):
    return {"num": v, "tol": tol}


def a(*w):
    return {"any": list(w)}


ex("arith", "17 + 25", n(42))
ex("arith", "stp 6 fois 14", n(84))
ex("arith", "Combien fait 81 divisé par 9 ?", n(9))
ex("arith", "0,1 + 0,2", n(0.3))
ex("arith", "Ça fait combien 15 pour cent de 80 ?", n(12))
ex("arith", "(12 - 4) / 2 + 3²", n(13))
ex("arith", "Quel est le reste de la division de 47 par 6 ?", n(5))
ex("arith", "racine carrée de 225", n(15))
ex("arith", "Le quart de 64 plus la moitié de 10", n(21))
ex("arith", "-7 - 5", n(-12))
ex("arith", "2 puissance 12", n(4096))
ex("arith", "what's 144 divided by 12?", n(12), lang="en")
ex("arith", "7/8 - 1/4", a("5/8", "0,625"))
ex("arith", "Arrondis 3,14159 au centième", n(3.14))
ex("arith", "un million divisé par quatre", n(250000))
ex("arith", "1+1=?", n(2))
ex("arith", "calcule 3 x (4 + 5) - 6 / 2", n(24))
ex("arith", "Écris 0,75 sous forme de fraction", a("3/4"))
ex("arith", "20 % de réduction sur 60 €, ça fait combien ?", n(48))
ex("arith", "double 37", n(74))
ex("words", "Julie a 3 boîtes de 12 crayons. Elle en donne 8. Combien lui en reste-t-il ?", n(28))
ex("words", "Un train part à 14 h 20 et arrive à 17 h 05. Combien de temps dure le trajet ?", a("2 h 45"))
ex("words", "Une classe compte 28 élèves dont 16 filles. Combien y a-t-il de garçons ?", n(12))
ex("words", "Un jardinier plante 7 rangées de 15 salades. Combien de salades plante-t-il ?", n(105))
ex("words", "Je roule à 90 km/h pendant 2 h 30. Quelle distance ai-je parcourue ?", n(225))
ex("words", "Un article à 80 € est soldé à 25 %. Combien vais-je payer ?", n(60))
ex("words", "On partage 100 bonbons entre 7 enfants. Combien chacun en reçoit-il et combien en reste-t-il ?", n(14), n(2))
ex("words", "Un carré a un périmètre de 36 cm. Quelle est son aire ?", n(81))
ex("words", "Dans un triangle rectangle, les côtés de l'angle droit mesurent 6 cm et 8 cm. Combien mesure l'hypoténuse ?", n(10))
ex("words", "Deux nombres se suivent et leur somme vaut 47. Lesquels ?", n(23), n(24))
ex("words", "Un ouvrier gagne 12,50 € de l'heure. Combien gagne-t-il pour 35 heures ?", n(437.5))
ex("words", "Une bouteille de 1,5 L remplit combien de verres de 25 cL ?", n(6))
ex("words", "Sarah has twice as many books as Ben. Ben has 14 books. How many books do they have together?", n(42), lang="en")
ex("words", "Si 5 stylos coûtent 7,50 €, combien coûtent 8 stylos ?", n(12))
ex("words", "Un réservoir de 60 L est rempli aux trois quarts. Combien de litres contient-il ?", n(45))
ex("words", "La température était de -4 °C ce matin, elle a augmenté de 11 °C. Combien fait-il maintenant ?", n(7))
ex("words", "Un livre de 320 pages : j'en ai lu 40 %. Combien de pages me reste-t-il à lire ?", n(192))
ex("words", "Le prix d'un billet passe de 50 € à 58 €. Quel est le pourcentage d'augmentation ?", n(16))
ex("words", "Je place 1000 € à 5 % par an pendant 2 ans avec intérêts composés. Combien j'aurai ?", n(1102.5))
ex("words", "Il y a des poules et des lapins : 20 têtes et 56 pattes. Combien de lapins ?", n(8))
ex("words", "Trois ouvriers construisent un mur en 12 jours. Combien de jours pour 4 ouvriers ?", n(9))
ex("words", "Mes notes sont 12, 15 et 9. Quelle est ma moyenne ?", n(12))
ex("algebra", "3(x - 2) = 12", n(6))
ex("algebra", "Résous 2x² - 8 = 0", n(2), n(-2))
ex("algebra", "Résous le système x + y = 10 et x - y = 4", n(7), n(3))
ex("algebra", "Développe (x + 3)²", a("x² + 6x + 9"))
ex("algebra", "Factorise x² - 9", a("(x - 3)(x + 3)", "(x + 3)(x - 3)"))
ex("algebra", "dérivée de sin(x)", a("cos(x)"))
ex("algebra", "Primitive de 2x", a("x²"))
ex("algebra", "Calcule l'intégrale de x² entre 0 et 3", n(9))
ex("algebra", "log10(1000)", n(3))
ex("algebra", "cos(60°)", n(0.5))
ex("algebra", "PGCD(48, 36)", n(12))
ex("algebra", "Est-ce que 91 est un nombre premier ?", a("non", "7 × 13"))
ex("algebra", "Convertis 1011 binaire en décimal", n(11))
ex("algebra", "Convertis 255 en binaire", a("11111111", "1111 1111"))
ex("algebra", "Suite arithmétique de premier terme 5 et de raison 3 : quel est le 10e terme ?", n(32))
ex("algebra", "Médiane de 3, 9, 1, 7, 5", n(5))
ex("algebra", "On lance deux dés. Quelle est la probabilité d'obtenir un total de 7 ?", a("1/6"))
ex("algebra", "Combien de façons d'arranger 4 livres sur une étagère ?", n(24))
ex("algebra", "Combien de mots de passe de 4 chiffres existe-t-il ?", n(10000))
ex("algebra", "Déterminant de [[1, 2], [3, 4]]", n(-2))
ex("algebra", "Solve 4x + 7 = 31", n(6), lang="en")
ex("convert", "3,5 km en mètres", n(3500))
ex("convert", "Combien de secondes dans 2 heures ?", n(7200))
ex("convert", "Convertis 72 km/h en m/s", n(20))
ex("convert", "250 g en kg", n(0.25))
ex("convert", "Combien de minutes dans une semaine ?", n(10080))
ex("convert", "2 m² en cm²", n(20000))
ex("convert", "100 °F en °C", n(37.78, 0.01))
ex("convert", "Combien d'octets dans 4 Kio ?", n(4096))
ex("convert", "1 Gb/s ça fait combien de Mo/s ?", n(125))
ex("graph", "J'ai quatre routeurs. R1-R2 coûte 3, R2-R3 coûte 4, R3-R4 coûte 2 et R1-R4 coûte 12. Par où passe le trafic de R1 vers R4 ?", {"path": ["R1", "R2", "R3", "R4"]}, n(9))
ex("graph", "Topologie en anneau à 5 routeurs A, B, C, D, E, tous les liens au même coût de 10. Quel chemin de A vers C ?", {"path": ["A", "B", "C"]}, n(20))
ex("graph", "Nantes-Rennes 4, Rennes-Brest 7, Nantes-Brest 15. Quel est l'itinéraire le moins cher de Nantes à Brest ?", {"path": ["Nantes", "Rennes", "Brest"]}, n(11))
ex("graph", ["A-B 1, B-C 1, C-D 1, A-D 5. Chemin de A vers D ?", "Et si B tombe ?"], {"path": ["A", "D"]}, n(5))
ex("graph", ["Dessine un triangle de routeurs A, B et C, tous les coûts à 10.", "Mets le coût de A-C à 30.", "Quel est le chemin de A vers C ?"], {"path": ["A", "B", "C"]}, n(20))
ex("graph", "Routers X, Y and Z. X-Y costs 8, Y-Z costs 8, X-Z costs 20. Which way does traffic go from X to Z, and what if Y goes down?", {"path": ["X", "Y", "Z"]}, {"path": ["X", "Z"]}, n(16), n(20), lang="en")
ex("graph", "Le lien A-B coûte 10 et le lien B-C coûte 10. Le lien B-C tombe. A peut-il encore joindre C ?", a("non", "injoignable"))
ex("graph", "En RIP, A-B, B-C, C-D et A-D sont reliés. Combien de sauts de A à D ?", n(1))
ex("graph", "Entre deux chemins, l'un A-B-D avec des coûts 5 et 5, l'autre A-C-D avec 4 et 7, lequel OSPF choisit-il ?", {"path": ["A", "B", "D"]}, n(10))
ex("graph", "PC1 est relié à SW1, SW1 à R1, R1 à R2, R2 à SW2 et SW2 à PC2. Quels sont les points uniques de défaillance ?", a("SW1"), a("R1"), a("R2"), a("SW2"))
ex("draw", "Dessine un routeur relié à trois switchs.", {"shape": [4, 3]})
ex("draw", "Fais-moi le plan d'un petit bureau : box, switch, 4 PC et une imprimante réseau.", {"shape": [7, 6]})
ex("draw", "Montre-moi deux serveurs web derrière un load balancer.", {"shape": [3, 2]})
ex("draw", "Je voudrais un schéma avec un pare-feu entre Internet et mon LAN.", {"shape": [3, 2]})
ex("draw", "Peux-tu représenter une topologie en étoile de 6 switchs ?", {"shape": [6, 5]})
ex("draw", "Trace un réseau maillé de 5 routeurs.", {"shape": [5, 10]})
ex("draw", "Construis une architecture avec 2 spines et 4 leafs et un serveur sur chaque leaf.", {"shape": [10, 12]})
ex("draw", "Schématise un tunnel GRE entre les routeurs Paris et Lyon.", {"shape": [2, 1]})
ex("draw", "Draw a home network: a modem, a router, a switch, two laptops and a NAS.", {"shape": [6, 5]}, lang="en")
ex("draw", "Imagine une PME : le routeur est connecté à Internet et à un switch, le switch dessert dix postes.", {"shape": [13, 12]})
ex("net", "192.168.10.77/27 : adresse réseau et broadcast ?", a("192.168.10.64"), a("192.168.10.95"))
ex("net", "Quel masque pour au moins 60 machines ?", a("/26", "255.255.255.192"))
ex("net", "Combien d'hôtes utilisables dans un /22 ?", n(1022))
ex("net", "Découpe 10.0.0.0/24 en 4 sous-réseaux", a("10.0.0.64/26", "10.0.0.64"), a("10.0.0.192"))
ex("net", "Les adresses 10.1.1.20/28 et 10.1.1.35/28 sont-elles dans le même réseau ?", a("non"))
ex("net", "Temps de transfert d'un fichier de 700 Mo à 20 Mb/s ?", n(280))
ex("net", "Quel est le masque inverse de 255.255.255.224 ?", a("0.0.0.31"))
ex("net", "Résume 192.168.0.0/24 et 192.168.1.0/24 en une seule route", a("192.168.0.0/23"))
ex("net", "Combien de liens faut-il pour un maillage complet de 10 routeurs ?", n(45))
ex("net", "Coût OSPF d'un lien 100 Mb/s avec une référence de 1 Gb/s ?", n(10))
ex("net", "Écris 192.168.1.1 en binaire", a("11000000.10101000.00000001.00000001"))
ex("net", "Combien d'adresses IPv6 dans un /120 ?", n(256))
ex("net", "Un serveur disponible à 99,95 % : combien d'heures d'arrêt par an ?", n(4.38, 0.02))
ex("net", "How long to send 5 GB over 100 Mbps?", n(400), lang="en")
ex("net", "Bande passante nécessaire pour 30 appels VoIP à 87 kb/s ?", a("2,61 Mb", "2610", "2,61", "2 610"))
ex("logic", "Paul est plus grand que Marie. Marie est plus grande que Luc. Qui est le plus petit ?", a("Luc"))
ex("logic", "Tous les routeurs sont des équipements réseau. R1 est un routeur. R1 est-il un équipement réseau ?", a("oui"))
ex("logic", "S'il pleut, la route est mouillée. La route n'est pas mouillée. Pleut-il ?", a("non"))
ex("missing", "Combien de temps faut-il pour envoyer un fichier de 3 Go ?", a("manque"), a("débit"))
ex("missing", "Un train roule pendant 3 heures. Quelle distance parcourt-il ?", a("manque"), a("vitesse"))
ex("missing", "Quel est le meilleur chemin entre A et D si A-B vaut 5 et C-D vaut 6 ?", a("aucun", "injoignable", "pas de chemin"))
for q in ["Quel est le rôle du port 443 ?", "Est-ce que TCP est plus fiable qu'UDP ?", "Peux-tu m'expliquer la différence entre un /16 et un /24 ?", "Le serveur 2 ne répond plus depuis 3 heures", "J'ai 2 switchs, lequel je garde ?", "C'est quoi le RFC 1918 ?", "Quels sont les 3 risques principaux d'un serveur FTP ouvert ?", "Mon NAS est branché au switch mais il est introuvable", "Ma box redémarre 2 fois par jour", "Comment relier deux switchs en LACP ?", "À quoi sert un pare-feu entre Internet et le LAN ?", "IPv4 ou IPv6 ?",
          "Combien de temps faut-il pour apprendre Linux ?", "Quelles sont les 7 couches du modèle OSI ?", "Est-ce que le port 3306 est dangereux ?", "Donne-moi un exemple de commande nmap", "Qui a inventé TCP/IP en 1974 ?", "Pourquoi OSPF utilise-t-il des zones ?", "Faut-il préférer WPA2 ou WPA3 ?", "Quel est l'intérêt d'un VPN site à site ?", "How do I secure port 22?", "Que veut dire le code 503 ?", "Peut-on mettre 300 machines dans un seul VLAN ?", "Quelle version de Python utiliser en 2026 ?", "Comment tester un lien 10 Gb/s ?"]:
    ex("none", q, {"none": True})

if __name__ == "__main__":
    for r in R:
        print(json.dumps(r, ensure_ascii=False))
