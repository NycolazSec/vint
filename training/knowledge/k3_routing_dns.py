"""Routing (static, OSPF, BGP, RPKI) and DNS (French training data)."""

K = [
{"q": ["Comment un routeur choisit la route ?", "C'est quoi le longest prefix match ?", "comment marche une table de routage", "Explique la table de routage."],
 "think": "Choix de route : d'abord le préfixe le plus long, puis la distance administrative entre protocoles, puis la métrique au sein d'un même protocole. J'illustre avec ip route et la route par défaut.",
 "a": "Pour chaque paquet, le routeur cherche dans sa table la route dont le préfixe contient l'adresse de destination, et garde la plus spécifique : c'est le longest prefix match. Avec des routes vers 10.0.0.0/8, 10.1.0.0/16 et 0.0.0.0/0 (la route par défaut), un paquet vers 10.1.2.3 prend le /16 ; un paquet vers 8.8.8.8 prend la route par défaut.\n"
      "Si plusieurs sources proposent exactement le même préfixe, le routeur départage :\n"
      "1. Par la distance administrative, c'est-à-dire la confiance dans la source. Chez Cisco : directement connecté 0, statique 1, eBGP 20, OSPF 110, RIP 120, iBGP 200.\n"
      "2. Puis par la métrique, à l'intérieur d'un même protocole : le coût OSPF, le nombre de sauts RIP, les attributs BGP.\n"
      "À égalité de métrique, l'ECMP répartit le trafic sur plusieurs chemins, par flux et par hachage, pour ne pas désordonner une même connexion TCP.\n"
      "Sous Linux : `ip route` affiche la table, et `ip route get 8.8.8.8` montre la route choisie pour une destination précise, avec l'interface et la passerelle. C'est l'outil de diagnostic le plus utile."},

{"q": ["Comment fonctionne OSPF ?", "OSPF c koi", "Explique les aires OSPF.", "Différence entre OSPF et RIP ?"],
 "think": "OSPF : protocole à état de liens, chaque routeur a la carte complète (LSDB) et calcule les plus courts chemins avec Dijkstra. Aires, aire 0 dorsale, DR/BDR, coût fondé sur la bande passante. RIP : vecteur de distance, limite de 15 sauts, convergence lente.",
 "a": "OSPF (RFC 2328 pour IPv4, RFC 5340 pour IPv6) est un protocole de routage interne à état de liens :\n"
      "1. Chaque routeur découvre ses voisins avec des paquets Hello (protocole IP 89, multicast 224.0.0.5).\n"
      "2. Il diffuse l'état de ses liens (LSA) à toute l'aire.\n"
      "3. Tous construisent la même base de données, la carte complète de l'aire (LSDB).\n"
      "4. Chacun calcule l'arbre des plus courts chemins avec l'algorithme de Dijkstra, en partant de lui-même.\n"
      "Le coût d'un lien est par défaut la bande passante de référence divisée par le débit du lien. À cause de la référence historique de 100 Mbit/s, il faut la relever sur les réseaux rapides, sinon 1 et 10 Gbit/s ont le même coût. Les grands réseaux sont découpés en aires, toutes reliées à l'aire 0 (la dorsale), pour limiter la taille des bases et les recalculs. Sur un segment partagé, un routeur désigné (DR, avec un BDR de secours) centralise les échanges.\n"
      "RIP, à l'inverse, est un protocole à vecteur de distance : chaque routeur ne connaît que ce que lui disent ses voisins. Sa métrique est le nombre de sauts (16 = infini), il converge lentement et peut boucler. On le rencontre encore sur de petits réseaux.\n"
      "Sécurité : activez l'authentification OSPF (clés HMAC-SHA, RFC 5709) et rendez passives les interfaces côté utilisateurs, pour qu'un intrus ne puisse pas injecter de routes."},

{"q": ["Comment fonctionne BGP ?", "C'est quoi BGP ?", "Explique eBGP et iBGP.", "bgp c koi un AS"],
 "think": "BGP : le protocole entre systèmes autonomes (AS), à vecteur de chemins, sur TCP 179. Les politiques avant la métrique. L'AS_PATH empêche les boucles. eBGP/iBGP, critères de sélection (LOCAL_PREF, AS_PATH, MED…), et le fait que BGP repose sur la confiance.",
 "a": "BGP-4 (RFC 4271) est le protocole qui relie les quelque 75 000 réseaux autonomes d'Internet (AS, identifiés par un numéro, par exemple AS3215 ou AS13335). C'est un protocole à vecteur de chemins : chaque annonce de préfixe transporte la liste des AS traversés (AS_PATH). Un routeur qui voit son propre AS dans le chemin rejette l'annonce, ce qui empêche les boucles.\n"
      "- Les sessions BGP sont des connexions TCP sur le port 179 entre voisins configurés à la main : il n'y a pas de découverte automatique.\n"
      "- eBGP relie deux AS différents ; iBGP distribue les routes apprises à l'intérieur d'un même AS.\n"
      "- BGP choisit selon la politique avant la performance. Parmi les critères, dans l'ordre : LOCAL_PREF le plus élevé (préférer un transitaire à un autre), AS_PATH le plus court, origine, MED le plus bas (une suggestion du voisin), eBGP plutôt qu'iBGP, distance IGP vers le prochain saut, puis des critères de départage.\n"
      "- Les communautés (étiquettes) servent à transmettre des consignes : ne pas réannoncer, prépendre, blackhole.\n"
      "BGP fonctionne sur la confiance : un AS peut annoncer des préfixes qui ne sont pas à lui (détournement) ou réannoncer par erreur des routes qu'il ne devrait pas propager (fuite de route). C'est pourquoi on filtre les annonces des clients et on déploie la RPKI. Pour protéger la session elle-même : TCP-AO ou MD5, et GTSM (TTL à 255)."},

{"q": ["C'est quoi un détournement BGP ?", "C'est quoi la RPKI ?", "Comment protéger ses préfixes BGP ?", "bgp hijack rpki roa"],
 "think": "Détournement BGP : annonce illégitime d'un préfixe, ou d'un préfixe plus spécifique qui gagne au longest prefix match. RPKI : des ROA signés disent quel AS peut annoncer quel préfixe, avec une longueur max ; validation d'origine : valide, invalide, inconnue. Limite : elle ne valide pas le chemin.",
 "a": "Un détournement BGP (hijack) survient quand un AS annonce un préfixe qui ne lui appartient pas. Le pire cas est l'annonce d'un préfixe plus spécifique, par exemple deux /24 à la place d'un /23 légitime : grâce au longest prefix match, il attire tout le trafic, partout. Exemples célèbres : Pakistan Telecom et YouTube en 2008, le détournement des serveurs DNS d'Amazon Route 53 en 2018 pour voler des cryptomonnaies.\n"
      "La RPKI (RFC 6480) attache des certificats aux ressources d'adresses distribuées par les registres (RIPE, ARIN…). Le titulaire d'un préfixe publie un ROA signé, par exemple « 192.0.2.0/23, longueur max /24, origine AS64500 ». Les routeurs, alimentés par un validateur (Routinator, rpki-client), classent chaque annonce (RFC 6811) :\n"
      "- valide : l'origine et la longueur correspondent à un ROA ;\n"
      "- invalide : un ROA existe mais ne correspond pas, et l'annonce est rejetée (ROV) ;\n"
      "- inconnue : aucun ROA ne couvre le préfixe.\n"
      "Pour protéger vos préfixes : créez des ROA avec une longueur maximale serrée, surveillez vos annonces (alertes de type BGPalerts), et choisissez des opérateurs qui appliquent la validation. Limite : la RPKI valide l'origine, pas le chemin entier. Un attaquant qui met l'AS légitime en fin de chemin passe encore ; ASPA et BGPsec visent ce cas."},

{"q": ["Comment fonctionne la résolution DNS ?", "Que se passe-t-il quand je tape une adresse dans le navigateur ?", "dns recursif iteratif", "Explique le DNS de A à Z."],
 "think": "Résolution DNS : le stub demande au résolveur récursif, qui interroge itérativement la racine, le TLD puis le serveur faisant autorité, en suivant les délégations NS. Cache et TTL, UDP/TCP 53, puis les types d'enregistrements principaux.",
 "a": "Quand vous visitez www.example.com :\n"
      "1. Le résolveur minimal de votre système (stub) interroge le résolveur récursif configuré : celui de la box, de l'opérateur, ou un public comme 1.1.1.1 ou 9.9.9.9.\n"
      "2. Si la réponse n'est pas en cache, le récursif fait le travail de manière itérative :\n"
      "   - il demande à un serveur racine (13 noms, de a à m.root-servers.net, en anycast), qui répond par une délégation : « voici les serveurs de .com » ;\n"
      "   - il demande à un serveur de .com, qui renvoie les serveurs de noms d'example.com ;\n"
      "   - il demande au serveur faisant autorité d'example.com, qui donne la réponse finale, l'enregistrement A ou AAAA.\n"
      "3. Chaque réponse est mise en cache pendant son TTL, ce qui évite de refaire tout le chemin.\n"
      "Le DNS utilise UDP 53, et TCP 53 pour les réponses trop grosses (troncature) et les transferts de zone. Types principaux : A (IPv4), AAAA (IPv6), CNAME (alias), MX (serveurs de messagerie), NS (délégation), TXT (SPF, vérifications), SOA (paramètres de la zone), PTR (résolution inverse), SRV, CAA (quelles autorités peuvent émettre des certificats) et HTTPS/SVCB.\n"
      "Pour suivre tout le chemin : `dig +trace www.example.com`."},

{"q": ["Pourquoi un résolveur DNS ouvert est dangereux ?", "C'est quoi l'amplification DNS ?", "dns open resolver risque", "Comment sécuriser mon serveur DNS ?"],
 "think": "Résolveur ouvert : il répond à tout Internet, ce qui permet l'amplification (petite requête, source usurpée, grosse réponse vers la victime), l'empoisonnement de cache et l'abus. Je sépare autoritaire et récursif, et je donne les réglages.",
 "a": "Un résolveur récursif ouvert répond aux requêtes de n'importe qui sur Internet. Problèmes :\n"
      "- Amplification : l'attaquant envoie une petite requête UDP (une soixantaine d'octets, par exemple de type ANY ou portant sur une zone signée DNSSEC) en usurpant l'adresse de sa victime. Le résolveur renvoie une réponse 30 à 50 fois plus grosse vers la victime. Des milliers de résolveurs ouverts suffisent à produire des centaines de Gbit/s.\n"
      "- Empoisonnement de cache : plus le résolveur est exposé, plus il est facile de le bombarder de fausses réponses.\n"
      "- Les ressources de la machine servent à des inconnus.\n"
      "Bonnes pratiques :\n"
      "- Séparez les rôles : un serveur faisant autorité, joignable depuis Internet, avec la récursion désactivée ; un résolveur récursif réservé à vos réseaux. Dans BIND : `recursion no;` sur le serveur faisant autorité, `allow-recursion { 10.0.0.0/8; };` sur le résolveur. Dans Unbound : `access-control: 10.0.0.0/8 allow`, le reste refusé par défaut.\n"
      "- Activez la limitation du débit des réponses (RRL) sur le serveur faisant autorité.\n"
      "- Filtrez les sources usurpées en bordure de réseau (BCP 38).\n"
      "Pour tester depuis l'extérieur : `dig @votre-ip example.com`. Si la réponse arrive avec le drapeau `ra` et une réponse, le résolveur est ouvert."},

{"q": ["C'est quoi l'empoisonnement de cache DNS ?", "Explique l'attaque Kaminsky.", "dns cache poisoning", "Comment DNSSEC protège ?"],
 "think": "Empoisonnement de cache : injecter une fausse réponse avant la vraie, en devinant l'ID de transaction (16 bits). Kaminsky en 2008 : on demande des sous-domaines aléatoires et on injecte une fausse délégation. Parades : port source aléatoire, 0x20, DNSSEC.",
 "a": "Un résolveur accepte la première réponse qui correspond à sa question : même nom, même ID de transaction (16 bits), même port. L'empoisonnement consiste à envoyer de fausses réponses en rafale, en devinant ces valeurs, avant que la vraie n'arrive. Le résolveur garde alors en cache une fausse adresse pendant tout le TTL, et tous ses clients sont redirigés.\n"
      "L'attaque de Kaminsky (2008) l'a rendue redoutable. L'attaquant demande des noms aléatoires (a1.banque.fr, a2.banque.fr…) qui ne sont jamais en cache, ce qui permet des essais illimités. Les fausses réponses contiennent une fausse délégation (« le serveur de banque.fr, c'est moi ») qui empoisonne la zone entière.\n"
      "Parades :\n"
      "- Port source aléatoire, qui ajoute environ 16 bits d'entropie aux 16 bits de l'ID : c'est le correctif de 2008.\n"
      "- Casse aléatoire du nom (0x20) : wWw.BanQue.fR doit revenir à l'identique.\n"
      "- DNSSEC : la zone signe ses enregistrements (RRSIG) avec des clés publiées (DNSKEY), elles-mêmes certifiées par la zone parente (DS), jusqu'à la racine. Un résolveur validant rejette toute réponse non signée correctement. C'est la seule vraie solution cryptographique.\n"
      "Attaques plus récentes : SAD DNS (2020), qui retrouvait le port source grâce à un canal auxiliaire ICMP. DNSSEC reste donc utile ; DoT et DoH, eux, protègent le trajet entre le client et le résolveur, pas les réponses des serveurs faisant autorité."},

{"q": ["Quelle différence entre DoH et DoT ?", "C'est quoi DNS over HTTPS ?", "dns chiffré doh dot doq", "Faut-il utiliser DoH ?"],
 "think": "DoT (RFC 7858) : DNS dans TLS sur le port 853, facile à identifier et à bloquer. DoH (RFC 8484) : DNS dans HTTPS sur 443, mêlé au trafic web. DoQ (RFC 9250) : DNS sur QUIC. Ce qu'ils protègent (le trajet vers le résolveur) et ce qu'ils ne protègent pas.",
 "a": "Les deux chiffrent le trajet entre votre machine et le résolveur, que le DNS classique fait passer en clair sur UDP 53 : l'opérateur, le Wi-Fi public ou un intermédiaire voient alors chaque nom consulté et peuvent modifier les réponses.\n"
      "- DoT, DNS over TLS (RFC 7858) : le DNS dans une session TLS sur le port TCP 853. C'est simple et propre, mais un port dédié est facile à identifier et à bloquer, ce qui est utile pour un administrateur réseau. Android l'utilise sous le nom « DNS privé ».\n"
      "- DoH, DNS over HTTPS (RFC 8484) : les requêtes DNS sont des requêtes HTTPS sur le port 443, indiscernables du trafic web. C'est difficile à bloquer, donc bien contre la censure, mais cela contourne aussi le filtrage DNS d'une entreprise. Les navigateurs l'embarquent.\n"
      "- DoQ, DNS over QUIC (RFC 9250) : sur le port UDP 853, avec moins de latence.\n"
      "Ce qu'ils ne font pas : ils ne garantissent pas que la réponse est authentique en amont du résolveur (c'est le rôle de DNSSEC). Ils ne cachent pas le nom au résolveur lui-même, qui voit tout. Et le nom du site reste visible dans le SNI de TLS, sauf avec ECH.\n"
      "En entreprise, la bonne pratique est un résolveur interne qui fait DoT ou DoH vers l'extérieur, avec le DoH des navigateurs désactivé par politique pour garder la maîtrise."},

{"q": ["Comment fonctionnent les enregistrements SPF, DKIM et DMARC ?", "Comment empêcher qu'on usurpe mon domaine par mail ?", "spf dkim dmarc c koi"],
 "think": "Authentification des courriels : SPF (quelles IP peuvent envoyer, contrôle sur l'enveloppe), DKIM (signature du message), DMARC (alignement avec l'expéditeur visible, politique et rapports). Je donne des exemples d'enregistrements TXT et le déploiement progressif.",
 "a": "Les trois se publient dans le DNS de votre domaine et se complètent :\n"
      "- SPF (RFC 7208) liste les serveurs autorisés à envoyer pour le domaine, par exemple `v=spf1 ip4:203.0.113.10 include:_spf.google.com -all`. Il vérifie l'expéditeur de l'enveloppe (MAIL FROM), pas l'adresse que voit l'utilisateur. Il se casse au transfert, et il est limité à 10 requêtes DNS.\n"
      "- DKIM (RFC 6376) : le serveur d'envoi signe les en-têtes et le corps du message avec une clé privée. La clé publique est publiée dans `selecteur._domainkey.exemple.fr`. La signature survit au transfert si le message n'est pas modifié.\n"
      "- DMARC (RFC 7489) relie les deux au domaine visible dans le champ From. Un message passe si SPF ou DKIM est valide et aligné sur ce domaine. Il définit une politique (`p=none`, `quarantine` ou `reject`) et une adresse de rapports (`rua=`), par exemple : `_dmarc.exemple.fr TXT \"v=DMARC1; p=reject; rua=mailto:dmarc@exemple.fr\"`.\n"
      "Déploiement : commencez en `p=none` pour recevoir les rapports et recenser tous vos expéditeurs légitimes (CRM, facturation…), puis passez à quarantine, puis à reject. Un domaine qui n'envoie jamais de courriel devrait publier `v=spf1 -all` et un DMARC en `p=reject`. Pour chiffrer entre serveurs, ajoutez MTA-STS (RFC 8461)."},
]
