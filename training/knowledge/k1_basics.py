"""Basics: layered models, Ethernet, ARP, IPv4, ICMP, MTU, NAT, IPv6 (French training data)."""

K = [
{"q": ["Explique le modèle OSI.", "C'est quoi les 7 couches OSI ?", "modele osi c koi", "Décris les couches du modèle OSI avec des exemples."],
 "think": "Il veut le modèle OSI. Je donne les 7 couches dans l'ordre, le rôle et un exemple concret pour chacune, puis la nuance : Internet suit plutôt le modèle TCP/IP à 4 couches.",
 "a": "Le modèle OSI découpe la communication réseau en 7 couches, chacune rendant un service à celle du dessus :\n"
      "1. Physique : les bits sur le support (cuivre, fibre, radio).\n"
      "2. Liaison de données : les trames entre voisins directs, adressage MAC (Ethernet, Wi-Fi 802.11).\n"
      "3. Réseau : l'acheminement de bout en bout et le routage (IP, ICMP).\n"
      "4. Transport : le dialogue entre processus, via les ports (TCP fiable, UDP sans garantie).\n"
      "5. Session : l'ouverture et la reprise des échanges.\n"
      "6. Présentation : l'encodage, la compression, le chiffrement.\n"
      "7. Application : le protocole utilisé par le logiciel (HTTP, DNS, SSH, SMTP).\n"
      "En pratique, Internet suit le modèle TCP/IP à 4 couches : accès réseau, Internet, transport, application. Les couches 5 à 7 de l'OSI y sont fusionnées. TLS, par exemple, ne rentre proprement dans aucune case."},

{"q": ["C'est quoi l'encapsulation ?", "Comment un paquet est construit couche par couche ?", "explique encapsulation reseau"],
 "think": "Encapsulation : chaque couche ajoute son en-tête aux données de la couche du dessus. Je suis le trajet d'une requête HTTP jusqu'au câble, puis la décapsulation à l'arrivée.",
 "a": "L'encapsulation consiste, pour chaque couche, à emballer les données de la couche supérieure dans sa propre structure. Pour une requête HTTP :\n"
      "- l'application produit le message HTTP ;\n"
      "- TCP le découpe en segments et ajoute son en-tête : ports source et destination, numéros de séquence et d'acquittement, drapeaux ;\n"
      "- IP ajoute un en-tête avec les adresses source et destination, le TTL et le protocole (6 pour TCP) : c'est un paquet ;\n"
      "- Ethernet ajoute les adresses MAC, l'EtherType (0x0800 pour IPv4) et une somme de contrôle (FCS) : c'est une trame.\n"
      "À l'arrivée, chaque couche lit et retire son en-tête puis transmet le reste au-dessus : c'est la décapsulation. Un routeur, lui, ne remonte que jusqu'à IP. Il retire la trame, décrémente le TTL et recrée une nouvelle trame pour le lien suivant."},

{"q": ["Comment fonctionne ARP ?", "C'est quoi ARP ?", "explique arp", "À quoi sert le protocole ARP ?"],
 "think": "ARP traduit une adresse IPv4 en adresse MAC sur le réseau local. J'explique la requête en broadcast, la réponse en unicast, le cache, puis la faiblesse : pas d'authentification, donc ARP spoofing.",
 "a": "ARP (Address Resolution Protocol, RFC 826) trouve l'adresse MAC qui correspond à une adresse IPv4 sur le réseau local. Pour envoyer un paquet à 192.168.1.20, une machine doit connaître la MAC de destination :\n"
      "1. Elle diffuse une requête ARP en broadcast (ff:ff:ff:ff:ff:ff) : « Qui a 192.168.1.20 ? Répondez à 192.168.1.10 ».\n"
      "2. La machine concernée répond en unicast avec sa MAC.\n"
      "3. La réponse est gardée dans le cache ARP pendant un temps (`ip neigh` sous Linux).\n"
      "Si la destination est hors du réseau local, on résout la MAC de la passerelle, pas celle de la destination finale.\n"
      "ARP n'a aucune authentification : n'importe qui sur le segment peut envoyer de fausses réponses et se placer en homme du milieu (ARP spoofing). Les parades : Dynamic ARP Inspection sur les commutateurs, des entrées statiques pour les équipements critiques, et surtout chiffrer les flux (TLS, SSH) pour que l'interception ne livre rien. En IPv6, ARP est remplacé par la découverte de voisins (NDP, sur ICMPv6)."},

{"q": ["Quelle est la structure d'un en-tête IPv4 ?", "Détaille l'en-tête IP.", "champs de l'entête ipv4"],
 "think": "En-tête IPv4 : 20 octets sans options. Je liste les champs utiles en pratique : version, IHL, DSCP/ECN, longueur totale, identification, drapeaux et décalage de fragment, TTL, protocole, somme de contrôle, adresses.",
 "a": "L'en-tête IPv4 (RFC 791) fait 20 octets sans options, 60 au plus :\n"
      "- Version (4) et IHL : la longueur de l'en-tête, en mots de 32 bits (5 sans option).\n"
      "- DSCP et ECN (l'ancien champ TOS) : la qualité de service et la notification explicite de congestion.\n"
      "- Longueur totale : en-tête plus données, 65 535 octets au plus.\n"
      "- Identification, drapeaux (DF = ne pas fragmenter, MF = d'autres fragments suivent) et décalage du fragment : servent à la fragmentation.\n"
      "- TTL : décrémenté à chaque routeur ; à 0, le paquet est détruit et un ICMP « Time Exceeded » est renvoyé.\n"
      "- Protocole : 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 47 GRE.\n"
      "- Somme de contrôle de l'en-tête seul, recalculée à chaque saut puisque le TTL change.\n"
      "- Adresses source et destination (32 bits chacune).\n"
      "Le TTL initial trahit souvent le système : 64 pour Linux et macOS, 128 pour Windows, 255 pour beaucoup d'équipements réseau."},

{"q": ["Comment marche traceroute ?", "Explique le fonctionnement de traceroute.", "traceroute il fait comment pour trouver les routeurs ?"],
 "think": "Traceroute exploite le TTL : on envoie des sondes avec TTL 1, 2, 3… et chaque routeur qui jette le paquet renvoie un ICMP Time Exceeded. Je précise les variantes (UDP, ICMP, TCP) et les étoiles.",
 "a": "Traceroute s'appuie sur le TTL. Il envoie des sondes avec un TTL de 1, puis 2, puis 3, et ainsi de suite. Le premier routeur décrémente un TTL de 1 à 0, détruit le paquet et renvoie un ICMP « Time Exceeded » : son adresse apparaît comme saut n° 1. On recommence avec TTL 2 pour découvrir le deuxième routeur, etc. Quand la sonde arrive à destination, celle-ci répond différemment : un ICMP « Port Unreachable » pour une sonde UDP vers un port haut (le mode classique sous Unix), un « Echo Reply » pour une sonde ICMP (le mode de tracert sous Windows), un SYN-ACK ou un RST pour une sonde TCP.\n"
      "Les étoiles (*) signifient qu'aucune réponse n'est revenue à temps : le routeur filtre ou limite ses ICMP, ce qui ne veut pas dire que le trafic est bloqué. Si le pare-feu filtre UDP et ICMP, une trace en TCP vers le port 443 (`traceroute -T -p 443`) passe souvent mieux. Les durées affichées sont des allers-retours : un saut lent peut simplement être un routeur qui répond aux ICMP avec une faible priorité."},

{"q": ["C'est quoi ICMP ?", "À quoi sert ICMP ?", "Faut-il bloquer tout ICMP au pare-feu ?", "icmp on peut le bloquer ?"],
 "think": "ICMP transporte les messages de contrôle et d'erreur d'IP. Le piège classique : tout bloquer casse la découverte du MTU. Je liste les types importants et ce qu'il faut laisser passer.",
 "a": "ICMP (RFC 792) est le protocole de contrôle d'IP : il signale les erreurs et sert au diagnostic. Les types importants :\n"
      "- 0 et 8 : Echo Reply et Echo Request (ping) ;\n"
      "- 3 : destination inaccessible, avec des codes : réseau, hôte, port (code 3), ou « fragmentation nécessaire mais DF positionné » (code 4) ;\n"
      "- 11 : Time Exceeded, utilisé par traceroute ;\n"
      "- 5 : Redirect, à ignorer sur les serveurs.\n"
      "Bloquer tout ICMP est une erreur classique. Sans le type 3 code 4, la découverte du MTU du chemin (PMTUD) échoue : de petites requêtes passent, mais les gros transferts restent bloqués sans erreur visible (un « trou noir PMTU »). Bonne pratique : laisser passer les types 3 et 11, et limiter le débit du ping plutôt que l'interdire. En IPv6 c'est encore plus vrai : ICMPv6 porte la découverte de voisins, l'autoconfiguration et le « Packet Too Big », indispensables (RFC 4890)."},

{"q": ["C'est quoi le MTU ?", "Différence entre MTU et MSS ?", "Explique la fragmentation IP.", "mtu mss fragmentation"],
 "think": "Le MTU est la taille max d'un paquet sur un lien, le MSS la taille max des données TCP. J'explique 1500 − 20 − 20 = 1460, la fragmentation IPv4, le DF, PMTUD, l'absence de fragmentation par les routeurs en IPv6, et le clamp du MSS sur les tunnels.",
 "a": "Le MTU (Maximum Transmission Unit) est la taille maximale d'un paquet IP sur un lien : 1500 octets en Ethernet classique, moins dans les tunnels (PPPoE 1492, WireGuard souvent 1420). Le MSS (Maximum Segment Size) est la taille maximale des données dans un segment TCP : MTU moins les en-têtes IP et TCP, soit 1500 − 20 − 20 = 1460 en IPv4 et 1440 en IPv6 (en-tête de 40 octets). Chaque côté annonce son MSS dans le SYN.\n"
      "Si un paquet IPv4 dépasse le MTU d'un lien, le routeur peut le fragmenter, sauf si le drapeau DF est mis. Il le jette alors et renvoie un ICMP « fragmentation nécessaire ». C'est la base de la découverte du MTU du chemin (PMTUD). En IPv6, les routeurs ne fragmentent jamais : seul l'émetteur peut le faire, guidé par les ICMPv6 « Packet Too Big ».\n"
      "La fragmentation coûte cher et se perd mal : un seul fragment perdu fait perdre tout le paquet. Sur un tunnel ou un VPN, on « clampe » le MSS (`iptables ... --clamp-mss-to-pmtu` ou `tcp option maxseg size set rt mtu` en nftables) pour éviter les blocages."},

{"q": ["Comment fonctionne le NAT ?", "C'est quoi le NAT et le PAT ?", "explique le nat sur une box", "Le NAT est-il une sécurité ?"],
 "think": "NAT : réécriture des adresses. Je distingue NAT source / masquerade (PAT, plusieurs machines derrière une IP), NAT destination / redirection de port, la table de suivi des connexions, puis la question sécurité : le NAT n'est pas un pare-feu, même s'il bloque l'entrant par effet de bord.",
 "a": "Le NAT (Network Address Translation) réécrit les adresses des paquets qui traversent un routeur.\n"
      "- NAT source avec traduction de ports (PAT, ou « masquerade ») : c'est ce que fait une box. Toutes les machines en 192.168.x.x sortent avec l'unique IP publique. Le routeur garde une table : (IP privée, port source) ↔ (IP publique, port choisi). Les réponses sont retraduites grâce à cette table de suivi des connexions (conntrack sous Linux).\n"
      "- NAT destination, ou redirection de port : « tout ce qui arrive sur l'IP publique port 443 va à 192.168.1.10:443 ». C'est ce qui expose volontairement un service.\n"
      "Le NAT n'est pas une mesure de sécurité, même s'il bloque l'entrant par effet de bord : une connexion entrante sans entrée dans la table ne sait pas où aller. Mais l'UPnP peut ouvrir des ports tout seul, IPv6 n'a en général pas de NAT, et une machine compromise à l'intérieur peut ouvrir des connexions sortantes. La vraie protection, c'est un pare-feu à états avec une politique « tout refuser en entrée sauf… ». Le CGNAT des opérateurs ajoute une couche de NAT avec la plage 100.64.0.0/10 (RFC 6598)."},

{"q": ["Explique le CIDR.", "Pourquoi on n'utilise plus les classes A, B, C ?", "c'est quoi un /24", "Comment fonctionne le découpage en sous-réseaux ?"],
 "think": "CIDR : un préfixe de longueur variable remplace les classes. J'explique la notation /n, le calcul du nombre d'adresses, un exemple de découpage d'un /24 en quatre /26, et l'agrégation de routes.",
 "a": "Le CIDR (Classless Inter-Domain Routing, RFC 4632) a remplacé en 1993 les classes A (/8), B (/16) et C (/24), qui gaspillaient énormément d'adresses. Un réseau s'écrit adresse/préfixe : 192.168.1.0/24 veut dire que les 24 premiers bits désignent le réseau et que les 8 restants sont pour les hôtes.\n"
      "Calcul : un /n contient 2^(32−n) adresses. On retire l'adresse du réseau (tous les bits d'hôte à 0) et le broadcast (tous à 1) pour obtenir le nombre d'hôtes utilisables. Un /24 donne 256 − 2 = 254 hôtes, un /26 en donne 62.\n"
      "Découper un /24 en quatre /26 : on emprunte 2 bits d'hôte. Les réseaux commencent à .0, .64, .128 et .192 (pas de 64), avec les broadcasts .63, .127, .191 et .255.\n"
      "Le CIDR permet aussi l'agrégation : 10.0.0.0/24 et 10.0.1.0/24 se résument en 10.0.0.0/23, ce qui réduit les tables de routage. Le routeur choisit toujours la route au préfixe le plus long (longest prefix match) : un /28 l'emporte sur un /24 qui le contient."},

{"q": ["Quelles sont les plages d'adresses IPv4 privées ?", "C'est quoi la RFC 1918 ?", "liste des ip privées", "Quelles adresses IPv4 sont réservées ?"],
 "think": "Je donne les trois plages RFC 1918 avec leur taille, puis les autres plages spéciales qu'on croise : CGNAT, boucle locale, lien local, documentation, multicast.",
 "a": "Les plages privées de la RFC 1918, non routées sur Internet :\n"
      "- 10.0.0.0/8 (16,7 millions d'adresses) ;\n"
      "- 172.16.0.0/12, c'est-à-dire de 172.16.0.0 à 172.31.255.255 ;\n"
      "- 192.168.0.0/16.\n"
      "Les autres plages spéciales à connaître :\n"
      "- 100.64.0.0/10 : espace partagé du CGNAT des opérateurs (RFC 6598) ;\n"
      "- 127.0.0.0/8 : boucle locale (localhost) ;\n"
      "- 169.254.0.0/16 : lien local, attribué quand DHCP échoue (APIPA) ;\n"
      "- 192.0.2.0/24, 198.51.100.0/24 et 203.0.113.0/24 : réservées à la documentation (RFC 5737), jamais routées ;\n"
      "- 224.0.0.0/4 : multicast ; 240.0.0.0/4 : réservé ;\n"
      "- 0.0.0.0/8 : « ce réseau ».\n"
      "Une adresse privée qui apparaît dans un journal de connexions venant d'Internet signale une usurpation ou une mauvaise configuration. Les routeurs de bordure doivent filtrer ces plages en entrée (anti-spoofing, BCP 38)."},

{"q": ["Quelles sont les différences entre IPv4 et IPv6 ?", "Pourquoi IPv6 ?", "ipv6 vs ipv4", "Qu'est-ce qui change vraiment avec IPv6 ?"],
 "think": "IPv6 vs IPv4 : taille des adresses, en-tête simplifié, pas de fragmentation par les routeurs, NDP au lieu d'ARP, SLAAC, pas de broadcast, plus de NAT en général. Je finis par le piège sécurité : un serveur double pile peut être exposé en IPv6 sans le savoir.",
 "a": "Les différences essentielles :\n"
      "- Adresses de 128 bits au lieu de 32 (2001:db8::1), donc plus de pénurie et en général plus de NAT : chaque machine a une adresse globale.\n"
      "- En-tête fixe de 40 octets, simplifié : pas de somme de contrôle, les options passent dans des en-têtes d'extension chaînés.\n"
      "- Les routeurs ne fragmentent plus : l'émetteur doit découvrir le MTU du chemin, et le MTU minimal est de 1280 octets.\n"
      "- ARP disparaît, remplacé par la découverte de voisins (NDP) sur ICMPv6.\n"
      "- Plus de broadcast, seulement du multicast (ff02::1 pour tous les nœuds du lien).\n"
      "- Autoconfiguration sans état (SLAAC) : la machine construit son adresse à partir du préfixe annoncé par le routeur.\n"
      "- Une interface a plusieurs adresses : lien local fe80::/10, globale, temporaires pour la vie privée.\n"
      "Le piège sécurité : un serveur double pile peut avoir un pare-feu IPv4 strict et rien en IPv6. Comme il n'y a pas de NAT, tout service qui écoute sur :: est directement joignable. Vérifiez les deux (ip6tables ou une table nftables inet), et scannez aussi l'adresse IPv6."},

{"q": ["Comment fonctionne SLAAC ?", "C'est quoi l'autoconfiguration IPv6 ?", "slaac vs dhcpv6", "D'où vient l'adresse IPv6 de ma machine ?"],
 "think": "SLAAC : le routeur annonce un préfixe /64 dans ses Router Advertisements, la machine complète les 64 bits d'interface. Je cite les drapeaux M et O pour DHCPv6, l'adresse temporaire et le RA Guard.",
 "a": "Avec SLAAC (RFC 4862), une machine IPv6 se configure seule :\n"
      "1. Elle se donne une adresse de lien local fe80::/64 et vérifie qu'elle est libre (Duplicate Address Detection).\n"
      "2. Elle écoute ou sollicite les annonces de routeur (Router Advertisements, ICMPv6 type 134), qui contiennent le préfixe, par exemple 2001:db8:1:2::/64, et la passerelle par défaut.\n"
      "3. Elle complète les 64 bits restants : autrefois via EUI-64 dérivé de la MAC, aujourd'hui avec un identifiant stable et opaque (RFC 7217) et des adresses temporaires qui changent régulièrement (RFC 8981) pour ne pas être pistée.\n"
      "C'est pourquoi un réseau local IPv6 est presque toujours en /64 : SLAAC en a besoin.\n"
      "DHCPv6 coexiste : le drapeau M de l'annonce demande une adresse via DHCPv6, le drapeau O seulement des options (les serveurs DNS, sauf si l'annonce les donne déjà via RDNSS, RFC 8106).\n"
      "Risque : n'importe qui sur le lien peut émettre de fausses annonces et devenir la passerelle. Activez RA Guard sur les commutateurs."},

{"q": ["C'est quoi une adresse MAC ?", "Comment est construite une adresse MAC ?", "adresse mac c quoi"],
 "think": "Adresse MAC : 48 bits, OUI du constructeur + identifiant. Bits unicast/multicast et universelle/locale. Je mentionne la randomisation sur les téléphones et qu'une MAC ne traverse pas un routeur.",
 "a": "Une adresse MAC identifie une interface au niveau 2 (Ethernet, Wi-Fi). Elle fait 48 bits, écrits en 6 octets hexadécimaux : 3c:22:fb:12:34:56. Les 3 premiers octets forment l'OUI, attribué au constructeur par l'IEEE, et les 3 suivants sont choisis par le constructeur. Deux bits du premier octet ont un sens particulier : le bit de poids faible indique le multicast (1) ou l'unicast (0), le suivant une adresse administrée localement (1) ou universelle (0).\n"
      "Une MAC ne sert que sur le lien local : un routeur la remplace à chaque saut, donc un serveur sur Internet ne voit jamais la vôtre. Les téléphones et les ordinateurs récents utilisent des MAC aléatoires par réseau Wi-Fi (bit « local » à 1) pour éviter le pistage. Enfin, une MAC se change en une commande : la filtrer n'est pas une vraie sécurité. Il faut plutôt du 802.1X pour authentifier les machines."},

{"q": ["Comment fonctionne un commutateur ?", "Différence entre hub, switch et routeur ?", "switch vs routeur", "C'est quoi la table CAM ?"],
 "think": "Hub = répète tout ; switch = niveau 2, apprend les MAC (table CAM) et commute ; routeur = niveau 3, relie des réseaux IP différents. J'ajoute le débordement de table CAM (MAC flooding).",
 "a": "- Un concentrateur (hub) est un simple répéteur de niveau 1 : tout ce qui arrive sur un port ressort sur tous les autres, et tout le monde partage le même domaine de collision. Il a disparu.\n"
      "- Un commutateur (switch) travaille au niveau 2. Il apprend l'adresse MAC source de chaque trame et l'associe au port d'arrivée dans sa table CAM. Il envoie ensuite chaque trame uniquement vers le port de la MAC de destination. Une destination inconnue, ou une adresse de broadcast, est diffusée sur tous les ports du même VLAN.\n"
      "- Un routeur travaille au niveau 3. Il relie des réseaux IP différents et choisit le prochain saut d'après sa table de routage. Il ne transmet pas les broadcasts : il sépare les domaines de broadcast.\n"
      "Attaque classique : le débordement de table CAM (MAC flooding). On inonde le commutateur de fausses MAC jusqu'à remplir sa table ; il se met alors à diffuser les trames comme un hub, et l'attaquant voit le trafic des autres. Parade : port security, qui limite le nombre de MAC par port."},

{"q": ["C'est quoi un VLAN ?", "Comment fonctionne 802.1Q ?", "vlan tagué non tagué", "Explique trunk et access sur un switch."],
 "think": "VLAN : plusieurs réseaux de niveau 2 isolés sur le même matériel. 802.1Q ajoute 4 octets avec un VLAN ID de 12 bits. Ports access et trunk, VLAN natif, et l'attaque par saut de VLAN (double tagging).",
 "a": "Un VLAN découpe un même commutateur physique en plusieurs réseaux de niveau 2 isolés : chaque VLAN est un domaine de broadcast, et passer de l'un à l'autre exige un routeur ou un pare-feu. C'est la base de la segmentation (serveurs, postes, invités, caméras).\n"
      "La norme 802.1Q insère dans la trame Ethernet une étiquette de 4 octets, avec un identifiant de VLAN sur 12 bits (1 à 4094) et 3 bits de priorité (802.1p).\n"
      "- Un port access appartient à un seul VLAN : les trames y circulent sans étiquette, et le poste branché n'en sait rien.\n"
      "- Un port trunk transporte plusieurs VLAN étiquetés, entre commutateurs ou vers un hyperviseur.\n"
      "- Le VLAN natif d'un trunk circule sans étiquette.\n"
      "Attaques par saut de VLAN : le double étiquetage, qui exploite le VLAN natif, et l'usurpation de commutateur via la négociation DTP. Parades : un VLAN natif inutilisé, la négociation DTP désactivée (`switchport nonegotiate`), les ports utilisateurs forcés en mode access."},

{"q": ["C'est quoi le Spanning Tree ?", "À quoi sert STP ?", "boucle réseau switch c quoi"],
 "think": "STP empêche les boucles de niveau 2 en bloquant des liens redondants. J'explique la tempête de broadcast, le pont racine, RSTP et les protections BPDU Guard / Root Guard.",
 "a": "Une trame Ethernet n'a pas de TTL : si deux commutateurs sont reliés par deux chemins, un broadcast tourne en boucle indéfiniment et se multiplie. C'est la tempête de broadcast, qui sature le réseau en quelques secondes. Le Spanning Tree Protocol (802.1D, aujourd'hui RSTP 802.1w) l'empêche :\n"
      "1. Les commutateurs échangent des BPDU et élisent un pont racine, celui qui a le plus petit identifiant (priorité puis MAC).\n"
      "2. Chacun calcule son meilleur chemin vers la racine.\n"
      "3. Les ports redondants sont mis en état bloqué. Ils se réactivent si un lien tombe : en quelques secondes avec RSTP, contre 30 à 50 s avec STP.\n"
      "Côté sécurité, un attaquant peut envoyer des BPDU avec une priorité meilleure, devenir racine et attirer le trafic. Protections : BPDU Guard sur les ports utilisateurs (le port se coupe s'il reçoit un BPDU), Root Guard vers les commutateurs d'accès, et PortFast pour les postes."},

{"q": ["Comment fonctionne DHCP ?", "Explique DORA.", "dhcp c koi", "Comment une machine obtient son adresse IP ?"],
 "think": "DHCP : Discover, Offer, Request, Ack en UDP 67/68. Bail et renouvellement, options (passerelle, DNS), relais DHCP, puis les attaques : faux serveur et épuisement, et la parade DHCP snooping.",
 "a": "DHCP (RFC 2131) attribue automatiquement une configuration IP, en UDP : le serveur écoute sur le port 67, le client sur le 68. L'échange en quatre temps, souvent appelé DORA :\n"
      "1. Discover : le client, sans adresse, diffuse une demande en broadcast.\n"
      "2. Offer : un serveur propose une adresse et des options (masque, passerelle, serveurs DNS, durée du bail).\n"
      "3. Request : le client accepte une offre, en broadcast aussi, pour que les autres serveurs sachent qu'ils ne sont pas retenus.\n"
      "4. Ack : le serveur confirme.\n"
      "Le bail doit être renouvelé : le client essaie à 50 % de sa durée (T1) auprès du même serveur, puis à 87,5 % (T2) auprès de n'importe quel serveur. Comme le broadcast ne traverse pas les routeurs, un relais DHCP (`ip helper-address`) transmet les demandes vers un serveur central.\n"
      "Attaques : un faux serveur DHCP qui se donne comme passerelle ou comme DNS (homme du milieu), et l'épuisement du pool avec des milliers de fausses MAC. Parade : le DHCP snooping sur les commutateurs, qui n'autorise les réponses DHCP que depuis les ports de confiance."},
]
