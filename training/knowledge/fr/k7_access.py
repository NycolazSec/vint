"""Network access control: ACLs on L3 switches, stateful firewalls, 802.1X (French training data)."""

K = [
{"q": ["Quelle différence pratique entre ACL sur switch L3, filtrage pare-feu stateful et contrôle d'accès par port type 802.1X ?",
       "ACL, pare-feu stateful ou 802.1X : lequel utiliser ?",
       "Quelle différence entre une ACL et un pare-feu ?",
       "acl switch ou firewall c quoi la diff",
       "Comment protéger un réseau d'entreprise avec des ACL, un pare-feu et du 802.1X ?",
       "Est-ce qu'une ACL sur mon switch remplace un pare-feu ?",
       "802.1X ou pare-feu, quelle différence ?"],
 "think": "Trois contrôles qui ne répondent pas à la même question. ACL sur switch L3 : sans état, paquet par paquet, entre VLAN, en matériel. Pare-feu stateful : table des connexions, réponses reconnues, aux frontières. 802.1X : qui a le droit de se brancher, authentification RADIUS avant d'ouvrir le port. On les combine.",
 "a": "Les trois ne contrôlent pas la même chose.\n"
      "1. L'ACL sur un switch L3 répond à « ce paquet peut-il passer d'un VLAN à l'autre ? ». Elle est sans état : chaque paquet est comparé seul aux règles (adresses, protocole, ports), la première qui correspond s'applique, et tout le reste est refusé. Elle est traitée en matériel, à pleine vitesse. Comme elle ne retient rien, il faut aussi autoriser les réponses : le mot-clé established n'est qu'une approximation pour TCP.\n"
      "2. Le pare-feu stateful répond à « cette connexion est-elle légitime ? ». Il garde une table des connexions : une règle « le LAN peut aller sur le web » suffit, les réponses sont reconnues, et un paquet qui n'appartient à aucune connexion est jeté. Il fait aussi le NAT, les journaux et parfois l'inspection applicative. Plus fin mais moins rapide, il se place aux frontières : Internet, DMZ, zones sensibles.\n"
      "3. Le 802.1X répond à « qui a le droit de se brancher ? ». Tant que l'appareil n'est pas authentifié, le port du switch ou la borne Wi-Fi ne laisse passer que l'authentification (EAP), relayée vers un serveur RADIUS. Une fois accepté, le port s'ouvre, souvent dans le VLAN choisi par RADIUS. Ensuite, il ne filtre plus rien.\n"
      "En pratique, on les combine : 802.1X à l'entrée du réseau, ACL entre VLAN pour un cloisonnement simple (les caméras ne parlent qu'à l'enregistreur), pare-feu stateful vers Internet et les zones sensibles."},

{"q": ["C'est quoi 802.1X ?",
       "Comment fonctionne l'authentification 802.1X ?",
       "802.1x radius eap comment ça marche",
       "Comment empêcher n'importe qui de se brancher sur une prise réseau de l'entreprise ?",
       "c'est quoi le MAB sur un switch ?",
       "EAP-TLS ou PEAP pour le 802.1X ?",
       "c koi le nac 802.1x"],
 "think": "802.1X : contrôle d'accès par port. Trois rôles : le client (supplicant), l'authentificateur (switch ou borne), le serveur RADIUS. EAP : EAP-TLS par certificats, PEAP avec mot de passe. VLAN dynamique. MAB pour les appareils sans client, plus faible. Limite : plus de filtrage après l'ouverture.",
 "a": "802.1X est la norme IEEE de contrôle d'accès par port : un appareil doit s'authentifier avant que le port du switch, ou la borne Wi-Fi, ne le laisse entrer sur le réseau.\n"
      "Trois rôles :\n"
      "- le client (supplicant), intégré à Windows, macOS, Linux et aux téléphones ;\n"
      "- l'authentificateur, le switch ou la borne : tant que le client n'est pas accepté, il ne laisse passer que les trames d'authentification (EAPOL) ;\n"
      "- le serveur d'authentification, en RADIUS : FreeRADIUS, Windows NPS, Cisco ISE.\n"
      "Le dialogue se fait en EAP. EAP-TLS, avec un certificat sur chaque appareil, est le plus solide. PEAP (identifiant et mot de passe dans un tunnel TLS) est plus simple à déployer, mais le client doit vérifier le certificat du serveur, sinon une fausse borne récupère les identifiants.\n"
      "Si RADIUS accepte, le port s'ouvre, et RADIUS peut imposer un VLAN (VLAN dynamique). Pour les appareils sans client 802.1X (imprimantes, caméras), le MAB authentifie l'adresse MAC : c'est plus faible, car une MAC se copie, donc on les place dans un VLAN restreint.\n"
      "Limite : une fois le port ouvert, 802.1X ne filtre plus le trafic. Réglez un seul appareil par port, pour qu'un petit switch branché derrière ne fasse pas entrer d'autres machines."},

{"q": ["C'est quoi une ACL ?",
       "Comment fonctionne une ACL sur un routeur Cisco ?",
       "ACL standard ou étendue, où les placer ?",
       "Quelle différence entre filtrage sans état et avec état ?",
       "c'est quoi un pare-feu stateful ?",
       "pourquoi mon acl bloque tout ?",
       "à quoi sert le mot-clé established dans une ACL ?"],
 "think": "ACL : règles lues dans l'ordre, la première qui correspond décide, refus implicite à la fin. Standard (source) près de la destination, étendue près de la source. Sans état : il faut autoriser les réponses. Avec état : la table des connexions.",
 "a": "Une ACL (liste de contrôle d'accès) est une liste de règles « autoriser » ou « refuser » qu'un routeur ou un switch L3 applique aux paquets d'une interface, en entrée ou en sortie.\n"
      "- Les règles sont lues de haut en bas, la première qui correspond décide, et une règle invisible refuse tout le reste à la fin : une ACL qui ne contient que des refus bloque donc tout.\n"
      "- Une ACL standard ne regarde que l'adresse source : on la place près de la destination. Une ACL étendue regarde source, destination, protocole et ports : on la place près de la source, pour jeter le trafic au plus tôt.\n"
      "- Exemple Cisco : access-list 110 permit tcp 192.168.10.0 0.0.0.255 host 192.168.20.5 eq 443, puis ip access-group 110 in sur l'interface.\n"
      "Une ACL est sans état : elle juge chaque paquet seul. Pour laisser revenir les réponses, il faut une règle dans l'autre sens, ou le mot-clé established, qui accepte les segments TCP portant ACK ou RST, et qu'un attaquant peut fabriquer.\n"
      "Un pare-feu avec état (stateful) retient chaque connexion dans une table : adresses, ports, protocole, état TCP. Les réponses passent toutes seules, un paquet qui n'appartient à aucune connexion est rejeté, et l'UDP est suivi avec un délai d'expiration. C'est le modèle de nftables ou iptables avec conntrack, de pfSense et des pare-feu d'entreprise."},
]
