"""Transport: TCP in depth, UDP, QUIC (French training data)."""

K = [
{"q": ["Explique la poignée de main TCP.", "Comment s'établit une connexion TCP ?", "three way handshake c koi", "SYN SYN-ACK ACK ça marche comment ?"],
 "think": "Handshake TCP en trois temps : SYN, SYN-ACK, ACK. Je montre les numéros de séquence (ISN aléatoires), les options négociées dans le SYN (MSS, window scale, SACK, timestamps), puis la fermeture en quatre temps.",
 "a": "Une connexion TCP s'ouvre en trois temps :\n"
      "1. Le client envoie un SYN avec un numéro de séquence initial aléatoire, par exemple seq = x.\n"
      "2. Le serveur répond SYN-ACK : son propre numéro initial (seq = y) et l'acquittement ack = x + 1, car le SYN « consomme » un numéro.\n"
      "3. Le client envoie un ACK avec ack = y + 1. La connexion est établie (ESTABLISHED) des deux côtés.\n"
      "Les options sont négociées dans le SYN et le SYN-ACK : MSS, facteur d'échelle de fenêtre (window scale), SACK autorisé, horodatages (RFC 7323). Les numéros initiaux sont aléatoires (RFC 6528) pour empêcher un attaquant hors du chemin de deviner la séquence et d'injecter des données.\n"
      "La fermeture se fait en quatre temps : FIN, ACK, puis FIN et ACK dans l'autre sens, car chaque direction se ferme séparément. Celui qui ferme en premier passe en TIME_WAIT pendant 2 × MSL (60 s sous Linux) avant d'oublier la connexion. Un RST, lui, coupe immédiatement, sans politesse."},

{"q": ["Quels sont les états d'une connexion TCP ?", "C'est quoi TIME_WAIT ?", "Pourquoi j'ai plein de connexions en TIME_WAIT ?", "close_wait vs time_wait"],
 "think": "États TCP : LISTEN, SYN_SENT, SYN_RECEIVED, ESTABLISHED, FIN_WAIT_1/2, CLOSE_WAIT, LAST_ACK, TIME_WAIT, CLOSED. J'explique pourquoi TIME_WAIT existe et ce que signifie un CLOSE_WAIT qui s'accumule (bug applicatif).",
 "a": "Le cycle de vie d'une connexion TCP :\n"
      "- côté serveur : LISTEN, puis SYN_RECEIVED après réception d'un SYN, puis ESTABLISHED ;\n"
      "- côté client : SYN_SENT, puis ESTABLISHED ;\n"
      "- à la fermeture, celui qui ferme le premier passe par FIN_WAIT_1, FIN_WAIT_2 puis TIME_WAIT ; l'autre côté passe par CLOSE_WAIT puis LAST_ACK, puis CLOSED.\n"
      "TIME_WAIT dure 2 × MSL (60 s sous Linux) et sert à deux choses : renvoyer le dernier ACK s'il s'est perdu, et empêcher que des segments en retard d'une ancienne connexion soient pris pour ceux d'une nouvelle connexion de même quadruplet (IP et port de chaque côté). Beaucoup de TIME_WAIT sur un client qui ouvre des milliers de connexions courtes, c'est normal : la vraie solution est de réutiliser les connexions (keep-alive, pool). Le réglage `net.ipv4.tcp_tw_reuse=1` aide côté client.\n"
      "Un CLOSE_WAIT qui s'accumule, en revanche, est un bug applicatif : le pair a fermé, mais votre programme n'a jamais appelé close() sur le socket. Pour voir les états : `ss -tan state time-wait` ou `ss -s`."},

{"q": ["Comment fonctionne la fenêtre glissante TCP ?", "C'est quoi le contrôle de flux TCP ?", "window size tcp", "Explique la fenêtre de réception."],
 "think": "Contrôle de flux : le récepteur annonce sa fenêtre (rwnd), l'émetteur ne peut pas avoir plus de données non acquittées que min(rwnd, cwnd). Window scaling pour dépasser 64 Ko, produit débit × délai, fenêtre zéro.",
 "a": "TCP numérote chaque octet. L'émetteur peut envoyer plusieurs segments sans attendre leurs acquittements, dans la limite d'une fenêtre : c'est la fenêtre glissante. À chaque ACK, la fenêtre avance.\n"
      "Le contrôle de flux protège le récepteur. Dans chaque segment, il annonce la place libre dans son tampon (rwnd), et l'émetteur ne doit jamais avoir plus de min(rwnd, cwnd) octets en vol, cwnd étant la fenêtre de congestion. Si le récepteur annonce une fenêtre nulle, l'émetteur s'arrête et sonde périodiquement (zero window probe).\n"
      "Le champ fenêtre de l'en-tête ne fait que 16 bits, soit 64 Ko au plus. L'option window scale, négociée dans le SYN, multiplie la valeur par 2^n (jusqu'à 2^14).\n"
      "Pour remplir un lien, la fenêtre doit couvrir le produit débit × délai. À 1 Gbit/s avec 40 ms d'aller-retour, il faut 125 Mo/s × 0,04 s = 5 Mo en vol. Avec une fenêtre de 64 Ko, on plafonne à environ 13 Mbit/s, quel que soit le débit du lien. Sous Linux, les tampons se règlent avec net.ipv4.tcp_rmem et tcp_wmem."},

{"q": ["Explique le contrôle de congestion TCP.", "slow start c'est quoi ?", "Comment TCP évite de saturer le réseau ?", "Différence entre Reno, CUBIC et BBR ?"],
 "think": "Contrôle de congestion : cwnd, slow start (exponentiel), congestion avoidance (additif), réaction aux pertes (division multiplicative), fast retransmit / fast recovery. Puis les algorithmes : Reno, CUBIC (Linux par défaut), BBR (modèle débit/RTT).",
 "a": "Le contrôle de congestion (RFC 5681) protège le réseau, quand le contrôle de flux protège le récepteur. L'émetteur tient une fenêtre de congestion, cwnd, et n'envoie jamais plus que min(cwnd, rwnd).\n"
      "- Slow start : cwnd part d'environ 10 segments (RFC 6928) et augmente d'un segment par ACK reçu, ce qui la double à chaque aller-retour. La croissance est exponentielle jusqu'au seuil ssthresh.\n"
      "- Évitement de congestion : au-delà de ssthresh, la croissance devient linéaire, d'environ un segment par aller-retour.\n"
      "- Sur une perte détectée par trois ACK dupliqués : retransmission rapide, puis ssthresh = cwnd / 2. C'est la logique AIMD : augmentation additive, diminution multiplicative.\n"
      "- Sur l'expiration du délai de retransmission (RTO) : cwnd revient à 1 segment, c'est le cas le plus coûteux.\n"
      "Les algorithmes :\n"
      "- Reno : l'algorithme historique.\n"
      "- CUBIC (RFC 9438) : la fenêtre suit une courbe cubique du temps écoulé depuis la dernière perte. Il est plus efficace sur les liens rapides et lointains, et c'est le défaut de Linux.\n"
      "- BBR (Google) : il ne prend pas la perte comme signal de congestion. Il mesure le débit de goulot et le RTT minimal, et vise leur produit. Il est très bon sur des liens avec pertes aléatoires, mais peut être injuste envers CUBIC.\n"
      "Sous Linux : `sysctl net.ipv4.tcp_congestion_control`."},

{"q": ["Comment TCP détecte et retransmet les pertes ?", "C'est quoi SACK ?", "retransmission tcp rto", "fast retransmit c'est quoi"],
 "think": "Détection de perte : expiration du RTO (calculé à partir de SRTT et RTTVAR) ou trois ACK dupliqués (fast retransmit). SACK pour ne retransmettre que les trous. RACK-TLP en moderne.",
 "a": "TCP détecte une perte de deux façons :\n"
      "1. Expiration du délai de retransmission (RTO). Le RTO est calculé à partir du RTT lissé et de sa variance : RTO = SRTT + 4 × RTTVAR, avec un minimum d'une seconde dans la RFC 6298 (200 ms en pratique sous Linux). À chaque expiration successive, le RTO double (repli exponentiel).\n"
      "2. Retransmission rapide (fast retransmit) : le récepteur acquitte toujours le dernier octet reçu en ordre. Quand un segment manque, les segments suivants provoquent des ACK dupliqués ; au troisième, l'émetteur retransmet sans attendre le RTO.\n"
      "Sans SACK, l'émetteur ne sait pas ce qui est arrivé après le trou. Avec l'option SACK (RFC 2018), négociée dans le SYN, le récepteur décrit les blocs reçus hors ordre, et l'émetteur ne renvoie que les trous. C'est indispensable dès qu'un aller-retour perd plusieurs segments.\n"
      "Linux utilise aussi RACK-TLP (RFC 8985) : il détecte les pertes par le temps plutôt que par le nombre d'ACK dupliqués, et envoie une sonde de queue (tail loss probe) pour ne pas attendre le RTO quand c'est le dernier segment qui est perdu.\n"
      "Pour observer : `ss -ti` montre rtt, rto, cwnd et le nombre de retransmissions par connexion."},

{"q": ["Quelle est la différence entre TCP et UDP ?", "Pourquoi utiliser UDP ?", "tcp ou udp pour un jeu", "UDP c'est quoi exactement ?"],
 "think": "TCP : connexion, fiabilité, ordre, contrôle de flux et de congestion. UDP : datagrammes indépendants, en-tête de 8 octets, pas de garantie. Cas d'usage d'UDP : DNS, jeux, voix, QUIC. Je mentionne aussi l'usurpation de source facile et l'amplification.",
 "a": "TCP fournit un flux d'octets fiable et ordonné : établissement de connexion, retransmission des pertes, remise dans l'ordre, contrôle de flux et de congestion. Le prix : de la latence (aller-retour d'ouverture, blocage en tête de file quand un segment manque) et un en-tête de 20 octets ou plus.\n"
      "UDP (RFC 768) envoie des datagrammes indépendants avec un en-tête de 8 octets : ports source et destination, longueur, somme de contrôle. Il n'y a ni connexion, ni garantie de remise ou d'ordre, ni contrôle de congestion. L'application décide quoi faire d'une perte.\n"
      "On choisit UDP quand une donnée en retard ne vaut plus rien, ou quand l'échange tient en un aller-retour : jeux en ligne (la position d'il y a 200 ms n'intéresse plus personne), voix et vidéo (RTP), DNS, NTP, DHCP, et QUIC, qui reconstruit sa propre fiabilité au-dessus d'UDP.\n"
      "Côté sécurité : sans poignée de main, l'adresse source d'un datagramme UDP s'usurpe facilement. D'où les attaques par amplification : un service UDP qui répond beaucoup plus gros que la question (DNS ouvert, NTP monlist, memcached, SSDP) devient une arme de déni de service. Côté scan, un port UDP muet est « open|filtered » : impossible de trancher sans une réponse applicative."},

{"q": ["C'est quoi QUIC ?", "Comment fonctionne HTTP/3 ?", "quic vs tcp", "Pourquoi QUIC est sur UDP ?"],
 "think": "QUIC (RFC 9000) : transport chiffré sur UDP, TLS 1.3 intégré, flux multiplexés sans blocage en tête de file, ouverture en 1-RTT ou 0-RTT, migration de connexion. HTTP/3 = HTTP sur QUIC. Pourquoi UDP : la non-évolutivité de TCP dans les middleboxes et les noyaux.",
 "a": "QUIC (RFC 9000) est un protocole de transport conçu par Google, puis normalisé à l'IETF en 2021, qui tourne au-dessus d'UDP (port 443 en général) :\n"
      "- TLS 1.3 est intégré : presque tout est chiffré, y compris les numéros de paquets et la plupart des en-têtes de transport. L'ouverture prend 1 aller-retour au lieu de TCP puis TLS, et 0 aller-retour pour une reprise (avec un risque de rejeu des données 0-RTT).\n"
      "- Plusieurs flux sont multiplexés dans une même connexion, et une perte ne bloque que son flux. Avec HTTP/2 sur TCP, un segment perdu bloque toutes les requêtes : c'est le blocage en tête de file.\n"
      "- Une connexion est identifiée par un Connection ID et non par le quadruplet IP/port : elle survit au passage du Wi-Fi à la 4G (migration).\n"
      "- Les contrôles de congestion et de perte sont en espace utilisateur, donc faciles à faire évoluer.\n"
      "Pourquoi UDP ? Parce que modifier TCP est quasi impossible : les pare-feu, les NAT et les noyaux du monde entier rejettent ou réécrivent ce qu'ils ne connaissent pas. UDP passe partout, et le chiffrement empêche les équipements intermédiaires de s'appuyer sur les détails du protocole.\n"
      "HTTP/3 (RFC 9114) est HTTP au-dessus de QUIC. Un serveur l'annonce par l'en-tête Alt-Svc ou par un enregistrement DNS HTTPS. Pour un pare-feu, cela veut dire ouvrir UDP 443 en plus de TCP 443."},

{"q": ["C'est quoi une attaque SYN flood ?", "Comment se protéger d'un SYN flood ?", "syn cookies c koi", "Explique les SYN cookies."],
 "think": "SYN flood : remplir la file des connexions semi-ouvertes avec des SYN aux sources usurpées. Parade : SYN cookies (l'état est encodé dans le numéro de séquence), file plus grande, filtrage en amont.",
 "a": "Un SYN flood (RFC 4987) envoie en masse des SYN, souvent avec des adresses source usurpées. Pour chaque SYN, le serveur répond SYN-ACK et garde une entrée dans sa file des connexions semi-ouvertes (SYN_RECEIVED) en attendant un ACK qui ne viendra jamais. Quand la file est pleine, les vrais clients sont refusés.\n"
      "Les SYN cookies sont la parade élégante. Au lieu de stocker l'état, le serveur l'encode dans son numéro de séquence initial : un hachage cryptographique des adresses, des ports et d'un compteur de temps, plus le MSS sur quelques bits. Il ne garde rien en mémoire. Quand l'ACK arrive, il vérifie que ack − 1 est un cookie valide et reconstruit la connexion. Un attaquant aux sources usurpées ne voit jamais le SYN-ACK et ne peut pas forger l'ACK.\n"
      "Sous Linux, `net.ipv4.tcp_syncookies = 1` (le défaut) n'active les cookies que lorsque la file déborde. On peut aussi agrandir la file (`tcp_max_syn_backlog`, le backlog de listen() et `net.core.somaxconn`). Contre une attaque volumétrique qui sature le lien lui-même, rien ne remplace un filtrage en amont : l'opérateur ou un service anti-DDoS."},

{"q": ["Que se passe-t-il quand on scanne un port TCP ?", "Différence entre port ouvert, fermé et filtré ?", "open closed filtered c quoi", "Comment un scanner sait qu'un port est ouvert ?"],
 "think": "Les trois états vus par un scanner : ouvert (SYN-ACK), fermé (RST), filtré (rien, ou ICMP « administratively prohibited »). J'explique le scan SYN (demi-ouvert) et le scan connect, et pourquoi filtré ralentit le scan.",
 "a": "Un scanner envoie un SYN sur le port et observe la réponse :\n"
      "- SYN-ACK : le port est ouvert, un programme écoute.\n"
      "- RST : le port est fermé. La machine est joignable, mais rien n'écoute sur ce port.\n"
      "- Rien du tout, ou un ICMP « destination injoignable, interdit par l'administration » : le port est filtré, un pare-feu jette ou rejette le paquet.\n"
      "Le scan SYN, dit demi-ouvert (-sS), n'achève pas la poignée de main : après le SYN-ACK, le scanner envoie un RST. Il est rapide, demande des droits root (paquets bruts) et n'apparaît pas dans les journaux des applications. Le scan connect (-sT) passe par l'appel système connect() du système d'exploitation : la connexion est complète, plus lente et visible dans les journaux du service, mais ne demande aucun privilège.\n"
      "Les ports filtrés coûtent cher : le scanner doit attendre l'expiration du délai et retenter, d'où la lenteur des scans sur une machine derrière un pare-feu qui jette tout (DROP). Un REJECT, qui renvoie un RST ou un ICMP, est plus rapide à scanner mais révèle la présence d'un pare-feu.\n"
      "Ne scannez que des machines que vous possédez ou pour lesquelles vous avez une autorisation écrite."},

{"q": ["C'est quoi un port et un socket ?", "Combien de connexions max sur un serveur ?", "Un serveur web peut-il avoir plus de 65535 connexions ?", "explique les ports éphémères"],
 "think": "Un port est un nombre sur 16 bits qui désigne un service ou une extrémité. Un socket est identifié par le quintuplet (protocole, IP et port source, IP et port destination). D'où : un serveur peut avoir bien plus de 65 535 connexions sur un seul port. J'ajoute les ports éphémères.",
 "a": "Un port est un nombre de 16 bits (0 à 65 535) qui désigne, sur une machine, l'extrémité d'une communication TCP ou UDP. Les plages : 0 à 1023 sont les ports système, réservés à root sous Unix (22 SSH, 80 HTTP, 443 HTTPS) ; 1024 à 49 151 sont les ports enregistrés auprès de l'IANA ; 49 152 à 65 535 sont les ports dynamiques, ou éphémères.\n"
      "Une connexion TCP est identifiée par son quintuplet : protocole, IP source, port source, IP destination, port destination. Un serveur web qui écoute sur 443 peut donc tenir des centaines de milliers de connexions sur ce seul port, car chaque client apporte son propre couple (IP, port source). La vraie limite est la mémoire et le nombre de descripteurs de fichiers (`ulimit -n`).\n"
      "Côté client, chaque connexion sortante prend un port éphémère : sous Linux, `net.ipv4.ip_local_port_range` vaut par défaut 32768 à 60999, soit environ 28 000 ports par destination (IP et port) distincte. Un proxy qui ouvre énormément de connexions vers un même serveur peut les épuiser, surtout avec le TIME_WAIT. Pour voir qui écoute : `ss -ltnp`."},

{"q": ["C'est quoi l'algorithme de Nagle ?", "Pourquoi TCP_NODELAY ?", "latence ssh nagle delayed ack"],
 "think": "Nagle regroupe les petits segments tant qu'un segment non acquitté est en vol. Combiné à l'ACK retardé, cela crée des latences d'environ 40 ms. TCP_NODELAY le désactive : utile pour les protocoles interactifs.",
 "a": "L'algorithme de Nagle (RFC 896) évite d'inonder le réseau de minuscules segments. Tant qu'un segment non acquitté est en vol, les petites écritures sont accumulées et partent ensemble à l'arrivée de l'ACK. C'était crucial pour telnet, où chaque frappe aurait coûté 41 octets d'en-têtes pour 1 octet de données.\n"
      "Le problème vient de sa combinaison avec l'ACK retardé du récepteur, qui attend jusqu'à environ 40 ms (sous Linux) pour grouper ses acquittements. L'émetteur attend l'ACK pour envoyer, le récepteur attend des données pour acquitter : chaque petit échange requête-réponse peut prendre 40 ms de plus.\n"
      "L'option TCP_NODELAY désactive Nagle : les données partent immédiatement. On l'active pour les protocoles interactifs ou à faible latence : SSH, les jeux, Redis, les appels RPC, HTTP/2. OpenSSH la met d'ailleurs sur ses sessions interactives. La bonne pratique reste d'écrire les messages en un seul bloc (un seul write) plutôt qu'en petits morceaux."},

{"q": ["C'est quoi le keepalive TCP ?", "Pourquoi mes connexions SSH se coupent quand je ne fais rien ?", "keepalive vs timeout nat"],
 "think": "Keepalive TCP : des sondes après une longue inactivité (2 h par défaut sous Linux). Les coupures viennent souvent du NAT ou du pare-feu qui oublient la connexion inactive. Solutions : ServerAliveInterval côté client SSH, ClientAliveInterval côté serveur.",
 "a": "Une connexion TCP inactive n'échange aucun paquet : si un NAT ou un pare-feu à états sur le chemin l'oublie au bout de quelques minutes, le prochain paquet sera rejeté et la session « gèle » puis se coupe. C'est la cause habituelle des déconnexions SSH après une pause.\n"
      "Le keepalive TCP envoie des sondes vides sur une connexion inactive. Sous Linux, les réglages par défaut sont très lents : première sonde après 2 heures (`tcp_keepalive_time = 7200`), puis 9 sondes espacées de 75 s. C'est inutile contre un NAT qui oublie au bout de 5 minutes, et l'application doit de toute façon l'activer (SO_KEEPALIVE).\n"
      "Pour SSH, utilisez le keepalive applicatif, chiffré, qui traverse tout :\n"
      "- côté client, dans ~/.ssh/config : `ServerAliveInterval 30` et `ServerAliveCountMax 3` ;\n"
      "- côté serveur, dans sshd_config : `ClientAliveInterval 60` et `ClientAliveCountMax 3`, qui ferme aussi les sessions fantômes.\n"
      "Un message toutes les 30 à 60 s suffit à garder l'entrée vivante dans les tables NAT."},
]
