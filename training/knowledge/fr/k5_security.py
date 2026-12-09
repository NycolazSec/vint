"""Security: firewalls, attacks, defense, exposed self-hosting (French training data)."""

K = [
{"q": ["Comment fonctionne un pare-feu à états ?", "stateful vs stateless firewall", "C'est quoi conntrack ?", "Explique un pare-feu."],
 "think": "Un pare-feu sans état juge chaque paquet isolément. Un pare-feu à états suit les connexions (conntrack) et autorise les réponses d'une connexion établie. Politique par défaut DROP en entrée, ESTABLISHED,RELATED, puis les exceptions. Exemple nftables.",
 "a": "Un pare-feu sans état (stateless) juge chaque paquet isolément, d'après les adresses, les ports et le protocole. Pour laisser passer les réponses à vos connexions sortantes, il faut alors ouvrir de larges plages de ports. C'est fragile.\n"
      "Un pare-feu à états (stateful) suit chaque connexion dans une table, conntrack sous Linux. Le premier paquet d'une connexion (NEW) est jugé par les règles ; ensuite, les paquets de la même connexion (ESTABLISHED) et les paquets liés, comme les erreurs ICMP correspondantes (RELATED), passent automatiquement. On peut ainsi écrire une politique stricte :\n"
      "```\n"
      "table inet filtre {\n"
      "  chain entree {\n"
      "    type filter hook input priority 0; policy drop;\n"
      "    ct state established,related accept\n"
      "    ct state invalid drop\n"
      "    iif lo accept\n"
      "    meta l4proto { icmp, ipv6-icmp } accept\n"
      "    tcp dport { 80, 443 } accept\n"
      "    ip saddr 198.51.100.7 tcp dport 22 accept\n"
      "  }\n"
      "}\n"
      "```\n"
      "La table `inet` couvre IPv4 et IPv6 à la fois. La table conntrack a une taille limite (`nf_conntrack_max`) : sous une attaque, elle peut se remplir et faire tomber de nouvelles connexions légitimes. Pour la consulter : `conntrack -L`."},

{"q": ["Pourquoi Docker contourne UFW ?", "Mon pare-feu UFW bloque le port mais il est quand même ouvert avec Docker", "docker ports ouverts malgré ufw", "Comment exposer un conteneur seulement en local ?"],
 "think": "Docker insère ses propres règles iptables (NAT DNAT, chaîne DOCKER) avant les chaînes d'UFW : un port publié avec -p 8080:80 écoute sur 0.0.0.0 et passe par la chaîne FORWARD, pas par INPUT. Solutions : publier sur 127.0.0.1, utiliser la chaîne DOCKER-USER, ou un proxy inverse.",
 "a": "C'est un piège très courant. Quand vous publiez un port avec `docker run -p 8080:80` (ou `ports:` dans compose), Docker ajoute ses propres règles iptables. Un DNAT dans la table nat redirige le port vers le conteneur, et ce trafic traverse ensuite la chaîne FORWARD, pas la chaîne INPUT où UFW applique ses règles. Résultat : `ufw deny 8080` ne sert à rien, et le service est joignable depuis Internet.\n"
      "Solutions :\n"
      "1. Publier seulement sur la boucle locale : `-p 127.0.0.1:8080:80`, ou dans compose `\"127.0.0.1:8080:80\"`. Un proxy inverse (nginx, Caddy, Traefik) expose ensuite ce qui doit l'être, en HTTPS.\n"
      "2. Ne pas publier du tout les services internes (bases de données, Redis) : les conteneurs d'un même réseau Docker se joignent par leur nom, sans `ports:`.\n"
      "3. Filtrer dans la chaîne `DOCKER-USER`, prévue pour cela et évaluée avant les règles de Docker. Par exemple : `iptables -I DOCKER-USER -i eth0 ! -s 198.51.100.7 -p tcp -m conntrack --ctorigdstport 8080 -j DROP`.\n"
      "Vérifiez toujours depuis l'extérieur, avec un scan tcpcat depuis une autre machine : `ss -ltnp` sur l'hôte montre docker-proxy ou rien, et ne dit pas ce qui est réellement joignable."},

{"q": ["Pourquoi exposer Ollama sur Internet est dangereux ?", "Mon Ollama est accessible depuis Internet c grave ?", "ollama port 11434 securite", "Comment sécuriser Ollama ?"],
 "think": "L'API d'Ollama (11434) n'a aucune authentification : quiconque la joint peut utiliser le GPU, lister, télécharger ou supprimer des modèles, voire en pousser. Des milliers d'instances exposées ont été recensées. Solutions : OLLAMA_HOST=127.0.0.1, un proxy avec authentification, un VPN, le pare-feu.",
 "a": "Oui, c'est sérieux. L'API d'Ollama (port 11434) n'a aucune authentification. Quiconque la joint peut :\n"
      "- utiliser votre GPU gratuitement, pour générer du texte à vos frais ;\n"
      "- lister vos modèles (`/api/tags`) ;\n"
      "- en télécharger de nouveaux, et remplir votre disque ;\n"
      "- en supprimer ;\n"
      "- exploiter les failles de l'API elle-même : plusieurs CVE en 2024, dont Probllama (CVE-2024-37032), une traversée de chemin menant à l'exécution de code.\n"
      "Des milliers d'instances ouvertes sont visibles dans les moteurs de recherche d'objets connectés.\n"
      "À faire :\n"
      "1. Laisser Ollama écouter en local : `OLLAMA_HOST=127.0.0.1:11434` (c'est le défaut ; le danger vient de `0.0.0.0`, souvent mis pour Docker ou Open WebUI).\n"
      "2. Si d'autres machines en ont besoin : passer par un VPN ou un proxy inverse avec authentification (nginx avec auth_basic, ou une authentification OIDC), et HTTPS.\n"
      "3. Avec Docker : `-p 127.0.0.1:11434:11434`. Une publication sur toutes les interfaces contourne UFW.\n"
      "4. Mettre Ollama à jour.\n"
      "Pour vérifier depuis l'extérieur : `tcpcat --profile ai --ai votre-serveur` teste justement Ollama, Open WebUI, ComfyUI et les serveurs MCP."},

{"q": ["Pourquoi exposer l'API Kubernetes ou le kubelet est dangereux ?", "port 6443 10250 ouvert c grave", "securiser un cluster kubernetes expose"],
 "think": "L'API Kubernetes (6443) est le centre de commande du cluster. Le kubelet (10250) permet d'exécuter des commandes dans les pods s'il est mal configuré. etcd (2379) contient tous les secrets. Mesures : réseau privé, liste blanche, RBAC, authentification anonyme désactivée.",
 "a": "Ce sont les ports les plus critiques d'un cluster :\n"
      "- 6443, l'API Kubernetes : qui la contrôle contrôle tout le cluster (créer des pods privilégiés, lire les Secrets). Elle exige normalement une authentification, mais l'exposer ouvre la porte à la force brute sur les jetons, aux failles non corrigées et aux erreurs de RBAC (un `system:anonymous` lié à un rôle trop large).\n"
      "- 10250, l'API du kubelet sur chaque nœud : si l'authentification anonyme est activée (`--anonymous-auth=true` avec `authorization-mode=AlwaysAllow`), on peut exécuter des commandes dans n'importe quel pod via /exec ou /run. C'est un grand classique des prises de contrôle de clusters et du minage de cryptomonnaie.\n"
      "- 2379 et 2380, etcd : la base qui contient tout l'état du cluster, Secrets compris. Elle ne doit jamais être joignable hors des nœuds du plan de contrôle.\n"
      "- 10255 (kubelet en lecture seule, ancien) et 30000 à 32767 (NodePort) : à vérifier aussi.\n"
      "Mesures : limiter ces ports aux adresses des nœuds et des administrateurs (pare-feu, groupes de sécurité), administrer via VPN ou bastion, désactiver l'authentification anonyme du kubelet (`authentication.anonymous.enabled: false`, `authorization.mode: Webhook`), appliquer un RBAC minimal, et chiffrer les Secrets dans etcd. Un scan de l'extérieur de chaque IP de nœud montre tout de suite ce qui fuit."},

{"q": ["Comment fonctionne une attaque par force brute SSH et comment s'en protéger ?", "fail2ban c koi", "Des milliers de tentatives de connexion SSH dans mes logs, que faire ?", "Comment fonctionne fail2ban ?"],
 "think": "La force brute SSH est un bruit de fond permanent : des robots essaient des listes d'identifiants. fail2ban lit les journaux et bannit les IP au pare-feu. Mais la vraie défense est la clé seule : le mot de passe ne sert plus. J'explique la configuration et ses limites (attaques distribuées).",
 "a": "Tout serveur SSH joignable reçoit des milliers de tentatives par jour : des robots essaient des listes d'identifiants (root/123456, admin/admin, ubuntu/ubuntu…). C'est du bruit de fond, pas une attaque ciblée. Le danger, ce sont les mots de passe faibles.\n"
      "Défenses, par ordre d'efficacité :\n"
      "1. Désactiver l'authentification par mot de passe (`PasswordAuthentication no`) : la force brute devient inutile, aucun mot de passe ne sera accepté.\n"
      "2. Restreindre l'accès au port, par liste blanche d'IP ou par VPN : les robots ne voient plus rien.\n"
      "3. fail2ban : il lit les journaux (`/var/log/auth.log` ou journald), repère les échecs et bannit temporairement l'IP au pare-feu. Par exemple, dans `/etc/fail2ban/jail.local` :\n"
      "   `[sshd]`\n"
      "   `enabled = true`\n"
      "   `maxretry = 5`\n"
      "   `findtime = 10m`\n"
      "   `bantime = 1h`\n"
      "   Pour voir l'état : `fail2ban-client status sshd`.\n"
      "fail2ban a une limite : les réseaux de machines zombies répartissent les essais sur des milliers d'IP, chacune sous le seuil. Il réduit le bruit, mais ne remplace pas les points 1 et 2. Attention aussi à ne pas vous bannir vous-même : ajoutez votre IP dans `ignoreip`."},

{"q": ["C'est quoi une attaque DDoS ?", "Comment se protéger d'un DDoS ?", "ddos amplification c koi", "Différence entre DoS et DDoS ?"],
 "think": "Les familles d'attaques : volumétriques (amplification UDP, saturation du lien), protocolaires (SYN flood, épuisement des tables d'états), applicatives (couche 7, requêtes HTTP coûteuses). La défense dépend de la couche : capacité en amont, anycast, nettoyage du trafic, limitation de débit, cache.",
 "a": "Un déni de service (DoS) cherche à rendre un service indisponible ; il est distribué (DDoS) quand il vient de milliers de machines, souvent des objets connectés piratés (Mirai) ou des serveurs loués. Trois familles :\n"
      "1. Volumétrique : saturer le lien. Typiquement par amplification : des requêtes UDP à la source usurpée envoyées à des services qui répondent bien plus gros (DNS ouvert ×50, NTP monlist ×500, memcached jusqu'à ×50 000, SSDP, CLDAP). Aucune règle sur votre serveur n'y peut rien : le tuyau est plein avant d'arriver chez vous. Il faut un filtrage en amont, par l'opérateur ou par un service anti-DDoS de grande capacité.\n"
      "2. Protocolaire : épuiser des tables d'états, comme le SYN flood ou le remplissage de la table conntrack. Parades : SYN cookies, des tables plus grandes, des équipements sans état devant.\n"
      "3. Applicatif (couche 7) : des requêtes HTTP coûteuses (recherches, pages non mises en cache), en apparence légitimes, ou des attaques de protocole comme HTTP/2 Rapid Reset. Parades : cache, limitation de débit par IP ou par session (`limit_req` dans nginx), défis, pare-feu applicatif.\n"
      "Ne pas devenir une arme vous-même : pas de résolveur DNS ouvert, pas de memcached ni de SSDP exposés, et le filtrage des sources usurpées (BCP 38) si vous êtes opérateur."},

{"q": ["C'est quoi une attaque de l'homme du milieu ?", "Comment fonctionne un MITM ?", "man in the middle c koi", "Le Wi-Fi public est-il dangereux ?"],
 "think": "L'homme du milieu : l'attaquant se place entre les deux parties (usurpation ARP, faux point d'accès, faux DHCP ou DNS, détournement BGP) et lit ou modifie le trafic. Défense : l'authentification cryptographique de bout en bout (TLS validé, SSH known_hosts), HSTS, et ne jamais ignorer les alertes de certificat.",
 "a": "Dans une attaque de l'homme du milieu (MITM), l'attaquant s'intercale entre deux parties qui croient se parler directement, et lit ou modifie le trafic. Les moyens de se placer au milieu :\n"
      "- sur le réseau local : usurpation ARP, faux serveur DHCP ou fausse annonce de routeur IPv6, qui font de l'attaquant la passerelle ;\n"
      "- en Wi-Fi : un faux point d'accès portant le même nom que le vrai (evil twin) ;\n"
      "- par le DNS : un résolveur empoisonné ou contrôlé ;\n"
      "- à l'échelle d'Internet : un détournement BGP.\n"
      "La défense ne consiste pas à empêcher toute interception, ce qui est impossible, mais à la rendre inutile grâce à l'authentification cryptographique :\n"
      "- TLS avec un certificat validé : l'attaquant ne peut pas présenter un certificat valide pour le domaine, et le navigateur alerte ;\n"
      "- HSTS : empêche la rétrogradation de HTTPS vers HTTP (SSLstrip) ;\n"
      "- SSH : la vérification de la clé d'hôte (known_hosts). L'alerte « REMOTE HOST IDENTIFICATION HAS CHANGED » est exactement cette défense qui se déclenche : ne la contournez pas sans vérifier.\n"
      "Sur un Wi-Fi public aujourd'hui, le trafic HTTPS reste protégé. Le risque vient des alertes de certificat qu'on accepte, des applications qui ne valident pas les certificats et du trafic en clair. Un VPN ajoute une couche de protection."},

{"q": ["Quels sont les principes de base pour sécuriser un serveur exposé sur Internet ?", "Checklist sécurité serveur Linux", "comment securiser mon vps", "Par quoi commencer pour sécuriser un serveur ?"],
 "think": "Checklist par ordre d'impact : connaître la surface (scan externe), réduire (fermer, écouter en local), pare-feu par défaut en refus, SSH par clés, mises à jour automatiques, moindre privilège, sauvegardes testées, surveillance des journaux. Je reste concret.",
 "a": "Dans l'ordre de ce qui rapporte le plus :\n"
      "1. Savoir ce qui est exposé : scannez votre serveur depuis l'extérieur, en TCP et en UDP, en IPv4 et en IPv6 (par exemple `tcpcat -sV --ai votre-ip`), et comparez avec `ss -tulpn` sur la machine. Tout ce qui écoute sans nécessité est une cible.\n"
      "2. Réduire la surface : faire écouter les bases de données, Redis, les panneaux d'administration et les API internes sur 127.0.0.1 ou sur le réseau privé ; arrêter les services inutiles.\n"
      "3. Mettre un pare-feu en refus par défaut en entrée, ouvrir seulement les ports publics (80, 443…), et réserver l'administration à des IP de confiance ou à un VPN. Attention aux ports publiés par Docker, qui contournent UFW.\n"
      "4. SSH : clés uniquement, root interdit, fail2ban.\n"
      "5. Mises à jour de sécurité automatiques : `unattended-upgrades` sous Debian et Ubuntu, `dnf-automatic` sous Fedora et RHEL. La plupart des compromissions exploitent des failles déjà corrigées.\n"
      "6. Moindre privilège : un utilisateur par service, pas de conteneurs `--privileged`, pas de secrets dans le code.\n"
      "7. Sauvegardes chiffrées, hors du serveur, et restauration testée : c'est votre assurance contre les rançongiciels.\n"
      "8. Surveillance : journaux centralisés, alertes sur les nouvelles ouvertures de ports (un scan planifié qu'on compare à une référence)."},

{"q": ["C'est quoi un IDS et un IPS ?", "Suricata vs Snort", "detection d'intrusion reseau c koi"],
 "think": "Un IDS détecte et alerte, un IPS bloque en ligne. Il fonctionne par signatures ou par anomalies, en réseau (NIDS) ou sur l'hôte (HIDS). Suricata (multi-thread, analyse des protocoles), Snort, Zeek (journalisation). Limites : le trafic chiffré, les faux positifs.",
 "a": "Un IDS (système de détection d'intrusion) observe le trafic ou l'activité et alerte ; un IPS (système de prévention) est placé en coupure et bloque ce qu'il juge malveillant.\n"
      "- Sur le réseau (NIDS) : il analyse une copie du trafic (port miroir ou TAP). Suricata est multi-thread, décode les protocoles (HTTP, TLS, DNS, SMB) et utilise des règles compatibles avec Snort. Snort est l'historique. Zeek, lui, ne cherche pas de signatures : il produit des journaux très riches (connexions, requêtes DNS, empreintes TLS JA3/JA4) pour la chasse aux menaces.\n"
      "- Sur l'hôte (HIDS) : Wazuh ou OSSEC surveillent les fichiers, les journaux et les processus.\n"
      "Deux méthodes : les signatures (motifs d'attaques connues, efficaces mais aveugles au nouveau) et les anomalies (écart à la normale, avec plus de faux positifs).\n"
      "Limites : la majorité du trafic est chiffrée, donc le NIDS ne voit que les métadonnées (SNI, certificats, tailles, empreintes) à moins de déchiffrer. Un IPS mal réglé bloque du trafic légitime. Et un scan de ports lent et réparti passe sous la plupart des seuils de détection."},

{"q": ["Comment fonctionne un scan de ports et est-ce légal ?", "Ai-je le droit de scanner un serveur ?", "scanner un site c'est illégal ?", "Scanner un réseau, quelles règles ?"],
 "think": "Cadre légal en France : l'article 323-1 du Code pénal (accès frauduleux) et le 323-3-1 (détenir ou mettre à disposition un outil sans motif légitime). Un scan sans autorisation peut être poursuivi, et chez l'hébergeur il viole presque toujours les conditions d'utilisation. Règle : ses propres machines, ou une autorisation écrite avec un périmètre défini.",
 "a": "Techniquement, un scan de ports envoie des paquets vers chaque port pour voir lesquels répondent. C'est une reconnaissance, pas une intrusion, mais le cadre légal reste strict.\n"
      "En France, l'article 323-1 du Code pénal punit l'accès ou le maintien frauduleux dans un système. L'article 323-3-1 punit le fait de détenir ou d'utiliser sans motif légitime un outil conçu pour les atteintes aux systèmes. Un scan non autorisé, surtout suivi de tentatives d'accès, peut tomber sous ces textes. Il viole aussi presque toujours les conditions d'utilisation de votre hébergeur et de celui de la cible, ce qui peut entraîner une suspension du compte. D'autres pays ont des règles comparables (le Computer Fraud and Abuse Act aux États-Unis, le Computer Misuse Act au Royaume-Uni).\n"
      "La règle pratique :\n"
      "- scannez vos propres machines, ou celles pour lesquelles vous avez une autorisation écrite, avec un périmètre précis (adresses, dates, types de tests) : c'est le principe d'un pentest ;\n"
      "- pour vous entraîner, utilisez des cibles prévues pour cela : scanme.nmap.org (avec modération), ou vos propres machines virtuelles et laboratoires ;\n"
      "- tcpcat propose un fichier de périmètre (`--scope-file`) et un journal d'audit (`--audit-log`) pour prouver que vous êtes resté dans le cadre."},

{"q": ["Comment trouver quel processus écoute sur un port ?", "Quelle commande pour voir les ports ouverts sur ma machine ?", "netstat ss lsof", "voir les ports en écoute linux"],
 "think": "Sur la machine : ss -tulpn sous Linux (netstat est obsolète), lsof -i sous macOS ou Linux, et la différence entre 0.0.0.0, 127.0.0.1 et [::]. Je rappelle que l'écoute locale ne dit pas ce qui est joignable de l'extérieur.",
 "a": "Sous Linux, utilisez `ss` (netstat est obsolète) :\n"
      "- `sudo ss -tulpn` : les sockets TCP (t) et UDP (u) en écoute (l), avec les numéros plutôt que les noms (n) et le processus propriétaire (p, ce qui demande root) ;\n"
      "- `sudo ss -ltnp 'sport = :5432'` : qui écoute sur le port 5432.\n"
      "Sous macOS : `sudo lsof -nP -iTCP -sTCP:LISTEN`, ou `lsof -nP -i :8080` pour un port précis.\n"
      "Lisez bien l'adresse locale :\n"
      "- `127.0.0.1:6379` ou `[::1]:6379` : seulement depuis la machine elle-même, c'est bien pour une base de données ;\n"
      "- `0.0.0.0:6379` : toutes les interfaces IPv4, donc potentiellement Internet ;\n"
      "- `*:6379` ou `[::]:6379` : toutes les interfaces, souvent IPv4 et IPv6 à la fois.\n"
      "Une écoute sur 0.0.0.0 ne veut pas dire que le port est joignable : le pare-feu, le NAT ou le groupe de sécurité du fournisseur peuvent le bloquer. À l'inverse, Docker peut rendre un port joignable malgré UFW. La seule vérité est un scan depuis l'extérieur. `tcpcat inventory` puis `tcpcat explain` croisent justement les deux vues : quel processus, unité systemd ou conteneur est derrière chaque port vu ouvert."},

{"q": ["Comment utiliser tcpdump ?", "Capturer le trafic réseau en ligne de commande", "tcpdump exemples", "Comment voir les paquets qui arrivent sur un port ?"],
 "think": "tcpdump : -i pour l'interface, -n sans résolution, des filtres BPF (host, port, tcp[tcpflags]), -w pour écrire un pcap à ouvrir dans Wireshark, -c, -s. Exemples concrets : voir les SYN qui arrivent, le DNS, les poignées de main.",
 "a": "tcpdump capture les paquets avec des filtres BPF. Les options de base : `-i eth0` (interface, `any` pour toutes), `-n` (pas de résolution de noms ni de ports, plus rapide et plus lisible), `-c 100` (s'arrêter après 100 paquets), `-w fichier.pcap` (enregistrer pour Wireshark), `-A` ou `-X` (afficher le contenu).\n"
      "Exemples :\n"
      "- `sudo tcpdump -ni eth0 port 443` : tout le trafic du port 443 ;\n"
      "- `sudo tcpdump -ni any 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0'` : seulement les SYN, donc les tentatives de connexion (pratique pour voir qui vous scanne) ;\n"
      "- `sudo tcpdump -ni eth0 udp port 53` : les requêtes et réponses DNS ;\n"
      "- `sudo tcpdump -ni eth0 host 203.0.113.5 and not port 22` : un hôte, sans votre propre session SSH ;\n"
      "- `sudo tcpdump -ni eth0 icmp` : les ping, les erreurs et les « fragmentation nécessaire » ;\n"
      "- `sudo tcpdump -ni eth0 -w capture.pcap port 5432` : enregistrer pour l'analyser dans Wireshark.\n"
      "Pour diagnostiquer un service injoignable : si les SYN arrivent mais qu'aucun SYN-ACK ne repart, c'est le service ou le pare-feu local ; si rien n'arrive, le blocage est en amont (fournisseur, groupe de sécurité, routage)."},
]
