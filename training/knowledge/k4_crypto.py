"""HTTP, TLS, PKI, SSH, cryptography, post-quantum (French training data)."""

K = [
{"q": ["Comment fonctionne une poignée de main TLS 1.3 ?", "Explique le handshake TLS.", "tls 1.3 vs 1.2", "Qu'est-ce qui a changé avec TLS 1.3 ?"],
 "think": "TLS 1.3 (RFC 8446) : 1 aller-retour, ClientHello avec key_share (ECDHE X25519), ServerHello, puis tout est chiffré (certificat compris). Suppressions : RSA statique, CBC, RC4, SHA-1, renégociation. Confidentialité persistante obligatoire. 0-RTT et son risque de rejeu.",
 "a": "Avec TLS 1.3 (RFC 8446), la poignée de main ne prend qu'un aller-retour :\n"
      "1. ClientHello : le client annonce ses suites de chiffrement, son SNI (le nom du site) et envoie d'emblée sa part d'échange de clés (key_share), en général une clé éphémère X25519.\n"
      "2. ServerHello : le serveur choisit une suite et répond avec sa propre part. Les deux côtés calculent le secret partagé (ECDHE), et tout ce qui suit est chiffré : le certificat, sa signature (CertificateVerify) et le Finished.\n"
      "3. Le client vérifie le certificat et la signature, envoie son Finished, et les données applicatives circulent.\n"
      "Par rapport à TLS 1.2 :\n"
      "- un aller-retour au lieu de deux ;\n"
      "- le certificat du serveur est chiffré ;\n"
      "- l'échange de clés RSA statique est supprimé, donc la confidentialité persistante est obligatoire : voler la clé privée plus tard ne déchiffre pas le passé ;\n"
      "- seules 5 suites AEAD restent (AES-GCM, ChaCha20-Poly1305, AES-CCM) : CBC, RC4, 3DES, SHA-1 et la renégociation disparaissent.\n"
      "Le mode 0-RTT permet d'envoyer des données dès la reprise d'une session, mais ces données peuvent être rejouées : il ne faut l'accepter que pour des requêtes sans effet (GET idempotents).\n"
      "Pour tester un serveur : `openssl s_client -connect site:443 -tls1_3`."},

{"q": ["Comment fonctionnent les certificats et la PKI ?", "C'est quoi une autorité de certification ?", "chaine de certificats c koi", "Comment le navigateur vérifie un certificat ?"],
 "think": "PKI : le certificat X.509 lie une clé publique à un nom, signé par une AC. Chaîne : feuille, intermédiaire(s), racine dans le magasin de confiance. Vérifications : signature, dates, nom (SAN), usage, révocation, Certificate Transparency.",
 "a": "Un certificat X.509 (RFC 5280) dit : « cette clé publique appartient à ce nom », et cette affirmation est signée par une autorité de certification (AC). Le navigateur vérifie :\n"
      "1. La chaîne : le certificat du site (la feuille) est signé par une AC intermédiaire, elle-même signée par une AC racine présente dans le magasin de confiance du système ou du navigateur. Le serveur doit envoyer la feuille et les intermédiaires ; une chaîne incomplète est une erreur fréquente, qui passe sur un navigateur et échoue sur curl.\n"
      "2. La signature de chaque maillon, et les dates de validité.\n"
      "3. Le nom : le domaine visité doit figurer dans l'extension SAN (Subject Alternative Name). Le champ CN n'est plus utilisé, et un joker *.exemple.fr ne couvre qu'un seul niveau.\n"
      "4. L'usage de la clé (serverAuth) et les contraintes de l'AC.\n"
      "5. La révocation : OCSP ou CRL. Let's Encrypt a abandonné OCSP en 2025 au profit des CRL, et les navigateurs utilisent leurs propres listes agrégées.\n"
      "6. Certificate Transparency : chaque certificat public doit être inscrit dans des journaux publics. Vous pouvez donc surveiller tous les certificats émis pour vos domaines (crt.sh).\n"
      "La durée de vie des certificats publics raccourcit selon le calendrier du CA/Browser Forum : 200 jours au plus depuis mars 2026, 100 jours en mars 2027, puis 47 jours en mars 2029. Renouveler automatiquement avec ACME (RFC 8555) devient indispensable."},

{"q": ["C'est quoi la confidentialité persistante ?", "perfect forward secrecy c koi", "Pourquoi l'échange de clés RSA est abandonné ?"],
 "think": "Confidentialité persistante : des clés de session éphémères (ECDHE), donc la compromission de la clé à long terme ne déchiffre pas les sessions passées. Avec l'échange RSA, la clé de session est chiffrée par la clé du serveur : qui enregistre le trafic et vole la clé plus tard déchiffre tout.",
 "a": "Avec l'ancien échange de clés RSA de TLS, le client choisissait le secret de session et l'envoyait chiffré avec la clé publique du certificat. Quiconque enregistrait le trafic, puis obtenait un jour la clé privée du serveur (vol, saisie, faille comme Heartbleed), pouvait déchiffrer toutes les sessions passées.\n"
      "La confidentialité persistante (forward secrecy) repose sur un échange Diffie-Hellman éphémère (DHE, ou ECDHE sur courbes elliptiques). Chaque session génère une paire de clés jetable, et le secret partagé est dérivé puis oublié. La clé du certificat ne sert plus qu'à signer, pour prouver l'identité du serveur, et jamais à chiffrer le secret. Voler cette clé plus tard ne donne rien sur le passé.\n"
      "TLS 1.3 a rendu ce mode obligatoire, et SSH l'utilise depuis toujours. Ce qui menace encore le passé enregistré, c'est l'ordinateur quantique : il casserait Diffie-Hellman lui-même. C'est le scénario « enregistrer maintenant, déchiffrer plus tard », qui motive les échanges de clés post-quantiques hybrides déployés aujourd'hui."},

{"q": ["Comment fonctionne SSH ?", "Explique l'architecture SSH.", "ssh c koi en detail", "Que se passe-t-il quand je me connecte en SSH ?"],
 "think": "SSH (RFC 4251-4254) : couche transport (échange de versions, KEXINIT, échange de clés, clé d'hôte, chiffrement), couche authentification (clé publique, mot de passe, clavier interactif), couche connexion (canaux : shell, exec, sftp, redirections). Je cite le TOFU et known_hosts.",
 "a": "SSH est formé de trois couches :\n"
      "1. Transport (RFC 4253) :\n"
      "   - les deux côtés échangent leur bannière de version (`SSH-2.0-OpenSSH_9.6`) ;\n"
      "   - ils envoient leurs listes d'algorithmes (KEXINIT) : échange de clés, type de clé d'hôte, chiffrement, MAC, compression ;\n"
      "   - un échange de clés éphémère (curve25519, ou hybride post-quantique comme mlkem768x25519-sha256) produit le secret de session ;\n"
      "   - le serveur signe l'échange avec sa clé d'hôte, et le client compare celle-ci à ~/.ssh/known_hosts. À la première connexion, il vous demande de valider l'empreinte : c'est le TOFU, « confiance à la première utilisation ».\n"
      "2. Authentification (RFC 4252), dans le tunnel chiffré : par clé publique (le client signe un défi avec sa clé privée, et le serveur vérifie avec authorized_keys), par mot de passe, ou en clavier interactif (codes à usage unique, par exemple).\n"
      "3. Connexion (RFC 4254) : plusieurs canaux multiplexés dans le même tunnel. Une session shell, une commande (exec), le sous-système sftp, des redirections de ports (-L, -R, -D) ou l'agent.\n"
      "Pour voir tout cela en direct : `ssh -vv utilisateur@hôte`. On y lit les algorithmes négociés, et la clé essayée pour l'authentification."},

{"q": ["Comment sécuriser un serveur SSH ?", "Durcissement sshd_config ?", "securiser ssh exposé internet", "Quelles bonnes pratiques pour SSH ?"],
 "think": "Durcissement SSH : clés seulement, pas de root, utilisateurs autorisés, fail2ban ou limitation de débit, pare-feu par IP ou VPN, mises à jour, algorithmes modernes, MFA si possible. Je donne un sshd_config concret, et le test avant de fermer la session.",
 "a": "Les mesures qui comptent, par ordre d'efficacité :\n"
      "1. Authentification par clé uniquement. Dans un fichier `/etc/ssh/sshd_config.d/00-durcissement.conf` :\n"
      "   `PasswordAuthentication no`\n"
      "   `KbdInteractiveAuthentication no`\n"
      "   `PermitRootLogin no` (ou `prohibit-password`)\n"
      "   `AllowUsers admin deploy`\n"
      "   Préférez les clés Ed25519 (`ssh-keygen -t ed25519`), protégées par une phrase de passe, ou des clés matérielles FIDO2 (`-t ed25519-sk`).\n"
      "2. Réduire qui peut joindre le port : une liste blanche d'IP au pare-feu, ou SSH accessible seulement via un VPN (WireGuard). C'est l'option la plus forte : un port non joignable ne se fait pas attaquer.\n"
      "3. Freiner la force brute : fail2ban, ou `MaxAuthTries 3` avec `LoginGraceTime 30`.\n"
      "4. Mettre à jour OpenSSH : des failles comme regreSSHion (CVE-2024-6387, une exécution de code à distance avant authentification) ont touché des versions récentes.\n"
      "5. Utiliser des algorithmes modernes, dont l'échange de clés post-quantique (par défaut depuis OpenSSH 10.0).\n"
      "6. Ajouter un second facteur si possible (TOTP via PAM, ou clés FIDO2).\n"
      "Avant de recharger, testez la configuration avec `sshd -t`, puis gardez la session actuelle ouverte et vérifiez la connexion depuis un second terminal. Changer de port réduit le bruit dans les journaux, mais ce n'est pas une sécurité."},

{"q": ["C'est quoi l'échange de clés post-quantique dans SSH ?", "OpenSSH post-quantique c koi ?", "mlkem768x25519 c'est quoi ?", "Pourquoi OpenSSH affiche un avertissement post-quantique ?"],
 "think": "Le post-quantique dans SSH : la menace « enregistrer maintenant, déchiffrer plus tard ». Les échanges hybrides combinent un algorithme classique (X25519) et un post-quantique (ML-KEM-768 ou sntrup761), et le secret dépend des deux. Chronologie OpenSSH : sntrup761 dans la liste par défaut en 8.9 et préféré en 9.0, mlkem en 9.9 et par défaut en 10.0, avertissement côté client en 10.1. Je finis par la vérification.",
 "a": "Un ordinateur quantique suffisamment grand casserait, avec l'algorithme de Shor, les échanges Diffie-Hellman classiques (X25519, ECDH, DH). Il n'existe pas encore, mais un adversaire peut enregistrer aujourd'hui des sessions SSH chiffrées et les déchiffrer dans 10 ou 15 ans : c'est le scénario « enregistrer maintenant, déchiffrer plus tard ».\n"
      "D'où les échanges de clés hybrides : on combine X25519 avec un mécanisme post-quantique, et le secret de session dépend des deux. Il faudrait casser les deux pour le retrouver.\n"
      "- sntrup761x25519-sha512 (NTRU Prime) : ajouté à la liste par défaut dans OpenSSH 8.9, préféré par défaut depuis OpenSSH 9.0.\n"
      "- mlkem768x25519-sha256 (ML-KEM, normalisé par le NIST dans FIPS 203) : ajouté dans OpenSSH 9.9, par défaut depuis OpenSSH 10.0.\n"
      "Depuis OpenSSH 10.1, le client affiche un avertissement quand la connexion n'utilise pas d'échange post-quantique.\n"
      "Pour vérifier : `ssh -vv hôte 2>&1 | grep 'kex: algorithm'`, ou un scan tcpcat -sV qui lit la liste KEXINIT du serveur. Pour corriger, mettez OpenSSH à jour. Sur une version 8.9 à 9.8, vous pouvez placer sntrup761x25519-sha512 en tête de KexAlgorithms dans sshd_config, mais n'y mettez jamais mlkem : `sshd -t` refuserait un algorithme inconnu de cette version.\n"
      "Les signatures (clés d'hôte, clés utilisateur) ne sont pas encore post-quantiques. Leur risque est différent : il faudra les casser en direct, pas a posteriori."},

{"q": ["Différence entre chiffrement symétrique et asymétrique ?", "Explique AES et RSA.", "chiffrement symetrique asymetrique c koi", "Comment marche le chiffrement à clé publique ?"],
 "think": "Symétrique : une même clé, rapide (AES, ChaCha20), mais le problème est de partager la clé. Asymétrique : une paire publique/privée, lente, qui sert à l'échange de clés et à la signature (RSA, ECDH, Ed25519). En pratique on combine les deux. J'ajoute les tailles de clés équivalentes et les modes AEAD.",
 "a": "- Chiffrement symétrique : la même clé chiffre et déchiffre. Il est très rapide (AES avec accélération matérielle AES-NI, ChaCha20 sur les processeurs sans AES-NI) et sert à chiffrer les données. Le problème : comment les deux parties obtiennent-elles la même clé sans qu'on l'intercepte ?\n"
      "- Cryptographie asymétrique : une paire de clés, une publique que l'on distribue et une privée que l'on garde. Elle est mille fois plus lente et sert à deux choses :\n"
      "  - l'échange de clés : Diffie-Hellman ou ECDH (X25519) permet à deux parties de calculer un secret commun en échangeant seulement des valeurs publiques ;\n"
      "  - la signature : avec RSA, ECDSA ou Ed25519, le détenteur de la clé privée prouve qu'il a produit un message.\n"
      "Tous les protocoles modernes (TLS, SSH, WireGuard) combinent les deux : asymétrique pour s'authentifier et convenir d'une clé, symétrique pour les données.\n"
      "En chiffrement symétrique, on utilise des modes AEAD qui chiffrent et authentifient d'un coup : AES-GCM ou ChaCha20-Poly1305. Un chiffrement sans authentification (le mode CBC seul, par exemple) laisse un attaquant modifier les données.\n"
      "Équivalences de sécurité approximatives : AES-128 ≈ RSA-3072 ≈ courbe de 256 bits (X25519, P-256). C'est pourquoi les clés à courbes elliptiques sont si courtes."},

{"q": ["C'est quoi une fonction de hachage ?", "Différence entre hachage et chiffrement ?", "Comment stocker des mots de passe ?", "md5 sha256 bcrypt argon2"],
 "think": "Hachage : une empreinte de taille fixe, à sens unique, résistante aux collisions. Ce n'est pas du chiffrement (non réversible). MD5 et SHA-1 sont cassés pour les collisions. Pour les mots de passe, il faut un hachage lent et salé : Argon2id, scrypt, bcrypt. J'ajoute HMAC.",
 "a": "Une fonction de hachage transforme n'importe quelle donnée en une empreinte de taille fixe (256 bits pour SHA-256) :\n"
      "- elle est à sens unique : impossible de retrouver l'entrée ;\n"
      "- elle résiste aux collisions : impossible de trouver deux entrées de même empreinte ;\n"
      "- le moindre changement d'entrée change complètement le résultat.\n"
      "Ce n'est pas du chiffrement : il n'y a pas de clé, et on ne revient pas en arrière.\n"
      "État des lieux : MD5 et SHA-1 sont cassés pour les collisions (SHAttered en 2017 pour SHA-1) et ne doivent plus servir aux signatures. SHA-256, SHA-512, SHA-3 et BLAKE2/3 sont sûrs.\n"
      "Pour les mots de passe, un hachage rapide est une erreur : un GPU calcule des milliards de SHA-256 par seconde. Il faut une fonction lente, salée et coûteuse en mémoire : Argon2id (le premier choix), scrypt, ou à défaut bcrypt. Le sel, aléatoire et propre à chaque compte, empêche les tables précalculées et fait que deux mots de passe identiques n'ont pas la même empreinte.\n"
      "Pour authentifier un message avec une clé partagée, on utilise HMAC (RFC 2104), par exemple HMAC-SHA256. Concaténer clé et message puis hacher expose à des attaques par extension de longueur."},

{"q": ["Quels en-têtes de sécurité HTTP mettre ?", "C'est quoi HSTS ?", "Explique CSP.", "headers securite site web"],
 "think": "En-têtes de sécurité : HSTS (forcer HTTPS), CSP (contre XSS), X-Content-Type-Options, frame-ancestors / X-Frame-Options (clickjacking), Referrer-Policy, Permissions-Policy, attributs des cookies. Je donne des valeurs concrètes.",
 "a": "Les en-têtes qui protègent vraiment :\n"
      "- `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HSTS, RFC 6797) : le navigateur n'utilisera plus que HTTPS pour ce domaine pendant un an, ce qui bloque l'attaque par rétrogradation de SSLstrip. Ajoutez `preload` seulement si tous les sous-domaines sont en HTTPS.\n"
      "- `Content-Security-Policy` : la liste blanche des sources de scripts, de styles et d'images. C'est la meilleure défense en profondeur contre le XSS. Exemple : `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`. Testez d'abord avec `Content-Security-Policy-Report-Only`.\n"
      "- `X-Content-Type-Options: nosniff` : interdit au navigateur de deviner le type d'un fichier.\n"
      "- `frame-ancestors 'none'` dans la CSP, ou l'ancien `X-Frame-Options: DENY` : empêche le clickjacking.\n"
      "- `Referrer-Policy: strict-origin-when-cross-origin` : ne divulgue pas les URL complètes aux autres sites.\n"
      "- `Permissions-Policy` : coupe la caméra, le micro et la géolocalisation si le site n'en a pas besoin.\n"
      "- Cookies de session : `Secure; HttpOnly; SameSite=Lax` (ou `Strict`), contre le vol par script et le CSRF.\n"
      "Inutile, voire contre-productif : `X-XSS-Protection`, abandonné par les navigateurs. Pensez aussi à retirer les en-têtes bavards comme `Server: nginx/1.18.0` ou `X-Powered-By`."},

{"q": ["Quelles sont les différences entre HTTP/1.1, HTTP/2 et HTTP/3 ?", "http2 c'est quoi la différence", "Pourquoi HTTP/2 est plus rapide ?"],
 "think": "HTTP/1.1 : texte, une requête à la fois par connexion, d'où plusieurs connexions. HTTP/2 : binaire, flux multiplexés, compression des en-têtes HPACK, mais blocage en tête de file sur TCP. HTTP/3 : sur QUIC, sans ce blocage. La sémantique est la même partout (RFC 9110).",
 "a": "Les trois versions partagent la même sémantique (RFC 9110) : méthodes, codes de statut, en-têtes. Seule change la façon de la transporter.\n"
      "- HTTP/1.1 (RFC 9112) : un protocole texte. Une connexion ne traite qu'une requête à la fois ; le pipelining existe mais n'a jamais été utilisable. Les navigateurs ouvrent donc environ 6 connexions par site, et les sites trichaient avec des sprites, la concaténation et le partage de domaines.\n"
      "- HTTP/2 (RFC 9113) : un protocole binaire. De nombreux flux sont multiplexés sur une seule connexion TCP, les en-têtes sont compressés (HPACK) et les flux ont des priorités. En pratique, il fonctionne sur TLS avec négociation ALPN (h2). Sa limite : une perte de segment TCP bloque tous les flux (blocage en tête de file au niveau TCP). Il a aussi apporté de nouvelles attaques, comme Rapid Reset (CVE-2023-44487), un déni de service par annulation massive de flux.\n"
      "- HTTP/3 (RFC 9114) : HTTP/2 transposé sur QUIC, donc sur UDP. Chaque flux gère ses propres pertes, la connexion s'établit plus vite (TLS 1.3 intégré) et survit à un changement de réseau. Les en-têtes sont compressés avec QPACK.\n"
      "Pour voir la version utilisée : `curl -sI --http2 https://site` ou `curl --http3`, et l'onglet Réseau du navigateur (colonne Protocole)."},

{"q": ["Comment fonctionne WireGuard ?", "WireGuard vs OpenVPN vs IPsec ?", "c koi wireguard", "Quel VPN choisir pour accéder à mes serveurs ?"],
 "think": "WireGuard : petit code, cryptographie fixe (Noise IK, Curve25519, ChaCha20-Poly1305, BLAKE2s), UDP, routage par clés publiques (cryptokey routing), silencieux face aux paquets non authentifiés. Comparaison avec OpenVPN (TLS, flexible, plus lent) et IPsec/IKEv2 (standard, natif, complexe).",
 "a": "WireGuard est un VPN moderne, intégré au noyau Linux depuis la version 5.6 :\n"
      "- Il fait environ 4 000 lignes de code, contre des centaines de milliers pour OpenVPN ou IPsec : facile à auditer.\n"
      "- Sa cryptographie est fixe, sans négociation : cadre Noise (motif IK), Curve25519 pour l'échange, ChaCha20-Poly1305 pour les données, BLAKE2s pour le hachage. Il n'y a pas de suite faible à désactiver, mais il faut une nouvelle version du protocole si un algorithme tombe. Une clé pré-partagée optionnelle ajoute une protection post-quantique symétrique.\n"
      "- Chaque pair est identifié par sa clé publique, et ses AllowedIPs servent à la fois de table de routage et de filtre (cryptokey routing).\n"
      "- Il fonctionne en UDP sur un seul port (souvent 51820) et ne répond à rien qui ne soit pas authentifié : un scanner ne voit pas qu'il est là.\n"
      "Comparaison :\n"
      "- OpenVPN repose sur TLS. Il est très flexible (TCP ou UDP, port 443, authentification par certificats ou par identifiants), mais plus lent, car il tourne en espace utilisateur.\n"
      "- IPsec avec IKEv2 est le standard des équipements réseau et des systèmes (natif sous Windows, macOS, iOS), mais complexe à configurer correctement.\n"
      "Pour administrer vos serveurs, WireGuard est le choix le plus simple et le plus sûr. Ouvrez seulement son port UDP, et ne laissez SSH et les interfaces d'administration joignables que depuis l'adresse du tunnel."},
]
