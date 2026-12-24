"""A second set for the checker, written after vint/claims.py and vint/describes.py were frozen: first-pass score only.
Written by an AI for evaluation only: NEVER train on it.

    python eval/build_checker2.py > eval/checker2.jsonl
"""
import json

T = [
    ("fr", "À quoi sert NTP ?", "NTP met les horloges des machines à la même heure. Les serveurs sont organisés en niveaux, du plus précis au moins précis.", "NTP transfère des fichiers entre machines. Il faut un identifiant et un mot de passe pour déposer un fichier."),
    ("fr", "Comment fonctionne EIGRP ?", "EIGRP garde les routes apprises de ses voisins et une route de secours prête à servir. Il compare les chemins selon le débit et le délai.", "EIGRP inonde toute la zone avec l'état de chaque lien. Chaque routeur calcule ensuite l'arbre avec Dijkstra."),
    ("fr", "C'est quoi un pare-feu ?", "Un pare-feu laisse passer ou bloque le trafic selon des règles. Il se place souvent entre le réseau interne et Internet.", "Un pare-feu accélère le trafic en gardant les pages en cache. Il se place dans l'écran de chaque ordinateur."),
    ("fr", "À quoi sert IPsec ?", "IPsec protège les paquets IP entre deux points : il vérifie d'où ils viennent et peut les chiffrer. On s'en sert pour relier deux sites.", "IPsec distribue des adresses aux machines du réseau. Chaque adresse est prêtée pour une durée limitée."),
    ("fr", "C'est quoi MPLS ?", "MPLS colle une étiquette sur chaque paquet à l'entrée du réseau. Les routeurs suivants regardent l'étiquette au lieu de chercher l'adresse.", "MPLS trouve l'adresse MAC à partir de l'adresse IP. La machine concernée répond à la diffusion."),
    ("fr", "À quoi sert RADIUS ?", "RADIUS centralise l'identification : l'équipement demande au serveur si la personne a le droit d'entrer, et le serveur répond oui ou non.", "RADIUS transporte la voix en temps réel. Les paquets portent un horodatage pour être rejoués au bon rythme."),
    ("fr", "C'est quoi un proxy ?", "Un proxy fait les demandes à la place des machines. Il peut filtrer les sites et garder des réponses pour les réutiliser.", "Un proxy répète le signal électrique d'un câble pour aller plus loin. Il ne lit jamais les demandes."),
    ("fr", "À quoi sert IMAP ?", "IMAP permet de lire ses messages en les laissant sur le serveur. On retrouve ainsi la même boîte sur le téléphone et l'ordinateur.", "IMAP envoie les messages d'un serveur à l'autre. Il sert à relayer le courrier vers le domaine du destinataire."),
    ("fr", "À quoi sert LDAP ?", "LDAP interroge un annuaire où sont rangés les comptes et les groupes. Beaucoup de logiciels s'en servent pour vérifier une connexion.", "LDAP synchronise l'heure des machines. Les horloges les plus précises sont tout en haut."),
    ("fr", "Comment fonctionne un tunnel GRE ?", "GRE met un paquet entier dans un autre pour lui faire traverser un réseau. Il ne chiffre rien : on l'associe à IPsec si besoin.", "GRE chiffre chaque paquet avec une clé échangée au départ. Il vérifie l'identité du site par un certificat."),
    ("fr", "Quelle est la différence entre un switch et un routeur ?", "Un switch relie les machines d'un même réseau grâce aux adresses MAC. Un routeur fait passer les paquets d'un réseau à un autre grâce aux adresses IP.", "Un routeur relie les machines d'un même réseau grâce aux adresses MAC. Un switch fait passer les paquets d'un réseau à un autre grâce aux adresses IP."),
    ("fr", "C'est quoi HTTPS ?", "HTTPS, c'est HTTP dans un canal protégé par TLS. Une personne qui écoute le réseau ne peut pas lire la page.", "HTTPS, c'est HTTP sans aucune protection. Une personne qui écoute le réseau peut lire la page."),
    ("en", "How does OSPF work?", "Each router tells the others in its area which links it has and what they cost. They all end up with the same map and work out the cheapest way themselves.", "Each router sends its whole table every 30 seconds and counts hops. Past 15 hops the destination is dropped."),
    ("en", "What is DHCP for?", "DHCP hands a new machine its address and settings so nobody has to type them in. The address is lent for a while and can be renewed.", "DHCP turns names into addresses. The answers are kept for a while and can be looked up again."),
    ("en", "What is ARP for?", "ARP finds which hardware address goes with an IP address on the local network. The owner of the address answers.", "ARP finds which server receives the mail of a domain. The server with the lowest preference answers."),
    ("en", "How does BGP work?", "BGP lets networks run by different organisations tell each other which addresses they can reach. Each one applies its own policy to choose.", "BGP lets switches block spare links to avoid loops. The switch with the lowest identifier becomes the root."),
    ("en", "What is Telnet?", "Telnet opens a remote session in plain text, passwords included, which is why SSH replaced it.", "Telnet opens a remote session in an encrypted channel, with keys instead of passwords, which is why it replaced SSH."),
    ("en", "What is SIP used for?", "SIP sets up, changes and ends calls over IP. The voice itself travels with another protocol, usually RTP.", "SIP copies files between disks over IP. The files themselves are split into blocks and checked."),
    ("en", "What is anycast?", "With anycast, several servers share one address and the network takes each user to the nearest one.", "With anycast, one server has several addresses and each user receives all the traffic sent to the others."),
    ("en", "What is a CDN?", "A CDN keeps copies of a site close to its visitors, so pages load faster and the original server has less to do.", "A CDN gives each computer of an office its address, so that nobody has to configure it by hand."),
]
if __name__ == "__main__":
    for i, (lang, q, good, bad) in enumerate(T, 1):
        print(json.dumps({"id": f"d{i:02d}", "question": q, "right": good, "wrong": bad, "lang": lang}, ensure_ascii=False))
