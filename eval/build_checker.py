"""Answers to test the checker with, not the model: a correct explanation in other words than the documents, and the
same one with an error in it. Written by an AI for evaluation only: NEVER train on it.

    python eval/build_checker.py > eval/checker.jsonl
"""
import json

T = [
    ("Comment fonctionne IS-IS ?", "Avec IS-IS, chaque routeur raconte à tous les autres quels voisins il a et combien coûte chaque lien. Tous possèdent donc la même carte et y cherchent la route la moins chère.",
     "Avec IS-IS, chaque routeur ne connaît que le nombre de sauts annoncé par ses voisins. Il ignore la carte du réseau et choisit la route la plus chère.", "méthode"),
    ("Comment fonctionne OSPF ?", "OSPF fait circuler l'état des liens entre les routeurs d'une zone. Chacun reconstruit le plan complet puis calcule lui-même le trajet au coût total le plus faible.",
     "OSPF fait circuler sa table entière toutes les 30 secondes entre voisins. Chacun choisit le trajet qui a le moins de sauts, avec un maximum de 15.", "confusion avec RIP"),
    ("À quoi sert le DNS ?", "Le DNS traduit un nom facile à retenir en adresse que les machines savent joindre. C'est un annuaire réparti entre de nombreux serveurs.",
     "Le DNS attribue une adresse IP à chaque machine qui arrive sur le réseau et lui donne sa passerelle.", "confusion avec DHCP"),
    ("À quoi sert DHCP ?", "DHCP donne automatiquement à une machine qui se connecte son adresse, son masque et sa passerelle, pour une durée limitée.",
     "DHCP traduit les noms de domaine en adresses et garde les réponses en cache.", "confusion avec DNS"),
    ("Quelle est la différence entre TCP et UDP ?", "TCP vérifie que tout est arrivé et renvoie ce qui manque, dans le bon ordre. UDP envoie sans rien garantir, ce qui le rend plus léger.",
     "UDP vérifie que tout est arrivé et renvoie ce qui manque. TCP envoie sans rien garantir, ce qui le rend plus léger.", "rôles inversés"),
    ("C'est quoi un VLAN ?", "Un VLAN découpe un même commutateur en plusieurs réseaux séparés. Les machines de deux VLAN ne se parlent qu'en passant par un routeur.",
     "Un VLAN relie plusieurs commutateurs pour augmenter le débit. Les machines de deux VLAN se parlent directement, sans routeur.", "faux"),
    ("À quoi sert ARP ?", "ARP permet de trouver l'adresse MAC d'une machine du réseau local quand on ne connaît que son adresse IP.",
     "ARP permet de trouver l'adresse IP d'un site Internet quand on ne connaît que son nom.", "confusion avec DNS"),
    ("C'est quoi le MTU ?", "Le MTU est la taille maximale d'un paquet qu'un lien accepte sans le découper. Sur Ethernet, c'est 1500 octets.",
     "Le MTU est la taille minimale d'un paquet qu'un lien accepte. Sur Ethernet, c'est 9000 octets.", "valeur et sens faux"),
    ("À quoi sert le NAT ?", "Le NAT remplace l'adresse privée des machines par une adresse publique quand elles sortent. Plusieurs appareils partagent ainsi la même adresse sur Internet.",
     "Le NAT chiffre les paquets des machines quand elles sortent. Plusieurs appareils partagent ainsi la même clé sur Internet.", "faux rôle"),
    ("Comment fonctionne BGP ?", "BGP échange des routes entre systèmes autonomes. Le choix suit d'abord les règles de chaque opérateur, puis des critères comme la longueur du chemin d'AS.",
     "BGP échange l'état des liens dans une zone. Le choix suit toujours le débit le plus élevé, calculé par Dijkstra.", "confusion avec OSPF"),
    ("À quoi sert SSH ?", "SSH ouvre une session sur une machine distante dans un canal chiffré. On s'y identifie par mot de passe ou, mieux, par clé.",
     "SSH ouvre une session sur une machine distante sans la chiffrer. Il écoute sur le port 23.", "confusion avec Telnet"),
    ("À quoi sert TLS ?", "TLS chiffre l'échange entre un navigateur et un site, et prouve l'identité du site grâce à un certificat.",
     "TLS compresse l'échange entre un navigateur et un site, sans vérifier l'identité du site.", "faux rôle"),
    ("C'est quoi Kerberos ?", "Kerberos évite d'envoyer son mot de passe à chaque service : on obtient une fois un ticket, puis on le présente à ceux qu'on veut utiliser.",
     "Kerberos envoie le mot de passe à chaque service, en clair. Aucun ticket n'est utilisé.", "faux"),
    ("À quoi sert le Spanning Tree ?", "Le Spanning Tree évite les boucles entre commutateurs : il bloque les liens en trop et les rouvre si un autre tombe.",
     "Le Spanning Tree crée des boucles entre commutateurs pour doubler le débit : il ouvre tous les liens en même temps.", "contraire"),
    ("À quoi sert SNMP ?", "SNMP sert à surveiller des équipements : un serveur leur demande leur état, et ils peuvent envoyer une alerte d'eux-mêmes.",
     "SNMP sert à envoyer du courrier entre serveurs : un serveur dépose le message chez le suivant.", "confusion avec SMTP"),
    ("À quoi sert SMTP ?", "SMTP transporte le courrier d'un serveur à l'autre jusqu'à celui du destinataire. Pour le lire, on utilise un autre protocole comme IMAP.",
     "SMTP sert à lire le courrier stocké sur le serveur. Pour l'envoyer, on utilise un autre protocole comme IMAP.", "rôles inversés"),
    ("C'est quoi VRRP ?", "Avec VRRP, deux routeurs partagent une adresse virtuelle qui sert de passerelle. Si le principal s'arrête, l'autre prend le relais.",
     "Avec VRRP, deux routeurs partagent leurs routes BGP. Si le principal s'arrête, le réseau s'arrête aussi.", "faux"),
    ("À quoi sert LACP ?", "LACP regroupe plusieurs câbles entre deux équipements en un seul lien logique. Si un câble lâche, le trafic continue sur les autres.",
     "LACP sépare un câble en plusieurs réseaux logiques. Si un câble lâche, tout le trafic s'arrête.", "faux"),
    ("C'est quoi QUIC ?", "QUIC fonctionne au-dessus d'UDP et chiffre tout dès le départ. Une perte sur un flux ne bloque pas les autres.",
     "QUIC fonctionne au-dessus de TCP et ne chiffre rien. Une perte sur un flux bloque tous les autres.", "contraire"),
    ("À quoi sert ICMP ?", "ICMP transporte les messages d'erreur et de test du réseau. C'est lui que la commande ping utilise.",
     "ICMP transporte les pages web du réseau. Il utilise le port 80.", "faux"),
    ("How does RIP work?", "With RIP, routers tell their neighbours the distance to each network, counted in hops. Beyond 15 hops, a network is considered unreachable.",
     "With RIP, routers build a full map of the area and count bandwidth. There is no limit on the number of hops.", "OSPF mixed in"),
    ("What is a subnet mask?", "The mask tells which part of an address names the network and which part names the machine.",
     "The mask hides the address of a machine from the Internet so that nobody can reach it.", "wrong role"),
    ("What does a load balancer do?", "A load balancer spreads the requests over several servers, so that none of them is overloaded and one can fail without stopping the service.",
     "A load balancer sends every request to the same server, so that the others can rest until it fails for good.", "contrary"),
    ("What is VXLAN for?", "VXLAN carries layer 2 networks inside UDP packets across a routed network, with about 16 million identifiers.",
     "VXLAN carries layer 3 routes inside TCP segments, with 4094 identifiers at most.", "wrong values"),
    ("What is IPv6 for?", "IPv6 uses 128-bit addresses because IPv4 ran out of them.", "IPv6 uses 64-bit addresses because IPv4 was too slow.", "wrong values"),
]
if __name__ == "__main__":
    for i, (q, good, bad, why) in enumerate(T, 1):
        print(json.dumps({"id": f"c{i:02d}", "question": q, "right": good, "wrong": bad, "error": why, "lang": "en" if q[:4] in ("How ", "What") else "fr"}, ensure_ascii=False))
