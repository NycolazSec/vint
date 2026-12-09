"""Generate tool-grounded fine-tuning conversations, in French.

Every tool result in these examples comes from really running the tool, and
every answer is written from that result, so the model learns to look up
and then report, not to invent. The reasoning traces show the method
(read the question, pick the tool, read the result, answer).

    python gen_sft.py data/sft_tools.jsonl
"""
import ipaddress
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.tools import EXPO, RISK, Tools  # noqa: E402

R = random.Random(11)
T = Tools()
OUT = []


def pick(*xs):
    return R.choice(xs)


def lower_first(s):
    return s[:1].lower() + s[1:] if s and not s[:2].isupper() else s


def conv(user, segs):
    OUT.append({"turns": [{"user": user}, {"assistant": segs}]})


def tool(call):
    return {"call": call}, {"result": T.call(call)}


# ------------------------------------------------------------------ ports
PORT_Q = [
    "Qu'est-ce qui tourne sur le port {p} ?", "Le port {p}, c'est quoi ?", "À quoi sert le port {p} ?",
    "Quel service utilise le port {p}/tcp ?", "c koi le port {p}", "le port {p} sert a quoi",
    "Port {p} ?", "C'est quoi le port {p} en TCP ?", "Quel est le service par défaut sur le port {p} ?",
    "Mon scan montre {p}/tcp ouvert. Que dois-je en penser ?", "j'ai le port {p} ouvert sur mon serveur c grave ?",
    "Dois-je fermer le port {p} ?", "Le port {p} est-il dangereux ?", "tcp {p} c'est quel protocole",
]
PORT_UDP_Q = ["Le port UDP {p} correspond à quoi ?", "{p}/udp c'est quoi ?", "Quel service écoute en UDP sur {p} ?",
              "À quoi sert le port {p} en UDP ?", "udp {p} ?"]
SEVERE = {"high", "critical"}


def verdict(e, asked_danger):
    name = e["NameFR"] or e["Name"]
    if e["Exposure"] == "public":
        return pick(f"Ce n'est pas un problème en soi : {name} est fait pour être joint depuis Internet.",
                    f"Pas d'inquiétude particulière : {name} est un service public par nature.")
    if e["Exposure"] == "restricted":
        return pick(f"À surveiller : {name} peut être joignable, mais mieux vaut le limiter à des adresses connues.",
                    f"Ce n'est pas forcément grave, mais {name} gagne à n'être joignable que depuis des adresses de confiance.")
    if e["Risk"] in SEVERE and asked_danger:
        return pick(f"Oui, c'est sérieux : {name} ne devrait jamais être joignable depuis Internet (risque {RISK[e['Risk']]}).",
                    f"Oui : {name} exposé sur Internet est un risque {RISK[e['Risk']]}.")
    return pick(f"{name} ne devrait pas être joignable depuis Internet (risque {RISK[e['Risk']]} s'il l'est).",
                f"Il ne doit pas être exposé sur Internet : risque {RISK[e['Risk']]} s'il l'est.")


def describe_answer(e, p=None, proto="tcp", danger=False):
    name = e["NameFR"] or e["Name"]
    head = (f"Le port {p}/{proto} correspond à {name} : {lower_first(e['What']['FR'])}" if p is not None and " " not in name
            else f"Le port {p}/{proto} : {name}. {e['What']['FR']}" if p is not None
            else f"{name} : {lower_first(e['What']['FR'])}")
    parts = [verdict(e, True), head] if danger else [head, verdict(e, False)]
    if e["Exposure"] != "public" and e["Why"]["FR"]:
        parts.append("Pourquoi : " + e["Why"]["FR"])
    if e["Insecure"]:
        parts.append("De plus, le protocole circule en clair : identifiants et données sont lisibles sur le réseau.")
    if e["Exposure"] != "public":
        hint = e["Hint"]["FR"] or generic_hint(e, p)
        parts.append(pick("Que faire : ", "Pour corriger : ", "À faire : ") + hint)
    return " ".join(x if x.endswith((".", "!", "?", ")")) else x + "." for x in parts)


def generic_hint(e, p):
    port = f" {p}" if p else ""
    if e["Exposure"] == "private":
        return (f"faites-le écouter sur 127.0.0.1 ou sur le réseau privé seulement, bloquez le port{port} au pare-feu "
                "et passez par un VPN ou un tunnel SSH pour l'administrer.")
    return f"autorisez le port{port} uniquement depuis les adresses de confiance au pare-feu."


def port_examples():
    entries = {}
    for e in T.dict:
        for p in e["Ports"] or []:
            entries.setdefault(("tcp", p), e)
        for p in e["UDP"] or []:
            entries.setdefault(("udp", p), e)
    for (proto, p), e in entries.items():
        for _ in range(4):
            q = R.choice(PORT_Q if proto == "tcp" else PORT_UDP_Q).format(p=p)
            danger = any(w in q for w in ("grave", "dangereux", "fermer", "penser"))
            call = f"port({p})" if proto == "tcp" else f"port_udp({p})"
            c, r = tool(call)
            first = r["result"].split("\n")[0]
            name = first.split(" [")[0]
            conv(q, [
                {"think": pick(f"La question porte sur le port {p}/{proto}. C'est une donnée précise : je vérifie avec l'outil au lieu de deviner.",
                               f"Port {p} en {proto.upper()}. Je consulte le dictionnaire de tcpcat pour avoir le service exact et son niveau de risque.")
                 + (" On me demande aussi si c'est grave : il me faut l'exposition prévue du service." if danger else "")},
                c, r,
                {"think": f"Le dictionnaire répond {name}, exposition {EXPO[e['Exposure']].split(' (')[0]}. Je réponds avec ces éléments."},
                {"text": describe_answer(e, p, proto, danger)},
            ])
    # ports only the IANA registry knows, and ports nobody knows
    known = {p for (pr, p) in entries}
    iana = [(p, pr) for (p, pr), names in T.etc.items() if p not in known and pr in ("tcp", "udp") and p > 0]
    for p, pr in R.sample(iana, min(450, len(iana))):
        q = R.choice(PORT_Q if pr == "tcp" else PORT_UDP_Q).format(p=p)
        call = f"port({p})" if pr == "tcp" else f"port_udp({p})"
        c, r = tool(call)
        names = T.etc[(p, pr)]
        conv(q, [
            {"think": f"Port {p}/{pr}. Je vérifie avec l'outil."}, c, r,
            {"think": "Seul le registre IANA le connaît ; le dictionnaire de tcpcat n'a pas d'avis de sécurité dessus. Je le dis clairement."},
            {"text": f"Le registre IANA attribue le port {p}/{pr} à « {names[0]} »"
                     + (f" (aussi : {', '.join(names[1:3])})" if len(names) > 1 else "") + ". "
                     + "C'est une attribution officielle, pas une garantie : n'importe quel logiciel peut écouter sur ce port. "
                     + pick(f"Pour savoir ce qui écoute vraiment, regardez sur la machine avec `ss -l{'t' if pr == 'tcp' else 'u'}np | grep :{p}` (Linux), ou lisez la bannière avec un scan tcpcat -sV.",
                            f"Vérifiez quel processus l'ouvre (`ss -l{'t' if pr == 'tcp' else 'u'}np` sous Linux) et fermez-le au pare-feu s'il n'a rien à faire sur Internet.")},
        ])
    for _ in range(160):
        p = R.randint(1, 65535)
        if ("tcp", p) in entries or (p, "tcp") in T.etc:
            continue
        q = R.choice(PORT_Q).format(p=p)
        c, r = tool(f"port({p})")
        rng = "système" if p < 1024 else "enregistrée" if p < 49152 else "dynamique (éphémère)"
        conv(q, [
            {"think": f"Port {p}/tcp. Je vérifie avec l'outil."}, c, r,
            {"think": "Aucun service connu. Je n'invente pas : je donne la plage et comment trouver le processus."},
            {"text": f"Aucun service connu n'utilise le port {p}/tcp : ni le dictionnaire de tcpcat ni le registre IANA ne l'attribuent. "
                     f"Il est dans la plage {rng}"
                     + (" : c'est typiquement un port source choisi par le système pour une connexion sortante, ou un service lancé sur un port arbitraire. " if p >= 49152 else ". ")
                     + f"Pour savoir ce qui écoute : `ss -ltnp | grep :{p}` sous Linux ou `lsof -nP -iTCP:{p} -sTCP:LISTEN` sous macOS. "
                     "S'il est ouvert sur Internet sans raison, fermez-le au pare-feu."},
        ])


# ------------------------------------------------------------------ services
SERV_Q = {
    "what": ["C'est quoi {n} ?", "{n}, ça sert à quoi ?", "Explique-moi {n}.", "Qu'est-ce que {n} ?", "c koi {n}"],
    "danger": ["Est-ce dangereux d'exposer {n} sur Internet ?", "{n} peut-il être accessible depuis Internet ?",
               "Mon {n} est joignable depuis Internet, c'est grave ?", "{n} ouvert sur le net c dangereux ?"],
    "secure": ["Comment sécuriser {n} ?", "Comment protéger mon serveur {n} ?", "Comment fermer {n} à Internet ?",
               "Quelles bonnes pratiques pour {n} ?"],
    "port": ["Quel port utilise {n} ?", "Sur quel port écoute {n} ?", "{n} c'est quel port ?"],
}


def service_examples():
    for e in T.dict:
        names = [e["NameFR"] or e["Name"]] + [a for a in (e["Aliases"] or [])[:2]]
        for intent, qs in SERV_Q.items():
            n = R.choice(names)
            q = R.choice(qs).format(n=n)
            c, r = tool(f'service("{n}")')
            if r["result"].startswith("«"):
                continue
            name = e["NameFR"] or e["Name"]
            ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
            if intent == "port":
                text = (f"{name} écoute par défaut sur {ports}." if ports else f"{name} n'a pas de port fixe dans le dictionnaire de tcpcat.")
                if ports:
                    text += " " + verdict(e, False)
            elif intent == "secure":
                if e["Exposure"] == "public":
                    text = (f"{name} est fait pour être public, donc le but n'est pas de le cacher mais de le tenir à jour : "
                            "appliquez les mises à jour, n'exposez que le port du service et surveillez les journaux.")
                else:
                    text = (f"{verdict(e, False)} " + (e["Hint"]["FR"] or generic_hint(e, None)))
                    if e["Why"]["FR"]:
                        text += " La raison : " + lower_first(e["Why"]["FR"])
            elif intent == "danger":
                text = describe_answer(e, None, danger=True)
            else:
                text = describe_answer(e, None)
                if ports:
                    text += f" Port par défaut : {ports}."
            conv(q, [
                {"think": pick(f"On me demande {('ce qu\'est', 'si c\'est dangereux d\'exposer', 'comment sécuriser', 'le port de')[list(SERV_Q).index(intent)]} {n}. Je consulte le dictionnaire de tcpcat.",
                               f"Question sur {n}. Le dictionnaire de tcpcat a une fiche vérifiée : je la lis d'abord.")},
                c, r, {"text": text},
            ])


# ------------------------------------------------------------------ banners
SYNTH_BANNERS = [
    ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", 22), ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", 22),
    ("SSH-2.0-OpenSSH_10.0p2 Debian-7", 22), ("SSH-2.0-OpenSSH_7.4", 22), ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", 2222),
    ("SSH-2.0-dropbear_2022.83", 22), ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", 22), ("SSH-2.0-Go", 22),
    ("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n", 80), ("HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\n", 80),
    ("HTTP/1.1 403 Forbidden\r\nServer: Microsoft-IIS/10.0\r\n", 80), ("220 (vsFTPd 3.0.5)", 21),
    ("220 ProFTPD Server (Debian) [::ffff:10.0.0.5]", 21), ("220 mail.example.com ESMTP Postfix (Debian/GNU)", 25),
    ("220 mx.example.com ESMTP Exim 4.97 Ubuntu", 25), ("* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot (Ubuntu) ready.", 143),
    ("+OK Dovecot (Debian) ready.", 110), ("-NOAUTH Authentication required.", 6379), ("VERSION 1.6.21", 11211),
    ("5.7.44-log", 3306), ("8.0.36-0ubuntu0.22.04.1", 3306), ("5.5.5-10.11.6-MariaDB-0+deb12u1", 3306),
    ("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOllama is running", 11434),
    ("RFB 003.008", 5900), ("HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.12.3\r\n", 8000),
]


def banner_examples():
    pool = list(SYNTH_BANNERS)
    for e in T.dict:
        for b in e["Banners"] or []:
            p = (e["Ports"] or [0])[0]
            pool.append((b, p))
    for b, p in pool:
        for _ in range(2):
            shown = b.replace("\r", "\\r").replace("\n", "\\n")
            q = R.choice([f"J'ai cette bannière sur le port {p} : {shown} — c'est quoi ?",
                          f"Identifie ce service (port {p}) : {shown}",
                          f"bannière « {shown} » sur {p}, ça vient de quoi ?",
                          f"Un scan me renvoie {shown} sur le port {p}. Qu'est-ce qui répond ?"])
            call = f"banniere({json.dumps(b, ensure_ascii=False)}, {p})"
            c, r = tool(call)
            res = r["result"]
            think = [f"Une bannière à identifier, reçue sur le port {p}. Le modèle de bannières de tcpcat est plus fiable que mon intuition : je l'appelle."]
            extra = ""
            m = re.match(r"SSH-2\.0-OpenSSH_(\d+)\.(\d+)", b)
            if m:
                major, minor = int(m.group(1)), int(m.group(2))
                v = (major, minor)
                think.append(f"La bannière annonce OpenSSH {major}.{minor}.")
                if v >= (10, 0):
                    extra = (f" OpenSSH {major}.{minor} propose par défaut l'échange de clés post-quantique mlkem768x25519-sha256 "
                             "(par défaut depuis OpenSSH 10.0).")
                elif v >= (9, 0):
                    extra = (f" OpenSSH {major}.{minor} négocie par défaut l'échange hybride post-quantique sntrup761x25519-sha512 "
                             "(par défaut depuis 9.0) ; mlkem768x25519-sha256 n'arrive qu'en 9.9 et devient le défaut en 10.0.")
                elif v >= (8, 9):
                    extra = (" OpenSSH 8.9 connaît sntrup761x25519-sha512 mais ne le préfère pas encore : "
                             "on peut le mettre en tête de KexAlgorithms dans sshd_config.")
                else:
                    extra = (f" OpenSSH {major}.{minor} est ancien : pas d'échange de clés post-quantique, "
                             "et plusieurs failles corrigées depuis. Une mise à jour s'impose.")
            mv = re.search(r"(nginx|Apache|vsFTPd|Exim|Microsoft-IIS)[/ ]([0-9][0-9.]*)", b)
            if mv:
                think.append(f"Je lis aussi la version dans la bannière : {mv.group(1)} {mv.group(2)}.")
                extra += f" La bannière révèle la version ({mv.group(1)} {mv.group(2)}) : la masquer ne corrige rien, mais tenir le logiciel à jour, si."
            if res == "bannière non reconnue":
                text = ("Le modèle de tcpcat ne reconnaît pas cette bannière. Je préfère ne pas deviner : "
                        "comparez avec le processus qui écoute sur la machine (`ss -ltnp`) ou relancez un scan -sV.")
            else:
                name = res.split(" [")[0]
                conf = re.search(r"confiance (\d+) %", res).group(1)
                alt = re.search(r"autres possibilités : (.*)$", res)
                text = (f"C'est {name} (confiance du modèle de tcpcat : {conf} %)." if int(conf) >= 60
                        else f"Probablement {name}, mais le modèle n'est sûr qu'à {conf} %.")
                if alt:
                    text += f" Autres possibilités : {alt.group(1)}."
                text += extra
            conv(q, [{"think": " ".join(think)}, c, r, {"text": text.strip()}])


# ------------------------------------------------------------------ subnets
def bits_explain(prefix):
    host = 32 - prefix
    return (f"Un /{prefix} laisse 32 − {prefix} = {host} bits pour les hôtes, soit 2^{host} = {2 ** host} adresses"
            + (f", moins l'adresse du réseau et celle de broadcast : {2 ** host - 2} hôtes utilisables." if prefix <= 30 else "."))


def mask_explain(prefix):
    m = ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask
    octets = str(m).split(".")
    full = prefix // 8
    rest = prefix % 8
    s = f"/{prefix} = {full} octet{'s' if full > 1 else ''} plein{'s' if full > 1 else ''} (255)"
    if rest:
        s += f" puis {rest} bit{'s' if rest > 1 else ''} à 1 dans l'octet suivant : {'1' * rest}{'0' * (8 - rest)} en binaire = {octets[full]}"
    return s + f". Le masque est donc {m}."


def rand_net():
    prefix = R.choice([8, 12, 16, 19, 20, 21, 22, 23, 24, 24, 24, 25, 26, 26, 27, 27, 28, 29, 30])
    base = R.choice([f"10.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(0, 255)}",
                     f"192.168.{R.randint(0, 255)}.{R.randint(0, 255)}",
                     f"172.{R.randint(16, 31)}.{R.randint(0, 255)}.{R.randint(0, 255)}",
                     f"{R.randint(1, 223)}.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(1, 254)}"])
    return base, prefix


def subnet_examples(n=1400):
    for _ in range(n):
        ip, prefix = rand_net()
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        kind = R.choice(["hosts", "mask", "broadcast", "network", "range", "private"])
        cidr = f"{ip}/{prefix}"
        c, r = tool(f'reseau("{cidr}")')
        if kind == "hosts":
            q = R.choice([f"Combien d'hôtes dans un /{prefix} ?", f"Combien d'adresses utilisables dans {net} ?",
                          f"un /{prefix} ça fait combien de machines ?"])
            think = bits_explain(prefix) + " Je vérifie avec l'outil."
            c, r = tool(f'reseau("{net}")')
            text = (f"Un /{prefix} contient {net.num_addresses} adresses, dont {net.num_addresses - 2} utilisables pour des hôtes "
                    f"(on retire l'adresse du réseau et celle de broadcast)." if prefix <= 30 else "")
        elif kind == "mask":
            q = R.choice([f"Quel est le masque d'un /{prefix} ?", f"/{prefix} en masque décimal ?", f"Convertis /{prefix} en masque de sous-réseau."])
            think = mask_explain(prefix)
            c, r = tool(f'reseau("{net}")')
            text = f"Le masque d'un /{prefix} est {net.netmask} (masque inverse, utilisé dans les ACL : {net.hostmask})."
        elif kind == "broadcast":
            q = R.choice([f"Quelle est l'adresse de broadcast de {cidr} ?", f"broadcast de {cidr} ?"])
            think = (f"{mask_explain(prefix)} On garde les bits réseau de {ip} et on met tous les bits d'hôte à 1. "
                     "Je calcule avec l'outil pour être exact.")
            text = f"L'adresse de broadcast de {cidr} est {net.broadcast_address} (réseau {net.with_prefixlen})."
        elif kind == "network":
            q = R.choice([f"Dans quel réseau se trouve {cidr} ?", f"Quelle est l'adresse réseau de {cidr} ?", f"{cidr} : adresse du réseau ?"])
            think = f"{mask_explain(prefix)} On applique le masque à {ip} (ET logique) pour trouver l'adresse du réseau. Je vérifie avec l'outil."
            text = f"{ip} appartient au réseau {net.with_prefixlen} (adresse réseau {net.network_address}, broadcast {net.broadcast_address})."
        elif kind == "range":
            q = R.choice([f"Quelle est la plage d'adresses utilisables de {net} ?", f"Première et dernière adresse utilisable de {net} ?"])
            c, r = tool(f'reseau("{net}")')
            think = bits_explain(prefix) + " La première utilisable suit l'adresse réseau, la dernière précède le broadcast."
            text = f"Dans {net}, les hôtes vont de {net.network_address + 1} à {net.broadcast_address - 1} ({net.num_addresses - 2} adresses)."
        else:
            q = R.choice([f"{ip} est-elle une adresse privée ?", f"Est-ce que {ip} est routable sur Internet ?", f"{ip} c une ip publique ?"])
            c, r = tool(f'reseau("{ip}/32")')
            kind_txt = r["result"].split("type : ")[1].split("\n")[0]
            think = "Je vérifie l'adresse dans les plages réservées (RFC 1918, 6598, 5737, 3927…) avec l'outil."
            if "RFC 1918" in kind_txt:
                text = f"Oui, {ip} est une adresse privée (RFC 1918) : elle n'est pas routée sur Internet et sort via du NAT."
            elif kind_txt.startswith("public"):
                text = f"Non, {ip} est une adresse publique, routable sur Internet."
            else:
                text = f"{ip} est dans une plage spéciale : {kind_txt}."
        if not text:
            continue
        conv(q, [{"think": think}, c, r, {"text": text}])
    # masks to prefixes and IPv6 arithmetic: pure reasoning, no tool
    for _ in range(260):
        prefix = R.randint(16, 30)
        m = str(ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask)
        octet = [int(x) for x in m.split(".")]
        idx = next((i for i, o in enumerate(octet) if o != 255), 3)
        o = octet[idx]
        ones = bin(o).count("1")
        q = R.choice([f"{m}, c'est quel préfixe CIDR ?", f"Convertis le masque {m} en notation /.", f"masque {m} = / combien ?"])
        conv(q, [{"think": f"Chaque 255 vaut 8 bits à 1 : il y en a {idx}, soit {8 * idx} bits. L'octet suivant vaut {o} = {format(o, '08b')} en binaire, "
                           f"soit {ones} bit{'s' if ones > 1 else ''} à 1. Total : {8 * idx} + {ones} = {prefix}."},
                 {"text": f"{m} correspond à /{prefix}."}])
    for _ in range(140):
        a = R.choice([32, 36, 40, 44, 48, 52, 56])
        b = R.choice([x for x in (48, 52, 56, 60, 64) if x > a])
        q = R.choice([f"Combien de /{b} dans un /{a} en IPv6 ?", f"Mon fournisseur me donne un /{a} IPv6 : combien de sous-réseaux /{b} ?"])
        conv(q, [{"think": f"Chaque /{b} fixe {b - a} bits de plus que le /{a}. Le nombre de sous-réseaux est 2^({b} − {a}) = 2^{b - a} = {2 ** (b - a)}."},
                 {"text": f"Un /{a} contient 2^{b - a} = {2 ** (b - a)} sous-réseaux /{b}."
                          + (" Chaque /64 est la taille standard d'un réseau local IPv6 (SLAAC en a besoin)." if b == 64 else "")}])


# ------------------------------------------------------------------ RFCs
RFC_TOPICS = [
    ("le contrôle de congestion TCP", "TCP congestion control"), ("DNS sur HTTPS (DoH)", "DNS queries over HTTPS"),
    ("DNS sur TLS", "DNS over Transport Layer Security"), ("le protocole de transport SSH", "SSH transport layer protocol"),
    ("l'authentification SSH", "SSH authentication protocol"), ("TLS 1.3", "Transport Layer Security Protocol Version 1.3"),
    ("les adresses IPv4 privées", "Address Allocation for Private Internets"), ("WebSocket", "WebSocket Protocol"),
    ("QUIC", "QUIC UDP-Based Multiplexed Secure Transport"), ("BGP-4", "Border Gateway Protocol 4"),
    ("OSPF version 2", "OSPF Version 2"), ("DNSSEC", "DNS Security Introduction and Requirements"),
    ("NTP version 4", "Network Time Protocol Version 4"), ("SMTP", "Simple Mail Transfer Protocol"),
    ("IMAP version 4rev2", "Internet Message Access Protocol Version 4rev2"), ("DHCP", "Dynamic Host Configuration Protocol"),
    ("ICMP", "Internet Control Message Protocol"), ("ARP", "Ethernet Address Resolution Protocol"),
    ("IPv6", "Internet Protocol Version 6 IPv6 Specification"), ("l'adressage IPv6", "IP Version 6 Addressing Architecture"),
    ("SLAAC", "IPv6 Stateless Address Autoconfiguration"), ("la découverte de voisins IPv6", "Neighbor Discovery for IP version 6"),
    ("IKEv2", "Internet Key Exchange Protocol Version 2 IKEv2"), ("OAuth 2.0", "OAuth 2.0 Authorization Framework"),
    ("les jetons JWT", "JSON Web Token"), ("ACME (Let's Encrypt)", "Automatic Certificate Management Environment"),
    ("HSTS", "HTTP Strict Transport Security"), ("SPF", "Sender Policy Framework"), ("DKIM", "DomainKeys Identified Mail Signatures"),
    ("DMARC", "Domain-based Message Authentication Reporting and Conformance"), ("TOTP", "Time-Based One-Time Password Algorithm"),
    ("HMAC", "HMAC Keyed-Hashing for Message Authentication"), ("ChaCha20-Poly1305", "ChaCha20 and Poly1305 for IETF Protocols"),
    ("X25519", "Elliptic Curves for Security"), ("Ed25519", "Edwards-Curve Digital Signature Algorithm EdDSA"),
    ("HTTP/2", "HTTP/2"), ("HTTP/3", "HTTP/3"), ("la sémantique HTTP", "HTTP Semantics"), ("RADIUS", "Remote Authentication Dial In User Service RADIUS"),
    ("Kerberos", "Kerberos Network Authentication Service V5"), ("LDAP", "Lightweight Directory Access Protocol LDAP The Protocol"),
    ("VXLAN", "Virtual eXtensible Local Area Network VXLAN"), ("GRE", "Generic Routing Encapsulation GRE"),
    ("BFD", "Bidirectional Forwarding Detection BFD"), ("VRRP", "Virtual Router Redundancy Protocol VRRP Version 3"),
    ("SIP", "SIP Session Initiation Protocol"), ("RTP", "RTP Transport Protocol for Real-Time Applications"),
    ("STUN", "Session Traversal Utilities for NAT STUN"), ("ECN", "Explicit Congestion Notification ECN to IP"),
    ("SACK", "TCP Selective Acknowledgment Options"), ("les attaques SYN flood", "TCP SYN Flooding Attacks and Common Mitigations"),
    ("Path MTU Discovery", "Path MTU Discovery"), ("la validation d'origine RPKI", "BGP Prefix Origin Validation"),
    ("Happy Eyeballs", "Happy Eyeballs Version 2"), ("EDNS(0)", "Extension Mechanisms for DNS EDNS 0"),
    ("MTA-STS", "SMTP MTA Strict Transport Security MTA-STS"), ("CIDR", "Classless Inter-domain Routing CIDR"),
    ("les adresses de documentation IPv4", "IPv4 Address Blocks Reserved for Documentation"),
    ("l'espace d'adresses partagé du CGNAT", "IANA-Reserved IPv4 Prefix for Shared Address Space"),
    ("SNMPv3", "User-based Security Model USM for version 3 of the Simple Network Management Protocol"),
    ("le format des certificats X.509", "Internet X.509 Public Key Infrastructure Certificate and CRL Profile"),
    ("Syslog", "The Syslog Protocol"), ("le protocole UDP", "User Datagram Protocol"), ("le protocole TCP", "Transmission Control Protocol"),
    ("IPsec", "Security Architecture for the Internet Protocol"), ("ESP (IPsec)", "IP Encapsulating Security Payload ESP"),
    ("TLS 1.2", "Transport Layer Security TLS Protocol Version 1.2"), ("l'abandon de TLS 1.0 et 1.1", "Deprecating TLS 1.0 and TLS 1.1"),
    ("ALPN", "Application-Layer Protocol Negotiation Extension"), ("SNI et extensions TLS", "Transport Layer Security TLS Extensions Extension Definitions"),
    ("DHCPv6", "Dynamic Host Configuration Protocol for IPv6 DHCPv6"), ("NAT64", "Stateful NAT64"),
    ("les URI", "Uniform Resource Identifier URI Generic Syntax"), ("Base64", "The Base16, Base32, and Base64 Data Encodings"),
    ("le transport des pigeons voyageurs (IP over Avian Carriers)", "Standard for the transmission of IP datagrams on avian carriers"),
]


def rfc_examples():
    for topic, query in RFC_TOPICS:
        res = T.cherche_rfc(query)
        if res.startswith("aucune"):
            continue
        first = res.split("\n")[0]
        m = re.match(r"RFC (\d+) \((\d+)\) : (.*?)( \[remplacée\])?$", first)
        num, year, title, old = m.group(1), m.group(2), m.group(3), m.group(4)
        others = [re.match(r"RFC (\d+)", l).group(1) for l in res.split("\n")[1:3]]
        for _ in range(2):
            q = R.choice([f"Quelle RFC définit {topic} ?", f"Quelle est la RFC sur {topic} ?", f"rfc pour {topic} ?",
                          f"Où est spécifié {topic} ?"])
            text = f"D'après l'index des RFC, c'est la RFC {num} ({year}) : « {title} »."
            if old:
                text += " Attention, elle a été remplacée depuis : demandez-moi rfc " + num + " pour voir par laquelle."
            if others:
                text += " Voir aussi : RFC " + ", RFC ".join(others) + "."
            conv(q, [{"think": f"Je cherche dans l'index des RFC. Les titres sont en anglais : je cherche « {query} »."},
                     {"call": f'cherche_rfc("{query}")'}, {"result": res}, {"text": text}])
    nums = [768, 791, 792, 793, 826, 854, 959, 1034, 1035, 1122, 1149, 1191, 1918, 1939, 2131, 2324, 2328, 2460, 2616, 3022,
            3168, 3261, 3501, 3514, 3550, 3986, 4033, 4253, 4251, 4252, 4254, 4271, 4291, 4301, 4443, 4632, 4861, 4862, 4987,
            5246, 5280, 5321, 5681, 5737, 5905, 6066, 6125, 6238, 6455, 6598, 6749, 6797, 6811, 6890, 7230, 7258, 7301, 7348,
            7469, 7519, 7540, 7748, 7858, 8032, 8200, 8305, 8439, 8446, 8484, 8555, 8996, 9000, 9110, 9112, 9113, 9114, 9293,
            9325, 3849, 4193, 3927, 6146, 2784, 5798, 4120, 4511, 2865, 1812, 5424, 4648, 6066, 7208, 6376, 7489, 8461]
    for n in nums:
        res = T.rfc(n)
        if "introuvable" in res:
            continue
        lines = res.split("\n")
        m = re.match(r"RFC \d+ \((\d+)\) : (.*)$", lines[0])
        year, title = m.group(1), m.group(2)
        status = lines[1].split(" : ")[1]
        by = next((l.split(" : ")[1] for l in lines if l.startswith("remplacée par")), None)
        for _ in range(2):
            q = R.choice([f"Que dit la RFC {n} ?", f"RFC {n} c'est quoi ?", f"Parle-moi de la RFC {n}.", f"la rfc {n} ?"])
            text = f"La RFC {n} ({year}) s'intitule « {title} » ; son statut est : {status}."
            if by:
                text += f" Elle est obsolète : remplacée par la {by}, c'est celle-là qu'il faut lire aujourd'hui."
            abstract = next((l.split(" : ", 1)[1] for l in lines if l.startswith("résumé")), "")
            if abstract:
                first = re.split(r"(?<=\.)\s", abstract)[0]
                text += f" Son résumé commence ainsi (en anglais) : « {first} »"
            conv(q, [{"think": f"Une question sur une RFC précise : je consulte l'index officiel plutôt que ma mémoire."},
                     {"call": f"rfc({n})"}, {"result": res}, {"text": text}])


def main():
    port_examples()
    service_examples()
    banner_examples()
    subnet_examples()
    rfc_examples()
    R.shuffle(OUT)
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for ex in OUT:
            w.write(json.dumps(ex, ensure_ascii=False) + "\n")
    print(f"{len(OUT)} conversations -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
