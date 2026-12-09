"""Generate tool-grounded fine-tuning conversations, in French and English.

Every tool result in these examples comes from really running the tool, and
every answer is written from that result, so the model learns to look up
and then report, not to invent. The reasoning traces show the method
(read the question, pick the tool, read the result, answer). Each
conversation stays in one language, the question's: reasoning, tool
results and answer.

    python gen_sft.py data/sft_tools.jsonl
"""
import ipaddress
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.chat_format import detect_lang  # noqa: E402
from vint.tools import EXPO, RISK, STATUS, Tools  # noqa: E402

R = random.Random(11)
T = Tools()
OUT = []
LANG = "fr"


def X(fr, en):
    """The French or the English version, for the language being generated."""
    return fr if LANG == "fr" else en


def pick(*xs):
    return R.choice(xs)


def lower_first(s):
    return s[:1].lower() + s[1:] if s and not s[:2].isupper() else s


def conv(user, segs):
    OUT.append({"lang": LANG, "turns": [{"user": user}, {"assistant": segs}]})


def tool(call):
    return {"call": call}, {"result": T.call(call)}


def name_of(e):
    return T.name(e)


def txt(t):
    return T.text(t)


# ------------------------------------------------------------------ ports
PORT_Q = {
    "fr": ["Qu'est-ce qui tourne sur le port {p} ?", "Le port {p}, c'est quoi ?", "À quoi sert le port {p} ?",
           "Quel service utilise le port {p}/tcp ?", "c koi le port {p}", "le port {p} sert a quoi",
           "Port {p} ?", "C'est quoi le port {p} en TCP ?", "Quel est le service par défaut sur le port {p} ?",
           "Mon scan montre {p}/tcp ouvert. Que dois-je en penser ?", "j'ai le port {p} ouvert sur mon serveur c grave ?",
           "Dois-je fermer le port {p} ?", "Le port {p} est-il dangereux ?", "tcp {p} c'est quel protocole"],
    "en": ["What runs on port {p}?", "What is port {p}?", "What is port {p} used for?",
           "Which service uses port {p}/tcp?", "whats port {p}", "port {p} what is it for",
           "Port {p}?", "What is TCP port {p}?", "What is the default service on port {p}?",
           "My scan shows {p}/tcp open. What should I make of it?", "port {p} is open on my server, is that bad?",
           "Should I close port {p}?", "Is port {p} dangerous?", "tcp {p} which protocol is that"],
}
PORT_UDP_Q = {
    "fr": ["Le port UDP {p} correspond à quoi ?", "{p}/udp c'est quoi ?", "Quel service écoute en UDP sur {p} ?",
           "À quoi sert le port {p} en UDP ?", "udp {p} ?"],
    "en": ["What is UDP port {p}?", "{p}/udp what is it?", "Which service listens on UDP {p}?",
           "What is port {p} used for over UDP?", "udp {p}?"],
}
DANGER_WORDS = {"fr": ("grave", "dangereux", "fermer", "penser"), "en": ("bad", "dangerous", "close", "make of it")}
SEVERE = {"high", "critical"}


def verdict(e, asked_danger):
    name, risk = name_of(e), RISK[LANG][e["Risk"]]
    if e["Exposure"] == "public":
        return X(pick(f"Ce n'est pas un problème en soi : {name} est fait pour être joint depuis Internet.",
                      f"Pas d'inquiétude particulière : {name} est un service public par nature."),
                 pick(f"That is not a problem in itself: {name} is meant to be reached from the Internet.",
                      f"Nothing special to worry about: {name} is a public service by nature."))
    if e["Exposure"] == "restricted":
        return X(pick(f"À surveiller : {name} peut être joignable, mais mieux vaut le limiter à des adresses connues.",
                      f"Ce n'est pas forcément grave, mais {name} gagne à n'être joignable que depuis des adresses de confiance."),
                 pick(f"Worth watching: {name} can be reachable, but it is better to limit it to known addresses.",
                      f"Not necessarily serious, but {name} is better reachable only from trusted addresses."))
    if e["Risk"] in SEVERE and asked_danger:
        return X(pick(f"Oui, c'est sérieux : {name} ne devrait jamais être joignable depuis Internet (risque {risk}).",
                      f"Oui : {name} exposé sur Internet est un risque {risk}."),
                 pick(f"Yes, it is serious: {name} should never be reachable from the Internet ({risk} risk).",
                      f"Yes: {name} exposed on the Internet is a {risk} risk."))
    return X(pick(f"{name} ne devrait pas être joignable depuis Internet (risque {risk} s'il l'est).",
                  f"Il ne doit pas être exposé sur Internet : risque {risk} s'il l'est."),
             pick(f"{name} should not be reachable from the Internet ({risk} risk if it is).",
                  f"It must not be exposed on the Internet: {risk} risk if it is."))


def describe_answer(e, p=None, proto="tcp", danger=False):
    name, what = name_of(e), txt(e["What"])
    if p is not None and " " not in name:
        head = X(f"Le port {p}/{proto} correspond à {name} : {lower_first(what)}", f"Port {p}/{proto} is {name}: {lower_first(what)}")
    elif p is not None:
        head = X(f"Le port {p}/{proto} : {name}. {what}", f"Port {p}/{proto}: {name}. {what}")
    else:
        head = f"{name} : {lower_first(what)}" if LANG == "fr" else f"{name}: {lower_first(what)}"
    parts = [verdict(e, True), head] if danger else [head, verdict(e, False)]
    if e["Exposure"] != "public" and txt(e["Why"]):
        parts.append(X("Pourquoi : ", "Why: ") + txt(e["Why"]))
    if e["Insecure"]:
        parts.append(X("De plus, le protocole circule en clair : identifiants et données sont lisibles sur le réseau.",
                       "Also, the protocol travels in cleartext: credentials and data can be read on the network."))
    if e["Exposure"] != "public":
        hint = txt(e["Hint"]) or generic_hint(e, p)
        parts.append(X(pick("Que faire : ", "Pour corriger : ", "À faire : "), pick("What to do: ", "To fix it: ", "Next step: ")) + hint)
    return " ".join(x if x.endswith((".", "!", "?", ")")) else x + "." for x in parts)


def generic_hint(e, p):
    port = f" {p}" if p else ""
    if e["Exposure"] == "private":
        return X(f"faites-le écouter sur 127.0.0.1 ou sur le réseau privé seulement, bloquez le port{port} au pare-feu "
                 "et passez par un VPN ou un tunnel SSH pour l'administrer.",
                 f"make it listen on 127.0.0.1 or on the private network only, block port{port} at the firewall, "
                 "and use a VPN or an SSH tunnel to administer it.")
    return X(f"autorisez le port{port} uniquement depuis les adresses de confiance au pare-feu.",
             f"allow port{port} only from trusted addresses at the firewall.")


def port_examples():
    entries = {}
    for e in T.dict:
        for p in e["Ports"] or []:
            entries.setdefault(("tcp", p), e)
        for p in e["UDP"] or []:
            entries.setdefault(("udp", p), e)
    for (proto, p), e in entries.items():
        for _ in range(4):
            q = R.choice((PORT_Q if proto == "tcp" else PORT_UDP_Q)[LANG]).format(p=p)
            danger = any(w in q for w in DANGER_WORDS[LANG])
            call = f"port({p})" if proto == "tcp" else f"port_udp({p})"
            c, r = tool(call)
            name, expo = name_of(e), EXPO[LANG][e["Exposure"]].split(" (")[0]
            conv(q, [
                {"think": X(pick(f"La question porte sur le port {p}/{proto}. C'est une donnée précise : je vérifie avec l'outil au lieu de deviner.",
                                 f"Port {p} en {proto.upper()}. Je consulte le dictionnaire de tcpcat pour avoir le service exact et son niveau de risque."),
                            pick(f"The question is about port {p}/{proto}. It is a precise fact: I check with the tool instead of guessing.",
                                 f"Port {p} over {proto.upper()}. I look it up in tcpcat's dictionary to get the exact service and its risk level."))
                 + (X(" On me demande aussi si c'est grave : il me faut l'exposition prévue du service.",
                      " I am also asked whether it is serious: I need the service's intended exposure.") if danger else "")},
                c, r,
                {"think": X(f"Le dictionnaire répond {name}, exposition {expo}. Je réponds avec ces éléments.",
                            f"The dictionary says {name}, exposure {expo}. I answer with that.")},
                {"text": describe_answer(e, p, proto, danger)},
            ])
    # ports only the IANA registry knows, and ports nobody knows
    known = {p for (pr, p) in entries}
    iana = [(p, pr) for (p, pr), names in T.etc.items() if p not in known and pr in ("tcp", "udp") and p > 0]
    for p, pr in R.sample(iana, min(450, len(iana))):
        q = R.choice((PORT_Q if pr == "tcp" else PORT_UDP_Q)[LANG]).format(p=p)
        call = f"port({p})" if pr == "tcp" else f"port_udp({p})"
        c, r = tool(call)
        names = T.etc[(p, pr)]
        flag = "t" if pr == "tcp" else "u"
        also = X(f" (aussi : {', '.join(names[1:3])})", f" (also: {', '.join(names[1:3])})") if len(names) > 1 else ""
        conv(q, [
            {"think": X(f"Port {p}/{pr}. Je vérifie avec l'outil.", f"Port {p}/{pr}. I check with the tool.")}, c, r,
            {"think": X("Seul le registre IANA le connaît ; le dictionnaire de tcpcat n'a pas d'avis de sécurité dessus. Je le dis clairement.",
                        "Only the IANA registry knows it; tcpcat's dictionary has no security advice on it. I say so clearly.")},
            {"text": X(f"Le registre IANA attribue le port {p}/{pr} à « {names[0]} »{also}. "
                       "C'est une attribution officielle, pas une garantie : n'importe quel logiciel peut écouter sur ce port. "
                       + pick(f"Pour savoir ce qui écoute vraiment, regardez sur la machine avec `ss -l{flag}np | grep :{p}` (Linux), ou lisez la bannière avec un scan tcpcat -sV.",
                              f"Vérifiez quel processus l'ouvre (`ss -l{flag}np` sous Linux) et fermez-le au pare-feu s'il n'a rien à faire sur Internet."),
                       f"The IANA registry assigns port {p}/{pr} to \"{names[0]}\"{also}. "
                       "That is an official assignment, not a guarantee: any software can listen on this port. "
                       + pick(f"To see what really listens, check on the machine with `ss -l{flag}np | grep :{p}` (Linux), or read the banner with a tcpcat -sV scan.",
                              f"Check which process opens it (`ss -l{flag}np` on Linux) and close it at the firewall if it has no business on the Internet."))},
        ])
    for _ in range(160):
        p = R.randint(1, 65535)
        if ("tcp", p) in entries or (p, "tcp") in T.etc:
            continue
        q = R.choice(PORT_Q[LANG]).format(p=p)
        c, r = tool(f"port({p})")
        rng = (X("système", "system") if p < 1024 else X("enregistrée", "registered") if p < 49152
               else X("dynamique (éphémère)", "dynamic (ephemeral)"))
        conv(q, [
            {"think": X(f"Port {p}/tcp. Je vérifie avec l'outil.", f"Port {p}/tcp. I check with the tool.")}, c, r,
            {"think": X("Aucun service connu. Je n'invente pas : je donne la plage et comment trouver le processus.",
                        "No known service. I do not invent one: I give the range and how to find the process.")},
            {"text": X(f"Aucun service connu n'utilise le port {p}/tcp : ni le dictionnaire de tcpcat ni le registre IANA ne l'attribuent. "
                       f"Il est dans la plage {rng}"
                       + (" : c'est typiquement un port source choisi par le système pour une connexion sortante, ou un service lancé sur un port arbitraire. " if p >= 49152 else ". ")
                       + f"Pour savoir ce qui écoute : `ss -ltnp | grep :{p}` sous Linux ou `lsof -nP -iTCP:{p} -sTCP:LISTEN` sous macOS. "
                       "S'il est ouvert sur Internet sans raison, fermez-le au pare-feu.",
                       f"No known service uses port {p}/tcp: neither tcpcat's dictionary nor the IANA registry assigns it. "
                       f"It is in the {rng} range"
                       + (": typically a source port the system picked for an outgoing connection, or a service started on an arbitrary port. " if p >= 49152 else ". ")
                       + f"To see what listens: `ss -ltnp | grep :{p}` on Linux or `lsof -nP -iTCP:{p} -sTCP:LISTEN` on macOS. "
                       "If it is open to the Internet for no reason, close it at the firewall.")},
        ])


# ------------------------------------------------------------------ services
SERV_Q = {
    "fr": {
        "what": ["C'est quoi {n} ?", "{n}, ça sert à quoi ?", "Explique-moi {n}.", "Qu'est-ce que {n} ?", "c koi {n}"],
        "danger": ["Est-ce dangereux d'exposer {n} sur Internet ?", "{n} peut-il être accessible depuis Internet ?",
                   "Mon {n} est joignable depuis Internet, c'est grave ?", "{n} ouvert sur le net c dangereux ?"],
        "secure": ["Comment sécuriser {n} ?", "Comment protéger mon serveur {n} ?", "Comment fermer {n} à Internet ?",
                   "Quelles bonnes pratiques pour {n} ?"],
        "port": ["Quel port utilise {n} ?", "Sur quel port écoute {n} ?", "{n} c'est quel port ?"],
    },
    "en": {
        "what": ["What is {n}?", "{n}, what is it for?", "Explain {n} to me.", "What does {n} do?", "whats {n}"],
        "danger": ["Is it dangerous to expose {n} on the Internet?", "Can {n} be reachable from the Internet?",
                   "My {n} is reachable from the Internet, is that bad?", "{n} open on the internet, is it dangerous?"],
        "secure": ["How do I secure {n}?", "How do I protect my {n} server?", "How do I close {n} to the Internet?",
                   "What are the best practices for {n}?"],
        "port": ["Which port does {n} use?", "What port does {n} listen on?", "{n} is on which port?"],
    },
}
ASKED = {"fr": {"what": "ce qu'est {n}", "danger": "si c'est dangereux d'exposer {n}", "secure": "comment sécuriser {n}",
                "port": "le port de {n}"},
         "en": {"what": "what {n} is", "danger": "whether exposing {n} is dangerous", "secure": "how to secure {n}",
                "port": "which port {n} uses"}}


def service_examples():
    for e in T.dict:
        names = [name_of(e)] + [a for a in (e["Aliases"] or [])[:2]]
        for intent, qs in SERV_Q[LANG].items():
            n = R.choice(names)
            q = R.choice(qs).format(n=n)
            if T.lookup(n) is not e:
                continue
            c, r = tool(f'service("{n}")')
            name = name_of(e)
            ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
            if intent == "port":
                text = (X(f"{name} écoute par défaut sur {ports}.", f"{name} listens on {ports} by default.") if ports
                        else X(f"{name} n'a pas de port fixe dans le dictionnaire de tcpcat.", f"{name} has no fixed port in tcpcat's dictionary."))
                if ports:
                    text += " " + verdict(e, False)
            elif intent == "secure":
                if e["Exposure"] == "public":
                    text = X(f"{name} est fait pour être public, donc le but n'est pas de le cacher mais de le tenir à jour : "
                             "appliquez les mises à jour, n'exposez que le port du service et surveillez les journaux.",
                             f"{name} is meant to be public, so the goal is not to hide it but to keep it up to date: "
                             "apply updates, expose only the service's port and watch the logs.")
                else:
                    text = f"{verdict(e, False)} " + (txt(e["Hint"]) or generic_hint(e, None))
                    if txt(e["Why"]):
                        text += X(" La raison : ", " The reason: ") + lower_first(txt(e["Why"]))
            elif intent == "danger":
                text = describe_answer(e, None, danger=True)
            else:
                text = describe_answer(e, None)
                if ports:
                    text += X(f" Port par défaut : {ports}.", f" Default port: {ports}.")
            asked = ASKED[LANG][intent].format(n=n)
            conv(q, [
                {"think": X(pick(f"On me demande {asked}. Je consulte le dictionnaire de tcpcat.",
                                 f"Question sur {n}. Le dictionnaire de tcpcat a une fiche vérifiée : je la lis d'abord."),
                            pick(f"I am asked {asked}. I check tcpcat's dictionary.",
                                 f"A question about {n}. tcpcat's dictionary has a verified card: I read it first."))},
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


def openssh_note(major, minor):
    v = (major, minor)
    if v >= (10, 0):
        return X(f" OpenSSH {major}.{minor} propose par défaut l'échange de clés post-quantique mlkem768x25519-sha256 "
                 "(par défaut depuis OpenSSH 10.0).",
                 f" OpenSSH {major}.{minor} offers the post-quantum key exchange mlkem768x25519-sha256 by default "
                 "(the default since OpenSSH 10.0).")
    if v >= (9, 0):
        return X(f" OpenSSH {major}.{minor} négocie par défaut l'échange hybride post-quantique sntrup761x25519-sha512 "
                 "(par défaut depuis 9.0) ; mlkem768x25519-sha256 n'arrive qu'en 9.9 et devient le défaut en 10.0.",
                 f" OpenSSH {major}.{minor} negotiates the hybrid post-quantum exchange sntrup761x25519-sha512 by default "
                 "(the default since 9.0); mlkem768x25519-sha256 only arrives in 9.9 and becomes the default in 10.0.")
    if v >= (8, 9):
        return X(" OpenSSH 8.9 connaît sntrup761x25519-sha512 mais ne le préfère pas encore : "
                 "on peut le mettre en tête de KexAlgorithms dans sshd_config.",
                 " OpenSSH 8.9 knows sntrup761x25519-sha512 but does not prefer it yet: "
                 "you can put it first in KexAlgorithms in sshd_config.")
    return X(f" OpenSSH {major}.{minor} est ancien : pas d'échange de clés post-quantique, "
             "et plusieurs failles corrigées depuis. Une mise à jour s'impose.",
             f" OpenSSH {major}.{minor} is old: no post-quantum key exchange, "
             "and several flaws have been fixed since. An update is due.")


def banner_examples():
    pool = list(SYNTH_BANNERS)
    for e in T.dict:
        for b in e["Banners"] or []:
            p = (e["Ports"] or [0])[0]
            pool.append((b, p))
    for b, p in pool:
        for _ in range(2):
            shown = b.replace("\r", "\\r").replace("\n", "\\n")
            q = R.choice(X([f"J'ai cette bannière sur le port {p} : {shown} — c'est quoi ?",
                            f"Identifie ce service (port {p}) : {shown}",
                            f"bannière « {shown} » sur {p}, ça vient de quoi ?",
                            f"Un scan me renvoie {shown} sur le port {p}. Qu'est-ce qui répond ?"],
                           [f"I got this banner on port {p}: {shown} — what is it?",
                            f"Identify this service (port {p}): {shown}",
                            f"banner \"{shown}\" on {p}, where does it come from?",
                            f"A scan returns {shown} on port {p}. What is answering?"]))
            c, r = tool(f"banner({json.dumps(b, ensure_ascii=False)}, {p})")
            ident = T.identify(b, p)
            assert not isinstance(ident, str), ident  # the helper must be built (see training/README.md)
            think = [X(f"Une bannière à identifier, reçue sur le port {p}. Le modèle de bannières de tcpcat est plus fiable que mon intuition : je l'appelle.",
                       f"A banner to identify, received on port {p}. tcpcat's banner model is more reliable than my intuition: I call it.")]
            extra = ""
            m = re.match(r"SSH-2\.0-OpenSSH_(\d+)\.(\d+)", b)
            if m:
                major, minor = int(m.group(1)), int(m.group(2))
                think.append(X(f"La bannière annonce OpenSSH {major}.{minor}.", f"The banner announces OpenSSH {major}.{minor}."))
                extra = openssh_note(major, minor)
            mv = re.search(r"(nginx|Apache|vsFTPd|Exim|Microsoft-IIS)[/ ]([0-9][0-9.]*)", b)
            if mv:
                think.append(X(f"Je lis aussi la version dans la bannière : {mv.group(1)} {mv.group(2)}.",
                               f"I also read the version in the banner: {mv.group(1)} {mv.group(2)}."))
                extra += X(f" La bannière révèle la version ({mv.group(1)} {mv.group(2)}) : la masquer ne corrige rien, mais tenir le logiciel à jour, si.",
                           f" The banner reveals the version ({mv.group(1)} {mv.group(2)}): hiding it fixes nothing, keeping the software up to date does.")
            if ident is None:
                text = X("Le modèle de tcpcat ne reconnaît pas cette bannière. Je préfère ne pas deviner : "
                         "comparez avec le processus qui écoute sur la machine (`ss -ltnp`) ou relancez un scan -sV.",
                         "tcpcat's model does not recognize this banner. I would rather not guess: "
                         "compare with the process listening on the machine (`ss -ltnp`) or run a -sV scan again.")
            else:
                name, conf = ident["name"], ident["confidence"]
                text = (X(f"C'est {name} (confiance du modèle de tcpcat : {conf} %).", f"It is {name} (tcpcat's model confidence: {conf}%).")
                        if conf >= 60 else
                        X(f"Probablement {name}, mais le modèle n'est sûr qu'à {conf} %.", f"Probably {name}, but the model is only {conf}% sure."))
                if ident["alternatives"]:
                    text += X(" Autres possibilités : ", " Other possibilities: ") + ", ".join(ident["alternatives"]) + "."
                text += extra
            conv(q, [{"think": " ".join(think)}, c, r, {"text": text.strip()}])


# ------------------------------------------------------------------ subnets
def bits_explain(prefix):
    host = 32 - prefix
    tail = (X(f", moins l'adresse du réseau et celle de broadcast : {2 ** host - 2} hôtes utilisables.",
              f", minus the network and broadcast addresses: {2 ** host - 2} usable hosts.") if prefix <= 30 else ".")
    return X(f"Un /{prefix} laisse 32 − {prefix} = {host} bits pour les hôtes, soit 2^{host} = {2 ** host} adresses",
             f"A /{prefix} leaves 32 − {prefix} = {host} bits for hosts, so 2^{host} = {2 ** host} addresses") + tail


def mask_explain(prefix):
    m = ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask
    octets = str(m).split(".")
    full, rest = prefix // 8, prefix % 8
    s = X(f"/{prefix} = {full} octet{'s' if full > 1 else ''} plein{'s' if full > 1 else ''} (255)",
          f"/{prefix} = {full} full octet{'s' if full > 1 else ''} (255)")
    if rest:
        bits = f"{'1' * rest}{'0' * (8 - rest)}"
        s += X(f" puis {rest} bit{'s' if rest > 1 else ''} à 1 dans l'octet suivant : {bits} en binaire = {octets[full]}",
               f" then {rest} bit{'s' if rest > 1 else ''} set in the next octet: {bits} in binary = {octets[full]}")
    return s + X(f". Le masque est donc {m}.", f". So the mask is {m}.")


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
        c, r = tool(f'subnet("{cidr}")')
        if kind == "hosts":
            q = R.choice(X([f"Combien d'hôtes dans un /{prefix} ?", f"Combien d'adresses utilisables dans {net} ?",
                            f"un /{prefix} ça fait combien de machines ?"],
                           [f"How many hosts in a /{prefix}?", f"How many usable addresses in {net}?",
                            f"a /{prefix} is how many machines?"]))
            think = bits_explain(prefix) + X(" Je vérifie avec l'outil.", " I check with the tool.")
            c, r = tool(f'subnet("{net}")')
            text = (X(f"Un /{prefix} contient {net.num_addresses} adresses, dont {net.num_addresses - 2} utilisables pour des hôtes "
                      "(on retire l'adresse du réseau et celle de broadcast).",
                      f"A /{prefix} holds {net.num_addresses} addresses, {net.num_addresses - 2} of them usable for hosts "
                      "(the network and broadcast addresses are taken out).") if prefix <= 30 else "")
        elif kind == "mask":
            q = R.choice(X([f"Quel est le masque d'un /{prefix} ?", f"/{prefix} en masque décimal ?", f"Convertis /{prefix} en masque de sous-réseau."],
                           [f"What is the netmask of a /{prefix}?", f"/{prefix} as a dotted mask?", f"Convert /{prefix} to a subnet mask."]))
            think = mask_explain(prefix)
            c, r = tool(f'subnet("{net}")')
            text = X(f"Le masque d'un /{prefix} est {net.netmask} (masque inverse, utilisé dans les ACL : {net.hostmask}).",
                     f"The netmask of a /{prefix} is {net.netmask} (wildcard mask, used in ACLs: {net.hostmask}).")
        elif kind == "broadcast":
            q = R.choice(X([f"Quelle est l'adresse de broadcast de {cidr} ?", f"broadcast de {cidr} ?"],
                           [f"What is the broadcast address of {cidr}?", f"broadcast of {cidr}?"]))
            think = mask_explain(prefix) + X(f" On garde les bits réseau de {ip} et on met tous les bits d'hôte à 1. Je calcule avec l'outil pour être exact.",
                                             f" Keep the network bits of {ip} and set every host bit to 1. I compute it with the tool to be exact.")
            text = X(f"L'adresse de broadcast de {cidr} est {net.broadcast_address} (réseau {net.with_prefixlen}).",
                     f"The broadcast address of {cidr} is {net.broadcast_address} (network {net.with_prefixlen}).")
        elif kind == "network":
            q = R.choice(X([f"Dans quel réseau se trouve {cidr} ?", f"Quelle est l'adresse réseau de {cidr} ?", f"{cidr} : adresse du réseau ?"],
                           [f"Which network is {cidr} in?", f"What is the network address of {cidr}?", f"{cidr}: network address?"]))
            think = mask_explain(prefix) + X(f" On applique le masque à {ip} (ET logique) pour trouver l'adresse du réseau. Je vérifie avec l'outil.",
                                             f" Apply the mask to {ip} (logical AND) to get the network address. I check with the tool.")
            text = X(f"{ip} appartient au réseau {net.with_prefixlen} (adresse réseau {net.network_address}, broadcast {net.broadcast_address}).",
                     f"{ip} belongs to the network {net.with_prefixlen} (network address {net.network_address}, broadcast {net.broadcast_address}).")
        elif kind == "range":
            q = R.choice(X([f"Quelle est la plage d'adresses utilisables de {net} ?", f"Première et dernière adresse utilisable de {net} ?"],
                           [f"What is the usable address range of {net}?", f"First and last usable address of {net}?"]))
            c, r = tool(f'subnet("{net}")')
            think = bits_explain(prefix) + X(" La première utilisable suit l'adresse réseau, la dernière précède le broadcast.",
                                             " The first usable one follows the network address, the last one precedes the broadcast.")
            text = X(f"Dans {net}, les hôtes vont de {net.network_address + 1} à {net.broadcast_address - 1} ({net.num_addresses - 2} adresses).",
                     f"In {net}, hosts go from {net.network_address + 1} to {net.broadcast_address - 1} ({net.num_addresses - 2} addresses).")
        else:
            q = R.choice(X([f"{ip} est-elle une adresse privée ?", f"Est-ce que {ip} est routable sur Internet ?", f"{ip} c une ip publique ?"],
                           [f"Is {ip} a private address?", f"Is {ip} routable on the Internet?", f"is {ip} a public ip?"]))
            c, r = tool(f'subnet("{ip}/32")')
            kind_txt = T.kind(ipaddress.ip_network(f"{ip}/32"))
            think = X("Je vérifie l'adresse dans les plages réservées (RFC 1918, 6598, 5737, 3927…) avec l'outil.",
                      "I check the address against the reserved ranges (RFC 1918, 6598, 5737, 3927…) with the tool.")
            if "RFC 1918" in kind_txt:
                text = X(f"Oui, {ip} est une adresse privée (RFC 1918) : elle n'est pas routée sur Internet et sort via du NAT.",
                         f"Yes, {ip} is a private address (RFC 1918): it is not routed on the Internet and goes out through NAT.")
            elif kind_txt.startswith("public"):
                text = X(f"Non, {ip} est une adresse publique, routable sur Internet.",
                         f"No, {ip} is a public address, routable on the Internet.")
            else:
                text = X(f"{ip} est dans une plage spéciale : {kind_txt}.", f"{ip} is in a special range: {kind_txt}.")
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
        s = "s" if ones > 1 else ""
        q = R.choice(X([f"{m}, c'est quel préfixe CIDR ?", f"Convertis le masque {m} en notation /.", f"masque {m} = / combien ?"],
                       [f"{m}, which CIDR prefix is that?", f"Convert the mask {m} to slash notation.", f"mask {m} = / what?"]))
        conv(q, [{"think": X(f"Chaque 255 vaut 8 bits à 1 : il y en a {idx}, soit {8 * idx} bits. L'octet suivant vaut {o} = {format(o, '08b')} en binaire, "
                             f"soit {ones} bit{s} à 1. Total : {8 * idx} + {ones} = {prefix}.",
                             f"Each 255 is 8 bits set: there are {idx}, so {8 * idx} bits. The next octet is {o} = {format(o, '08b')} in binary, "
                             f"so {ones} bit{s} set. Total: {8 * idx} + {ones} = {prefix}.")},
                 {"text": X(f"{m} correspond à /{prefix}.", f"{m} is /{prefix}.")}])
    for _ in range(140):
        a = R.choice([32, 36, 40, 44, 48, 52, 56])
        b = R.choice([x for x in (48, 52, 56, 60, 64) if x > a])
        q = R.choice(X([f"Combien de /{b} dans un /{a} en IPv6 ?", f"Mon fournisseur me donne un /{a} IPv6 : combien de sous-réseaux /{b} ?"],
                       [f"How many /{b} in a /{a} in IPv6?", f"My provider gives me an IPv6 /{a}: how many /{b} subnets?"]))
        conv(q, [{"think": X(f"Chaque /{b} fixe {b - a} bits de plus que le /{a}. Le nombre de sous-réseaux est 2^({b} − {a}) = 2^{b - a} = {2 ** (b - a)}.",
                             f"Each /{b} fixes {b - a} more bits than the /{a}. The number of subnets is 2^({b} − {a}) = 2^{b - a} = {2 ** (b - a)}.")},
                 {"text": X(f"Un /{a} contient 2^{b - a} = {2 ** (b - a)} sous-réseaux /{b}.", f"A /{a} holds 2^{b - a} = {2 ** (b - a)} /{b} subnets.")
                          + (X(" Chaque /64 est la taille standard d'un réseau local IPv6 (SLAAC en a besoin).",
                               " A /64 is the standard size of an IPv6 LAN (SLAAC needs it).") if b == 64 else "")}])


# ------------------------------------------------------------------ RFCs
# (French topic, English topic, the query against the index's English titles)
RFC_TOPICS = [
    ("le contrôle de congestion TCP", "TCP congestion control", "TCP congestion control"),
    ("DNS sur HTTPS (DoH)", "DNS over HTTPS (DoH)", "DNS queries over HTTPS"),
    ("DNS sur TLS", "DNS over TLS", "DNS over Transport Layer Security"),
    ("le protocole de transport SSH", "the SSH transport protocol", "SSH transport layer protocol"),
    ("l'authentification SSH", "SSH authentication", "SSH authentication protocol"),
    ("TLS 1.3", "TLS 1.3", "Transport Layer Security Protocol Version 1.3"),
    ("les adresses IPv4 privées", "private IPv4 addresses", "Address Allocation for Private Internets"),
    ("WebSocket", "WebSocket", "WebSocket Protocol"),
    ("QUIC", "QUIC", "QUIC UDP-Based Multiplexed Secure Transport"),
    ("BGP-4", "BGP-4", "Border Gateway Protocol 4"),
    ("OSPF version 2", "OSPF version 2", "OSPF Version 2"),
    ("DNSSEC", "DNSSEC", "DNS Security Introduction and Requirements"),
    ("NTP version 4", "NTP version 4", "Network Time Protocol Version 4"),
    ("SMTP", "SMTP", "Simple Mail Transfer Protocol"),
    ("IMAP version 4rev2", "IMAP version 4rev2", "Internet Message Access Protocol Version 4rev2"),
    ("DHCP", "DHCP", "Dynamic Host Configuration Protocol"),
    ("ICMP", "ICMP", "Internet Control Message Protocol"),
    ("ARP", "ARP", "Ethernet Address Resolution Protocol"),
    ("IPv6", "IPv6", "Internet Protocol Version 6 IPv6 Specification"),
    ("l'adressage IPv6", "IPv6 addressing", "IP Version 6 Addressing Architecture"),
    ("SLAAC", "SLAAC", "IPv6 Stateless Address Autoconfiguration"),
    ("la découverte de voisins IPv6", "IPv6 neighbor discovery", "Neighbor Discovery for IP version 6"),
    ("IKEv2", "IKEv2", "Internet Key Exchange Protocol Version 2 IKEv2"),
    ("OAuth 2.0", "OAuth 2.0", "OAuth 2.0 Authorization Framework"),
    ("les jetons JWT", "JSON Web Tokens (JWT)", "JSON Web Token"),
    ("ACME (Let's Encrypt)", "ACME (Let's Encrypt)", "Automatic Certificate Management Environment"),
    ("HSTS", "HSTS", "HTTP Strict Transport Security"),
    ("SPF", "SPF", "Sender Policy Framework"),
    ("DKIM", "DKIM", "DomainKeys Identified Mail Signatures"),
    ("DMARC", "DMARC", "Domain-based Message Authentication Reporting and Conformance"),
    ("TOTP", "TOTP", "Time-Based One-Time Password Algorithm"),
    ("HMAC", "HMAC", "HMAC Keyed-Hashing for Message Authentication"),
    ("ChaCha20-Poly1305", "ChaCha20-Poly1305", "ChaCha20 and Poly1305 for IETF Protocols"),
    ("X25519", "X25519", "Elliptic Curves for Security"),
    ("Ed25519", "Ed25519", "Edwards-Curve Digital Signature Algorithm EdDSA"),
    ("HTTP/2", "HTTP/2", "HTTP/2"),
    ("HTTP/3", "HTTP/3", "HTTP/3"),
    ("la sémantique HTTP", "HTTP semantics", "HTTP Semantics"),
    ("RADIUS", "RADIUS", "Remote Authentication Dial In User Service RADIUS"),
    ("Kerberos", "Kerberos", "Kerberos Network Authentication Service V5"),
    ("LDAP", "LDAP", "Lightweight Directory Access Protocol LDAP The Protocol"),
    ("VXLAN", "VXLAN", "Virtual eXtensible Local Area Network VXLAN"),
    ("GRE", "GRE", "Generic Routing Encapsulation GRE"),
    ("BFD", "BFD", "Bidirectional Forwarding Detection BFD"),
    ("VRRP", "VRRP", "Virtual Router Redundancy Protocol VRRP Version 3"),
    ("SIP", "SIP", "SIP Session Initiation Protocol"),
    ("RTP", "RTP", "RTP Transport Protocol for Real-Time Applications"),
    ("STUN", "STUN", "Session Traversal Utilities for NAT STUN"),
    ("ECN", "ECN", "Explicit Congestion Notification ECN to IP"),
    ("SACK", "TCP SACK", "TCP Selective Acknowledgment Options"),
    ("les attaques SYN flood", "SYN flood attacks", "TCP SYN Flooding Attacks and Common Mitigations"),
    ("Path MTU Discovery", "Path MTU Discovery", "Path MTU Discovery"),
    ("la validation d'origine RPKI", "RPKI origin validation", "BGP Prefix Origin Validation"),
    ("Happy Eyeballs", "Happy Eyeballs", "Happy Eyeballs Version 2"),
    ("EDNS(0)", "EDNS(0)", "Extension Mechanisms for DNS EDNS 0"),
    ("MTA-STS", "MTA-STS", "SMTP MTA Strict Transport Security MTA-STS"),
    ("CIDR", "CIDR", "Classless Inter-domain Routing CIDR"),
    ("les adresses de documentation IPv4", "IPv4 documentation addresses", "IPv4 Address Blocks Reserved for Documentation"),
    ("l'espace d'adresses partagé du CGNAT", "the CGNAT shared address space", "IANA-Reserved IPv4 Prefix for Shared Address Space"),
    ("SNMPv3", "SNMPv3", "User-based Security Model USM for version 3 of the Simple Network Management Protocol"),
    ("le format des certificats X.509", "the X.509 certificate format", "Internet X.509 Public Key Infrastructure Certificate and CRL Profile"),
    ("Syslog", "Syslog", "The Syslog Protocol"),
    ("le protocole UDP", "UDP", "User Datagram Protocol"),
    ("le protocole TCP", "TCP", "Transmission Control Protocol"),
    ("IPsec", "IPsec", "Security Architecture for the Internet Protocol"),
    ("ESP (IPsec)", "ESP (IPsec)", "IP Encapsulating Security Payload ESP"),
    ("TLS 1.2", "TLS 1.2", "Transport Layer Security TLS Protocol Version 1.2"),
    ("l'abandon de TLS 1.0 et 1.1", "the deprecation of TLS 1.0 and 1.1", "Deprecating TLS 1.0 and TLS 1.1"),
    ("ALPN", "ALPN", "Application-Layer Protocol Negotiation Extension"),
    ("SNI et extensions TLS", "SNI and TLS extensions", "Transport Layer Security TLS Extensions Extension Definitions"),
    ("DHCPv6", "DHCPv6", "Dynamic Host Configuration Protocol for IPv6 DHCPv6"),
    ("NAT64", "NAT64", "Stateful NAT64"),
    ("les URI", "URIs", "Uniform Resource Identifier URI Generic Syntax"),
    ("Base64", "Base64", "The Base16, Base32, and Base64 Data Encodings"),
    ("le transport des pigeons voyageurs (IP over Avian Carriers)", "IP over Avian Carriers",
     "Standard for the transmission of IP datagrams on avian carriers"),
]
RFC_NUMS = [768, 791, 792, 793, 826, 854, 959, 1034, 1035, 1122, 1149, 1191, 1918, 1939, 2131, 2324, 2328, 2460, 2616, 3022,
            3168, 3261, 3501, 3514, 3550, 3986, 4033, 4253, 4251, 4252, 4254, 4271, 4291, 4301, 4443, 4632, 4861, 4862, 4987,
            5246, 5280, 5321, 5681, 5737, 5905, 6066, 6125, 6238, 6455, 6598, 6749, 6797, 6811, 6890, 7230, 7258, 7301, 7348,
            7469, 7519, 7540, 7748, 7858, 8032, 8200, 8305, 8439, 8446, 8484, 8555, 8996, 9000, 9110, 9112, 9113, 9114, 9293,
            9325, 3849, 4193, 3927, 6146, 2784, 5798, 4120, 4511, 2865, 1812, 5424, 4648, 6066, 7208, 6376, 7489, 8461]


def rfc_examples():
    for fr_topic, en_topic, query in RFC_TOPICS:
        nums = T.search(query)
        if not nums:
            continue
        num, others = nums[0], [str(x) for x in nums[1:3]]
        e = T.rfcs[num]
        topic = X(fr_topic, en_topic)
        for _ in range(2):
            q = R.choice(X([f"Quelle RFC définit {topic} ?", f"Quelle est la RFC sur {topic} ?", f"rfc pour {topic} ?",
                            f"Où est spécifié {topic} ?"],
                           [f"Which RFC defines {topic}?", f"What is the RFC for {topic}?", f"rfc for {topic}?",
                            f"Where is {topic} specified?"]))
            text = X(f"D'après l'index des RFC, c'est la RFC {num} ({e['year']}) : « {e['title']} ».",
                     f"According to the RFC index, it is RFC {num} ({e['year']}): \"{e['title']}\".")
            if e["obsoleted_by"]:
                text += X(f" Attention, elle a été remplacée depuis : demandez-moi rfc {num} pour voir par laquelle.",
                          f" Note that it has been obsoleted since: ask me about rfc {num} to see by which one.")
            if others:
                text += X(" Voir aussi : RFC ", " See also: RFC ") + ", RFC ".join(others) + "."
            c, r = tool(f'search_rfc("{query}")')
            conv(q, [{"think": X(f"Je cherche dans l'index des RFC. Les titres sont en anglais : je cherche « {query} ».",
                                 f"I search the RFC index, whose titles are the official English ones: I look for \"{query}\".")},
                     c, r, {"text": text}])
    for n in RFC_NUMS:
        e = T.rfcs.get(n)
        if not e:
            continue
        status = STATUS[LANG].get(e["status"], e["status"].lower())
        by = "RFC " + ", RFC ".join(e["obsoleted_by"]) if e["obsoleted_by"] else None
        first = re.split(r"(?<=\.)\s", e["abstract"][:600])[0] if e["abstract"] else ""
        for _ in range(2):
            q = R.choice(X([f"Que dit la RFC {n} ?", f"RFC {n} c'est quoi ?", f"Parle-moi de la RFC {n}.", f"la rfc {n} ?"],
                           [f"What does RFC {n} say?", f"What is RFC {n}?", f"Tell me about RFC {n}.", f"rfc {n}?"]))
            text = X(f"La RFC {n} ({e['year']}) s'intitule « {e['title']} » ; son statut est : {status}.",
                     f"RFC {n} ({e['year']}) is titled \"{e['title']}\"; its status is: {status}.")
            if by:
                text += X(f" Elle est obsolète : remplacée par la {by}, c'est celle-là qu'il faut lire aujourd'hui.",
                          f" It is obsolete: it was replaced by {by}, which is the one to read today.")
            if first:
                text += X(f" Son résumé commence ainsi (en anglais) : « {first} »", f" Its abstract begins: \"{first}\"")
            c, r = tool(f"rfc({n})")
            conv(q, [{"think": X("Une question sur une RFC précise : je consulte l'index officiel plutôt que ma mémoire.",
                                 "A question about a specific RFC: I check the official index rather than my memory.")},
                     c, r, {"text": text}])


def main():
    global LANG
    for LANG in ("fr", "en"):
        T.lang = LANG
        start = len(OUT)
        port_examples()
        service_examples()
        banner_examples()
        subnet_examples()
        rfc_examples()
        part = OUT[start:]
        agree = sum(detect_lang(c["turns"][0]["user"], "?") == LANG for c in part)
        print(f"{LANG}: {len(part)} conversations, question language detected for {100 * agree // len(part)}%")
    R.shuffle(OUT)
    with open(sys.argv[1], "w", encoding="utf-8") as w:
        for ex in OUT:
            w.write(json.dumps(ex, ensure_ascii=False) + "\n")
    print(f"{len(OUT)} conversations -> {sys.argv[1]}")


if __name__ == "__main__":
    main()
