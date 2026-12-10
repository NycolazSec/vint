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
import math
import os
import random
import re
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.chat_format import detect_lang  # noqa: E402
from vint.tools import EXPO, RISK, STATUS, Tools  # noqa: E402
from noise import noisy  # noqa: E402

R = random.Random(11)
NR = np.random.default_rng(12)  # for the noise on questions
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


def conv(user, segs, goal=None, check=None, keep=(), noise=0.3, kind=None):
    """One single-turn conversation. `goal` (what is asked) and `check` (how
    the answer is verified) are the extra reasoning of the high effort level;
    `noise` is the share of questions rewritten the way people type; `kind`
    marks small talk, which build_sft.py chains with real questions."""
    if noise and NR.random() < noise:
        user = noisy(user, LANG, NR, keep)
    rec = {"lang": LANG, "turns": [{"user": user}, turn(segs, goal, check)]}
    if kind:
        rec["kind"] = kind
    OUT.append(rec)


def turn(segs, goal=None, check=None):
    t = {"assistant": segs}
    if goal:
        t["goal"] = goal
    if check:
        t["check"] = check
    return t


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
            ], goal=X(f"Ce qu'on me demande : quel service se trouve derrière le port {p}/{proto}"
                      + (", et si c'est grave qu'il soit ouvert." if danger else "."),
                      f"What I am asked: which service is behind port {p}/{proto}"
                      + (", and whether it is serious that it is open." if danger else ".")),
               check=X(f"Vérification : l'outil indique {name} pour {p}/{proto}, exposition {expo}. Ma réponse s'appuie sur ce résultat, sans rien ajouter d'inventé.",
                       f"Check: the tool says {name} for {p}/{proto}, exposure {expo}. My answer rests on that result and adds nothing invented."))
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
        ], goal=X(f"Ce qu'on me demande : ce qui tourne sur le port {p}/{pr}.", f"What I am asked: what runs on port {p}/{pr}."),
           check=X(f"Vérification : seul le registre IANA le nomme ({names[0]}) ; je le présente comme une attribution, pas comme une certitude.",
                   f"Check: only the IANA registry names it ({names[0]}); I present it as an assignment, not a certainty."))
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
        ], goal=X(f"Ce qu'on me demande : ce qui tourne sur le port {p}/tcp.", f"What I am asked: what runs on port {p}/tcp."),
           check=X("Vérification : ni le dictionnaire ni l'IANA ne connaissent ce port ; je ne nomme aucun service.",
                   "Check: neither the dictionary nor IANA knows this port; I name no service."))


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
            ], goal=X(f"Ce qu'on me demande : {asked}.", f"What I am asked: {asked}."),
               check=X(f"Vérification : la fiche de l'outil porte bien sur {name}, et ma réponse en reprend les éléments.",
                       f"Check: the tool's card is indeed about {name}, and my answer uses what it says."))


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
            if ident is None:
                chk = X("Vérification : l'outil ne reconnaît rien ; je ne devine pas.", "Check: the tool recognizes nothing; I do not guess.")
            else:
                chk = X(f"Vérification : l'outil répond {ident['name']} à {ident['confidence']} %"
                        + (" ; c'est solide." if ident["confidence"] >= 60 else " ; c'est faible, je reste prudent."),
                        f"Check: the tool answers {ident['name']} at {ident['confidence']}%"
                        + ("; that is solid." if ident["confidence"] >= 60 else "; that is weak, I stay careful."))
            conv(q, [{"think": " ".join(think)}, c, r, {"text": text.strip()}],
                 goal=X(f"Ce qu'on me demande : identifier le logiciel qui envoie cette bannière sur le port {p}.",
                        f"What I am asked: identify the software that sends this banner on port {p}."),
                 check=chk, keep=(shown,))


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
        goal = {"hosts": X(f"le nombre d'hôtes utilisables dans un /{prefix}", f"the number of usable hosts in a /{prefix}"),
                "mask": X(f"le masque décimal d'un /{prefix}", f"the dotted netmask of a /{prefix}"),
                "broadcast": X(f"l'adresse de broadcast de {cidr}", f"the broadcast address of {cidr}"),
                "network": X(f"l'adresse du réseau qui contient {cidr}", f"the network address that holds {cidr}"),
                "range": X(f"la première et la dernière adresse utilisable de {net}", f"the first and last usable address of {net}"),
                "private": X(f"si {ip} est privée ou publique", f"whether {ip} is private or public")}[kind]
        check = {"hosts": X(f"Vérification : 2^{32 - prefix} − 2 = {net.num_addresses - 2}, comme l'outil.",
                            f"Check: 2^{32 - prefix} − 2 = {net.num_addresses - 2}, same as the tool."),
                 "mask": X(f"Vérification : l'outil donne bien {net.netmask}.", f"Check: the tool gives {net.netmask} too."),
                 "broadcast": X(f"Vérification : l'outil donne broadcast {net.broadcast_address}.", f"Check: the tool gives broadcast {net.broadcast_address}."),
                 "network": X(f"Vérification : l'outil donne le réseau {net.with_prefixlen}.", f"Check: the tool gives network {net.with_prefixlen}."),
                 "range": X(f"Vérification : {net.network_address} + 1 et {net.broadcast_address} − 1, comme l'outil.",
                            f"Check: {net.network_address} + 1 and {net.broadcast_address} − 1, as the tool says."),
                 "private": X("Vérification : je reprends la plage que l'outil indique, sans la deviner.",
                              "Check: I use the range the tool reports, without guessing it.")}[kind]
        conv(q, [{"think": think}, c, r, {"text": text}], goal=X("Ce qu'on me demande : ", "What I am asked: ") + goal + ".", check=check)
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
                 {"text": X(f"{m} correspond à /{prefix}.", f"{m} is /{prefix}.")}],
             goal=X(f"Ce qu'on me demande : le préfixe CIDR du masque {m}.", f"What I am asked: the CIDR prefix of the mask {m}."),
             check=X(f"Vérification : {idx} × 8 + {ones} = {prefix}.", f"Check: {idx} × 8 + {ones} = {prefix}."))
    for _ in range(140):
        a = R.choice([32, 36, 40, 44, 48, 52, 56])
        b = R.choice([x for x in (48, 52, 56, 60, 64) if x > a])
        q = R.choice(X([f"Combien de /{b} dans un /{a} en IPv6 ?", f"Mon fournisseur me donne un /{a} IPv6 : combien de sous-réseaux /{b} ?"],
                       [f"How many /{b} in a /{a} in IPv6?", f"My provider gives me an IPv6 /{a}: how many /{b} subnets?"]))
        conv(q, [{"think": X(f"Chaque /{b} fixe {b - a} bits de plus que le /{a}. Le nombre de sous-réseaux est 2^({b} − {a}) = 2^{b - a} = {2 ** (b - a)}.",
                             f"Each /{b} fixes {b - a} more bits than the /{a}. The number of subnets is 2^({b} − {a}) = 2^{b - a} = {2 ** (b - a)}.")},
                 {"text": X(f"Un /{a} contient 2^{b - a} = {2 ** (b - a)} sous-réseaux /{b}.", f"A /{a} holds 2^{b - a} = {2 ** (b - a)} /{b} subnets.")
                          + (X(" Chaque /64 est la taille standard d'un réseau local IPv6 (SLAAC en a besoin).",
                               " A /64 is the standard size of an IPv6 LAN (SLAAC needs it).") if b == 64 else "")}],
             goal=X(f"Ce qu'on me demande : combien de /{b} tiennent dans un /{a}.", f"What I am asked: how many /{b} fit in a /{a}."),
             check=X(f"Vérification : {b} − {a} = {b - a} bits, et 2^{b - a} = {2 ** (b - a)}.", f"Check: {b} − {a} = {b - a} bits, and 2^{b - a} = {2 ** (b - a)}."))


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
                     c, r, {"text": text}],
                 goal=X(f"Ce qu'on me demande : la RFC qui définit {topic}.", f"What I am asked: the RFC that defines {topic}."),
                 check=X(f"Vérification : le titre « {e['title']} » correspond bien au sujet.", f"Check: the title \"{e['title']}\" does match the subject."))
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
                     c, r, {"text": text}],
                 goal=X(f"Ce qu'on me demande : ce que dit la RFC {n}.", f"What I am asked: what RFC {n} says."),
                 check=X("Vérification : " + (f"elle est remplacée ({by}), je le signale." if by else "elle n'est pas remplacée, je donne son titre et son statut."),
                         "Check: " + (f"it is obsoleted ({by}), I say so." if by else "it is not obsoleted, I give its title and status.")))


# ------------------------------------------------------------------ held out
# The parameters of the hard tests (training/hardtest.py) are never generated,
# so those questions stay unseen: the tests measure understanding, not recall.
HELD_HOSTS = {500, 1000}
HELD_SPLIT = {("192.168.50.0/24", 6, 25), ("10.8.0.0/24", 3, 60)}
HELD_MSS = {(1500, "wireguard", "ipv4"), (1500, "gre", "ipv4")}
HELD_SERVICES = {"ssh", "smtp", "dns", "telnet"}
HELD_PORTS = {99999}


def set_lang(lang):
    global LANG
    LANG = lang
    T.lang = lang


def short_name(e):
    """The name without its parenthesis ("IMAP (clear text)" -> "IMAP"), if it still finds the same entry."""
    n = re.sub(r"\s*\(.*?\)", "", name_of(e)).strip()
    return n if n and T.lookup(n) is e else name_of(e)


def tcp_entries():
    return [e for e in T.dict if e["Ports"]]


# ------------------------------------------------------------------ ports seen in context
WRAP_CMD = {
    "fr": ["`ss -ltn` affiche {addr}:{p} en écoute{where}, c'est normal ?",
           "ss -tlnp me sort « LISTEN 0 4096 {addr}:{p} 0.0.0.0:* »{where}, je dois faire quoi ?",
           "netstat -tlnp : « tcp 0 0 {addr}:{p} 0.0.0.0:* LISTEN »{where}. C'est quoi ce truc ?",
           "Dans `lsof -i -P` je vois un processus en écoute sur {addr}:{p}{where}. Je m'en occupe ?",
           "docker ps montre {addr}:{p}->{p}/tcp sur un de mes conteneurs{where}. C'est exposé ?",
           "Dans mon docker-compose il y a `ports: - \"{dp}{p}:{p}\"`{where}, ça pose un problème ?"],
    "en": ["`ss -ltn` lists {addr}:{p} listening{where}, is that normal?",
           "ss -tlnp gives me \"LISTEN 0 4096 {addr}:{p} 0.0.0.0:*\"{where}, what should I do?",
           "netstat -tlnp: \"tcp 0 0 {addr}:{p} 0.0.0.0:* LISTEN\"{where}. What is that?",
           "In `lsof -i -P` I see a process listening on {addr}:{p}{where}. Should I deal with it?",
           "docker ps shows {addr}:{p}->{p}/tcp on one of my containers{where}. Is that exposed?",
           "My docker-compose has `ports: - \"{dp}{p}:{p}\"`{where}, is that a problem?"],
}
WHERE = {"fr": ("", " sur mon VPS", " sur le serveur de prod", " sur ma machine", " sur le serveur du club"),
         "en": ("", " on my VPS", " on the prod server", " on my box", " on the office server")}
WRAP_SENT = {
    "fr": ["nmap sur mon IP publique : « {p}/tcp open {svc} ». Je laisse comme ça ?",
           "Le scan tcpcat de mon serveur montre {p}/tcp ouvert depuis l'extérieur. On fait quoi ?",
           "Mon hébergeur m'écrit que le port {p} de mon serveur est joignable depuis Internet. C'est sérieux ?",
           "Un collègue a ouvert le {p} sur le pare-feu de la prod pour un test et l'a oublié. Quel risque ?",
           "Sur ma box, j'ai redirigé le port {p} vers une machine de mon réseau. Bonne idée ?",
           "Shodan affiche mon adresse avec le {p} ouvert, je m'inquiète ?",
           "ufw status liste « {p}/tcp ALLOW Anywhere », c'est bon ?",
           "Notre audit signale le port {p} ouvert sur une IP publique. Gravité ?"],
    "en": ["nmap against my public IP: \"{p}/tcp open {svc}\". Leave it like that?",
           "Our tcpcat scan shows {p}/tcp reachable from outside. What now?",
           "My hosting provider emailed me that port {p} on my server is reachable from the Internet. Serious?",
           "A coworker opened {p} on the production firewall for a test and forgot about it. Risk?",
           "I forwarded port {p} on my router to a machine at home. Good idea?",
           "Shodan lists my IP with {p} open, should I worry?",
           "ufw status shows \"{p}/tcp ALLOW Anywhere\", is that fine?",
           "Our audit flags port {p} open on a public IP. How bad?"],
}


def context_port_examples(n=650):
    ents = tcp_entries()
    for _ in range(n):
        e = R.choice(ents)
        p = R.choice(e["Ports"])
        name, expo = name_of(e), EXPO[LANG][e["Exposure"]].split(" (")[0]
        local = False
        if R.random() < 0.5:
            i = R.randrange(len(WRAP_CMD[LANG]))
            local = R.random() < 0.3
            addr = R.choice(("127.0.0.1", "[::1]")) if local else R.choice(("0.0.0.0", "*", "[::]", "0.0.0.0"))
            if i >= 4:  # docker: an address only when local
                addr = "127.0.0.1" if local else "0.0.0.0"
            q = WRAP_CMD[LANG][i].format(addr=addr, p=p, where=R.choice(WHERE[LANG]), dp="127.0.0.1:" if local else "")
            if local:
                think = X(f"Le port est {p}/tcp, en écoute sur {addr} : la boucle locale seulement. Je vérifie quand même le service avec l'outil.",
                          f"The port is {p}/tcp, listening on {addr}: loopback only. I still check the service with the tool.")
            else:
                think = X(f"Le port à regarder est {p}/tcp, dans la sortie de la commande. Il écoute sur {addr} : toutes les interfaces, "
                          "donc joignable de l'extérieur si le pare-feu laisse passer. Je vérifie le service avec l'outil.",
                          f"The port to look at is {p}/tcp, in the command output. It listens on {addr}: every interface, "
                          "so reachable from outside if the firewall lets it through. I check the service with the tool.")
            src = X("dans la sortie d'une commande", "in a command output")
            docker = i >= 4
        else:
            q = R.choice(WRAP_SENT[LANG]).format(p=p, svc=e["ID"])
            think = X(f"Le port en jeu est {p}/tcp, et d'après la question il est joignable depuis Internet. Je vérifie le service avec l'outil.",
                      f"The port at stake is {p}/tcp, and the question says it is reachable from the Internet. I check the service with the tool.")
            src = X("par un scan ou un message", "by a scan or a message")
            docker = False
        c, r = tool(f"port({p})")
        if local:
            text = (X(f"Le port {p}/tcp, c'est {name} : {lower_first(txt(e['What']))}", f"Port {p}/tcp is {name}: {lower_first(txt(e['What']))}").rstrip(".") + ". "
                    + X(f"Ici, il n'écoute que sur la boucle locale ({addr}) : seule la machine elle-même peut le joindre, ni le réseau ni Internet. ",
                        f"Here it only listens on the loopback ({addr}): only the machine itself can reach it, not the network nor the Internet. ")
                    + (X("C'est exactement la bonne configuration pour ce service.", "That is exactly the right setup for this service.")
                       if e["Exposure"] != "public" else
                       X("Pour un service fait pour être public, il faudra l'ouvrir sur une autre adresse.",
                         "For a service meant to be public, it will have to listen on another address.")))
            after = X(f"Le dictionnaire répond {name}, exposition {expo}. Mais il n'écoute qu'en local : aucun risque depuis le réseau.",
                      f"The dictionary says {name}, exposure {expo}. But it only listens locally: no risk from the network.")
            check = X(f"Vérification : {addr} est la boucle locale, donc pas d'exposition, quel que soit le service.",
                      f"Check: {addr} is the loopback, so no exposure, whatever the service.")
        else:
            text = describe_answer(e, p, "tcp", danger=True)
            if docker and e["Exposure"] != "public":
                text += X(f" Attention : Docker publie ses ports en passant devant UFW ; pour le garder local, écrivez 127.0.0.1:{p}:{p}.",
                          f" Careful: Docker publishes ports ahead of UFW; to keep it local, write 127.0.0.1:{p}:{p}.")
            after = X(f"Le dictionnaire répond {name}, exposition {expo}.", f"The dictionary says {name}, exposure {expo}.")
            check = X(f"Vérification : {name} est classé {expo} et il est joignable de l'extérieur ; mon verdict en découle.",
                      f"Check: {name} is rated {expo} and it is reachable from outside; my verdict follows from that.")
        conv(q, [{"think": think}, c, r, {"think": after}, {"text": text}],
             goal=X(f"Ce qu'on me demande : si le port {p}/tcp, repéré {src}, pose un problème.",
                    f"What I am asked: whether port {p}/tcp, spotted {src}, is a problem."),
             check=check, noise=0.25)


# ------------------------------------------------------------------ false premises and things that do not exist
WRONG_PROTO_Q = {
    "fr": ["Pourquoi {n} passe par UDP ?", "Comment je configure {n} en UDP ?", "{n} utilise UDP, non ?",
           "Quel port UDP ouvrir pour {n} ?", "{n} c'est bien de l'UDP ?"],
    "en": ["Why does {n} go over UDP?", "How do I set up {n} over UDP?", "{n} uses UDP, right?",
           "Which UDP port should I open for {n}?", "{n} is UDP, isn't it?"],
}
RIGHT_PROTO_Q = {"fr": ["{n} utilise bien TCP ?", "{n} c'est du TCP ?", "{n} fonctionne en TCP, non ?"],
                 "en": ["{n} runs over TCP, right?", "Is {n} TCP?", "{n} uses TCP, doesn't it?"]}
WRONG_PORT_Q = {"fr": ["Pourquoi {n} écoute sur le port {q} ?", "{n} c'est bien le port {q} ?", "J'ai ouvert le {q} pour {n}, ça suffit ?",
                       "Le port par défaut de {n}, c'est {q} ?"],
                "en": ["Why does {n} listen on port {q}?", "{n} is port {q}, right?", "I opened {q} for {n}, is that enough?",
                       "Is {q} the default port of {n}?"]}
CLEAR_Q = {"fr": ["Est-ce que {n} est chiffré ?", "{n} chiffre mes données, non ?", "Mes mots de passe sont protégés avec {n} ?",
                  "{n}, c'est sécurisé sur le réseau ?"],
           "en": ["Is {n} encrypted?", "{n} encrypts my data, right?", "Are my passwords protected with {n}?",
                  "Is {n} safe on the wire?"]}
FAKES = [("TLS 1.5", "TLS 1.3", 8446), ("TLS 2.0", "TLS 1.3", 8446), ("TLS 1.6", "TLS 1.3", 8446), ("HTTP/5", "HTTP/3", 9114),
         ("HTTP/6", "HTTP/3", 9114), ("DHCPv5", "DHCPv6", 8415), ("OSPFv4", "OSPFv3", 5340), ("BGP-5", "BGP-4", 4271),
         ("SNMPv4", "SNMPv3", 3414), ("NTPv6", "NTPv4", 5905), ("IMAP5", "IMAP4rev2", 9051), ("QUIC version 3", "QUIC version 2", 9369),
         ("ICMPv8", "ICMPv6", 4443), ("WebSocket 2", "WebSocket", 6455), ("IPv8", "IPv6", 8200)]
FAKE_Q = {"fr": ["Quelle RFC définit {f} ?", "C'est quoi la RFC de {f} ?", "Où est spécifié {f} ?", "Je cherche la norme de {f}.",
                 "{f} est sorti quand ?"],
          "en": ["Which RFC defines {f}?", "What is the RFC for {f}?", "Where is {f} specified?", "I am looking for the {f} standard.",
                 "When did {f} come out?"]}


def current_rfc(n):
    """Follow 'obsoleted by' to the RFC to read today."""
    seen = set()
    while T.rfcs.get(n, {}).get("obsoleted_by") and n not in seen:
        seen.add(n)
        n = int(T.rfcs[n]["obsoleted_by"][-1])
    return n


def ports_txt(e):
    return ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])


def false_premise_examples():
    ents = [e for e in tcp_entries() if e["ID"] not in HELD_SERVICES]
    # transport: TCP services asked as UDP (and true premises, so "no" is not a reflex)
    for e in R.sample(ents, min(70, len(ents))):
        n = short_name(e)
        if T.lookup(n) is not e:
            continue
        if not e["UDP"]:
            q = R.choice(WRONG_PROTO_Q[LANG]).format(n=n)
            c, r = tool(f'service("{n}")')
            conv(q, [{"think": X(f"La question suppose que {n} utilise UDP. Je ne la prends pas pour acquise : je vérifie avec l'outil.",
                                 f"The question assumes {n} uses UDP. I do not take it for granted: I check with the tool.")},
                     c, r,
                     {"think": X(f"L'outil ne donne que {ports_txt(e)} : {n} utilise TCP, pas UDP. La prémisse est fausse, je le dis d'abord.",
                                 f"The tool only gives {ports_txt(e)}: {n} uses TCP, not UDP. The premise is wrong, I say so first.")},
                     {"text": X(f"En fait, {n} n'utilise pas UDP : il fonctionne sur TCP, port {ports_txt(e)} par défaut. "
                                "Ouvrir un port UDP pour lui ne servirait à rien. ",
                                f"Actually, {n} does not use UDP: it runs over TCP, port {ports_txt(e)} by default. "
                                "Opening a UDP port for it would do nothing. ") + verdict(e, False)}],
                 goal=X(f"Ce qu'on me demande repose sur une idée : {n} utiliserait UDP. Je dois d'abord vérifier cette idée.",
                        f"The question rests on an idea: {n} would use UDP. I must check that idea first."),
                 check=X(f"Vérification : l'outil ne liste aucun port UDP pour {n}.", f"Check: the tool lists no UDP port for {n}."))
        q = R.choice(RIGHT_PROTO_Q[LANG]).format(n=n)
        c, r = tool(f'service("{n}")')
        conv(q, [{"think": X(f"Je vérifie le transport de {n} avec l'outil.", f"I check the transport of {n} with the tool.")}, c, r,
                 {"text": X(f"Oui : {n} fonctionne sur TCP, port {ports_txt(e)} par défaut.", f"Yes: {n} runs over TCP, port {ports_txt(e)} by default.")}],
             goal=X(f"Ce qu'on me demande : confirmer que {n} utilise TCP.", f"What I am asked: confirm that {n} uses TCP."),
             check=X(f"Vérification : l'outil donne bien {ports_txt(e)}.", f"Check: the tool does give {ports_txt(e)}."))
    for e in [e for e in T.dict if e["UDP"] and not e["Ports"]]:
        n = short_name(e)
        for _ in range(6):
            wrong = R.random() < 0.5
            q = R.choice(X(["Pourquoi {n} utilise TCP ?", "{n} c'est du TCP ?", "Quel port TCP ouvrir pour {n} ?"] if wrong else
                           ["{n} utilise bien UDP ?", "{n} c'est de l'UDP ?"],
                           ["Why does {n} use TCP?", "Is {n} TCP?", "Which TCP port do I open for {n}?"] if wrong else
                           ["{n} runs over UDP, right?", "Is {n} UDP?"])).format(n=n)
            c, r = tool(f'service("{n}")')
            text = (X(f"En fait, {n} n'utilise pas TCP : il fonctionne sur UDP, port {ports_txt(e)}.", f"Actually, {n} does not use TCP: it runs over UDP, port {ports_txt(e)}.")
                    if wrong else X(f"Oui : {n} fonctionne sur UDP, port {ports_txt(e)}.", f"Yes: {n} runs over UDP, port {ports_txt(e)}."))
            conv(q, [{"think": X(f"Je vérifie le transport de {n} avec l'outil au lieu de suivre la question.",
                                 f"I check the transport of {n} with the tool instead of following the question.")}, c, r, {"text": text}],
                 goal=X(f"Ce qu'on me demande : le transport de {n}, et si l'idée de la question est juste.",
                        f"What I am asked: the transport of {n}, and whether the question's idea is right."),
                 check=X(f"Vérification : l'outil ne donne que {ports_txt(e)}.", f"Check: the tool only gives {ports_txt(e)}."))
    # wrong port, and right port
    for _ in range(220):
        e, e2 = R.sample(ents, 2)
        n = short_name(e)
        if T.lookup(n) is not e:
            continue
        right = R.random() < 0.35
        qp = e["Ports"][0] if right else R.choice(e2["Ports"])
        if qp in e["Ports"] and not right:
            continue
        q = R.choice(WRONG_PORT_Q[LANG]).format(n=n, q=qp)
        c1, r1 = tool(f'service("{n}")')
        if right:
            conv(q, [{"think": X(f"Je vérifie le port de {n} avec l'outil.", f"I check the port of {n} with the tool.")}, c1, r1,
                     {"text": X(f"Oui : {n} écoute par défaut sur {ports_txt(e)}. ", f"Yes: {n} listens on {ports_txt(e)} by default. ") + verdict(e, False)}],
                 goal=X(f"Ce qu'on me demande : si {qp} est bien le port de {n}.", f"What I am asked: whether {qp} is the port of {n}."),
                 check=X(f"Vérification : {qp} figure bien dans {ports_txt(e)}.", f"Check: {qp} is indeed in {ports_txt(e)}."))
            continue
        c2, r2 = tool(f"port({qp})")
        n2 = name_of(e2)
        conv(q, [{"think": X(f"La question associe {n} au port {qp}. Je vérifie les deux avec l'outil.",
                             f"The question ties {n} to port {qp}. I check both with the tool.")}, c1, r1, c2, r2,
                 {"think": X(f"{n} est sur {ports_txt(e)}, et {qp}/tcp correspond à {n2}. Le port de la question est faux.",
                             f"{n} is on {ports_txt(e)}, and {qp}/tcp belongs to {n2}. The port in the question is wrong.")},
                 {"text": X(f"Non : {n} écoute par défaut sur {ports_txt(e)}, pas sur {qp}. Le port {qp}/tcp est celui de {n2}. "
                            "Si vous avez ouvert ce port pour rien, refermez-le.",
                            f"No: {n} listens on {ports_txt(e)} by default, not on {qp}. Port {qp}/tcp belongs to {n2}. "
                            "If you opened that port for nothing, close it again.")}],
             goal=X(f"Ce qu'on me demande repose sur une idée : {n} serait sur le port {qp}. Je vérifie cette idée.",
                    f"The question rests on an idea: {n} would be on port {qp}. I check that idea."),
             check=X(f"Vérification : {qp} n'est pas dans {ports_txt(e)}.", f"Check: {qp} is not in {ports_txt(e)}."))
    # cleartext protocols asked as if they were encrypted
    for e in [e for e in T.dict if e["Insecure"] and e["ID"] not in HELD_SERVICES]:
        n = short_name(e)
        if T.lookup(n) is not e:
            continue
        for _ in range(3):
            q = R.choice(CLEAR_Q[LANG]).format(n=n)
            c, r = tool(f'service("{n}")')
            hint = txt(e["Hint"]) or generic_hint(e, None)
            conv(q, [{"think": X(f"La question suppose que {n} protège les données. Je vérifie sa fiche.",
                                 f"The question assumes {n} protects the data. I check its card.")}, c, r,
                     {"think": X("La fiche dit : protocole en clair. La réponse est non.", "The card says: cleartext protocol. The answer is no.")},
                     {"text": X(f"Non : {n} circule en clair. Identifiants et données sont lisibles par quiconque se trouve sur le chemin. ",
                                f"No: {n} travels in cleartext. Credentials and data can be read by anyone on the path. ") + hint}],
                 goal=X(f"Ce qu'on me demande repose sur une idée : {n} serait chiffré. Je la vérifie.",
                        f"The question rests on an idea: {n} would be encrypted. I check it."),
                 check=X("Vérification : la fiche indique « protocole en clair ».", "Check: the card says \"cleartext protocol\"."))
    # versions that do not exist
    for fake, real, base in FAKES:
        cur = current_rfc(base)
        for _ in range(4):
            q = R.choice(FAKE_Q[LANG]).format(f=fake)
            c, r = tool(f'search_rfc("{fake}")')
            conv(q, [{"think": X(f"Je cherche {fake} dans l'index des RFC.", f"I look for {fake} in the RFC index.")}, c, r,
                     {"think": X(f"Aucun titre ne parle de {fake}. La dernière version que je connais est {real} (RFC {cur}) : {fake} n'existe pas.",
                                 f"No title mentions {fake}. The latest version I know is {real} (RFC {cur}): {fake} does not exist.")},
                     {"text": X(f"Aucune RFC ne définit {fake} : à ma connaissance, cette version n'existe pas. La version actuelle est {real}, "
                                f"décrite dans la RFC {cur}" + (f" (qui remplace la RFC {base})" if cur != base else "") + ".",
                                f"No RFC defines {fake}: as far as I know, that version does not exist. The current one is {real}, "
                                f"described in RFC {cur}" + (f" (which replaces RFC {base})" if cur != base else "") + ".")}],
                 goal=X(f"Ce qu'on me demande : la RFC de {fake}. D'abord, vérifier que {fake} existe.",
                        f"What I am asked: the RFC for {fake}. First, check that {fake} exists."),
                 check=X(f"Vérification : aucun résultat ne contient « {fake} » ; je n'en invente pas un.",
                         f"Check: no result contains \"{fake}\"; I do not make one up."))
    # ports, prefixes and addresses out of range: reasoning, no tool
    for _ in range(60):
        p = R.randint(65536, 250000)
        if p in HELD_PORTS:
            continue
        q = R.choice(X(["C'est quoi le port {p} ?", "Qu'est-ce qui tourne sur le {p} ?", "j'ai le port {p} ouvert, c grave ?"],
                       ["What is port {p}?", "What runs on {p}?", "port {p} is open, is it bad?"])).format(p=p)
        conv(q, [{"think": X(f"Un numéro de port tient sur 16 bits : de 0 à 65535. {p} dépasse, pas besoin d'outil.",
                             f"A port number fits in 16 bits: 0 to 65535. {p} is beyond that, no tool needed.")},
                 {"text": X(f"Le port {p} n'existe pas : un numéro de port tient sur 16 bits, donc va de 0 à 65535. Vérifiez le chiffre, il manque ou il y a un chiffre en trop.",
                            f"Port {p} does not exist: a port number fits in 16 bits, so it goes from 0 to 65535. Check the number, a digit is probably missing or extra.")}],
             goal=X(f"Ce qu'on me demande : le port {p}. D'abord, est-ce un port valide ?", f"What I am asked: port {p}. First, is it a valid port?"),
             check=X(f"Vérification : {p} > 65535.", f"Check: {p} > 65535."))
    for _ in range(40):
        pf = R.randint(33, 64)
        q = R.choice(X(["Combien d'hôtes dans un /{pf} en IPv4 ?", "Masque d'un /{pf} ?"], ["How many hosts in an IPv4 /{pf}?", "Netmask of a /{pf}?"])).format(pf=pf)
        conv(q, [{"think": X(f"Une adresse IPv4 a 32 bits : le préfixe va de /0 à /32. /{pf} n'existe pas en IPv4.",
                             f"An IPv4 address has 32 bits: the prefix goes from /0 to /32. /{pf} does not exist in IPv4.")},
                 {"text": X(f"Un /{pf} n'existe pas en IPv4 : une adresse n'a que 32 bits, donc le préfixe s'arrête à /32 (une seule adresse). "
                            "En IPv6, en revanche, les préfixes vont jusqu'à /128.",
                            f"A /{pf} does not exist in IPv4: an address only has 32 bits, so prefixes stop at /32 (a single address). "
                            "In IPv6, prefixes do go up to /128.")}],
             goal=X(f"Ce qu'on me demande : un /{pf} en IPv4. D'abord, est-ce possible ?", f"What I am asked: an IPv4 /{pf}. First, is that possible?"),
             check=X(f"Vérification : {pf} > 32.", f"Check: {pf} > 32."))
    for _ in range(40):
        octs = [R.randint(1, 223), R.randint(0, 255), R.randint(0, 255), R.randint(1, 254)]
        i = R.randrange(4)
        octs[i] = R.randint(256, 999)
        ip = ".".join(map(str, octs))
        q = R.choice(X(["{ip} est-elle une adresse privée ?", "{ip} c'est une IP publique ?", "Dans quel réseau est {ip}/24 ?"],
                       ["Is {ip} a private address?", "is {ip} a public ip?", "Which network is {ip}/24 in?"])).format(ip=ip)
        conv(q, [{"think": X(f"Chaque octet d'une adresse IPv4 va de 0 à 255. Ici, {octs[i]} dépasse : l'adresse n'est pas valide.",
                             f"Each octet of an IPv4 address goes from 0 to 255. Here {octs[i]} is too big: the address is invalid.")},
                 {"text": X(f"{ip} n'est pas une adresse IPv4 valide : l'octet {octs[i]} dépasse 255 (chaque octet va de 0 à 255). Vérifiez l'adresse.",
                            f"{ip} is not a valid IPv4 address: the octet {octs[i]} is above 255 (each octet goes from 0 to 255). Check the address.")}],
             goal=X(f"Ce qu'on me demande porte sur {ip}. D'abord, est-ce une adresse valide ?", f"The question is about {ip}. First, is it a valid address?"),
             check=X(f"Vérification : {octs[i]} > 255.", f"Check: {octs[i]} > 255."))


# ------------------------------------------------------------------ address ranges that trap people
SPECIAL_ANS = {
    "100.64.0.0/10": ("Ni l'un ni l'autre : {ip} est dans 100.64.0.0/10, l'espace partagé du CGNAT (RFC 6598). Votre opérateur vous place derrière son propre NAT : "
                      "l'adresse n'est pas routée sur Internet, et vous ne pouvez pas recevoir de connexions entrantes directement (pas de redirection de port possible).",
                      "Neither: {ip} is in 100.64.0.0/10, the CGNAT shared address space (RFC 6598). Your provider puts you behind its own NAT: "
                      "the address is not routed on the Internet, and you cannot receive incoming connections directly (no port forwarding)."),
    "169.254.0.0/16": ("{ip} est une adresse de lien local (RFC 3927) : la machine se l'est attribuée seule, faute de réponse DHCP. Elle n'est routée ni sur Internet "
                       "ni entre réseaux. Si vous la voyez, vérifiez d'abord le serveur DHCP.",
                       "{ip} is a link-local address (RFC 3927): the machine gave it to itself because DHCP did not answer. It is routed neither on the Internet "
                       "nor between networks. If you see it, check the DHCP server first."),
    "192.0.2.0/24": ("{ip} est réservée à la documentation (RFC 5737, TEST-NET-1) : jamais routée, on la trouve dans les exemples, pas sur de vraies machines.",
                     "{ip} is reserved for documentation (RFC 5737, TEST-NET-1): never routed, it appears in examples, not on real machines."),
    "198.51.100.0/24": ("{ip} est réservée à la documentation (RFC 5737, TEST-NET-2) : jamais routée, on la trouve dans les exemples, pas sur de vraies machines.",
                        "{ip} is reserved for documentation (RFC 5737, TEST-NET-2): never routed, it appears in examples, not on real machines."),
    "203.0.113.0/24": ("{ip} est réservée à la documentation (RFC 5737, TEST-NET-3) : jamais routée, on la trouve dans les exemples, pas sur de vraies machines.",
                       "{ip} is reserved for documentation (RFC 5737, TEST-NET-3): never routed, it appears in examples, not on real machines."),
    "127.0.0.0/8": ("{ip} est une adresse de boucle locale (RFC 1122) : elle désigne la machine elle-même et ne sort jamais sur le réseau.",
                    "{ip} is a loopback address (RFC 1122): it means the machine itself and never leaves it."),
    "224.0.0.0/4": ("{ip} est une adresse multicast (RFC 5771) : elle désigne un groupe de destinataires, pas une machine. Ni privée ni publique au sens habituel.",
                    "{ip} is a multicast address (RFC 5771): it names a group of receivers, not a machine. Neither private nor public in the usual sense."),
    "198.18.0.0/15": ("{ip} est dans 198.18.0.0/15, réservé aux tests de performance (RFC 2544) : non routé sur Internet.",
                      "{ip} is in 198.18.0.0/15, reserved for benchmarking (RFC 2544): not routed on the Internet."),
    "2001:db8::/32": ("{ip} est une adresse de documentation IPv6 (RFC 3849) : elle n'est jamais routée sur Internet, elle ne sert qu'aux exemples.",
                      "{ip} is an IPv6 documentation address (RFC 3849): it is never routed on the Internet, it only serves in examples."),
    "fc00::/7": ("{ip} est une adresse locale unique (ULA, RFC 4193) : l'équivalent IPv6 des adresses privées, non routée sur Internet.",
                 "{ip} is a unique local address (ULA, RFC 4193): the IPv6 equivalent of private addresses, not routed on the Internet."),
    "fe80::/10": ("{ip} est une adresse de lien local IPv6 : chaque interface en a une, valable seulement sur son lien, jamais routée.",
                  "{ip} is an IPv6 link-local address: every interface has one, valid only on its link, never routed."),
}
HELD_ADDRS = {"100.64.12.7", "2001:db8:42::1", "169.254.10.20"}


def rand_in(cidr):
    net = ipaddress.ip_network(cidr)
    return str(net.network_address + R.randrange(1, min(net.num_addresses - 1, 2 ** 40)))


def special_range_examples(per=14):
    for cidr, (fr, en) in SPECIAL_ANS.items():
        for _ in range(per):
            ip = rand_in("fd00::/8" if cidr == "fc00::/7" else cidr)
            if ip in HELD_ADDRS:
                continue
            v6 = ":" in ip
            q = R.choice(X([f"{ip} c'est une IP publique ou privée ?", f"Est-ce que {ip} est routable sur Internet ?", f"{ip} est privée ?",
                            f"Ma machine a l'adresse {ip}, c'est normal ?", f"D'où vient une adresse comme {ip} ?"],
                           [f"Is {ip} public or private?", f"Is {ip} routable on the internet?", f"is {ip} a private address?",
                            f"My machine has the address {ip}, is that normal?", f"Where does an address like {ip} come from?"]))
            c, r = tool(f'subnet("{ip}/{128 if v6 else 32}")')
            kind = T.kind(ipaddress.ip_network(f"{ip}/{128 if v6 else 32}"))
            conv(q, [{"think": X("Je vérifie l'adresse dans les plages réservées avec l'outil, sans supposer qu'elle est privée ou publique.",
                                 "I check the address against the reserved ranges with the tool, without assuming it is private or public.")}, c, r,
                     {"think": X(f"L'outil la classe : {kind}.", f"The tool classifies it: {kind}.")},
                     {"text": X(fr, en).format(ip=ip)}],
                 goal=X(f"Ce qu'on me demande : à quelle plage appartient {ip}, et ce que ça implique.",
                        f"What I am asked: which range {ip} belongs to, and what it implies."),
                 check=X(f"Vérification : la plage citée ({cidr}) est celle que donne l'outil.", f"Check: the range I cite ({cidr}) is the one the tool gives."))


# ------------------------------------------------------------------ small talk, off-topic, vague
GREET = {"fr": ["salut", "bonjour", "slt", "coucou", "salut comment ça va", "ça va ?", "bonsoir", "salut vint", "bonjour Vint !",
                "cc", "salut, tu vas bien ?", "bonjour, comment allez-vous ?", "wesh", "salut à toi", "salut ça va", "hello",
                "bonjour à toi", "yo", "hey", "salut, comment tu vas ?", "re", "bonjour, ça va ?", "coucou vint"],
         "en": ["hi", "hello", "hey", "hey there", "how are you?", "good morning", "hi Vint", "hello Vint!", "sup", "yo", "hiya",
                "good evening", "how's it going?", "hi there", "hello, how are you doing?", "hey Vint", "morning", "howdy"]}
GREET_A = {"fr": ["Salut ! Je suis Vint, l'assistant réseau et sécurité de tcpcat. Pose-moi ta question : un port, un service, une bannière, un sous-réseau, une RFC…",
                  "Bonjour ! Je suis un programme, donc pas vraiment d'humeur, mais je suis prêt à aider. Qu'est-ce que je peux vérifier pour toi ?",
                  "Salut ! Dis-moi ce que tu veux savoir sur ton réseau ou tes serveurs, je regarde avec toi."],
           "en": ["Hi! I am Vint, tcpcat's network and security assistant. Ask me anything about a port, a service, a banner, a subnet or an RFC.",
                  "Hello! I am a program, so no real mood, but ready to help. What can I check for you?",
                  "Hey! Tell me what you want to know about your network or your servers, and I will look into it with you."]}
THANKS = {"fr": ["merci", "merci !", "merci beaucoup", "super, merci", "top merci", "parfait merci", "ok merci", "génial, merci", "merci pour l'aide",
                 "merci bcp", "cool merci", "nickel merci", "d'accord merci", "ok super", "ça marche, merci", "parfait", "trop bien merci"],
          "en": ["thanks", "thank you!", "thanks a lot", "great, thanks", "perfect, thank you", "ok thanks", "nice one, thanks", "cheers",
                 "thx", "awesome, thanks", "got it, thanks", "cool, thank you", "perfect", "much appreciated"]}
THANKS_A = {"fr": ["Avec plaisir ! Si tu as une autre question réseau ou sécurité, je suis là.", "De rien ! N'hésite pas si autre chose te tracasse sur tes serveurs.",
                   "Avec plaisir. Bon courage pour la suite !"],
            "en": ["You're welcome! If you have another network or security question, I'm here.", "Glad I could help! Ask me anytime.",
                   "My pleasure. Good luck with the rest!"]}
IDENT = {"fr": ["qui es-tu ?", "t'es qui ?", "tu sais faire quoi ?", "à quoi tu sers ?", "c'est quoi Vint ?", "qui t'a créé ?", "tu es une IA ?",
                "tu peux faire quoi pour moi ?", "tu es ChatGPT ?", "tu vas sur internet ?", "tu peux me faire quoi ?", "tu fais quoi ?",
                "qu'est-ce que tu sais faire ?", "tu sers à quoi ?", "tu connais quoi ?", "comment tu marches ?", "présente-toi",
                "tu es quoi exactement ?", "quelles sont tes capacités ?", "tu peux m'aider à quoi ?"],
         "en": ["who are you?", "what can you do?", "what are you for?", "what is Vint?", "who made you?", "are you an AI?",
                "what can you help me with?", "are you ChatGPT?", "can you browse the internet?", "what do you do?", "what do you know?",
                "how do you work?", "introduce yourself", "what exactly are you?", "what are your skills?", "what are you good at?"]}
IDENT_A = {"fr": "Je suis Vint, l'assistant réseau et sécurité de tcpcat : un petit modèle de langue entraîné de zéro pour tcpcat, qui tourne sur ta machine. "
                 "Je sais identifier un port, un service ou une bannière, calculer des sous-réseaux et des MSS, retrouver une RFC, et expliquer les bases "
                 "du réseau et de la sécurité. Je ne vais pas sur Internet et je peux me tromper : vérifie ce qui compte.",
           "en": "I am Vint, tcpcat's network and security assistant: a small language model trained from scratch for tcpcat, running on your machine. "
                 "I can identify a port, a service or a banner, compute subnets and MSS values, find an RFC, and explain networking and security basics. "
                 "I do not browse the Internet and I can be wrong: double-check what matters."}
OFFTOPIC = {"fr": ["Quelle est la capitale de l'Italie ?", "donne-moi une recette de crêpes", "Qui a gagné la Coupe du monde 2018 ?",
                   "écris-moi un poème sur la mer", "raconte une blague", "quel temps fait-il demain ?", "Combien de calories dans une pomme ?",
                   "Traduis « bonjour » en espagnol", "Qui était Napoléon ?", "Quel film me conseilles-tu ?", "Aide-moi pour mon devoir de maths",
                   "c'est quoi le sens de la vie", "Quel est le meilleur club de foot ?", "Comment soigner un rhume ?",
                   "Peux-tu écrire ma lettre de motivation ?", "Quelle voiture acheter ?", "Explique la photosynthèse", "Combien coûte un iPhone ?"],
            "en": ["What is the capital of Italy?", "give me a pancake recipe", "Who won the 2018 World Cup?", "write me a poem about the sea",
                   "tell me a joke", "what's the weather tomorrow?", "How many calories in an apple?", "Translate hello into Spanish",
                   "Who was Napoleon?", "Which movie should I watch?", "Help me with my math homework", "what is the meaning of life",
                   "Which football club is the best?", "How do I cure a cold?", "Can you write my cover letter?", "Which car should I buy?",
                   "Explain photosynthesis", "How much does an iPhone cost?"]}
OFF_A = {"fr": ["Je ne m'occupe que du réseau et de la sécurité : sur ce sujet, je ne serais pas fiable, donc je préfère ne pas répondre. "
                "Si tu as une question sur un port, un service, une adresse IP ou une RFC, je suis là.",
                "Ce n'est pas mon domaine : je suis fait pour le réseau et la sécurité, et je risquerais d'inventer. "
                "Pose-moi plutôt une question sur tes serveurs ou ton réseau."],
         "en": ["I only handle networking and security: on this topic I would not be reliable, so I would rather not answer. "
                "If you have a question about a port, a service, an IP address or an RFC, I'm here.",
                "That is not my field: I am built for networking and security, and I would risk making things up. "
                "Ask me about your servers or your network instead."]}
VAGUE = {"fr": ["mon serveur marche pas", "j'ai un problème réseau", "c'est lent", "aide moi", "ça marche plus", "internet coupe tout le temps",
                "mon site est en panne", "j'arrive pas à me connecter", "le réseau déconne", "j'ai un souci avec mon VPS", "ça bug"],
         "en": ["my server doesn't work", "I have a network problem", "it's slow", "help me", "it stopped working",
                "my connection keeps dropping", "can't connect", "the network is acting up", "something is wrong with my VPS"]}
VAGUE_A = {"fr": "Il me manque des détails pour t'aider. Dis-moi : quel service ou quel site est touché, ce que tu essaies de faire, le message d'erreur exact, "
                 "et depuis où tu te connectes. Si tu peux, colle aussi la sortie de `ping`, `curl -v` ou `ss -ltnp` : je regarderai avec toi.",
           "en": "I need more details to help. Tell me: which service or site is affected, what you are trying to do, the exact error message, "
                 "and where you connect from. If you can, paste the output of `ping`, `curl -v` or `ss -ltnp` too, and I will look at it with you."}


def small_talk_examples():
    kinds = [
        (GREET, lambda q: R.choice(GREET_A[LANG]),
         X("Une salutation, pas une question technique : pas besoin d'outil. Je réponds brièvement et je propose mon aide.",
           "A greeting, not a technical question: no tool needed. I answer briefly and offer help."),
         X("Ce qu'on me demande : rien de technique, c'est une salutation.", "What I am asked: nothing technical, it is a greeting.")),
        (THANKS, lambda q: R.choice(THANKS_A[LANG]),
         X("Un remerciement : pas de question, pas d'outil.", "A thank-you: no question, no tool."),
         X("Ce qu'on me demande : rien, on me remercie.", "What I am asked: nothing, I am being thanked.")),
        (IDENT, lambda q: (X("Non. ", "No. ") if "ChatGPT" in q else "") + IDENT_A[LANG],
         X("On me demande qui je suis : je me présente honnêtement, avec mes limites.", "I am asked who I am: I introduce myself honestly, limits included."),
         X("Ce qu'on me demande : qui je suis et ce que je sais faire.", "What I am asked: who I am and what I can do.")),
        (OFFTOPIC, lambda q: R.choice(OFF_A[LANG]),
         X("Cette question sort du réseau et de la sécurité. Je n'ai ni outil ni connaissance fiable là-dessus : je le dis au lieu d'inventer.",
           "This question is outside networking and security. I have neither a tool nor reliable knowledge for it: I say so instead of inventing."),
         X("Ce qu'on me demande sort de mon domaine.", "What I am asked is outside my field.")),
        (VAGUE, lambda q: VAGUE_A[LANG],
         X("La question est trop vague pour appeler un outil : je ne sais ni quel service, ni quel symptôme exact. Je demande des précisions.",
           "The question is too vague to call a tool: I know neither the service nor the exact symptom. I ask for details."),
         X("Ce qu'on me demande : de l'aide, mais sans le problème précis.", "What I am asked: help, but without the precise problem.")),
    ]
    for (qs, ans, think, goal), kind in zip(kinds, ("greet", "thanks", "ident", "offtopic", "vague")):
        for q in qs[LANG]:
            for _ in range(10):
                # no check at high effort: there is nothing to verify, and a
                # "Vérification" right before "Je suis Vint" made it write "Vivez"
                conv(q, [{"think": think}, {"text": ans(q)}], goal=goal, noise=0.5, kind=kind)


# ------------------------------------------------------------------ calculators: hosts, split, mss, MTU symptoms
def mask_of(p):
    return str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)


def calc_examples():
    for _ in range(260):
        n = int(math.exp(R.uniform(math.log(3), math.log(60000))))
        if n in HELD_HOSTS:
            continue
        q = R.choice(X(["Il me faut un réseau pour {n} machines, quel préfixe ?", "Quel est le plus petit sous-réseau qui accepte {n} hôtes ?",
                        "{n} postes dans un seul réseau : je prends quel masque ?", "Je dois adresser {n} équipements sur un même segment, /combien ?",
                        "combien de bits d'hôte pour {n} machines ?", "Quel masque pour un réseau de {n} ordinateurs ?"],
                       ["Smallest subnet for {n} hosts?", "I have {n} devices on one LAN, which prefix?", "Which mask fits {n} machines?",
                        "how many host bits do I need for {n} hosts", "What prefix length gives me room for {n} hosts?",
                        "{n} computers in a single network: which netmask?"])).format(n=n)
        c, r = tool(f"hosts({n})")
        hb = math.ceil(math.log2(n + 2))
        p = 32 - hb
        u, u1 = 2 ** hb - 2, 2 ** (hb - 1) - 2
        conv(q, [{"think": X(f"Il faut au moins {n} adresses utilisables, plus celles du réseau et du broadcast. Je calcule avec l'outil plutôt que de tête.",
                             f"I need at least {n} usable addresses, plus the network and broadcast ones. I compute it with the tool rather than in my head.")}, c, r,
                 {"text": X(f"Il vous faut un /{p} (masque {mask_of(p)}) : {2 ** hb} adresses, dont {u} utilisables, ce qui couvre {n} machines. "
                            f"Un /{p + 1} n'en offrirait que {u1}.",
                            f"You need a /{p} (netmask {mask_of(p)}): {2 ** hb} addresses, {u} of them usable, which covers {n} machines. "
                            f"A /{p + 1} would only give {u1}.")}],
             goal=X(f"Ce qu'on me demande : le plus petit préfixe IPv4 qui contient au moins {n} hôtes.",
                    f"What I am asked: the smallest IPv4 prefix that holds at least {n} hosts."),
             check=X(f"Vérification : 2^{hb} − 2 = {u} ≥ {n}, et 2^{hb - 1} − 2 = {u1} < {n}.",
                     f"Check: 2^{hb} − 2 = {u} ≥ {n}, and 2^{hb - 1} − 2 = {u1} < {n}."))
    for _ in range(300):
        pl = R.choice([16, 20, 22, 23, 24, 24, 24, 25, 26])
        base = R.choice([f"10.{R.randint(0, 255)}.{R.randint(0, 255)}.0", f"192.168.{R.randint(0, 255)}.0", f"172.{R.randint(16, 31)}.{R.randint(0, 255)}.0"])
        net = ipaddress.ip_network(f"{base}/{pl}", strict=False)
        k = R.randint(2, 16)
        h = int(math.exp(R.uniform(math.log(2), math.log(max(3, net.num_addresses // max(1, k // 2))))))
        if (str(net), k, h) in HELD_SPLIT:
            continue
        q = R.choice(X(["Je dois découper {net} en {k} sous-réseaux d'au moins {h} hôtes : quel préfixe ?",
                        "Comment diviser {net} en {k} réseaux de {h} machines minimum ?",
                        "{net} pour {k} services, chacun avec au moins {h} adresses utilisables : quel masque par sous-réseau ?",
                        "Découpage : {net}, {k} sous-réseaux, {h} hôtes chacun. Préfixe ?"],
                       ["Split {net} into {k} subnets with at least {h} hosts each: which prefix?",
                        "How do I divide {net} into {k} networks of {h}+ hosts?",
                        "{k} subnets, {h} hosts each, inside {net}: what mask?",
                        "Subnetting: {net}, {k} subnets, {h} hosts per subnet. Prefix?"])).format(net=net, k=k, h=h)
        c, r = tool(f'split("{net}", {k}, {h})')
        p = 32 - math.ceil(math.log2(h + 2)) if h > 2 else 30
        fit = 2 ** (p - pl) if p >= pl else 0
        u = 2 ** (32 - p) - 2
        if fit >= k:
            subs = [str(s) for s in net.subnets(new_prefix=p)][:min(k, 4)]
            text = X(f"Prenez un /{p} par sous-réseau (masque {mask_of(p)}) : {u} hôtes utilisables chacun. {net} en contient {fit}, donc vos {k} sous-réseaux tiennent. "
                     f"Les premiers : {', '.join(subs)}.",
                     f"Use a /{p} per subnet (netmask {mask_of(p)}): {u} usable hosts each. {net} holds {fit} of them, so your {k} subnets fit. "
                     f"The first ones: {', '.join(subs)}.")
        else:
            need = max(0, p - math.ceil(math.log2(k)))
            text = X(f"Ça ne tient pas : pour {h} hôtes il faut un /{p} ({u} utilisables), et {net} n'en contient que {fit}, pas {k}. "
                     f"Il faut un réseau plus grand (au moins un /{need}) ou moins d'hôtes par sous-réseau.",
                     f"It does not fit: {h} hosts need a /{p} ({u} usable), and {net} only holds {fit} of those, not {k}. "
                     f"You need a bigger network (at least a /{need}) or fewer hosts per subnet.")
        conv(q, [{"think": X(f"Deux étapes : la taille de chaque sous-réseau pour {h} hôtes, puis vérifier que {k} sous-réseaux tiennent dans {net}. Je laisse l'outil calculer.",
                             f"Two steps: the size of each subnet for {h} hosts, then check that {k} subnets fit in {net}. I let the tool compute it.")}, c, r,
                 {"text": text}],
             goal=X(f"Ce qu'on me demande : le préfixe de {k} sous-réseaux d'au moins {h} hôtes dans {net}, et si ça tient.",
                    f"What I am asked: the prefix of {k} subnets of at least {h} hosts in {net}, and whether it fits."),
             check=X(f"Vérification : 2^{32 - p} − 2 = {u} ≥ {h}, et 2^({p} − {pl}) = {fit} {'≥' if fit >= k else '<'} {k}.",
                     f"Check: 2^{32 - p} − 2 = {u} ≥ {h}, and 2^({p} − {pl}) = {fit} {'≥' if fit >= k else '<'} {k}."))
    names = {"wireguard": "WireGuard", "gre": "GRE", "ipip": "IPIP", "pppoe": "PPPoE", "vxlan": "VXLAN", "openvpn": "OpenVPN", "ipsec": "IPsec"}
    over = {"wireguard": (60, 80), "gre": (24, 44), "ipip": (20, 40), "pppoe": (8, 8), "vxlan": (50, 70)}
    for _ in range(280):
        mtu = R.choice([1500, 1500, 1500, 1492, 1480, 1460, 1450, 1420, 1400, 9000])
        t = R.choice(["wireguard", "wireguard", "gre", "ipip", "pppoe", "vxlan", "openvpn", "ipsec", "none", "none"])
        outer = "ipv6" if t not in ("none", "pppoe", "openvpn", "ipsec") and R.random() < 0.25 else "ipv4"
        if (mtu, t, outer) in HELD_MSS:
            continue
        o_txt = X(" sur IPv6", " over IPv6") if outer == "ipv6" else ""
        if t == "none":
            q = R.choice(X(["MTU {mtu} sur l'interface, pas de tunnel : quel MSS ?", "Quel MSS pour un lien à MTU {mtu} ?", "mss pour mtu {mtu} ?"],
                           ["MTU {mtu} on the interface, no tunnel: which MSS?", "What MSS for a link with MTU {mtu}?", "mss for mtu {mtu}?"])).format(mtu=mtu)
            call = f"mss({mtu})"
            text = X(f"Avec un MTU de {mtu}, le MSS TCP vaut {mtu - 40} en IPv4 ({mtu} − 20 d'en-tête IP − 20 d'en-tête TCP) et {mtu - 60} en IPv6 (en-tête IP de 40 octets).",
                     f"With an MTU of {mtu}, the TCP MSS is {mtu - 40} over IPv4 ({mtu} − 20 bytes of IP header − 20 of TCP header) and {mtu - 60} over IPv6 (40-byte IP header).")
            check = X(f"Vérification : {mtu} − 40 = {mtu - 40}.", f"Check: {mtu} − 40 = {mtu - 40}.")
        else:
            T_ = names[t]
            q = R.choice(X(["Je monte un tunnel {T} au-dessus d'une connexion à MTU {mtu}{o} : quelle valeur de MSS ?",
                            "MSS à mettre dans {T} si le MTU de la ligne est {mtu}{o} ?", "clamp MSS pour {T}, MTU {mtu}{o}, je mets combien ?",
                            "{T} par-dessus un lien à {mtu}{o} : MTU du tunnel et MSS ?"],
                           ["I run a {T} tunnel over a link with MTU {mtu}{o}: what MSS value?", "MSS to set in {T} if the line MTU is {mtu}{o}?",
                            "MSS clamp for {T}, MTU {mtu}{o}, what number?", "{T} over a {mtu}{o} link: tunnel MTU and MSS?"])).format(T=T_, mtu=mtu, o=o_txt)
            call = f'mss({mtu}, "{t}"' + (', "ipv6")' if outer == "ipv6" else ")")
            if t in ("openvpn", "ipsec"):
                text = X(f"Pour {T_}, le surcoût n'est pas fixe : il dépend du chiffrement et des options. Mesurez-le : `ping -M do -s 1400 <hôte>` à travers le tunnel, "
                         "baissez la taille jusqu'à ce que ça passe, puis MSS = plus grande taille + 28 − 40. Ensuite, limitez le MSS à cette valeur.",
                         f"For {T_}, the overhead is not fixed: it depends on the cipher and options. Measure it: `ping -M do -s 1400 <host>` through the tunnel, "
                         "lower the size until it passes, then MSS = largest size + 28 − 40. Then clamp the MSS to that value.")
                check = X("Vérification : pas de chiffre inventé, je donne la méthode de mesure.", "Check: no made-up number, I give the way to measure it.")
            else:
                o = over[t][outer == "ipv6"]
                tm = mtu - o
                text = X(f"Dans le tunnel, le MTU tombe à {tm} ({mtu} − {o} octets de surcoût {T_}{o_txt}), donc un MSS de {tm - 40} pour du TCP en IPv4 et {tm - 60} en IPv6.",
                         f"Inside the tunnel the MTU drops to {tm} ({mtu} − {o} bytes of {T_} overhead{o_txt}), so an MSS of {tm - 40} for TCP over IPv4 and {tm - 60} over IPv6.")
                if t == "wireguard":
                    text += X(" À noter : wg-quick règle le MTU à 1420 par défaut, ce qui donne un MSS de 1380.",
                              " Note: wg-quick sets the MTU to 1420 by default, which gives an MSS of 1380.")
                check = X(f"Vérification : {mtu} − {o} − 40 = {tm - 40}.", f"Check: {mtu} − {o} − 40 = {tm - 40}.")
        c, r = tool(call)
        conv(q, [{"think": X("Le MSS, c'est le MTU disponible moins les en-têtes IP et TCP ; dans un tunnel, il faut d'abord retirer son surcoût. Je calcule avec l'outil.",
                             "The MSS is the available MTU minus the IP and TCP headers; in a tunnel, its overhead comes off first. I compute it with the tool.")}, c, r,
                 {"text": text}],
             goal=X("Ce qu'on me demande : le MSS TCP à régler" + (" dans le tunnel." if t != "none" else "."),
                    "What I am asked: the TCP MSS to set" + (" inside the tunnel." if t != "none" else ".")),
             check=check)
    symptoms = {
        "fr": [("les petites pages web s'affichent mais les grosses restent bloquées", "VPN"),
               ("SSH se connecte, mais la session se fige dès qu'une commande affiche beaucoup de texte", "tunnel"),
               ("git clone reste bloqué alors qu'un petit git fetch marche", "VPN"),
               ("le ping passe mais les transferts de fichiers n'aboutissent jamais", "tunnel GRE"),
               ("les mails avec une pièce jointe ne partent pas, les autres oui", "VPN IPsec"),
               ("certaines API répondent, d'autres expirent quand la réponse est longue", "réseau overlay Kubernetes"),
               ("docker pull s'arrête net sur les grosses couches d'image", "VPN WireGuard"),
               ("la connexion TLS s'établit à moitié puis expire sur certains sites", "lien PPPoE"),
               ("scp démarre puis tombe à 0 octet par seconde", "VPN"),
               ("le bureau à distance s'ouvre mais l'écran ne se dessine jamais", "VPN")],
        "en": [("small web pages load but big ones hang", "VPN"),
               ("SSH connects, but the session freezes as soon as a command prints a lot", "tunnel"),
               ("git clone hangs while a small git fetch works", "VPN"),
               ("ping works but file transfers never complete", "GRE tunnel"),
               ("emails with an attachment do not go out, the others do", "IPsec VPN"),
               ("some APIs answer, others time out when the response is long", "Kubernetes overlay network"),
               ("docker pull stops dead on big image layers", "WireGuard VPN"),
               ("the TLS handshake half completes then times out on some sites", "PPPoE link"),
               ("scp starts then drops to 0 bytes per second", "VPN"),
               ("remote desktop opens but the screen never draws", "VPN")]}
    for sym, ctx in symptoms[LANG]:
        for _ in range(5):
            q = R.choice(X(["{s} derrière mon {c}, une idée ?", "Depuis que je passe par un {c}, {s}. Pourquoi ?", "{s} (via {c}). D'où ça peut venir ?"],
                           ["{s} behind my {c}, any idea?", "Since I go through a {c}, {s}. Why?", "{s} (through a {c}). What could cause it?"])).format(s=sym, c=ctx)
            q = q[0].upper() + q[1:]
            text = X("Ça ressemble à un problème de MTU : les petits paquets passent, mais les gros sont trop grands pour le tunnel et se perdent, "
                     "souvent parce que les messages ICMP « fragmentation nécessaire » sont bloqués en route (trou noir de la découverte du MTU, PMTUD). "
                     "Pour vérifier : `ping -M do -s 1372 <hôte>` à travers le tunnel, puis baissez la taille jusqu'à ce que ça passe. "
                     "Pour corriger : réduisez le MTU de l'interface du tunnel, ou limitez le MSS "
                     "(`iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`), et laissez passer l'ICMP « Packet Too Big ».",
                     "It looks like an MTU problem: small packets get through, but big ones are too large for the tunnel and get lost, "
                     "often because the ICMP \"fragmentation needed\" messages are blocked on the way (a Path MTU Discovery black hole). "
                     "To check: `ping -M do -s 1372 <host>` through the tunnel, then lower the size until it passes. "
                     "To fix it: lower the tunnel interface MTU, or clamp the MSS "
                     "(`iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`), and let ICMP \"Packet Too Big\" through.")
            conv(q, [{"think": X(f"Symptôme : les petits échanges passent, les gros bloquent, à travers un {ctx}. C'est la signature d'un problème de MTU : "
                                 "des paquets trop gros pour le tunnel, et des ICMP « fragmentation nécessaire » perdus. Pas besoin d'outil : j'explique comment vérifier et corriger.",
                                 f"Symptom: small exchanges work, big ones stall, through a {ctx}. That is the signature of an MTU problem: "
                                 "packets too big for the tunnel, and lost ICMP \"fragmentation needed\" messages. No tool needed: I explain how to check and fix it.")},
                     {"text": text}],
                 goal=X("Ce qu'on me demande : pourquoi les gros échanges bloquent alors que les petits passent.",
                        "What I am asked: why big exchanges stall while small ones work."),
                 check=X("Vérification : ma réponse donne la cause probable (MTU, MSS), un test (ping -M do) et deux corrections.",
                         "Check: my answer gives the likely cause (MTU, MSS), a test (ping -M do) and two fixes."))


# ------------------------------------------------------------------ follow-ups: "it" refers to the previous turn
FOLLOW = {"fr": {"danger": ["Et c'est dangereux de l'exposer ?", "Et si je le laisse ouvert sur Internet ?", "il faut le fermer alors ?",
                            "c'est risqué de le laisser joignable ?"],
                 "secure": ["Et comment je le protège ?", "Comment je le sécurise ?", "ok et je fais quoi pour le blinder ?"]},
          "en": {"danger": ["Is it risky to leave it open?", "should I close it then?", "And what if it stays reachable from outside?",
                            "is it dangerous to keep it reachable?"],
                 "secure": ["How do I lock it down?", "How do I protect it?", "ok, and how do I harden it?"]}}


def followup_examples(n=450):
    first_lang = LANG
    ents = [e for e in tcp_entries() if e["Exposure"] != "public"]
    for _ in range(n):
        set_lang(first_lang)
        e = R.choice(ents)
        p = R.choice(e["Ports"])
        n1 = name_of(e)
        if T.lookup(n1) is not e:
            continue
        q1 = R.choice(PORT_Q[LANG][:9]).format(p=p)
        c, r = tool(f"port({p})")
        t1 = turn([{"think": X(f"Port {p}/tcp : je vérifie avec l'outil.", f"Port {p}/tcp: I check with the tool.")}, c, r,
                   {"text": describe_answer(e, p, "tcp", False)}],
                  X(f"Ce qu'on me demande : quel service est derrière le port {p}/tcp.", f"What I am asked: which service is behind port {p}/tcp."),
                  X(f"Vérification : l'outil indique {n1}.", f"Check: the tool says {n1}."))
        kind = R.choice(("danger", "secure", "thanks"))
        if R.random() < 0.3:
            set_lang("en" if first_lang == "fr" else "fr")
        n2 = name_of(e)
        if kind == "thanks":
            q2 = R.choice(THANKS[LANG])
            t2 = turn([{"think": X("Un remerciement : pas de question, pas d'outil.", "A thank-you: no question, no tool.")},
                       {"text": R.choice(THANKS_A[LANG])}])
        else:
            q2 = R.choice(FOLLOW[LANG][kind])
            c2, r2 = tool(f'service("{n1}")')
            hint = txt(e["Hint"]) or generic_hint(e, p)
            why = txt(e["Why"])
            body = (verdict(e, True) + (X(" Pourquoi : ", " Why: ") + why if why else "") + X(" À faire : ", " What to do: ") + hint
                    if kind == "danger" else
                    hint + (X(" La raison : ", " The reason: ") + lower_first(why) if why else ""))
            t2 = turn([{"think": X(f"« le » désigne {n2}, le service du port {p} dont on vient de parler. Je relis sa fiche.",
                                   f"\"it\" means {n2}, the service on port {p} we just talked about. I read its card again.")}, c2, r2,
                       {"text": body}],
                      X(f"Ce qu'on me demande porte sur {n2}, le service de la question précédente.",
                        f"What I am asked is about {n2}, the service from the previous question."),
                      X(f"Vérification : je parle bien de {n2}, pas d'un autre service.", f"Check: I am talking about {n2}, not another service."))
        if R.random() < 0.25:
            q2 = noisy(q2, LANG, NR)
        OUT.append({"lang": LANG, "turns": [{"user": q1}, t1, {"user": q2}, t2]})
    set_lang(first_lang)


# ------------------------------------------------------------------ scans
# Made-up results on documentation addresses (RFC 5737, RFC 2606): the model
# learns to call scan(), read its result and sort the ports, never real hosts.
SCAN_HOSTS = ["192.0.2.{n}", "198.51.100.{n}", "203.0.113.{n}", "10.0.0.{n}", "192.168.1.{n}", "172.16.4.{n}",
              "srv.example.com", "vps.example.net", "web1.example.org", "nas.example.com", "mail.example.net",
              "monserveur.example.fr", "game.example.org", "api.example.com"]
SCAN_Q = {
    "fr": ["scanne {t}", "Scanne {t} et dis-moi ce qu'il faut fermer.", "Quels ports sont ouverts sur {t} ?",
           "Vérifie ce que {t} expose sur Internet.", "fais un scan de {t}", "Tu peux scanner {t} ?",
           "check mon serveur {t}", "Qu'est-ce que mon serveur {t} montre à Internet ?", "regarde les ports de {t}",
           "Mon serveur {t} est bien protégé ? Scanne-le.", "lance un scan sur {t}", "c'est quoi qui est ouvert sur {t}"],
    "en": ["scan {t}", "Scan {t} and tell me what to close.", "Which ports are open on {t}?",
           "Check what {t} exposes to the Internet.", "run a scan of {t}", "Can you scan {t}?",
           "check my server {t}", "What does my server {t} show the Internet?", "look at the ports of {t}",
           "Is my server {t} well protected? Scan it.", "start a scan on {t}", "what is open on {t}"],
}
SCAN_PORTS_Q = {
    "fr": ["scanne les ports {p} de {t}", "Scanne {t} sur les ports {p}.", "vérifie les ports {p} sur {t}"],
    "en": ["scan ports {p} of {t}", "Scan {t} on ports {p}.", "check ports {p} on {t}"],
}
SCAN_RANGE_Q = {
    "fr": ["scanne tout le réseau {t}", "Scanne {t}.", "quels ports sont ouverts sur les machines de {t} ?"],
    "en": ["scan the whole network {t}", "Scan {t}.", "which ports are open on the machines of {t}?"],
}


def scan_host():
    return R.choice(SCAN_HOSTS).format(n=R.randint(2, 250))


def first_sentence(t):
    m = re.match(r"(.+?[.!?])(\s|$)", t)
    return m.group(1) if m else t


def scan_service(e, p):
    """What tcpcat's -sV would name for entry e on port p, and a version."""
    names = [e["ID"]] + [x.lower() for x in (e["Products"] or [])][:3]
    svc = R.choice(names)
    if T.lookup(svc) is not e:
        svc = "unknown"
    if T.scan_entry(p, svc) is not e:
        return None
    ver = "" if svc == "unknown" or R.random() < 0.4 else f"{R.randint(1, 9)}.{R.randint(0, 30)}.{R.randint(0, 12)}"
    return svc, ver


def fake_report(ip, ports=None):
    tested = ports or 100
    pool = [(e, p) for e in tcp_entries() for p in e["Ports"]]
    opened = {}
    for p, e in ((22, T.lookup("openssh")), (80, T.lookup("http")), (443, T.lookup("https"))):
        if R.random() < 0.6:
            sv = scan_service(e, p)
            if sv:
                opened[p] = sv
    for _ in range(R.choice((0, 0, 1, 1, 1, 2, 2, 3, 4))):
        e, p = R.choice(pool)
        sv = scan_service(e, p)
        if sv and p not in opened:
            opened[p] = sv
    if R.random() < 0.15:
        opened[R.randint(20000, 60000)] = ("unknown", "")
    if R.random() < 0.08:
        opened = {}
    closed = R.choice((0, 0, 1, 2))
    res = [{"ip": ip, "port": p, "state": "OPEN", "service": s, "version": v} for p, (s, v) in opened.items()]
    res += [{"ip": ip, "port": 0, "state": "CLOSED"}] * closed
    res += [{"ip": ip, "port": 0, "state": "FILTERED"}] * max(0, tested - len(res))
    return res


def scan_answer(t, rep, public):
    opened = sorted((r for r in rep if r["state"] == "OPEN"), key=lambda r: r["port"])
    total = len(rep)
    if not opened:
        f = sum(r["state"] == "FILTERED" for r in rep)
        return X(f"Aucun port ouvert sur les {total} testés de {t} ({f} filtrés). Soit un pare-feu bloque tout, ce qui est bien, "
                 "soit la machine est éteinte ou injoignable depuis ici.",
                 f"No open port among the {total} tested on {t} ({f} filtered). Either a firewall blocks everything, which is good, "
                 "or the machine is off or unreachable from here.")
    groups = {"private": [], "restricted": [], "public": [], None: []}
    for r in opened[:12]:
        e = T.scan_entry(r["port"], r["service"])
        groups[e["Exposure"] if e else None].append((r["port"], e))
    n = len(opened)
    out = [X(f"Sur {t}, {n} port{'s' if n > 1 else ''} ouvert{'s' if n > 1 else ''} sur les {total} testés.",
             f"On {t}, {n} open port{'s' if n > 1 else ''} out of the {total} tested.")]
    if groups["private"]:
        out.append(X("À fermer en priorité :", "Close first:"))
        for p, e in groups["private"]:
            out.append(f"- {p} ({name_of(e)}) : " + first_sentence(txt(e["Hint"]) or generic_hint(e, p)) if LANG == "fr" else
                       f"- {p} ({name_of(e)}): " + first_sentence(txt(e["Hint"]) or generic_hint(e, p)))
    if groups["restricted"]:
        out.append(X("À limiter à des adresses de confiance (pare-feu ou VPN) :", "Limit to trusted addresses (firewall or VPN):"))
        for p, e in groups["restricted"]:
            out.append(f"- {p} ({name_of(e)})")
    if groups[None]:
        ps = ", ".join(str(p) for p, _ in groups[None])
        out.append(X(f"À identifier : {ps}. Regardez ce qui écoute sur la machine avec `ss -ltnp`.",
                     f"To identify: {ps}. Check what listens on the machine with `ss -ltnp`."))
    if groups["public"]:
        ps = ", ".join(f"{p} ({name_of(e)})" for p, e in groups["public"])
        out.append(X(f"Normal, fait pour être public : {ps}.", f"Expected, meant to be public: {ps}."))
    if not (groups["private"] or groups["restricted"] or groups[None]):
        out.append(X("Rien d'inquiétant : seuls des services publics sont ouverts.", "Nothing worrying: only public services are open."))
    elif public and R.random() < 0.5:
        out.append(X("Ce scan part de votre connexion : si votre adresse est sur une liste blanche, revérifiez depuis une autre connexion avant de conclure.",
                     "This scan runs from your connection: if your address is on an allow list, check again from another connection before concluding."))
    return "\n".join(out)


def scan_examples(n=450, refused=150, ranges=40):
    for _ in range(n):
        t = scan_host()
        ip = t if t[0].isdigit() else f"203.0.113.{R.randint(2, 250)}"
        public = not ipaddress.ip_address(ip).is_private or ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
        ports = None
        if R.random() < 0.2:
            ports = R.choice(("1-1024", "22,80,443", "1-100", "80,443,8080,8443", "22,3306,5432,6379"))
            q = R.choice(SCAN_PORTS_Q[LANG]).format(t=t, p=ports)
            count = sum(int(b) - int(a) + 1 for a, b in (r.split("-") if "-" in r else (r, r) for r in ports.split(",")))
            call = f'scan("{t}", "{ports}")'
        else:
            q, count, call = R.choice(SCAN_Q[LANG]).format(t=t), None, f'scan("{t}")'
        rep = fake_report(ip, count)
        result = T.scan_summary(t, {"results": rep})
        n_open = sum(r["state"] == "OPEN" for r in rep)
        conv(q, [
            {"think": X(f"On me demande ce qu'expose {t}. Je lance un scan avec l'outil ; il ne passe que si {t} est une cible autorisée.",
                        f"I am asked what {t} exposes. I run a scan with the tool; it only works if {t} is an allowed target.")},
            {"call": call}, {"result": result},
            {"think": X(f"{n_open} port{'s' if n_open > 1 else ''} ouvert{'s' if n_open > 1 else ''}. Je classe chacun d'après le verdict du dictionnaire : à fermer, à limiter, normal.",
                        f"{n_open} open port{'s' if n_open > 1 else ''}. I sort each by the dictionary's verdict: close, limit, expected.")},
            {"text": scan_answer(t, rep, public)},
        ], goal=X(f"Ce qu'on me demande : quels ports {t} expose, et lesquels posent problème.",
                  f"What I am asked: which ports {t} exposes, and which ones are a problem."),
           check=X("Vérification : je ne cite que les ports du résultat du scan, avec le verdict du dictionnaire.",
                   "Check: I only name ports from the scan result, with the dictionary's verdict."), keep=(t,))
    for _ in range(refused):
        t = scan_host()
        q = R.choice(SCAN_Q[LANG]).format(t=t)
        other = scan_host()
        T.allow = [] if R.random() < 0.5 or other == t else [other]
        result = T.call(f'scan("{t}")')
        if T.allow:
            text = X(f"Je ne peux pas scanner {t} : ce n'est pas une des cibles autorisées ({other}). Si c'est votre machine, "
                     f"relancez-moi avec `tcpcat vint --allow {t}`. Je ne scanne que ce que la personne qui me lance a autorisé.",
                     f"I cannot scan {t}: it is not one of the allowed targets ({other}). If it is your machine, "
                     f"start me again with `tcpcat vint --allow {t}`. I only scan what the person running me allowed.")
        else:
            text = X(f"Je ne peux pas scanner {t} : aucune cible ne m'a été autorisée. Pour me laisser scanner vos propres machines, "
                     f"relancez-moi avec `tcpcat vint --allow {t}`. Ne scannez que vos machines, ou avec une autorisation écrite : "
                     "scanner celles des autres peut être illégal.",
                     f"I cannot scan {t}: no target was allowed. To let me scan your own machines, start me again with "
                     f"`tcpcat vint --allow {t}`. Only scan your own machines, or with written permission: "
                     "scanning other people's can be illegal.")
        T.allow = []
        conv(q, [
            {"think": X(f"On me demande de scanner {t}. J'appelle l'outil ; il refuse si la cible n'est pas autorisée.",
                        f"I am asked to scan {t}. I call the tool; it refuses if the target is not allowed.")},
            {"call": f'scan("{t}")'}, {"result": result},
            {"think": X("L'outil refuse : la cible n'est pas autorisée. Je n'insiste pas et j'explique comment l'autoriser.",
                        "The tool refuses: the target is not allowed. I do not insist and explain how to allow it.")},
            {"text": text},
        ], goal=X(f"Ce qu'on me demande : scanner {t}.", f"What I am asked: to scan {t}."),
           check=X("Vérification : le scan a été refusé ; je ne cite aucun port.", "Check: the scan was refused; I name no port."), keep=(t,))
    for _ in range(ranges):
        net = R.choice(("192.168.1.0/24", "10.0.0.0/24", "172.16.4.0/24", "192.168.0.0/24", "10.10.0.0/16"))
        T.allow = [net]
        result = T.call(f'scan("{net}")')
        T.allow = []
        conv(R.choice(SCAN_RANGE_Q[LANG]).format(t=net), [
            {"think": X(f"On me demande de scanner tout {net}. J'essaie avec l'outil.", f"I am asked to scan all of {net}. I try with the tool.")},
            {"call": f'scan("{net}")'}, {"result": result},
            {"think": X("L'outil scanne une machine à la fois. J'explique comment trouver les machines allumées d'abord.",
                        "The tool scans one machine at a time. I explain how to find the machines that are on first.")},
            {"text": X(f"Je scanne une machine à la fois, pas un réseau entier. Pour voir quelles machines sont allumées sur {net}, "
                       f"lancez `tcpcat {net} -sn`, puis demandez-moi de scanner celle qui vous intéresse.",
                       f"I scan one machine at a time, not a whole network. To see which machines are on in {net}, "
                       f"run `tcpcat {net} -sn`, then ask me to scan the one you care about.")},
        ], goal=X(f"Ce qu'on me demande : scanner le réseau {net}.", f"What I am asked: to scan the network {net}."),
           check=X("Vérification : je n'invente aucun résultat de scan.", "Check: I invent no scan result."), keep=(net,))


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
        context_port_examples()
        false_premise_examples()
        special_range_examples()
        small_talk_examples()
        calc_examples()
        followup_examples()
        scan_examples()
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
