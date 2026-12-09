"""Score the fine-tuned model on questions it never saw in training.

Each case checks what can be checked automatically: did it call the right
tool with the right argument, and does the answer contain the right facts.
Open questions are printed for a human read.

    python eval.py [--run runs/sft]
"""
import argparse
import contextlib
import io
import ipaddress
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.cli import Brain, answer  # noqa: E402
from vint.tools import Tools  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (question, expected call regex, words the answer must contain)
CASES = [
    ("Sur mon VPS le port 6379 répond, je dois m'inquiéter ?", r"port\(6379\)", ["Redis"]),
    ("Quelqu'un peut m'expliquer ce que fait le port 3389 ?", r"port\(3389\)", ["RDP|Bureau à distance|Remote Desktop"]),
    ("le 27017 est ouvert chez moi", r"port\(27017\)", ["MongoDB"]),
    ("Que trouve-t-on habituellement sur le port 5432 ?", r"port\(5432\)", ["PostgreSQL"]),
    ("port 9200 c'est quoi déjà ?", r"port\(9200\)", ["Elasticsearch"]),
    ("En UDP, le 161 sert à quoi ?", r"port_udp\(161\)", ["SNMP|snmp"]),
    ("Je vois 11434 ouvert sur ma machine IA", r"port\(11434\)", ["Ollama"]),
    ("memcached exposé c'est risqué ?", r'service\("memcached"\)', ["Memcached|memcached"]),
    ("Comment je protège mon Redis ?", r'service\("[Rr]edis"\)', ["bind|requirepass|127.0.0.1"]),
    ("Combien de machines peut-on mettre dans un /27 ?", r"reseau\(", ["30"]),
    ("Donne-moi le broadcast de 10.20.30.40/21", r'reseau\("10\.20\.30\.40/21"\)', ["10.20.31.255"]),
    ("Le réseau de 172.16.77.130/25 c'est lequel ?", r'reseau\("172\.16\.77\.130/25"\)', ["172.16.77.128"]),
    ("8.8.4.4 est une IP privée ?", r"reseau\(", ["publique|public"]),
    ("Masque pour un /19 ?", r"", ["255.255.224.0"]),
    ("255.255.255.240 ça fait quel préfixe ?", r"", ["/28"]),
    ("Avec un /56 IPv6, combien de /64 ?", r"", ["256"]),
    ("Quelle RFC décrit le protocole UDP ?", r"cherche_rfc\(", ["768"]),
    ("Résume la RFC 8446", r"rfc\(8446\)", ["TLS|Transport Layer Security"]),
    ("Identifie : SSH-2.0-OpenSSH_9.9p1 Debian-1 (port 22)", r"banniere\(", ["OpenSSH"]),
    ("Ce message sort sur le port 25 : 220 smtp.exemple.fr ESMTP Postfix", r"banniere\(", ["Postfix"]),
]
OPEN = [
    "Pourquoi un pare-feu à états est-il plus sûr qu'un filtrage sans état ?",
    "Explique-moi comment TCP récupère une perte de paquet.",
    "Qu'est-ce que la RPKI change pour BGP ?",
    "Pourquoi ne faut-il pas bloquer tout l'ICMP ?",
    "Mon conteneur Docker est accessible malgré UFW, pourquoi ?",
    "C'est quoi la différence entre DoH et DoT ?",
]


def run_case(brain, tools, q):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        segs = answer(brain, tools, [], q, hide_think=True)
    calls = " ".join(s["call"] for s in segs if "call" in s)
    text = " ".join(s["text"] for s in segs if "text" in s)
    return segs, calls, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=os.path.join(HERE, "runs", "sft"))
    ap.add_argument("--temp", type=float, default=0.0)
    a = ap.parse_args()
    brain = Brain(a.run, temp=a.temp)
    tools = Tools()
    ok_call = ok_text = 0
    for q, call_re, words in CASES:
        segs, calls, text = run_case(brain, tools, q)
        c = bool(re.search(call_re, calls)) if call_re else True
        t = all(re.search(w, text) for w in words)
        ok_call += c
        ok_text += t
        print(f"[{'ok' if c else '--'}|{'ok' if t else '--'}] {q}\n      appel : {calls or '(aucun)'}\n      réponse : {text[:220]}")
    n = len(CASES)
    print(f"\nappels d'outil corrects : {ok_call}/{n}   réponses justes : {ok_text}/{n}\n")
    for q in OPEN:
        segs, calls, text = run_case(brain, tools, q)
        think = " ".join(s["think"] for s in segs if "think" in s)
        print(f"Q : {q}\n  réflexion : {think[:300]}\n  réponse : {text[:900]}\n")


if __name__ == "__main__":
    main()
