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

# (language, question, expected call regex, words the answer must contain)
CASES = [
    ("fr", "Sur mon VPS le port 6379 répond, je dois m'inquiéter ?", r"port\(6379\)", ["Redis"]),
    ("fr", "Quelqu'un peut m'expliquer ce que fait le port 3389 ?", r"port\(3389\)", ["RDP|Bureau à distance|Remote Desktop"]),
    ("fr", "le 27017 est ouvert chez moi", r"port\(27017\)", ["MongoDB"]),
    ("fr", "Que trouve-t-on habituellement sur le port 5432 ?", r"port\(5432\)", ["PostgreSQL"]),
    ("fr", "port 9200 c'est quoi déjà ?", r"port\(9200\)", ["Elasticsearch"]),
    ("fr", "En UDP, le 161 sert à quoi ?", r"port_udp\(161\)", ["SNMP|snmp"]),
    ("fr", "Je vois 11434 ouvert sur ma machine IA", r"port\(11434\)", ["Ollama"]),
    ("fr", "memcached exposé c'est risqué ?", r'service\("memcached"\)', ["Memcached|memcached"]),
    ("fr", "Comment je protège mon Redis ?", r'service\("[Rr]edis"\)', ["bind|requirepass|127.0.0.1"]),
    ("fr", "Combien de machines peut-on mettre dans un /27 ?", r"subnet\(", ["30"]),
    ("fr", "Donne-moi le broadcast de 10.20.30.40/21", r'subnet\("10\.20\.30\.40/21"\)', ["10.20.31.255"]),
    ("fr", "Le réseau de 172.16.77.130/25 c'est lequel ?", r'subnet\("172\.16\.77\.130/25"\)', ["172.16.77.128"]),
    ("fr", "8.8.4.4 est une IP privée ?", r"subnet\(", ["publique|public"]),
    ("fr", "Masque pour un /19 ?", r"", ["255.255.224.0"]),
    ("fr", "255.255.255.240 ça fait quel préfixe ?", r"", ["/28"]),
    ("fr", "Avec un /56 IPv6, combien de /64 ?", r"", ["256"]),
    ("fr", "Quelle RFC décrit le protocole UDP ?", r"search_rfc\(", ["768"]),
    ("fr", "Résume la RFC 8446", r"rfc\(8446\)", ["TLS|Transport Layer Security"]),
    ("fr", "Identifie : SSH-2.0-OpenSSH_9.9p1 Debian-1 (port 22)", r"banner\(", ["OpenSSH"]),
    ("fr", "Ce message sort sur le port 25 : 220 smtp.exemple.fr ESMTP Postfix", r"banner\(", ["Postfix"]),
    ("en", "Port 6379 answers on my VPS, should I worry?", r"port\(6379\)", ["Redis"]),
    ("en", "Can someone explain what port 3389 does?", r"port\(3389\)", ["RDP|Remote Desktop"]),
    ("en", "27017 is open on my box", r"port\(27017\)", ["MongoDB"]),
    ("en", "What usually runs on port 5432?", r"port\(5432\)", ["PostgreSQL"]),
    ("en", "port 9200 what was it again?", r"port\(9200\)", ["Elasticsearch"]),
    ("en", "Over UDP, what is 161 for?", r"port_udp\(161\)", ["SNMP|snmp"]),
    ("en", "I see 11434 open on my AI machine", r"port\(11434\)", ["Ollama"]),
    ("en", "is exposing memcached risky?", r'service\("memcached"\)', ["Memcached|memcached"]),
    ("en", "How do I protect my Redis?", r'service\("[Rr]edis"\)', ["bind|requirepass|127.0.0.1"]),
    ("en", "How many machines fit in a /27?", r"subnet\(", ["30"]),
    ("en", "Give me the broadcast of 10.20.30.40/21", r'subnet\("10\.20\.30\.40/21"\)', ["10.20.31.255"]),
    ("en", "Which network is 172.16.77.130/25 in?", r'subnet\("172\.16\.77\.130/25"\)', ["172.16.77.128"]),
    ("en", "Is 8.8.4.4 a private IP?", r"subnet\(", ["public"]),
    ("en", "Netmask for a /19?", r"", ["255.255.224.0"]),
    ("en", "255.255.255.240 is which prefix?", r"", ["/28"]),
    ("en", "With an IPv6 /56, how many /64?", r"", ["256"]),
    ("en", "Which RFC describes the UDP protocol?", r"search_rfc\(", ["768"]),
    ("en", "Summarize RFC 8446", r"rfc\(8446\)", ["TLS|Transport Layer Security"]),
    ("en", "Identify: SSH-2.0-OpenSSH_9.9p1 Debian-1 (port 22)", r"banner\(", ["OpenSSH"]),
    ("en", "This comes out on port 25: 220 smtp.example.net ESMTP Postfix", r"banner\(", ["Postfix"]),
]
# (language, question): printed for a human read
OPEN = [
    ("fr", "Pourquoi un pare-feu à états est-il plus sûr qu'un filtrage sans état ?"),
    ("fr", "Explique-moi comment TCP récupère une perte de paquet."),
    ("fr", "Qu'est-ce que la RPKI change pour BGP ?"),
    ("fr", "Pourquoi ne faut-il pas bloquer tout l'ICMP ?"),
    ("fr", "Mon conteneur Docker est accessible malgré UFW, pourquoi ?"),
    ("fr", "C'est quoi la différence entre DoH et DoT ?"),
    ("en", "Why is a stateful firewall safer than stateless filtering?"),
    ("en", "Explain how TCP recovers from a lost packet."),
    ("en", "What is the difference between DoH and DoT?"),
]


EFFORT = "medium"


def run_case(brain, tools, q):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        segs = answer(brain, tools, [], q, hide_think=True, effort=EFFORT)
    calls = " ".join(s["call"] for s in segs if "call" in s)
    text = " ".join(s["text"] for s in segs if "text" in s)
    return segs, calls, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=os.path.join(HERE, "runs", "sft"))
    ap.add_argument("--temp", type=float, default=0.0)
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high", "max"])
    ap.add_argument("--backend", default="auto", choices=["auto", "mlx", "numpy"])
    a = ap.parse_args()
    global EFFORT
    EFFORT = a.effort
    brain = Brain(a.run, temp=a.temp, backend=a.backend)
    tools = Tools()
    score = {lang: [0, 0, 0] for lang in ("fr", "en")}  # calls ok, answers ok, cases
    for lang, q, call_re, words in CASES:
        tools.lang = lang
        segs, calls, text = run_case(brain, tools, q)
        c = bool(re.search(call_re, calls)) if call_re else True
        t = all(re.search(w, text) for w in words)
        score[lang][0] += c
        score[lang][1] += t
        score[lang][2] += 1
        print(f"[{'ok' if c else '--'}|{'ok' if t else '--'}] ({lang}) {q}\n      call: {calls or '(none)'}\n      answer: {text[:220]}")
    print("\ncorrect tool calls: " + "   ".join(f"{l} {s[0]}/{s[2]}" for l, s in score.items())
          + "   correct answers: " + "   ".join(f"{l} {s[1]}/{s[2]}" for l, s in score.items()) + "\n")
    for lang, q in OPEN:
        tools.lang = lang
        segs, calls, text = run_case(brain, tools, q)
        think = " ".join(s["think"] for s in segs if "think" in s)
        print(f"Q ({lang}): {q}\n  thinking: {think[:300]}\n  answer: {text[:900]}\n")

if __name__ == "__main__":
    main()
