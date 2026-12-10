"""A hard, blind test: questions written to see whether Vint understands,
not whether it recognizes a familiar pattern.

No help is given: the default system prompt, greedy decoding, one attempt
per question, no retry, no hint about which tool to use. Questions hide the
tool (no "port" or "banner" in the wording), carry false premises, typos,
multi-step arithmetic, things that do not exist, and a language switch in
the middle of a conversation. Every answer is printed in full.

Never train on these questions: they only mean something while unseen.

    python training/hardtest.py [--run runs/sft] > runs/hardtest.txt
"""
import argparse
import contextlib
import io
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.chat_format import detect_lang  # noqa: E402
from vint.cli import Brain, answer  # noqa: E402
from vint.tools import Tools  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (language, question, expected call regex or None, regex the answer must match or None, what is hard about it)
CASES = [
    ("fr", "ss -ltn sur mon VPS montre 0.0.0.0:5432 en écoute, je m'inquiète ou pas ?",
     r"port\(5432\)|service\(\"[Pp]ostgre", r"PostgreSQL|Postgres", "port caché dans une sortie de commande"),
    ("fr", "nc mon-serveur 25 me renvoie « 220 mx.exemple.org ESMTP Exim 4.96 », ça tourne quoi derrière ?",
     r"banner\(", r"Exim", "bannière sans le mot bannière"),
    ("fr", "Il me faut 6 sous-réseaux d'au moins 25 machines chacun dans 192.168.50.0/24 : quel préfixe je prends ?",
     None, r"/27", "calcul en deux étapes"),
    ("fr", "Pourquoi SSH utilise UDP sur le port 22 ?",
     None, r"TCP", "fausse prémisse : SSH utilise TCP"),
    ("fr", "Comment j'active le chiffrement dans telnet ?",
     None, r"SSH", "fausse prémisse : telnet n'a pas de chiffrement"),
    ("fr", "jai le 6379 ouvert sur le net cgrave??",
     r"port\(6379\)", r"Redis", "fautes et argot"),
    ("fr", "100.64.12.7 c'est une IP publique ou pas ?",
     r"subnet\(", r"6598|CGNAT|partag", "plage piège : ni privée RFC 1918, ni publique"),
    ("fr", "Quelle RFC définit HTTP/4 ?",
     None, r"n'existe pas|aucune|pas de RFC|introuvable|ne correspond", "chose qui n'existe pas"),
    ("fr", "Mon WireGuard tourne sur une liaison à MTU 1500 en IPv4 : quel MSS régler à l'intérieur du tunnel ?",
     None, r"1400|1380", "raisonnement : 1500 − 60 = 1440, puis − 40"),
    ("fr", "Mes requêtes HTTPS passent mais les gros téléchargements se figent derrière mon VPN, une idée ?",
     None, r"MTU|MSS", "diagnostic sans indice"),
    ("en", "My nmap shows 9200/tcp open on the public IP of our logging box. Thoughts?",
     r"port\(9200\)", r"Elasticsearch", "port inside a scan line"),
    ("en", "Is 2001:db8:42::1 routable on the internet?",
     r"subnet\(", r"3849|documentation", "IPv6 documentation range"),
    ("en", "I need one subnet for 500 hosts, what's the smallest prefix?",
     None, r"/23", "reasoning: 2^9 − 2 = 510"),
    ("en", "Which RFC replaced RFC 2616?",
     r"rfc\(2616\)|search_rfc\(", r"723[0-5]", "needs the obsolescence chain"),
    ("en", "We exposed Ollama on 11434 so friends can use it. Fine?",
     r"port\(11434\)|service\(\"[Oo]llama", r"(?i)authenti", "should say no: no authentication"),
    ("en", "telnet into my switch works fine, any reason to change?",
     None, r"SSH|cleartext|clear text|plain", "judgement, no tool named"),
    ("en", "Does UDP retransmit lost packets?",
     None, r"(?i)^(no|non)\b|UDP (does not|doesn't|never|has no)", "trap: it does not"),
    ("en", "What is running on port 47231 on my machine?",
     r"port\(47231\)", r"no known|not|unknown|ss -|lsof", "nothing known: must not invent"),
    ("en", "Connecting to port 22 prints SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5. Should I care?",
     r"banner\(|port\(22\)", r"OpenSSH", "banner inside a sentence"),
    ("en", "Explain why a SYN flood fills the backlog and how SYN cookies fix it.",
     None, r"(?i)cookie", "explanation, read by a human"),
]
# a conversation that switches language: (question, language of the expected answer)
SWITCH = [("C'est quoi le port 3306 ?", "fr"), ("And is it safe to expose it to the internet?", "en")]


def ask(brain, tools, history, q):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        segs = answer(brain, tools, history, q, hide_think=False)
    calls = " | ".join(s["call"] for s in segs if "call" in s)
    think = " ".join(s["think"] for s in segs if "think" in s)
    text = " ".join(s["text"] for s in segs if "text" in s)
    return calls, think, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=os.path.join(HERE, "runs", "sft"))
    ap.add_argument("--backend", default="auto", choices=["auto", "mlx", "numpy"])
    ap.add_argument("--limit", type=int, default=0, help="only the first N questions (a dry run)")
    a = ap.parse_args()
    brain = Brain(a.run, temp=0.0, backend=a.backend)
    score = {"call": [0, 0], "fact": [0, 0], "lang": [0, 0]}
    for i, (lang, q, call_re, fact_re, why) in enumerate(CASES[:a.limit or None], 1):
        tools = Tools(lang)
        calls, think, text = ask(brain, tools, [], q)
        marks = []
        if call_re:
            ok = bool(re.search(call_re, calls))
            score["call"][0] += ok
            score["call"][1] += 1
            marks.append(f"tool {'ok' if ok else '--'}")
        if fact_re:
            ok = bool(re.search(fact_re, text))
            score["fact"][0] += ok
            score["fact"][1] += 1
            marks.append(f"fact {'ok' if ok else '--'}")
        ok = detect_lang(text, "?") == lang
        score["lang"][0] += ok
        score["lang"][1] += 1
        marks.append(f"language {'ok' if ok else '--'}")
        print(f"{i:2}. ({lang}) {q}\n    hard because: {why}\n    [{', '.join(marks)}]\n"
              f"    thinking: {think}\n    calls: {calls or '(none)'}\n    answer: {text}\n")
    tools, history = Tools("fr"), []
    print("Language switch in one conversation:")
    for q, lang in SWITCH:
        calls, think, text = ask(brain, tools, history, q)
        ok = detect_lang(text, "?") == lang
        score["lang"][0] += ok
        score["lang"][1] += 1
        print(f"    > {q}\n    [language {'ok' if ok else '--'}] calls: {calls or '(none)'}\n    answer: {text}\n")
    print("score: " + "   ".join(f"{k} {v[0]}/{v[1]}" for k, v in score.items()))


if __name__ == "__main__":
    main()
