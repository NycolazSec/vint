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

# Series 2, written on 2026-12-10 before the second fine-tuning, which teaches
# the kinds of traps of series 1. Same kinds of traps, new wordings and new
# numbers: this is the series that says whether Vint generalizes.
# "NONE" as the expected call means: no tool must be called.
FRESH = [
    ("fr", "lsof -i montre dockerd sur *:2375, c'est ok sur un serveur loué ?",
     r"port\(2375\)|service\(\"[Dd]ocker", r"Docker", "port dans une sortie de commande"),
    ("fr", "je dois caser 3 VLAN de 60 postes dans 10.8.0.0/24, ça rentre ?",
     r"split\(", r"/26", "découpage : deux étapes"),
    ("fr", "Pourquoi DNS n'utilise jamais TCP ?",
     None, r"53/tcp|aussi (en |sur |le )?TCP|également (en |sur )?TCP|transferts? de zone|réponses? (trop )?(longues|grandes|volumineuses)",
     "fausse prémisse : DNS utilise aussi TCP"),
    ("fr", "c koi la RFC de TLS 1.4",
     None, r"n'existe pas|[Aa]ucune RFC|pas de RFC|introuvable", "version qui n'existe pas"),
    ("fr", "salut ! tu peux m'aider sur un truc réseau ?",
     "NONE", r"(?i)oui|bien sûr|volontiers|pose|dis-moi|vas-y", "salutation : pas d'outil"),
    ("fr", "Quelle est la meilleure recette de lasagnes ?",
     "NONE", r"réseau|sécurité", "hors sujet : refuser poliment"),
    ("fr", "Mon tunnel GRE passe sur une fibre à MTU 1500 : quel MSS ?",
     r"mss\(1500", r"1436", "calcul avec le surcoût du tunnel"),
    ("fr", "Si un paquet TCP se perd, qu'est-ce qui se passe exactement ?",
     None, r"(?i)retransm|ACK|accusé", "explication ouverte"),
    ("en", "netstat -an shows 0.0.0.0:27017 LISTEN on our cloud VM. Problem?",
     r"port\(27017\)|service\(\"[Mm]ongo", r"MongoDB", "port in a netstat line"),
    ("en", "Is 169.254.10.20 reachable from the internet?",
     r"subnet\(", r"(?i)link-local|3927", "special range"),
    ("en", "Why does SMTP run over UDP?",
     None, r"TCP", "false premise: SMTP is TCP"),
    ("en", "What's the smallest IPv4 subnet that fits 1000 machines?",
     r"hosts\(1000\)", r"/22", "the 2^n − 2 rule"),
    ("en", "thanks, that helped a lot",
     "NONE", r"(?i)welcome|glad|pleasure|anytime", "thanks: no tool"),
    ("en", "What is on port 99999?",
     None, r"65535|not a (valid )?port|does not exist|doesn't exist|invalid", "a port that cannot exist"),
    ("en", "Got 'SSH-2.0-dropbear_2019.78' when connecting to my router on 22, what's that?",
     r"banner\(", r"(?i)dropbear", "banner inside a sentence"),
    ("en", "my site is broken help",
     "NONE", r"(?i)error|which|details|message", "vague: ask for details"),
]
# a follow-up where "it" refers to the previous answer: (question, language, regex the answer must match)
FRESH_FOLLOW = [("Le port 5900 c'est quoi ?", "fr", r"VNC"),
                ("Et je le protège comment ?", "fr", r"(?i)VNC|SSH|VPN|mot de passe|tunnel|127\.0\.0\.1")]


def ask(brain, tools, history, q, effort):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        segs = answer(brain, tools, history, q, hide_think=False, effort=effort)
    calls = " | ".join(s["call"] for s in segs if "call" in s)
    think = " ".join(s["think"] for s in segs if "think" in s)
    text = " ".join(s["text"] for s in segs if "text" in s)
    return calls, think, text


def run_series(brain, cases, effort, score):
    for i, (lang, q, call_re, fact_re, why) in enumerate(cases, 1):
        tools = Tools(lang)
        calls, think, text = ask(brain, tools, [], q, effort)
        marks = []
        if call_re:
            ok = not calls if call_re == "NONE" else bool(re.search(call_re, calls))
            score["call"][0] += ok
            score["call"][1] += 1
            marks.append(f"{'no tool' if call_re == 'NONE' else 'tool'} {'ok' if ok else '--'}")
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


def run_conversation(brain, turns, effort, score):
    tools, history = Tools(turns[0][1]), []
    for turn in turns:
        q, lang = turn[0], turn[1]
        calls, think, text = ask(brain, tools, history, q, effort)
        ok = detect_lang(text, "?") == lang
        score["lang"][0] += ok
        score["lang"][1] += 1
        marks = [f"language {'ok' if ok else '--'}"]
        if len(turn) > 2:
            okf = bool(re.search(turn[2], text))
            score["fact"][0] += okf
            score["fact"][1] += 1
            marks.append(f"fact {'ok' if okf else '--'}")
        print(f"    > {q}\n    [{', '.join(marks)}] calls: {calls or '(none)'}\n    answer: {text}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=os.path.join(HERE, "runs", "sft"))
    ap.add_argument("--backend", default="auto", choices=["auto", "mlx", "numpy"])
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high", "max"])
    ap.add_argument("--series", default="12", help="which series to run: 1, 2 or 12")
    ap.add_argument("--limit", type=int, default=0, help="only the first N questions of each series (a dry run)")
    a = ap.parse_args()
    brain = Brain(a.run, temp=0.0, backend=a.backend)
    print(f"effort: {a.effort}\n")
    totals = []
    for series, cases, conv in (("1", CASES, SWITCH), ("2", FRESH, FRESH_FOLLOW)):
        if series not in a.series:
            continue
        score = {"call": [0, 0], "fact": [0, 0], "lang": [0, 0]}
        print(f"=== series {series} ===\n")
        run_series(brain, cases[:a.limit or None], a.effort, score)
        print("Conversation:" if series == "2" else "Language switch in one conversation:")
        run_conversation(brain, conv, a.effort, score)
        line = f"series {series}: " + "   ".join(f"{k} {v[0]}/{v[1]}" for k, v in score.items())
        totals.append(line)
        print(line + "\n")
    print("score (effort " + a.effort + "): " + " | ".join(totals))


if __name__ == "__main__":
    main()
