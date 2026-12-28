"""The user's own machine and services (vint/host): rules that do what is asked, settings in the right order, verdicts
that follow the way the question is turned, and what nobody can know said as such."""
import ipaddress
import json
import os
import random
import re
import time

import pytest

from vint import host
from vint.cli import exercise
from vint.host import ask as asks, conf, knowable, look, subject, verdict, wall
from vint.solve import solve
from vint.tools import Tools

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def ask(*turns, lang="fr"):
    """The last answer of a conversation, by the step the pipeline calls."""
    history, r = [], None
    for q in turns:
        r = exercise(Tools(lang), history, q)
        history += [{"user": q}, {"assistant": [{"text": r.text if r else "…"}]}]
    return r


def policy(q, lang="fr"):
    return asks.read(q, subject.read(q), lang)


# ------------------------------------------------------------------ what the message speaks of
@pytest.mark.parametrize("text, ids, port", [
    ("j'ai grafana sur le port 3000", ["grafana"], 3000), ("ssh sur le port 2222", ["ssh"], 2222), ("mon redis est ouvert", ["redis"], 6379),
    ("le port 5900 est ouvert", ["vnc"], 5900), ("Docker's 2375 port", ["docker-api"], 2375), ("je passe par un tunnel ssh", [], None),
])
def test_the_service_and_its_port(text, ids, port):
    s = subject.read(text)
    assert [x.id for x in s.services] == ids and (s.one.port if s.one else None) == port


@pytest.mark.parametrize("text, place", [("ouvert sur internet", "internet"), ("sur mon réseau local", "lan"), ("derrière un vpn", "vpn"), ("écoute sur 127.0.0.1", "local"), ("ouvert à tout le monde", "internet"), ("mysql", "")])
def test_where_it_is_reachable_from(text, place):
    assert subject.read(text).place == place


def test_a_short_question_takes_the_service_named_before():
    past = [{"user": "j'ai un serveur avec grafana sur le port 3000"}, {"assistant": [{"text": "…"}]}]
    s = subject.read("c'est risqué ?", past)
    assert s.earlier and s.one.id == "grafana"
    assert not subject.read("redis, c'est risqué ?", past).earlier


# ------------------------------------------------------------------ firewall rules
REQUESTS = [
    ("bloquer tout sauf ssh et https{t}, donne les commandes", [(22, "203.0.113.9", True), (443, "203.0.113.9", True), (3306, "203.0.113.9", False), (8080, "203.0.113.9", False)]),
    ("comment ouvrir les ports 80 et 443{t} ?", [(80, "203.0.113.9", True), (443, "203.0.113.9", True)]),
    ("comment fermer le port 3306{t} ?", [(3306, "203.0.113.9", False)]),
    ("comment limiter ssh à l'adresse 198.51.100.7{t} ?", [(22, "198.51.100.7", True), (22, "203.0.113.9", False)]),
    ("comment autoriser le port 5432 seulement depuis 10.0.0.0/8{t} ?", [(5432, "10.1.2.3", True), (5432, "203.0.113.9", False)]),
]


@pytest.mark.parametrize("tool", ["", " avec ufw", " avec firewalld", " avec nftables", " avec iptables", " sous windows"])
@pytest.mark.parametrize("request_, packets", REQUESTS)
def test_the_rules_do_what_is_asked(tool, request_, packets):
    p = policy(request_.format(t=tool))
    text = wall.compile(p)
    decide = wall.simulate(p.tool, text)
    for port, source, wanted in packets:
        assert decide(port, "tcp", source) is wanted, (port, source, text)
    assert wall.proved(p, text)[0] == []


def test_random_requests_hold_on_every_tool():
    rng = random.Random(3)
    for _ in range(400):
        ports = rng.sample(range(1, 65535), rng.randint(1, 4))
        src = [""] if rng.random() < .5 else [str(ipaddress.ip_network((rng.getrandbits(32) & 0xDFFFFFFF | 0x01000000, rng.choice([8, 16, 24, 32])), strict=False))]
        rest = rng.random() < .5
        rules = [wall.Rule(True, x, rng.choice(["tcp", "udp"]), s) for x in ports for s in src]
        if src != [""] and not rest:
            rules += [wall.Rule(False, r.port, r.proto) for r in list(rules)]
        for t in wall.COMPILERS:
            p = wall.Policy(rules, refuse_rest=rest, tool=t)
            text = wall.compile(p)
            assert wall.proved(p, text)[0] == [], (t, text)


def test_the_simulation_sees_a_wrong_rule_set():
    p = policy("comment limiter ssh à l'adresse 198.51.100.7 avec ufw ?")
    assert wall.proved(p, "sudo ufw allow 22/tcp")[0]
    p.tool = "firewalld"  # the port is closed, the service "ssh" of a new zone is not: everyone still gets in
    assert wall.proved(p, "\n".join(x for x in wall.compile(p).split("\n") if "--remove-service=ssh" not in x))[0]


def test_ufw_never_denies_ahead_of_the_address_it_lets_in():
    text = wall.compile(policy("comment limiter ssh à l'adresse 198.51.100.7 avec ufw ?"))
    assert "deny" not in text and "allow from 198.51.100.7" in text and text.index("allow from") < text.index("delete allow")


def test_a_rule_set_that_cuts_ssh_says_so_first():
    r = ask("je veux tout bloquer sauf https avec ufw, donne les commandes")
    assert "SSH" in r.statements[0].text and "```" in r.text and r.text.index("SSH (22)") < r.text.index("```")
    assert "n'est pas dans ta liste" not in ask("je veux tout bloquer sauf ssh et https avec ufw, donne les commandes").text


@pytest.mark.parametrize("q", ["le port 22 est-il bloqué par le pare-feu ?", "Pourquoi fermer le port 23 ?", "les sites sont lents à s'ouvrir, que faire ?", "ma connexion se coupe toutes les cinq minutes, comment corriger ?",
                               "comment ouvrir un port sur ma box ?", "quelle est la différence entre ufw et iptables ?"])
def test_not_a_request_for_rules(q):
    assert policy(q) is None


# ------------------------------------------------------------------ settings
def test_a_new_ssh_port_is_opened_before_the_old_one_closes():
    r = ask("comment changer le port de ssh sur debian pour 2222 ?")
    t = r.text
    assert r.status == "guided" and "Port 2222" in t and "sshd -t" in t
    assert t.index("2222/tcp") < t.index("Port 2222") < t.index("sshd -t") < t.index("restart")


@pytest.mark.parametrize("q, said", [("comment interdire la connexion root en ssh ?", "PermitRootLogin no"), ("comment autoriser seulement les clés ssh", "PasswordAuthentication no"),
                                     ("comment je mets un mot de passe à redis", "requirepass"), ("comment faire pour que mysql écoute seulement en local ?", "127.0.0.1"),
                                     ("comment changer le port de grafana pour 3001", "3001")])
def test_settings_from_the_table(q, said):
    r = ask(q)
    assert r.status == "guided" and said in r.text and "Source" in r.text


def test_every_setting_names_its_source():
    with open(conf.DATA, encoding="utf-8") as f:
        for k, v in json.load(f).items():
            assert k.startswith("_") or v["source"].startswith("https://"), k


# ------------------------------------------------------------------ what cannot be known, what can be looked at
@pytest.mark.parametrize("q, k", [("combien d'attaques va subir mon serveur demain ?", "ahead"), ("which of my servers will be hacked first?", "ahead"), ("Qui m'a attaqué hier soir ?", "person"),
                                  ("quel est le mot de passe de ma box ?", "secret"), ("Le site de ma banque est-il en panne là maintenant ?", "other"), ("Combien de personnes sont connectées à mon serveur en ce moment ?", "state"),
                                  ("quelle est l'adresse IP de mon imprimante ?", "state")])
def test_what_nobody_can_know_is_said(q, k):
    assert knowable.kind(q) == k
    r = ask(q)
    assert r.status == "unseen" and r.statements[0].origin == "UNKNOWN"


@pytest.mark.parametrize("q", ["Un disque tombe en panne avec une probabilité de 2 % par an. Quelle est la probabilité qu'aucun de mes 5 disques ne tombe en panne cette année ?",
                               "Notre VLAN 120 utilise 10.12.0.0/25 et la passerelle s'appelle gw-7. Quelle est l'adresse de broadcast ?", "J'achète un article 130 € et je le revends 170 €. Quel est mon taux de marque ?",
                               "pourquoi mon serveur a une adresse IP ?", "c'est quoi une adresse MAC ?", "what is an uptime?"])
def test_a_question_with_its_data_can_be_answered(q):
    assert knowable.kind(q) == ""


def test_a_value_told_before_is_quoted():
    r = ask("mon serveur tourne avec nginx 1.24.0 sur debian", "quelle version de nginx j'ai ?")
    assert "1.24.0" in r.text and r.status == ""


def test_the_command_is_for_the_user_s_system():
    assert "lsof" in ask("quel programme écoute sur le port 3000 sur mon mac ?").text
    r = ask("quel programme écoute sur le port 3000 ?")
    assert "ss -ltnup" in r.text and "lsof" in r.text and "Get-NetTCPConnection" in r.text


# ------------------------------------------------------------------ verdicts
@pytest.mark.parametrize("q, first", [
    ("VNC ouvert sur Internet, c'est grave ?", "**Oui**"), ("VNC ouvert sur Internet, c'est bon ?", "**Non**"), ("mysql ouvert à tout le monde mais avec un mot de passe fort, ça passe ?", "**Non**"),
    ("mon redis derrière un vpn, c'est grave ?", "**Non**"), ("mon redis derrière un vpn, c'est ok ?", "**Oui**"), ("ssh ouvert sur internet avec une clé, c'est dangereux ?", "**Non**"),
    ("le port 443 ouvert sur internet, c'est normal ?", "**Oui**"), ("le port 443 ouvert sur internet, c'est dangereux ?", "**Non**"),
])
def test_the_first_word_follows_the_question(q, first):
    r = ask(q)
    assert r.status == "judged" and r.text.startswith(first), r.text[:80]


def test_every_private_service_is_refused_on_the_internet_whichever_way_it_is_asked():
    for e in subject.dictionary().values():
        s = subject.Subject([subject.Service(e["ID"], 1, "tcp", e)], "internet")
        for q, words in (("c'est grave ?", {"no": "Oui", "limit": "Pas forcément", "yes": "Non"}), ("c'est ok ?", {"no": "Non", "limit": "Oui, à condition", "yes": "Oui"})):
            state = {"private": "no", "restricted": "limit", "public": "yes"}[e["Exposure"]]
            assert verdict.lines(s, q, "fr")[0][0].startswith("**" + words[state]), (e["ID"], q)


def test_nobody_said_from_where():
    r = ask("faut-il fermer le port 23 ?")
    assert "Ça dépend" in r.text and "Internet" in r.text and "réseau local" in r.text


def test_an_unknown_port_gets_no_verdict():
    r = ask("j'ai le port 47115 ouvert, c'est grave ?")
    assert r.status == "unseen" and "47115" in r.text


def test_the_same_question_of_another_place():
    r = ask("j'utilise vnc pour dépanner ma mère", "c'est risqué ?", "et derrière un vpn ?")
    assert r.text.startswith("**Non**") and "VNC" in r.text


# ------------------------------------------------------------------ what is left to the others
@pytest.mark.parametrize("q", ["explique-moi le fonctionnement de ssh", "OpenSSH 9.6 est-il vulnérable ?", "quelle est la différence entre ufw et iptables ?", "quel est le risque de laisser un port ouvert ?",
                               "pourquoi changer le port de ssh ?", "mon voisin a une box orange et moi une free, laquelle est mieux ?", "quels sont les ports utilisés par FTP ?", "Quel service écoute habituellement sur le port TCP 22 ?",
                               "Quel problème le protocole ARP résout-il sur un réseau Ethernet ?", "salut ça va ?", "donne moi une recette de crêpes", "CVE-2024-6387, c'est grave ?", "à quoi sert le port 8006",
                               "IP 192.168.7.44/24, passerelle 192.168.7.1, DNS 192.168.7.60. J'ai des coupures toutes les cinq minutes. Comment je corrige ça ?"])
def test_left_to_the_model_or_the_engines(q):
    assert host.read(q, [], "fr") is None


def test_exact_engines_come_first():
    """This step reads only what no engine computes: the frozen sets of exercises never reach it."""
    for name in ("math500", "reasoning"):
        for x in open(os.path.join(HERE, "eval", f"{name}.jsonl"), encoding="utf-8"):
            x = json.loads(x)
            if len(x["turns"]) == 1 and not x["facts"][0].get("none") and solve(x["turns"][0], [], x["lang"]) is not None:
                assert exercise(Tools(x["lang"]), [], x["turns"][0]).reader != "host", x["id"]


def test_nothing_raises_and_everything_is_said_with_its_origin():
    from vint.solve.base import ORIGINS
    for q in ("", " ", "?" * 700, "ouvrir le port 99999 avec ufw", "ouvrir le port 0 avec ufw", "limiter ssh à 999.1.1.1 avec ufw", "a" * 500, "\n\n\n", "ouvre le port 80 depuis 10.0.0.0/99 avec ufw"):
        host.read(q, [], "fr")
    for q in ("comment ouvrir le port 443 avec ufw ?", "VNC ouvert sur Internet, c'est grave ?", "quelle version de nginx tourne sur mon serveur ?"):
        r = ask(q)
        assert {s.origin for s in r.statements} <= set(ORIGINS) and r.provenance and json.dumps(r.as_dict())


@pytest.mark.parametrize("lang, q", [("en", "VNC open to the internet, is it bad?"), ("en", "how do I open port 443 with ufw?"), ("en", "what's using port 8080 on my mac?"), ("en", "how do I change the ssh port to 2222?")])
def test_english_answers_are_in_english(lang, q):
    t = ask(q, lang="en").text.lower()
    assert not any(f" {w} " in t for w in ("le", "les", "une", "est", "pour", "depuis", "sur")), t


# ------------------------------------------------------------------ requests: all of it understood, or no command
def rules(q, lang="fr"):
    p = policy(q, lang)
    if p is None:
        return None
    if isinstance(p, asks.Unclear):
        return "?"
    assert wall.proved(p, wall.compile(p))[0] == []
    return p.refuse_rest, {(r.allow, r.port, r.proto, r.source) for r in p.rules}


IN, OUT = True, False


@pytest.mark.parametrize("q, rest, want", [
    ("ferme tout mais laisse ssh et https ouverts", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("n'autorise que le 22 et le 443", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("bloque ssh pour tout le monde sauf 10.0.0.5", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", "")}),
    ("iptables block ssh from 192.0.2.9", False, {(OUT, 22, "tcp", "192.0.2.9")}),
    ("autorise ssh depuis 10.0.0.5 avec ufw", False, {(IN, 22, "tcp", "10.0.0.5")}),
    ("autorise ssh uniquement depuis 10.0.0.5", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", "")}),
    ("ufw allow ssh only from 10.0.0.5 and block port 3306", False, {(IN, 22, "tcp", "10.0.0.5"), (OUT, 22, "tcp", ""), (OUT, 3306, "tcp", "")}),
    ("allow https from anywhere and ssh from 10.0.0.0/8 only", False, {(IN, 443, "tcp", ""), (IN, 22, "tcp", "10.0.0.0/8"), (OUT, 22, "tcp", "")}),
    ("autorise ssh depuis 10.0.0.5 et mysql depuis 10.0.0.6 avec ufw", False, {(IN, 22, "tcp", "10.0.0.5"), (IN, 3306, "tcp", "10.0.0.6")}),
    ("ufw allow mysql only from 10.1.1.2.", False, {(IN, 3306, "tcp", "10.1.1.2"), (OUT, 3306, "tcp", "")}),
    ("ufw bloque tout sauf 22/tcp et 443/tcp", True, {(IN, 22, "tcp", ""), (IN, 443, "tcp", "")}),
    ("ufw ouvre https mais pas ssh", False, {(IN, 443, "tcp", "")}), ("allow port 53 udp", False, {(IN, 53, "udp", "")}), ("ouvre les ports 5353 et 1900 en udp avec ufw", False, {(IN, 5353, "udp", ""), (IN, 1900, "udp", "")}),
    ("bloque 192.0.2.9 avec ufw", False, {(OUT, 0, "any", "192.0.2.9")}), ("laisse le 3306 fermé et ouvre le 443", False, {(OUT, 3306, "tcp", ""), (IN, 443, "tcp", "")}),
    ("comment ouvrir le port 443 sur debian 12 ?", False, {(IN, 443, "tcp", "")}), ("only allow 10.0.0.0/8 to reach redis", False, {(IN, 6379, "tcp", "10.0.0.0/8"), (OUT, 6379, "tcp", "")}),
])
def test_what_is_understood(q, rest, want):
    assert rules(q) == (rest, want)


@pytest.mark.parametrize("q", ["ufw allow outbound mysql only to 2001:db8::1", "firewalld block port 3306 in the trusted zone", "ufw default incoming is allow, restrict mysql to 10.0.0.0/8", "ouvre le port de zorglub et ssh avec ufw",
                               "open port 22 for 2 hours with ufw", "ouvre les ports 8000 à 8100", "limite ssh à mon ip", "ne bloque pas ssh avec ufw", "autorise ssh depuis 10.0.0.5 et https avec ufw", "ouvre le 443 sur eth0 avec nftables",
                               "ufw ouvre ssh mais ferme ssh", "autorise ssh sauf depuis la chine avec ufw", "autorise ssh uniquement depuis mon bureau avec ufw"])
def test_a_word_not_understood_gives_no_command(q):
    assert rules(q) == "?"
    r = ask(q)
    assert r.status == "clarify" and r.missing and "sudo" not in r.text and "```" not in r.text


@pytest.mark.parametrize("q", ["comment savoir si iptables bloque ssh ?", "how do i open a pdf on windows 11?", "does ufw block port 22?", "comment bloquer la connexion root ssh sur le port 2222 ?", "voir les règles ufw", "la porte est ouverte, ferme-la",
                               "comment ouvrir un fichier de 80 Mo ?", "how do i open a file on port of call 5?"])
def test_no_rule_was_asked_for(q):
    assert policy(q) is None


def test_random_requests_are_read_as_built():
    """Requests put together from clauses whose meaning is known: read as built, or said not understood; never otherwise."""
    rng, read_ = random.Random(8), 0
    names = {"ssh": 22, "https": 443, "mysql": 3306, "redis": 6379, "grafana": 3000, "le port 8443": 8443, "le port 25565": 25565}
    for _ in range(1500):
        picked, parts, want, rest = rng.sample(sorted(names), 4), [], set(), False
        for k in range(rng.randint(1, 3)):
            n, p = picked[k], names[picked[k]]
            src = f"{rng.choice(['10.0.0.', '192.168.4.', '198.51.100.'])}{rng.randint(1, 250)}"
            kind = rng.randrange(6)
            if kind == 0:
                parts.append(rng.choice([f"ouvre {n}", f"autorise {n}", f"laisse {n} ouvert"])); want.add((IN, p, "tcp", ""))
            elif kind == 1:
                parts.append(rng.choice([f"ferme {n}", f"bloque {n}", f"interdis {n}"])); want.add((OUT, p, "tcp", ""))
            elif kind == 2:
                parts.append(rng.choice([f"autorise {n} seulement depuis {src}", f"limite {n} à {src}", f"bloque {n} sauf depuis {src}"])); want |= {(IN, p, "tcp", src), (OUT, p, "tcp", "")}
            elif kind == 3:
                parts.append(f"bloque {n} depuis {src}"); want.add((OUT, p, "tcp", src))
            elif kind == 4:
                parts.append(f"autorise {n} depuis {src}"); want.add((IN, p, "tcp", src))
            elif k == 0:
                parts.append(f"bloque tout sauf {n} et {picked[3]}"); want |= {(IN, p, "tcp", ""), (IN, names[picked[3]], "tcp", "")}; rest = True
            else:
                parts.append(f"ouvre {n}"); want.add((IN, p, "tcp", ""))
        q = parts[0] + "".join(rng.choice([" et ", ", ", " puis ", ", et "]) + x for x in parts[1:]) + rng.choice([" avec ufw", " avec nftables", " avec iptables", " avec firewalld", "", " stp"])
        got = rules(q)
        assert got == "?" or got == (rest, want), (q, got, want)
        read_ += got != "?"
    assert read_ > 1350, read_


def test_a_port_said_earlier_is_kept():
    r = ask("i use ssh on port 2222", "ufw only allow ssh and https", lang="en")
    assert "2222/tcp" in r.text and " 22/tcp" not in r.text


def test_an_existing_password_file_is_never_created_again():
    for q in ("comment ajouter un mot de passe pour un 2e utilisateur mosquitto ?", "comment changer le mot de passe de paul sur nginx sans effacer les autres ?", "comment mettre un mot de passe à nginx ?"):
        assert " -c " not in ask(q).text
    assert "paul" in ask("comment changer le mot de passe de paul sur nginx ?").text and r"\password alice" in ask("how to change alice's password in postgresql?", lang="en").text


def test_root_is_closed_only_after_another_account_works():
    t = ask("how do i disable root login on ssh? i only have root", lang="en").text
    assert t.index("adduser") < t.index("sudo -v") < t.index("PermitRootLogin no")
    t = ask("how do i disable password authentication for ssh on port 2222?", lang="en").text
    assert t.index("-p 2222 -o PreferredAuthentications=publickey") < t.index("PasswordAuthentication no")


@pytest.mark.parametrize("q, port", [("how to change the ssh port to 2222 on debian 12 using firewalld?", 2222), ("comment passer ssh du port 22 au port 2200 sur ubuntu 24.04 ?", 2200), ("change ssh port from 2222 to 2022, how?", 2022)])
def test_the_new_port_is_the_one_asked(q, port):
    r = ask(q)
    assert r.data["target"] == port and f"Port {port}\n" in r.text


@pytest.mark.parametrize("q, first", [("redis est ouvert sur internet, pas derriere un vpn, c'est ok ?", "**Non**"), ("can i risk leaving redis open to the internet?", "**No**"), ("puis-je laisser vnc ouvert sur internet sans danger ?", "**Non**"),
                                      ("redis sur internet sans mot de passe, c'est grave ?", "**Oui**")])
def test_what_is_denied_is_not_taken_as_said(q, first):
    r = ask(q, lang="en" if q.startswith("can") else "fr")
    assert r.text.startswith(first), r.text[:120]


def test_two_services_two_places_and_the_latest_word_wins():
    t = ask("is it safe to leave redis behind a vpn and mysql open to the internet?", lang="en").text
    assert "**Redis** — **Yes**" in t and "**MySQL / MariaDB** — **No**" in t
    assert ask("redis derrière un vpn, c'est ok ?", "maintenant il est ouvert sur internet", "c'est ok ?").text.startswith("**Non**")


# ------------------------------------------------------------------ what a rule must not misread
def opened(q, lang="fr", *before):
    """{(port, proto)} a stranger gets in on, among the ports tried, once the commands of the answer are applied."""
    r = ask(*before, q, lang=lang)
    assert r is not None and r.value, (q, r and r.text)
    decide = wall.simulate(r.data["tool"], r.value)
    return {(p, k) for p in (22, 53, 80, 123, 443, 2222, 3306, 6379, 8443, 51820) for k in ("tcp", "udp") if decide(p, k, wall.STRANGER)}


@pytest.mark.parametrize("q, ports", [
    ("Bloque tout sauf SSH et 51820/udp avec ufw", {(22, "tcp"), (51820, "udp")}), ("Bloque tout sauf 51820/udp et SSH avec iptables", {(22, "tcp"), (51820, "udp")}),
    ("Bloque tout sauf SSH et 51820 en UDP avec nftables", {(22, "tcp"), (51820, "udp")}), ("Bloque tout sauf les ports udp 53 et 123", {(53, "udp"), (123, "udp")}),
    ("Bloque tout sauf 53 et 123 en udp et 443 en tcp", {(53, "udp"), (123, "udp"), (443, "tcp")}), ("Bloque tout sauf 53/tcp et 53/udp", {(53, "tcp"), (53, "udp")}),
    ("Bloque tout sauf 53 en tcp et udp avec firewalld", {(53, "tcp"), (53, "udp")}), ("Bloque tout sauf 80, 443 et 123", {(80, "tcp"), (443, "tcp"), (123, "udp")}),
    ("Block everything except ssh and 51820/udp with ufw", {(22, "tcp"), (51820, "udp")}),
])
def test_a_protocol_belongs_to_the_port_it_is_said_of(q, ports):
    assert opened(q, "en" if q.startswith("Block ") else "fr") == ports


@pytest.mark.parametrize("tool", ["ufw", "iptables", "nftables", "firewalld", "windows"])
@pytest.mark.parametrize("q", ["Autorise SSH pour tout le monde sauf 192.0.2.10 avec {}", "Autorise ssh mais pas depuis 192.0.2.10 avec {}", "Comment autoriser SSH sauf depuis 192.0.2.10 avec {} ?"])
def test_the_address_after_except_is_the_one_kept_out(q, tool):
    r = ask(q.format(tool))
    decide = wall.simulate(tool, r.value)
    assert decide(22, "tcp", "192.0.2.10") is False and decide(22, "tcp", wall.STRANGER) is True, r.text


def test_one_address_out_of_a_network_let_in():
    decide = wall.simulate("ufw", ask("Autorise ssh depuis 10.0.0.0/8 sauf 10.0.0.5 avec ufw").value)
    assert decide(22, "tcp", "10.0.0.9") and decide(22, "tcp", "10.0.0.5") is False and not decide(22, "tcp", wall.STRANGER)
    for q in ("Bloque tout depuis 10.0.0.5 sauf ssh", "bloque ssh pour 10.0.0.0/8 sauf 10.0.0.5"):
        assert ask(q).status == "clarify"


@pytest.mark.parametrize("q, allows", [("Avec ufw, comment ne plus autoriser le port 3306 ?", False), ("je ne veux plus autoriser mysql avec ufw", False), ("comment ne plus bloquer le port 3306 avec ufw ?", True), ("n'autorise pas mysql", False)])
def test_no_longer_undoes_what_the_verb_says(q, allows):
    r = ask(q)
    assert bool(wall.simulate("ufw", r.value)(3306, "tcp", wall.STRANGER)) is allows, r.text


def test_no_longer_anything_but():
    assert opened("N'autorise plus que ssh avec ufw") == {(22, "tcp")} and opened("Ne laisse plus passer que ssh et https") == {(22, "tcp"), (443, "tcp")}


@pytest.mark.parametrize("q", ["Autorise MySQL uniquement en local avec ufw", "Comment ouvrir Redis en local avec ufw ?", "autorise redis uniquement sur localhost avec ufw", "autorise mysql seulement pour cette machine uniquement"])
def test_locally_is_never_opened_to_everyone(q):
    r = ask(q)
    port = 3306 if "mysql" in q.lower() else 6379
    rules = "\n".join(re.findall(r"(?m)^sudo ufw .*$", r.text))
    assert "127.0.0.1" in r.text and f"allow {port}/tcp" not in rules.replace("delete allow", "") and not wall.simulate("ufw", rules)(port, "tcp", wall.STRANGER), r.text


def test_at_home_is_the_home_network():
    assert "from 192.168.1.0/24" in ask("autorise mysql uniquement chez moi").value


@pytest.mark.parametrize("q, n", [("Comment ouvrir SSH et fermer le port 65536 avec ufw ?", "65536"), ("Comment bloquer le port 0/udp avec ufw ?", "0")])
def test_a_port_that_does_not_exist_is_named(q, n):
    r = ask(q)
    assert r.status == "clarify" and f"port {n}" in r.text and "sudo" not in r.text


def test_every_port_told_earlier_is_kept():
    told = ("J'utilise SSH sur le port 2222", "J'utilise HTTPS sur le port 8443")
    for q in ("Bloque tout sauf HTTPS et SSH avec ufw", "Bloque tout sauf SSH et HTTPS avec ufw", "Bonjour, je voudrais maintenant que tu bloques tout sauf SSH et HTTPS sur mon serveur avec ufw s'il te plaît"):
        assert opened(q, "fr", *told) == {(8443, "tcp"), (2222, "tcp")}
        assert opened(q, "fr", *told[::-1]) == {(8443, "tcp"), (2222, "tcp")}
    r = ask(told[0], "Bloque tout sauf https avec ufw")
    assert "SSH (2222)" in r.text and r.data["careful"]
    assert not ask(told[0], "Bloque tout sauf 2222 et 443 avec ufw").data["careful"]


def test_a_greeting_is_no_service():
    assert opened("Bonjour, bloque tout sauf ssh avec ufw") == {(22, "tcp")} and [s.id for s in subject.read("Bonjour, mon redis est ouvert").services] == ["redis"]
    assert [s.port for s in subject.read("c'est quoi le service bonjour ?").services] == [5353]


def test_what_is_already_allowed_is_said():
    for tool, look in (("ufw", "status numbered"), ("firewalld", "--list-all"), ("iptables", "--line-numbers")):
        assert look in ask(f"Bloque tout sauf ssh avec {tool}").text and "je ne les vois pas" in ask(f"Bloque tout sauf ssh avec {tool}").text


@pytest.mark.parametrize("q, first", [
    ("VNC derrière un VPN mais aussi ouvert sur Internet, c'est sûr ?", "**Non**"), ("Est-ce grave si Redis est accessible via un VPN et aussi sur Internet ?", "**Oui**"),
    ("VNC derrière un VPN, c'est sûr ?", "**Oui**"), ("VNC derrière un VPN et pas ouvert sur Internet, c'est sûr ?", "**Oui**"), ("j'accède à VNC depuis internet par un vpn, c'est sûr ?", "**Oui**"),
])
def test_one_open_door_is_enough(q, first):
    assert ask(q).text.startswith(first), ask(q).text[:160]


def test_keys_that_are_gone_protect_nothing():
    t = ask("Mon serveur SSH n'accepte plus les connexions par clé sur Internet, c'est grave ?").text
    assert "Sans les clés" in t and "avec la connexion par clé" not in t


@pytest.mark.parametrize("told, q, said", [
    ("Mon PC est en 192.168.1.5 et mon imprimante en 192.168.1.42", "Quelle est l'adresse IP de mon imprimante ?", "192.168.1.42"),
    ("Mon PC est en 192.168.1.5 et mon imprimante en 192.168.1.42", "Quelle est l'adresse IP de mon PC ?", "192.168.1.5"),
    ("Mon serveur Ubuntu 22.04 fait tourner nginx 1.24.0", "Quelle version de nginx j'utilise ?", "1.24.0"),
    ("J'ai nginx et redis 7.2 sur mon serveur", "Quelle version de redis j'utilise ?", "7.2"),
    ("J'ai nginx et redis 7.2 sur mon serveur", "Quelle version de nginx j'utilise ?", None),
])
def test_each_thing_keeps_its_own_value(told, q, said):
    t = ask(told, q).text
    assert t.startswith(f"**{said}**") if said else "7.2" not in t, t[:160]


# ------------------------------------------------------------------ what the readers did not read
@pytest.mark.parametrize("q, words", [
    ("quel programme écoute sur le port 3000 ?", []), ("mon serveur a le port 5900 ouvert sur internet, c'est grave ?", []), ("quelle version de nginx tourne sur mon serveur ?", []),
    ("comment je lis les logs du boot d'avant ?", ["lis", "boot"]), ("je peux voir qui a une session smb ouverte ?", ["session"]), ("can i leave redis open to the internet?", []),
])
def test_the_words_no_reader_knows_are_named(q, words):
    from vint.host.unread import unread
    assert unread(q) == words


def test_an_answer_that_skipped_words_is_only_a_lead():
    from vint.neural import route
    r = ask("sous debian comment je lis les logs du boot d'avant ?")
    assert r.data["unread"] and not route.stands(r)
    assert route.stands(ask("quel programme écoute sur le port 3000 ?")) and route.stands(ask("j'ai le vnc ouvert au monde entier pour dépanner ma mère, ça passe ?"))  # a plain no stays


@pytest.mark.parametrize("q, first", [
    ("le bureau à distance est ouvert au monde entier, ça passe ?", "**Non**"), ("on peut ouvrir minecraft à tous ?", "**Oui**"), ("is it fine to allow redis from anywhere?", "**No**"),
    ("grafana est accessible de dehors en anonyme, je peux garder ça ?", "**Non**"), ("un ftp ouvert sur internet sans tls, je peux ?", "**Non**"), ("un ftp ouvert sur internet, je peux ?", "**Oui, à condition"),
])
def test_where_it_is_open_and_how_badly_make_the_verdict(q, first):
    assert ask(q, lang="en" if q.startswith("is ") else "fr").text.startswith(first)


@pytest.mark.parametrize("q", ["je peux voir qui est branché sur le nas ?", "ça va disparaître de l'imap aussi ?", "let the role reports read one table of my postgres database"])
def test_what_is_no_question_of_exposure_gets_no_verdict(q):
    r = ask(q)
    assert r is None or r.method not in ("verdict", "firewall request")


def test_what_is_in_place_is_not_what_is_asked():
    r = ask("ufw est actif avec refus entrant par défaut, je veux autoriser le tcp 8127 juste depuis 192.168.50.0/24")
    assert "sudo ufw allow from 192.168.50.0/24 to any port 8127 proto tcp" in r.text and "default deny" not in r.data.get("commands", "")
    assert ask("ufw is enabled with default deny incoming, allow 443", lang="en").text.count("sudo ufw allow 443/tcp") == 1


@pytest.mark.parametrize("q", ["je suis connecté à distance sur mon debian, je veux passer ssh du 22 au 2228 sans me retrouver dehors", "i want to move ssh from 22 to 2228 on my server"])
def test_ssh_moved_to_another_port_keeps_the_old_way_in_until_the_new_one_works(q):
    r = ask(q, lang="en" if q.startswith("i ") else "fr")
    assert r.data["target"] == 2228 and r.text.index("ufw allow 2228") < r.text.index("systemctl restart") < r.text.index("ssh -p 2228")


def test_closing_ssh_itself_is_said_first():
    r = ask("je veux bloquer le port 22 avec ufw")
    assert r.text.startswith("**Attention avant de lancer : tu fermes SSH (22).**") and r.data["careful"]
    assert ask("block ssh with ufw", lang="en").text.startswith("**Before you run this: it closes SSH (22).**")
    for q in ("autorise ssh seulement depuis 192.0.2.10 avec ufw", "ferme le port 3306 avec ufw"):  # a way in is left, or it is another door
        assert not ask(q).data["careful"]


# ---------------------------------------------------------------- what a second reader found (2026-12-27)
@pytest.mark.parametrize("q, rules, warned", [
    ("Allow HTTPS. UFW is enabled, deny SSH.", ["sudo ufw allow 443/tcp", "sudo ufw deny 22/tcp"], True), ("ufw est actif, bloque le port 3306", ["sudo ufw deny 3306/tcp"], False),
    ("ufw is active, default deny incoming, allow 443 and 22", ["sudo ufw allow 443/tcp", "sudo ufw allow 22/tcp"], False),
    ("ufw est actif avec une politique de refus par défaut, ouvre 80", ["sudo ufw allow 80/tcp"], False),
    ("allow 22/udp and deny 22/tcp with ufw", ["sudo ufw allow 22/udp", "sudo ufw deny 22/tcp"], True), ("deny 22/udp with ufw", ["sudo ufw deny 22/udp"], False)])
def test_an_order_after_the_state_is_obeyed_and_ssh_is_tcp(q, rules, warned):
    text = ask(q, lang="en").text
    assert [x for x in text.split("\n") if re.match(r"sudo ufw (?:allow|deny)", x)] == rules
    assert ("closes SSH" in text.split("```")[0] or "ferme" in text.split("```")[0]) is warned


@pytest.mark.parametrize("q, place", [
    ("Can I leave Redis open from anywhere instead of behind a VPN?", "internet"), ("je peux laisser redis ouvert sur internet au lieu de passer par un VPN ?", "internet"),
    ("Je peux laisser Redis ouvert sur Internet au lieu de le garder derrière un VPN ?", "internet"), ("Can I put Redis behind a VPN instead of leaving it open to the internet?", "vpn"), ("Redis derrière un VPN plutôt que d'être ouvert sur Internet, c'est bien ?", "vpn")])
def test_what_is_set_aside_is_not_where_it_is(q, place):
    assert subject.read(q, []).place == place


@pytest.mark.parametrize("q", ["Can I leave SSH open to the internet with keys only if my private key was stolen?", "je peux laisser ssh ouvert sur internet avec clé si ma clé privée a fuité ?"])
def test_a_key_that_others_hold_protects_nothing(q):
    text = ask(q, lang="en").text
    assert subject.read(q, []).taken == "key" and not re.match(r"\W*(?:yes|oui)\b", text, re.I) and "authorized_keys" in text


def test_a_lost_password_is_not_a_stolen_one():
    assert not subject.read("my private key was not stolen, can I leave SSH open to the internet with keys only?", []).taken
    assert not subject.read("j'ai perdu le mot de passe de mon grafana ouvert sur internet, c'est grave ?", []).taken
    assert subject.read("mon mot de passe mysql a fuité, je laisse le port ouvert ?", []).taken == "password"


@pytest.mark.parametrize("q, first, put, old", [
    ("je veux passer ssh du 2228 au 22", "sudo ufw allow 22/tcp", "Port 22", "l'ancien port (2228)"), ("je veux passer ssh du 22 au 2228", "sudo ufw allow 2228/tcp", "Port 2228", "l'ancien port (22)"),
    ("Je veux passer SSH du 2244 au 22.", "sudo ufw allow 22/tcp", "Port 22", "l'ancien port (2244)"),
    ("je veux passer ssh du 22 au 2244, réservé à 192.0.2.5", "sudo ufw allow from 192.0.2.5 to any port 2244 proto tcp", "Port 2244", "l'ancien port (22)"),
    ("ssh écoute sur 2228, je veux changer le port pour 2230", "sudo ufw allow 2230/tcp", "Port 2230", "l'ancien port (2228)"),
    ("Je veux passer SSH du 22 au 2228 uniquement depuis 192.0.2.1", "sudo ufw allow from 192.0.2.1 to any port 2228 proto tcp", "Port 2228", "l'ancien port (22)")])
def test_ssh_moves_from_where_it_is_to_where_it_is_wanted(q, first, put, old):
    text = ask(q).text
    assert first in text and f"\n{put}\n" in text and old in text and text.index(first) < text.index(put) < text.index(old)


@pytest.mark.parametrize("q", ["je veux passer ssh du 22 au 2228 sauf pour 192.0.2.9", "je veux passer ssh du 22 au 2228 seulement depuis mon adresse", "je veux passer ssh du 22 au 2228 pour les adresses de confiance"])
def test_no_command_opens_the_port_when_the_limit_is_not_read(q):
    r = ask(q)
    assert r is None or "ufw allow 2228/tcp" not in r.text


@pytest.mark.parametrize("q", ["Allow HTTP. UFW is enabled, deny by default: SSH and FTP.", "Allow HTTP. UFW is enabled, SSH and FTP too"])
def test_a_bare_service_after_the_state_goes_on_with_nothing(q):
    assert isinstance(asks.read(q, subject.read(q, []), "en"), asks.Unclear)


def test_a_rule_for_udp_22_says_nothing_of_ssh():
    assert "SSH (22)" not in ask("allow 22/udp from 192.0.2.3 with ufw", lang="en").text.split("```")[0]


def test_a_repeated_word_does_not_hold_the_reader():
    t = time.time()
    subject.read("Je peux laisser Redis ouvert sur Internet au lieu" + " de passer" * 40 + " de le garder derrière un VPN ?", [])
    subject.read("redis sans" + " accept de du sur" * 40 + " x", [])
    assert time.time() - t < 1


# ---------------------------------------------------------------- what a reader found before publication (2026-12-28)
def test_no_is_an_exclusion_not_a_word_too_many():
    text = ask("ufw allow https, no ssh", lang="en").text
    assert "sudo ufw allow 443/tcp" in text and "allow 22" not in text and "SSH (22): left alone" in text
    assert "allow 22" not in ask("ufw allow https no ssh", lang="en").text
    assert ask("allow https with ufw, no one else", lang="en").status == "clarify"  # than whom? nobody was named


@pytest.mark.parametrize("q", ["How do I change the SSH port to 2228, localhost only?", "I want to move ssh to port 2228, only from 127.0.0.1", "je veux passer ssh sur le port 2228, en local uniquement"])
def test_a_port_kept_to_the_machine_is_never_let_in_for_everyone(q):
    r = ask(q, lang="fr" if q.startswith("je") else "en")
    assert r is None or "allow 2228/tcp" not in r.text


def test_roots_private_keys_are_never_copied():
    text = ask("how do i disable root login on ssh? i only have root", lang="en").text
    assert "/root/.ssh/authorized_keys /home/NAME/.ssh/authorized_keys" in text and "rsync" not in text and "/root/.ssh " not in text


@pytest.mark.parametrize("q, lines", [("i want to move ssh from 22 to 2228 on my server", "Port 22\nPort 2228\n"), ("je veux passer ssh du 2228 au 22", "Port 2228\nPort 22\n"), ("Move SSH from 22 to 2222", "Port 22\nPort 2222\n")])
def test_ssh_answers_on_both_ports_until_the_new_one_works(q, lines):
    assert lines in ask(q, lang="fr" if q.startswith("je") else "en").text


@pytest.mark.parametrize("q", ["ufw allow ssh only from localhost", "ufw allow ssh locally"])
def test_ssh_kept_to_the_machine_says_first_what_it_closes(q):
    r = ask(q, lang="en")
    if "sudo ufw deny 22/tcp" in r.text:
        assert r.text.startswith("**Before you run this: it closes SSH (22).**") and r.data["careful"]
    else:
        assert "cut you off" in r.text


@pytest.mark.parametrize("q", ["With ufw, only 192.0.2.10 may access SSH and 192.0.2.20 may access HTTPS", "ufw: only 192.0.2.10 can reach ssh and 192.0.2.20 can reach https"])
def test_two_machines_never_get_each_others_service(q):
    r = ask(q, lang="en")
    text = r.text if r is not None else ""
    assert not ("192.0.2.10 to any port 443" in text or "192.0.2.20 to any port 22" in text), text
    both = ask("With ufw, only 192.0.2.10 and 192.0.2.20 may access SSH", lang="en").text
    assert "from 192.0.2.10 to any port 22" in both and "from 192.0.2.20 to any port 22" in both


@pytest.mark.parametrize("q", ["Move SSH from 22 to 2222 without opening the firewall", "Passe SSH du 22 au 2222 sans toucher au pare-feu"])
def test_a_firewall_to_leave_alone_is_left_alone(q):
    fr = q.startswith("Passe")
    text = ask(q, lang="fr" if fr else "en").text
    assert "ufw allow" not in text and ("n'est pas touché" if fr else "left alone, as asked") in text
    assert "ufw allow 2222/tcp" in ask("Move SSH from 22 to 2222", lang="en").text


def test_the_address_a_container_is_published_on_is_kept():
    """`127.0.0.1:8000:80` opens the port for that machine alone, `192.168.1.5:8000:80` on that address only."""
    def said(q):
        return "\n".join(s.text for s in host.answer(q, lang="en").statements)
    alone = said("docker run -p 127.0.0.1:8000:80 image, which url?")
    assert "http://localhost:8000" in alone and "on the machine itself only" in alone and "another device" not in alone
    one = said("docker run -p 192.168.1.5:8000:80 image, which url do I open?")
    assert "http://192.168.1.5:8000" in one and "not `localhost`" in one
