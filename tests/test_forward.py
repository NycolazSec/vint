"""Forwarding a port: the steps, what is refused, and the questions that belong to others."""
import pytest

from vint import host, without
from vint.solve.base import Solution


def ask(q, lang="en"):
    r = host.answer(q, lang=lang)
    return r if r is None else (r, "\n".join(s.text for s in r.statements))


@pytest.mark.parametrize("q,lang,has", [
    ("how do I forward port 25565 to 192.168.1.20?", "en", ["forward 25565/tcp to 192.168.1.20", "| 25565 | TCP | 192.168.1.20 | 25565 |", "sudo ufw allow 25565/tcp", "nc -vz YOUR-PUBLIC-ADDRESS 25565", "CGNAT"]),
    ("comment rediriger le port 2456 vers 192.168.1.20 ?", "fr", ["2456/udp", "192.168.1.20", "sudo ufw allow 2456/udp", "en UDP"]),
    ("how do I forward port 8080 outside to port 80 on 192.168.1.7?", "en", ["| 8080 | TCP | 192.168.1.7 | 80 |", "sudo ufw allow 80/tcp"]),
])
def test_the_steps_to_forward_a_port(q, lang, has):
    r, text = ask(q, lang)
    assert isinstance(r, Solution) and r.status == "guided"
    for x in has:
        assert x in text, (x, text)


def test_a_database_is_never_forwarded():
    for q, lang in (("how do I forward port 3306 to 192.168.1.5?", "en"), ("comment rediriger le port 5432 vers 192.168.1.5 ?", "fr")):
        text = ask(q, lang)[1]
        assert ("Do not forward" if lang == "en" else "Ne redirige pas") in text and "ssh -N -L" in text and "ufw allow" not in text


@pytest.mark.parametrize("to,why", [("8.8.8.8", "public address"), ("127.0.0.1", "not one of a machine"), ("192.168.1.300", "goes from 0 to 255")])
def test_an_address_that_cannot_be_the_target_is_refused(to, why):
    text = ask(f"how do I forward port 25565 to {to}?")[1]
    assert f"Not to {to}" in text and why in text and f"| {to} |" not in text


def test_the_steps_without_a_port():
    for q, lang in (("how do i set up port forwarding", "en"), ("comment faire une redirection de port sur ma box ?", "fr")):
        r, text = ask(q, lang)
        assert r.status == "guided" and "DHCP" in text and "CGNAT" in text and "ufw allow" not in text


@pytest.mark.parametrize("q", ["what is port forwarding", "how does port forwarding work?", "why does my port forward not work", "how do I forward x11 over ssh -X", "how do I forward port 8080 with iptables?"])
def test_other_questions_about_forwarding_go_elsewhere(q):
    r = host.answer(q, lang="en")
    assert r is None or r.method != "port forwarding"


@pytest.mark.parametrize("q,lang,has,no", [
    ("which ports for a minecraft bedrock server?", "en", "19132/udp", "25565"),
    ("which ports for a valheim server", "en", "2456/udp, 2457/udp", "tcp"),
    ("quels ports ouvrir pour un serveur web ?", "fr", "80/tcp, 443/tcp", "zzz"),
    ("what port is the ssh server on?", "en", "22/tcp", "forward these"),
    ("which port does a redis server use?", "en", "6379/tcp", "ufw allow"),
])
def test_the_ports_of_a_server(q, lang, has, no):
    text = ask(q, lang)[1]
    assert has in text and no not in text, text


@pytest.mark.parametrize("q,start", [
    ("should I expose port 5432?", "**No**"), ("can I port forward 3389?", "**No**"), ("dois-je exposer le port 6379 ?", "**Non**"),
    ("expose jellyfin or use a vpn?", "**Yes, provided"), ("is it ok to expose home assistant without a vpn?", "**Yes, provided"),
])
def test_a_choice_gets_a_verdict(q, start):
    r, text = ask(q, "fr" if q.startswith("dois") else "en")
    assert r.status == "judged" and text.startswith(start), text


def test_an_opinion_is_no_rule_to_write():
    assert ask("ouvrir le port 32400 de plex, c'est risqué ?", "fr")[0].status == "judged"


@pytest.mark.parametrize("q,name", [("how does NAT work?", "NAT"), ("how do vlans work", "VLAN"), ("How does DNS work in simple terms?", "DNS"), ("comment ça marche le DNS ?", "DNS"),
                                    ("comment fonctionne un VPN ?", "VPN"), ("comment les VLAN fonctionnent", "VLAN"), ("how does port forwarding work?", "Port forwarding")])
def test_how_a_thing_works_is_its_definition(q, name):
    fr = q.startswith("comment")
    found = without.terms_of(q, "fr" if fr else "en")
    assert len(found) == 1 and found[0]["name"]["FR" if fr else "EN"].startswith(name)


@pytest.mark.parametrize("q", ["how does it work?", "how does my NAT work with two routers?", "how does DNS work when my VPN is up?", "how do I make my VPN work?", "comment faire marcher le DNS ?", "why does DNS not work?"])
def test_a_thing_of_ones_own_is_no_definition(q):
    assert without.terms_of(q, "fr" if q.startswith("comment") else "en") == []


@pytest.mark.parametrize("q", [
    "How do I disable port forwarding for HTTPS?", "Comment désactiver la redirection de port 443 ?", "How do I block port forwarding on my router for port 80?",
    "How do I forward port 443 only from 192.0.2.7?", "How do I forward port 443 only for my LAN?", "How do I set up SSH local port forwarding?", "set up ssh port forwarding to my db",
    "How do I forward port 80 to 192.168.1.10:99999?", "How do I forward ports 80 and 443 to port 8080?", "How do I forward port 80 using IPv6?", "Which ports should I never open for SSH?",
    "Which ports do I need to open for an SSH client?", "Which ports do I need to open outbound for HTTPS?", "Quels ports ouvrir pour un serveur DNS sur le réseau local uniquement ?",
    "Which ports do I open for Valheim crossplay?", "Which ports to open for FTP passive mode?"])
def test_the_contrary_or_a_limit_is_never_a_plain_forward(q):
    """Half a rule would open more than what was asked: another reader, or nothing."""
    r = host.answer(q, lang="fr" if q.startswith(("Comment", "Quels")) else "en")
    assert r is None or "ufw allow" not in "\n".join(s.text for s in r.statements), r.statements[0].text


@pytest.mark.parametrize("q,has", [
    ("How do I forward port 443 to 192.168.1.20:80 for Redis?", "Do not forward"), ("How do I forward port 443 to 192.168.1.20:6379 for Redis?", "-L 127.0.0.1:6379:127.0.0.1:6379"),
    ("How do I forward port 4444 to 3389?", "Do not forward"), ("How do I forward port 80 to my router admin page?", "Do not forward it"),
    ("How do I forward UDP port 12345?", "| 12345 | UDP |"), ("How do I forward UDP port 53 only?", "| 53 | UDP |"), ("How do I forward ports 8000-8010?", "sudo ufw allow 8000:8010/tcp"),
    ("comment rediriger le port 8443 vers 443 ?", "| 8443 | TCP |"), ("How do I forward port 80 to 100.64.0.1?", "Not to 100.64.0.1"), ("How do I forward port 80 to 192.168.1.255/24?", "Not to 192.168.1.255"),
    ("How do I forward ports 53 and 80?", "Before you open it"), ("How do I forward port 12345 to 192.168.1.20?", "if it says UDP")])
def test_the_rule_says_what_was_asked(q, has):
    assert has in ask(q, "fr" if q.startswith("comment") else "en")[1]


@pytest.mark.parametrize("q,lang", [("Is it safe to expose my HTTPS private key without a VPN?", "en"), ("Est-ce sûr d'exposer ma clé privée HTTPS sans VPN ?", "fr"), ("Is SSH agent forwarding safe?", "en"),
                                    ("Is it safe to disable port forwarding for Redis?", "en"), ("Is 1 GB of RAM enough for Redis?", "en"), ("Le serveur SSH, c'est sur quel port ?", "fr"),
                                    ("Can I forward port 443 behind CGNAT?", "en"), ("Open port 443 to the internet for an unauthenticated admin panel, is that dangerous?", "en")])
def test_a_verdict_is_only_for_a_service(q, lang):
    r = host.answer(q, lang=lang)
    assert r is None or r.status != "judged", r.statements[0].text
