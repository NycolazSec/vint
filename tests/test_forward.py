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
    ("which ports for a minecraft bedrock server?", "en", "19132/udp, 19133/udp", "25565"),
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
