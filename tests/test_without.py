"""Vint without its model: it starts, computes, quotes its dictionaries, and says what needs the model."""
import json
import os
import subprocess
import sys

import pytest

from vint import weights, without
from vint.run_family import answer_question
from vint.tools import Tools

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def brain():
    return without.NoModel()


@pytest.fixture(autouse=True)
def alone(monkeypatch, tmp_path):
    monkeypatch.setenv("VINT_ENGINES", str(tmp_path / "none"))  # no open model takes over here


def said(brain, q, model="auto"):
    _, _, r = answer_question(brain, Tools(), [], q, model)
    return r.status, "\n".join(s["text"] for s in r.segs if "text" in s)


@pytest.mark.parametrize("q,status,words", [
    ("Split 10.0.0.0/24 into 4 networks", "calculated", ["/26", "10.0.0.192/26"]),
    ("With ufw, allow SSH only from 192.0.2.10", "calculated", ["sudo ufw allow from 192.0.2.10 to any port 22 proto tcp"]),
    ("Is it safe to open port 3306 to the internet?", "judged", ["**No**", "MySQL"]),
    ("Le port 3306 ouvert sur Internet, c'est risqué ?", "judged", ["MySQL"]),
    ("Découpe 10.0.0.0/24 en 4 réseaux", "calculated", ["/26"]),
    ("Avec ufw, autorise SSH seulement depuis 192.0.2.10", "calculated", ["sudo ufw allow from 192.0.2.10"]),
    ("My DNS does not work", "calculated", ["Next step"]),
    ("Mon DNS ne marche pas", "calculated", ["DNS"]),
    ("Move SSH from 22 to 2222", "guided", ["ufw allow 2222/tcp", "Without closing your current session"]),
    ("What runs on port 6379?", "unseen", ["usually Redis", "ss -ltnup"]),
])
def test_what_is_computed_needs_no_model(brain, q, status, words):
    got, text = said(brain, q)
    assert got == status and all(w in text for w in words), text


@pytest.mark.parametrize("q,words", [
    ("What does RFC 1918 say?", ["Address Allocation for Private Internets"]), ("Is 172.20.5.4 private?", ["private (RFC 1918)"]),
    ("Which port does Jellyfin use?", ["8096/tcp", "jellyfin.org"]), ("port 47000 ?", ["47000/tcp"]), ("C'est quoi Redis ?", ["6379/tcp", "Base de données"])])
def test_the_dictionaries_are_quoted_with_their_source(brain, q, words):
    got, text = said(brain, q)
    assert got == "sourced" and "Source" in text and all(w in text for w in words), text


@pytest.mark.parametrize("q,lang", [("Does a 40 MHz channel make Wi-Fi faster in a block of flats?", "en"), ("Pourquoi BGP met du temps à converger ?", "fr")])
def test_what_needs_a_model_is_said_not_guessed(brain, q, lang):
    got, text = said(brain, q)
    assert got == "no_answer" and text.startswith(without.NEEDS_MODEL[lang])


def test_a_port_alone_names_nothing_for_sure(brain):
    q = 'What is on port 7000/tcp? It answers with the banner "AirTunes/1005.13.5".'
    assert "does not prove" in said(brain, q)[1] and "ne prouve pas" in said(brain, "C'est quoi le port 7000 ?")[1]
    assert "does not prove" not in said(brain, "What is Cassandra?")[1]


def test_every_example_it_offers_works(brain):
    import re
    for lang in ("en", "fr"):
        asked = [x for x in re.findall(r"`([^`]+)`", without.INSTEAD[lang]) if not x.startswith(("What should", "Que corriger"))]
        assert len(asked) == 4
        for q in asked:
            assert said(brain, q)[0] in ("calculated", "judged"), q


def run(*args, **kw):
    env = {**os.environ, "XDG_CACHE_HOME": str(kw.pop("cache")), "PYTHONPATH": ROOT}
    env.pop("VINT_WEIGHTS", None)
    env["VINT_ENGINES"] = str(env["XDG_CACHE_HOME"]) + "/none"
    return subprocess.run([sys.executable, "-m", "vint", *args], capture_output=True, text=True, env=env, timeout=60, **kw)


@pytest.mark.parametrize("q,words", [("Hello", "I compute, I do not chat"), ("How many hosts fit in a /22?", "1,022")])
def test_the_command_starts_without_weights(tmp_path, q, words):
    r = run(q, cache=tmp_path)
    assert r.returncode == 0 and words in r.stdout and "Traceback" not in r.stderr, r.stderr


def test_json_for_other_programs(tmp_path):
    r = run("--json", cache=tmp_path, input="Which port does Jellyfin use?\nDoes a 40 MHz channel make Wi-Fi faster in a block of flats?\n")
    a, b = (json.loads(x) for x in r.stdout.splitlines())
    assert "8096/tcp" in a["answer"] and a["backend"] == without.BACKEND
    assert b["status"] == "unknown" and b["answer"] == ""


def test_nothing_is_downloaded_while_no_version_is_released(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv("VINT_WEIGHTS", raising=False)
    monkeypatch.setattr(weights, "download", lambda d: pytest.fail("a download was tried"))
    assert weights.resolve() is None
    with pytest.raises(SystemExit):
        weights.resolve(str(tmp_path))


SCAN = "22/tcp open ssh OpenSSH 8.9p1; 3306/tcp open mysql; 6379/tcp open redis. What should I close first?"


@pytest.mark.parametrize("q, words", [(SCAN, "no model wrote anything here"), ("Voici mon scan : 22/tcp ouvert ssh, 3306/tcp ouvert mysql, 6379/tcp ouvert redis. Que faut-il corriger en premier ?", "aucun modèle n'a écrit ici")])
def test_a_scan_never_says_that_a_model_wrote(brain, q, words):
    got, text = said(brain, q)
    assert got == "calculated" and "Redis" in text and words in text
    assert not any(x in text for x in ("Qwen", "Written by", "Rédigée par", "the model's explanation", "explication du modèle"))


@pytest.mark.parametrize("q, words", [
    ("Split 10.20.0.0/22 into 4 equal subnets", ["/24", "10.20.3.0/24"]), ("Divide 172.16.0.0/16 into /20 networks", ["**16**"]), ("Is 10.0.5.200 in 10.0.4.0/22?", ["**Yes**"]), ("Est-ce que 10.0.9.1 est dans 10.0.4.0/22 ?", ["**Non**"]),
    ("only 203.0.113.10 may reach SSH, with nftables", ["ip saddr 203.0.113.10 tcp dport 22 accept"]),
    ("Draw: laptop - switch - router - internet", ["4 devices and 3 links"]), ("draw a network: internet - firewall - switch - web server and database", ["5 devices and 4 links"]),
    ("open ports: 22, 80, 443, 3306, 27017. what should I fix first?", ["5 entries", "MongoDB"]),
    ("WireGuard MTU 1420, what is the TCP MSS?", ["1380"]), ("MTU 1420 inside WireGuard, what MSS?", ["1380"]), ("MTU 1500 on the link, WireGuard tunnel: what MSS?", ["1400"]), ("MTU 1500, tunnel WireGuard, quel MSS ?", ["1400"]),
])
def test_what_a_newcomer_types(brain, q, words):
    got, text = said(brain, q)
    assert got == "calculated" and all(w in text for w in words), text


@pytest.mark.parametrize("q", ["My site answers 502 Bad Gateway behind nginx", "My website does not load, 504 gateway timeout"])
def test_a_gateway_error_is_no_verdict_and_no_dns_fault(brain, q):
    got, text = said(brain, q)
    assert got == "sourced" and "the application behind it" in text


def test_a_dash_or_an_order_is_not_a_list():
    from vint.solve import graph, scan
    assert graph.in_a_row("My switch - a cheap one - is slow") == "My switch - a cheap one - is slow"
    assert not scan.read("Open ports: 22 and 80 with ufw").entries and not scan.read("how do I open ports: 22, 80").entries


def test_a_broadcast_address_is_no_host(brain):
    assert "**No**" in said(brain, "Is 192.0.2.255 a usable host in 192.0.2.0/24?")[1]
    assert "**Yes**" in said(brain, "Is 192.0.2.255 in 192.0.2.0/24?")[1]
    assert "**Yes**" in said(brain, "Is 192.0.2.25 a usable host in 192.0.2.0/24?")[1]


@pytest.mark.parametrize("q", ["Open ports: 80, 443 and block 22", "Open ports: 80, 443, then close 22"])
def test_an_order_beside_a_list_is_no_scan(q):
    from vint.solve import scan
    assert not scan.read(q).entries
