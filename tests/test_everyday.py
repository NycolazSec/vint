"""What people type most: a range of ports, what goes out, the ports one's machine listens on, the word "firewall" itself."""
import json
import re

import pytest

from vint import browser, faq, host


def page(q, lang="en"):
    e = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": q, "model": "auto", "lang": lang}))[2].decode().splitlines()[-1])
    return e.get("family", {}).get("status", e["t"]), "\n".join(s.get("text", "") for s in e["segs"] or [])


@pytest.mark.parametrize("q,command", [
    ("ufw allow 8000:8100/tcp", "sudo ufw allow 8000:8100/tcp"),
    ("ouvre les ports 27015 à 27030 en udp", "sudo ufw allow 27015:27030/udp"),
    ("open ports 27015-27030 udp for steam with ufw", "sudo ufw allow 27015:27030/udp"),
    ("ufw allow 5000-5010/tcp from 192.168.1.0/24", "sudo ufw allow from 192.168.1.0/24 to any port 5000:5010 proto tcp"),
    ("ufw deny ports 5000-5010 tcp from 10.0.0.9", "sudo ufw prepend deny from 10.0.0.9 to any port 5000:5010 proto tcp"),
    ("open ports 8000-8010 tcp with firewalld", "sudo firewall-cmd --permanent --add-port=8000-8010/tcp"),
    ("block ports 1-1024 tcp with iptables", "sudo iptables -I INPUT -p tcp --dport 1:1024 -j DROP"),
    ("windows firewall allow ports 7000-7010 udp", "-Protocol UDP -LocalPort 7000-7010 -Action Allow"),
    ("ufw deny out 25", "sudo ufw deny out 25/tcp"),
    ("bloque le port 25 en sortie", "sudo ufw deny out 25/tcp"),
    ("block outgoing port 25 with ufw", "sudo ufw deny out 25/tcp"),
    ("block outbound smtp with iptables", "sudo iptables -I OUTPUT -p tcp --dport 25 -j REJECT"),
    ("allow outgoing dns with ufw", "sudo ufw allow out 53/udp")])
def test_a_range_and_what_goes_out(q, command):
    status, text = page(q)
    assert status == "calculated" and command in text


@pytest.mark.parametrize("q", ["open ports 27015-27030 for steam", "open ports 8000-8100 tcp for my friends", "open ports 8000-8100 tcp except 8050", "allow 10.0.0.1-10.0.0.9 to ssh", "ufw allow 8100:8000/tcp",
                               "ufw allow 8000:8100/tcp only from my office", "ufw deny out 25 except to 192.0.2.25", "ufw never open ports 8000-8100 tcp", "ufw allow 8000-8100 tcp on my nas and my vps",
                               "block ssh to the internet"])
def test_a_word_more_and_no_command_is_written(q):
    r = host.answer(q, lang="en")
    assert r is None or "ufw allow" not in "\n".join(s.text for s in r.statements) and "deny out" not in "\n".join(s.text for s in r.statements)


def test_a_wide_range_says_what_it_opens():
    text = page("ufw allow 3000-6000/tcp")[1]
    assert "3001 ports" in text and "3306 (MySQL)" in text
    assert "MySQL" not in page("ufw allow 3000-6000/tcp from 192.168.1.0/24")[1]


@pytest.mark.parametrize("q,port", [("ufw allow nginx", ["80/tcp", "443/tcp"]), ("allow nginx on port 8080", ["8080/tcp"]), ("open jellyfin to the internet", ["8096/tcp"])])
def test_a_web_server_is_on_two_ports_and_the_internet_is_everyone(q, port):
    assert re.findall(r"ufw allow (\S+)", page(q)[1]) == port


@pytest.mark.parametrize("q,holds", [
    ("how do I see open ports on linux", "ss -ltnup"), ("lister les ports ouverts", "ss -ltnup"), ("how to find my router ip", "ip route show default"), ("what is my ip address", "ip -brief address"),
    ("I want my friends to join my minecraft server, what do I open?", "25565/tcp"), ("which ports does a mail server need?", "993"), ("err_connection_refused", "listens on that port")])
def test_the_question_gets_its_own_answer(q, holds):
    assert holds in page(q)[1]


def test_the_word_firewall_is_not_the_rules_of_this_machine():
    assert "ufw status" not in page("what is a firewall")[1] and "ufw status" in page("what is my firewall blocking?")[1] + page("show my firewall rules")[1]


@pytest.mark.parametrize("q,card", [("open a port on linux", "open-a-port-on-linux"), ("block an ip with iptables", "block-one-address"), ("scanner mon réseau local", "scan-my-own-network"), ("am i behind cgnat", "am-i-behind-cgnat"),
                                    ("ethernet slower than wifi", "cable-slower-than-wifi"), ("cat5e vs cat6", "cat5e-is-enough-for-gigabit"), ("accéder à mon nas de l'extérieur", "reach-home-from-outside")])
def test_typed_as_in_a_search_engine(q, card):
    """No question word and no question mark: most people write like this."""
    assert any((c := faq.found(q, lang)) and c["id"] == card for lang in ("en", "fr"))


@pytest.mark.parametrize("q", ["open the report and send it to the server team before noon today please", "I changed the port", "reach the end"])
def test_a_short_sentence_is_not_always_a_question(q):
    assert faq.found(q, "en") is None


@pytest.mark.parametrize("q,command", [("how do I open port 443 on debian?", "ufw allow 443/tcp"), ("comment ouvrir le port 3000 sur ubuntu ?", "ufw allow 3000/tcp"), ("open port 8443 on ubuntu", "ufw allow 8443/tcp")])
def test_the_port_named_is_the_port_opened(q, command):
    """The card on opening a port takes 8080 as its example: it never answers about another port."""
    text = page(q, "fr" if q.startswith("comment") else "en")[1]
    assert command in text and "8080" not in text
