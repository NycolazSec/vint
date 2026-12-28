"""The cards of vint/data/questions: questions people often ask, each with its answer and an official page.

A new card needs no line here: every file is checked, and each of its examples has to find it."""
import glob
import json
import os
import re

import pytest

from vint import browser, faq, without

FOLDER = os.path.join(os.path.dirname(without.__file__), "data", "questions")
FILES = sorted(glob.glob(os.path.join(FOLDER, "*.json")))
# examples use addresses no one owns: private networks, documentation, the special ones a card explains, and the two public resolvers everyone pings
ALLOWED = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|0\.0\.0\.0|224\.0\.0\.251|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|255\.|1\.1\.1\.1$|8\.8\.8\.8$)")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


CARDS = [load(p) for p in FILES]
EXAMPLES = [(c["id"], lang, q) for c in CARDS for lang in c["examples"] for q in c["examples"][lang]]


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(p)[:-5])
def test_a_card_is_whole(path):
    c = load(path)
    assert set(c) - {"unless"} == {"id", "asks", "examples", "answer", "source"}
    assert c["id"] == os.path.basename(path)[:-5] and re.fullmatch(r"[a-z0-9-]+", c["id"])
    assert c["asks"] and all(isinstance(x, str) and x.strip() and "" not in x.split("|") for x in c["asks"]), "a line of words, separated by |"
    langs = set(c["answer"])
    assert "EN" in langs <= {"EN", "FR"} and set(c["examples"]) == langs  # French may come later
    for k in langs:
        assert c["examples"][k] and c["answer"][k] and all(x.strip() for x in c["examples"][k] + c["answer"][k])
        text = "\n\n".join(c["answer"][k])
        assert c["answer"][k][0].startswith("**"), "the answer itself first, in bold"
        assert len(text) <= 1800, "short enough to be read"
        assert text.count("```") % 2 == 0
        for ip in re.findall(r"(?<![\w.:])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", text):
            assert ALLOWED.match(ip), f"{ip}: use 192.0.2.10, or a private address"
    assert c["source"] and all(u.startswith("https://") for u in c["source"]), "an official page"


@pytest.mark.parametrize("card, lang, q", EXAMPLES, ids=lambda x: x if len(x) < 40 else x[:40])
def test_an_example_finds_its_card_and_no_other(card, lang, q):
    c = faq.found(q, lang.lower())
    assert c is not None and c["id"] == card, "each line of `asks` has to be found in the question, and nothing of `unless`"


@pytest.mark.parametrize("q", [e[2] for e in EXAMPLES], ids=lambda x: x[:40])
def test_the_page_answers_it(q):
    """Asked on the page, without a model: no other reader takes the question first."""
    lang = next(k for _, k, x in EXAMPLES if x == q).lower()
    body = json.dumps({"question": q, "model": "auto", "lang": lang})
    last = json.loads(browser.request("POST", "/api/chat", body)[2].decode().splitlines()[-1])
    text = "\n".join(s.get("text", "") for s in last["segs"] or [])
    c = next(c for c in CARDS if q in c["examples"].get("EN", []) + c["examples"].get("FR", []))
    assert c["source"][0] in text, text[:300]


@pytest.mark.parametrize("q", [
    "20 computers go out through one public IP and visit the same website on port 443, how does the router keep them apart?",  # the words of "two sites on one address"
    "Is OSPF faster to converge than BGP in a data centre?",
    "tell me a story about a router",
    "Do I need a permit to build a shed?",
])
def test_a_question_about_something_else_gets_no_card(q):
    assert faq.found(q, "en") is None


@pytest.mark.parametrize("q, never", [
    ("How do I block an app in the Windows firewall on private networks?", "windows-allow-a-program"),
    ("How do I stop my router from forwarding port 2222 to 22 on my server?", "forward-another-port-to-ssh"),
    ("Can I use another port than 22 for ssh on my server, on my LAN only, without the router forwarding it?", "forward-another-port-to-ssh"),
    ("auth.log says Accepted password for root from 203.0.113.9, should I worry?", "failed-ssh-logins"),
    ("hosting a valheim dedicated server on a spare pc, what ports do i actually need to forward?", "game-server-computer-stays-on"),
    ("docker swarm: which port do I open between nodes?", "swarm-port-on-every-node"),
    ("can I get a let's encrypt certificate for an internal IP address 10.0.0.5?", "certificate-for-a-private-service"),
    ("my VPN certificate expired, how do I renew it?", "certificate-for-a-private-service"),
    ("the certificate does not match the name when I open https://shop.example.com, why?", "certificate-is-for-the-name"),
    ("how do I find the SRV record of my domain's mail server?", "game-address-without-the-port"),
    ("which 5 GHz channel should I use for wifi?", "wifi-channel-in-between"),
    ("how do I change the mac address of my laptop?", "phone-with-another-mac"),
    ("how do I force a network card to 100 Mb/s on a gigabit switch?", "network-card-stays-at-100"),
    ("wireshark on wifi shows only my own packets, is that normal?", "capture-shows-only-my-own-traffic"),
    ("which ports do I open for ipsec, 500 and 4500?", "ipsec-moves-to-port-4500"),
    ("should syslog use udp or tcp?", "one-or-two-at-signs-in-rsyslog"),
    ("is OSPF exchange authenticated, why should I enable it?", "ospf-stuck-in-exstart"),
    ("how do I set a default gateway for 192.0.2.25/24 on my vps, ip route says invalid gateway?", "gateway-outside-my-own-network"),
])
def test_the_opposite_question_never_gets_the_card(q, never):
    """Each was answered with the contrary of what it needs, before a review by Codex; the last ones have the words of a card and ask something else."""
    c = faq.found(q, "en")
    assert c is None or c["id"] != never


@pytest.mark.parametrize("q, card", [
    ("whats the difference between an ip and a port", "address-and-port"), ("what does the filtered state look like", None),
    ("linux has two default routes one via wifi metric 600 and one via ethernet metric 100. does it use both at once?", "two-default-routes"),
    ("outgoing smtp port 25 times out on my new vps even with the firewall off, any idea why?", "smtp-port-25-blocked")])
def test_put_in_other_words(q, card):
    c = faq.found(q, "en")
    assert (c and c["id"]) == card


def test_close_questions_are_offered_only_when_close():
    assert "outgoing smtp on port 25 times out on my vps, why?" in faq.near("smtp port 25 is filtered for my outgoing relay", "en")
    for q in ("what is the best recipe for bread?", "why is the sky blue?", "how do I configure EIGRP stub routers with summary leaking?", ""):
        assert faq.near(q, "en") == []


# answers that were wrong before the cards and sums of this file's neighbours were written
@pytest.mark.parametrize("q, never, words", [
    ("Is it safe to run docker run -p 80:80 nginx on my server?", ["2375", "Docker API"], []),
    ("est ce que je peux jouer en wifi sur mon propre serveur en ethernet si la connexion internet tombe ?", ["EtherNet/IP"], ["Oui"]),
    ("If my public IP changes every few days is dynamic dns enough to run a website from home?", ["amplification"], ["one half"]),
    ("a port scan of my own vm says filtered instead of closed. does that mean there is a program listening", ["listens on `127.0.0.1` only"], ["filtered"]),
    ("172.17.0.0/16 is used by Docker and my company VPN also uses 172.17.0.0/16, can that break things?", ["is the network address, no machine"], []),
])
def test_wrong_answers_do_not_come_back(q, never, words):
    last = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": q, "model": "auto", "lang": "en"}))[2].decode().splitlines()[-1])
    text = "\n".join(s.get("text", "") for s in last["segs"] or [])
    assert not any(w in text for w in never) and all(w in text for w in words), text
