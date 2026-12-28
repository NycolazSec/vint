"""Sums of vint/solve/daily.py: each value checked against another way of counting, and no answer when a number is left over."""
import ipaddress
import random
import re
import statistics

import pytest

from vint.solve import solve


def text(q, lang="en"):
    r = solve(q, lang=lang)
    return None if r is None else "\n".join(s.text for s in r.statements)


@pytest.mark.parametrize("q, lang, has", [
    ("assign the 10th usable address in 172.20.6.128/26 to the router. Is that .137 or .138?", "en", "**172.20.6.138**"),
    ("quelle est la 5e adresse utilisable de 10.0.0.0/29 ?", "fr", "**10.0.0.5**"),
    ("what is the 9th usable address in 10.0.0.0/29?", "en", "**There is none**"),
    ("If my router has 5 megabytes queued on a 20 megabit upload how much extra latency is that?", "en", "**2 s more**"),
    ("5 pings : 12 ms 18 ms 15 ms 43 ms 12 ms, moyenne et médiane ?", "fr", "médiane **15 ms**"),
    ("24 caméras à 6 Mbit/s chacune sur un seul lien 100 Mbit/s ça passe ou pas", "fr", "**Non** : 24 × 6 Mb/s = 144 Mb/s"),
    ("10 cameras at 6 Mbit/s each on a 100 Mbit/s link, does it fit?", "en", "**Yes**"),
    ("ma box mappe les ports externes 30000 à 30009 sur 25000 à 25009, le 30007 arrive sur quel port ?", "fr", "**25007**"),
    ("mon résolveur renvoie toujours l'ancienne adresse avec TTL 1320, encore combien de temps ?", "fr", "**Encore 22 min au plus**"),
    ("lien entre 2 routeurs en 10.14.2.252/30 quelles adresses je donne de chaque côté", "fr", "**10.14.2.253 d'un côté, 10.14.2.254 de l'autre**"),
    ("La passerelle doit forcément finir en .1 ou je peux prendre .254 sur mon 192.168.30.0/24 ?", "fr", "**Oui, 192.168.30.254 convient**"),
    ("forme ipv6 la plus courte de 2001:0db8:0000:0000:0012:0000:0000:0001 ?", "fr", "**2001:db8::12:0:0:1**"),
    ("what's the /64 network for 2001:db8:abcd:12:34:56:78:90", "en", "**2001:db8:abcd:12::/64**"),
    ("500 laptops on one ipv4 subnet plus the gateway, minimum subnet size?", "en", "**/23**"),
    ("sur 192.168.8.0/23 si je réserve la première ip à la passerelle il me reste combien d'adresses ?", "fr", "**509**"),
    ("99.9% uptime target, how many minutes can it be down in a 30 day month", "en", "**43 min 12 s**"),
    ("99,9 % de disponibilité sur 30 jours, combien de minutes de coupure ?", "fr", "**43 min 12 s**"),
    ("What yearly downtime in hours does 99.5% availability allow?", "en", "(43.8 hours)"),
    ("need room for 28 cameras plus the recorder and a gateway. smallest subnet i can get away with? ipv4", "en", "(28 + 1 + 1)"),
    ("Need 8 equal subnets out of 10.10.8.0/24, biggest ones that fit", "en", "10.10.8.224/27"),
    ("MTU 1500, header TCP de 32 octets, combien de données TCP ?", "fr", "**1448 octets de données**"),
    ("how many /24s can I get from 172.16.0.0/20 and what is the last one", "en", "**172.16.15.0/24**"),
    ("Need 7 equal subnets out of 10.10.8.0/24, biggest ones that fit", "en", "**/27s**"),
    ("ping -f -l 1472 passe mais à 1473 il doit être fragmenté, pourquoi la limite n'est pas 1500 ?", "fr", "1472 + 8 + 20 = 1500"),
    ("datagramme IPv4 de 4000 octets, MTU 1500, quelles tailles de fragments ?", "fr", "2 de 1500 octets et un de 1040"),
    ("MTU 1500, ipv4 no options, tcp header 20 bytes, what's the max tcp payload per packet?", "en", "**1460 bytes**"),
    ("MTU 1500, sans options, en-tête TCP de 20 octets, combien d'octets de données TCP ?", "fr", "**1460 octets**")])
def test_the_value(q, lang, has):
    assert has in (text(q, lang) or ""), text(q, lang)


@pytest.mark.parametrize("q, never", [
    ("what is the 10th usable address in 172.20.6.128/26 if the first 4 are reserved?", "172.20.6.138"),
    ("5 megabytes queued on a 20 megabit upload shared by 4 people, how much extra latency each?", "2 s more"),
    ("24 cameras at 6 Mbit/s each and 3 more at 12 Mbit/s on one 1 Gbit/s link, does it fit?", "24 ×"),
    ("ports 30000-30009 go to 25000-25009 except 30003, where does 30007 arrive?", "**25007**"),
    ("99.9% uptime with 2 servers, how many minutes down in a 30 day month?", "**43 min"),
    ("500 laptops and 40 printers on one subnet plus the gateway, minimum size?", "**/23**"),
    ("Les nouveaux postes restent sur obtention d'une adresse IP, DHCP pool exhausted, plage .100 à .119 et 20 baux actifs. Je redémarre la box ?", "Le reste est"),
    ("les réponses partent vers la box qui connait pas le réseau 10.8.0.0/24. Il manque quoi ?", "255.255.255.0")])
def test_no_answer_to_another_question(q, never):
    lang = "fr" if q.startswith("Les") or q.startswith("les") else "en"
    assert never not in (text(q, lang) or ""), text(q, lang)


def test_against_the_standard_library():
    rng = random.Random(23)
    for _ in range(60):
        p = rng.randint(20, 29)
        net = ipaddress.ip_network((rng.randint(10 << 24, (11 << 24) - 1) >> (32 - p) << (32 - p), p))
        n = rng.randint(4, 6)
        assert f"**{list(net.hosts())[n - 1]}**" in text(f"what is the {n}th usable address in {net}?")
        q = rng.randint(p + 1, 30)
        subs = list(net.subnets(new_prefix=q))
        assert f"**{len(subs):,}**".replace(",", "") in text(f"how many /{q}s can I get from {net} and what is the last one?").replace(",", "") and f"**{subs[-1]}**" in text(f"how many /{q}s can I get from {net} and what is the last one?")
        a = ipaddress.IPv6Address(rng.getrandbits(128) & rng.getrandbits(128) & rng.getrandbits(128))
        full = ":".join(x if rng.random() < 0.5 else "0000" for x in a.exploded.split(":"))
        assert f"**{ipaddress.IPv6Address(full)}**" in text(f"shortest form of {full}?")
        ms = [rng.randint(1, 90) for _ in range(rng.randint(3, 9))]
        t = text("ping times " + " ".join(f"{x} ms" for x in ms) + ", what is the median?")
        m = statistics.median(ms)
        assert f"**{m:g} ms**" in t, (ms, t)


LOOP = "Added a second cable between two cheap switches because I thought it would double the speed. Now every light is flashing like mad and wifi barely works. why??"


def test_a_model_nobody_chose_and_nobody_has_is_not_named(monkeypatch):
    """The page chose the open model by itself for a long question, then said its files were missing: the reader never asked for it."""
    import json

    from vint import browser, relay
    monkeypatch.setattr(relay, "runs", lambda profile: False)

    def said(model):
        reply = browser.request("POST", "/api/chat", json.dumps({"question": LOOP, "model": model, "lang": "en"}))[2].decode().splitlines()
        return json.loads(reply[-1])["segs"][0]["text"]
    assert "Qwen" not in said("auto") and "Qwen" in said("astral")


def test_a_machine_s_own_address_written_again_is_no_second_machine():
    lab = "Changed my lab from /24 to /16 and now I can't reach the remote office 10.30.40.0/24 from 10.30.2.8. ip route get 10.30.40.5 says dev eth0 src 10.30.2.8 with no via. why?"
    assert "several machines" not in (text(lab) or "")
    assert "several machines" in text("PC1: 192.168.30.20/24, PC2: 192.168.30.20/24. They keep dropping off the network, why?")


def rules(q, lang="en"):
    from vint import host
    r = host.answer(q, lang=lang)
    return None if r is None or r.status == "clarify" else r.text


@pytest.mark.parametrize("q", [
    "ufw rule to allow everyone but 192.168.50.7 to ssh", "ufw rule that lets everyone but 192.168.50.7 ssh into this box",
    "ufw: allow everybody except 192.168.50.7 to reach port 443", "with ufw, allow ssh from everyone except 192.168.50.7",
    "ufw allow ssh from anywhere but not from 192.168.50.7"])
def test_the_address_after_but_is_kept_out(q):
    """The service named after the exception turned the rule round: the one to keep out was the one let in."""
    said = rules(q)
    assert "deny from 192.168.50.7" in said and "allow from 192.168.50.7" not in said


@pytest.mark.parametrize("q", ["block ssh for everyone but 192.168.50.7 with ufw", "block everyone but 192.168.50.7 from ssh with ufw", "don't let anyone but 192.168.50.7 ssh in, ufw",
                               "allow nothing but ssh from 192.168.50.7 with ufw",
                               "How do I write a ufw rule that lets only 192.168.50.7 ssh into this box assuming incoming is already default deny and there are no other allows?"])
def test_the_only_one_let_in(q):
    said = rules(q)
    assert "allow from 192.168.50.7" in said and "deny from 192.168.50.7" not in said


@pytest.mark.parametrize("q", ["limit ssh for everyone but 192.168.50.7 with ufw", "ufw allow except 192.168.50.7 port 22", "allow all but 192.168.50.7 on port 22 with ufw",
                               "allow 192.168.50.0/24 but not 192.168.50.7 to port 22, ufw", "ufw: allow 443 assuming incoming is already default deny and SSH is on 2222"])
def test_asked_again_when_it_can_be_read_two_ways(q):
    assert rules(q) is None


# found by a second reader on 2026-12-28: each got the plain sum, as if the condition were not there
@pytest.mark.parametrize("q, never", [
    ("My gateway is .1 on 192.168.1.0/24. Can I use .254 if my printer is already using .254?", "is fine"),
    ("Can I use .255 instead of .1 as the gateway on 192.168.1.0/24?", "is fine"),
    ("Quelles adresses pour le lien entre 2 routeurs en 10.0.0.0/30 si .2 est déjà prise par le NAS ?", "10.0.0.2 de l'autre"),
    ("What is the 1st available address in 10.0.0.0/30 if .1 and .2 are reserved?", "**10.0.0.1**"),
    ("If I reserve the first usable address for the gateway and the last usable address for my NAS on 10.0.0.0/30, how many usable addresses are left?", "**1**"),
    ("What is the /120 network for 2001:db8::192.0.2.33?", "2001:db8::100/120"),
    ("Ports 3000-3005 forwarded to 3003-3008, which external port maps to internal port 3003?", "**3006**"),
    ("Les ports 30000 à 30009 vont vers 25000 à 25009 sauf le dernier, où arrive le port 30009 ?", "**25009**"),
    ("Will 24 cameras at 10 Mb/s each fit if split evenly across two 100 Mb/s links?", "2.1 Gb/s"),
    ("1 MB queued on a 1,000 megabit upload, how much latency?", "8 s more"),
    ("Why does ping -f -l 1472 fail with fragmentation needed even though my interface MTU is 1500?", "nothing to set"),
    ("13 laptops plus a gateway and a server, smallest IPv4 subnet?", "**/28**"),
    ("Je veux 3 sous-réseaux égaux dans 10.0.0.0/24 sauf .128 à .255, les plus grands possibles ?", "**Des /26**"),
    ("How many /26s are free in 10.0.0.0/24 if the last /26 is reserved, and what is the last free one?", "10.0.0.192/26**"),
    ("10 cameras at 10 Mb/s each of video payload on a 100 Mb/s link, will they fit with headers?", "**Yes"),
    ("4 caméras à 5 Mb/s chacune sur un lien de 100 Mb/s, ça sature ?", "**Oui"),
    ("Mon résolveur affiche encore un TTL de 15 minutes, encore combien de temps ?", "15 s au plus"),
    ("I cached the old DNS record 10 minutes ago with an initial TTL of 300 seconds. How much longer until it expires?", "5 min more"),
    ("What uptime do I get with 30 minutes of downtime per year, do I meet 99.9%?", "1.8 s"),
    ("99,9 % de disponibilité sur 30 jours, combien de coupure par an au même taux ?", "43 min"),
    ("A 5 MB buffer is empty on a 20 Mb/s link, how much queue delay right now?", "2 s more"),
    ("Mon PC et mon NAS ont chacun 5 Mo en attente devant moi sur le même lien à 20 Mb/s, quel délai total ?", "**2 s de plus**"),
    ("MTU 1500, TCP header length is 32 bytes, what is the maximum TCP payload?", "**1460"),
    ("MTU 1500, en-tête IPv4 de 24 octets et en-tête TCP de 20 octets, combien de données TCP ?", "**1460"),
    ("MTU 1500, TCP header 20 bytes including 12 bytes of TCP options, how much TCP payload?", "**1448"),
    ("Quelle est la forme courte du préfixe /64 de 2001:0db8:1:2:3:4:5:6 ?", "2001:db8:1:2:3:4:5:6"),
    ("Pings 10 ms 20 ms 30 ms 500 ms, moyenne et médiane sans le dernier ?", "**140 ms**"),
    ("the port range 30000-30009 goes to 25000-25009 but 30007 is taken, where does 30007 arrive?", "**25007**"),
    ("99.9% uptime on both servers, how many minutes down per year?", "0.1%"),
    ("If I give the last usable address to the gateway on 10.0.0.0/29 and the NAS takes one, how many are left?", "**5**")])
def test_a_condition_is_not_passed_over(q, never):
    lang = "fr" if any(w in q for w in ("é", "è", "ê", "à ")) else "en"
    assert never not in (text(q, lang) or ""), text(q, lang)


@pytest.mark.parametrize("q, lang, has", [
    ("How much downtime does an uptime of 99.9% allow per day?", "en", "**1 min 26.4 s**: 0.1% of 1 d"),
    ("Can a 100 Mb/s link handle 8 cameras at 5 Mb/s each?", "en", "**Yes**: 8 × 5 Mb/s = 40 Mb/s"),
    ("4 caméras à 5 Mb/s chacune sur un lien de 100 Mb/s, ça sature ?", "fr", "**Ça passe** : 4 × 5 Mb/s = 20 Mb/s"),
    ("100 MB queued on a 7 Mb/s link, what delay?", "en", "**≈ 1 min 54.3 s more**"),
    ("1 MB queued on a 1,000 megabit upload, how much latency?", "en", "**8 ms more**"),
    ("Quelle est la forme courte du préfixe /64 de 2001:0db8:1:2:3:4:5:6 ?", "fr", "**2001:db8:1:2::/64**"),
    ("Pings 10 ms 20 ms 30 ms 500 ms, moyenne et médiane ?", "fr", "entre les deux du milieu"),
    ("MTU 1500, TCP header length is 32 bytes, what is the maximum TCP payload?", "en", "**1448 bytes of data**")])
def test_the_value_with_its_condition(q, lang, has):
    assert has in (text(q, lang) or ""), text(q, lang)


# the second round, on 1,550 questions: a list of forbidden words is never complete, so every word has to be known
@pytest.mark.parametrize("q", [
    "An SLA permits 0.1% downtime per day. How many seconds can I be down?",
    "Ports 1000-1009 forward to 4000-4009 for TCP only. Where does UDP port 1002 arrive?",
    "With the router at .1 can I set .254 as the broadcast address on 192.168.2.0/24?",
    "Quelles adresses pour un lien entre 2 routeurs dans 224.0.1.0/30 ?",
    "8 caméras à 8 Mb/s chacune sur un lien de 100 Mb/s, ça passe si chaque flux est dupliqué sur ce lien ?",
    "I want 4 equal subnets from 192.168.12.0/24, biggest possible while keeping enough space for one more subnet of the same size.",
    "Combien de /28 dans chaque /27 de 10.0.0.0/26 et quel est le dernier dans chacun ?",
    "MTU 1500 en IPv6 avec une extension de routage de 24 octets, combien de données TCP ?",
    "IPv4 MTU 1500, TCP data offset 8, IHL 6, how many bytes of TCP data fit?",
    "Pourquoi ping -s 1472 passe en fragments alors que la MTU du chemin est inférieure à 1500 ?",
    "1.5 MB queued on a .5 megabit upload, how much latency?",
    "Ports 1000-1009 forwarded to 8000-8009 in reverse order, where does 1002 go?",
    "A 10 Mb/s FIFO has 5 MB queued behind my packet. What delay do those bytes add to my packet?",
    "I can still see TTL 64 on received IP packets. How much longer can a packet travel?",
    "What is the shortest form of fe80:0:0:0:0:0:0:1%eth0 keeping the interface name?",
    "14 devices in total with the gateway included, smallest IPv4 subnet?",
    "Quelle est la 2e adresse utilisable de 10.22.0.0/28 en partant de la fin ?",
    "Sur 192.168.10.0/29 si je ne réserve aucune adresse à la passerelle, combien reste-t-il d'adresses utilisables ?",
    "Shortest form of 2001:0db8:0000:0000:0000:0000:0000:0001/129?",
    "What is the median of 3 pings: <1 ms, <1 ms, 9 ms?"])
def test_a_word_it_does_not_know_stops_it(q):
    from vint.solve import daily
    from vint.solve.figures import _read, mss
    assert _read(daily.READERS + (mss,), q, "fr" if re.search(r"[éèêàç]|\b(?:pour|dans|de)\b", q) else "en") is None
