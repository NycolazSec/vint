"""Small sums with every value in the question (vint/solve/figures.py): the figure itself is checked, in both languages."""
import pytest

from vint import faq
from vint.solve import figures, solve


def said(q, lang="en"):
    r = solve(q, [], lang)
    assert r is not None, q
    return r.text


@pytest.mark.parametrize("q, lang, words", [
    ("My router gives out 192.168.0.100-192.168.0.200, is it ok to use 192.168.0.150 as a static ip for my printer?", "en", ["Better not", "inside the range"]),
    ("router hands out .100 to .200, can I give my nas 192.168.1.150?", "en", ["Better not", "192.168.1.100 to 192.168.1.200"]),
    ("Ma box distribue de 192.168.1.10 à 192.168.1.150 je peux mettre mon raspberry en 192.168.1.200 ?", "fr", ["Oui", "hors de la plage"]),
    ("dhcp range 10.0.0.50 to 10.0.0.99, how many addresses is that?", "en", ["50 addresses"]),
    ("plage dhcp 192.168.2.100 à 192.168.2.149 inclus, on a 46 baux actifs et 6 nouveaux stagiaires lundi ça passe ?", "fr", ["Non", "4 adresses libres"]),
])
def test_a_dhcp_range(q, lang, words):
    assert all(w in said(q, lang) for w in words), said(q, lang)


@pytest.mark.parametrize("q, lang, words", [
    ("can 192.168.10.0/24 and 192.168.11.0/24 be written as one cidr block", "en", ["Yes: 192.168.10.0/23"]),
    ("can 192.168.11.0/24 and 192.168.12.0/24 be written as one cidr block", "en", ["No, not exactly", "192.168.8.0/21"]),
    ("i need 4 equal subnets out of 192.168.5.0/24 for a lab what are the ranges", "en", ["/26 each", "192.168.5.192/26"]),
    ("How many subnets can you get from a /24 if each one needs at least 25 usable ips?", "en", ["8 networks, /27 each"]),
    ("what are the usable ips in 172.16.0.8/30", "en", ["172.16.0.9, 172.16.0.10"]),
    ("can both ends of a router link really be 10.1.1.0 and 10.1.1.1 with a /31 or is my lecturer messing with us", "en", ["Yes", "10.1.1.0/31"]),
    ("Est-ce que 192.168.0.15 et 192.168.1.15 peuvent communiquer avec un masque 255.255.255.0 ?", "fr", ["Non", "192.168.1.0/24"]),
    ("Avec un masque /23 est-ce que 192.168.1.250 et 192.168.2.10 sont dans le même réseau ?", "fr", ["Non", "192.168.0.0/23", "192.168.2.0/23"]),
    ("Setting up reverse dns in bind for 2001:db8:abcd:1200::/56, what should the zone name be?", "en", ["2.1.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa"]),
    ("what is the reverse zone name for 192.168.4.0/22?", "en", ["4 zones", "7.168.192.in-addr.arpa"]),
])
def test_networks(q, lang, words):
    assert all(w in said(q, lang) for w in words), said(q, lang)


@pytest.mark.parametrize("q, lang, words", [
    ("ping -M do -s 1472 10.8.0.10 fails, 1392 works and 1393 fails. what's my path mtu? ipv4", "en", ["1420 bytes"]),
    ("small pings over the tunnel work but ping -4 -M do -s 1472 10.8.0.1 gives local error: message too long, mtu=1420", "en", ["1392 bytes at most", "1500 bytes"]),
    ("ping6 dit local error: message too long, mtu=1420, quelle taille je mets ?", "fr", ["1372 octets", "en-tête IPv6"]),
    ("pppoe mtu 1492 what tcp mss should i expect for ipv4 no options", "en", ["1452 bytes"]),
    ("exercice de réseau on doit envoyer 10 000 octets de données en UDP sur IPv4 avec une MTU de 1500 sans fragmentation. combien de datagrammes ?", "fr", ["7 datagrammes", "1168 octets"]),
    ("Une trame ethernet de 1518 octets avec le FCS ça devient combien si je lui ajoute un tag 802.1Q ? faut enlever 4 à la mtu ip ?", "fr", ["1522 octets", "ne change pas"]),
    ("wireshark homework: client SYN seq=4200, server SYN ACK seq=9000. what are seq and ack on the third packet assuming no data", "en", ["seq = 4201, ack = 9001"]),
    ("wifi analyzer shows -72 dBm signal and -94 dBm noise. is that 22 or -22 for snr and is it usable", "en", ["22 dB"]),
    ("Mon ONT affiche RX -24 dBm, avant j'avais -18. J'ai perdu combien en puissance optique en gros ?", "fr", ["6 dB", "25 %"]),
    ("Switch has a 65W poe budget. 3 cameras say max 12W each and two APs say 16W each. will that fit?", "en", ["No", "68 W", "3 W short"]),
    ("physiquement possible d'avoir 5 ms de ping sur un serveur à 3000 km de chez moi en fibre ?", "fr", ["Non", "30 ms"]),
])
def test_links_and_packets(q, lang, words):
    assert all(w in said(q, lang) for w in words), said(q, lang)


@pytest.mark.parametrize("q, lang, words", [
    ("How long to copy a 45 GB backup over my 100 megabit link assuming nothing else is using it?", "en", ["1 h at best", "1 h 4 min"]),
    ("j'ai la fibre 2 Gb/s et steam affiche 180 Mo/s ça fait combien en débit réel ?", "fr", ["1,44 Gb/s", "72 %"]),
    ("my internet is 500 Mbps why does my laptop only download at 30 MB/s on wifi", "en", ["240 Mb/s", "48%"]),
])
def test_rates(q, lang, words):
    assert all(w in said(q, lang) for w in words), said(q, lang)


def test_the_prefix_is_explained_as_a_card_not_solved_as_an_exercise():
    assert solve("c'est quoi un /24 ?", [], "fr") is None  # nothing to compute: left to who explains
    r = faq.answer("c'est quoi le /16 après une adresse ?", "fr")
    assert "16 sur 32" in r.text and "255.255.0.0" in r.text


@pytest.mark.parametrize("q", [
    "My router gives out addresses, can I pick one by hand?",  # no range given
    "The switch has a 65W PoE budget, will my cameras fit?",  # no power given
    "How long to copy my backup over the network?",
    "ping fails with a large packet, what is my MTU?",
    "is 192.168.1.10 in the same network as my NAS?",
])
def test_a_missing_value_is_never_made_up(q):
    assert figures.answer(q, "en", first=True) is None and figures.answer(q, "en") is None
