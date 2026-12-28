"""Sums of a few everyday numbers (vint/solve/sums.py): the figure is checked, and nothing is made up when a value is missing."""
import pytest

from vint.solve import solve, sums
from vint.solve.base import Q


def said(q, lang="en"):
    r = solve(q, [], lang)
    assert r is not None, q
    return r.text


@pytest.mark.parametrize("q, lang, words", [
    ("60 tick server how many milliseconds is the server getting per tick", "en", ["16.67 ms"]),
    ("un serveur à 20 ticks par seconde ça laisse combien de ms par tick ?", "fr", ["50 ms"]),
    ("16 players at 80 kbit/s each outbound from my server, how much upload do i need bare minimum", "en", ["1.28 Mb/s"]),
    ("on est 12 sur le serveur et il envoie 150 kbit/s par joueur en moyenne ça fait combien en upload", "fr", ["1,8 Mb/s"]),
    ("4 disques réseau envoient chacun 220 Mbit/s vers le même port gigabit du switch, il reste combien ?", "fr", ["880 Mb/s", "il reste 120 Mb/s"]),
    ("1000 packets a second each 1250 bytes including all the headers, what's that in megabits/sec", "en", ["10 Mb/s"]),
    ("copying to my nas at 112 MB/s, how close am i to maxing a 1 Gbit link in percent?", "en", ["89.6%"]),
    ("if i send 250 pings and 237 come back what percent loss is that", "en", ["5.2% loss"]),
    ("sur 24h de supervision j'ai eu 7 minutes et 12 secondes de coupure ça donne quel pourcentage de dispo", "fr", ["99,5 %"]),
    ("how many udp ports am i opening if the game docs say 27015-27030 inclusive", "en", ["16 ports"]),
    ("8 cameras constant 4 Mbps each recording 24/7, how much space per day in GB ignoring audio", "en", ["345.6 GB a day"]),
])
def test_rates_and_counts(q, lang, words):
    assert all(w in said(q, lang) for w in words), said(q, lang)


def test_hours():
    t = said("DNS TTL 3600, resolver cached the old record at 14:12 and i changed it at 14:20. when should that cache expire?")
    assert "15:12" in t and "15:20" not in t
    t = said("bail dhcp de 8h obtenu à 9h30 si le serveur ne précise pas T1 et T2 à quelle heure le client tente de renouveler puis de rebinder", "fr")
    assert "13:30" in t and "16:30" in t and "17:30" in t
    assert "the next day" in said("DNS TTL 7200, resolver cached the record at 23:30, when does it expire?")


@pytest.mark.parametrize("q, words", [
    ("physical mtu 1500 tunnel adds exactly 80 bytes total what do i set the inner mtu to so it fits", ["1420 bytes", "1380"]),
    ("routing table has 10.0.0.0/8 via 192.168.1.1 metric 10 and 10.20.0.0/16 via 192.168.1.2 metric 100. why does 10.20.3.4 go to .2", ["10.20.0.0/16, to 192.168.1.2"]),
    ("docker made a 172.18.0.0/16 network, how much of my 172.18.32.0/20 office network overlaps with that", ["4,096 addresses", "172.18.47.255"]),
    ("I put 10.0.0.3/30 on one end of a link and 10.0.0.2/30 on the other and the lab says bad mask for address", ["10.0.0.3 cannot go to a machine", "10.0.0.1 and 10.0.0.2"]),
    ("10.0.0.62/26 and 10.0.0.65/26 are on the same switch and can't ping each other", ["not in the same network"]),
    ("one exact summary route for 192.168.8.0/24 through 192.168.11.0/24 please", ["192.168.8.0/22"]),
    ("one summary route for 192.168.9.0/24 through 192.168.11.0/24 please", ["not exactly", "192.168.8.0/22"]),
    ("I have 192.168.40.100 to 192.168.40.199 in DHCP and 12 of those addresses are excluded. how many leases left", ["88 addresses"]),
    ("how many devices can you actually have on a /23 assuming one ip for the router", ["509 devices"]),
    ("Is 192.168.5.0 always an invalid address for a machine or does the mask matter", ["The mask decides", "192.168.4.0/23"]),
])
def test_networks(q, words):
    assert all(w in said(q) for w in words), said(q)


@pytest.mark.parametrize("q", [
    "how much upload do I need for my game server?", "16 players, how much upload do I need?", "what is a good tick rate?", "how many ports does a game need?",
    "how much disk space do 8 cameras need?", "when does a DNS record expire?", "10.0.0.2/24 and 10.0.0.3/24 can't ping each other, why?", "what percent loss is bad?",
    "60 players at 20 ticks, how much bandwidth for 80 kbit/s each and 3 maps?",
])
def test_a_missing_or_unread_value_gives_no_figure(q):
    for reader in sums.READERS:
        assert reader(Q(q, "en")) is None, reader.__name__


def test_but_is_not_a_range_left_out():
    """"sauf que" is "but": 192.168.1.42 and .57 were subtracted from each other."""
    r = solve("j'ai ouvert le 25565 sur la box vers 192.168.1.42 sauf que depuis le redémarrage le serveur est en 192.168.1.57", [], "fr")
    assert r is None or "Rien à retirer" not in r.text
