"""Exercises on blocks of addresses (vint/solve/blocks.py): the value itself, checked against ipaddress where it can be."""
import ipaddress
import random

import pytest

from vint import solve


def text(q, lang="en"):
    r = solve.solve(q, lang=lang)
    return None if r is None else "\n".join(s.text for s in r.statements)


@pytest.mark.parametrize("q,lang,has", [
    ("I have 192.168.88.64/26 and want two equal subnets. What is the broadcast of the second one?", "en", "**192.168.88.127**"),
    ("192.168.100.0/24 découpé en /26, le troisième bloc c'est lequel ? je compte le .0 comme premier bloc", "fr", "**192.168.100.128/26**"),
    ("quel est le dernier /27 de 192.168.5.0/24 ?", "fr", "**192.168.5.224/27**"),
    ("what is the 20th /28 of 10.0.0.0/24?", "en", "**There is none**"),
    ("if my ipv6 prefix is 2001:db8:abcd:1200::/56 what is the very last /64 in it", "en", "**2001:db8:abcd:12ff::/64**"),
    ("il me faut 6 sous réseaux de taille identique dans un /24, je passe en combien ?", "fr", "**/27, masque 255.255.255.224**"),
    ("à partir de 172.16.0.0/16 je dois créer 500 sous réseaux identiques, quel masque ?", "fr", "**/25, masque 255.255.255.128**"),
    ("mon prof demande le préfixe commun le plus long entre 192.168.4.12 et 192.168.5.200, je trouve /24 c'est bon ?", "fr", "**Non, /23**"),
    ("how far apart are 192.168.0.254 and 192.168.1.1 numerically, is it 1 or 3", "en", "**3**"),
    ("réseau 192.168.32.0/22, je réserve les 10 premières ip utilisables, combien il m'en reste ?", "fr", "**1012 adresses.**"),
    ("MTU 1500, how big can the ping data be without fragmenting?", "en", "**1472 bytes**"),
    ("max ping size with mtu 9000 in ipv6?", "en", "**8952 bytes**"),
    ("does 10.0.0.0/8 cover 10.200.3.4?", "en", "**Yes: 10.0.0.0/8"),
    ("j'ai mis 192.168.2.0/24, je cherche 192.168.20.4, ça prend tout ce qui commence par 192.168.2 ?", "fr", "**Non : 192.168.2.0/24"),
    ("ma box est en 192.168.1.1/24 et mon pc en 192.168.1.255 masque 255.255.255.0 ça marche pas", "fr", "**192.168.1.255 ne peut pas être"),
    ("can I use 192.168.1.0 for my nas with a /24?", "en", "**192.168.1.0 cannot be"),
    ("découper 172.16.8.0/24 en 4 réseaux identiques, quel masque ?", "fr", "Les voici : 172.16.8.0/26, 172.16.8.64/26, 172.16.8.128/26, 172.16.8.192/26."),
    ("fit LANs of 100, 50 and 20 hosts into 192.168.40.0/24, biggest first. what are the network addresses and masks?", "en", "**192.168.40.192/27**"),
    ("summarize 192.168.12.0/24 through 192.168.15.0/24 as one cidr", "en", "**Yes: 192.168.12.0/22**"),
    ("how long to copy 85 GB to my nas over gigabit?", "en", "11 min 20 s"),
    ("un bail dhcp de 86400 secondes ça fait combien d'heures, et quand le client renouvelle si T1 est à 50 % ?", "fr", "**24 h, et une première demande de renouvellement au bout de 12 h**"),
])
def test_the_value(q, lang, has):
    assert has in (text(q, lang) or ""), text(q, lang)


def test_the_nth_block_is_the_one_ipaddress_counts():
    rng = random.Random(7)
    for _ in range(60):
        big = rng.randint(8, 26)
        p = rng.randint(big + 1, min(big + 6, 30))
        base = ipaddress.ip_network((rng.getrandbits(32), big), strict=False)
        nets = list(base.subnets(new_prefix=p))
        i = rng.randint(1, len(nets))
        assert f"**{nets[i - 1]}**" in text(f"which one is the {i}th /{p} of {base}?"), (i, p, base)


def test_the_longest_prefix_holds_both_and_no_longer_one_does():
    rng = random.Random(8)
    for _ in range(60):
        a, b = ipaddress.ip_address(rng.randint(1 << 24, (224 << 24) - 1)), None
        b = ipaddress.ip_address(int(a) ^ (1 << rng.randint(0, 20)))
        p = 32 - (int(a) ^ int(b)).bit_length()
        assert f"**/{p}**" in text(f"what is the longest common prefix of {a} and {b}?")


@pytest.mark.parametrize("q", ["my second router gets 192.168.1.1, is 192.168.1.0/24 ok?", "what is the last hop to 192.168.1.1?", "ping 192.168.1.255 does not work, why?",
                               "my MTU is 1500 and ping fails in the tunnel, what size?", "the first server is 10.0.0.1/24 and the second 10.0.0.2/24, can they talk?"])
def test_what_is_no_exercise_on_blocks(q):
    from vint.solve import blocks
    from vint.solve.base import Q
    assert all(r(Q(q, "en")) is None for r in blocks.READERS)


@pytest.mark.parametrize("q,lang,has", [
    ("need one cidr that matches 192.168.10.32 through 192.168.10.63 inclusive", "en", "**192.168.10.32/27**"),
    ("which CIDR blocks cover 10.0.0.5 to 10.0.0.20 exactly?", "en", "10.0.0.5/32, 10.0.0.6/31, 10.0.0.8/29, 10.0.0.16/30, 10.0.0.20/32."),
    ("other end of a /30 link if my side is 10.0.0.9/30?", "en", "**10.0.0.10/30**"),
    ("mon côté est 10.0.0.8/30, c'est quoi l'autre bout ?", "fr", "**10.0.0.8 ne peut pas être ton côté**"),
    ("10.12.0.4/31 on a point to point link, what are the two usable IPs?", "en", "**10.12.0.4 and 10.12.0.5**"),
    ("192.168.7.46/29 combien d'autres appareils je peux mettre si .46 est déjà pris par le routeur ?", "fr", "**5**"),
    ("j'ai 192.168.11.34 avec masque 255.255.254.0, le réseau commence où ? et ça finit où", "fr", "**De 192.168.10.0 à 192.168.11.255**"),
    ("30 postes + la passerelle, je peux prendre un /27 ?", "fr", "**Non** : 30 + 1 = 31"),
    ("29 PCs plus the router, is a /27 enough?", "en", "**Yes, only just**: 29 + 1 = 30"),
    ("divide 10.8.0.0/24 into /27s, what's the sixth subnet counting the first one as number 1", "en", "**10.8.0.160/27**"),
    ("plage dhcp 192.168.2.50 à 192.168.2.150 en retirant .70 à .79 inclus, combien d'adresses ?", "fr", "**91 adresses** : 101 − 10."),
    ("use 192.168.20.0/24 for labs of 100, 50 and 20 hosts with as little waste as possible, what are the ranges?", "en", "**192.168.20.192/27**"),
    ("exo VLSM 192.168.100.0/24, réseau A 60 hôtes B 25 C 12 passerelles comprises, comment les placer ?", "fr", "60 hôtes : **192.168.100.0/26**"),
    ("MTU 1500 ipv4 tcp no options, how much application data fits in one packet?", "en", "**1460 bytes**"),
    ("ping sans fragmenter, 1472 octets de données passent mais 1473 non, MTU déduite ?", "fr", "**1500 octets**"),
    ("2001:db8:abcd:1200::/60 je dois en faire des /64 quel est le dernier préfixe possible", "fr", "**2001:db8:abcd:120f::/64**")])
def test_the_value_said_another_way(q, lang, has):
    assert has in (text(q, lang) or ""), text(q, lang)


def test_the_blocks_of_a_range_are_its_addresses_and_nothing_else():
    rng = random.Random(9)
    for _ in range(80):
        a = rng.randint(10 << 24, (11 << 24) - 5000)
        b = a + rng.randint(1, 4000)
        t = text(f"which cidr blocks cover {ipaddress.ip_address(a)} to {ipaddress.ip_address(b)}?")
        if t is None:
            continue  # more blocks than are worth reading
        line = t.split("\n")[0 if "One block cannot" not in t else 1]
        import re
        nets = [ipaddress.ip_network(x) for x in re.findall(r"\d+(?:\.\d+){3}/\d+", line)]
        assert sorted(int(x) for n in nets for x in (n[0], n[-1]))[0] == a and max(int(n[-1]) for n in nets) == b and sum(n.num_addresses for n in nets) == b - a + 1


def test_a_range_to_allow_is_no_exercise():
    from vint.solve import figures
    from vint.solve.base import Q
    for q in ("allow 192.168.1.10 to 192.168.1.20 in the firewall, as cidr?", "which free addresses are left from 10.0.0.5 to 10.0.0.9, in cidr?"):
        assert figures.block_of_range(Q(q, "en")) is None


@pytest.mark.parametrize("q, lang, has, never", [
    ("VLSM 10.0.0.0/24 for 126, 62 and 30 hosts plus 1 gateway per subnet?", "en", "**448 addresses**", None),
    ("VLSM 10.0.0.0/24 pour 126, 62 et 30 hôtes plus 1 passerelle par sous-réseau ?", "fr", "**448 adresses**", None),
    ("VLSM 10.0.0.0/24 for 100 hosts, 60 and 30 hosts?", "en", "100 hosts: **10.0.0.0/25**", None),
    ("VLSM 10.0.0.0/23 for 2 x 100 hosts and 60 hosts?", "en", "100 hosts: **10.0.0.128/25**", None),
    ("VLSM 10.0.0.0/23 for 60 and 30 hosts plus 2 routers per subnet?", "en", None, "**10.0.0.0/26**"),
    ("Can I use 10.0.1.255 if my router is 10.0.0.1/24?", "en", "not in the network of 10.0.0.1", "10.0.1.254"),
    ("Puis-je utiliser 10.0.1.255 si mon routeur est 10.0.0.1/24 ?", "fr", "n'est pas dans le réseau de 10.0.0.1", "10.0.1.254"),
    ("Which CIDR blocks match 10.1.1.0 to .63 and .128 to .191?", "en", None, "**10.1.1.0/26**"),
    ("Does 10.0.0.0/24 cover 10.0.0.255 as a usable host?", "en", "**Not for a machine", None),
    ("Est-ce que 10.0.0.0/24 couvre 10.0.0.255 ?", "fr", "adresse de diffusion", None),
    ("I reserve 50% of usable addresses in 10.0.0.0/24, how many are left?", "en", "**127 addresses.**", None),
    ("My router is 10.0.0.1/28 and 3 more addresses are reserved, how many other devices can I have?", "en", None, "**13**"),
    ("Does 29 PCs + a gateway and a printer fit in a /27?", "en", "29 + 2 = 31", None),
    ("If I change 10.0.0.1/30 to /31, what is the other end?", "en", "**10.0.0.0/31**", None),
    ("If I change 10.0.0.1/24 to /26, where does it start and end?", "en", "**From 10.0.0.0 to 10.0.0.63**", None),
    ("What is the last subnet when splitting 10.0.0.0/24 into three equal subnets?", "en", "**10.0.0.128/26**", None),
    ("What is the last /64 of 2001:db8::/48 excluding the final four subnets?", "en", None, "ffff::/64"),
    ("Which mask for two equal networks in a /30 for point-to-point links?", "en", "**/31, mask 255.255.255.254**", None),
    ("Which mask for two equal networks in 10.0.0.0/30?", "en", "**Not possible**", None),
    ("ping -6 -M do -s 1452 works, 1453 fails, what is my MTU?", "en", "**1500 bytes**", None),
    ("ping 1300 bytes works, 1472 fails, what is my MTU?", "en", "between 1288 and 1459", None),
    ("At MTU 1500 with 12 bytes of TCP options, how much TCP payload?", "en", "**1448 bytes of data**", None),
    ("MTU 1500 with 12 bytes of IPv4 options, how big can the ping data be?", "en", None, "**1472"),
    ("MTU 1500, ipv4 no options, how big can the ping data be without fragmenting?", "en", "**1472 bytes**", None),
    ("How many minutes to copy 10 GB and 20 GB at 100 Mb/s with 1 GB = 10^9 bytes?", "en", None, "13 min"),
    ("45 Go à télécharger à 100 Mbit/s ça fait combien de minutes ? 1 Go = 10 puissance 9 octets", "fr", "1 h", None)])
def test_nothing_of_the_question_is_left_out(q, lang, has, never):
    """A number, a percent sign or a second network that was passed over gave a wrong answer: it counts now, or there is none. Found by a review by Codex."""
    t = text(q, lang)
    assert (has is None or has in (t or "")) and not (never and t and never in t), t
