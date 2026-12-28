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
