"""A range without some others (vint/solve/ranges.py): what remains, and what is not that question."""
import ipaddress
import random

import pytest

from vint.host import tunnel
from vint.solve import ranges, solve

LAN = ("0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.168.0.0/24, 192.168.2.0/23, 192.168.4.0/22, 192.168.8.0/21, 192.168.16.0/20, 192.168.32.0/19, 192.168.64.0/18, "
       "192.168.128.0/17, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4, 224.0.0.0/3")


@pytest.mark.parametrize("q", ["AllowedIPs for everything except 192.168.1.0/24", "0.0.0.0/0 minus 192.168.1.0/24", "WireGuard: route all traffic but 192.168.1.0/24", "exclude 192.168.1.0/24 from 0.0.0.0/0",
                               "Exclude 192.168.1.0/24 from my WireGuard tunnel", "AllowedIPs excluding 192.168.1.0/24", "AllowedIPs pour tout sauf 192.168.1.0/24", "retire 192.168.1.0/24 de 0.0.0.0/0",
                               "What do I put in AllowedIPs to send everything except 192.168.1.77/24 through the VPN?"])
def test_the_whole_internet_without_the_local_network(q):
    assert solve(q, lang="en").value == LAN


@pytest.mark.parametrize("q,want", [
    ("exclude 10.1.0.0/16 from 10.0.0.0/8", "10.0.0.0/16, 10.2.0.0/15, 10.4.0.0/14, 10.8.0.0/13, 10.16.0.0/12, 10.32.0.0/11, 10.64.0.0/10, 10.128.0.0/9"),
    ("192.168.0.0/24 without 192.168.0.0/25", "192.168.0.128/25"),
    ("10.0.0.0/30 sans 10.0.0.1 et 10.0.0.2", "10.0.0.0/32, 10.0.0.3/32"),
    ("fd00::/126 except fd00::1", "fd00::/128, fd00::2/127"),
    ("10.0.0.0/24 except 10.0.0.0/8", ""),
])
def test_smaller_ranges(q, want):
    assert solve(q, lang="en").value == want


def test_private_ranges_by_their_name_and_ipv6():
    r = solve("AllowedIPs for all traffic except the private ranges", lang="en")
    left = [ipaddress.ip_network(x) for x in r.value.split(", ")]
    assert not any(n.overlaps(ipaddress.ip_network(p)) for n in left for p in ranges.RFC1918)
    assert sum(n.num_addresses for n in left) == 2 ** 32 - 2 ** 24 - 2 ** 20 - 2 ** 16
    both = solve("WireGuard AllowedIPs, everything except 192.168.1.0/24 and fd00::/8", lang="en").value
    assert "0.0.0.0/1" in both and "8000::/2" in both and "add `::/0`" not in solve("AllowedIPs for everything except fd00::/8", lang="en").text


def test_what_a_list_of_blocks_changes_is_said():
    text = solve("AllowedIPs for everything except 192.168.1.0/24", lang="en").text
    assert "`Endpoint`" in text and "keep `0.0.0.0/0`" in text and "::/0" in text
    assert "`Endpoint`" not in solve("AllowedIPs for everything except 192.168.1.0/24 and my server 203.0.113.5", lang="en").text  # done already
    assert "was not in it" in solve("10.0.0.0/8 except 10.1.0.0/16 and 192.168.1.0/24", lang="en").text


def test_a_local_network_without_its_range_is_asked_for():
    for q in ("What do I put in AllowedIPs to send everything except my local network?", "WireGuard : tout faire passer dans le tunnel sauf mon réseau local", "wireguard exclude lan"):
        r = solve(q, lang="en")
        assert r.missing and r.value is None and "0.0.0.0/0" in r.text
        assert tunnel.lines(q.lower(), False) is None  # never "everything goes through"


@pytest.mark.parametrize("q", ["Block everything except 192.168.1.0/24 with ufw", "allow 22 from 0.0.0.0/0 except 10.0.0.0/8", "How many hosts in 10.0.0.0/24 without the gateway 10.0.0.1?", "nmap 10.0.0.0/24 except 10.0.0.5",
                               "autorise tout sauf 10.0.0.5", "I can't reach 192.168.1.0/24 without my VPN", "everything works except 192.168.1.20", "10.0.0.0/24 works but 10.0.1.0/24 does not", "My VPN works but not 192.168.1.20",
                               "WireGuard is up but I can't ping 10.0.0.1", "What should AllowedIPs be so that only 192.168.1.0/24 goes through the tunnel?"])
def test_what_is_another_question(q):
    assert ranges.read(q) is None


def test_every_address_is_on_its_side():
    rng = random.Random(7)
    for _ in range(300):
        base = ipaddress.ip_network((rng.getrandbits(32), rng.randint(0, 24)), strict=False)
        out = [ipaddress.ip_network((int(base[0]) + rng.randrange(base.num_addresses), rng.randint(base.prefixlen, 32)), strict=False) for _ in range(rng.randint(1, 6))]
        left = ranges.without([base], out)
        assert left == ranges.by_bounds([base], out)
        for a in [o[0] for o in out] + [o[-1] for o in out] + [base[rng.randrange(base.num_addresses)] for _ in range(20)]:
            assert any(a in n for n in left) == (not any(a in o for o in out))
        assert sum(n.num_addresses for n in left) == base.num_addresses - sum(n.num_addresses for n in ipaddress.collapse_addresses(out))
