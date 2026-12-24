"""The settings diagnosis (vint/diag): how sure each cause is, several faults at once, the system's commands.

A fact computed on the bits is always true; whether it is the cause depends on the cases where the setting
still works. These tests check that rule, not any one wording: no weights, no network, no real probe.
"""
import pytest

from vint.solve import solve


def diag(question):
    r = solve(question)
    assert r is not None and r.reader == "configuration", (r and r.text)
    return r


def origin(r, words):
    return next(s.origin for s in r.statements if words in s.text)


# ------------------------------------------------------------------ certainty: a fact is not yet a cause
def test_a_gateway_outside_the_network_is_probable_until_the_routes_are_known():
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?")
    assert r.data["levels"] == {"gateway_outside": "probable"}
    assert origin(r, "Démontré par le calcul") == "CALCULATED"
    assert origin(r, "Pourquoi pas certaine") == "ASSUMPTION" and origin(r, "Pour trancher") == "UNKNOWN"


@pytest.mark.parametrize("shown", [
    "\n$ ip route\n10.4.7.0/24 dev eth0 proto kernel scope link src 10.4.7.20\n",
    "\n$ ping -c 2 10.4.8.1\nping: connect: Network is unreachable\n",
    " Il n'y a aucune route vers la passerelle.",
])
def test_the_gateway_is_certain_once_no_route_reaches_it(shown):
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?" + shown)
    assert r.data["levels"] == {"gateway_outside": "certain"} and "Pourquoi pas certaine" not in r.text


@pytest.mark.parametrize("shown", [
    "\n$ ip route\ndefault via 10.4.8.1 dev eth0 onlink\n10.4.7.0/24 dev eth0 proto kernel scope link src 10.4.7.20\n",
    " La passerelle répond au ping.",
    "\nIPv4 Route Table\nActive Routes:\n          0.0.0.0          0.0.0.0         10.4.8.1      10.4.7.20     25\n         10.4.8.1  255.255.255.255         On-link       10.4.7.20     25\n",
])
def test_a_gateway_reached_by_a_route_is_not_the_cause(shown):
    r = diag("IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?" + shown)
    assert r.data["levels"] == {"gateway_outside": "excluded"} and r.data["cause"] is None
    assert r.value == "consistent" and "Écarté" in r.text and r.data["hypotheses"]


def test_an_automatic_address_is_certain_only_when_the_internet_is_wanted():
    assert diag("Mon PC a l'adresse 169.254.12.7 et je n'ai pas Internet, pourquoi ?").data["levels"] == {"host_special": "certain"}
    r = diag("IP 169.254.12.7, masque 255.255.0.0, passerelle 169.254.0.1. Est-ce correct ?")
    assert r.data["levels"]["host_special"] == "probable" and "DHCP" in r.text


def test_a_shared_address_is_a_probable_conflict_only_when_sharing_is_named():
    assert diag("PC1 : 192.168.30.20/24, PC2 : 192.168.30.20/24. Ils se déconnectent sans arrêt, pourquoi ?").data["levels"] == {"conflict": "certain"}
    r = diag("Serveur1 : 10.0.0.10/24, serveur2 : 10.0.0.10/24, avec keepalived. Il y a des coupures, pourquoi ?")
    assert r.data["levels"] == {"conflict": "probable"} and "VRRP" in r.text


def test_a_wrong_dns_with_a_good_second_one_is_only_possible():
    r = diag("IP 10.0.0.8/24, passerelle 10.0.0.1, DNS 0.0.0.0 et 10.0.0.9. Pas d'Internet, pourquoi ?")
    assert r.data["levels"] == {"dns_invalid": "possible"}
    assert set(r.data["hypotheses"]) >= {"gateway_down", "upstream"}  # the other causes stay open


# ------------------------------------------------------------------ several faults: primary, secondary, consequences
def test_an_automatic_address_makes_the_gateway_a_consequence():
    r = diag("IP 169.254.3.4, masque 255.255.0.0, passerelle 192.168.1.1. Pas d'Internet.")
    assert r.data["cause"] == "host_special" and "Conséquence — La passerelle 192.168.1.1" in r.text


def test_two_independent_faults_are_both_said_upstream_first():
    r = diag("IP 10.0.0.5/24, passerelle 10.0.0.5, DNS 10.0.0.255. Rien ne marche.")
    assert r.data["cause"] == "gateway_is_host" and r.value == "gateway_is_host"
    assert "Cause certaine — La passerelle 10.0.0.5" in r.text and "Autre cause certaine — Le serveur DNS 10.0.0.255" in r.text


def test_a_dns_server_beyond_a_wrong_gateway_is_a_consequence():
    r = diag("IP 192.168.1.50/24, passerelle 192.168.2.1, DNS 8.8.8.8, 1.1.1.1. Pas d'Internet, pourquoi ?")
    assert r.text.count("**Conséquence**") == 1 and "8.8.8.8 et 1.1.1.1" in r.text


def test_a_gateway_outside_only_with_one_of_two_masks_depends_on_the_mask():
    r = diag("IP 10.0.1.5/24 avec le masque 255.255.0.0, passerelle 10.0.0.1. Pas d'Internet, pourquoi ?")
    assert r.data["cause"] == "mask_mismatch" and "Conséquence — La passerelle 10.0.0.1" in r.text and "/16" in r.text


# ------------------------------------------------------------------ the tests the user ran: never asked again
def test_a_test_already_run_is_not_asked_again():
    r = diag("Windows 11, IP 192.168.1.20/24, passerelle 192.168.1.1. Je n'arrive pas à pinguer la passerelle, pas d'Internet. Que faire ?")
    assert r.data["hypotheses"]["gateway_down"] == "probable"
    assert "ping 192.168.1.1" not in r.text and "arp -a" in r.text


def test_a_public_address_that_answers_rules_out_the_router():
    r = diag("IP 192.168.1.20/24, passerelle 192.168.1.1, DNS 192.168.1.1. ping 1.1.1.1 répond.\n"
             "nslookup example.com 192.168.1.1\n;; connection timed out; no servers could be reached\nPourquoi les sites ne s'affichent pas ?")
    h = r.data["hypotheses"]
    assert h["dns_server"] == "certain" and h["gateway_down"] == h["upstream"] == "excluded"
    assert "nslookup example.com 192.168.1.1`" not in r.text  # run already: its result is said instead


def test_the_router_answers_but_not_the_internet():
    r = diag("IP 192.168.1.20/24, passerelle 192.168.1.1. Le ping de la passerelle répond, mais ping 8.8.8.8 ne répond pas. Pas d'Internet, pourquoi ?")
    assert r.data["hypotheses"]["upstream"] == "probable" and r.data["hypotheses"]["gateway_down"] == "excluded"


def test_a_pasted_ping_output_is_not_read_as_the_settings():
    r = diag("IP 10.0.0.5/24, passerelle 10.0.0.1\nPinging 10.0.0.1 with 32 bytes of data:\nReply from 10.0.0.5: Destination host unreachable.\n"
             "Reply from 10.0.0.5: Destination host unreachable.\nPing statistics for 10.0.0.1:\nno internet, why?")
    assert r.value == "consistent" and r.data["hypotheses"]["gateway_down"] == "probable" and r.data["system"] == "windows"


# ------------------------------------------------------------------ systems: said or shown, never guessed
def test_no_system_is_guessed_from_the_words_ip_address():
    r = diag("PC config:\n- IP address: 10.4.7.20\n- Subnet mask: 255.255.255.0\n- Default gateway: 10.4.8.1\nI can reach my LAN but not the Internet. What is wrong?")
    assert r.data["system"] is None
    assert "`route print` (Windows), `ip route` (Linux), `netstat -rn` (macOS)" in r.text


@pytest.mark.parametrize("said,shown,not_shown", [
    ("Sous Windows, ", "`route print`", "`ip route`"),
    ("Sur mon Mac, ", "`netstat -rn`", "`route print`"),
    ("Sous Ubuntu, ", "`ip route`", "`route print`"),
])
def test_the_commands_are_those_of_the_system_said(said, shown, not_shown):
    r = diag(said + "IP 10.4.7.20/24, passerelle 10.4.8.1. Pas d'Internet, pourquoi ?")
    assert shown in r.text and not_shown not in r.text


def test_a_linux_check_stops_after_four_pings():
    r = diag("Sous Debian : IP 192.168.20.50/24, passerelle 192.168.20.1, DNS 1.1.1.1. Pas d'Internet, pourquoi ?")
    assert "`ping -c 4 192.168.20.1`" in r.text


def test_a_router_s_interface_is_its_own_address():
    r = diag("Routeur Cisco : interface 10.0.0.2/30, passerelle 10.0.1.1. Ça ne marche pas, pourquoi ?")
    assert r.data["system"] == "cisco" and r.value == "gateway_outside" and "`show ip route`" in r.text
