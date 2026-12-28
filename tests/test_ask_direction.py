"""A firewall sentence is never turned round: 341 requests written by a second reader on 2026-12-28, of which 81 got commands
that did something else. One request of each cause, with what its rules must do, or that it must be asked again."""
import re

import pytest

from vint import host


def commands(q):
    """The commands given, or None when the question is asked again."""
    fr = bool(re.search(r"[éèêàç]|\b(?:avec|sauf|depuis|ferme|ouvre|bloque|personne|pour|et|sur)\b", q))
    r = host.answer(q, lang="fr" if fr else "en")
    if r is None or r.status in ("clarify", "guided"):
        return None
    return re.search(r"```\w*\n(.*?)```", r.text, re.S)[1]


ASKED = """ufw allow only addresses other than 10.0.0.5 to access ssh
ufw no longer allow mysql, only ssh
ufw n'autorise pas ssh, seulement https
from 10.0.0.5 only: open mysql with ufw
ufw unless the connection is from 10.0.0.5, allow ssh
seulement depuis 10.0.0.5, ouvre ssh avec ufw
ufw sauf pour 10.0.0.5, bloque ssh
ufw block ssh from outside 10.0.0.0/24
iptables deny redis from outside the LAN
ufw bloque ssh depuis l'extérieur
ufw allow 10.0.0.5 access to ssh and https for 10.0.0.6
ufw for 10.0.0.5 open ssh and for 10.0.0.6 open https
ufw ouvre ssh seulemment depuis 10.0.0.5
ufw bloque les ports 1 à 20 en tcp
ufw allow ssh only from my IP and 10.0.0.5""".splitlines()


@pytest.mark.parametrize("q", ASKED)
def test_asked_again(q):
    assert commands(q) is None


ONLY_FIVE = ["allow from 10.0.0.5 to any port 22", "delete allow 22/tcp"]
DONE = [
    ("ufw n'autorise ssh pour personne sauf 10.0.0.5", ONLY_FIVE, ["deny"]),
    ("dont allow ssh with ufw", ["deny 22/tcp"], ["allow"]),
    ("ufw n'autorise personne à accéder à ssh", ["deny 22/tcp"], ["allow"]),
    ("ufw n'ouvre ni ssh ni http", ["deny 22/tcp", "deny 80/tcp"], ["allow"]),
    ("ufw never open ssh or https", ["deny 22/tcp", "deny 443/tcp"], ["allow"]),
    ("ufw stop allowing 3306", ["deny 3306/tcp"], ["allow"]),
    ("firewalld open ssh and udp port 51820", ["add-port=22/tcp", "add-port=51820/udp"], ["22/udp", "51820/tcp"]),
    ("ufw deny ssh plus port 8080", ["deny 22/tcp", "deny 8080/tcp"], ["allow"]),
    ("ufw open 53/udp and tcp 443", ["allow 53/udp", "allow 443/tcp"], ["53/tcp", "443/udp"]),
    ("ufw ouvre ssh et le port udp 8888", ["allow 22/tcp", "allow 8888/udp"], ["8888/tcp"]),
    ("ufw allow ssh from 10.0.0.5 and close it for everyone else", ONLY_FIVE, ["default deny"]),
    ("ufw ouvre ssh pour 10.0.0.5 et ferme pour les autres", ONLY_FIVE, ["default deny"]),
    ("ufw block all access to ssh except from 10.0.0.5", ONLY_FIVE, ["default deny"]),
    ("ufw allow nothing except ssh", ["default deny incoming", "allow 22/tcp"], []),
    ("ufw open https and don't allow ssh", ["allow 443/tcp", "deny 22/tcp"], ["deny 443"]),
    ("ufw autoriser redis uniquement sur cette machine", None, ["allow 6379"]),
    ("ouvre 443 depuis l'extérieur avec ufw", ["allow 443/tcp"], ["deny"]),
    ("ufw allow ssh from 10.0.0.5 and 10.0.0.6, block everyone else", ["allow from 10.0.0.5 to any port 22", "allow from 10.0.0.6 to any port 22", "delete allow 22/tcp"], ["default deny"])]


@pytest.mark.parametrize("q, must, never", DONE)
def test_done_as_asked(q, must, never):
    said = commands(q)
    if must is None:
        assert said is None or not any(x in said for x in never), said
        return
    assert said and all(x in said for x in must) and not any(re.search(rf"(?<!delete ){re.escape(x)}", said) for x in never), said


def test_from_outside_gives_the_two_choices():
    r = host.answer("ufw block ssh from outside", lang="en")
    assert r.status == "clarify" and "allow 22 only from 192.168.1.0/24" in r.text and "close 22" in r.text
