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
ufw allow ssh only from my IP and 10.0.0.5
ufw only allow me to access mysql
don't enable ufw
enable ufw with no ssh access
enable ufw with ssh except from 10.1.2.3
enable ufw with only 51820/udp
ufw allow mysql on 10.1.2.4 only from 10.1.2.3
ufw open 5355/tcp for 10.1.2.3 and 5355/udp for 10.1.2.4
ufw block 10.1.2.3-10.1.2.9
ufw ouvre juste https pour tout le monde et ne change rien d'autre
ufw open mysql for 10.1.2.3 and close that port for 10.1.2.4
ufw block mysql from 10.1.2.3, allow everyone else on that port
ufw no longer allow mysql from outside
ufw autorise ssh mais jamais https
ufw only allow 10.1.2.3 access to http and make https public
ufw open 8080/tcp but block udp on that port
ufw allow ports 8000..8010 tcp
ufw please just open https for everyone
autorise ssh depuis mon pc avec ufw""".splitlines()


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
    ("ufw let no one access redis", ["deny 6379/tcp"], ["allow"]),
    ("ufw ne laisse rien passer sur le port 6379", ["deny 6379/tcp"], ["allow"]),
    ("ufw block mysql and no longer block https", ["deny 3306/tcp", "allow 443/tcp"], ["allow 3306"]),
    ("ufw allow https and stop allowing mysql", ["allow 443/tcp", "deny 3306/tcp"], ["deny 443"]),
    ("ufw réserve ssh au LAN 10.1.2.0/24", ["allow from 10.1.2.0/24 to any port 22"], ["port 10 "]),
    ("ufw bonjour tu peux ouvrir https stp", ["allow 443/tcp"], ["5353"]),
    ("ufw bonjour ferme le port 3306 stp", ["deny 3306/tcp"], ["3306/udp"]),
    ("iptables allow ssh from 10.1.2.3 and no one else", ["-p tcp --dport 22 -j DROP", "-s 10.1.2.3 --dport 22 -j ACCEPT"], []),
    ("iptables n'autorise ssh qu'à 10.1.2.3", ["-p tcp --dport 22 -j DROP", "-s 10.1.2.3 --dport 22 -j ACCEPT"], []),
    ("ufw allow https and nothing else", ["default deny incoming", "allow 443/tcp"], []),
    ("ufw ferme mysql pour tous sauf 10.1.2.3", ["allow from 10.1.2.3 to any port 3306", "delete allow 3306/tcp"], ["default deny"]),
    ("ufw autorise seulement tcp sur le port 443, bloque udp sur le port 443", ["allow 443/tcp", "deny 443/udp"], ["default deny"]),
    ("ufw allow tcp 8080 and udp 8080", ["allow 8080/tcp", "allow 8080/udp"], []),
    ("ufw ouvre le port tcp 8080 et 9001 en udp", ["allow 8080/tcp", "allow 9001/udp"], ["9001/tcp", "8080/udp"]),
    ("enable ufw without locking me out of ssh", ["default deny incoming", "allow 22/tcp"], []),
    ("ufw rule for my server: open 80 and 443", ["allow 80/tcp", "allow 443/tcp"], ["deny"]),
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


@pytest.mark.parametrize("q", [
    "ufw : ni 10.0.0.5 ni 10.0.0.6 ne doivent accéder à ssh", "ufw: neither 10.0.0.5 nor 10.0.0.6 may reach ssh", "ufw : aucune machine sauf 10.0.0.5 ne doit accéder à ssh",
    "ufw: 10.0.0.5 may reach ssh, 10.0.0.6 may not", "ufw : 10.0.0.5 peut accéder à ssh, 10.0.0.6 ne doit pas",
    "ufw: 10.0.0.5 can only use ssh", "ufw : 10.0.0.5 ne doit accéder qu'à ssh", "ufw: allow 10.0.0.5 only to ssh", "ufw: allow only ssh from 10.0.0.5", "ufw: let my lan use only ssh",
    "let 10.0.0.5 use ssh but only ssh, ufw", "ufw: on port 22 allow 10.0.0.5 and deny 10.0.0.6", "ufw : ouvre 22 mais ferme-le pour 10.0.0.5",
    "ufw: allow web traffic, ssh only from 10.0.0.5", "ufw: open the ssh port to 10.0.0.5 but the web to all",
    "ufw: ssh is open to 10.0.0.5, I want it closed", "ufw : mysql est ouvert, ferme-le et ouvre redis"])
def test_asked_again_third_round(q):
    """Sentences written by hand after 3.3.0: each one got commands that did something else."""
    assert commands(q) is None
    assert host.answer(q, lang="en").status == "clarify"


@pytest.mark.parametrize("q, must, never", [
    ("ufw : nul ne peut accéder à mysql", ["deny 3306/tcp"], ["allow"]),
    ("ufw : rien ne doit accéder à mysql sauf 10.0.0.5", ["allow from 10.0.0.5 to any port 3306", "delete allow 3306/tcp"], ["default deny"]),
    ("ufw: only 10.0.0.5 can use ssh", ["allow from 10.0.0.5 to any port 22", "delete allow 22/tcp"], ["default deny"]),
    ("ufw : n'autorise que 10.0.0.5 sur ssh", ["allow from 10.0.0.5 to any port 22", "delete allow 22/tcp"], ["default deny"]),
    ("ufw: block 10.0.0.5", ["deny from 10.0.0.5"], ["allow"]),
    ("ufw: allow ssh on my web server", ["allow 22/tcp"], ["deny", "80", "443"]),
    ("ufw: allow web traffic on 80 and 443", ["allow 80/tcp", "allow 443/tcp"], ["deny"])])
def test_done_as_asked_third_round(q, must, never):
    said = commands(q)
    assert said and all(x in said for x in must) and not any(re.search(rf"(?<!delete ){re.escape(x)}", said) for x in never), said
