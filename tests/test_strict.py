"""The second reader of firewall requests: a word it does not know, a turn that is not written down with its meaning, or
rules that are not those of the first reader, and the request is asked again."""
import pytest

from vint import host
from vint.host import ask, strict, subject

# written by a third reviewer, who tried 722 requests: each of these got commands that did something else
MISREAD = [
    "ufw no one should access mysql except 10.42.0.7",
    "ufw allow ssh for everyone exceppt 10.42.0.7",
    "ufw n autorise plus redis",
    "ufw allow ssh if mysql is blocked",
    "ufw only the admin can connect to ssh",
    "ufw only let my home server access redis",
    "ufw ouvre https uniquement pour la machine locale",
    "ufw open https on a docker host",
    "ufw allow https but keep mysql as it is",
    "ufw open udp port 8443 for 10.42.0.7 and tcp 8080 for 10.42.0.8",
    "ufw open ssh on 2222/tcp and https",
    "ufw allow ssh on my server 10.42.0.8 from 10.42.0.7",
    "ufw block connections to 10.42.0.7",
    "enable ufw with ssh and port 8443/tcp",
    "ufw deny all incoming ssh traffic except from 10.42.0.7",
    "ufw limit ssh to 1 connection from 10.42.0.7",
    "ufw open these 2 ports 22 and 443",
    "ufw block udp from 10.42.0.0/24",
    "ufw block ssh from 10.42.0.7 up to 10.42.0.9",
    "ufw laisse ssh ouvert et mysql fermé",
    "ufw autorise https, ne touche pas à ssh",
    "ufw open https for all and ssh for 10.42.0.7 only",
    "ufw block mysql from the public internet",
    "ufw open 6001 for udp, tcp for 6002",
    "ufw allow dns and udp 123",
    "ufw allow tcp ports 8080 and 8443 and udp port 8443",
    "ufw for 10.42.0.7 deny ssh and allow https"]


@pytest.mark.parametrize("q", MISREAD)
def test_what_was_misread_is_asked_again(q):
    r = host.answer(q, lang="en")
    assert r is not None and r.status == "clarify"


@pytest.mark.parametrize("word", ["if mysql is up", "on weekends", "when I am home", "to 1 connection", "as before", "for the admin", "hopefully", "twice", "tomorrow", "unless told otherwise"])
@pytest.mark.parametrize("request_", ["ufw allow ssh", "ufw allow ssh only from 192.0.2.9", "ufw block everything except ssh"])
def test_a_word_nobody_knows_never_passes(request_, word):
    """Whatever is added to a request that is understood, in words no list holds, stops it."""
    assert strict.meanings(request_)[0]
    assert not strict.meanings(f"{request_} {word}")[0]
    r = host.answer(f"{request_} {word}", lang="en")
    assert r is None or r.status == "clarify"


def rules(q):
    found, _ = strict.meanings(q)
    assert len(found) == 1, q
    return next(iter(found))


def test_each_place_and_each_protocol_goes_to_its_own_port():
    assert rules("ufw open https for all and ssh for 192.0.2.9 only")[0] == {(True, 443, "tcp", ""), (True, 22, "tcp", "192.0.2.9"), (False, 22, "tcp", "")}
    assert rules("open udp port 8443 for 192.0.2.7 and tcp 8080 for 192.0.2.8")[0] == {(True, 8443, "udp", "192.0.2.7"), (True, 8080, "tcp", "192.0.2.8")}
    assert rules("allow tcp ports 8080 and 8443 and udp port 8443")[0] == {(True, 8080, "tcp", ""), (True, 8443, "tcp", ""), (True, 8443, "udp", "")}
    assert rules("allow dns and udp 123")[0] == {(True, 53, "tcp", ""), (True, 53, "udp", ""), (True, 123, "udp", "")}
    assert rules("block everything except ssh and 51820/udp") == ({(True, 22, "tcp", ""), (True, 51820, "udp", "")}, True, frozenset())


def test_a_disagreement_is_enough_to_ask():
    q = "ufw allow ssh only from 192.0.2.9"
    p = ask.read(q, subject.read(q), "en")
    assert strict.doubt(q, p) == ""
    p.rules[0].allow = False
    assert strict.doubt(q, p)
