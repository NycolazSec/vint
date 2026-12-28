"""A line of ss or netstat pasted with a question (vint/host/sockets.py)."""
import pytest

from vint import host


def said(q, lang="en"):
    r = host.pasted(q, lang)
    assert r is not None, q
    return r.text


@pytest.mark.parametrize("q, lang, words, never", [
    ("LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=812,fd=6))\nwhy can't my laptop connect to it?", "en", ["127.0.0.1", "itself"], ["not usable"]),
    ("ss -lunp shows UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"avahi-daemon\",pid=622,fd=12))\nwhat is this for?", "en", ["avahi-daemon", "mDNS"], []),
])
def test_a_pasted_line_is_read(q, lang, words, never):
    t = said(q, lang)
    assert all(w in t for w in words) and not any(w in t for w in never), t


@pytest.mark.parametrize("q", ["what is ss?", "how do I list listening ports?", "is port 5432 open on 192.0.2.10?"])
def test_without_a_line_there_is_nothing_to_read(q):
    assert host.pasted(q, "en") is None


BLOCK = "[UFW BLOCK] IN=ens18 OUT= MAC=00:00 SRC={} DST=192.0.2.10 LEN=60 PROTO=TCP SPT=51432 DPT={} WINDOW=64240 RES=0x00 SYN URGP=0"


def test_a_blocked_packet_names_the_port_wanted_and_never_the_callers():
    t = said("kernel: " + BLOCK.format("192.168.10.22", 631) + "\nis 51432 the port the printer needs?")
    assert "port 631/tcp" in t and "sudo ufw allow from 192.168.10.22 to any port 631 proto tcp" in t
    assert "port 51432 proto" not in t and "private address" in t


def test_a_stranger_on_the_internet_is_left_blocked():
    t = said(BLOCK.format("203.0.113.9", 23) + "\nam I being hacked?")
    assert "nothing to do" in t and "private address" not in t


def test_a_packet_passing_through_takes_a_route_rule():
    t = said("[UFW BLOCK] IN=wg0 OUT=eth0 SRC=10.8.0.2 DST=192.168.1.20 LEN=60 PROTO=TCP SPT=50111 DPT=445 SYN\npourquoi mon VPN n'accède pas au NAS ?", "fr")
    assert "sudo ufw route allow from 10.8.0.2 to 192.168.1.20 port 445 proto tcp" in t


def test_an_announcement_to_the_network_is_nothing_serious():
    t = said("c'est quoi ces lignes dans mes logs ?\n[UFW BLOCK] IN=wlp3s0 OUT= SRC=192.168.1.1 DST=224.0.0.1 LEN=32 PROTO=2", "fr")
    assert "Rien de grave" in t and "ufw allow" not in t


@pytest.mark.parametrize("q", ["[UFW ALLOW] IN=eth0 OUT= SRC=198.51.100.7 DST=192.0.2.10 PROTO=TCP SPT=43210 DPT=22 what is this",
                               "\n".join([BLOCK.format("203.0.113.9", 23)] * 3) + "\nwho is it?", "what does UFW BLOCK mean?"])
def test_other_log_lines_are_left_to_others(q):
    assert host.pasted(q, "en") is None
