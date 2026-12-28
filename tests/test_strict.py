"""The second reader of firewall requests: a word it does not know, a turn that is not written down with its meaning, or
rules that are not those of the first reader, and the request is asked again."""
import re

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

# the fourth review: what both readers shared, the names of services and the words removed before reading, misled them both
MISREAD += [
    "ufw autorise l'accès au port 5432 de l'ip 10.0.4.10",
    "ufw bloque les connexions au port 3306 de l'adresse 10.2.0.8",
    "avec iptables bloque l'accès à vnc de 192.0.2.112",
    "allow ssh with Windows Firewall and open https on ubuntu with ufw",
    "ufw open http on my NAS and https on my VPS",
    "ouvre ssh avec ufw puis bloque telnet avec firewalld",
    "autorise ssh sous linux et bloque rdp sous windows",
    "ufw allow ssh for windows",
    "ufw allow ssh from 10.7.0.0/16 except 10.7.2.0/24, then allow ssh from 10.7.2.3",
    "iptables block http from 192.0.2.0/24 but allow http from 192.0.2.8",
    "ufw bloque http depuis 10.0.0.0/8 mais autorise http depuis 10.50.60.70",
    "iptables block dns on 5354 from 10.1.0.8",
    "ufw open remote desktop on port 3391",
    "ufw allow ssh from my home network and my office network",
    "ufw réserve ssh à mon réseau du bureau et à mon réseau de la maison",
    "ufw autorise redis pour que mes amis puissent se connecter depuis cette machine",
    "ufw allow ssh so my friends can connect from home",
    "ufw allow web traffic on ports 80 and 123",
    "ufw limit ssh from 10.0.9.1",
    "ufw ferme tout sauf http mais pas ssh",
    # the fifth: two versions of a system, two descriptions of a machine, a client that is not its remote control
    "ufw allow SSH on Debian 11 and open HTTPS on Debian 12",
    "Ouvre HTTP sous Windows 10 et HTTPS sous Windows 11",
    "ufw open HTTP on my server and HTTPS on this server",
    "ufw allow SSH on this host and block SMB on my PC",
    "Avec ufw ouvre SSH sous Debian et ferme SMTP sous Linux",
    "ufw deny access to bittorrent client",
    "ufw allow IKEv2 UDP from 10.5.2.2",
    "ufw open MikroTik WinBox and API for everyone",
    "ufw autorise Docker Swarm depuis 192.168.44.12",
    "ufw allow DHCPv6 UDP"]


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


def said(r):
    return "\n".join(x.text for x in r.statements)


def commands(q):
    r = host.answer(q, lang="en")
    assert r is not None and r.status != "clarify", q
    return said(r)


@pytest.mark.parametrize("name,port", [("pop3s", "995/tcp"), ("imaps", "993/tcp"), ("smtps", "465/tcp"), ("rexec", "512/tcp"), ("rlogin", "513/tcp"), ("rsh", "514/tcp"), ("https-alt", "8443/tcp"), ("whm", "2087/tcp"),
                                       ("dns over tls", "853/tcp"), ("cldap", "389/udp"), ("telnet", "23/tcp"), ("vnc", "5900/tcp"), ("snmp", "161/udp")])
def test_a_name_opens_its_own_port_and_no_other(name, port):
    """Several names share a card (imaps and pop3s are "mail over TLS"): the port is that of the name, not the card's first."""
    assert re.findall(r"ufw allow (\S+)", commands(f"ufw allow {name}")) == [port]


def test_names_of_one_card_said_together_all_count():
    assert re.findall(r"ufw allow (\S+)", commands("ufw allow imap and imaps and pop3s")) == ["143/tcp", "993/tcp", "995/tcp"]
    assert re.findall(r"ufw deny (\S+)", commands("ufw bloque rlogin et rsh")) == ["513/tcp", "514/tcp"]
    text = commands("ufw open pop3s from 10.7.0.9 and block imaps")
    assert "from 10.7.0.9 to any port 995 proto tcp" in text and "deny 993/tcp" in text and "port 993" not in text


def test_every_name_with_a_port_of_its_own_is_in_the_dictionary():
    assert set(subject.OF_ITS_OWN) <= {name for name, _, _ in subject._patterns()}


@pytest.mark.parametrize("q,ports", [("ufw open ipsec", ("500/udp", "4500/udp")), ("ufw open minio", ("9000/tcp", "9001/tcp")), ("close adguard home with ufw", ("53/udp", "3000/tcp")), ("ufw open dns on port 5354", ("5354/tcp", "5354/udp"))])
def test_a_name_that_stands_for_several_ports_is_asked_about_with_them(q, ports):
    r = host.answer(q, lang="en")
    assert r.status == "clarify" and all(p in said(r) for p in ports) and "ufw allow" not in said(r)


def test_moving_a_service_with_its_protocol_said_is_enough():
    assert re.findall(r"ufw allow (\S+)", commands("ufw open dns on port 5354 udp")) == ["5354/udp"]


@pytest.mark.parametrize("q", ["Can you open port 80 on my Ubuntu server?", "How do I let HTTPS through with ufw?", "ufw open port 53 for udp", "allow DNS traffic with nftables", "block inbound SMB in Windows Defender Firewall",
                               "ouvre les ports web 80 et 443 sur ubuntu", "ouvre le port 1194 en udp pour openvpn", "ferme le port 8081 merci d'avance", "est-ce que tu peux ouvrir https avec ufw stp",
                               "how to open 8080 permanently on rocky linux with firewalld", "ferme telnet avec ufw", "ufw block http from 192.0.2.8 but allow http from 192.0.2.0/24",
                               "Can you open both UDP and TCP port 53 with firewalld?", "I want to open port 30120 for both TCP and UDP on Windows", "Avec ufw ouvre les ports UDP 2456 et 2457 pour Valheim",
                               "How do I open UDP port 9987 for my TeamSpeak server on Ubuntu?", "Ferme les ports Telnet et FTP sur mon NAS avec ufw", "Allow SSH from my laptop at 10.55.3.5 on Ubuntu",
                               "Autorise le port UDP 27015 pour mon serveur CS2 avec ufw", "Open HTTPS to everyone but restrict SSH to 10.2.3.8 with nftables", "ouvre 80 sur mon serveur sous debian avec ufw"])
def test_ordinary_sentences_are_answered(q):
    commands(q)


def ports(q, word="allow"):
    return re.findall(rf"ufw {word} (\S+)$", commands(q), re.M)


@pytest.mark.parametrize("q,port", [("Which port do I open for WHM?", "2087/tcp"), ("Quel port ouvrir pour https-alt ?", "8443/tcp"), ("Which port should I open for IMAPS?", "993/tcp"), ("Quel port ouvrir pour POP3S ?", "995/tcp"),
                                    ("What port do I need to open for SMTPS?", "465/tcp"), ("Quel port faut-il ouvrir pour DNS sur TLS ?", "853/tcp"), ("Quel port UDP ouvrir pour TeamSpeak ?", "9987/udp"),
                                    ("Which port should I open for HTTPS and no other service?", "443/tcp")])
def test_which_port_to_open_gives_that_one_only(q, port):
    assert ports(q) == [port]


@pytest.mark.parametrize("q,address", [("What port should I open for SSH only from 10.1.4.9?", "10.1.4.9"), ("Which port do I open for OpenVPN from 10.6.0.0/16 only?", "10.6.0.0/16"), ("Quel port HTTPS ouvrir seulement pour 10.1.5.5 ?", "10.1.5.5"),
                                       ("Quel port ouvrir pour POP3S uniquement depuis 10.30.5.0/24 ?", "10.30.5.0/24")])
def test_which_port_never_forgets_who_may_come_in(q, address):
    """This reader wrote a rule for everyone, although an address was given."""
    text = commands(q)
    assert "ufw allow" not in text and address in text


def test_a_version_number_is_no_port_and_a_protocol_picks_its_port():
    assert ports("Open TeamSpeak 3 server UDP with ufw") == ["9987/udp"]
    assert ports("ufw open TeamSpeak 3 server TCP") == ["30033/tcp"]
    assert sorted(ports("ufw open teamspeak")) == ["30033/tcp", "9987/udp"]
    assert ports("ufw deny access to guacd", "deny") == ["4822/tcp"]


def test_a_service_opens_what_it_needs_and_closes_all_it_has():
    assert ports("ufw allow cups") == ["631/tcp"] and ports("ufw block cups", "deny") == ["631/tcp", "631/udp"]
    assert ports("ufw open valheim") == ports("ufw block valheim", "deny") == ["2456/udp", "2457/udp"]
    assert ports("ufw open minecraft bedrock") == ["19132/udp"] and ports("ufw block minecraft bedrock", "deny") == ["19132/udp", "19133/udp"]
    assert ports("ufw close telnet", "deny") == ["23/tcp"]


@pytest.mark.parametrize("q,warned", [("ufw allow docker", True), ("ufw open mysql", True), ("ufw open https", False), ("ufw allow mysql only from 10.0.0.5", False), ("ufw close mysql", False)])
def test_opening_to_all_what_should_not_be_is_said_first(q, warned):
    text = commands(q)
    assert text.startswith("**Before you do") == warned


def test_refusing_the_rest_leaves_what_goes_out_alone():
    assert "outgoing" not in commands("ufw allow SSH and HTTPS and nothing else")


def test_a_new_refusal_goes_ahead_of_an_older_opening_in_nftables():
    lines = [x for x in commands("nftables allow redis only from 10.7.7.8").split("\n") if " rule " in x]
    assert all("insert rule" in x for x in lines) and [x.split()[-1] for x in lines] == ["drop", "accept", "accept", "accept"]


def test_what_is_wanted_for_good_says_how():
    assert "To make it last" in commands("iptables open TCP port 443 permanently") and "To make it last" not in commands("ufw open TCP port 443 permanently")
