"""What people type most: a range of ports, what goes out, the ports one's machine listens on, the word "firewall" itself."""
import json
import re

import pytest

from vint import browser, faq, host


def page(q, lang="en"):
    e = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": q, "model": "auto", "lang": lang}))[2].decode().splitlines()[-1])
    return e.get("family", {}).get("status", e["t"]), "\n".join(s.get("text", "") for s in e["segs"] or [])


@pytest.mark.parametrize("q,command", [
    ("ufw allow 8000:8100/tcp", "sudo ufw allow 8000:8100/tcp"),
    ("ouvre les ports 27015 à 27030 en udp", "sudo ufw allow 27015:27030/udp"),
    ("open ports 27015-27030 udp for steam with ufw", "sudo ufw allow 27015:27030/udp"),
    ("ufw allow 5000-5010/tcp from 192.168.1.0/24", "sudo ufw allow from 192.168.1.0/24 to any port 5000:5010 proto tcp"),
    ("ufw deny ports 5000-5010 tcp from 10.0.0.9", "sudo ufw prepend deny from 10.0.0.9 to any port 5000:5010 proto tcp"),
    ("open ports 8000-8010 tcp with firewalld", "sudo firewall-cmd --permanent --add-port=8000-8010/tcp"),
    ("block ports 1-1024 tcp with iptables", "sudo iptables -I INPUT -p tcp --dport 1:1024 -j DROP"),
    ("windows firewall allow ports 7000-7010 udp", "-Protocol UDP -LocalPort 7000-7010 -Action Allow"),
    ("ufw deny out 25", "sudo ufw deny out 25/tcp"),
    ("bloque le port 25 en sortie", "sudo ufw deny out 25/tcp"),
    ("block outgoing port 25 with ufw", "sudo ufw deny out 25/tcp"),
    ("block outbound smtp with iptables", "sudo iptables -I OUTPUT -p tcp --dport 25 -j REJECT"),
    ("allow outgoing dns with ufw", "sudo ufw allow out 53/udp")])
def test_a_range_and_what_goes_out(q, command):
    status, text = page(q)
    assert status == "calculated" and command in text


@pytest.mark.parametrize("q", ["open ports 27015-27030 for steam", "open ports 8000-8100 tcp for my friends", "open ports 8000-8100 tcp except 8050", "allow 10.0.0.1-10.0.0.9 to ssh", "ufw allow 8100:8000/tcp",
                               "ufw allow 8000:8100/tcp only from my office", "ufw deny out 25 except to 192.0.2.25", "ufw never open ports 8000-8100 tcp", "ufw allow 8000-8100 tcp on my nas and my vps",
                               "block ssh to the internet"])
def test_a_word_more_and_no_command_is_written(q):
    r = host.answer(q, lang="en")
    assert r is None or "ufw allow" not in "\n".join(s.text for s in r.statements) and "deny out" not in "\n".join(s.text for s in r.statements)


def test_a_wide_range_says_what_it_opens():
    text = page("ufw allow 3000-6000/tcp")[1]
    assert "3001 ports" in text and "3306 (MySQL)" in text
    assert "MySQL" not in page("ufw allow 3000-6000/tcp from 192.168.1.0/24")[1]


@pytest.mark.parametrize("q,port", [("ufw allow nginx", ["80/tcp", "443/tcp"]), ("allow nginx on port 8080", ["8080/tcp"]), ("open jellyfin to the internet", ["8096/tcp"])])
def test_a_web_server_is_on_two_ports_and_the_internet_is_everyone(q, port):
    assert re.findall(r"ufw allow (\S+)", page(q)[1]) == port


@pytest.mark.parametrize("q,holds", [
    ("how do I see open ports on linux", "ss -ltnup"), ("lister les ports ouverts", "ss -ltnup"), ("how to find my router ip", "ip route show default"), ("what is my ip address", "ip -brief address"),
    ("I want my friends to join my minecraft server, what do I open?", "25565/tcp"), ("which ports does a mail server need?", "993"), ("err_connection_refused", "listens on that port")])
def test_the_question_gets_its_own_answer(q, holds):
    assert holds in page(q)[1]


def test_the_word_firewall_is_not_the_rules_of_this_machine():
    assert "ufw status" not in page("what is a firewall")[1] and "ufw status" in page("what is my firewall blocking?")[1] + page("show my firewall rules")[1]


@pytest.mark.parametrize("q,card", [("open a port on linux", "open-a-port-on-linux"), ("block an ip with iptables", "block-one-address"), ("scanner mon réseau local", "scan-my-own-network"), ("am i behind cgnat", "am-i-behind-cgnat"),
                                    ("ethernet slower than wifi", "cable-slower-than-wifi"), ("cat5e vs cat6", "cat5e-is-enough-for-gigabit"), ("accéder à mon nas de l'extérieur", "reach-home-from-outside")])
def test_typed_as_in_a_search_engine(q, card):
    """No question word and no question mark: most people write like this."""
    assert any((c := faq.found(q, lang)) and c["id"] == card for lang in ("en", "fr"))


@pytest.mark.parametrize("q", ["open the report and send it to the server team before noon today please", "I changed the port", "reach the end"])
def test_a_short_sentence_is_not_always_a_question(q):
    assert faq.found(q, "en") is None


@pytest.mark.parametrize("q,command", [("how do I open port 443 on debian?", "ufw allow 443/tcp"), ("comment ouvrir le port 3000 sur ubuntu ?", "ufw allow 3000/tcp"), ("open port 8443 on ubuntu", "ufw allow 8443/tcp")])
def test_the_port_named_is_the_port_opened(q, command):
    """The card on opening a port takes 8080 as its example: it never answers about another port."""
    text = page(q, "fr" if q.startswith("comment") else "en")[1]
    assert command in text and "8080" not in text


@pytest.mark.parametrize("q,n", [("how many ips in a /24", "256"), ("combien d'ip dans un /28", "16"), ("how many ips are there in a /16 subnet", "65"), ("combien d'ip dans 10.4.0.0/22", "1")])
def test_ips_are_addresses(q, n):
    status, text = page(q, "fr" if q.startswith("combien") else "en")
    assert status == "calculated" and f"**{n}" in text


# ------------------------------------------------------------------ a review of the cards: 208 sentences a person would type
NOT_THIS = """
How do I make a LAN only Minecraft server? | host-a-minecraft-server
Comment faire un serveur Minecraft privé en local ? | host-a-minecraft-server
How do I start a Minecraft server on boot? | host-a-minecraft-server
How do I open UDP port 8080 on Ubuntu? | open-a-port-on-linux
Comment ouvrir un port en sortie sur Debian ? | open-a-port-on-linux
How do I block outbound traffic to an IP with ufw? | block-one-address
How do I block an IPv6 address on Linux? | block-one-address
How do I block outgoing ping with ufw? | answer-ping-or-not
How do I allow ICMP redirects on Linux? | answer-ping-or-not
How do I restart my network printer on Ubuntu? | restart-the-network-on-linux
Comment redémarrer un serveur Debian par le réseau ? | restart-the-network-on-linux
Comment mettre une IP publique fixe sur Debian ? | fixed-address-on-linux
Comment assigner une adresse IP fixe à mon imprimante depuis Linux ? | fixed-address-on-linux
How do I connect two routers to isolate guests? | old-router-as-access-point
Comment relier deux routeurs pour séparer les réseaux ? | old-router-as-access-point
My server responds to ping but HTTP fails, why? | no-answer-to-ping
Le ping répond mais le site ne répond pas, pourquoi ? | no-answer-to-ping
Why doesn't my server answer ping when HTTPS works? | ping-works-service-does-not
Why is wifi slower than ethernet? | cable-slower-than-wifi
Pourquoi mon Wi-Fi est plus lent que le câble ? | cable-slower-than-wifi
How do I block outbound port 25? | smtp-port-25-blocked
Comment bloquer le port 25 sortant ? | smtp-port-25-blocked
Should I disable the IPv6 firewall? | should-i-disable-ipv6
Faut-il désactiver le pare-feu IPv6 ? | should-i-disable-ipv6
How do I set up a DNS server on Debian? | change-dns-server
Comment configurer un serveur DNS autoritaire ? | change-dns-server
Comment configurer le DNS avec WireGuard ? | change-dns-server
How do I enable HTTPS only mode in Firefox? | https-with-lets-encrypt
Comment activer le DNS sur HTTPS ? | https-with-lets-encrypt
How do I install WireGuard on Windows? | start-with-wireguard
How do I set up WireGuard on Android? | start-with-wireguard
Comment installer WireGuard sur mon iPhone ? | start-with-wireguard
How do I scan a document over the network? | scan-my-own-network
Comment scanner un document sur le réseau ? | scan-my-own-network
How do I scan my network for viruses? | scan-my-own-network
Can I install the printer driver offline? | printer-is-offline
How do I check which process has a port open? | is-this-port-open
What port does my mail server use for POP3S? | ports-of-a-mail-server
How do I lower the ping interval? | lower-my-ping
Comment baisser la latence Bluetooth ? | lower-my-ping
What is a normal disk latency? | what-is-a-good-ping
Quelle est une bonne latence audio ? | what-is-a-good-ping
Comment vérifier la vitesse de synchronisation de ma ligne ADSL ? | test-my-speed
Quelle différence de blindage entre cat5e et cat6 ? | cat5e-is-enough-for-gigabit
Comment fonctionne le CGNAT ? | am-i-behind-cgnat
How do I set up CGNAT on my router? | am-i-behind-cgnat
Comment marche un VPN ? | is-my-vpn-working
Which firewall should I buy? | do-i-need-a-firewall
Comment activer le bureau à distance sur mon réseau local ? | reach-home-from-outside
"""
THIS = """
réduire mon ping | lower-my-ping
relancer le réseau sous Linux | restart-the-network-on-linux
transformer un ancien routeur en point d'accès | old-router-as-access-point
network printer offline | printer-is-offline
imprimante hors ligne | printer-is-offline
outbound port 25 blocked | smtp-port-25-blocked
mail server ports | ports-of-a-mail-server
IP statique Ubuntu | fixed-address-on-linux
CGNAT chez moi ? | am-i-behind-cgnat
Pourquoi le Wi-Fi est plus rapide que le câble ? | cable-slower-than-wifi
Can Cat5e handle gigabit? | cat5e-is-enough-for-gigabit
changer de DNS | change-dns-server
How do I set up a Minecraft server on my PC? | host-a-minecraft-server
Comment obtenir un certificat TLS gratuit ? | https-with-lets-encrypt
check vpn connection | is-my-vpn-working
Mon VPN est-il actif ? | is-my-vpn-working
Comment ouvrir un port avec ufw ? | open-a-port-on-linux
Comment joindre ma caméra depuis Internet ? | reach-home-from-outside
Is disabling IPv6 a good idea? | should-i-disable-ipv6
How can I configure WireGuard? | start-with-wireguard
test de débit | test-my-speed
50 ms de ping c'est bien ? | what-is-a-good-ping
"""


def _pairs(text):
    return [tuple(x.strip() for x in line.split(" | ")) for line in text.strip().splitlines()]


@pytest.mark.parametrize("q,card", _pairs(NOT_THIS))
def test_a_card_that_shares_the_words_of_another_question_stays_silent(q, card):
    assert all(c is None or c["id"] != card for c in (faq.found(q, "en"), faq.found(q, "fr")))


@pytest.mark.parametrize("q,card", _pairs(THIS))
def test_ordinary_words_reach_the_card(q, card):
    assert (c := faq.found(q, "fr")) and c["id"] == card


@pytest.mark.parametrize("q", [
    "block outgoing 443/tcp to my NAS", "bloque en sortie le port 25 vers mon PC", "allow outgoing 443/tcp so my friends can connect to my server", "permanently block outgoing 25/tcp using nftables",
    "permanently allow 7000-7050/tcp with iptables", "ufw allow tcp ports 8000-8100/udp", "ufw allow 2200-2210/tcp from 999.1.2.3/42", "allow outgoing port 65536/tcp", "ufw allow 2200-2210/tcp from 2001:db8::/32"])
def test_what_changes_the_rule_is_never_passed_over(q):
    text = page(q)[1]
    assert not re.search(r"(?m)^(?:sudo (?:ufw (?:allow|deny|prepend)|iptables|nft insert)|New-NetFirewallRule)", text), text


@pytest.mark.parametrize("q,command", [
    ("iptables drop outbound 123/udp", "sudo iptables -I OUTPUT -p udp --dport 123 -j DROP"), ("nftables reject outgoing 25/tcp", "sudo nft insert rule inet filter output tcp dport 25 reject"),
    ("nftables drop outgoing 25/tcp", "sudo nft insert rule inet filter output tcp dport 25 drop"), ("ufw reject 9000:9050/tcp from 10.1.2.3", "sudo ufw prepend reject from 10.1.2.3 to any port 9000:9050 proto tcp"),
    ("ufw deny 9000:9050/tcp", "sudo ufw prepend deny 9000:9050/tcp"), ("firewalld reject 9000-9050/udp", "rule port port=\"9000-9050\" protocol=\"udp\" reject"),
    ("iptables open 20-25/tcp from 0.0.0.0/0", "Open to everyone, these are attacked within minutes.")])
def test_dropped_or_refused_as_it_was_said(q, command):
    assert command in page(q)[1]


@pytest.mark.parametrize("q", ["iptables block ports 20-30/tcp", "windows firewall block 3380-3390/tcp"])
def test_the_warning_comes_before_the_command_that_cuts_the_access(q):
    text = page(q)[1]
    assert text.index("you cut yourself off") < text.index("```")


# ------------------------------------------------------------------ servers, routers and VPNs: the second series
SECOND = """
how to connect to ssh | connect-with-ssh
connect to a server with ssh | connect-with-ssh
comment me connecter à mon VPS en ssh ? | connect-with-ssh
how do I ssh into my raspberry pi? | connect-with-ssh
how do i copy my ssh key to the server | put-my-ssh-key-on-a-server
generate ssh key | put-my-ssh-key-on-a-server
ajouter ma clé ssh au serveur | put-my-ssh-key-on-a-server
how do i block a website | block-a-website
comment bloquer un site | block-a-website
bloquer youtube sur ma box | block-a-website
how do i reset my router | reset-my-router
factory reset router | reset-my-router
comment redémarrer ma box ? | reset-my-router
is my router hacked | is-my-router-hacked
ma box est-elle piratée ? | is-my-router-hacked
which vpn port should i open | which-port-for-a-vpn
vpn port | which-port-for-a-vpn
quel port utilise un vpn ? | which-port-for-a-vpn
how do i set up a vpn at home | a-vpn-at-home
installer un vpn chez moi | a-vpn-at-home
how do i protect my server | first-steps-on-a-new-server
comment sécuriser mon serveur | first-steps-on-a-new-server
secure a new vps | first-steps-on-a-new-server
comment redémarrer nginx | restart-a-service-on-linux
restart apache ubuntu | restart-a-service-on-linux
how to restart sshd | restart-a-service-on-linux
comment partager un dossier sur le réseau | share-a-folder-on-the-network
share a folder between two computers | share-a-folder-on-the-network
How can I connect to my server over SSH on port 2222? | connect-with-ssh
Comment remettre ma box à zéro ? | reset-my-router
redémarrer box | reset-my-router
Comment partager un répertoire sur mon réseau local ? | share-a-folder-on-the-network
restart nginx | restart-a-service-on-linux
router hacked | is-my-router-hacked
durcir serveur linux | first-steps-on-a-new-server
block website | block-a-website
Can I block a website on Windows? | block-a-website
How do I secure my fresh ubuntu server? | first-steps-on-a-new-server
partager des fichiers entre deux pc | share-a-folder-on-the-network
"""
ELSEWHERE = """
how do i connect to the ssh port 2222 only from my vpn
how do i allow ssh from my office only
why can't i connect with ssh to my server
how do i block an ip address on my server
why is this site blocked at work
my router restarts every night, why
is my minecraft server hacked
does my vpn need port 443 only
which port does wireguard use
how do i secure mysql on my server
how do i secure ssh
nginx does not restart after an update
how do i restart a docker container
can people on the internet see my shared folder
how do i share my internet connection
how do i disable password login in ssh
my ssh key is refused
how do i reset my password
is it safe to connect to ssh on public wifi
should i block tiktok ip addresses
How do I reset the DNS settings on my router?
How do I restart my Android TV box?
Comment réinitialiser le compteur de ma box ?
Can my router be hacked through Wi-Fi?
Can an infected phone spread malware through my router?
Is my Android TV box hacked?
How do I secure my server backups?
Comment sécuriser mon serveur FTP ?
What is secure boot on my server?
How do I restart my Linux server over SSH?
How do I reload systemd service files?
How do I share a folder on Google Drive from Windows?
How do I share files over Bluetooth on Windows?
Comment partager un dossier Windows par mail ?
How do I add an SSH key to my agent?
How do I add my SSH key to Bitbucket?
How do I change the VPN port on my router?
Quel port ouvrir pour le bureau à distance derrière un VPN ?
What port does the VPN admin page use?
How do I block ads on a website?
Comment bloquer les notifications d'un site ?
How do I block a website from using my camera?
How do I connect to a database over SSH?
Comment connecter VS Code à mon serveur en SSH ?
How do I connect to an SSH server through a jump host?
How do I set up a VPN on my home TV?
If my firewall blocks unsolicited inbound connections how does the reply from a website get back to my laptop?
"""


@pytest.mark.parametrize("q,card", _pairs(SECOND))
def test_servers_routers_and_vpns(q, card):
    assert (c := faq.found(q, "en")) and c["id"] == card


@pytest.mark.parametrize("q", ELSEWHERE.strip().splitlines())
def test_the_second_series_does_not_answer_for_another_question(q):
    assert (c := faq.found(q, "en")) is None or c["id"] not in {card for _, card in _pairs(SECOND)}
