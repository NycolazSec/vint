"""The cards of vint/data/questions: questions people often ask, each with its answer and an official page.

A new card needs no line here: every file is checked, and each of its examples has to find it."""
import glob
import json
import os
import re

import pytest

from vint import browser, faq, without

FOLDER = os.path.join(os.path.dirname(without.__file__), "data", "questions")
FILES = sorted(glob.glob(os.path.join(FOLDER, "*.json")))
# examples use addresses no one owns: private networks, documentation, the special ones a card explains, and the two public resolvers everyone pings
ALLOWED = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|0\.0\.0\.0|224\.0\.0\.251|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|255\.|1\.1\.1\.1$|8\.8\.8\.8$)")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


CARDS = [load(p) for p in FILES]
EXAMPLES = [(c["id"], lang, q) for c in CARDS for lang in c["examples"] for q in c["examples"][lang]]


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(p)[:-5])
def test_a_card_is_whole(path):
    c = load(path)
    assert set(c) - {"unless", "example_value"} == {"id", "asks", "examples", "answer", "source"}
    assert c["id"] == os.path.basename(path)[:-5] and re.fullmatch(r"[a-z0-9-]+", c["id"])
    assert c["asks"] and all(isinstance(x, str) and x.strip() and "" not in x.split("|") for x in c["asks"]), "a line of words, separated by |"
    langs = set(c["answer"])
    assert "EN" in langs <= {"EN", "FR"} and set(c["examples"]) == langs  # French may come later
    for k in langs:
        assert c["examples"][k] and c["answer"][k] and all(x.strip() for x in c["examples"][k] + c["answer"][k])
        text = "\n\n".join(c["answer"][k])
        assert c["answer"][k][0].startswith("**"), "the answer itself first, in bold"
        assert len(text) <= 1800, "short enough to be read"
        assert text.count("```") % 2 == 0
        for ip in re.findall(r"(?<![\w.:])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", text):
            assert ALLOWED.match(ip), f"{ip}: use 192.0.2.10, or a private address"
    assert all(c.get("example_value", "") in "\n".join(c["answer"][k]) for k in langs), "example_value: a port or an address the answer writes"
    assert c["source"] and all(u.startswith("https://") for u in c["source"]), "an official page"


@pytest.mark.parametrize("card, lang, q", EXAMPLES, ids=lambda x: x if len(x) < 40 else x[:40])
def test_an_example_finds_its_card_and_no_other(card, lang, q):
    c = faq.found(q, lang.lower())
    assert c is not None and c["id"] == card, "each line of `asks` has to be found in the question, and nothing of `unless`"


@pytest.mark.parametrize("q", [e[2] for e in EXAMPLES], ids=lambda x: x[:40])
def test_the_page_answers_it(q):
    """Asked on the page, without a model: no other reader takes the question first."""
    lang = next(k for _, k, x in EXAMPLES if x == q).lower()
    body = json.dumps({"question": q, "model": "auto", "lang": lang})
    last = json.loads(browser.request("POST", "/api/chat", body)[2].decode().splitlines()[-1])
    text = "\n".join(s.get("text", "") for s in last["segs"] or [])
    c = next(c for c in CARDS if q in c["examples"].get("EN", []) + c["examples"].get("FR", []))
    assert c["source"][0] in text, text[:300]


@pytest.mark.parametrize("q", [
    "20 computers go out through one public IP and visit the same website on port 443, how does the router keep them apart?",  # the words of "two sites on one address"
    "Is OSPF faster to converge than BGP in a data centre?",
    "tell me a story about a router",
    "Do I need a permit to build a shed?",
])
def test_a_question_about_something_else_gets_no_card(q):
    assert faq.found(q, "en") is None


@pytest.mark.parametrize("q, never", [
    ("How do I block an app in the Windows firewall on private networks?", "windows-allow-a-program"),
    ("How do I stop my router from forwarding port 2222 to 22 on my server?", "forward-another-port-to-ssh"),
    ("Can I use another port than 22 for ssh on my server, on my LAN only, without the router forwarding it?", "forward-another-port-to-ssh"),
    ("auth.log says Accepted password for root from 203.0.113.9, should I worry?", "failed-ssh-logins"),
    ("hosting a valheim dedicated server on a spare pc, what ports do i actually need to forward?", "game-server-computer-stays-on"),
    ("docker swarm: which port do I open between nodes?", "swarm-port-on-every-node"),
    ("can I get a let's encrypt certificate for an internal IP address 10.0.0.5?", "certificate-for-a-private-service"),
    ("my VPN certificate expired, how do I renew it?", "certificate-for-a-private-service"),
    ("the certificate does not match the name when I open https://shop.example.com, why?", "certificate-is-for-the-name"),
    ("how do I find the SRV record of my domain's mail server?", "game-address-without-the-port"),
    ("which 5 GHz channel should I use for wifi?", "wifi-channel-in-between"),
    ("how do I change the mac address of my laptop?", "phone-with-another-mac"),
    ("how do I force a network card to 100 Mb/s on a gigabit switch?", "network-card-stays-at-100"),
    ("wireshark on wifi shows only my own packets, is that normal?", "capture-shows-only-my-own-traffic"),
    ("which ports do I open for ipsec, 500 and 4500?", "ipsec-moves-to-port-4500"),
    ("should syslog use udp or tcp?", "one-or-two-at-signs-in-rsyslog"),
    ("is OSPF exchange authenticated, why should I enable it?", "ospf-stuck-in-exstart"),
    ("how do I set a default gateway for 192.0.2.25/24 on my vps, ip route says invalid gateway?", "gateway-outside-my-own-network"),
])
def test_the_opposite_question_never_gets_the_card(q, never):
    """Each was answered with the contrary of what it needs, before a review by Codex; the last ones have the words of a card and ask something else."""
    c = faq.found(q, "en")
    assert c is None or c["id"] != never


@pytest.mark.parametrize("q, card", [
    ("whats the difference between an ip and a port", "address-and-port"), ("what does the filtered state look like", None),
    ("linux has two default routes one via wifi metric 600 and one via ethernet metric 100. does it use both at once?", "two-default-routes"),
    ("outgoing smtp port 25 times out on my new vps even with the firewall off, any idea why?", "smtp-port-25-blocked")])
def test_put_in_other_words(q, card):
    c = faq.found(q, "en")
    assert (c and c["id"]) == card


def test_close_questions_are_offered_only_when_close():
    assert "outgoing smtp on port 25 times out on my vps, why?" in faq.near("smtp port 25 is filtered for my outgoing relay", "en")
    for q in ("what is the best recipe for bread?", "why is the sky blue?", "how do I configure EIGRP stub routers with summary leaking?", ""):
        assert faq.near(q, "en") == []


# answers that were wrong before the cards and sums of this file's neighbours were written
@pytest.mark.parametrize("q, never, words", [
    ("Is it safe to run docker run -p 80:80 nginx on my server?", ["2375", "Docker API"], []),
    ("est ce que je peux jouer en wifi sur mon propre serveur en ethernet si la connexion internet tombe ?", ["EtherNet/IP"], ["Oui"]),
    ("If my public IP changes every few days is dynamic dns enough to run a website from home?", ["amplification"], ["one half"]),
    ("a port scan of my own vm says filtered instead of closed. does that mean there is a program listening", ["listens on `127.0.0.1` only"], ["filtered"]),
    ("172.17.0.0/16 is used by Docker and my company VPN also uses 172.17.0.0/16, can that break things?", ["is the network address, no machine"], []),
])
def test_wrong_answers_do_not_come_back(q, never, words):
    last = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": q, "model": "auto", "lang": "en"}))[2].decode().splitlines()[-1])
    text = "\n".join(s.get("text", "") for s in last["segs"] or [])
    assert not any(w in text for w in never) and all(w in text for w in words), text


@pytest.mark.parametrize("q, lang, card", [
    ("can an old wifi box of mine give wireless without making a second network?", "en", "can I use an old wireless router as an access point without creating another network?"),
    ("le nom marche sur le serveur grâce à son fichier hosts, et sur mon téléphone ?", "fr", "j'ai ajouté 192.168.1.22 cloud.example.com au fichier hosts du serveur"),
    ("cat5e or cat6, does it matter for a 1 gig home?", "en", "is it worth replacing my 15 metre cat 5e cables")])
def test_the_closest_question_is_offered(q, lang, card):
    from vint import faq
    got = faq.near(q, lang)
    assert len(got) <= 3 and any(x.startswith(card) for x in got), got


@pytest.mark.parametrize("lang, card, q", [
    ("en", "forward-chain-and-output", "How to DROP all OUTPUT and FORWARD traffic?"),
    ("fr", "forward-chain-and-output", "Comment mettre tout OUTPUT et FORWARD en DROP ?"),
    ("en", "visitors-come-in", "Why can't visitors reach port 22 with an outbound rule?"),
    ("fr", "visitors-come-in", "Règle en sortie pour le port 22, les visiteurs ne passent pas, pourquoi ?"),
    ("en", "rule-below-a-drop", "Why is my iptables DROP counter zero below ACCEPT?"),
    ("fr", "rule-below-a-drop", "Pourquoi le compteur DROP reste à zéro après ACCEPT dans iptables ?"),
    ("en", "dhcp-on-another-machine", "Can I disable the router's WAN DHCP client?"),
    ("fr", "dhcp-on-another-machine", "Puis-je couper le client DHCP WAN de la box ?"),
    ("en", "localhost-is-the-machine-you-type-on", "Is localhost on a remote desktop the same as my laptop or the server?"),
    ("fr", "localhost-is-the-machine-you-type-on", "En bureau à distance, localhost désigne mon portable ou le serveur, c'est pareil ?"),
    ("en", "admin-page-through-the-vpn", "Is it safe to open my admin page on 443 to untrusted VPN users?"),
    ("fr", "admin-page-through-the-vpn", "Ouvrir ma page admin sur 443 à des utilisateurs VPN non fiables, c'est risqué ?"),
    ("en", "vlan-without-rules", "Why can cameras in one VLAN talk despite router rules?"),
    ("fr", "vlan-without-rules", "Pourquoi les caméras du même VLAN communiquent malgré les règles du routeur ?"),
    ("en", "close-a-port-forward", "How do I close a port forwarded by SSH?"),
    ("fr", "close-a-port-forward", "Comment fermer un port redirigé par SSH ?"),
    ("en", "moved-to-another-port", "My site moved from 8080 to 80, which URL?"),
    ("fr", "moved-to-another-port", "Mon site est passé de 8080 à 80, quelle URL ?"),
    ("en", "at-home-no-port-to-open", "Do I need a port forward to reach my server at home via 4G?"),
    ("fr", "at-home-no-port-to-open", "Faut-il une redirection de port pour joindre mon serveur chez moi en 4G ?"),
    ("en", "name-without-an-ipv6-address", "AAAA resolves but curl -6 fails, firewall?"),
    ("fr", "name-without-an-ipv6-address", "AAAA résolu mais curl -6 échoue, pare-feu ?"),
    ("en", "certificate-for-another-name", "Is this certificate valid for both SAN names?"),
    ("fr", "certificate-for-another-name", "Ce certificat est-il valable pour les deux noms du SAN ?"),
    ("en", "wired-and-wifi-at-once", "Two PCs, WiFi and Ethernet, identical IP addresses, normal?"),
    ("fr", "wired-and-wifi-at-once", "Deux PC, Wi-Fi et Ethernet, IP identiques, normal ?"),
    ("en", "ipv6-needs-no-nat", "Do I need NAT to reach IPv4-only servers from IPv6 only?"),
    ("fr", "ipv6-needs-no-nat", "Faut-il du NAT pour joindre des serveurs IPv4 depuis IPv6 uniquement ?"),
    ("en", "opening-and-forwarding-a-port", "Is IP forwarding the same as opening a port?"),
    ("fr", "opening-and-forwarding-a-port", "Activer la redirection IP et ouvrir un port, c'est pareil ?"),
    ("en", "dns-name-has-no-port", "Can an HTTPS DNS record contain a port?"),
    ("fr", "dns-name-has-no-port", "Un enregistrement DNS HTTPS peut-il contenir un port ?"),
    ("en", "switch-behind-a-switch", "Can a switch power another switch via PoE?"),
    ("fr", "switch-behind-a-switch", "Un switch peut-il alimenter un autre switch en PoE ?"),
    ("en", "device-only-knows-24ghz", "My camera only sees 5 GHz, how do I connect to 2.4 GHz?"),
    ("fr", "device-only-knows-24ghz", "Ma caméra voit seulement le 5 GHz, comment la connecter au 2,4 GHz ?"),
    ("en", "tagged-and-untagged", "Does PVID force untagged egress on a tagged port?"),
    ("fr", "tagged-and-untagged", "Le PVID force-t-il une sortie untagged sur un port tagged ?"),
    ("en", "gateway-is-the-one-that-routes", "Should I use the switch or router as gateway to reach a PC on the same subnet?"),
    ("fr", "gateway-is-the-one-that-routes", "Quelle passerelle pour joindre un PC du même sous-réseau, switch ou routeur ?"),
    ("en", "managed-switch-and-routing", "Must I use a router between two PCs in one VLAN on a managed switch?"),
    ("fr", "managed-switch-and-routing", "Faut-il un routeur entre deux PC du même VLAN sur un switch manageable ?"),
    ("en", "same-range-in-two-vlans", "Can two PCs use the same subnet in one VLAN?"),
    ("fr", "same-range-in-two-vlans", "Deux PC dans un seul VLAN, même sous-réseau possible ?"),
    ("en", "arp-asks-for-the-router", "Does the router ARP for a local PC or an Internet server on the last hop to the PC?"),
    ("fr", "arp-asks-for-the-router", "Le routeur fait-il un ARP pour le PC local ou le serveur Internet en livrant au PC ?"),
    ("en", "new-dns-not-taken-yet", "Changed DHCP, why does ipconfig still show the old DNS suffix?"),
    ("fr", "new-dns-not-taken-yet", "J'ai changé DHCP, pourquoi ipconfig garde l'ancien suffixe DNS ?"),
    ("en", "a-dns-server-is-one-address", "Why does my DNS server refuse queries from another subnet?"),
    ("fr", "a-dns-server-is-one-address", "Pourquoi mon serveur DNS refuse les requêtes d'un autre sous-réseau ?"),
    ("en", "dns-only-gives-the-address", "Can data go through DNS via TXT?"),
    ("fr", "dns-only-gives-the-address", "Des données passent par DNS via TXT ?"),
    ("en", "ping-says-nothing-of-a-port", "If TCP ping to port 443 succeeds, is it open?"),
    ("fr", "ping-says-nothing-of-a-port", "Si le ping TCP sur le port 443 réussit, est-il ouvert ?"),
    ("en", "port-443-does-not-encrypt", "Is HTTPS on port 443 always TLS 1.3?"),
    ("fr", "port-443-does-not-encrypt", "HTTPS sur 443 est-il toujours en TLS 1.3 ?"),
    ("en", "vlan-with-internet-only", "How to block internet but keep LAN on my IoT VLAN?"),
    ("fr", "vlan-with-internet-only", "Comment bloquer Internet mais garder le LAN sur mon VLAN IoT ?"),
    ("en", "ufw-first-rule-wins", "Why does ufw allow 22 with ALLOW Anywhere then DENY Anywhere?"),
    ("fr", "ufw-first-rule-wins", "Pourquoi ufw autorise 22 avec ALLOW Anywhere puis DENY Anywhere ?"),
    ("en", "localhost-tries-ipv6-first", "Why does localhost work on ::1 but 127.0.0.1 is refused?"),
    ("fr", "localhost-tries-ipv6-first", "Pourquoi localhost marche sur ::1 mais 127.0.0.1 est refusé ?"),
    ("en", "vpn-only-for-home", "Can I use a VPN for only internet traffic and keep my LAN local?"),
    ("fr", "vpn-only-for-home", "Puis-je utiliser un VPN seulement pour Internet et garder mon réseau local ?"),
    ("en", "source-port-in-a-rule", "Should SSH use source port 22 or destination 22?"),
    ("fr", "source-port-in-a-rule", "Pour SSH, faut-il 22 en port source ou destination ?"),
    ("en", "dns-says-refused", "Why is DNS AXFR refused from my VLAN?"),
    ("fr", "dns-says-refused", "Pourquoi DNS AXFR est REFUSED depuis mon VLAN ?"),
    ("en", "https-on-a-port-that-speaks-http", "Why ERR_SSL_PROTOCOL_ERROR on port 443 if HTTPS works in Firefox?"),
    ("fr", "https-on-a-port-that-speaks-http", "Pourquoi ERR_SSL_PROTOCOL_ERROR sur le port 443 si HTTPS marche sous Firefox ?"),
    ("en", "proxy-in-docker-app-on-the-host", "Why does nginx in Docker host mode get 502 on localhost?"),
    ("fr", "proxy-in-docker-app-on-the-host", "Pourquoi nginx dans Docker en mode host a une 502 sur localhost ?"),
    ("en", "dmz-host-does-not-isolate", "Can my router's separate DMZ interface isolate a server?"),
    ("fr", "dmz-host-does-not-isolate", "L'interface DMZ séparée du routeur peut-elle isoler un serveur ?"),
    ("en", "big-pages-stall-in-a-tunnel", "Why do some sites fail with NXDOMAIN on VPN?"),
    ("fr", "big-pages-stall-in-a-tunnel", "Pourquoi certains sites échouent avec NXDOMAIN en VPN ?"),
    ("en", "same-private-address-elsewhere", "Is the same IP in two houses on one LAN a problem?"),
    ("fr", "same-private-address-elsewhere", "La même IP dans deux maisons sur un seul LAN, c'est un problème ?"),
    ("en", "pcs-need-no-vlan-tags", "Do my PCs need VLAN tags on a tagged-only port?"),
    ("fr", "pcs-need-no-vlan-tags", "Mes PC ont-ils besoin de tags VLAN sur un port uniquement taggé ?"),
    ("en", "refused-or-timed-out", "Is a port closed in nmap if a firewall sends an RST?"),
    ("fr", "refused-or-timed-out", "Est-ce que nmap indique closed si le pare-feu envoie un RST ?"),
    ("en", "qos-where-the-queue-is", "Should I use QoS on the router or switch when the switch is the bottleneck?"),
    ("fr", "qos-where-the-queue-is", "QoS sur le routeur ou le switch si le goulot est le switch ?"),
    ("en", "cat5e-is-enough-for-gigabit", "Do I need to replace cat5e for 10 gigabit over 100 m?"),
    ("fr", "cat5e-is-enough-for-gigabit", "Faut-il remplacer le cat5e pour 10 gigabit sur 100 m ?"),
    ("en", "steady-ping-beats-jitter", "Is steady 150 ms ping better for games than 10 ms with 1 ms jitter?"),
    ("en", "steady-ping-beats-jitter", "Pour jouer, 150 ms de ping stable vaut mieux que 10 ms avec 1 ms de gigue ?")])
def test_the_question_next_door_is_not_for_this_card(lang, card, q):
    """Each has the words of the card and asks for something else, often the contrary. Found by a review of the cards by Codex."""
    c = faq.found(q, lang)
    assert c is None or c["id"] != card
