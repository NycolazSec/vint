"""What people type the first time (three sets of questions written without seeing the code, 2026-12-28): an answer that
is beside the question is worse than none."""
import pytest

from vint import without
from vint.host import manage
from vint.reasoning import exercise
from vint.run_family import answer_question
from vint.tools import Tools


@pytest.fixture(scope="module")
def brain():
    return without.NoModel()


@pytest.fixture(autouse=True)
def alone(monkeypatch, tmp_path):
    monkeypatch.setenv("VINT_ENGINES", str(tmp_path / "none"))


def said(brain, q):
    r = answer_question(brain, Tools(), [], q, "auto")[2]
    return r.status, "\n".join(s["text"] for s in r.segs if "text" in s)


# a card, or a way to look, found from one word of a question about something else
@pytest.mark.parametrize("q", [
    "does my vpn hide stuff from the person who owns the wifi",
    "I moved sshd to 2222, do I need to change anything on the client besides adding -p 2222?",
    "Can I forward two different external ports to port 443 on two different machines?", "Quand je fais ping 10.0.0.42 c'est 10.0.0.1 qui répond, pourquoi c'est pas la même IP ?",
    "j'ai du 900 mega en cable et a peine 40 en wifi dans la meme piece c'est normal ?", "mon conteneur docker arrive pas a joindre la bdd sur la machine hote une idée"])
def test_nothing_is_better_than_beside_the_point(brain, q):
    got, text = said(brain, q)
    assert got == "no_answer", text


@pytest.mark.parametrize("q", ["Which port does Jellyfin use?", "Is Telnet encrypted?", "C'est quoi Redis ?", "What does RFC 1918 say?", "I see `631/tcp open ipp` on my laptop, what's ipp for?", "Redis ?",
                               "Le scan de mon NAS affiche `111/tcp open rpcbind`, ça sert à quoi ce truc ?", 'What is on port 7000/tcp? It answers with the banner "AirTunes/1005.13.5".'])
def test_a_question_about_the_card_gets_it(brain, q):
    got, text = said(brain, q)
    assert got == "sourced" and "ource" in text, text


# ------------------------------------------------------------------ firewall: put to work, managed
@pytest.mark.parametrize("q", ["how do i turn on ufw without locking myself out of ssh", "enable ufw", "activer le pare-feu ufw sans me couper ssh", "If I run ufw enable over ssh am I gonna lock myself out??"])
def test_the_firewall_is_enabled_with_ssh_let_in_first(brain, q):
    got, text = said(brain, q)
    assert got == "calculated" and text.index("ufw allow 22/tcp") < text.index("ufw enable"), text


@pytest.mark.parametrize("q", ["enable ufw and allow 80", "turn on ufw but only for eth1"])
def test_what_is_said_beside_it_is_not_dropped(brain, q):
    assert "ufw enable" not in said(brain, q)[1]


@pytest.mark.parametrize("q, words", [
    ("how do i delete ufw rule number 4 without resetting everything?", ["ufw status numbered", "ufw delete 4"]), ("Comment voir les règles nftables avec les numéros pour en supprimer une ?", ["nft -a list ruleset", "handle NUMÉRO"]),
    ("firewall-cmd --add-service=http worked yesterday but after reboot its gone??", ["--runtime-to-permanent", "--permanent"]), ("How do I check which firewalld zone eth1 is actually in?", ["--get-zone-of-interface=eth1"]),
    ("J'ai ajouté une règle avec iptables et elle a sauté au redémarrage, comment la rendre persistante sous Debian ?", ["netfilter-persistent save"]), ("How can I see the packet counters for each rule in an nftables chain?", ["counter"])])
def test_a_firewall_is_managed_with_its_own_commands(brain, q, words):
    got, text = said(brain, q)
    assert got == "guided" and all(w in text for w in words) and "Source" in text, text


@pytest.mark.parametrize("q", ["how do I delete a firewall rule", "remove the ufw rule for port 80", "convert my iptables rules to nftables and keep them after a reboot", "how do I count packets in tcpdump"])
def test_no_command_for_a_tool_nobody_named_nor_for_another_question(q):
    assert not (r := exercise(q, [], Tools(), None)) or r.method != "firewall manual"


def test_every_gesture_has_its_manual_in_both_languages():
    for act, tools in manage.table().items():
        assert act in manage.SAYS and act in [a for a, _ in manage.ACTS]
        for e in tools.values():
            assert e["commands"] and set(e["read"]) == {"EN", "FR"} and e["source"].startswith("https://")


# ------------------------------------------------------------------ a rule that opened one network too many
@pytest.mark.parametrize("q", ["quelle commande ufw pour autoriser le port 8123 juste depuis le réseau de la maison 10.8.0.0/24 ?", "with ufw, allow port 8123 only from my home network (10.8.0.0/24)", "ufw: allow 8123 only from the local network, 10.8.0.0/24"])
def test_a_network_named_and_given_is_one_network(brain, q):
    got, text = said(brain, q)
    assert got == "calculated" and "10.8.0.0/24" in text and "192.168" not in text, text


def test_friends_are_a_purpose_or_a_limit(brain):
    got, text = said(brain, "how do i open port 25565 so my friends can join my minecraft server")
    assert got == "calculated" and "ufw allow 25565/tcp" in text and "router" in text
    assert said(brain, "open port 25565 only for my friends")[0] == "clarify"


@pytest.mark.parametrize("q, source", [("ufw command to let only 10.0.5.12 ssh into my pi?", "10.0.5.12"), ("autorise ssh depuis 10.0.5.12 seulement sur mon nas avec ufw", "10.0.5.12")])
def test_the_machine_the_rule_is_for_is_no_unknown_word(brain, q, source):
    got, text = said(brain, q)
    assert got == "calculated" and f"ufw allow from {source} to any port 22" in text, text


def test_a_machine_that_comes_in_is_asked_about(brain):
    assert said(brain, "with ufw let my nas ssh in")[0] != "calculated"  # who comes in is not said by an address: never opened to all


# ------------------------------------------------------------------ Docker, the router, names, a VPN
@pytest.mark.parametrize("q, words", [
    ("my compose has 9443:443 on 192.168.1.10, what url do I open on my phone?", ["In the browser, if it is a website: `https://192.168.1.10:9443`"]),
    ("dans compose j'ai mis 8080:80, quelle adresse j'ouvre dans le navigateur ?", ["Dans le navigateur, si c'est un site : `http://localhost:8080`"]),
    ("I did docker run -p 8080:80, can anyone on my network see the site now?", ["**Yes**", "every address of the machine", "-p 127.0.0.1:8080:80"]), ("Docker says 0.0.0.0:8080->80/tcp, can everyone on my wifi hit that?", ["**Yes**"]),
    ("docker run -p 127.0.0.1:8080:80 nginx, can my phone reach it?", ["**No**"]), ("j'ai lancé docker run -p 8080:80, est-ce que mon voisin peut y accéder ?", ["**Oui**"]),
    ("Why is my Docker published port reachable from another machine even though ufw says deny incoming?", ["do not go through ufw", "DOCKER-USER"]), ("how do i publish a container port on localhost only", ["docker run -p 127.0.0.1:8080:80"]),
    ("why cant my docker container resolve the other container by name they're on the same host", ["docker network create"]),
    ("why does the server work with my private ip but not my public one when im at home?", ["NAT loopback"]), ("i can ping 192.168.0.10 but not the hostname why", ["the name does not resolve", ".local"]),
    ("J'arrive à joindre mon NAS par son IP mais plus avec son nom, c'est les DNS ?", ["le nom qui ne se résout pas"]),
    ("My home network and the office VPN both use 10.0.0.0/24. Is there a way around that?", ["never enters the tunnel"])])
def test_two_facts_that_prove_a_third(brain, q, words):
    got, text = said(brain, q)
    assert got == "guided" and all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [("My router's WAN IP is 10.24.8.15, will port forwarding work?", ["**No, not on this router alone**", "RFC 1918"]), ("My router's WAN IP is 100.72.3.4, can I host a server?", ["RFC 6598", "CGNAT"]),
                                      ("How do I tell if my router's behind another router? The WAN IP starts with 10.", ["**Yes, there is another NAT in front**"])])
def test_the_address_of_the_router_says_whether_a_forward_is_enough(brain, q, words):
    got, text = said(brain, q)
    assert got == "calculated" and all(w in text for w in words), text


def test_a_public_address_proves_nothing_against_a_forward(brain):
    assert "not on this router" not in said(brain, "My WAN IP is 203.0.113.9, can I host a server?")[1]


def test_file_sharing_is_what_a_nas_does_at_home(brain):
    assert "**Yes, provided" in said(brain, "My NAS has port 445 open on the LAN, is that normal?")[1]
    assert "**No**" in said(brain, "Is it ok to leave port 445 open to the internet?")[1]


def test_a_message_that_says_what_failed_is_no_rule_to_write(brain):
    got, text = said(brain, "ssh: connect to host 192.168.1.50 port 22: Connection refused — is that a firewall thing?")
    assert got == "sourced" and "What this message rules out" in text


# ------------------------------------------------------------------ subnets, as people say it
@pytest.mark.parametrize("q, words", [
    ("how many usable ips in a /27 and how do you work it out", ["**30**"]), ("can you really put two routers on a /31?", ["**Yes**", "RFC 3021"]), ("is a /28 enough for 20 devices?", ["**No**", "**14**", "**/27**"]),
    ("can I put 30 machines in a /27?", ["**Yes**", "router takes one"]), ("est-ce que 70 postes tiennent dans un /26 ?", ["**Non**", "**62**", "**/25**"]), ("un /26 ça fait 62 ou 64 machines du coup ?", ["**62 machines**"]),
    ("Avec un /26 est-ce que 192.168.10.64 est une adresse que je peux donner à mon PC ?", ["**Non**", "adresse de réseau"]), ("is 192.168.10.70 usable in a /26", ["**Yes**", "192.168.10.64/26"]),
    ("En IPv6 je peux supprimer les zéros où exactement dans 2001:0db8:0000:0042:0000:0000:0000:0007 ?", ["2001:db8:0:42::7"])])
def test_subnets_as_people_say_it(brain, q, words):
    got, text = said(brain, q)
    assert got == "calculated" and all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [("what runs on udp 5353", ["mDNS"]), ("is it bad to have 5432 open on my dev machine", ["From the internet: close it"]), ("Comment vider le cache DNS sous Windows sans redémarrer ?", ["Clear-DnsClientCache"]),
                                      ("How do I find out which DNS server my linux box is asking?", ["resolvectl status"]), ("Is there a way to see what process owns port 9090 without installing anything?", ["ss -ltnup 'sport = :9090'"])])
def test_ports_and_commands_as_people_say_it(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [
    ("My database is listening on 0.0.0.0:3306 but I haven't forwarded any ports, who can reach it?", ["every IPv4 address", "port 3306", "no port is forwarded"]),
    ("My app listens on 127.0.0.1:8000, can other machines reach it?", ["the machine itself only"]),
    ("Does [::]:80 mean the web server accepts IPv4 connections too?", ["IPv4 is taken too, unless told otherwise", "bindv6only"]),
    ("If my app listens on [::]:3000 does that include IPv4 clients on Linux?", ["IPv4 is taken too, unless told otherwise"]),
    ("ss shows [::]:80, does it accept IPv4 too?", ["IPv6 only"]),
    ("C'est quoi la différence entre 0.0.0.0:80 et 127.0.0.1:80 ?", ["toutes les adresses IPv4", "la machine elle-même seulement"])])
def test_an_address_says_who_reaches_the_program(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


@pytest.mark.parametrize("q", ["j'ai 0.0.0.0 comme adresse sur mon pc", "What does the route 0.0.0.0/0 mean?", "allow 443 from 0.0.0.0/0 with ufw"])
def test_an_address_nobody_listens_on_is_left_alone(q):
    from vint.family import fold
    from vint.host import listening
    assert listening.read(fold(q)) is None


@pytest.mark.parametrize("q, words", [
    ("In docker run -p 8080:80 which port do I put in the browser?", ["it is port 8080", "http://localhost:8080"]),
    ("Dans mon compose j'ai mis 3001:3000 mais le site répond pas sur le port 3000 de l'hôte, pourquoi ?", ["c'est le port 3001", "http://localhost:3001"]),
    ("Does EXPOSE 3000 in a Dockerfile actually open the port on my machine?", ["**No**", "does not publish it"])])
def test_which_side_of_a_docker_port(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [
    ("Avec firewalld, comment autoriser le service http uniquement dans la zone interne ?", ["--zone=internal --add-port=80/tcp", "--reload"]),
    ("With firewalld, how do I allow 8080/tcp in the work zone?", ["--zone=work --add-port=8080/tcp"]),
    ("comment voir les regles ufw avec les numeros ?", ["sudo ufw status numbered"]),
    ("How can I print all my nftables rules with their handles?", ["sudo nft -a list ruleset"]),
    ("I did firewall-cmd --add-port=25565/tcp and it worked until I rebooted, what did I miss?", ["--runtime-to-permanent"]),
    ("whats the ufw comand to allow 443 from 192.168.1.0/24 only?", ["sudo ufw allow from 192.168.1.0/24 to any port 443 proto tcp"]),
    ("Je voudrais bloquer les connexions entrantes par défaut avec nftables, comment garder l'accès SSH depuis 10.0.0.0/8 ?", ["ip saddr 10.0.0.0/8 tcp dport 22 accept", "drop"])])
def test_firewall_questions_as_they_are_asked(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [
    ("Quel masque pour 60 postes et 3 serveurs ?", ["255.255.255.128"]),
    ("smallest subnet for 30 PCs and 5 printers?", ["35", "/26"]),
    ("Quel est le plus petit sous-réseau possible pour une salle de 30 postes avec une imprimante et un routeur ?", ["**32** (30 + 1 + 1)", "/26"]),
    ("Quel masque pour 60 postes derrière un routeur ?", ["/26"]),
    ("Est-ce que 192.168.0.127 est une adresse valide pour un PC avec un masque /25 ?", ["**Non**", "diffusion"]),
    ("My home LAN and the remote LAN both use 192.168.1.0/24, is that why I can't reach the file server over the tunnel?", ["at both ends", "never enters the tunnel"])])
def test_every_device_is_counted_and_no_range_is_a_machine(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


# ------------------------------------------------------------------ what a review by Codex found in the first draft
@pytest.mark.parametrize("q, never", [
    ("With firewalld, how do I allow 443/tcp but deny 22/tcp in the public zone?", "--add-port=22"),
    ("With firewalld, how do I allow 8080/tcp only from 2001:db8::1 in the public zone?", "--add-port=8080/tcp\n"),
    ("How do I insert an iptables DROP rule at line 3 in FORWARD?", "iptables -D"),
    ("How do I keep a firewalld rule only until reboot?", "--runtime-to-permanent"),
    ("How do I count packets in nftables?", "sudo nft add rule"),
    ("How do I see the packet counters in iptables?", "\nsudo iptables -Z"),
    ("Can I forward a port from my public WAN IP to 192.168.1.50?", "not on this router alone"),
    ("Can I route both TCP and UDP to 10.0.0.0/24 through my VPN?", "at both ends"),
    ("ufw command to let only 10.40.2.18 get to my postgres on 5433?", "5432"),
    ("Can I turn ufw on over ssh if ssh is on port 4822 and there's no one at the office till Monday?", "acceptable"),
    ("`161/udp open|filtered snmp` does the | mean it couldn't tell or are both true", "average"),
    ("iptables -A INPUT -s 10.23.0.0/16 -j ACCEPT did nothing, could it be the DROP a few lines up?", "iptables -D")])
def test_no_command_and_no_claim_beside_the_question(brain, q, never):
    text = said(brain, q)[1]
    assert never not in text, text


@pytest.mark.parametrize("q, words", [
    ("How do I enable ufw with SSH only from 10.0.0.5 without losing access on port 2222?", ["sudo ufw allow from 10.0.0.5 to any port 2222 proto tcp"]),
    ("How do I enable ufw without locking myself out, ssh is on port 2222?", ["sudo ufw allow 2222/tcp"]),
    ("delete rule 4 of the FORWARD chain with iptables", ["sudo iptables -D FORWARD 4"]),
    ("How do I save my nftables rules?", ["test -s rules.new", "nft -c -f rules.new"]),
    ("ufw command to let only 10.40.2.18 get to my postgres on 5433?", ["from 10.40.2.18 to any port 5433 proto tcp"]),
    ("How do I put the USB ethernet adapter in the internal zone and leave the laptop wifi in public with firewalld?", ["--zone=internal --change-interface=INTERFACE"]),
    ("ufw status me sort ALLOW Anywhere et juste en dessous pareil avec (v6) j'ai ouvert 2 fois ?", ["Rien n'est ouvert deux fois"]),
    ("je voudrais bloquer 192.168.50.63 sauf que j'ai déja autorisé tout le 192.168.50.0/24 dans ufw, quelle commande passe en premier", ["la première qui correspond décide", "ufw insert 1"]),
    ("iptables -A INPUT -s 10.23.0.0/16 -j ACCEPT did nothing, could it be the DROP a few lines up?", ["the first rule that accepts, drops or rejects", "-I INPUT 1"]),
    ("Does iptables read the rules top to bottom or does the most specific one win?", ["read from the top", "the first rule that"]),
    ("why does ufw status show all my rules twice with (v6) at the end", ["Nothing was opened twice"]),
    ("J'ai une règle entrante qui autorise le port 9100 et une autre qui bloque tout pour l'appli, laquelle gagne ?", ["Ça dépend du pare-feu", "Windows"])])
def test_the_command_holds_all_that_was_said(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [
    ("With Docker 27 and -p 127.0.0.1:8080:80, can a host on the same switch reach it?", ["older than 28.0.0"]),
    ("Is `EXPOSE 1883` enough if the only thing talking to the broker is another container in the same compose project?", ["no port has to be published"]),
    ("mon conteneur arrive à joindre la base par son nom mais depuis mon mac le nom existe pas, normal ça", ["**Normal**", "localhost:5432"]),
    ("dans docker desktop je vois 32781 → 80/tcp c'est lequel que je dois ouvrir sur la box ?", ["c'est le port 32781"]),
    ("J'ai mis `-p 19132:19132` pour Minecraft Bedrock et personne arrive à rejoindre, il manque le udp quelque part ?", ["il manque `/udp`", "19132:19132/udp"]),
    ("Comment publier le port de mon conteneur uniquement sur 10.9.4.12 et pas sur la deuxième carte réseau ?", ["-p 10.9.4.12:8080:80"]),
    ("What do I put in AllowedIPs if I only want the backup server at 172.27.8.14 to go through the tunnel?", ["AllowedIPs = 172.27.8.14/32"]),
    ("WAN address on the mesh router is 192.168.0.24 and my gaming pc is 192.168.68.112, do i need to forward on the ISP box too?", ["not on this router alone", "192.168.0.24"]),
    ("Friends can join my server but I can't use the same address from the room next door, is that a port forwarding thing", ["NAT loopback"]),
    ("is `2001:db8:31::7:0:2` the same as `2001:db8:31:0:0:7:0:2` or did i lose a zero", ["**Yes**"]),
    ("is 2001:db8::1:0 the same address as 2001:db8::1 ?", ["**No**"]),
    ("ça se note comment dans le navigateur 2001:db8:42::15 avec le port 8096", ["http://[2001:db8:42::15]:8096/"]),
    ("is opening 3389 to the internet a bad idea?", ["**Yes", "RDP"]),
    ("What subnet mask for a router, 29 PCs and a printer?", ["31", "/26"]),
    ("I need 3 networks for 46 tills, 12 office PCs and 6 cameras. How would you chop up 192.168.77.0/25 and still leave room for the gateways?",
     ["46 hosts: **192.168.77.0/26**", "12 hosts: **192.168.77.64/28**", "6 hosts: **192.168.77.80/28**", "for its gateway"]),
    ("Pour mettre 300 tablettes sur le wifi de l'école un /23 ça passe ou faut compter les bornes aussi ?", ["**Oui**", "510"]),
    ("j'ai 255.255.252.0 dans les réglages de la box ça fait combien en / machin", ["/22"]),
    ("`22/tcp filtered ssh` ça veut dire que ssh tourne mais que mon mot de passe est faux ?", ["pare-feu"]),
    ("ça veut dire quoi cette ligne `5900/tcp open vnc` sur le mac du salon ?", ["VNC"])])
def test_what_beginners_meet(brain, q, words):
    text = said(brain, q)[1]
    assert all(w in text for w in words), text


def test_a_long_run_of_spaces_is_read_at_once():
    import time
    from vint.solve import plan
    t0 = time.time()
    plan.inventory("- 1" + " " * 256 + "?")
    assert time.time() - t0 < 0.5


@pytest.mark.parametrize("q, words", [
    ("can I open minecraft port 25575 to the internet?", ["**No**", "RCON"]),  # each of these was judged as the game, the sync or the voice server itself
    ("Est-ce risqué d'ouvrir Syncthing (port 8384) sur Internet ?", ["**Oui**", "interface web"]),
    ("is it safe to expose teamspeak port 10011 to the internet?", ["**No**", "ServerQuery"]),
    ("can I open minecraft port 25565 to the internet?", ["**Yes**"]),
])
def test_the_port_says_which_service_of_the_product_is_meant(brain, q, words):
    got, text = said(brain, q)
    assert got == "judged" and all(w in text for w in words), text


@pytest.mark.parametrize("q, words", [
    ("jellyfin port 8096 open to the internet, is that ok?", ["**Yes, provided you limit who can reach it**"]),
    ("docker registry port 5000 open to the internet, ok?", ["**No**", "Docker registry"]),
    ("port 8096 open, is that bad?", ["**It depends on where it can be reached from.**"]),
])
def test_one_port_in_a_sentence_is_no_scan(brain, q, words):
    got, text = said(brain, q)
    assert got == "judged" and all(w in text for w in words), text


def test_three_ports_in_a_sentence_are_a_scan(brain):
    assert said(brain, "port 22 open port 80 open port 3306 open, what should I fix first?")[0] == "calculated"


def test_a_ping_too_long_in_ipv6_counts_its_own_header():
    from vint import solve
    r = solve.solve("ping -M do -s 1400 2001:db8::1 local error: message too long, mtu=1420", lang="en")
    assert "1372 bytes at most" in r.statements[0].text if hasattr(r, "statements") else "1372" in str(r)
    assert solve.solve("udp sendmsg: message too long, mtu=1400", lang="en") is None  # another program: no ping to resize
