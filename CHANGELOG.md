# Changelog

Vint's language model is not released: these are the states of the code.

## Unreleased

- With Internet access on, Astral and Zenith search the web themselves, read the pages
  they choose and cite them. An answer that read pages without citing any lists them.
- Nothing leaves without your word: with Internet access on, Vint shows the exact words it
  wants to send and where they would go, and waits for a yes. A no, or two minutes without
  an answer, and the answer is written without the Internet. In a terminal it asks too;
  for scripts, `--send-searches` sends without asking, and without it nothing is sent.
- A filter still refuses, before you even see it, a search in which it recognises an
  address, a machine's name, a person's, a path, a code or a password. It reads sentences
  and can miss some: read a search before you accept it.
- Online lookups: quotes around a name no longer count as a request to search it, and a
  machine's name such as `SRV-294` no longer leaves with the public words next to it. Every
  search, those Vint makes on its own included, is read against the whole conversation
  first. If you used Internet access with such names in your questions, the local log
  (`~/.cache/vint/online-log.jsonl`) shows what was sent.
- Online lookups: a page is opened only at an address of the public Internet, never through
  a proxy, and an answer that read the web is never called verified: at best, nothing
  contradicts it.
- The privacy page of the local chat said that no third-party model was used. Astral and
  Zenith write with an open model, Qwen, on your machine: the page now says so.

## 3.4.0 - 2026-12-28

The first version with work from other people. Thank you all three!

- Vint reads the output of `lsof -nP -iTCP -sTCP:LISTEN`, the open ports of a Mac.
  Contributed by @ZweeTy23 (#89).
- An error message copied from a terminal, with its colour codes, line breaks and extra
  spaces, finds its card. Contributed by @Vignex-tech (#92).
- Two more error messages are explained: `413 Request Entity Too Large` (#90) and
  `Connection reset by peer` (#107). Contributed by @YousufJumani.
- Two more notions: the MAC address (#134) and the router (#140). Contributed by @Vignex-tech.
- The questions people ask most now have an answer: 31 new cards (open a port, block an
  address, is this port open, a fixed address, change the DNS server, connect with SSH and put
  a key on the server, first steps on a new server, start with WireGuard, a VPN at home, host a
  Minecraft server, HTTPS with Let's Encrypt, scan one's own network, reset a router, a good
  ping and how to lower it...) and 11 new definitions (latency, jitter, bandwidth, PoE...).
- Typed as in a search engine, `open a port on linux` or `scan my network` is read as a
  question: no question mark or question word needed.
- A range of ports, `ufw allow 8000:8100/tcp`, and what goes out, `ufw deny out 25`, are
  written for each firewall. A range without its protocol is asked about, and a range that
  holds the port of a database or of remote desktop says so.
- `ufw allow nginx` opens 80 and 443, and `open jellyfin to the internet` is understood.
- `what is a firewall` no longer shows how to list the rules of this one.
- A card that takes a port as its example says so (`example_value`): asked about port 443, it
  no longer answers with the command for 8080.
- `how many ips in a /24` is counted like `how many addresses`.
- Two reviews read the new cards in both languages and ran 368 sentences on them. About 50
  statements were made exact, what can cut you off is said before the command, and 75
  questions that share the words of a card and ask something else are kept apart, each with
  a test.
- Fixed: a fifth review ran 930 firewall requests, 620 of them the plain sentences of a real
  need. `What port should I open for SSH only from 10.1.4.9?` went to another reader, which
  opened it to everyone: it now keeps the address, and never writes a rule wider than what is
  said. `Which port for WHM?` listed the six ports of its card. `TeamSpeak 3 server` opened
  port 3, and `teamspeak udp` its TCP port in UDP. Two versions of a system in one sentence
  are two machines, and the answer says so.
- Opening a database, Docker or an administration page to everyone is said first, with the
  reason: `ufw allow docker` gives root to whoever reaches the machine.
- A service is opened on what it needs, and closed on all it has: `allow cups` leaves out the
  UDP port of its discovery, `block valheim` closes both ports.
- `close all but ssh` with ufw no longer touches what goes out. With nftables, a new rule goes
  ahead of those of an earlier request.
- Eight more ordinary sentences are answered, such as `open port 30120 for both TCP and UDP`.

## 3.3.1 - 2026-12-28

- Firewall requests now have two readers (`vint/host/strict.py`). A third review of
  722 requests, made to be hard, got commands for 458 of them, and 165 were wrong:
  `allow ssh if mysql is blocked` opened both. The first reader passes over the words it
  thinks change nothing, and no list of such words is ever right. The second one stops at
  any word it does not know and at any turn that is not written down with its meaning.
  Commands are given only when both find the same rules; otherwise the request is
  asked again. The 27 forms of that review are all asked again now.
- Fixed: a fourth review, of 440 requests, looked for what the two readers share, and
  found 50 clear errors there. `pop3s` opened the port of `imaps`, since both are on one
  card: each name now has its own port, and a name that stands for several (Valheim,
  TeamSpeak) is asked about, with its ports. `le port 5432 de 10.0.4.10` took the server
  for a client. Two firewalls, two systems or two machines in one sentence got the rules
  of one. An address let in from a refused network stayed refused. DNS moved to another
  port lost UDP. Nine ordinary sentences that were asked again are now answered.
- Fixed: about 240 more firewall sentences, written by hand after 3.3.0, showed nine
  forms still misread. `ni A ni B ne doivent accéder à ssh` let both in; `A may reach
  ssh, B may not` refused both; `A can only use ssh` limited who may use ssh, not
  what A may do; `allow web traffic, ssh only from A` forgot the web; `ssh on my web
  server` opened port 80 too. What can be read two ways is now asked again.

## 3.3.0 - 2026-12-28

- **Vint in your browser**: https://nycolazsec.github.io/vint/. The local page and
  the exact engines, run inside the page with Python for browsers (`site/`,
  `vint/browser.py`): no server, no account, and no other site contacted. A link
  can hold its question: `#q=What+is+NAT%3F`.
- A range without some others: `AllowedIPs for everything except 192.168.1.0/24`,
  `exclude 10.1.0.0/16 from 10.0.0.0/8`, in IPv4 and IPv6. The shortest list of
  blocks, computed two ways, and what it changes for WireGuard.
- 220 questions people often ask, one card each, with its official pages
  (`vint/data/questions`): two programs on one port, a forwarded port that
  still looks closed, ping that works when SSH does not, port 25 blocked by the
  provider, speakers that vanish behind a VLAN. When none answers, the closest
  ones are offered, found by the words they share and by how much of the card fits. See CONTRIBUTING to add yours.
- A plain page for each question, word and error message, in English and in French,
  with its sources and a link to correct it (`site/pages.py`):
  https://nycolazsec.github.io/vint/questions/. No script needed to read them.
- A page for each of 215 services with a usual port, from FTP to Minecraft: whether
  it may be open to the internet, why, and the command that opens it, limits it or
  avoids opening it (`site/ports.py`): https://nycolazsec.github.io/vint/ports/.
- Each page ends with the words, services and questions it is close to.
- Small sums with every value in the question (`vint/solve/figures.py`): an
  address inside or outside a DHCP range, equal subnets, two networks in one
  block, path MTU from a ping, UDP datagrams, PoE budget, SNR, lost dBm, the
  smallest possible ping over a distance, reverse DNS zones, `180 MB/s` against
  a 2 Gb/s line.
- More of them, of everyday life (`vint/solve/daily.py`): the 10th address of a
  subnet, how long a full upload queue makes everyone wait, whether 24 cameras fit
  on one link, which inside port a forwarded range reaches, both ends of a /30, how
  long an old DNS answer can stay, minutes of downtime for 99.9 %. Each one says
  nothing when a number of the question is left over, or a word it does not know.
- Fixed: `MTU 1500, no options, TCP header 20 bytes` gave 1440 instead of 1460; a
  machine's own address, written again by `ip route get`, was read as a second
  machine; a long question could be answered by "the model's files are missing"
  when nobody had asked for that model.
- Fixed: `allow everyone but 192.0.2.9 to ssh` let that address in instead of
  keeping it out, when the service came after the exception. A second reader then
  wrote 341 requests: 269 got commands, 81 of them did something else than asked
  ("nobody but", "don't", "from outside", two services with two addresses, `open
  ssh and udp port 51820`...). The 18 causes are fixed, one test each
  (`tests/test_ask_direction.py`). A sentence that can be read two ways is asked
  again, and no service or address you name can be missing from the rules.
- Fixed, second reading: 601 more requests, 420 got commands, 138 of them wrong, from
  28 other causes ("nobody else", "that port", a range of addresses, two requests
  joined by "and"). All are fixed. Requests whose meaning is known are now also made
  by the thousand (`tests/test_ask_meaning.py`): on 160,000 of them, no command did
  something else than asked, and about one in three was asked again. **Look again at a
  firewall rule you copied from version 3.2.0 or earlier.**
- Everyday sums (`vint/solve/sums.py`): milliseconds per tick, upload for 16
  players, disk space for cameras, packet loss, availability, ports in a range,
  when a cached DNS answer or a lease ends, the MTU left inside a tunnel, which
  of two routes wins, two addresses that cannot see each other.
- A line of `ss` or `netstat` pasted with a question: who can reach that port,
  and what it is for. The same for a `[UFW BLOCK]` line of the log: who tried,
  which number is the port, and the rule to write, or why to leave it blocked.
- `Which ports do I open for a Valheim server?`: the ports, their protocol,
  and where to open them; for a database, why not to.
- `How do I forward port 25565 to 192.168.1.20?`: the line to write in the router,
  the firewall commands and how to test (`vint/host/forward.py`). A service that has
  to stay off the internet is not forwarded: a tunnel is given instead. A request
  to disable, to limit to some addresses or to use SSH's own forwarding never gets
  these steps, and every port of the question is accounted for.
- Blocks of addresses (`vint/solve/blocks.py`): the third /26 of a /24, the last /64
  of an IPv6 prefix, the mask for 500 equal networks, the longest common prefix, an
  address no machine can have, the largest ping for an MTU, the other end of a /30,
  the blocks that make exactly a range, both ends of a network, a room of 30 plus
  its gateway.
- `Should I expose port 5432?`, `expose jellyfin or use a VPN?`: a verdict.
- `How does NAT work?`, for each word of the glossary.
- About seventy lines of the service dictionary corrected after a second reading
  (ports, exposure, advice), and thirty-four question cards.
- Two different ranges that overlap across a VPN, and which machines are lost.
- 18 more services in the dictionary, taken from tcpcat, and 34 that people host at
  home, each port read in the program's own documentation: Keycloak, qBittorrent,
  Emby, Sunshine, Paperless-ngx, UniFi, Authentik, Homebridge.
- Eighty points of a review by Codex applied: cards that answered the question next
  door, sums that passed over a number, a percent sign or a second network. Each
  has its test.
- Without the model, NumPy and the tokenizer are no longer loaded.
- Fixed: `-p 127.0.0.1:8000:80` was said to be reachable from other devices;
  a too long IPv6 ping was counted with the IPv4 header; pieces of a name such as
  `db_prod` could be proposed for a web search.
- Fixed in the page: a password or a token could survive in the title of a
  conversation; an address quoted from a pasted scan became a link in the
  answer; the classic mode failed when there is no model.
- Fixed: "jellyfin port 8096 open to the internet, is that ok?" was read as a scan of
  one line; it now gets a yes or a no. And "Minecraft port 25575" was judged as the
  game, when that port is its remote console.
- Fixed: a program listening on `127.0.0.1` was said to be on an address no
  machine can use; `192.168.1.250` was read as a mask next to a /23; `docker run
  -p 80:80` was answered as if it opened Docker's own API; `EXPOSE 8080` was
  answered with port 3000; an Ethernet cable was taken for the EtherNet/IP
  industrial protocol; dynamic DNS was judged as a DNS server; "sauf que" (but)
  took one address out of another.

## 3.2.0 - 2026-12-28

**It answers the first questions people ask**
- A glossary (`vint/data/terms`, one file each): 23 notions, from NAT and VLAN
  to AllowedIPs, each with an example, what people confuse it with and its
  official source. `TCP vs UDP` gives both.
- Docker: who reaches a published port, why ufw does not stop them, which
  number of `8080:80` is the machine's, what `EXPOSE` does not do, the missing
  `/udp`, why a container cannot find another by its name.
- What an address lets in: `0.0.0.0:3306`, `127.0.0.1:8000`, `[::]:80`, `*:22`.
- Managing a firewall that is already there, for ufw, firewalld, nftables,
  iptables and Windows: which rule wins, number the rules, delete one, keep them
  after a reboot, count, log, open a port in one firewalld zone. Each command
  comes with its manual (`vint/data/firewall.json`).
- Routers: a WAN address that nobody can reach (CGNAT, double NAT), a server
  that answers from outside but not from home, the same range at both ends of
  a VPN, a machine that answers by address but not by name.
- What to write in `AllowedIPs`, how to type an IPv6 address in a browser,
  whether two IPv6 addresses are the same one.
- Turning ufw on lets SSH in first, on the port and from the address you gave.

**It says less when it is beside the point**
- A service or an address that is only named on the way to another question no
  longer gets its card quoted as the answer.

**Fixed**
- "A mask for 60 workstations and 3 servers" counted the servers only. Every
  device of the sentence is counted now, "a printer and a router" included.
- "Let 10.40.2.18 get to my postgres on 5433" opened 5432 too.
- "My home network 10.8.0.0/24" also let 192.168.1.0/24 in.
- "Is 192.168.0.127 valid with a /25 mask?" was read as a question about the
  mask.
- A network's range is no longer checked as if it were a machine's address.

## 3.1.0 - 2026-12-28

**It runs without a model**
- A fresh clone answers: subnets, firewall rules, verdicts, scans, network
  maps and troubleshooting never needed the model, and no longer wait for it.
  What does need one is said, not guessed.
- Error messages have their own dictionary (`vint/data/errors`, one file each):
  what a message proves, what it rules out, what to check.
- Rows of devices ("internet - firewall - switch"), lists of ports ("open
  ports: 22, 80"), "is this address in that network?" and "divide" are read.
- A scan is one text, however it comes: `nmap -sV HOST | vint "What should I
  fix first?"`, `vint < scan.txt`, or pasted into the conversation.
- A port alone ("what is on port 7000?") names what is usual there, and says
  that the number does not prove what answers.
- The MTU said to be a tunnel's own ("WireGuard MTU 1420") no longer has the
  tunnel's overhead taken off a second time.

**Its page is closed to other sites**
- The local server refuses a request sent by another site or under another
  name (DNS rebinding), and limits the size and the number of requests.
- Traces of what was asked are off unless you turn them on.

**Its SSH steps are safer**
- Moving SSH keeps both ports until the new one works; only `authorized_keys`
  is ever copied; a rule that keeps SSH to the machine itself says first that
  it closes your way in.

**It reads better what you ask of your own machine**
- Firewall requests (ufw, firewalld, iptables, nftables) are read with a
  closed vocabulary. A word that is not understood is asked back: no command
  is written on a guess. The rules are tried on a simulated firewall before
  they are shown, and a request that would close your own SSH says so first.
- What it cannot see from where it is (who is connected, what is running) it
  says it cannot see, with the command that shows it.
- Its rules answer only what they read whole. "Les logs du boot d'avant" is no
  longer taken for failed logins, nor a PostgreSQL role for a firewall: with
  words left that no rule knows, the open model reads the question.
- "Open to all", "from anywhere", without TLS, anonymous or with a shared
  password now count in a verdict. The open model may add to a verdict, never
  turn it over.
- "Passer SSH du 22 au 2228" gives the steps that keep the old way in until the
  new one works.
  It moves back to 22 as well, and a limit ("only from
  192.0.2.1") goes into the rule; one it cannot read gives no command.
- "UFW is enabled, deny SSH" closes SSH, and says so first: the order was read
  as part of the state. Only TCP rules count for SSH.
- A stolen or leaked key or password counts in a verdict, with what to do first.

**It says what is proven**
- "Verified" now means that a source says the sentence, not that a tool ran.
  The page shows, sentence by sentence, the source's own words.
- In Auto, an answer of Vint's own model that nothing proves is handed over to
  the open model when it is installed, and the page says which one wrote what
  is shown. Its draft is shown as it is written, marked as
  not checked yet.

**It writes and reads better**
- The article about the subject is read before the ones that only mention it,
  whichever words were used ("c'est quoi un commutateur", "wifi 7", "NAT").
- The open model no longer stammers or cuts words ("généralement
  généralement", "ce mécan permet"): 85 tokens of its vocabulary are damaged,
  and they are never written ([docs/ENGINES.md](docs/ENGINES.md)).
- An acronym means what most articles say it means: SMB is Server Message
  Block, NAS a network storage; and SSID, CIDR, DSCP or VLSM, which have no
  article of their own, are read where they are spelled out.
- The open model thinks before it writes, in Auto too: without, it said "no"
  and then showed how. An answer takes about twenty seconds instead of ten.
- The commands it writes are read against what you asked: "only on this
  machine" sends back `-p 3000:8080` or a web server open to the network.
  Each published port is read by itself, in a compose file too. The model is
  told beforehand how such a program listens; when its command still does not do
  what you ask, the answer starts with that.
- It helps with everyday computing (phones, applications, backups), and says
  hello like anyone would. Networks and security stay its field.
- The time limit of a profile holds for the whole answer, and Auto gives the
  open model 90 seconds at most, loading
  included. "Vérifier mon certificat" no longer goes to
  the slowest profile, which compares sources.
- An answer the sources do not fully back says how many of its sentences they
  do back.
- With the network off, each lookup says "offline, nothing sent", instead of
  showing the name of a site as if it had been asked.
- A long answer is shown from its first line, where a warning is.

**It knows more**
- 80 more services (Proxmox, LDAP, NTP, DHCP, Jellyfin, WinBox, Zabbix...),
  each with the official page that documents its ports.

**It has a face**
- Vint is a plush cat whose three dots say how sure it is:
  [docs/CHARACTER.md](docs/CHARACTER.md).

## 3.0

- Astral and Zenith write with an open model, Qwen3.5-9B, run on the machine
  ([docs/ENGINES.md](docs/ENGINES.md)).
- Vint Atlas: networks drawn and computed ([docs/ATLAS.md](docs/ATLAS.md)).
