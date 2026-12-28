# Changelog

Vint's language model is not released: these are the states of the code.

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
