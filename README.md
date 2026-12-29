<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/vint-logo-white.png">
    <img src="assets/vint-logo.png" alt="Vint" width="260">
  </picture>
</p>

<p align="center"><b>Ask your terminal about networks, firewalls and open ports. It computes the answer instead of guessing it.</b><br>
Offline, in milliseconds, in English and French. The network and security assistant of <a href="https://github.com/NycolazSec/tcpcat">tcpcat</a>.</p>

<p align="center"><b><a href="https://nycolazsec.github.io/vint/">Try it in your browser</a></b>: nothing to install, no account, and nothing you type leaves the page.</p>

<p align="center">
  <a href="https://github.com/NycolazSec/vint/actions/workflows/tests.yml"><img src="https://github.com/NycolazSec/vint/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/ready%20to%20try-no%20model%20needed-brightgreen" alt="ready to try, no model needed">
</p>

<p align="center"><img src="assets/demo.gif" alt="Vint in a terminal: a subnet split, a firewall rule simulated before it is shown, a verdict on Redis, and the reading of a 502 error" width="860"></p>

## Try it in your browser

**[nycolazsec.github.io/vint](https://nycolazsec.github.io/vint/)**: the program itself runs
inside the page (about 11 MB the first time), with no server and no account. The
questions of the table below open there with their answer, and
[each question](https://nycolazsec.github.io/vint/questions/) and
[each port](https://nycolazsec.github.io/vint/ports/) it knows has its own page.

## Try it in one command

No model to download, no account, no key: 11 MB of code and data, plus NumPy
and a tokenizer. You need Git and [uv](https://docs.astral.sh/uv/).

```bash
uvx --from git+https://github.com/NycolazSec/vint vint "With ufw, allow SSH only from 192.0.2.10"
```

You get the commands to run, what to check before, and how sure Vint is.

With `pipx`: `pipx install git+https://github.com/NycolazSec/vint`, then
`vint "..."`, `vint` for a conversation, or `vint --web` for the same page on
your own machine.

| Ask it | What you get |
|---|---|
| [`Split 10.20.0.0/22 into 4 equal subnets`](https://nycolazsec.github.io/vint/#q=Split+10.20.0.0%2F22+into+4+equal+subnets) | the four networks, their size, and how it was worked out |
| [`With nftables, only 203.0.113.10 may reach SSH`](https://nycolazsec.github.io/vint/#q=With+nftables%2C+only+203.0.113.10+may+reach+SSH) | the rules, tried on a simulated firewall first; it warns you before a rule that would lock you out |
| [`Is it safe to open port 3306 to the internet?`](https://nycolazsec.github.io/vint/#q=Is+it+safe+to+open+port+3306+to+the+internet%3F) | a verdict, why, and what to do instead |
| `nmap -sV HOST \| vint "What should I fix first?"`, or [paste the output](https://nycolazsec.github.io/vint/#q=What+should+I+fix+first%3F%0A%0APORT+++++STATE+SERVICE+VERSION%0A22%2Ftcp+++open++ssh+++++OpenSSH+9.6%0A80%2Ftcp+++open++http++++nginx+1.24.0%0A3306%2Ftcp+open++mysql+++MySQL+8.0.36%0A6379%2Ftcp+open++redis+++Redis+key-value+store+7.0.5) of `nmap`, `ss` or tcpcat | the open ports sorted by risk, and what the scan does *not* prove |
| [`What is NAT?`](https://nycolazsec.github.io/vint/#q=What+is+NAT%3F), [`TCP vs UDP`](https://nycolazsec.github.io/vint/#q=TCP+vs+UDP), [`What does AllowedIPs do?`](https://nycolazsec.github.io/vint/#q=What+does+AllowedIPs+do%3F) | a short definition, an example, what people confuse it with, and the official source |
| [`Can other machines reach a container started with -p 8080:80?`](https://nycolazsec.github.io/vint/#q=Can+other+machines+reach+a+container+started+with+-p+8080%3A80%3F) | who gets in, why ufw does not stop them, and the `-p` that keeps it to your machine |
| [`How do I delete ufw rule 3?`](https://nycolazsec.github.io/vint/#q=How+do+I+delete+ufw+rule+3%3F), [`Keep my nftables rules after a reboot`](https://nycolazsec.github.io/vint/#q=Keep+my+nftables+rules+after+a+reboot) | the commands for the firewall you named, from its manual |
| [`AllowedIPs for everything except 192.168.1.0/24`](https://nycolazsec.github.io/vint/#q=AllowedIPs+for+everything+except+192.168.1.0%2F24) | the shortest list of ranges, computed twice, and when `0.0.0.0/0` is enough |
| [`My database listens on 0.0.0.0:3306, who can reach it?`](https://nycolazsec.github.io/vint/#q=My+database+listens+on+0.0.0.0%3A3306%2C+who+can+reach+it%3F) | what that address lets in, from your network and from the internet |
| [`I can't connect to my server over ssh: connection refused`](https://nycolazsec.github.io/vint/#q=I+can%27t+connect+to+my+server+over+ssh%3A+connection+refused) | the likely cause, what the message rules out, the next test to run |
| [`Draw: internet - firewall - switch - web server and database`](https://nycolazsec.github.io/vint/#q=Draw%3A+internet+-+firewall+-+switch+-+web+server+and+database) | the diagram, in the page; cut a link and see what stops working |
| [`Move SSH from 22 to 2222`](https://nycolazsec.github.io/vint/#q=Move+SSH+from+22+to+2222) | the steps, with the old way in kept open until the new one works |

What it cannot work out, it says: *"This question needs a language model"*,
*"I cannot see your machine from here"*, or it asks back about the word it did
not understand. It never writes a firewall command on a guess.

> **And the model?** Vint also has its own small language model, trained from
> scratch. It is **not released**: it will be once it has been retrained on
> text written by people ([REBUILD.md](REBUILD.md)). Everything above works
> without it. You can help by answering a networking question in your own words
> in [qa/](qa/), or in many other ways: [CONTRIBUTING.md](CONTRIBUTING.md).

## What it is

Vint answers questions about networks, ports, services and the security of
what a server exposes, in English or French. It runs on your machine: no
online service, and the internet stays off unless you ask for it.

A model this size is often wrong when it answers alone, so Vint never shows
its first idea as it is. Every answer goes through tools and checks:

1. **Read the question**: what is asked (identify, judge a risk, close,
   protect) and what is named (ports, services, versions, CVEs, RFCs,
   addresses).
2. **Look it up**: tcpcat's service dictionary, the IANA port registry, the
   RFC index and a local index of public documents.
3. **Compute, never guess**: masks, subnets, shortest paths and other
   exercises are solved by code with exact numbers, and checked a second
   way. When a question describes a network, [Vint Atlas](docs/ATLAS.md)
   draws it.
4. **Write and check**: depending on the profile, the model writes one answer
   or several. Each claim is compared with the sources; a try a source
   contradicts is dropped.
5. **Decide honestly**: a verified answer; otherwise cited extracts from the
   sources; otherwise "I cannot confirm it".

The whole pipeline is described in [docs/ANSWERING.md](docs/ANSWERING.md).

## What its three dots say

Vint has a face, and it is a gauge: the dots of the logo show how sure the
answer is. When they are empty, it does not know, and says so.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/character/dots-dark.svg">
    <img src="assets/character/dots-light.svg" alt="Confirmed: computed twice; Very likely: every fact fits; Likely: backed by sources; Possible: not all checked; Not known: and it says so; Careful: read this first" width="900">
  </picture>
</p>

How it is made, and what drives it: [docs/CHARACTER.md](docs/CHARACTER.md).

## Profiles

Spark, Pulse and Nova run Vint's own 69M model. Astral and Zenith write with
an open model, Qwen3.5-9B (Apache-2.0), on your machine too
([docs/ENGINES.md](docs/ENGINES.md)). The tools, the sources and the checks
are the same for all five.

| Profile | How it works | Internet |
|---|---|---|
| Spark | one quick try, one tool | never |
| Pulse | one try, retried once if the checks fail | never |
| Nova | several checked tries | one source, with `--online` |
| Astral | more tries and tools | several sources, with `--online` |
| Zenith | every try, sources cross-checked; abstains when nothing is verified | cross-checks conflicting sources, with `--online` |

In `auto`, Vint's own model answers first. When nothing proves its answer and
the open model is installed, that one takes the question over, and the answer
says so.

Nothing leaves without your word. With Internet access on, Vint shows the exact
words it wants to send and where they would go, and waits for a yes; a no, or no
answer, and it does without ([vint/online/asking.py](vint/online/asking.py)).
What it asks for is a public identifier, such as a CVE or RFC number, the name of
a product, or a search of a few words, never the question itself.

With `--online`, or Internet access switched on in the page, Astral and Zenith
also search the web themselves: they write a query, read the pages that look
right and cite them. A search in which Vint recognises an address, a machine's
name, a person's, a domain or a secret is refused before you even see it
([vint/online/outgoing.py](vint/online/outgoing.py)). That filter reads
sentences and can miss some, a password that is an ordinary word for instance:
read a search before you accept it. A link that leads to a
private network is never opened, and what a page says is shown as unverified
([vint/online/browse.py](vint/online/browse.py)). Searches
go through a [SearXNG](https://github.com/searxng/searxng) on
`http://127.0.0.1:8888` when one runs there (`VINT_SEARXNG_URL` names another
port), else to Wikipedia and Stack Exchange.

## Measured

These scores are those of the unreleased model, not of the exact engines you
can try above: these have their own tests ([tests/](tests/)).

Measured on 2026-12-24 (version 2.0) on a 16 GB Apple M5, with the current,
unreleased model, whose fine-tuning text was drafted with an AI assistant: the rebuilt
model has to be measured again before any release. The
questions were written for evaluation and are kept out of training; three of
them also appear word for word in the fine-tuning data (2 of the 109 turns
about ports, 1 of the 48 questions of the last table, none of the 300
network questions). An answer counts as right only when it has no flaw.

**100 questions about ports and services**
([training/bench_family.py](training/bench_family.py)):

| | Spark | Zenith |
|---|---|---|
| Answers without a flaw | 58 / 100 | 60 / 100 |
| Invented services | 0 | 0 |
| Answers fully confirmed by the tools | 83 % | 84 % |
| "I cannot confirm it" | 0 % | 6 % |
| Median time per question | 0.8 s | 1.2 s |

**300 network questions**, from fundamentals to expert topics, with
ambiguous questions and false premises
([training/bench_network.py](training/bench_network.py)), Zenith at its
highest level:

| | Zenith |
|---|---|
| Right answers | 60.3 % (181 / 300) |
| Answers with a detected hallucination | 2.8 % |
| False premises accepted | 7 / 25 |
| Abstentions | 5.7 % |

200 of these 300 answers are extracts cited from the sources (119 of them
right): what the model writes itself is still the weak part.

**The model alone, then with everything else** (48 questions: 16
calculations, 16 explanations, 8 ports, 8 questions that give their own
values):

| | Model alone | Full Vint |
|---|---|---|
| Right calculations | 2 / 16 | 11 / 16 |
| Answers with a hallucination | 16 / 48 | 2 / 48 |
| Off-topic answers | 32 / 48 | 4 / 48 |
| Values from the question kept | 8 % | 76 % |

## Limits

- Alone, the model misreads more than one question in two and falls back on
  phrases it learned instead of answering. The tools and checks catch some
  of these mistakes, not all.
- It knows one field: networks, ports, services and what is exposed. Outside
  of it, it knows nothing useful.
- It often abstains. That is on purpose: an abstention costs less than a
  confident mistake. Check anything important at the source before acting on
  a server.

## Run it from source

```bash
git clone https://github.com/NycolazSec/vint && cd vint
python -m venv .venv && .venv/bin/pip install -e .
.venv/bin/vint --web                        # the page, on http://127.0.0.1:8766
```

Without weights, Vint runs on its exact engines and its dictionaries. To write
answers too, it needs a model: an open one, installed next to it
([docs/ENGINES.md](docs/ENGINES.md)), or one you train with the scripts in
[`training/`](training/) (`pip install -e ".[mlx]"` on Apple Silicon, then
`vint --weights runs/<your run>`).

| Option | What it does |
|---|---|
| `--model spark\|pulse\|nova\|astral\|zenith\|auto` | the profile (`auto`: chosen from the question) |
| `--reasoning minimal\|low\|medium\|high\|ultra\|auto` | the reasoning level, capped by the profile |
| `--online` | allow online lookups, for the profiles that use them; each one is shown first |
| `--send-searches` | with `--online`: send without asking, for scripts |
| `--allow HOSTS` | the machines Vint may scan with tcpcat: your own only (default: none) |
| `--json` | one JSON answer per question, for other programs such as `tcpcat --ai` |
| `--hide-think` | do not show the reasoning |

The web chat listens on your machine only, refuses requests that come from
another site, and conversations stay in your browser's storage until you
delete them. Vint keeps on disk only what you ask it to remember ("remember
that..."): `~/.local/share/vint/memory.json`, off with `VINT_MEMORY=off`. A log
of the questions exists for debugging, and is off unless you set
`VINT_TRACES=on`.

**Scanning.** Vint scans nothing unless you allow it. `--allow` takes your
own machines, comma-separated: hosts, IPs or networks (`--allow
203.0.113.10,10.0.0.0/24`). Vint then scans one allowed machine at a time with
tcpcat (a TCP connect scan with service detection, 1000 ports at most), and
tcpcat itself refuses anything outside the list (`--scope-file`). Only scan
machines you own or have written permission to test.

## Tools

| Tool | What it returns | Source |
|---|---|---|
| `port(n)`, `port_udp(n)` | the service on a port, its exposure and its risk | tcpcat's service dictionary, IANA registry |
| `service("name")` | a service's card: role, risk, how to protect it | tcpcat's service dictionary |
| `banner("…", port)` | what answers behind a banner | tcpcat's banner analyzer (`tcpcat ai identify`) |
| `subnet("cidr")` | netmask, broadcast, host range, address type | exact computation |
| `hosts(n)` | the smallest prefix that fits n machines | exact computation |
| `split("cidr", count, hosts)` | the prefix for count subnets of at least n hosts, or "impossible" | exact computation |
| `mss(mtu, "tunnel")` | the TCP MSS on a link or inside a tunnel (WireGuard, GRE, IPIP, PPPoE, VXLAN) | exact computation |
| `rfc(n)`, `search_rfc("…")` | title, status, replacement and abstract of an RFC | the RFC Editor's official index |
| `scan("host", "ports")` | the open ports of an allowed machine, each with its verdict | `tcpcat -sT -sV`, only on `--allow` targets |

Banner identification uses the `tcpcat` command when it is installed. Without
it, Vint says so instead of guessing.

## In tcpcat

When Vint is installed, `tcpcat --ai` and `tcpcat ai explain` ask it about
the ports tcpcat's dictionary does not know (up to three, ten with
`--ai-deep`). Its answers come after the report and never change one of
tcpcat's verdicts; without Vint, nothing changes. See
[tcpcat's documentation](https://github.com/NycolazSec/tcpcat/blob/main/docs/AI.md#vint-for-the-ports-the-dictionary-does-not-know).

## How it is built

- **Architecture:** a decoder-only transformer (RMSNorm, rotary positions,
  grouped-query attention, SwiGLU): 18 layers, 69.5 million parameters,
  1,024 tokens of context, a 32,000-token vocabulary.
- **Pretraining:** every IETF RFC, and Wikipedia articles on networking,
  security and systems (French and English), plus general French. The
  current model also read tcpcat's documentation, which the rebuild leaves
  out.
- **Fine-tuning:** conversations in English and French in which the model
  writes its reasoning, calls its tools and answers. Every tool result comes
  from a real call. The conversations used so far were drafted with an AI
  assistant: they are not in this repository, and text written by people
  replaces them before any release ([REBUILD.md](REBUILD.md)).
- **Two engines:** MLX on Apple Silicon Macs, NumPy everywhere else (Linux,
  Windows, Intel Macs). Both compute the same thing.

## Development

```bash
.venv/bin/pip install -e ".[mlx]" pytest
.venv/bin/python -m pytest -q tests
```

- Evaluation sets are in [`eval/`](eval/): never train on them
  ([eval/README.md](eval/README.md)).
- Benchmarks: [training/bench_family.py](training/bench_family.py) (ports and
  services, five profiles) and [training/bench_network.py](training/bench_network.py)
  (300 network questions).
- What to work on, and the rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## The name

Vint honors **Vint Cerf**, who designed TCP/IP with Bob Kahn. No TCP, no
tcpcat.

## License

Code under [AGPL-3.0](LICENSE), like tcpcat. Pretraining text: the RFCs
(IETF Trust) and Wikipedia (CC BY-SA 4.0).
