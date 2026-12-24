<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/vint-logo-white.png">
    <img src="assets/vint-logo.png" alt="Vint" width="260">
  </picture>
</p>

<p align="center"><b>The network and security assistant of <a href="https://github.com/NycolazSec/tcpcat">tcpcat</a>.</b><br>
A small language model trained from scratch, that checks what it says<br>against its sources and says so when it cannot.</p>

<p align="center">
  <a href="https://github.com/NycolazSec/vint/actions/workflows/tests.yml"><img src="https://github.com/NycolazSec/vint/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/status-not%20released-orange" alt="not released">
</p>

---

> **Status: not released yet.** This repository holds Vint's code, its
> training scripts and its evaluations. No version of Vint is released: it
> will be once it has been retrained on text written by people
> ([REBUILD.md](REBUILD.md)); the `backup` pre-release is a training backup,
> not a release. You can help by answering a networking question
> in your own words in [vint-data](https://github.com/NycolazSec/vint-data).

## What it is

Vint answers questions about networks, ports, services and the security of
what a server exposes, in English or French. It runs on your machine: no
online service, no other model behind it, and the internet stays off unless
you ask for it.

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

## Profiles

All five profiles run the same model. They change how it works (tries,
checks, tools, online sources, time), never what it knows.

| Profile | How it works | Internet |
|---|---|---|
| Spark | one quick try, one tool | never |
| Pulse | one try, retried once if the checks fail | never |
| Nova | several checked tries | one source, with `--online` |
| Astral | more tries and tools | several sources, with `--online` |
| Zenith | every try, sources cross-checked; abstains when nothing is verified | cross-checks conflicting sources, with `--online` |

Online lookups send public identifiers only, such as a CVE or RFC number:
never an address, a host name, a banner, a version or the question itself
([vint/online/privacy.py](vint/online/privacy.py)).

## Measured

Measured on 2026-12-24 on a 16 GB Apple M5, with the current model. The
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

Vint needs weights to answer, and no version is released yet: train your own
with the scripts in [`training/`](training/) (the base model alone is
[`training/clean_run.sh`](training/clean_run.sh)), then point Vint at the run.

```bash
git clone https://github.com/NycolazSec/vint && cd vint
python -m venv .venv && .venv/bin/pip install -e ".[mlx]"   # MLX on Apple Silicon; plain "." elsewhere (NumPy)

.venv/bin/vint --weights runs/<your run>                        # conversation
.venv/bin/vint --weights runs/<your run> --model zenith "What runs on port 6379?"
.venv/bin/vint --weights runs/<your run> --web                  # chat in the browser, http://127.0.0.1:8766
```

| Option | What it does |
|---|---|
| `--model spark\|pulse\|nova\|astral\|zenith\|auto` | the profile (`auto`: chosen from the question) |
| `--reasoning minimal\|low\|medium\|high\|ultra\|auto` | the reasoning level, capped by the profile |
| `--online` | allow online lookups, for the profiles that use them |
| `--allow HOSTS` | the machines Vint may scan with tcpcat: your own only (default: none) |
| `--json` | one JSON answer per question, for other programs such as `tcpcat --ai` |
| `--hide-think` | do not show the reasoning |

The web chat listens on your machine only, and conversations stay in your
browser.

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
  from a real call. The current conversations were drafted with an AI
  assistant; they are being replaced by text written by people before any
  release ([REBUILD.md](REBUILD.md)).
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
- Training data you contribute must be written by you, without an AI tool or
  machine translation: answers go to
  [vint-data](https://github.com/NycolazSec/vint-data), under CC BY 4.0.

## The name

Vint honors **Vint Cerf**, who designed TCP/IP with Bob Kahn. No TCP, no
tcpcat.

## License

Code under [AGPL-3.0](LICENSE), like tcpcat. Pretraining text: the RFCs
(IETF Trust) and Wikipedia (CC BY-SA 4.0).
