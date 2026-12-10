<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/vint-logo-white.png">
    <img src="assets/vint-logo.png" alt="Vint" width="260">
  </picture>
</p>

<p align="center"><b>The network and security assistant of <a href="https://github.com/NycolazSec/tcpcat">tcpcat</a>.</b><br>
A small language model trained from scratch. It reasons before it answers<br>and checks precise facts with its tools instead of making them up.</p>

---

## Install

Vint is an **optional** add-on for tcpcat. tcpcat works without it, and Vint
is installed separately:

```bash
pipx install git+https://github.com/NycolazSec/vint
```

On Apple Silicon Macs, add MLX for faster answers:

```bash
pipx install "vint[mlx] @ git+https://github.com/NycolazSec/vint"
```

On first run, Vint downloads its weights (about 90 MB) into `~/.cache/vint`.
After that it works offline: nothing you ask it leaves your machine.

## Usage

```bash
vint                                  # conversation
vint "What runs on port 6379?"
vint --hide-think "Combien d'hôtes dans un /26 ?"
vint --effort high "Quel MSS dans un tunnel WireGuard ?"
vint --web                            # chat in the browser
vint --allow myserver.example.com     # let Vint scan this machine
```

In a conversation, `/reset` clears the history, `/effort low|medium|high|max`
changes how much Vint thinks, and Ctrl-D quits. Vint's reasoning is shown in
grey, its tool calls in blue.

**Effort:** `low` answers straight away, `medium` (the default) thinks
briefly, `high` also states its goal first and checks its answer before
giving it. `max` answers nine times (every level, greedy then sampled),
ranks the attempts by how well they cover the question, and keeps the
conclusion most of them reach; when fewer than a third agree, it says the
answer may be wrong. It is about nine times slower.

**Scanning:** Vint scans nothing unless you allow it. `--allow` takes your
own machines, comma-separated: hosts, IPs or networks (`--allow
203.0.113.10,10.0.0.0/24`). Vint then scans one allowed machine at a time with
tcpcat: a TCP connect scan with service detection, 1000 ports at most. Each
open port is sorted by tcpcat's dictionary: close it, limit it, or expected.
Any other target is refused, whatever the conversation says. The list also
goes to tcpcat (`--scope-file`), which refuses anything outside it. Only scan
machines you own or have written permission to test.

**Web chat:** `vint --web` opens a chat page at `http://127.0.0.1:8766`, with
past conversations, the reasoning and tool calls in foldable blocks, and the
effort menu. The server listens on your machine only, and conversations stay
in your browser.

> **Languages:** Vint answers in the language of the question, English or
> French, and its tools reply in that language too. Its general networking
> knowledge was written in French; in English it is strongest on what its
> tools cover.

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

## How it works

- **Architecture:** a decoder-only transformer, the same family as large
  assistants (RMSNorm, rotary positions, grouped-query attention, SwiGLU), at
  a very different scale: 46 million parameters, 1,024 tokens of context.
- **Reading:** every IETF RFC; Wikipedia articles on networking, security and
  systems (French and English), plus general French; tcpcat's documentation
  and service dictionary.
- **Conversation:** it then learned to converse in English and French, to
  write out its reasoning before answering, and to call its tools. Every
  tool result in its training examples comes from a real call.
- **Two engines:** MLX on Apple Silicon Macs, NumPy everywhere else (Linux,
  Windows, Intel Macs). Both compute the same thing.

The whole training can be reproduced with the scripts in [`training/`](training/).

## Limits

Vint has thousands of times fewer parameters than a large assistant. It knows
the vocabulary and concepts of networking, and its tools give it exact answers
on ports, services, subnets and RFCs. Outside of that, it can be confidently
wrong. Check anything important at the source before acting on a server.

## The name

Vint honors **Vint Cerf**, who designed TCP/IP with Bob Kahn. No TCP, no
tcpcat.

## License

Code and weights under [AGPL-3.0](LICENSE), like tcpcat. Training data: the
RFCs (IETF Trust), Wikipedia (CC BY-SA 4.0) and tcpcat's documentation.
