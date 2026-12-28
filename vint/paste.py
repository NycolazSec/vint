"""What is typed, pasted or piped into the terminal: one question, whatever its number of lines.

    nmap -sV 192.0.2.20 | vint "What should I fix first?"

A scan has many lines. Read line by line, each would be a question of its own; here the lines that arrive together
stay together."""
import os
import re
import select
import stat
import sys

from vint.solve.scan import MAX_TEXT

TOGETHER = 0.08  # seconds: a paste gives its next line at once, a hand never does
WAIT = 2.0  # seconds before saying that the pipe is still empty
# the first line of a scan, never of a question: a header of nmap, ss, netstat or tcpcat, a row "22/tcp open", JSON, XML
SCAN = re.compile(r"\s*(?:#? ?(?:Starting )?Nmap\b|PORT\s+STATE\b|Netid\s|State\s+Recv-Q|Active Internet connections|Proto\s+Recv-Q|COMMAND\s+PID\s+USER\s+FD\s|(?:tcp|udp)[46]?\s+(?:LISTEN|UNCONN|\d)|LISTEN\s"
                  r"|Host: \S+ \(|\d{1,5}/(?:tcp|udp)\s+(?:open|closed|filtered)\b[^?]*$|\[[*+~]\] |[\[{]\s*(?:$|[\"{\[])|<\?xml|<nmaprun)", re.I)


def _ready(wait):
    """Is there more to read right now? Windows cannot tell for a console: no."""
    try:
        return bool(select.select([sys.stdin], [], [], wait)[0])
    except (OSError, ValueError):
        return False


def _is_piped():
    """Does the input come from a pipe or a file? Not a terminal, /dev/null, a service's socket or nothing at all."""
    try:
        mode = os.fstat(sys.stdin.fileno()).st_mode
    except (AttributeError, OSError, ValueError):
        return False
    return stat.S_ISFIFO(mode) or stat.S_ISREG(mode)


def _rest(start=""):
    """What is left of the pipe, after `start`. A text too long is refused: cut, it would lose ports in silence."""
    text = start + sys.stdin.read(MAX_TEXT + 1)
    if len(text) > MAX_TEXT:
        raise SystemExit(f"vint: this text is too long ({MAX_TEXT:,} characters at most). Keep the lines that matter, for example: grep open")
    return text.strip()


def with_piped(question):
    """The question, with the text piped to it."""
    if not _is_piped():
        return question
    if os.name != "nt" and not _ready(WAIT):
        print("vint: waiting for the text of the pipe (Ctrl-C to stop)", file=sys.stderr, flush=True)
    text = _rest()
    return f"{question}\n\n{text}" if text else question


class _Again:
    """An input whose first lines were read to see what they are: it gives them again, then the rest as it comes."""

    def __init__(self, lines, stream):
        self.lines, self.stream = lines, stream

    def readline(self, *a):
        return self.lines.pop(0) if self.lines else self.stream.readline(*a)

    def __iter__(self):
        return iter(self.readline, "")

    def __getattr__(self, name):
        return getattr(self.stream, name)


def one_text(question, as_json=False):
    """The words of the command line. Without any, a scan piped alone ("nmap ... | vint") is one question. Other piped
    lines stay one question each, answered as they come: a program may wait for one before it sends the next."""
    if question or as_json or not _is_piped():
        return question
    seen = []
    while line := sys.stdin.readline():
        seen.append(line)
        if line.strip():
            break
    if seen and SCAN.match(seen[-1]):
        return [_rest("".join(seen))]
    sys.stdin = _Again(seen, sys.stdin)
    return question


def lines():
    """The questions given on the input, one per line (vint --json)."""
    return (line.strip() for line in sys.stdin or ())


def ask(prompt, more=""):
    """One question from the keyboard. Several lines pasted at once stay one text; as the last one often waits for
    Enter, and as the question itself usually comes after the paste, an empty line ends it (`more` says so)."""
    if sys.stdin is None:
        raise EOFError
    got = [input(prompt)]
    if not sys.stdin.isatty() or not (_ready(TOGETHER) or SCAN.match(got[0])):
        return got[0].strip()
    told = False
    while True:
        if not _ready(TOGETHER):
            if got[-1].strip() == "" and told:
                break
            if not told and more:
                print(more, flush=True)
            told = True
        try:
            got.append(input())
        except EOFError:
            break
    return "\n".join(got).strip()
