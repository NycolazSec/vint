"""What is typed, pasted or piped into the terminal: one question, whatever its number of lines.

    nmap -sV 192.0.2.20 | vint "What should I fix first?"

A scan has many lines. Read line by line, each would be a question of its own; here the lines that arrive together
stay together."""
import io
import os
import select
import stat
import sys

TOGETHER = 0.08  # seconds: a paste gives its next line at once, a hand never does
WAIT = 2.0  # seconds before saying that the pipe is still empty
MAX_TEXT = 4 * 2 ** 20


def _ready(wait):
    """Is there more to read right now? Windows cannot tell for a console: no."""
    try:
        return bool(select.select([sys.stdin], [], [], wait)[0])
    except (OSError, ValueError):
        return False


def piped():
    """The text given through a pipe or a file ("nmap ... | vint", "vint < scan.txt"), "" when there is none."""
    try:
        mode = os.fstat(sys.stdin.fileno()).st_mode
    except (AttributeError, OSError, ValueError):  # no input at all
        return ""
    if not (stat.S_ISFIFO(mode) or stat.S_ISREG(mode)):  # a terminal, /dev/null, a service's socket
        return ""
    if stat.S_ISFIFO(mode) and os.name != "nt" and not _ready(WAIT):
        print("vint: waiting for the text of the pipe (Ctrl-C to stop)", file=sys.stderr, flush=True)
    return sys.stdin.read(MAX_TEXT).strip()


def with_piped(question):
    """The question, with the text piped to it."""
    text = piped()
    return f"{question}\n\n{text}" if text else question


def ask(prompt, more=""):
    """One question from the keyboard. Several lines pasted at once stay one text; as the last one often waits for
    Enter, and as the question itself usually comes after the paste, an empty line ends it (`more` says so)."""
    lines = [input(prompt)]
    if not sys.stdin.isatty() or not _ready(TOGETHER):
        return lines[0].strip()
    told = False
    while True:
        if not _ready(TOGETHER):
            if lines[-1].strip() == "" and told:
                break
            if not told and more:
                print(more, flush=True)
            told = True
        try:
            lines.append(input())
        except EOFError:
            break
    return "\n".join(lines).strip()


def one_text(question, as_json=False):
    """The words of the command line. Without any, a scan piped alone ("nmap ... | vint") is one question; other
    piped lines stay one question each."""
    if question or as_json or not (text := piped()):
        return question
    from vint.solve.scan import read
    if "\n" in text and read(text):
        return [text]
    sys.stdin = io.StringIO(text + "\n")
    return question
