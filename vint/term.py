"""An answer on a terminal: bold where the text says bold, commands in color, lines cut between words.

Answers are written in Markdown, for the page. Sent to a file or to another program, they stay as they are.
"""
import os
import re
import shutil
import sys
import textwrap
import unicodedata

BOLD, CYAN, DIM, RESET = "\033[1m", "\033[36m", "\033[2m", "\033[0m"
MARKS = re.compile(r"\*\*(?P<bold>[^*\n]+)\*\*|`(?P<code>[^`\n]+)`")
LIST = re.compile(r"(\s*)((?:[-*]|\d{1,2}\.)\s+)")
MAX = 100  # a line longer than this is hard to read, however wide the window


def wide(text):
    """The columns a text takes: an accent on its own takes none, an ideogram two."""
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def _marked(line):
    return MARKS.sub(lambda m: f"{BOLD}{m['bold']}{RESET}" if m["bold"] else f"{CYAN}{m['code']}{RESET}", line)


def _table(rows):
    """A Markdown table with its columns lined up."""
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    cells = [r for r in cells if not all(re.fullmatch(r":?-{2,}:?", c) for c in r)]
    n = max(map(len, cells))
    cells = [r + [""] * (n - len(r)) for r in cells]
    bare = lambda c: MARKS.sub(lambda m: m["bold"] or m["code"], c)  # noqa: E731
    size = [max(wide(bare(r[k])) for r in cells) for k in range(n)]
    out = []
    for i, r in enumerate(cells):
        line = "  ".join(_marked(c) + " " * (size[k] - wide(bare(c))) for k, c in enumerate(r)).rstrip()
        out.append(f"{BOLD}{line}{RESET}" if i == 0 else line)
    return out


def render(text, width=80):
    width = max(30, min(width, MAX))
    out, code, table = [], False, []
    for line in text.split("\n") + [None]:
        if line is not None and not code and line.lstrip().startswith("|"):
            table.append(line)
            continue
        if table:
            out += _table(table)
            table = []
        if line is None:
            break
        if re.match(r"\s*```", line):
            code = not code
            continue
        if code:
            out.append(f"  {CYAN}{line}{RESET}" if line.strip() else "")  # never cut: it is to be copied
            continue
        if m := re.match(r"#{1,6}\s+(.+)", line):
            out += ["", f"{BOLD}{m.group(1)}{RESET}"] if out and out[-1] else [f"{BOLD}{m.group(1)}{RESET}"]
            continue
        whole = re.fullmatch(r"_(.+)_", line)  # a source, a note
        line = whole.group(1) if whole else line
        # a marked phrase may be cut between two words: each word carries its mark
        line = MARKS.sub(lambda m: " ".join(f"**{x}**" for x in m["bold"].split(" ")) if m["bold"] else m.group(0).replace(" ", "\u00a0"), line)
        m = LIST.match(line)
        cut = textwrap.wrap(line, width, subsequent_indent=" " * len(m.group(0)) if m else "", break_long_words=False, break_on_hyphens=False) or [""]
        cut = [_marked(x).replace(f"{RESET} {BOLD}", " ") for x in cut]
        cut = [re.sub(r"(\033\[36m)([^\033]*)", lambda k: k.group(1) + k.group(2).replace("\u00a0", " "), x) for x in cut]
        out += [f"{DIM}{x}{RESET}" for x in cut] if whole else cut
    return "\n".join(out)


def width():
    """Columns of the terminal; 80 when it does not say (Python 3.10 then gives 0)."""
    return shutil.get_terminal_size().columns or 80


def shown(text, stream=None):
    """The text as it is printed on `stream`."""
    stream = stream or sys.stdout
    if not stream.isatty():
        return text
    text = render(text, width())
    return re.sub(r"\033\[\d+m", "", text) if os.environ.get("NO_COLOR") else text
