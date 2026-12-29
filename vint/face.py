"""Vint's character in a terminal: the cat's head on one line, its three dots a gauge of certainty.

    ^•••^  Reading your question.          while it works (only what the program does: vint/watch.py)
    ^●●○^  Likely: statements backed by the sources found

The same marks as in the web chat (vint/data/character.js): arcs when the answer was computed twice, then as many
full dots as the answer is sure, three empty ones when it does not know. Nothing moves, and nothing is written, when
the output is not a terminal. Without UTF-8 the marks are plain letters."""
import contextlib
import os
import sys
import textwrap
import threading
import time

from vint import watch
from vint.term import width

BLUE, AMBER, RED, DIM, RESET = "\033[94m", "\033[93m", "\033[91m", "\033[2m", "\033[0m"
DOTS = {"idle": "•••", "sure": "◠◠◠", "good": "●●●", "partly": "●●○", "barely": "●○○", "unknown": "○○○", "ask": "●●●", "warn": "●●●", "error": "×××",
        "scanning": "━━━", "asleep": "---"}
PLAIN = str.maketrans({"•": ".", "◠": "^", "●": "*", "○": "o", "×": "x", "━": "="})
MOVES = {"thinking": ("●··", "·●·", "··●", "·●·"), "writing": ("●  ", "●● ", "●●●"), "searching": ("•● ", "●• ", " ●•"),
         "scanning": ("━──", "─━─", "──━", "─━─"), "calculating": ("●○●", "○●○"), "checking": ("●●○", "●○●", "○●●"), "waking": ("---", "•-•", "•••")}
WORDS = {
    "reading": ("Je lis ta question.", "Reading your question."), "calculating": ("Je calcule.", "Working it out."),
    "searching": ("Je cherche dans mes documents.", "Looking through my documents."), "waking": ("Je réveille le grand modèle.", "Waking the bigger model."),
    "thinking": ("Je réfléchis.", "Thinking."), "writing": ("J'écris.", "Writing."), "checking": ("Je compare avec mes sources.", "Checking against my sources."),
    "scanning": ("Je regarde les ports avec tcpcat.", "Looking at the ports with tcpcat."), "remembering": ("Je retiens.", "Keeping it in mind."),
}
POSE = {"confirmed": "sure", "very_likely": "good", "likely": "partly", "possible": "barely", "insufficient": "unknown", "ruled_out": "good"}


def pose(status, level, careful=False):
    """The same rule as VintCharacter.ofAnswer."""
    return "warn" if careful else "ask" if status == "clarify" else POSE.get(level, "idle")


def head(state, dots=None, colour=True, utf8=True):
    dots = dots or DOTS.get(state) or DOTS["idle"]
    text = f"^{dots}^" if utf8 else f"({dots.translate(PLAIN).replace('·', '.').replace('─', '-')})"
    tint = {"warn": AMBER, "ask": AMBER, "error": RED}.get(state, BLUE)
    return f"{text[0]}{tint}{text[1:-1]}{RESET}{text[-1]}" if colour else text


def utf8(stream):
    return (getattr(stream, "encoding", "") or "").lower().replace("-", "") == "utf8"


def answered(status, certainty, careful=False, stream=None):
    """The line under an answer: how sure, and why."""
    stream = stream or sys.stdout
    shown = stream.isatty() and "NO_COLOR" not in os.environ
    if certainty is None:  # small talk: nothing to be sure of
        return head(pose(status, None, careful), colour=shown, utf8=utf8(stream))
    said = f"{certainty['label']}: {certainty['why']}" if certainty.get("why") else certainty["label"]
    if stream.isatty():  # cut between words, under the first one
        said = "\n".join(textwrap.wrap(said, max(30, min(width(), 100)) - 6, subsequent_indent=" " * 6))
    return f"{head(pose(status, certainty['level'], careful), colour=shown, utf8=utf8(stream))} {DIM if shown else ''}{said}{RESET if shown else ''}"


class Live:
    """The head on one line of the terminal while an answer is made. Its poses come from the program's events."""

    def __init__(self, lang="en", stream=None):
        self.stream, self.lang = stream or sys.stderr, lang
        self.on = self.stream.isatty() and os.environ.get("TERM") != "dumb"
        self.kind, self.since, self.end, self.thread, self.quiet = "reading", time.time(), threading.Event(), None, False

    def follow(self, ev):
        """An event of the web chat's protocol (vint/web.py), or None: still going."""
        if ev and ev.get("t") == "phase":
            self.tell({"think": "thinking", "text": "writing", "call": "searching"}.get(ev.get("kind"), self.kind))

    def tell(self, kind):
        if kind in WORDS:
            self.kind = kind

    def line(self, step=0):
        moves = MOVES.get(self.kind, ("•••",))
        return f"{head(self.kind, moves[step % len(moves)], utf8=utf8(self.stream))} {DIM}{WORDS[self.kind][self.lang != 'fr']}{RESET}"

    def _run(self):
        step = 0
        while not self.end.wait(0.18):
            if self.quiet:
                continue
            self.stream.write(f"\r\033[2K{self.line(step)}")
            self.stream.flush()
            step += 1

    @contextlib.contextmanager
    def held(self):
        """No drawing meanwhile: a question is asked on the same terminal."""
        self.quiet = True
        time.sleep(0.2 if self.thread else 0)
        if self.on:
            self.stream.write("\r\033[2K")
        try:
            yield
        finally:
            self.quiet = False

    @contextlib.contextmanager
    def shown(self):
        if not self.on:
            yield self
            return
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        try:
            with watch.listen(self.tell):
                yield self
        finally:
            self.end.set()
            self.thread.join()
            self.stream.write("\r\033[2K")
            self.stream.flush()
