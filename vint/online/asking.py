"""The user's word on what leaves. vint/online/outgoing.py keeps here what it recognises as private; it reads sentences,
and will always miss some. So nothing of a conversation leaves before the user has seen it, exactly as it would leave
and where it would go, and has said yes.

One yes is worth for the searches shown, for this answer, and for nothing else: a search written later is shown in its
turn. One no, or no answer in time, and the answer is written without the Internet. A web page cannot say yes."""
import re
import time
import unicodedata

PATIENCE = 120  # seconds left to the user to answer; they do not count in the time of the answer
ENGINES = {"fr": "moteurs de recherche ; s'ils ne répondent pas, Wikipédia et Stack Exchange", "en": "search engines; if they do not answer, Wikipedia and Stack Exchange"}
# the official sources whose address carries what is looked for; the others are lists read whole, the same for everybody
OFFICIAL = {"nvd_cve": "NVD", "nvd_recent": "NVD", "epss": "FIRST", "ghsa": "GitHub", "osv": "OSV", "rfc": "RFC Editor"}


class Ask:
    """`show(items)`: shows them to the user, waits, and gives True when they may leave. An item is {"what": the exact
    words, "to": where they go, "key": the same place whatever the language}."""

    def __init__(self, show):
        self.show, self.waited, self.refused, self.allowed = show, 0.0, False, set()

    def __call__(self, items):
        items = [x for x in {self._of(x): x for x in items}.values() if self._of(x) not in self.allowed]
        if self.refused:
            return False
        if not items:
            return True
        began = time.monotonic()
        try:
            yes = self.show(items) is True
        finally:
            self.waited += time.monotonic() - began
        if yes:
            self.allowed |= {self._of(x) for x in items}
        self.refused = not yes
        return yes

    @staticmethod
    def _of(x):
        return x["what"], x.get("key") or x["to"]


HIDDEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0000-\U000e0fff]")


def as_shown(query):
    """The one way a search is written, for the user's eyes and for the service: single spaces, no hidden character, none
    that turns the line around."""
    t = unicodedata.normalize("NFC", str(query or "").encode("utf-8", "ignore").decode())
    t = "".join(c for c in HIDDEN.sub("", t) if c in "\n\r\t" or not unicodedata.category(c).startswith("C"))
    return re.sub(r"\s+", " ", t).strip()


def _forget():
    """What was typed before the question is no answer to it."""
    import sys
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except ImportError:  # Windows
        import msvcrt
        while msvcrt.kbhit():
            msvcrt.getwch()


def _line(seconds):
    """The line typed in time, or None."""
    import os
    import sys
    try:
        import select
        import termios  # noqa: F401 - a Unix terminal
    except ImportError:  # Windows
        import msvcrt
        said, end = "", time.monotonic() + seconds
        while time.monotonic() < end:
            if msvcrt.kbhit():
                c = msvcrt.getwche()
                if c in "\r\n":
                    return said if time.monotonic() < end else None
                said += c
            time.sleep(0.05)
        return None
    fd, end = sys.stdin.fileno(), time.monotonic() + seconds
    said = os.read(fd, 1024).decode("utf-8", "ignore") if select.select([fd], [], [], seconds)[0] else None
    return said if time.monotonic() < end else None  # stopped meanwhile (Ctrl-Z), then typed: too late


def in_terminal(lang="en", pause=None):
    """The question in a terminal; None when there is nobody to answer it. `pause`: what stops the moving head meanwhile."""
    import contextlib
    import sys
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return None
    fr = lang == "fr"

    def show(items):
        with (pause or contextlib.nullcontext)():
            print("\n" + ("Vint veut envoyer ceci sur Internet :" if fr else "Vint wants to send this over the Internet:"), file=sys.stderr)
            for x in items:
                print(f"  {x['what']}  →  {x['to']}", file=sys.stderr)
            try:
                time.sleep(0.3)  # a key pressed just before is no answer
                _forget()
                print("Envoyer ? [o/N] " if fr else "Send? [y/N] ", end="", file=sys.stderr, flush=True)
                said = _line(PATIENCE)
            except KeyboardInterrupt:
                said = ""
            if said is None:
                print("\n" + ("Pas de réponse : rien n'est envoyé." if fr else "No answer: nothing is sent."), file=sys.stderr)
            return (said or "").strip().lower() in ("o", "oui", "y", "yes")
    return Ask(show)
