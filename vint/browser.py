"""Vint inside a web page: the same page and the same program, with no server and nothing to install.

Python runs in the browser (Pyodide, see site/), and what the page asks its server for goes through here. The answers
are those of vint/web.py: its own handler reads the request and writes the reply, in memory instead of on a socket. So
there is one page and one program to keep, and nothing the user types leaves the browser.

What needs more than a page is off: the model (none is released), the online lookups, the scans, and the memory, which
is a file on one's own machine.
"""
import io
import json
import os

from vint.web import Worker, make_handler

HOST = "localhost"


class Now:
    """The worker's queue, when there is one thread: a question is answered at once, before its reply is written."""

    def __init__(self, worker):
        self.worker = worker

    def put(self, job):
        self.worker.answer(*job)

    def qsize(self):
        return 0


class Here(Worker):
    """The worker of a page that has no server: no thread to start, and no lookup that would need the network."""

    def __init__(self):
        super().__init__(None, "auto", 0.0)
        self.jobs = Now(self)
        os.environ["VINT_MEMORY"] = "off"
        self.load()
        for m in self.info["models"]:
            m.update(online=False, sources=0, web=0, contradictions=False)
        self.info["browser"] = True

    def answer_one(self, req, events, emit):
        super().answer_one({**req, "online": False, "use_memory": False}, events, emit)


_worker = None


def start():
    global _worker
    if _worker is None:
        _worker = Here()
    return _worker


def request(method, path, body=b""):
    """(status, content type, body) of one request of the page, answered by the handler of vint/web.py."""
    if isinstance(body, str):  # as JavaScript gives it
        body = body.encode()
    base = make_handler(start(), HOST)

    class Handler(base):
        def __init__(self):  # no socket: the request is already here, the reply is kept
            self.rfile, self.wfile = io.BytesIO(body), io.BytesIO()
            self.command, self.path, self.request_version, self.requestline = method, path, "HTTP/1.1", ""
            self.headers = {"Host": HOST, "Content-Length": str(len(body))}
            self.close_connection, self.client_address, self.status, self.kind = False, (HOST, 0), 0, ""

        def send_response(self, code, message=None):
            self.status = code

        def send_header(self, name, value):
            if name == "Content-Type":
                self.kind = value

        def end_headers(self):
            pass

    h = Handler()
    if method == "POST" and path == "/api/chat":
        h.wfile = Chunks()
    getattr(h, f"do_{method}")()
    return h.status, h.kind, h.wfile.getvalue()


class Chunks(io.BytesIO):
    """What the handler streams, without the sizes that go before each piece on a real connection."""

    def write(self, data):
        size, _, rest = bytes(data).partition(b"\r\n")
        try:
            n = int(size, 16)
        except ValueError:
            return super().write(data)
        return super().write(rest[:n]) if n else 0


def warm():
    """Builds what the first question would wait for (the index of names and titles), before it is asked."""
    request("POST", "/api/chat", json.dumps({"question": "What is NAT?", "model": "auto", "lang": "en"}).encode())
