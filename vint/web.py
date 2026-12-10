"""Chat with Vint in the browser.

    vint --web                 # http://127.0.0.1:8766
    vint --web --port 9000

The page (vint/data/web.html) keeps the conversations in the browser; the
server is stateless: each request carries the history, and the answer comes
back as a stream of JSON lines while the model writes it:

    {"t": "delta", "kind": "think" | "call" | "text", "text": "..."}
    {"t": "close"}                          end of a reasoning or a tool call
    {"t": "result", "call": "...", "text": "..."}   a tool result
    {"t": "done", "segs": [...], "lang": "fr"}       the whole answer
    {"t": "try", "n": 3, "of": 9}                    effort "max": attempts so far
                                                     (its "done" adds "votes")

One worker thread owns the model (MLX wants its arrays used on the thread
that made them); requests queue for it. The server listens on 127.0.0.1
only, unless told otherwise.
"""
import json
import os
import queue
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vint import NAME, __version__

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "web.html")


class Stop(Exception):
    """The browser went away or pressed stop."""


class StreamPrinter:
    """Turns the model's tokens into events, like the terminal Printer does into colours."""

    def __init__(self, brain, emit):
        self.b, self.emit = brain, emit
        self.kind, self.buf, self.sent = "text", [], ""

    def __call__(self, out):
        sp, t = self.b.sp, out[-1]
        if t == sp["<|think|>"]:
            return self._open("think")
        if t == sp["<|tool_call|>"]:
            return self._open("call")
        if t in (sp["<|/think|>"], sp["<|/tool_call|>"], sp["<|end|>"], sp["<|endoftext|>"]):
            return self._close()
        self.buf.append(t)
        text = self.b.tok.decode(self.buf)
        if text.endswith("�"):  # a multi-byte character is not complete yet
            return
        if self.kind == "text" and not self.sent:
            text = text.lstrip()
            if not text:
                return
        delta = text[len(self.sent):] if text.startswith(self.sent) else text
        if delta:
            self.emit({"t": "delta", "kind": self.kind, "text": delta})
        self.sent = text

    def _open(self, kind):
        self._close()
        self.kind, self.buf, self.sent = kind, [], ""

    def _close(self):
        if self.kind != "text" or self.sent:
            self.emit({"t": "close"})
        self.kind, self.buf, self.sent = "text", [], ""


class Worker(threading.Thread):
    """Loads the model and answers the queued requests, one at a time."""

    def __init__(self, weights, backend, temp, allow=None):
        super().__init__(daemon=True)
        self.args = (weights, backend, temp, allow)
        self.jobs = queue.Queue()
        self.ready = threading.Event()
        self.info = {}

    def run(self):
        from vint.cli import LEVELS, Brain
        from vint.tools import Tools
        weights, backend, temp, allow = self.args
        self.brain = Brain(weights, temp=temp, backend=backend)
        self.tools = Tools(allow=allow)
        c = self.brain.c
        params = c.vocab * c.dim + c.layers * (  # tied embeddings, then each layer
            c.dim * c.dim * 2 + 2 * c.dim * (c.dim // c.heads) * c.kv_heads + 3 * c.dim * c.hidden + 2 * c.dim) + c.dim
        self.info = {"name": NAME, "version": __version__, "backend": self.brain.engine.backend,
                     "params": f"{params / 1e6:.0f}M", "weights": os.path.basename(os.path.normpath(weights)),
                     "efforts": list(LEVELS), "context": c.context}
        self.ready.set()
        while True:
            job = self.jobs.get()
            self.answer(*job)

    def answer(self, req, events, cancelled):
        from vint.cli import LEVELS, answer

        def emit(ev):
            if cancelled.is_set():
                raise Stop()
            events.put(ev)

        try:
            history = list(req.get("history") or [])
            while len(history) > 2 and sum(len(self.brain.tok.encode(json.dumps(t, ensure_ascii=False)).ids)
                                           for t in history) > self.brain.c.context * 0.6:
                history[:2] = []  # forget the oldest exchange
            self.tools.lang = req.get("lang") if req.get("lang") in ("fr", "en") else "en"
            effort = req.get("effort") if req.get("effort") in LEVELS else "medium"
            segs = answer(self.brain, self.tools, history, str(req["question"]), effort=effort,
                          printer=StreamPrinter(self.brain, emit),
                          on_result=lambda call, result: emit({"t": "result", "call": call, "text": result}),
                          on_try=lambda n, total: emit({"t": "try", "n": n, "of": total}))
            done = {"t": "done", "segs": segs, "lang": self.tools.lang}
            if effort == "max":
                done["votes"] = self.brain.votes
            events.put(done)
        except Stop:
            events.put({"t": "done", "segs": None, "stopped": True})
        except Exception as e:  # the page must always get an end
            events.put({"t": "error", "text": f"{type(e).__name__}: {e}"})
        finally:
            events.put(None)


def make_handler(worker):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                with open(PAGE, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if self.path == "/api/info":
                worker.ready.wait()
                return self._send(200, json.dumps(worker.info).encode(), "application/json")
            self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if self.path != "/api/chat":
                return self._send(404, b"not found", "text/plain")
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                assert str(req.get("question", "")).strip()
            except (ValueError, AssertionError):
                return self._send(400, b"bad request", "text/plain")
            worker.ready.wait()
            events, cancelled = queue.Queue(), threading.Event()
            worker.jobs.put((req, events, cancelled))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                while True:
                    ev = events.get()
                    if ev is None:
                        break
                    data = (json.dumps(ev, ensure_ascii=False) + "\n").encode()
                    self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                cancelled.set()  # the page stopped reading: stop writing

    return Handler


def serve(weights, port=8766, host="127.0.0.1", backend="auto", temp=0.5, effort="medium", open_browser=True,
          allow=None):
    worker = Worker(weights, backend, temp, allow)
    worker.start()
    server = ThreadingHTTPServer((host, port), make_handler(worker))
    url = f"http://{host}:{port}/"
    print(f"{NAME} — {url}  (Ctrl-C to stop)", flush=True)
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    import argparse
    from vint.weights import resolve
    ap = argparse.ArgumentParser(prog="python -m vint.web")
    ap.add_argument("--weights", "--run", dest="weights")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--backend", choices=["auto", "mlx", "numpy"], default="auto")
    ap.add_argument("--temp", type=float, default=0.5)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--allow", default="", help="the machines Vint may scan, comma-separated")
    a = ap.parse_args()
    serve(resolve(a.weights), a.port, a.host, a.backend, a.temp, open_browser=not a.no_browser,
          allow=[x for x in a.allow.split(",") if x.strip()])
