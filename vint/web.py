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

With a model profile (Spark ... Zenith, or auto), the request carries
"model", "reasoning", "online" and "max_time"; the answer then comes as

    {"t": "choice", "model": "zenith", "title": ..., "level": "ultra", "tries": 9, "why": [...]}
    {"t": "lookup", "state": "start" | "done", "kind": "nvd_cve", "what": "CVE-...", "found": true}
    {"t": "ask", "id": "...", "items": [{"what": "...", "to": "..."}], "seconds": 120}   what would leave: nothing does
                                          before the page answers, POST /api/ask {"id": ..., "yes": true}
    {"t": "asked", "id": "...", "yes": false}   the answer it got, or that nobody answered in time
    {"t": "try_start", "n": 3, "of": 9}   (the tries are not streamed: the answer comes once, in done)
    {"t": "phase", "kind": "think" | "text" | "call" | "result", "call": "port 9200"}   what the try is doing
    {"t": "draft", "text": "..."}         what an open model is writing, not checked yet; the next try starts it again
    {"t": "state", "kind": "checking"}    what the program is doing (vint/watch.py), for the character
    {"t": "try", "n": 3, "of": 9}
    {"t": "done", "segs": [...], "family": {status, tries, agree, seconds, verification, lookups...}}

and the online lookups follow vint/online (official sources, the local
SearXNG for Astral and Zenith; nothing is sent before the user said yes to it). While a training
runs, the model answers on the CPU at background priority, like the terminal.

One worker thread owns the model (MLX wants its arrays used on the thread
that made them); requests queue for it. The server listens on 127.0.0.1
only, unless told otherwise.
"""
import ipaddress
import json
import os
import queue
import re
import secrets
import select
import socket
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vint import NAME, __version__, watch

ATLAS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "atlas.js")
CHARACTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "character.js")
CAT = re.compile(r"/(cat-(?:night-)?(?:tail|body|ear-l|ear-r|head|paw-l|paw-r)\.webp)")  # the character's pictures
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


class PhasePrinter:
    """What a try is doing, without its text (the web chat lists the tries
    instead of writing each one out): {"t": "phase", "kind": "think"} or
    "text" when it starts thinking or writing, "call" with the tool it calls."""

    def __init__(self, brain, emit):
        self.b = brain
        self.kind, self.buf = None, []

        def out(ev):
            if ev is not None:
                watch.again()  # the model wrote: a check or a search after it is a new one
            emit(ev)
        self.emit = out

    def event(self, kind, call=None):
        """The same, from an open model (vint/neural/writer.py), whose tokens are not Vint's. None: still going."""
        self.emit(None if kind is None else {"t": "phase", "kind": kind, **({"call": call[:80]} if call else {})})

    def draft(self, text):
        """What an open model writes, while it writes it. Nothing has checked it yet: the page says so, and shows the
        answer that comes with "done" in its place."""
        self.emit({"t": "draft", "text": text})

    def __call__(self, out):
        sp, t = self.b.sp, out[-1]
        if t == sp["<|think|>"]:
            self.kind = "think"
            return self.emit({"t": "phase", "kind": "think"})
        if t == sp["<|tool_call|>"]:
            self.kind, self.buf = "call", []
            return
        if t in (sp["<|/think|>"], sp["<|/tool_call|>"], sp["<|end|>"], sp["<|endoftext|>"]):
            if self.kind == "call":
                self.emit({"t": "phase", "kind": "call", "call": self.b.tok.decode(self.buf).strip()[:80]})
            self.kind = None
            return
        if self.kind == "call":
            self.buf.append(t)
        elif self.kind is None and self.b.tok.decode([t]).strip():
            self.kind = "text"
            self.emit({"t": "phase", "kind": "text"})


def plain(turn):
    """A turn as the model reads it: without the data of the drawings, a troubleshooting's memory or a scan's table."""
    if isinstance(turn.get("assistant"), list):
        return {"assistant": [s for s in turn["assistant"] if not (isinstance(s, dict) and ("topology" in s or "diagnosis" in s or "scan" in s))]}
    return turn


class Worker(threading.Thread):
    """Loads the model and answers the queued requests, one at a time."""

    def __init__(self, weights, backend, temp, allow=None):
        super().__init__(daemon=True)
        self.args = (weights, backend, temp, allow)
        self.jobs = queue.Queue()
        self.asking = {}  # what waits for the user's word: id -> (an event, the answers, when it is too late)
        self.ready = threading.Event()
        self.info = {}

    def run(self):
        self.load()
        while True:
            job = self.jobs.get()
            self.answer(*job)

    def load(self):
        from vint import family, resources, without
        from vint.cli import LEVELS, Brain
        from vint.neural import figures
        from vint.tools import Tools
        weights, backend, temp, allow = self.args
        self.plan = resources.plan(weights, backend)  # CPU and background priority while a training runs
        self.brain = Brain(weights, temp=temp, backend=self.plan.backend) if weights else without.NoModel()
        self.tools = Tools(allow=allow)
        c = self.brain.c
        params = c.vocab * c.dim + c.layers * (  # tied embeddings, then each layer
            c.dim * c.dim * 2 + 2 * c.dim * (c.dim // c.heads) * c.kv_heads + 3 * c.dim * c.hidden + 2 * c.dim) + c.dim if weights else 0
        self.info = {"name": NAME, "version": __version__, "backend": self.brain.engine.backend,
                     "params": f"{params / 1e6:.0f}M" if weights else "", "weights": os.path.basename(os.path.normpath(weights)) if weights else "",
                     "efforts": list(LEVELS), "context": c.context, "quiet": self.plan.quiet,
                     "models": [{"id": p.id, "title": p.title, "default": p.default_level, "max": p.max_level,
                                 "tools": p.tools["max_calls"], "online": bool(p.online.get("allowed")),
                                 "sources": p.online.get("max_sources", 0), "web": p.online.get("web_queries", 0),
                                 "contradictions": bool(p.online.get("contradictions")), "time": p.max_time,
                                 "engine": figures.card(p),
                                 "plan": {lv: family.spec(p, lv)["tries"] for lv in family.LEVEL_ORDER} if not figures.card(p)["own"] else None}
                                for p in family.profiles().values()],
                     "levels": family.LEVEL_ORDER}
        self.ready.set()

    def shorten(self, history):
        """What fits in the small context of Vint's own model: the oldest exchanges are left out."""
        history = list(history)
        while len(history) > 2 and sum(len(self.brain.tok.encode(json.dumps(t, ensure_ascii=False)).ids)
                                       for t in history) > self.brain.c.context * 0.6:
            history[:2] = []
        return history

    def ask_first(self, emit):
        """The user's word on what an answer would send: shown on the page, waited for here."""
        from vint.online.asking import PATIENCE, Ask

        def show(items):
            until = time.monotonic() + PATIENCE
            key, box = secrets.token_urlsafe(16), (threading.Event(), [], until)
            self.asking[key] = box
            try:
                emit({"t": "ask", "id": key, "items": items, "seconds": PATIENCE})
                while not box[0].wait(0.3) and time.monotonic() < until:
                    emit(None)  # stopped, or the page is gone
                yes = box[1] == [True]
            finally:
                self.asking.pop(key, None)
            emit({"t": "asked", "id": key, "yes": yes})
            return yes
        return Ask(show)

    def answer(self, req, events, cancelled):
        def emit(ev):
            if cancelled.is_set():
                raise Stop()
            if ev is not None:
                events.put(ev)

        try:
            emit(None)  # stopped while it waited for its turn
            with watch.listen(lambda kind: emit({"t": "state", "kind": kind})):  # what the character shows
                self.answer_one(req, events, emit)
        except Stop:
            events.put({"t": "done", "segs": None, "stopped": True})
        except Exception as e:  # the page must always get an end
            events.put({"t": "error", "text": f"{type(e).__name__}: {e}"})
        finally:
            events.put(None)

    def answer_one(self, req, events, emit):
        from vint.cli import LEVELS, answer
        from vint import memory as kept, without
        lang = req.get("lang") if req.get("lang") in ("fr", "en") else "en"
        said = kept.command(str(req["question"]), lang)  # "retiens que...", "qu'as-tu en mémoire ?": no model
        if said is not None:
            events.put({"t": "done", "segs": [{"text": "\n".join(said)}], "lang": lang, "memory_changed": True})
            return
        history = list(req.get("history") or [])
        memory = list(history)  # what the solver reads: the network drawn earlier must not be forgotten
        used = kept.as_turn(req.get("memory_space") or None, lang) if req.get("use_memory") and kept.enabled() else None
        if used is not None:  # what the user asked Vint to keep, read as said before the conversation
            memory.insert(0, used)
            emit({"t": "memory", "items": len(used["memory"])})
        history = [plain(t) for t in history]
        self.tools.lang = req.get("lang") if req.get("lang") in ("fr", "en") else "en"
        if without.is_on(self.brain):  # the classic mode is the model alone: without weights there is none
            req = {**req, "model": "auto" if req.get("model") in (None, "", "classic") else req["model"]}
        if req.get("model") and req.get("model") != "classic":
            return self.answer_family(req, history, memory, emit, events)
        history = self.shorten(history)
        effort = req.get("effort") if req.get("effort") in LEVELS else "medium"
        segs = answer(self.brain, self.tools, history, str(req["question"]), effort=effort,
                      printer=StreamPrinter(self.brain, emit),
                      on_result=lambda call, result: emit({"t": "result", "call": call, "text": result}),
                      on_try=lambda n, total: emit({"t": "try", "n": n, "of": total}), exact=True, memory=memory)
        done = {"t": "done", "segs": segs, "lang": self.tools.lang}
        if effort == "max":
            done["votes"] = self.brain.votes
        events.put(done)

    def answer_family(self, req, history, memory, emit, events):
        """One answer by a model profile: choice, online lookups, checked tries."""
        from vint import family, resources, trace
        from vint.atlas import suggest
        from vint.provenance import declared
        from vint.run_family import answer_question, to_json
        q = str(req["question"])
        model = str(req["model"]).strip().lower()
        if model != "auto" and model not in family.profiles():  # never another one in its place, silently
            events.put({"t": "error", "text": (f"Modèle inconnu : « {str(req['model'])[:40]} ». Modèles disponibles : " if self.tools.lang == "fr" else f"Unknown model: \"{str(req['model'])[:40]}\". Available: ")
                        + ", ".join(["auto", *family.profiles()]) + "."})
            return
        level = req.get("reasoning") if req.get("reasoning") in list(family.LEVEL_ORDER) + ["auto"] else None
        online = bool(req.get("online"))
        try:
            max_time = float(req["max_time"]) if req.get("max_time") else None
        except (TypeError, ValueError):
            max_time = None
        steps = []

        def step(ev):
            steps.append(ev)
            emit({"t": "lookup", **ev})

        choice, analysis, res = answer_question(
                                self.brain, self.tools, history, q, model, level, online, max_time,
                                per_try=resources.seconds_per_try(self.plan.backend), memory=memory, on_step=step, shorten=self.shorten,
                                ask_first=self.ask_first(emit) if online else None,
                                audience=req.get("audience") if req.get("audience") in ("debutant", "technicien", "administrateur", "expert") else None,
                                on_choice=lambda c: emit({"t": "choice", "model": c.profile.id, "title": c.profile.title, "level": c.level,
                                                          "tries": len(family.spec(c.profile, c.level)["tries"]), "why": c.why}),
                                on_start=lambda n, total: emit({"t": "try_start", "n": n, "of": total}),
                                on_prefill=lambda call: (emit({"t": "phase", "kind": "call", "call": call}),
                                                         emit({"t": "phase", "kind": "result", "call": call})),
                                printer_for=lambda: PhasePrinter(self.brain, emit),
                                on_result=lambda call, result: emit({"t": "phase", "kind": "result",
                                                                     "call": str(call)[:80]}),
                                on_try=lambda n, total: emit({"t": "try", "n": n, "of": total}))
        research = res.sources
        trace.save(res, q, "web", analysis=analysis, why=choice.why, steps=steps)
        j = to_json(q, choice, analysis, res, self.plan, self.tools.lang)
        lang = res.lang or self.tools.lang
        runs = [{"n": i + 1, "agrees": i in res.agreeing, "kept": i == res.kept,
                 "issues": x.report.labels("hard", lang) + x.report.labels("soft", lang)} for i, x in enumerate(res.tries)]
        events.put({"t": "done", "segs": res.segs, "lang": self.tools.lang, "family": {
            "model": choice.profile.id, "title": choice.profile.title, "level": choice.level, "status": res.status,
            "certainty": j["certainty"], "careful": j["careful"], "relayed": j["relayed"],
            "checked": getattr(getattr(res, "problem", None), "checked", "") or "",
            "tries": len(res.tries), "agree": res.agree, "kept": res.kept + 1 if res.tries else 0,
            "skipped": res.skipped, "seconds": round(res.seconds, 1), "ms": round(res.seconds * 1000, 1), "backend": self.plan.backend,
            "quiet": self.plan.quiet, "why": choice.why, "verification": j["verification"], "engine": j["engine"],
            "online": bool(research and research.network_used),
            "lookups": research.log_lines(lang) if research is not None else [], "runs": runs,
            "early_stop": res.early_stop, "diagnostic": res.diagnostic, "knowledge": res.knowledge,
            "interpreted": list(getattr(res, "interpreted", ())) or None,
            # a typical diagram would help here: the page offers it, it is never drawn unasked
            "atlas": None if any("topology" in s for s in res.segs) or res.status in ("no_answer", "clarify") else suggest(declared(q, history))}})


def gone(sock):
    """Has the other side closed? Looked at without reading what it may have sent."""
    try:
        return bool(select.select([sock], [], [], 0)[0]) and sock.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


class Server(ThreadingHTTPServer):
    request_queue_size = 64  # a page asks for its pictures at the same time: with the usual 5 some are refused


MAX_CHAT = 16 * 2 ** 20  # bytes of one question with its conversation, drawings and pasted scans included
MAX_WAITING = 8  # questions in the queue


def make_handler(worker, served="127.0.0.1"):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def trusted(self):
            """Whether this request comes from Vint's own page, or from a program of this machine. A site open in the same
            browser can send requests here too, and one that points its own name at 127.0.0.1 (DNS rebinding) could read
            the answers: the name asked for has to be an address or localhost, and a page has to be this one."""
            host = self.headers.get("Host") or ""
            try:
                name = urllib.parse.urlsplit("//" + host).hostname or ""
                if name != "localhost" and name != served:
                    ipaddress.ip_address(name)
            except ValueError:
                return False
            origin, site = self.headers.get("Origin"), self.headers.get("Sec-Fetch-Site")
            if self.command == "GET" and not self.path.startswith("/api/"):
                return True  # the page itself, its pictures: a link from anywhere may open them
            return origin == f"http://{host}" if origin is not None else site in (None, "same-origin", "none")

        def refused(self):
            if self.trusted():
                return False
            self.close_connection = True  # what the request still holds is not read
            self._send(403, b"refused: this request does not come from Vint's own page", "text/plain")
            return True

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.refused():
                return None
            if self.path in ("/", "/index.html"):
                from vint import redact
                with open(PAGE, "rb") as f:  # the secrets the page masks before keeping a conversation: the server's list
                    page = f.read().replace(b"/*VINT_SECRETS*/null", json.dumps(redact.for_page()).encode())
                return self._send(200, page, "text/html; charset=utf-8")
            if self.path.split("?")[0] == "/atlas.js":  # asked for when a message has a diagram
                with open(ATLAS, "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if self.path.split("?")[0] == "/character.js":
                with open(CHARACTER, "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            cat = CAT.fullmatch(self.path.split("?")[0])
            if cat:
                with open(os.path.join(os.path.dirname(CHARACTER), cat.group(1)), "rb") as f:
                    return self._send(200, f.read(), "image/webp")
            if self.path == "/api/info":
                worker.ready.wait()
                return self._send(200, json.dumps(worker.info).encode(), "application/json")
            if self.path == "/api/memory":  # what Vint keeps, to read on the memory page
                from vint import memory as kept
                return self._send(200, json.dumps({"enabled": kept.enabled(), "items": kept.items(), "path": kept.path()}, ensure_ascii=False).encode(),
                                  "application/json; charset=utf-8")
            if self.path == "/api/atlas/examples":  # the typical networks Vint Atlas can start from
                from vint.atlas import EXAMPLES
                return self._send(200, json.dumps({"examples": [n for n, _, _ in EXAMPLES]}).encode(), "application/json")
            self._send(404, b"not found", "text/plain")

        def topology(self):
            """Vint Atlas after a change: a calculation (vint/atlas.py), without the model or its queue."""
            from vint import atlas
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= atlas.MAX_BODY:
                return self._send(413, b"too big", "text/plain")
            try:
                req = json.loads(self.rfile.read(n))
                assert isinstance(req, dict)
            except (ValueError, AssertionError, RecursionError):
                return self._send(400, b"bad request", "text/plain")
            lang = "en" if req.get("lang") == "en" else "fr"
            r = atlas.example(str(req["example"]), lang) if req.get("example") else atlas.evaluate(req.get("topology"), lang)
            if r is None:
                return self._send(404, b"not found", "text/plain")
            self._send(200, json.dumps(r, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def scan(self):
            """Scan results read by the same reader as the answers (vint/solve/scan.py), for the page's
            preview of a pasted scan and the cards of answers older than the scan segment: no model,
            nothing guessed, nothing kept."""
            from vint.solve.scan import MAX_TEXT, read, view
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= MAX_TEXT * 4 + 1024:
                return self._send(413, b"too big", "text/plain")
            try:
                req = json.loads(self.rfile.read(n))
            except (ValueError, RecursionError):
                req = None
            text = req.get("text") if isinstance(req, dict) else None
            if not isinstance(text, str):
                return self._send(400, b"bad request", "text/plain")
            body = view(read(text))  # the same description of the data as the answers' (vint/solve/scan.py)
            self._send(200, json.dumps(body, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def memory_op(self):
            """Add, change or delete what Vint keeps (vint/memory.py): only what the user does on the memory page."""
            from vint import memory as kept
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= 16384:
                return self._send(413, b"too big", "text/plain")
            try:
                req = json.loads(self.rfile.read(n))
                assert isinstance(req, dict)
                lang = "en" if req.get("lang") == "en" else "fr"
                op, found = req.get("op"), []
                if op == "add":
                    _, found = kept.add(req.get("text"), req.get("space"), lang)
                elif op == "edit":
                    _, found = kept.edit(str(req.get("id")), req.get("text"), req.get("space"), lang)
                elif op == "delete":
                    kept.delete(item_id=str(req.get("id")))
                elif op == "delete_space":
                    kept.delete(space=str(req.get("space")))
                elif op == "clear":
                    kept.delete(everything=True)
                else:
                    raise ValueError(op)
            except (ValueError, KeyError, AssertionError, RecursionError) as e:
                return self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
            self._send(200, json.dumps({"items": kept.items(), "masked": found}, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def said(self):
            """The user's word on a search that waits: a yes is worth for the one shown under this number, once."""
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= 1024:
                return self._send(413, b"too big", "text/plain")
            try:
                req = json.loads(self.rfile.read(n))
                box = worker.asking.pop(str(req["id"]), None)
            except (ValueError, KeyError, TypeError, RecursionError):
                return self._send(400, b"bad request", "text/plain")
            if box is None or time.monotonic() > box[2]:  # too late is a no
                return self._send(404, b"nothing waits for this", "text/plain")
            box[1].append(req.get("yes") is True)
            box[0].set()
            self._send(200, b"{}", "application/json")

        def do_POST(self):
            if self.refused():
                return None
            if self.path == "/api/memory":
                return self.memory_op()
            if self.path == "/api/topology":
                return self.topology()
            if self.path == "/api/scan":
                return self.scan()
            if self.path == "/api/ask":
                return self.said()
            if self.path != "/api/chat":
                return self._send(404, b"not found", "text/plain")
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if not 0 < n <= MAX_CHAT:
                    self.close_connection = True
                    return self._send(413, b"too big", "text/plain")
                req = json.loads(self.rfile.read(n))
                assert isinstance(req, dict) and str(req.get("question", "")).strip()
            except (ValueError, AssertionError, RecursionError):
                return self._send(400, b"bad request", "text/plain")
            if worker.jobs.qsize() >= MAX_WAITING:
                return self._send(503, b"busy: too many questions are waiting", "text/plain")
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
                    try:
                        ev = events.get(timeout=0.5)
                    except queue.Empty:  # nothing to write for a while: a page that left is noticed all the same
                        if gone(self.connection):
                            raise BrokenPipeError from None
                        continue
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
    server = Server((host, port), make_handler(worker, host))
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"Careful: on {host}, every machine that reaches this one can talk to {NAME} and read what it remembers. There is no password.", flush=True)
    url = f"http://{host}:{port}/"
    print(f"{NAME} — {url}  (Ctrl-C to stop)", flush=True)
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    import sys
    from vint.resources import early_setup
    early_setup(sys.argv[1:])  # before NumPy: few threads while a training runs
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
