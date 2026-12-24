"""The web chat without the model, for the page's tests: exercises and diagrams need none.
Prints its address, then serves until it is stopped."""
import os
import sys
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ["VINT_TRACES"] = "off"

from tokenizers import Tokenizer  # noqa: E402

from vint import family, web  # noqa: E402
from vint.cli import DATA  # noqa: E402
from vint.tools import Tools  # noqa: E402


class Brain:
    class c:
        context = 1024

    temp, votes = 0.0, None
    tok = Tokenizer.from_file(os.path.join(DATA, "tokenizer.json"))


class Worker(web.Worker):
    def run(self):
        self.plan = type("Plan", (), {"backend": "none", "quiet": False, "notes": []})
        self.brain, self.tools = Brain(), Tools("fr")
        self.info = {"name": "Vint", "version": "test", "backend": "none", "params": "0M", "weights": "none", "efforts": ["low"], "context": 1024, "quiet": False,
                     "models": [{"id": p.id, "title": p.title, "default": p.default_level, "max": p.max_level, "tools": 1, "online": False, "sources": 0, "web": 0,
                                 "contradictions": False, "time": p.max_time} for p in family.profiles().values()], "levels": family.LEVEL_ORDER}
        self.ready.set()
        while True:
            self.answer(*self.jobs.get())


if __name__ == "__main__":
    w = Worker("", "none", 0.0)
    w.start()
    server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(w))
    print(f"http://127.0.0.1:{server.server_address[1]}/", flush=True)
    server.serve_forever()
