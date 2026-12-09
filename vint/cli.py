"""Talk with Vint in the terminal.

Vint writes its reasoning (grey), may call a tool (the call and its result
are shown), then answers. Tool calls run here, through vint.tools, and their
results are fed back to the model.

    vint                               # conversation
    vint "C'est quoi le port 6379 ?"   # one question
    vint --weights runs/pre --complete "Le protocole TCP"   # raw completion (pretrained model)
"""
import argparse
import os
import platform
import sys

import numpy as np
from tokenizers import Tokenizer

from vint import NAME, __version__
from vint.chat_format import SYSTEM, detect_lang, render
from vint.config import Config
from vint.weights import resolve, weights_file

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
GREY, CYAN, DIM, BOLD, RESET = "\033[90m", "\033[36m", "\033[2m", "\033[1m", "\033[0m"


def mlx_available():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        return False
    try:
        import mlx.core  # noqa: F401
        return True
    except ImportError:
        return False


class Engine:
    """The model behind one interface: MLX on Apple Silicon, NumPy elsewhere."""

    def __init__(self, directory, backend="auto"):
        self.c = Config.load(os.path.join(directory, "config.json"))
        path = weights_file(directory)
        self.backend = "mlx" if backend == "mlx" or (backend == "auto" and mlx_available()) else "numpy"
        if self.backend == "mlx":
            import mlx.core as mx
            from vint.model import Transformer
            self.mx = mx
            self.model = Transformer(self.c)
            self.model.load_weights(path)
            self.model.set_dtype(mx.bfloat16)
            self.model.eval()
        else:
            from vint.npmodel import NumpyTransformer, load_safetensors
            self.model = NumpyTransformer(self.c, load_safetensors(path))

    def forward(self, ids, cache=None):
        """Logits of the last position (NumPy float32) and the new cache."""
        if self.backend == "mlx":
            logits, cache = self.model(self.mx.array([ids]), cache)
            return np.array(logits[0, -1].astype(self.mx.float32)), cache
        logits, cache = self.model(ids, cache)
        return logits[-1], cache


class Brain:
    def __init__(self, directory, temp=0.5, top_p=0.9, rep=1.1, backend="auto", tokenizer=None):
        self.tok = Tokenizer.from_file(tokenizer or os.path.join(DATA, "tokenizer.json"))
        self.engine = Engine(directory, backend)
        self.c = self.engine.c
        self.temp, self.top_p, self.rep = temp, top_p, rep
        self.rng = np.random.default_rng()
        self.sp = {t: self.tok.token_to_id(t) for t in (
            "<|end|>", "<|think|>", "<|/think|>", "<|tool_call|>", "<|/tool_call|>",
            "<|tool_result|>", "<|/tool_result|>", "<|endoftext|>", "<|assistant|>")}

    def next_token(self, logits, recent):
        logits = logits.copy()
        if self.rep != 1.0 and recent:  # discourage loops
            idx = np.array(sorted(set(recent[-64:])))
            vals = logits[idx]
            logits[idx] = np.where(vals > 0, vals / self.rep, vals * self.rep)
        if self.temp <= 0:
            return int(logits.argmax())
        p = np.exp((logits - logits.max()) / self.temp)
        p /= p.sum()
        order = np.argsort(-p)
        cum = np.cumsum(p[order])
        keep = order[: int(np.searchsorted(cum, self.top_p)) + 1]
        q = p[keep] / p[keep].sum()
        return int(self.rng.choice(keep, p=q))

    def generate(self, ids, stop, budget=400, on_token=None):
        """Sample until a stop token; returns the new token ids (stop included)."""
        ids = ids[-(self.c.context - budget):]
        logits, cache = self.engine.forward(ids)
        out = []
        for _ in range(budget):
            t = self.next_token(logits, ids + out)
            out.append(t)
            if on_token:
                on_token(out)
            if t in stop:
                break
            logits, cache = self.engine.forward([t], cache)
        return out


class Printer:
    """Streams the assistant's tokens, one colour per segment."""

    def __init__(self, brain, hide_think):
        self.b, self.hide = brain, hide_think
        self.kind, self.buf, self.printed = "text", [], ""

    def __call__(self, out):
        sp, t = self.b.sp, out[-1]
        if t == sp["<|think|>"]:
            return self._open("think")
        if t == sp["<|tool_call|>"]:
            return self._open("call")
        if t in (sp["<|/think|>"], sp["<|/tool_call|>"], sp["<|end|>"], sp["<|endoftext|>"]):
            return self._close()
        self.buf.append(t)
        if self.kind == "think" and self.hide:
            return
        text = self.b.tok.decode(self.buf)
        if text.endswith("�"):  # a multi-byte character is not complete yet
            return
        print(text[len(self.printed):], end="", flush=True)
        self.printed = text

    def _open(self, kind):
        self._close()
        self.kind, self.buf, self.printed = kind, [], ""
        if kind == "think" and not self.hide:
            print(f"{GREY}thinking: ", end="", flush=True)
        elif kind == "call":
            print(f"{CYAN}tool → ", end="", flush=True)

    def _close(self):
        if self.kind == "call" or (self.kind == "think" and not self.hide):
            print(RESET)
        self.kind, self.buf, self.printed = "text", [], ""


def parse(brain, out):
    """Split generated ids into think / call / text segments."""
    sp = brain.sp
    segs, cur, kind = [], [], "text"

    def flush():
        text = brain.tok.decode(cur).strip()
        if text:
            segs.append({kind: text})

    for t in out:
        if t in (sp["<|think|>"], sp["<|tool_call|>"]):
            flush()
            cur, kind = [], "think" if t == sp["<|think|>"] else "call"
        elif t in (sp["<|/think|>"], sp["<|/tool_call|>"], sp["<|end|>"], sp["<|endoftext|>"]):
            flush()
            cur, kind = [], "text"
        else:
            cur.append(t)
    flush()
    return segs


def answer(brain, tools, history, question, hide_think=False, max_tools=3):
    """Run one user turn; returns the assistant segments."""
    history.append({"user": question})
    tools.lang = detect_lang(question, tools.lang)
    segs = []
    printer = Printer(brain, hide_think)
    sp = brain.sp
    stop = {sp["<|end|>"], sp["<|/tool_call|>"], sp["<|endoftext|>"]}
    for _ in range(max_tools + 1):
        ids, _ = render(brain.tok, {"system": SYSTEM, "turns": history + [{"assistant": segs}]})
        ids = ids[:-2]  # render closed the turn with <|end|><|endoftext|>: reopen it
        out = brain.generate(ids, stop=stop, on_token=printer)
        segs.extend(parse(brain, out))
        if out and out[-1] == sp["<|/tool_call|>"] and segs and "call" in segs[-1]:
            result = tools.call(segs[-1]["call"])
            print(f"{DIM}{result}{RESET}")
            segs.append({"result": result})
            continue
        break
    print()
    history.append({"assistant": segs})
    return segs


def complete(brain, prompt, n=200):
    """Raw text completion, for a pretrained (not fine-tuned) model."""
    ids = brain.tok.encode(prompt).ids
    out = brain.generate(ids, stop={brain.sp["<|endoftext|>"]}, budget=n)
    print(brain.tok.decode(ids + out))  # decoded together, so the space between prompt and text survives


def main():
    ap = argparse.ArgumentParser(prog="vint", description=f"{NAME}, the network and security assistant of tcpcat.")
    ap.add_argument("question", nargs="*", help="a question (default: a conversation)")
    ap.add_argument("--weights", "--run", dest="weights", help="weights directory (default: the cache, downloaded on first run)")
    ap.add_argument("--backend", choices=["auto", "mlx", "numpy"], default="auto")
    ap.add_argument("--temp", type=float, default=0.5, help="sampling temperature (0 = always the most likely token)")
    ap.add_argument("--hide-think", action="store_true", help="do not show the reasoning")
    ap.add_argument("--complete", action="store_true", help="complete the start of a text (pretrained model)")
    ap.add_argument("--tokenizer", help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version=f"vint {__version__}")
    a = ap.parse_args()
    brain = Brain(resolve(a.weights), temp=a.temp, backend=a.backend, tokenizer=a.tokenizer)

    if a.complete:
        if a.question:
            complete(brain, " ".join(a.question))
            return
        while True:
            try:
                complete(brain, input(f"{BOLD}text> {RESET}"))
            except (EOFError, KeyboardInterrupt):
                print()
                return

    from vint.tools import Tools
    tools = Tools()
    history = []
    if a.question:
        answer(brain, tools, history, " ".join(a.question), a.hide_think)
        return
    print(f"{BOLD}{NAME}{RESET} — the tcpcat AI ({brain.engine.backend}). Ctrl-D quits, /reset clears the history.")
    while True:
        try:
            q = input(f"\n{BOLD}you> {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q == "/reset":
            history.clear()
            continue
        print(f"{BOLD}vint>{RESET} ", end="")
        answer(brain, tools, history, q, a.hide_think)
        while sum(len(brain.tok.encode(str(t)).ids) for t in history) > brain.c.context * 0.6 and len(history) > 2:
            history[:2] = []  # forget the oldest exchange


if __name__ == "__main__":
    main()
