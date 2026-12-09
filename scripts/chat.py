"""Talk with the brain in the terminal.

The model writes its reasoning (shown in grey), may call a tool (the call
and the result are shown), then answers. Tool calls are executed here, by
tools.py, and their results are fed back to the model.

    python chat.py                      # fine-tuned model (runs/sft)
    python chat.py --run runs/pre       # raw pretrained model: text completion
    python chat.py --hide-think "C'est quoi le port 6379 ?"
"""
import argparse
import os
import sys

import mlx.core as mx
from tokenizers import Tokenizer

sys.path.insert(0, os.path.dirname(__file__))
from chat_format import SYSTEM, render  # noqa: E402
from model import Config, Transformer  # noqa: E402
from tools import Tools  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GREY, CYAN, DIM, BOLD, RESET = "\033[90m", "\033[36m", "\033[2m", "\033[1m", "\033[0m"


class Brain:
    def __init__(self, run, temp=0.5, top_p=0.9, rep=1.1, tokenizer=os.path.join(HERE, "tokenizer.json")):
        self.tok = Tokenizer.from_file(tokenizer)
        self.c = Config.load(os.path.join(run, "config.json"))
        self.model = Transformer(self.c)
        self.model.load_weights(os.path.join(run, "weights.safetensors"))
        self.model.set_dtype(mx.bfloat16)
        self.model.eval()
        self.temp, self.top_p, self.rep = temp, top_p, rep
        self.sp = {t: self.tok.token_to_id(t) for t in (
            "<|end|>", "<|think|>", "<|/think|>", "<|tool_call|>", "<|/tool_call|>",
            "<|tool_result|>", "<|/tool_result|>", "<|endoftext|>", "<|assistant|>")}

    def next_token(self, logits, recent):
        logits = logits.astype(mx.float32)
        if self.rep != 1.0 and recent:  # discourage loops
            idx = mx.array(sorted(set(recent[-64:])))
            vals = logits[idx]
            logits[idx] = mx.where(vals > 0, vals / self.rep, vals * self.rep)
        if self.temp <= 0:
            return int(mx.argmax(logits).item())
        probs = mx.softmax(logits / self.temp)
        order = mx.argsort(-probs)
        sorted_p = probs[order]
        keep = mx.cumsum(sorted_p) - sorted_p < self.top_p
        sorted_p = mx.where(keep, sorted_p, 0)
        choice = mx.random.categorical(mx.log(sorted_p + 1e-12))
        return int(order[choice].item())

    def generate(self, ids, stop, budget=400, on_token=None):
        """Sample until a stop token; returns the new token ids (stop included)."""
        ids = ids[-(self.c.context - budget):]
        logits, cache = self.model(mx.array([ids]))
        out = []
        for _ in range(budget):
            t = self.next_token(logits[0, -1], ids + out)
            out.append(t)
            if on_token:
                on_token(out)
            if t in stop:
                break
            logits, cache = self.model(mx.array([[t]]), cache)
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
        if text.endswith("\ufffd"):  # a multi-byte character is not complete yet
            return
        print(text[len(self.printed):], end="", flush=True)
        self.printed = text

    def _open(self, kind):
        self._close()
        self.kind, self.buf, self.printed = kind, [], ""
        if kind == "think" and not self.hide:
            print(f"{GREY}réflexion : ", end="", flush=True)
        elif kind == "call":
            print(f"{CYAN}outil → ", end="", flush=True)

    def _close(self):
        if self.kind == "call" or (self.kind == "think" and not self.hide):
            print(RESET)
        self.kind, self.buf, self.printed = "text", [], ""


def answer(brain, tools, history, question, hide_think=False, max_tools=3):
    """Run one user turn; returns the assistant segments."""
    history.append({"user": question})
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


def parse(brain, out):
    """Split generated ids into think / call / text segments."""
    sp = brain.sp
    segs, cur, kind = [], [], "text"
    for t in out:
        if t in (sp["<|think|>"], sp["<|tool_call|>"]):
            if cur and brain.tok.decode(cur).strip():
                segs.append({kind: brain.tok.decode(cur).strip()})
            cur, kind = [], "think" if t == sp["<|think|>"] else "call"
        elif t in (sp["<|/think|>"], sp["<|/tool_call|>"], sp["<|end|>"], sp["<|endoftext|>"]):
            if cur and brain.tok.decode(cur).strip():
                segs.append({kind: brain.tok.decode(cur).strip()})
            cur, kind = [], "text"
        else:
            cur.append(t)
    if cur and brain.tok.decode(cur).strip():
        segs.append({kind: brain.tok.decode(cur).strip()})
    return segs


def complete(brain, prompt, n=200):
    """Raw text completion, for the pretrained model."""
    ids = brain.tok.encode(prompt).ids
    out = brain.generate(ids, stop={brain.sp["<|endoftext|>"]}, budget=n)
    print(prompt + brain.tok.decode(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("question", nargs="*")
    ap.add_argument("--run", default=os.path.join(HERE, "runs", "sft"))
    ap.add_argument("--temp", type=float, default=0.5)
    ap.add_argument("--hide-think", action="store_true")
    ap.add_argument("--tokenizer", default=os.path.join(HERE, "tokenizer.json"))
    a = ap.parse_args()
    brain = Brain(a.run, temp=a.temp, tokenizer=a.tokenizer)
    pretrained_only = not os.path.basename(os.path.normpath(a.run)).startswith("sft")
    if pretrained_only:
        prompts = [" ".join(a.question)] if a.question else None
        while True:
            p = prompts.pop(0) if prompts else input(f"{BOLD}début de texte> {RESET}")
            complete(brain, p)
            if a.question and not prompts:
                return
    tools = Tools()
    history = []
    if a.question:
        answer(brain, tools, history, " ".join(a.question), a.hide_think)
        return
    print(f"{BOLD}Louis{RESET} — l'IA de tcpcat, entraînée de zéro sur ce Mac. Ctrl-D pour quitter, /reset pour oublier la conversation.")
    while True:
        try:
            q = input(f"\n{BOLD}toi> {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q == "/reset":
            history.clear()
            continue
        print(f"{BOLD}louis>{RESET} ", end="")
        answer(brain, tools, history, q, a.hide_think)
        while sum(len(brain.tok.encode(str(t)).ids) for t in history) > brain.c.context * 0.6 and len(history) > 2:
            history[:2] = []  # forget the oldest exchange


if __name__ == "__main__":
    main()
