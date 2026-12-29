"""Talk with Vint in the terminal.

Vint writes its reasoning (grey), may call a tool (the call and its result
are shown), then answers. Tool calls run here, through vint.tools, and their
results are fed back to the model.

    vint                               # conversation (/effort high to think harder)
    vint "C'est quoi le port 6379 ?"   # one question
    vint --effort low "port 22 ?"      # answer at once, no reasoning
    vint --weights runs/pre --complete "Le protocole TCP"   # raw completion (pretrained model)
"""
import argparse
import json
import os
import platform
import re
import sys
import time
from collections import Counter

from vint import NAME, __version__, paste, term
from vint.chat_format import EFFORTS, detect_lang, render, system_for
from vint.config import Config
from vint.weights import resolve, weights_file

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
GREY, CYAN, DIM, BOLD, RESET = ("\033[90m", "\033[36m", "\033[2m", "\033[1m", "\033[0m") if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else ("",) * 5


def libraries():
    """NumPy and the tokenizer, loaded with the model: the exact engines start without them."""
    global np, Tokenizer
    import numpy as np
    from tokenizers import Tokenizer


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
        libraries()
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
    def __init__(self, directory, temp=0.5, top_p=0.9, rep=1.1, backend="auto", tokenizer=None, no_repeat=8):
        libraries()
        self.tok = Tokenizer.from_file(tokenizer or os.path.join(DATA, "tokenizer.json"))
        self.engine = Engine(directory, backend)
        self.c = self.engine.c
        self.temp, self.top_p, self.rep, self.no_repeat = temp, top_p, rep, no_repeat
        self.rng = np.random.default_rng()
        self.deadline = None  # time.time() past which generation stops (vint --max-time)
        self.forbid = []  # tokens not to be written in this answer (the tool call, once calls were turned down)
        self.refused = []  # calls turned down in the current answer (vint/gate.py)
        self.logps = []  # log-probability of each token of the current answer
        self.sp = {t: self.tok.token_to_id(t) for t in (
            "<|end|>", "<|think|>", "<|/think|>", "<|tool_call|>", "<|/tool_call|>",
            "<|tool_result|>", "<|/tool_result|>", "<|endoftext|>", "<|assistant|>")}
        # numbers are written one digit per token, joined by . : / (addresses, prefixes, versions)
        pieces = [self.tok.id_to_token(i) or "" for i in range(self.tok.get_vocab_size())]
        self.is_num = np.array([any(ch.isdigit() for ch in p) for p in pieces])
        self.is_sep = np.array([bool(p) and set(p) <= set(".:/-") for p in pieces])

    def banned(self, out):
        """Tokens that would repeat a run of `no_repeat` tokens already written: loops are cut at once.
        Digits and separators are never banned: an address is one token per digit,
        so writing it a second time (thinking, then answer) is a long repeated run."""
        n = self.no_repeat
        if not n or len(out) < n:
            return []
        tail = out[-(n - 1):]
        ban = {out[i + n - 1] for i in range(len(out) - n + 1) if out[i:i + n - 1] == tail}
        return [t for t in ban if not (self.is_num[t] or self.is_sep[t])]

    def next_token(self, logits, recent, out=()):
        logits = logits.copy()
        # discourage loops: only in what this answer writes, never a digit nor a separator. Penalizing the question's
        # own tokens pushed the model away from the values it was given (audit of 2026-12-24: answers with numbers
        # backed by nothing, 23 → 19 of 48 without tools, 15 → 13 with them). `recent` is kept for the callers.
        seen = [t for t in list(out)[-64:] if not (self.is_num[t] or self.is_sep[t])]
        if self.rep != 1.0 and seen:
            idx = np.array(sorted(set(seen)))
            vals = logits[idx]
            logits[idx] = np.where(vals > 0, vals / self.rep, vals * self.rep)
        ban = self.banned(list(out)) + list(self.forbid)
        if ban:
            logits[ban] = -np.inf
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
            t = self.next_token(logits, ids + out, out)
            z = logits - logits.max()
            self.logps.append(float(z[t] - np.log(np.exp(z).sum())))  # how sure the model was of it
            out.append(t)
            if on_token:
                on_token(out)
            if t in stop:
                break
            if self.deadline is not None and time.time() > self.deadline:
                break  # out of time: the caller sees an answer cut short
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


REDRAWS = 2  # how many times a step whose tool call was turned down (vint/gate.py) is written again
BUDGET = {"low": 450, "medium": 500, "high": 550}  # new tokens per generation step
UNSURE = {  # effort "max", when the attempts disagree
    "fr": "Attention : seuls {n} de mes {total} essais arrivent à cette réponse. Elle est peut-être fausse : vérifie-la.",
    "en": "Careful: only {n} of my {total} tries reach this answer. It may be wrong: double-check it.",
}
UNKNOWN = {  # effort "max", when no attempt is about the question
    "fr": "Je ne connais pas assez ce sujet pour te répondre correctement : aucun de mes essais ne "
          "traite vraiment ta question. Je préfère ne pas inventer. "
          "Si ta question contient des fautes ou des abréviations, reformule-la et je réessaierai.",
    "en": "I do not know this subject well enough to answer it correctly: none of my tries really "
          "covers your question. I would rather not make something up. "
          "If your question has typos or abbreviations, reword it and I will try again.",
}
OFF_TOPIC = 0.3  # below this share of the question's words, an answer is about something else
NO_ANSWER = {  # said when the model ends without an answer, rather than nothing
    "fr": "Je n'ai pas réussi à répondre à cette question. Reformule-la, ou essaie un autre niveau d'effort.",
    "en": "I could not answer this question. Try rewording it, or another effort level.",
}


LEVELS = EFFORTS + ("max",)
# effort "max": every level, greedy then sampled; (prompt level, temperature)
TRIES = (("low", 0.0), ("medium", 0.0), ("high", 0.0), ("low", 0.6), ("medium", 0.6), ("high", 0.6),
         ("low", 0.6), ("medium", 0.6), ("high", 0.6))


def conclusion(segs):
    """What an attempt concluded: the tools it called, else how its answer starts."""
    calls = [re.sub(r"\s+", "", s["call"]) for s in segs if "call" in s]
    if calls:
        return " → ".join(calls)
    words = re.findall(r"\w+", " ".join(s["text"] for s in segs if "text" in s).lower())
    return " ".join(words[:8])


# words that say nothing about what a question is about
STOP = set("""c est quoi la le les l de des du d un une et ou en entre pour sur dans qu que qui quel quelle quels
quelles comment pourquoi je j tu t il on mon ma mes ton ta tes ce cet cette ca cest koi se s a au aux me moi te toi
faire fait peux peut veux svp stp merci salut bonjour explique expliquer dis donne il y ne pas plus avec par son sa
the an is are what whats how why of to in on for and or it its my i you do does can me please explain tell about
this that with be""".split())


def keywords(text):
    """The words that carry meaning, without accents or case, cut to 5 letters
    so that 'différence' and 'difference', 'attaques' and 'attaque' meet."""
    text = "".join(c for c in __import__("unicodedata").normalize("NFD", text.lower())
                   if __import__("unicodedata").category(c) != "Mn")
    return {w[:5] for w in re.findall(r"\w+", text) if w not in STOP and len(w) > 1}


def anchors(question):
    """The precise terms of a question: acronyms (ACL, VPN) and anything with
    a digit (802.1X, L3, 6379), as keywords. An answer that repeats none of
    them is about something else, however many attempts agree on it."""
    words = re.findall(r"\w+", question)
    precise = " ".join(w for w in words if any(c.isdigit() for c in w) or (len(w) > 1 and w.isupper()))
    return keywords(precise)


def anchored(question, segs):
    want = anchors(question)
    if not want:
        return True
    return bool(want & keywords(" ".join(v for s in segs for k, v in s.items() if k in ("call", "text", "result"))))


def relevance(question, segs):
    """Share of the question's meaningful words found in the answer (calls and
    text): an answer about congestion control does not cover 'tcp' and 'udp'."""
    want = keywords(question)
    if not want:
        return 1.0  # "salut", "merci": nothing to check
    got = keywords(" ".join(v for s in segs for k, v in s.items() if k in ("call", "text", "result")))
    return len(want & got) / len(want)


def deliberate(brain, tools, history, question, on_try=None, mode=None):
    """Answer several times and keep the conclusion most attempts reach.

    A small model's mistakes scatter while the right answer keeps coming
    back, so the attempts (every effort level, greedy then sampled) vote on
    their conclusion. Before the vote, each attempt is checked against the
    question: only the attempts whose answer covers about as many of the
    question's meaningful words as the best one (one word less at most) stay
    in. Among those, the most common conclusion wins, then the attempt the
    model was surest of (mean token log-probability). When fewer than a
    third of the attempts agree, the answer says so; when, on top of that,
    even the best attempt barely touches the question, the model does not
    know the subject and says that instead of reciting something unrelated.
    Returns the segments and the vote, [(conclusion, count), ...], most
    common first."""
    tries, temp = [], brain.temp
    try:
        for i, (level, t) in enumerate(TRIES):
            brain.temp = t
            segs = answer(brain, tools, list(history), question, effort=level, mode=mode,
                          printer=lambda out: None, on_result=lambda call, result: None)
            failed = segs[-1].get("text") in NO_ANSWER.values()
            sure = sum(brain.logps) / max(1, len(brain.logps))
            # a try cut off by its budget loses to a whole one with the same conclusion
            cut = 50 if getattr(brain, "cut", False) else 0
            tries.append((segs, conclusion(segs), sure - (100 if failed else 0) - cut, relevance(question, segs)))
            if on_try:
                on_try(i + 1, len(TRIES))
    finally:
        brain.temp = temp
    votes = Counter(c for _, c, _, _ in tries)
    ok = [t for t in tries if t[2] > -100] or tries
    lang = tools.lang if tools.lang in UNSURE else "en"
    # the question's precise terms (ACL, 802.1X, 6379) must show up in the answer
    held = [t for t in ok if anchored(question, t[0])]
    if not held:  # every try talks about something else: say so
        history.append({"user": question})
        history.append({"assistant": [{"text": UNKNOWN[lang]}]})
        return [{"text": UNKNOWN[lang]}], votes.most_common()
    ok = held
    top = max(t[3] for t in ok)
    # on topic: at most one meaningful word fewer than the best; a stray
    # word ("ouvert") must not outvote seven attempts that agree
    slack = max(0.2, 1 / max(1, len(keywords(question))))
    near = [t for t in ok if t[3] >= top - slack - 1e-9]
    best = max(near, key=lambda x: (votes[x[1]], x[2]))
    segs = [dict(s) for s in best[0]]
    if votes[best[1]] * 3 < len(tries) and top < OFF_TOPIC:  # scattered, and all beside the point
        segs = [{"text": UNKNOWN[lang]}]
    elif votes[best[1]] * 3 < len(tries):  # fewer than a third agree
        segs.append({"text": UNSURE[lang].format(n=votes[best[1]], total=len(tries))})
    history.append({"user": question})
    history.append({"assistant": segs})
    # the kept answer first: "n agree" must count the answer shown, not an
    # off-topic majority that was set aside
    ranked = [(best[1], votes[best[1]])] + [(c, n) for c, n in votes.most_common() if c != best[1]]
    return segs, ranked


def show(segs):
    """Print a finished answer the way the streaming printer would have."""
    for s in segs:
        k, v = next(iter(s.items()))
        if k not in ("think", "call", "result", "text"):
            continue  # a drawing's data (vint/topology.py): for the web page
        print({"think": f"{GREY}thinking: {v}{RESET}", "call": f"{CYAN}tool → {v}{RESET}",
               "result": f"{DIM}{v}{RESET}"}.get(k) or term.shown(v))


def answer(brain, tools, history, question, hide_think=False, max_tools=3, effort="medium",
           printer=None, on_result=None, on_try=None, mode=None, prefill=None, exact=False,
           memory=None):
    """Run one user turn at an effort level; returns the assistant segments.
    `printer` receives the tokens as they come (default: the terminal) and
    `on_result(call, result)` each tool result (default: printed). Effort
    "max" deliberates (see deliberate); `on_try(n, total)` follows it.
    `prefill`: tool calls and their results the answer starts with, as if the
    model had made them (vint/reasoning.py gives it the RFC that defines a
    protocol it is asked about).
    `exact`: an exercise is computed (vint/solve), not written by the model
    (`memory`: the whole conversation, when `history` was shortened for the model).
    Each tool call goes through vint/gate.py first: one whose arguments come
    from nowhere, or that does not fit the question, is not run. The call the
    question itself asks for runs instead when there is one; else the model
    writes that step again, twice at most, then does without tools."""
    if exact:
        r = exercise(tools, history if memory is None else memory, question, mode)
        if r is not None:
            segs = []
            if r.knowledge:  # "explain IS-IS, then..." : the model writes that part, and only that part
                past = list(history)
                segs = answer(brain, tools, past, r.knowledge, hide_think, max_tools, effort, printer, on_result, on_try, mode)
            else:
                tools.lang = r.lang
                brain.votes, brain.logps = [("calculated", 1)], []
            segs = [dict(s) for s in segs] + segments(r)
            history.append({"user": question})
            history.append({"assistant": segs})
            if printer is None:
                show(segments(r))
            return segs
    if effort == "max":
        segs, votes = deliberate(brain, tools, history, question, on_try, mode)
        brain.votes = votes
        if printer is None:
            show([s for s in segs if not (hide_think and "think" in s)])
            print(f"{DIM}({sum(n for _, n in votes)} tries, {votes[0][1]} agree){RESET}")
        return segs
    brain.logps = []
    from vint.provenance import language
    tools.lang = language(question, history, tools.lang)  # the user's own words: a pasted passage does not change it
    history.append({"user": question})
    segs = [dict(s) for s in prefill] if prefill else []
    terminal = printer is None
    printer = printer or Printer(brain, hide_think)
    sp = brain.sp
    stop = {sp["<|end|>"], sp["<|/tool_call|>"], sp["<|endoftext|>"]}
    from vint.gate import Gate, why
    gate, temp, turned_down, used = Gate(question, history[:-1], tools), brain.temp, 0, 0
    brain.refused = []
    for s in segs:
        if "result" in s:
            gate.saw(s["result"])
    while used <= max_tools:
        ids, _ = render(brain.tok, {"system": system_for(effort, mode), "turns": history + [{"assistant": segs}]})
        ids = ids[:-2]  # render closed the turn with <|end|><|endoftext|>: reopen it
        brain.forbid = [sp["<|tool_call|>"]] if turned_down > REDRAWS else []
        brain.temp = max(temp, 0.6) if turned_down else temp  # the same draw would give the same call
        try:
            out = brain.generate(ids, stop=stop, budget=BUDGET[effort], on_token=printer)
        finally:
            brain.forbid, brain.temp = [], temp
        before = len(segs)
        brain.cut = not out or out[-1] not in stop  # ran out of budget mid-answer
        segs.extend(parse(brain, out))
        if out and out[-1] == sp["<|/tool_call|>"] and segs and "call" in segs[-1]:
            verdict = gate.check(segs[-1]["call"])
            if not verdict.allowed:
                brain.refused.append(verdict.as_dict())
                if on_result:
                    on_result(segs[-1]["call"], why(verdict, tools.lang))
                else:
                    print(f"{DIM}{why(verdict, tools.lang)}{RESET}")
                del segs[before:]
                turned_down += 1
                call = gate.suggest() if turned_down == 1 and not any("result" in s for s in segs) else None
                if call:  # the question says what to look up: no need to draw again
                    segs.append({"call": call})
                    segs.append({"result": tools.call(call)})
                    gate.saw(segs[-1]["result"])
                    brain.refused[-1]["instead"] = call
                    used += 1
                    if on_result:
                        on_result(call, segs[-1]["result"])
                    else:
                        print(f"{CYAN}tool → {call}{RESET}\n{DIM}{segs[-1]['result']}{RESET}")
                if turned_down > REDRAWS and not any("result" in s for s in segs):
                    break  # nothing verified to write from: no answer, rather than one from nowhere
                continue
            segs[-1]["call"] = verdict.run
            used += 1
            result = tools.call(segs[-1]["call"])
            gate.saw(result)
            if on_result:
                on_result(segs[-1]["call"], result)
            else:
                print(f"{DIM}{result}{RESET}")
            segs.append({"result": result})
            continue
        break
    if segs and "call" in segs[-1]:
        segs.pop()  # a call cut off before its end was never run: drop it
    if not any("text" in s for s in segs):
        segs.append({"text": NO_ANSWER[tools.lang if tools.lang in NO_ANSWER else "en"]})
        if terminal:
            print(f"{RESET}\n{segs[-1]['text']}", end="")
    if terminal:
        print()
    history.append({"assistant": segs})
    return segs


def exercise(tools, history, question, mode=None):
    """The Solution of an exercise (vint/solve), else of a question on the user's own services (vint/host).
    None when it is neither, or in tcpcat's report modes."""
    if mode in ("report", "analysis"):
        return None
    from vint import faq, host
    from vint.provenance import language
    from vint.solve import solve
    lang = language(question, history, tools.lang)
    r = host.pasted(question, lang) or faq.answer(question, lang)  # a line of ss, then a question many people ask, with its card
    if r is not None:
        return r
    r = solve(question, history, lang) if not host.comes_first(question) else host.read(question, history, lang) or solve(question, history, lang)
    return r if r is not None else host.read(question, history, lang)  # then the user's own machine and services


def segments(r):
    """A Solution (vint/solve/base.py) as segments of an answer; the network goes with it, so that the
    next messages and the page's drawing speak of the same one."""
    segs = [{"text": r.text}]
    for o in getattr(r, "others", None) or ():  # several networks in one message: the one asked about comes last
        segs.append({"topology": o.topology.to_dict(), "simulation": o.simulation or {}, **({"base": o.base.to_dict(), "hypothesis": True} if o.base is not None else {})})
    if r.topology is not None:
        seg = {"topology": r.topology.to_dict(), "simulation": r.simulation or {}}
        if getattr(r, "base", None) is not None:
            seg["base"] = r.base.to_dict()  # a simulation: the network as it was, from which the next question starts
            seg["hypothesis"] = True
        segs.append(seg)
    if getattr(r, "diagnosis", None):
        segs.append({"diagnosis": r.diagnosis})  # the troubleshooting's memory, read back at the next message
    if getattr(r, "reader", "") == "scan" and getattr(r, "scan", None) is not None and r.scan.entries:
        from vint.solve.scan import view
        segs.append({"scan": view(r.scan)})  # the entries the text was computed from: the page's card shows these
    return segs


def answer_json(brain, tools, question, effort, mode=None):
    """Answer one question with no history, for another program (tcpcat --ai):
    the answer's text, the tools it called and what they returned, and how
    sure it is. status is "ok", "unsure" (at max effort, fewer than a third
    of the tries agree; the text then leaves out the warning, the caller
    shows its own) or "unknown" (no answer, or Vint says it does not know)."""
    segs = answer(brain, tools, [], question, hide_think=True, effort=effort, mode=mode,
                  printer=lambda out: None, on_result=lambda call, result: None, exact=True)
    lang = tools.lang if tools.lang in UNKNOWN else "en"
    out = {"question": question, "lang": lang, "effort": effort, "status": "ok", "answer": "", "calls": []}
    if effort == "max":
        votes = getattr(brain, "votes", None) or [("", 0)]
        out["tries"], out["agree"] = sum(n for _, n in votes), votes[0][1]
        if out["agree"] * 3 < out["tries"]:
            out["status"] = "unsure"
    texts = []
    for s in segs:
        if "call" in s:
            out["calls"].append({"call": s["call"], "result": ""})
        elif "result" in s and out["calls"]:
            out["calls"][-1]["result"] = s["result"]
        elif "text" in s:
            t = s["text"]
            if t in (UNKNOWN[lang], NO_ANSWER[lang]):
                out["status"] = "unknown"
            elif not (out["status"] == "unsure" and t == UNSURE[lang].format(n=out["agree"], total=out["tries"])):
                texts.append(t)
    out["answer"] = "" if out["status"] == "unknown" else " ".join(texts).strip()
    return out


def complete(brain, prompt, n=200):
    """Raw text completion, for a pretrained (not fine-tuned) model."""
    ids = brain.tok.encode(prompt).ids
    out = brain.generate(ids, stop={brain.sp["<|endoftext|>"]}, budget=n)
    print(brain.tok.decode(ids + out))  # decoded together, so the space between prompt and text survives


def main():
    ap = argparse.ArgumentParser(prog="vint", description=f"{NAME}, the network and security assistant of tcpcat.")
    ap.add_argument("question", nargs="*", help="a question (default: a conversation)")
    ap.add_argument("--weights", "--run", dest="weights", help="weights directory (default: the cache; without weights, Vint answers with its exact engines only)")
    ap.add_argument("--backend", choices=["auto", "mlx", "numpy"], default="auto")
    ap.add_argument("--temp", type=float, default=0.5, help="sampling temperature (0 = always the most likely token)")
    ap.add_argument("--hide-think", action="store_true", help="do not show the reasoning")
    ap.add_argument("--effort", choices=LEVELS, default=None,
                    help="how hard Vint thinks: low (answers at once), medium (default), high (restates, plans, "
                         "checks), max (answers 9 times and keeps the answer most tries agree on; slower). "
                         "With --model: low, medium, high, max = reasoning low, medium, high, ultra")
    fam = ap.add_argument_group("Vint models (phase 1: five profiles on the same weights)")
    fam.add_argument("--model", choices=["spark", "pulse", "nova", "astral", "zenith", "auto"],
                     help="the profile: how many tries, checks, tools, online sources and how much time "
                          "(auto: chosen from the question); without it, Vint answers as before")
    fam.add_argument("--reasoning", choices=["minimal", "low", "medium", "high", "ultra", "auto"],
                     help="the reasoning level, capped by the profile (default: the profile's own; "
                          "alone, it implies --model auto)")
    fam.add_argument("--list-models", action="store_true", help="list the profiles and exit")
    fam.add_argument("--model-info", metavar="MODEL", help="show a profile's card and exit")
    fam.add_argument("--list-reasoning", action="store_true", help="list the reasoning levels and exit")
    fam.add_argument("--max-time", type=float, metavar="SECONDS",
                     help="hard time limit per answer: later tries are skipped and generation stops at it "
                          "(e.g. 40, the time tcpcat --ai-deep allows)")
    fam.add_argument("--online", action="store_true",
                     help="let Nova, Astral and Zenith consult official online sources (NVD, CISA KEV, FIRST EPSS, "
                          "OSV, CERT-FR, GitHub advisories, RFC Editor), and Astral and Zenith search the web "
                          "and read public pages (through the local SearXNG when it runs; unverified results); never "
                          "your scans, addresses, machine names or secrets. Off by default: without it, only what is already in the "
                          "local cache")
    fam.add_argument("--send-searches", action="store_true", help="with --online: send the searches without showing them first and waiting for a yes "
                                                                  "(for scripts; without it and without a terminal, nothing is sent)")
    fam.add_argument("--explain", action="store_true", help="show why this profile and level, and the checks")
    fam.add_argument("--level-of-explanation", choices=("debutant", "technicien", "administrateur", "expert"), default=None,
                     help="for a computed answer: debutant adds the terms in plain words, administrateur read-only "
                          "commands to check it, expert the binary view of an IPv4 address; technicien (default) "
                          "leaves it as it is")
    ap.add_argument("--complete", action="store_true", help="complete the start of a text (pretrained model)")
    ap.add_argument("--web", action="store_true", help="chat in the browser instead of the terminal")
    ap.add_argument("--port", type=int, default=8766, help="port of the web chat (with --web)")
    ap.add_argument("--allow", default="", help="the machines Vint may scan with tcpcat, comma-separated hosts, "
                                                "IPs or networks: your own only (default: none, so it scans nothing)")
    ap.add_argument("--json", action="store_true",
                    help="answer as JSON, for other programs (tcpcat --ai): the question in the arguments, "
                         "or one question per line on standard input and one JSON answer per line")
    ap.add_argument("--mode", choices=["conversation", "report", "analysis"],
                    help="who is asking, for models fine-tuned with modes: a person (conversation), "
                         "tcpcat --ai (report) or tcpcat --ai-deep (analysis); default: none, as the current models learned")
    ap.add_argument("--tool-format", type=int, choices=[1, 2], default=1,
                    help="tool card format the model learned: 1 (current models) or 2 (category, dictionary fixes)")
    ap.add_argument("--tokenizer", help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version=f"vint {__version__}")
    a = ap.parse_args()
    allow = [x for x in a.allow.split(",") if x.strip()]
    if a.list_models or a.model_info or a.list_reasoning:
        from vint import family
        print(family.list_models() if a.list_models else family.list_reasoning() if a.list_reasoning
              else family.model_info(a.model_info))
        return
    if a.web:  # the page offers the effort levels and the model profiles
        from vint.web import serve
        serve(resolve(a.weights), port=a.port, backend=a.backend, temp=a.temp, effort=a.effort or "medium",
              allow=allow)
        return
    weights = resolve(a.weights)
    if weights is None and a.complete:
        raise SystemExit("vint: --complete needs weights (--weights <directory>), and no version of the model is released yet")
    if not a.complete:
        a.question = paste.one_text(a.question, a.json)
    if a.model or a.reasoning or weights is None:  # without weights, the exact engines answer (vint/without.py)
        from vint.run_family import main as family_main
        return family_main(a, allow)
    a.effort = a.effort or "medium"
    brain = Brain(weights, temp=a.temp, backend=a.backend, tokenizer=a.tokenizer)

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
    tools = Tools(allow=allow, fmt=a.tool_format)
    history = []
    effort = a.effort
    if a.json:
        questions = [paste.with_piped(" ".join(a.question))] if a.question else paste.lines()
        seed = os.environ.get("VINT_SEED")  # benchmarks: one fixed draw per question, whatever the order
        for q in questions:
            if q:
                if seed and weights:  # without the model, nothing is drawn at random
                    import zlib
                    brain.rng = np.random.default_rng([int(seed), zlib.crc32(q.encode())])
                print(json.dumps(answer_json(brain, tools, q, effort, a.mode), ensure_ascii=False), flush=True)
        return
    if a.question:
        answer(brain, tools, history, paste.with_piped(" ".join(a.question)), a.hide_think, effort=effort, mode=a.mode, exact=True)
        return
    print(f"{BOLD}{NAME}{RESET} — the tcpcat AI ({brain.engine.backend}, effort {effort}). "
          "Ctrl-D quits, /reset clears the history, /effort low|medium|high|max changes how hard it thinks.")
    if allow:
        print(f"It may scan: {', '.join(tools.allow)}")
    while True:
        try:
            q = paste.ask(f"\n{BOLD}you> {RESET}", f"{DIM}(several lines: add your question if you like, then an empty line to send){RESET}")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q == "/reset":
            history.clear()
            continue
        if q.startswith("/effort"):
            level = q.split()[1] if len(q.split()) > 1 else ""
            if level in LEVELS:
                effort = level
            print(f"effort: {effort} (choices: {', '.join(LEVELS)})")
            continue
        print(f"{BOLD}vint>{RESET} ", end="")
        answer(brain, tools, history, q, a.hide_think, effort=effort, mode=a.mode, exact=True)
        while sum(len(brain.tok.encode(str(t)).ids) for t in history) > brain.c.context * 0.6 and len(history) > 2:
            history[:2] = []  # forget the oldest exchange


if __name__ == "__main__":
    main()
