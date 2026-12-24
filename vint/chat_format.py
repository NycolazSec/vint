"""The conversation format, shared by fine-tuning and the chat runtime.

    <|system|>...<|end|>
    <|user|>question<|end|>
    <|assistant|><|think|>reasoning<|/think|><|tool_call|>port(6379)<|/tool_call|>
    <|tool_result|>...<|/tool_result|><|think|>...<|/think|>answer<|end|>

The model learns (loss) only on what the assistant writes: its reasoning,
its tool calls and its answers. System text, user text and tool results are
context: their loss mask is 0. Tool results are inserted by the runtime.

An example is a dict: {"system": str, "turns": [{"user": str},
{"assistant": [{"think": str} | {"call": str} | {"result": str} | {"text": str}]}]}
"""

import re

SYSTEM = ("You are Vint, the network and security assistant of tcpcat. You think before "
          "answering, use your tools when a precise fact is at stake, and answer in the "
          "language of the question, English or French, technically and accurately. "
          "If you do not know, say so.")
# How hard Vint thinks, like an effort setting: low answers at once, medium
# reasons briefly, high restates the question, plans, and checks its answer.
EFFORTS = ("low", "medium", "high")


# Who is asking, for models fine-tuned with it: a person in a conversation, or
# tcpcat writing a short report (--ai) or a detailed analysis (--ai-deep).
# No mode keeps the prompt the current models learned.
MODES = {"conversation": "Mode: conversation.",
         "report": "Mode: tcpcat report (--ai).",
         "analysis": "Mode: tcpcat analysis (--ai-deep)."}


def system_for(effort="medium", mode=None):
    """The system prompt for an effort level (and a mode, for models that learned one)."""
    return f"{SYSTEM} Effort: {effort}." + (f" {MODES[mode]}" if mode else "")

_FR = re.compile(r"[éèêàùçôîâûœ]|\b(le|la|les|des|du|une|est|c'est|ce|ça|ca|quoi|koi|comment|pourquoi|quel|quelle|"
                 r"quels|quelles|combien|mon|ma|mes|sur|dans|pour|avec|je|j|qu|il|elle|sert|sont|faut|chez|"
                 r"moi|veut|dire|explique|donne|entre|et|ou|en|au|aux|pas|peut|dois|c|identifie|convertis|adresse|adresses|"
                 r"utilisables|plage|masque|ouvert|ouverts|scanne|regarde|vérifie|verifie|vient|renvoie|fait|parle|dit|mot|passe|de|d|l)\b", re.I)
_EN = re.compile(r"\b(the|is|are|what|whats|how|why|which|who|my|in|for|with|does|do|can|should|of|to|"
                 r"and|or|it|this|that|from|explain|give|me|between|runs|used|mean|means|there|i|i'm|"
                 r"many|much|not|be|vs|about|tell|summarize|summarise|got|get|returns|identify|convert|address|addresses|"
                 r"usable|first|last|range|subnets|provider|gives|worry|exposed|expose|dangerous|default|listen|"
                 r"listens|secure|protect|best|practices|say|says|defines|specified|answering|where|whats|as)\b", re.I)


def detect_lang(text, default="en"):
    """'fr' or 'en' from a few frequent words; `default` when nothing tells."""
    fr, en = len(_FR.findall(text)), len(_EN.findall(text))
    return "fr" if fr > en else "en" if en > fr else default


def render(tok, example):
    """Token ids and loss mask for one example."""
    sp = {t: tok.token_to_id(t) for t in (
        "<|system|>", "<|user|>", "<|assistant|>", "<|end|>", "<|think|>", "<|/think|>",
        "<|tool_call|>", "<|/tool_call|>", "<|tool_result|>", "<|/tool_result|>", "<|endoftext|>")}
    ids, mask = [], []

    def add(token_ids, learn):
        ids.extend(token_ids)
        mask.extend([1 if learn else 0] * len(token_ids))

    def text(s):
        return tok.encode(s, add_special_tokens=False).ids

    add([sp["<|system|>"]] + text(example.get("system", SYSTEM)) + [sp["<|end|>"]], False)
    for turn in example["turns"]:
        if "user" in turn:
            add([sp["<|user|>"]] + text(turn["user"]) + [sp["<|end|>"]], False)
            continue
        add([sp["<|assistant|>"]], False)
        for seg in turn["assistant"]:
            if "think" in seg:
                add([sp["<|think|>"]] + text(seg["think"]) + [sp["<|/think|>"]], True)
            elif "call" in seg:
                add([sp["<|tool_call|>"]] + text(seg["call"]) + [sp["<|/tool_call|>"]], True)
            elif "result" in seg:
                add([sp["<|tool_result|>"]] + text(seg["result"]) + [sp["<|/tool_result|>"]], False)
            elif "text" in seg:
                add(text(seg["text"]), True)
        add([sp["<|end|>"]], True)
    add([sp["<|endoftext|>"]], False)
    return ids, mask
