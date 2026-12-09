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

SYSTEM = ("Tu es Cerveau, l'assistant réseau et sécurité de tcpcat. Tu réfléchis avant de "
          "répondre, tu utilises tes outils quand une donnée précise est en jeu, et tu "
          "réponds en français, de façon technique et exacte. Si tu ne sais pas, tu le dis.")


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
