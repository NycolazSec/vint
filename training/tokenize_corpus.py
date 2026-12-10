"""Turn each corpus file into a flat array of token ids (uint16), documents
separated by <|endoftext|>. The last 0.5% of every file is held out for
validation.

    python tokenize_corpus.py tokenizer.json corpus data
    python tokenize_corpus.py tokenizer.json corpus data/cpt wiki_fr_general2.txt
"""
import os
import sys

import numpy as np
from tokenizers import Tokenizer

FILES = ["rfc_clean.txt", "wiki_fr_tech.txt", "wiki_fr_general.txt", "wiki_en_tech.txt",
         "wiki_en_general.txt", "tcpcat.txt"]


def docs(path):
    buf = ""
    with open(path, encoding="utf-8", errors="ignore") as f:
        while True:
            block = f.read(8_000_000)
            if not block:
                break
            buf += block
            parts = buf.split("<|endoftext|>")
            buf = parts.pop()
            for p in parts:
                if p.strip():
                    yield p.strip()
    if buf.strip():
        yield buf.strip()


def main():
    tok = Tokenizer.from_file(sys.argv[1])
    corpus, out = sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    eot = tok.token_to_id("<|endoftext|>")
    for name in sys.argv[4:] or FILES:
        path = os.path.join(corpus, name)
        if not os.path.exists(path):
            print(f"skip {name}")
            continue
        ids, batch, chars = [], [], 0
        for d in docs(path):
            batch.append(d)
            chars += len(d)
            if len(batch) == 2000:
                for e in tok.encode_batch(batch):
                    ids.append(np.array(e.ids + [eot], dtype=np.uint16))
                batch = []
        for e in tok.encode_batch(batch):
            ids.append(np.array(e.ids + [eot], dtype=np.uint16))
        arr = np.concatenate(ids)
        cut = int(len(arr) * 0.995)
        stem = name.removesuffix(".txt")
        arr[:cut].tofile(os.path.join(out, f"{stem}.train.bin"))
        arr[cut:].tofile(os.path.join(out, f"{stem}.val.bin"))
        print(f"{name}: {chars/1e6:.0f} M chars -> {len(arr)/1e6:.1f} M tokens "
              f"({chars/len(arr):.2f} chars/token)", flush=True)


if __name__ == "__main__":
    main()
