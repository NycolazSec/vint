"""Train the byte-level BPE tokenizer (32k tokens) on a sample of the corpus.

French is over-weighted so French words get whole tokens; digits are split
one by one, so port numbers, addresses and RFC numbers stay exact.

    python train_tokenizer.py corpus tokenizer.json
"""
import os
import sys

from tokenizers import Tokenizer, decoders, models, normalizers, pre_tokenizers, trainers

SPECIALS = [
    "<|endoftext|>", "<|pad|>",
    "<|system|>", "<|user|>", "<|assistant|>", "<|end|>",
    "<|think|>", "<|/think|>",
    "<|tool_call|>", "<|/tool_call|>", "<|tool_result|>", "<|/tool_result|>",
]
# file -> characters to sample from it
SAMPLE = {
    "wiki_fr_tech.txt": 200_000_000,
    "wiki_fr_general.txt": 150_000_000,
    "rfc_clean.txt": 120_000_000,
    "wiki_en_tech.txt": 80_000_000,
    "wiki_en_general.txt": 10_000_000,
    "tcpcat.txt": 5_000_000,
}


def chunks(corpus):
    for name, budget in SAMPLE.items():
        path = os.path.join(corpus, name)
        if not os.path.exists(path):
            print(f"  (skipping missing {name})", flush=True)
            continue
        size = os.path.getsize(path)
        # take evenly spaced 1 MB slices so the sample spans the whole file
        step = max(1, size // max(1, budget // 1_000_000))
        got = 0
        with open(path, "rb") as f:
            pos = 0
            while got < budget and pos < size:
                f.seek(pos)
                raw = f.read(1_000_000).decode("utf-8", errors="ignore")
                for doc in raw.split("<|endoftext|>"):
                    if doc.strip():
                        yield doc
                got += len(raw)
                pos += step
        print(f"  {name}: {got/1e6:.0f} M chars", flush=True)


def main():
    corpus, out = sys.argv[1], sys.argv[2]
    tok = Tokenizer(models.BPE())
    tok.normalizer = normalizers.NFC()
    tok.pre_tokenizer = pre_tokenizers.Sequence([
        pre_tokenizers.Digits(individual_digits=True),
        pre_tokenizers.ByteLevel(add_prefix_space=False, use_regex=True),
    ])
    tok.decoder = decoders.ByteLevel()
    trainer = trainers.BpeTrainer(
        vocab_size=32000, min_frequency=3, special_tokens=SPECIALS,
        initial_alphabet=pre_tokenizers.ByteLevel.alphabet(), show_progress=False)
    tok.train_from_iterator(chunks(corpus), trainer)
    tok.save(out)
    for s in ["Le protocole TCP établit une connexion avec une poignée de main en trois temps.",
              "Redis écoute sur le port 6379 ; ne l'exposez jamais sur Internet.",
              "mlkem768x25519-sha256 is the default key exchange in OpenSSH 10.0.",
              "192.168.1.0/24 contient 254 adresses utilisables."]:
        ids = tok.encode(s).ids
        print(f"{len(ids):3d} tokens | {[tok.id_to_token(i) for i in ids][:24]}")
    print("vocab", tok.get_vocab_size())


if __name__ == "__main__":
    main()
