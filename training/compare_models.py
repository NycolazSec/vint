"""Compare models that do not share a tokenizer, on the same text.

Two measures, both blind to the tokenizer:

1. Bits per character on held-out text. For every source, the text is the end
   of the corpus file that every model with that source in training held out
   (the last 0.5% of tokens, as tokenize_corpus.py cuts it), so no model saw
   it. Lower is better.
2. A knowledge quiz scored by likelihood: for each prompt, the model "picks"
   the option it finds most probable. No generation, no chat format, so a
   base model and a fine-tuned model are judged the same way.

Plus a few greedy continuations, printed for a human read.

Never train on the quiz: it only means something while unseen.

    .venv/bin/python training/compare_models.py old-base=runs/big:vint/data/tokenizer.json \\
        new-dom=runs/clean-dom:data-clean/tokenizer.json > runs/compare.json 2> runs/compare.txt
"""
import argparse
import json
import math
import os
import sys

import mlx.core as mx
import mlx.nn as nn
import numpy as np
from tokenizers import Tokenizer

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from vint.model import Config, Transformer  # noqa: E402

EOT = "<|endoftext|>"

# (group, source, corpus file, val bins that must stay unseen, each with the tokenizer that cut it)
OLD_TOK, NEW_TOK = "vint/data/tokenizer.json", "data-clean/tokenizer.json"
GENERAL = ["rfc_clean", "wiki_fr_tech", "wiki_fr_general", "wiki_en_tech", "wiki_en_general"]
DOMAIN_FR = ["certfr", "certfr_avis", "man_fr", "mdn_fr", "apache_fr", "k8s_fr", "wikibooks_fr"]
DOMAIN_EN = ["netbooks_en", "owasp", "frr", "freebsd", "man_en", "apache_en", "mdn_en",
             "prometheus", "mitre", "winserver", "k8s_en"]


def sources():
    out = []
    for s in GENERAL:
        out.append(("general", s, f"corpus-clean/{s}.txt",
                    [(f"data/{s}.val.bin", OLD_TOK), (f"data-clean/{s}.val.bin", NEW_TOK)]))
    out.append(("general", "wiki_fr_general2", "corpus-clean/wiki_fr_general2.txt",
                [("data/cpt/wiki_fr_general2.val.bin", OLD_TOK),
                 ("data-clean/cpt/wiki_fr_general2.val.bin", NEW_TOK)]))
    for g, names in (("domain_fr", DOMAIN_FR), ("domain_en", DOMAIN_EN)):
        for s in names:
            out.append((g, s, f"corpus-domain/{s}.txt", [(f"data-domain/{s}.val.bin", NEW_TOK)]))
    return out


# (language, prompt, right option, wrong options). Options start with a space,
# as they would follow the prompt in running text.
QUIZ = [
    ("fr", "Par défaut, le serveur SSH écoute sur le port", " 22", [" 21", " 23", " 25"]),
    ("fr", "Par défaut, un serveur web HTTPS écoute sur le port", " 443", [" 80", " 8080", " 22"]),
    ("fr", "Le service DNS utilise principalement le port", " 53", [" 25", " 110", " 123"]),
    ("fr", "Le bureau à distance de Windows (RDP) utilise le port", " 3389", [" 5900", " 3306", " 1433"]),
    ("fr", "Par défaut, MySQL écoute sur le port", " 3306", [" 5432", " 1521", " 27017"]),
    ("fr", "Par défaut, PostgreSQL écoute sur le port", " 5432", [" 3306", " 6379", " 9200"]),
    ("fr", "Par défaut, Redis écoute sur le port", " 6379", [" 5432", " 11211", " 27017"]),
    ("fr", "Le port 25 est celui du protocole", " SMTP", [" FTP", " SSH", " DNS"]),
    ("fr", "En HTTP, le code de statut qui signifie que la ressource est introuvable est", " 404",
     [" 403", " 500", " 301"]),
    ("fr", "Le protocole qui attribue automatiquement une adresse IP à une machine est", " DHCP",
     [" DNS", " ARP", " SMTP"]),
    ("fr", "Le protocole qui associe une adresse IPv4 à une adresse MAC est", " ARP",
     [" DHCP", " ICMP", " NTP"]),
    ("fr", "La commande ping envoie des messages du protocole", " ICMP", [" SMTP", " FTP", " HTTP"]),
    ("fr", "Le masque de sous-réseau qui correspond à /24 est", " 255.255.255.0",
     [" 255.255.0.0", " 255.0.0.0", " 255.255.255.128"]),
    ("fr", "Une adresse IPv4 est codée sur", " 32 bits", [" 128 bits", " 64 bits", " 16 bits"]),
    ("fr", "Une adresse IPv6 est codée sur", " 128 bits", [" 32 bits", " 64 bits", " 48 bits"]),
    ("fr", "L'établissement d'une connexion TCP se fait en", " trois", [" deux", " quatre", " cinq"]),
    ("fr", "Sur le web, le chiffrement HTTPS repose sur le protocole", " TLS", [" SSH", " FTP", " ARP"]),
    ("fr", "Telnet transmet les mots de passe", " en clair", [" chiffrés", " hachés", " signés"]),
    ("en", "By default, an SSH server listens on port", " 22", [" 21", " 23", " 25"]),
    ("en", "The DNS service mainly uses port", " 53", [" 25", " 110", " 123"]),
    ("en", "By default, Redis listens on port", " 6379", [" 5432", " 11211", " 27017"]),
    ("en", "By default, PostgreSQL listens on port", " 5432", [" 3306", " 6379", " 9200"]),
    ("en", "The default port for the Windows Remote Desktop Protocol is", " 3389",
     [" 5900", " 3306", " 1433"]),
    ("en", "Mail servers using SMTP usually listen on port", " 25", [" 22", " 53", " 110"]),
    ("en", "The HTTP status code for Not Found is", " 404", [" 403", " 500", " 301"]),
    ("en", "The protocol that maps an IPv4 address to a MAC address is", " ARP",
     [" DHCP", " ICMP", " NTP"]),
    ("en", "The ping command sends messages of the protocol", " ICMP", [" SMTP", " FTP", " HTTP"]),
    ("en", "An IPv6 address is", " 128 bits long", [" 32 bits long", " 64 bits long", " 48 bits long"]),
    ("en", "Secure web traffic (HTTPS) is encrypted with", " TLS", [" SSH", " FTP", " ARP"]),
    ("en", "Telnet sends passwords in", " clear text", [" encrypted form", " hashed form", " signed form"]),
]

PROBES = [
    "Le protocole SSH permet",
    "Pour voir les ports en écoute sur une machine Linux, on utilise la commande",
    "Une attaque par déni de service",
    "Le pare-feu nftables",
    "A firewall is",
]


def tail_chars(val_bins, cap):
    """Characters at the end of the corpus file that every listed tokenizer held out."""
    lengths = []
    for path, tok_path in val_bins:
        if not os.path.exists(path):
            return 0
        ids = np.fromfile(path, dtype=np.uint16).tolist()
        tok = Tokenizer.from_file(tok_path)
        lengths.append(len(tok.decode(ids, skip_special_tokens=False)))
    return min(int(min(lengths) * 0.9), cap)


def read_tail(path, n):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - n * 4))
        text = f.read().decode("utf-8", errors="ignore")
    return text[-n:]


class Model:
    def __init__(self, name, run, tok_path):
        self.name = name
        self.c = Config.load(os.path.join(run, "config.json"))
        self.model = Transformer(self.c)
        self.model.load_weights(os.path.join(run, "weights.safetensors"))
        self.model.eval()
        self.tok = Tokenizer.from_file(tok_path)
        self.eot = self.tok.token_to_id(EOT)

    def logprobs(self, ids):
        """Log-probability of ids[1:] given what comes before, one window."""
        x = mx.array([ids[:-1]])
        logits, _ = self.model(x)
        ce = nn.losses.cross_entropy(logits.astype(mx.float32)[0], mx.array(ids[1:]), reduction="none")
        return -np.array(ce)

    def nats(self, ids, stride=512):
        """Total negative log-likelihood of ids[1:], sliding windows so most tokens keep a long context."""
        W = self.c.context
        total, done = 0.0, 0  # done: index of the last target already scored
        begin = 0
        while True:
            end = min(begin + W, len(ids))
            lp = self.logprobs(ids[begin:end])  # targets begin+1 .. end-1
            first = max(done + 1, begin + 1)
            total -= float(lp[first - (begin + 1):].sum())
            done = end - 1
            if end == len(ids):
                return total
            begin += stride

    def encode_text(self, text):
        ids = [self.eot]
        for d in text.split(EOT):
            d = d.strip()
            if d:
                ids += self.tok.encode(d).ids + [self.eot]
        return ids

    def option_score(self, prompt, option):
        p = [self.eot] + self.tok.encode(prompt).ids
        full = [self.eot] + self.tok.encode(prompt + option).ids
        k = 0
        while k < len(p) and k < len(full) and p[k] == full[k]:
            k += 1
        lp = self.logprobs(full)  # lp[t-1] is log p(full[t])
        return float(lp[k - 1:].sum())

    def continue_text(self, prompt, n=40, rep=1.2, window=64):
        ids = [self.eot] + self.tok.encode(prompt).ids
        start = len(ids)
        cache = None
        x = ids
        for _ in range(n):
            logits, cache = self.model(mx.array([x]), cache=cache)
            row = np.array(logits[0, -1].astype(mx.float32))
            for t in set(ids[-window:]):
                row[t] = row[t] / rep if row[t] > 0 else row[t] * rep
            nxt = int(row.argmax())
            if nxt == self.eot:
                break
            ids.append(nxt)
            x = [nxt]
        return self.tok.decode(ids[start:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="+", help="name=run_dir:tokenizer.json")
    ap.add_argument("--cap", type=int, default=150_000, help="most characters per source")
    ap.add_argument("--only", help="comma-separated sources (for a quick check)")
    ap.add_argument("--quiz", type=int, default=len(QUIZ), help="how many quiz items")
    a = ap.parse_args()

    models = []
    for spec in a.models:
        name, rest = spec.split("=", 1)
        run, tok = rest.rsplit(":", 1)
        if not os.path.exists(os.path.join(run, "weights.safetensors")):
            print(f"skip {name}: no weights in {run}", file=sys.stderr, flush=True)
            continue
        models.append(Model(name, run, tok))
    if not models:
        sys.exit("no model to compare")

    out = {"models": {m.name: spec for m, spec in zip(models, a.models)}, "bpc": {}, "quiz": {}, "probes": {}}
    only = set(a.only.split(",")) if a.only else None
    groups = {}
    for group, src, path, vals in sources():
        if only and src not in only:
            continue
        if not os.path.exists(path):
            continue
        n = tail_chars(vals, a.cap)
        if n < 2000:
            print(f"skip {src}: only {n} held-out characters", file=sys.stderr, flush=True)
            continue
        text = read_tail(path, n)
        chars = sum(len(d.strip()) for d in text.split(EOT))
        row = {"chars": chars}
        for m in models:
            nats = m.nats(m.encode_text(text))
            row[m.name] = round(nats / math.log(2) / chars, 4)
            g = groups.setdefault(group, {}).setdefault(m.name, [0.0, 0])
            g[0] += nats / math.log(2)
            g[1] += chars
        out["bpc"][src] = row
        print(f"{src:18} {chars:>8} " + " ".join(f"{m.name}={row[m.name]:.3f}" for m in models),
              file=sys.stderr, flush=True)
    out["bpc_groups"] = {g: {k: round(b / c, 4) for k, (b, c) in v.items()} for g, v in groups.items()}

    for m in models:
        right = {"fr": 0, "en": 0}
        picks = []
        for lang, prompt, good, bad in QUIZ[:a.quiz]:
            scores = {o: m.option_score(prompt, o) for o in [good] + bad}
            pick = max(scores, key=scores.get)
            right[lang] += pick == good
            picks.append(pick.strip())
        out["quiz"][m.name] = {"fr": right["fr"], "en": right["en"], "picks": picks}
        out["probes"][m.name] = [m.continue_text(p) for p in PROBES]
    n_fr = sum(1 for q in QUIZ[:a.quiz] if q[0] == "fr")
    n_en = sum(1 for q in QUIZ[:a.quiz] if q[0] == "en")
    out["quiz_size"] = {"fr": n_fr, "en": n_en}

    print("\nbits per character (lower is better)", file=sys.stderr)
    for g, v in out["bpc_groups"].items():
        print(f"  {g:10} " + " ".join(f"{k}={x:.3f}" for k, x in v.items()), file=sys.stderr)
    print(f"\nquiz ({n_fr} fr, {n_en} en)", file=sys.stderr)
    for k, v in out["quiz"].items():
        print(f"  {k:10} fr {v['fr']}/{n_fr}  en {v['en']}/{n_en}", file=sys.stderr)
    print("\ncontinuations", file=sys.stderr)
    for i, p in enumerate(PROBES):
        print(f"\n> {p}", file=sys.stderr)
        for m in models:
            print(f"  [{m.name}] {out['probes'][m.name][i]!r}", file=sys.stderr)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
