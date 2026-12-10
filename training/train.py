"""Train the model: pretraining on the corpus, or fine-tuning on conversations.

Mixed precision: the model computes in bfloat16, the optimizer keeps float32
master weights. AdamW, linear warmup then cosine decay, gradient clipping,
gradient accumulation. Checkpoints are resumable.

    python train.py pretrain --out runs/pre --tokens 550e6
    python train.py sft --init runs/pre --out runs/sft --data data/sft.jsonl
"""
import argparse
import json
import math
import os
import sys
import time

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim
import numpy as np
from mlx.utils import tree_flatten, tree_map, tree_map_with_path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.model import Config, Transformer, count_params, init_weights  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# share of pretraining tokens per source
MIX = {
    "wiki_fr_tech": 0.24,
    "wiki_fr_general": 0.26,
    "rfc_clean": 0.26,
    "wiki_en_tech": 0.17,
    "wiki_en_general": 0.03,
    "tcpcat": 0.04,
}


# ---------------------------------------------------------------- data
class PretrainData:
    def __init__(self, data_dir, split, ctx, seed):
        mix_path = os.path.join(data_dir, "mix.json")  # written by plan_mix.py from real token counts
        mix = json.load(open(mix_path)) if os.path.exists(mix_path) else MIX
        self.ctx = ctx
        self.rng = np.random.default_rng(seed)
        self.src, w = [], []
        for name, share in mix.items():
            path = os.path.join(data_dir, f"{name}.{split}.bin")
            if os.path.exists(path) and os.path.getsize(path) > 2 * (ctx + 1) * 2:
                self.src.append((name, np.memmap(path, dtype=np.uint16, mode="r")))
                w.append(share)
        self.w = np.array(w) / sum(w)

    def batch(self, b, source=None):
        xs = []
        for _ in range(b):
            i = source if source is not None else self.rng.choice(len(self.src), p=self.w)
            arr = self.src[i][1]
            o = self.rng.integers(0, len(arr) - self.ctx - 1)
            xs.append(np.asarray(arr[o:o + self.ctx + 1], dtype=np.int32))
        a = np.stack(xs)
        return a[:, :-1], a[:, 1:], np.ones((b, self.ctx), dtype=np.float32)


class SFTData:
    """Conversations, packed into fixed-length rows; loss only on the assistant."""

    def __init__(self, path, tok, ctx, seed, val_frac=0.03):
        from vint.chat_format import render
        rows = [json.loads(l) for l in open(path, encoding="utf-8")]
        self.rng = np.random.default_rng(seed)
        self.rng.shuffle(rows)
        n_val = max(20, int(len(rows) * val_frac))
        self.ctx = ctx
        self.pad = tok.token_to_id("<|pad|>")
        enc = []
        for r in rows:
            ids, m = render(tok, r)
            if len(ids) <= ctx + 1:
                enc.append((ids, m))
        self.val, self.train = enc[:n_val], enc[n_val:]
        self.split = {"train": self.train, "val": self.val}
        self.replay, self.replay_frac, self.replay_weight = None, 0.0, 0.0
        print(f"sft: {len(self.train)} train, {len(self.val)} val conversations, "
              f"{sum(len(i) for i, _ in self.train)/1e6:.2f} M tokens", flush=True)

    def batch(self, b, split="train"):
        pool = self.split[split]
        X = np.full((b, self.ctx), self.pad, dtype=np.int32)
        Y = np.full((b, self.ctx), self.pad, dtype=np.int32)
        M = np.zeros((b, self.ctx), dtype=np.float32)
        for row in range(b):
            if self.replay is not None and split == "train" and self.rng.random() < self.replay_frac:
                # plain pretraining text, lightly weighted: keeps the language from drifting
                x, y, _ = self.replay.batch(1)
                X[row], Y[row], M[row] = x[0], y[0], self.replay_weight
                continue
            pos = 0
            while True:  # pack conversations until the row is full
                ids, m = pool[self.rng.integers(len(pool))]
                n = len(ids) - 1
                if pos + n > self.ctx:
                    break
                X[row, pos:pos + n] = ids[:-1]
                Y[row, pos:pos + n] = ids[1:]
                M[row, pos:pos + n] = m[1:]
                pos += n
                if pos > self.ctx * 0.85:
                    break
        return X, Y, M


# ---------------------------------------------------------------- training
def lr_at(step, total, peak, warmup, floor):
    if step < warmup:
        return peak * (step + 1) / warmup
    t = min(1.0, (step - warmup) / max(1, total - warmup))
    return floor + 0.5 * (peak - floor) * (1 + math.cos(math.pi * t))


def save(out, master, opt, step, extra):
    os.makedirs(out, exist_ok=True)
    mx.save_safetensors(os.path.join(out, "weights.tmp.safetensors"), dict(tree_flatten(master)))
    mx.save_safetensors(os.path.join(out, "optimizer.tmp.safetensors"), dict(tree_flatten(opt.state)))
    os.replace(os.path.join(out, "weights.tmp.safetensors"), os.path.join(out, "weights.safetensors"))
    os.replace(os.path.join(out, "optimizer.tmp.safetensors"), os.path.join(out, "optimizer.safetensors"))
    with open(os.path.join(out, "state.json"), "w") as f:
        json.dump({"step": step, **extra}, f)


def sample(model, tok, prompt, n=60, temp=0.7):
    ids = tok.encode(prompt).ids
    x = mx.array([ids])
    logits, cache = model(x)
    out = []
    for _ in range(n):
        nxt = mx.random.categorical(logits[:, -1, :].astype(mx.float32) / temp)
        t = nxt.item()
        if t == tok.token_to_id("<|endoftext|>"):
            break
        out.append(t)
        logits, cache = model(nxt.reshape(1, 1), cache)
    return tok.decode(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["pretrain", "sft"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--init", help="start from this run's weights (sft)")
    ap.add_argument("--data", default=os.path.join(HERE, "data"))
    ap.add_argument("--tokenizer", default=os.path.join(HERE, "vint", "data", "tokenizer.json"))
    ap.add_argument("--tokens", type=float, default=550e6, help="pretraining token budget")
    ap.add_argument("--epochs", type=float, default=3, help="sft epochs")
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--accum", type=int, default=4)
    ap.add_argument("--lr", type=float, default=None)
    ap.add_argument("--warmup", type=int, default=None)
    ap.add_argument("--eval-every", type=int, default=500)
    ap.add_argument("--save-every", type=int, default=250)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--replay", type=float, default=0.0, help="sft: share of rows taken from pretraining text")
    ap.add_argument("--replay-weight", type=float, default=0.25, help="sft: loss weight of those rows")
    ap.add_argument("--replay-data", default=os.path.join(HERE, "data"), help="sft: the pretraining data directory")
    a = ap.parse_args()

    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(a.tokenizer)
    mx.random.seed(a.seed)

    if a.init:
        c = Config.load(os.path.join(a.init, "config.json"))
    else:
        c = Config(vocab=tok.get_vocab_size())
    model = Transformer(c)
    init_weights(model)
    if a.init:
        model.load_weights(os.path.join(a.init, "weights.safetensors"))
    print(f"model: {count_params(model)/1e6:.1f}M parameters, {c}", flush=True)

    if a.mode == "pretrain":
        train = PretrainData(a.data, "train", c.context, a.seed)
        val = PretrainData(a.data, "val", c.context, 1234)
        print("sources:", [(n, f"{len(m)/1e6:.0f}M tok", round(w, 3)) for (n, m), w in zip(train.src, train.w)])
        tokens_per_step = a.batch * a.accum * c.context
        total = int(a.tokens // tokens_per_step)
        peak, warmup, floor = a.lr or 1e-3, a.warmup or 700, (a.lr or 1e-3) / 10
    else:
        sft = SFTData(a.data, tok, c.context, a.seed)
        if a.replay > 0:
            sft.replay = PretrainData(a.replay_data, "train", c.context, a.seed + 7)
            sft.replay_frac, sft.replay_weight = a.replay, a.replay_weight
            print(f"replay: {a.replay:.0%} of rows from pretraining text, weight {a.replay_weight}", flush=True)
        tokens_per_step = a.batch * a.accum * c.context
        total = int(a.epochs * sum(len(i) for i, _ in sft.train) / (tokens_per_step * 0.85))
        peak, warmup, floor = a.lr or 1e-4, a.warmup or 50, (a.lr or 1e-4) / 10

    os.makedirs(a.out, exist_ok=True)
    c.save(os.path.join(a.out, "config.json"))

    master = tree_map(lambda p: p.astype(mx.float32), model.trainable_parameters())
    model.set_dtype(mx.bfloat16)
    opt = optim.AdamW(learning_rate=peak, betas=[0.9, 0.95], eps=1e-8, weight_decay=0.1)
    opt.init(master)
    holder = {"p": master}
    start = 0
    state_path = os.path.join(a.out, "state.json")
    if os.path.exists(state_path):  # resume
        st = json.load(open(state_path))
        start = st["step"]
        # rebuild from the live trees: a save/load round trip drops the empty
        # entries of weightless modules (RoPE)
        w = mx.load(os.path.join(a.out, "weights.safetensors"))
        o = mx.load(os.path.join(a.out, "optimizer.safetensors"))
        holder["p"] = tree_map_with_path(lambda k, _: w[k], master)
        opt.state = tree_map_with_path(lambda k, v: o.get(k, v), opt.state)
        model.update(tree_map(lambda p: p.astype(mx.bfloat16), holder["p"]))
        data = train if a.mode == "pretrain" else sft
        data.rng = np.random.default_rng(a.seed + start)  # fresh batches, not a replay
        print(f"resumed at step {start}", flush=True)
    else:
        model.update(tree_map(lambda p: p.astype(mx.bfloat16), holder["p"]))

    def loss_fn(m, x, y, mask):
        logits, _ = m(x)
        ce = nn.losses.cross_entropy(logits.astype(mx.float32), y, reduction="none")
        return (ce * mask).sum() / mx.maximum(mask.sum(), 1)

    grad_fn = nn.value_and_grad(model, loss_fn)

    micro = mx.compile(lambda x, y, mask: grad_fn(model, x, y, mask), inputs=[model.state], outputs=[model.state])
    eval_loss = mx.compile(lambda x, y, mask: loss_fn(model, x, y, mask), inputs=[model.state])

    def apply(grads, lr):
        grads = tree_map(lambda g: g.astype(mx.float32) / a.accum, grads)
        grads, norm = optim.clip_grad_norm(grads, 1.0)
        opt.learning_rate = lr
        holder["p"] = opt.apply_gradients(grads, holder["p"])
        model.update(tree_map(lambda p: p.astype(mx.bfloat16), holder["p"]))
        return norm

    def evaluate():
        model.eval()
        out = {}
        if a.mode == "pretrain":
            for i, (name, _) in enumerate(val.src):
                ls = []
                for _ in range(4):
                    x, y, m = val.batch(a.batch, source=i)
                    ls.append(eval_loss(mx.array(x), mx.array(y), mx.array(m)).item())
                out[name] = round(sum(ls) / len(ls), 3)
        else:
            ls = []
            for _ in range(12):
                x, y, m = sft.batch(a.batch, "val")
                ls.append(eval_loss(mx.array(x), mx.array(y), mx.array(m)).item())
            out["val"] = round(sum(ls) / len(ls), 3)
        model.train()
        return out

    log = open(os.path.join(a.out, "log.jsonl"), "a")
    print(f"training: steps {start}->{total}, {tokens_per_step} tokens/step, peak lr {peak}", flush=True)
    t0, seen, losses = time.time(), 0, []
    for step in range(start, total):
        lr = lr_at(step, total, peak, warmup, floor)
        acc = None
        for _ in range(a.accum):
            x, y, m = train.batch(a.batch) if a.mode == "pretrain" else sft.batch(a.batch)
            loss, g = micro(mx.array(x), mx.array(y), mx.array(m))
            acc = g if acc is None else tree_map(lambda u, v: u + v, acc, g)
            mx.eval(loss, acc)
            losses.append(loss.item())
            seen += x.size
        norm = apply(acc, lr)
        mx.eval(holder["p"], opt.state, norm)

        if (step + 1) % 25 == 0:
            dt = time.time() - t0
            rec = {"step": step + 1, "loss": round(sum(losses) / len(losses), 4), "lr": lr,
                   "gnorm": round(norm.item(), 3), "tok_s": int(seen / dt),
                   "eta_h": round((total - step - 1) * tokens_per_step / max(1, seen / dt) / 3600, 2)}
            print(json.dumps(rec), flush=True)
            log.write(json.dumps(rec) + "\n")
            log.flush()
            t0, seen, losses = time.time(), 0, []
        if (step + 1) % a.save_every == 0 or step + 1 == total:
            save(a.out, holder["p"], opt, step + 1, {"total": total})
        if (step + 1) % a.eval_every == 0 or step + 1 == total:
            ev = evaluate()
            rec = {"step": step + 1, "eval": ev}
            if a.mode == "pretrain":
                rec["samples"] = [sample(model, tok, p) for p in (
                    "Le protocole TCP", "Le port 22 est utilisé par", "Une attaque par déni de service")]
            print(json.dumps(rec, ensure_ascii=False), flush=True)
            log.write(json.dumps(rec, ensure_ascii=False) + "\n")
            log.flush()
    print("done", flush=True)


if __name__ == "__main__":
    main()
