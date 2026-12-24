"""Validation loss of a run on every source of a data directory, with fixed
windows (same seed), so two runs can be compared on the same text.

    .venv/bin/python training/eval_loss.py runs/clean-big data-domain [batches] > runs/eval-loss-clean-big.json
"""
import json
import os
import sys

import mlx.core as mx
import mlx.nn as nn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import train  # noqa: E402  (PretrainData, and the vint package on sys.path)
from vint.model import Config, Transformer  # noqa: E402


def main():
    run, data = sys.argv[1], sys.argv[2]
    batches = int(sys.argv[3]) if len(sys.argv) > 3 else 16
    c = Config.load(os.path.join(run, "config.json"))
    model = Transformer(c)
    model.load_weights(os.path.join(run, "weights.safetensors"))
    model.eval()
    val = train.PretrainData(data, "val", c.context, seed=1234)
    out = {"run": run, "data": data}
    for i, (name, _) in enumerate(val.src):
        ls = []
        for _ in range(batches):
            x, y, _m = val.batch(4, source=i)
            logits, _ = model(mx.array(x))
            ce = nn.losses.cross_entropy(logits.astype(mx.float32), mx.array(y), reduction="mean")
            ls.append(ce.item())
        out[name] = round(sum(ls) / len(ls), 4)
        print(f"{name:20} {out[name]:.4f}", file=sys.stderr, flush=True)
    print(json.dumps(out))


if __name__ == "__main__":
    main()
