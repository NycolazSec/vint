"""Make a deeper model from a trained one (depth up-scaling).

Two copies of the layers are stacked: the first copy without its last
layers, the second without its first ones. For 10 layers grown to 18:
layers 0-8, then layers 1-9. The deeper model starts close to the trained
one instead of from nothing, and is then trained further:

    python grow.py runs/cpt runs/grow 18
    python train.py pretrain --init runs/grow --out runs/big --data data/cpt ...
"""
import json
import os
import sys

import mlx.core as mx


def main():
    src, dst, depth = sys.argv[1], sys.argv[2], int(sys.argv[3])
    c = json.load(open(os.path.join(src, "config.json")))
    n = c["layers"]
    if not n < depth <= 2 * n:
        sys.exit(f"depth must be between {n + 1} and {2 * n}")
    w = mx.load(os.path.join(src, "weights.safetensors"))
    first = depth // 2  # layers 0..first-1 of the first copy
    start = n - (depth - first)  # then layers start..n-1 of the second
    order = list(range(first)) + list(range(start, n))
    out = {k: v for k, v in w.items() if not k.startswith("blocks.")}
    for new, old in enumerate(order):
        for k, v in w.items():
            if k.startswith(f"blocks.{old}."):
                out[f"blocks.{new}." + k[len(f"blocks.{old}."):]] = v
    os.makedirs(dst, exist_ok=True)
    mx.save_safetensors(os.path.join(dst, "weights.safetensors"), out)
    json.dump(dict(c, layers=depth), open(os.path.join(dst, "config.json"), "w"), indent=2)
    print(f"{n} -> {depth} layers (from layers {order}), {sum(v.size for v in out.values()) / 1e6:.1f}M parameters -> {dst}")


if __name__ == "__main__":
    main()
