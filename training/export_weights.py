"""Turn a training checkpoint into the files users download: the weights in
float16 (half the size, same answers) and the model config.

    python training/export_weights.py runs/sft dist
    gh release create v0.1.0 dist/vint.safetensors dist/config.json
"""
import os
import shutil
import sys

import mlx.core as mx


def main():
    run, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    weights = {k: v.astype(mx.float16) for k, v in mx.load(os.path.join(run, "weights.safetensors")).items()}
    mx.save_safetensors(os.path.join(out, "vint.safetensors"), weights)
    shutil.copy(os.path.join(run, "config.json"), os.path.join(out, "config.json"))
    size = os.path.getsize(os.path.join(out, "vint.safetensors")) / 1e6
    print(f"{len(weights)} tensors, {size:.0f} MB -> {out}/vint.safetensors")


if __name__ == "__main__":
    main()
