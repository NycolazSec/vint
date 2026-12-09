"""Measure training speed (tokens/s) of a few model sizes on this Mac."""
import sys
import time

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim

import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the repo root, for `vint`
from vint.model import Config, Transformer, init_weights, count_params  # noqa: E402

CONFIGS = {
    "s": Config(dim=512, layers=10, heads=8, kv_heads=4, hidden=1408),
    "m": Config(dim=640, layers=12, heads=10, kv_heads=5, hidden=1728),
    "l": Config(dim=768, layers=14, heads=12, kv_heads=4, hidden=2048),
}


def run(name, c, batch, dtype):
    model = Transformer(c)
    init_weights(model)
    if dtype == "bf16":
        model.set_dtype(mx.bfloat16)
    opt = optim.AdamW(learning_rate=3e-4, betas=[0.9, 0.95], weight_decay=0.1)

    def loss_fn(m, x, y):
        logits, _ = m(x)
        return nn.losses.cross_entropy(logits.astype(mx.float32), y, reduction="mean")

    state = [model.state, opt.state]

    def step(x, y):
        loss, grads = nn.value_and_grad(model, loss_fn)(model, x, y)
        grads, _ = optim.clip_grad_norm(grads, 1.0)
        opt.update(model, grads)
        return loss

    step = mx.compile(step, inputs=state, outputs=state)
    x = mx.random.randint(0, c.vocab, (batch, c.context))
    y = mx.random.randint(0, c.vocab, (batch, c.context))
    t = time.time()
    for _ in range(2):
        mx.eval(step(x, y), state)
    print(f"warmup {time.time() - t:.1f}s", flush=True)
    n = 5
    t = time.time()
    for _ in range(n):
        loss = step(x, y)
        mx.eval(loss, state)
    dt = time.time() - t
    toks = n * batch * c.context / dt
    params = count_params(model)
    flops = 6 * params * toks + 12 * c.layers * c.dim * c.context * toks  # matmuls + attention
    print(f"{name} {dtype}: {params/1e6:.1f}M params, batch {batch}x{c.context}: {toks:,.0f} tok/s, ~{flops/1e12:.2f} TFLOPS, mem {mx.get_peak_memory()/1e9:.1f} GB", flush=True)
    mx.reset_peak_memory()


if __name__ == "__main__":
    # python bench.py s 8 bf16
    name, batch, dtype = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    run(name, CONFIGS[name], batch, dtype)
