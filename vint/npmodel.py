"""The same transformer as model.py, computed with NumPy only: runs on any
machine (Linux, Intel Macs, Windows) without MLX. Inference only.

Must stay numerically identical to model.py; tests/test_npmodel.py checks it.
"""
import json
import struct

import numpy as np


def load_safetensors(path):
    """Read a .safetensors file into float32 NumPy arrays (F32, F16 or BF16)."""
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        header = json.loads(f.read(n))
    raw = np.memmap(path, dtype=np.uint8, mode="r", offset=8 + n)
    out = {}
    for name, info in header.items():
        if name == "__metadata__":
            continue
        a, b = info["data_offsets"]
        chunk = raw[a:b]
        if info["dtype"] == "F32":
            arr = chunk.view(np.float32)
        elif info["dtype"] == "F16":
            arr = chunk.view(np.float16).astype(np.float32)
        elif info["dtype"] == "BF16":
            arr = (chunk.view(np.uint16).astype(np.uint32) << 16).view(np.float32)
        else:
            raise ValueError(f"{name}: unsupported dtype {info['dtype']}")
        out[name] = np.array(arr.reshape(info["shape"]), dtype=np.float32)
    return out


def _rms_norm(x, w, eps):
    return x / np.sqrt(np.mean(x * x, axis=-1, keepdims=True) + eps) * w


class NumpyTransformer:
    def __init__(self, config, weights):
        c = self.c = config
        self.hd = c.dim // c.heads
        self.embed = weights["embed.weight"]
        self.norm = weights["norm.weight"]
        self.layers = []
        for i in range(c.layers):
            p = f"blocks.{i}."
            self.layers.append({k: weights[p + v] for k, v in {
                "attn_norm": "attn_norm.weight", "wq": "attn.wq.weight", "wk": "attn.wk.weight",
                "wv": "attn.wv.weight", "wo": "attn.wo.weight", "ff_norm": "ff_norm.weight",
                "w1": "ff.w1.weight", "w2": "ff.w2.weight", "w3": "ff.w3.weight"}.items()})
        inv = c.rope_base ** (-np.arange(0, self.hd, 2, dtype=np.float64) / self.hd)
        ang = np.outer(np.arange(4 * c.context, dtype=np.float64), inv)
        self.cos, self.sin = np.cos(ang).astype(np.float32), np.sin(ang).astype(np.float32)

    def _rope(self, x, offset):
        """Rotate the two halves of each head (MLX's non-traditional RoPE)."""
        n = x.shape[1]
        c, s = self.cos[offset:offset + n], self.sin[offset:offset + n]
        h = x.shape[-1] // 2
        x1, x2 = x[..., :h], x[..., h:]
        return np.concatenate([x1 * c - x2 * s, x1 * s + x2 * c], axis=-1)

    def __call__(self, tokens, cache=None):
        """Logits for each token (shape [len, vocab]) and the updated cache."""
        c, hd = self.c, self.hd
        x = self.embed[np.asarray(tokens)]
        n = len(tokens)
        offset = 0 if cache is None else cache[0][0].shape[1]
        rep = c.heads // c.kv_heads
        rows = np.arange(n)[:, None] + offset
        new_cache = []
        for i, l in enumerate(self.layers):
            h = _rms_norm(x, l["attn_norm"], c.norm_eps)
            q = (h @ l["wq"].T).reshape(n, c.heads, hd).transpose(1, 0, 2)
            k = (h @ l["wk"].T).reshape(n, c.kv_heads, hd).transpose(1, 0, 2)
            v = (h @ l["wv"].T).reshape(n, c.kv_heads, hd).transpose(1, 0, 2)
            q, k = self._rope(q, offset), self._rope(k, offset)
            if cache is not None:
                k = np.concatenate([cache[i][0], k], axis=1)
                v = np.concatenate([cache[i][1], v], axis=1)
            new_cache.append((k, v))
            kk, vv = np.repeat(k, rep, axis=0), np.repeat(v, rep, axis=0)
            att = (q @ kk.transpose(0, 2, 1)) * (hd ** -0.5)
            cols = np.arange(kk.shape[1])[None, :]
            att = np.where(cols <= rows, att, -np.inf)
            att = np.exp(att - att.max(axis=-1, keepdims=True))
            att /= att.sum(axis=-1, keepdims=True)
            o = (att @ vv).transpose(1, 0, 2).reshape(n, -1)
            x = x + o @ l["wo"].T
            h = _rms_norm(x, l["ff_norm"], c.norm_eps)
            a = h @ l["w1"].T
            x = x + ((a / (1 + np.exp(-a))) * (h @ l["w3"].T)) @ l["w2"].T
        x = _rms_norm(x, self.norm, c.norm_eps)
        return x @ self.embed.T, new_cache
