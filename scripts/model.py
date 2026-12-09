"""A decoder-only transformer, written from scratch with MLX.

The same family of architecture as today's large language models: token
embeddings, a stack of pre-norm blocks (RMSNorm, causal self-attention with
rotary positions and grouped-query heads, a SwiGLU feed-forward), a final
norm, and an output layer tied to the embeddings. It predicts the next token.
"""
from dataclasses import dataclass, asdict
import json
import math

import mlx.core as mx
import mlx.nn as nn


@dataclass
class Config:
    vocab: int = 32000
    dim: int = 512
    layers: int = 10
    heads: int = 8
    kv_heads: int = 4
    hidden: int = 1408  # SwiGLU width, about 8/3 of dim
    context: int = 1024
    rope_base: float = 10000.0
    norm_eps: float = 1e-5

    def save(self, path):
        with open(path, "w") as f:
            json.dump(asdict(self), f, indent=2)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(**json.load(f))


class Attention(nn.Module):
    def __init__(self, c: Config):
        super().__init__()
        self.heads, self.kv_heads = c.heads, c.kv_heads
        self.head_dim = c.dim // c.heads
        self.scale = self.head_dim ** -0.5
        self.wq = nn.Linear(c.dim, c.heads * self.head_dim, bias=False)
        self.wk = nn.Linear(c.dim, c.kv_heads * self.head_dim, bias=False)
        self.wv = nn.Linear(c.dim, c.kv_heads * self.head_dim, bias=False)
        self.wo = nn.Linear(c.heads * self.head_dim, c.dim, bias=False)
        self.rope = nn.RoPE(self.head_dim, traditional=False, base=c.rope_base)

    def __call__(self, x, mask=None, cache=None):
        B, L, _ = x.shape
        q = self.wq(x).reshape(B, L, self.heads, self.head_dim).transpose(0, 2, 1, 3)
        k = self.wk(x).reshape(B, L, self.kv_heads, self.head_dim).transpose(0, 2, 1, 3)
        v = self.wv(x).reshape(B, L, self.kv_heads, self.head_dim).transpose(0, 2, 1, 3)
        if cache is not None:
            k_cache, v_cache = cache
            offset = k_cache.shape[2]
            q, k = self.rope(q, offset=offset), self.rope(k, offset=offset)
            k = mx.concatenate([k_cache, k], axis=2)
            v = mx.concatenate([v_cache, v], axis=2)
        else:
            q, k = self.rope(q), self.rope(k)
        o = mx.fast.scaled_dot_product_attention(q, k, v, scale=self.scale, mask=mask)
        o = o.transpose(0, 2, 1, 3).reshape(B, L, -1)
        return self.wo(o), (k, v)


class FeedForward(nn.Module):
    def __init__(self, c: Config):
        super().__init__()
        self.w1 = nn.Linear(c.dim, c.hidden, bias=False)
        self.w3 = nn.Linear(c.dim, c.hidden, bias=False)
        self.w2 = nn.Linear(c.hidden, c.dim, bias=False)

    def __call__(self, x):
        return self.w2(nn.silu(self.w1(x)) * self.w3(x))


class Block(nn.Module):
    def __init__(self, c: Config):
        super().__init__()
        self.attn_norm = nn.RMSNorm(c.dim, eps=c.norm_eps)
        self.attn = Attention(c)
        self.ff_norm = nn.RMSNorm(c.dim, eps=c.norm_eps)
        self.ff = FeedForward(c)

    def __call__(self, x, mask=None, cache=None):
        h, cache = self.attn(self.attn_norm(x), mask, cache)
        x = x + h
        return x + self.ff(self.ff_norm(x)), cache


class Transformer(nn.Module):
    def __init__(self, c: Config):
        super().__init__()
        self.config = c
        self.embed = nn.Embedding(c.vocab, c.dim)
        self.blocks = [Block(c) for _ in range(c.layers)]
        self.norm = nn.RMSNorm(c.dim, eps=c.norm_eps)

    def __call__(self, tokens, cache=None):
        x = self.embed(tokens)
        mask = None
        L = tokens.shape[1]
        if L > 1:
            if cache is None:
                mask = "causal"
            else:  # new tokens see the whole cache and the new tokens before them
                offset = cache[0][0].shape[2]
                rows = mx.arange(L)[:, None] + offset
                cols = mx.arange(offset + L)[None, :]
                mask = mx.where(cols <= rows, 0.0, -mx.inf).astype(x.dtype)
        new_cache = []
        for i, b in enumerate(self.blocks):
            x, kv = b(x, mask, None if cache is None else cache[i])
            new_cache.append(kv)
        return self.embed.as_linear(self.norm(x)), new_cache


def init_weights(model: Transformer):
    """GPT-2 style: normal(0, 0.02), residual outputs scaled by depth."""
    c = model.config
    std = 0.02
    resid_std = std / math.sqrt(2 * c.layers)

    def init(path, p):
        if p.ndim < 2:  # norms
            return mx.ones_like(p)
        s = resid_std if path.endswith(("wo.weight", "w2.weight")) else std
        return mx.random.normal(p.shape) * s

    from mlx.utils import tree_map_with_path
    model.update(tree_map_with_path(init, model.parameters()))


def count_params(model) -> int:
    from mlx.utils import tree_flatten
    return sum(v.size for _, v in tree_flatten(model.parameters()))
