"""The NumPy engine must give the same logits as the MLX model."""
import os
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_numpy_matches_mlx(tmp_path=None):
    mx = pytest.importorskip("mlx.core", reason="MLX runs only on Apple silicon (not on the Linux test runners)")
    from mlx.utils import tree_flatten
    from vint.model import Config, Transformer, init_weights
    from vint.npmodel import NumpyTransformer

    mx.set_default_device(mx.cpu)  # the GPU rounds matmuls a little differently
    mx.random.seed(3)
    c = Config(vocab=300, dim=64, layers=2, heads=4, kv_heads=2, hidden=96, context=64)
    m = Transformer(c)
    init_weights(m)
    w = {k: np.array(v) for k, v in tree_flatten(m.parameters())}
    npm = NumpyTransformer(c, w)
    toks = [5, 17, 99, 3, 250, 42, 7]
    ref, cache = m(mx.array([toks]))
    got, npcache = npm(toks)
    assert np.allclose(np.array(ref[0]), got, atol=1e-5), np.abs(np.array(ref[0]) - got).max()
    # incremental decoding with the cache, one token then several tokens
    r1, cache = m(mx.array([[11]]), cache)
    g1, npcache = npm([11], npcache)
    assert np.allclose(np.array(r1[0]), g1, atol=1e-5)
    r2, _ = m(mx.array([[12, 13, 14]]), cache)
    g2, _ = npm([12, 13, 14], npcache)
    assert np.allclose(np.array(r2[0]), g2, atol=1e-5), np.abs(np.array(r2[0]) - g2).max()


if __name__ == "__main__":
    test_numpy_matches_mlx()
    print("ok: NumPy and MLX agree")
