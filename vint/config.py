"""Model hyperparameters, shared by the MLX model and the NumPy engine."""
import json
from dataclasses import asdict, dataclass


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
