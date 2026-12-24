"""Step A of the context study: what a longer context (2,048, 4,096 or 8,192
tokens) would cost Vint on this Mac, measured without training anything.

  answers, GPU     time to read a prompt of N tokens, time per generated
                   token with N tokens behind it, attention cache, peak memory
  answers, CPU     the same on the NumPy engine, 2 threads (the way Vint runs
                   while a training is going)
  training steps   forward and backward passes only: no optimizer step, no
                   weight changes, nothing saved. Peak memory and tokens per
                   second, with and without recomputation per layer
  positions        next-token loss of the current weights by position on
                   long held-out RFC text, as they are and with the two usual
                   ways of stretching rotary positions (interpolation, larger
                   base), against what Vint sees today (a sliding 1,024 window)

Every case runs in its own process, so peaks do not mix. A watchdog stops a
case if the Mac starts swapping or runs short of memory. It refuses to start
while a training runs.

  python training/context_probe.py --out runs/context-a
  python training/context_probe.py --summary runs/context-a
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

LENGTHS = (1024, 2048, 4096, 8192)
MICRO_TOKENS = 4096          # tokens per micro-step in tonight's training (batch 4 x 1,024)
GEN_GPU, GEN_CPU = 64, 16    # generated tokens timed per case
SPAN, SHORT, STRIDE = 8192, 1024, 512  # position test: window, today's context, its stride
BUCKETS = ((0, 1024), (1024, 2048), (2048, 4096), (4096, 8192))
WINDOWS = 16                 # long held-out windows for the position test
CASE_TIMEOUT = 20 * 60
SWAP_STOP_MB = 512           # swap growth that stops a case
FREE_STOP_MB = 1000          # free memory under which a case is stopped


# ------------------------------------------------------------------ cases (child processes)

def _load_mlx(weights, dtype="bfloat16"):
    import mlx.core as mx
    from vint.config import Config
    from vint.model import Transformer
    from vint.weights import weights_file
    c = Config.load(os.path.join(weights, "config.json"))
    m = Transformer(c)
    m.load_weights(weights_file(weights))
    m.set_dtype(getattr(mx, dtype))
    m.eval()
    return mx, c, m


def case_infer_mlx(weights, n):
    import numpy as np
    mx, c, m = _load_mlx(weights)
    rng = np.random.default_rng(0)
    warm, _ = m(mx.array([rng.integers(5, c.vocab, 32).tolist()]))
    mx.eval(warm)
    mx.reset_peak_memory()
    base = mx.get_active_memory()
    prompt = rng.integers(5, c.vocab, n - GEN_GPU).tolist()
    t = time.perf_counter()
    logits, cache = m(mx.array([prompt]))
    mx.eval(logits, cache)
    prefill = time.perf_counter() - t
    tok = int(mx.argmax(logits[0, -1]).item())
    t = time.perf_counter()
    for _ in range(GEN_GPU):
        logits, cache = m(mx.array([[tok]]), cache)
        tok = int(mx.argmax(logits[0, -1]).item())
    gen = (time.perf_counter() - t) / GEN_GPU
    kv = sum(k.nbytes + v.nbytes for k, v in cache)
    return {"prefill_s": prefill, "ms_per_token": gen * 1000, "kv_mb": kv / 2**20,
            "weights_mb": base / 2**20, "peak_mb": mx.get_peak_memory() / 2**20}


def case_infer_numpy(weights, n):
    import resource
    import numpy as np
    from vint.config import Config
    from vint.npmodel import NumpyTransformer, load_safetensors
    from vint.weights import weights_file
    c = Config.load(os.path.join(weights, "config.json"))
    c.context = max(c.context, n // 4)  # the engine's rotary table covers 4 x context
    m = NumpyTransformer(c, load_safetensors(weights_file(weights)))
    rng = np.random.default_rng(0)
    m(rng.integers(5, c.vocab, 16).tolist())
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    prompt = rng.integers(5, c.vocab, n - GEN_CPU).tolist()
    t = time.perf_counter()
    logits, cache = m(prompt)
    prefill = time.perf_counter() - t
    tok = int(np.argmax(logits[-1]))
    t = time.perf_counter()
    for _ in range(GEN_CPU):
        logits, cache = m([tok], cache)
        tok = int(np.argmax(logits[-1]))
    gen = (time.perf_counter() - t) / GEN_CPU
    kv = sum(k.nbytes + v.nbytes for k, v in cache)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # bytes on macOS
    return {"prefill_s": prefill, "ms_per_token": gen * 1000, "kv_mb": kv / 2**20,
            "peak_mb": peak / 2**20, "before_mb": before / 2**20,
            "threads": os.environ.get("VECLIB_MAXIMUM_THREADS")}


def case_train(weights, n, recompute):
    """Forward and backward passes as in train.py (bfloat16, compiled), no
    optimizer step: the weights never change and nothing is written."""
    import numpy as np
    import mlx.core as mx
    import mlx.nn as nn
    from vint.config import Config
    from vint.model import Transformer
    c = Config.load(os.path.join(weights, "config.json"))
    m = Transformer(c)
    m.set_dtype(mx.bfloat16)
    b = max(1, MICRO_TOKENS // n)
    ck = [nn.utils.checkpoint(blk, lambda x, blk=blk: blk(x, "causal")[0]) for blk in m.blocks] if recompute else None

    def forward(model, x):
        h = model.embed(x)
        for i, blk in enumerate(model.blocks):
            h = ck[i](h) if ck else blk(h, "causal")[0]
        return model.embed.as_linear(model.norm(h))

    def loss_fn(model, x, y):
        return nn.losses.cross_entropy(forward(model, x).astype(mx.float32), y, reduction="mean")

    grad_fn = nn.value_and_grad(m, loss_fn)
    compiled = True
    try:
        step = mx.compile(lambda x, y: grad_fn(m, x, y), inputs=[m.state], outputs=[m.state])
        rng = np.random.default_rng(0)
        xy = rng.integers(5, c.vocab, (b, n + 1))
        loss, grads = step(mx.array(xy[:, :-1]), mx.array(xy[:, 1:]))
        mx.eval(loss, grads)
    except Exception:
        compiled = False
        step = lambda x, y: grad_fn(m, x, y)  # noqa: E731
    rng = np.random.default_rng(1)
    xy = rng.integers(5, c.vocab, (b, n + 1))
    loss, grads = step(mx.array(xy[:, :-1]), mx.array(xy[:, 1:]))  # warm-up
    mx.eval(loss, grads)
    del loss, grads
    mx.reset_peak_memory()
    times = []
    for s in range(3):
        xy = rng.integers(5, c.vocab, (b, n + 1))
        t = time.perf_counter()
        loss, grads = step(mx.array(xy[:, :-1]), mx.array(xy[:, 1:]))
        mx.eval(loss, grads)
        times.append(time.perf_counter() - t)
        del loss, grads
    sec = sorted(times)[1]
    return {"batch": b, "tokens": b * n, "seconds": sec, "tok_s": b * n / sec,
            "peak_mb": mx.get_peak_memory() / 2**20, "compiled": compiled}


def case_optimizer(weights):
    """What training adds whatever the context: a float32 master copy of the
    weights, the two AdamW moments and the float32 gradient sum."""
    import mlx.core as mx
    import mlx.optimizers as optim
    from mlx.utils import tree_map
    from vint.config import Config
    from vint.model import Transformer
    c = Config.load(os.path.join(weights, "config.json"))
    m = Transformer(c)
    before = mx.get_active_memory()
    master = tree_map(lambda p: p.astype(mx.float32), m.trainable_parameters())
    opt = optim.AdamW(learning_rate=1e-4)
    opt.init(master)
    acc = tree_map(lambda p: mx.zeros_like(p), master)
    mx.eval(master, opt.state, acc)
    return {"extra_mb": (mx.get_active_memory() - before) / 2**20}


def _windows(data_dir, tokenizer):
    import numpy as np
    from tokenizers import Tokenizer
    eot = Tokenizer.from_file(tokenizer).token_to_id("<|endoftext|>")
    a = np.memmap(os.path.join(data_dir, "rfc_clean.val.bin"), dtype=np.uint16, mode="r")
    cuts = np.concatenate([[-1], np.flatnonzero(a == eot), [len(a)]])
    out = []
    for s, e in zip(cuts[:-1] + 1, cuts[1:]):  # inside one document only
        for k in range(4):
            o = s + k * (SPAN + 1)
            if o + SPAN + 1 <= e and len(out) < WINDOWS:
                out.append(np.asarray(a[o:o + SPAN + 1], dtype=np.int32))
    return out


def case_positions(weights, data_dir, tokenizer):
    import numpy as np
    import mlx.core as mx
    import mlx.nn as nn
    mx_, c, m = _load_mlx(weights)
    hd = c.dim // c.heads
    wins = _windows(data_dir, tokenizer)
    if not wins:
        return {"error": f"no held-out document of {SPAN + 1} tokens"}

    def set_rope(base, scale):
        for blk in m.blocks:
            blk.attn.rope = nn.RoPE(hd, traditional=False, base=base, scale=scale)

    def per_position(x):
        logits, _ = m(mx.array(x[None, :-1]))
        ce = nn.losses.cross_entropy(logits.astype(mx.float32), mx.array(x[None, 1:]), reduction="none")
        mx.eval(ce)
        return np.array(ce[0])

    def buckets(losses):
        return [float(losses[:, a:b].mean()) for a, b in BUCKETS]

    variants = [("as_is", c.rope_base, 1.0)]
    for k in (2, 4, 8):
        variants.append((f"interp_x{k}", c.rope_base, 1.0 / k))
        variants.append((f"base_x{k}", c.rope_base * k ** (hd / (hd - 2)), 1.0))
    out = {"windows": len(wins), "variants": {}}
    for name, base, scale in variants:
        set_rope(base, scale)
        out["variants"][name] = buckets(np.stack([per_position(w) for w in wins]))
    set_rope(c.rope_base, 1.0)
    # today: Vint never sees more than 1,024 tokens; chunks of 1,024 with a
    # stride of 512, each token scored once with 512 to 1,023 tokens before it
    today = np.zeros((len(wins), SPAN))
    for i, w in enumerate(wins):
        for start in range(0, SPAN - SHORT + 1, STRIDE):
            ce = per_position(w[start:start + SHORT + 1])
            lo = 0 if start == 0 else SHORT - STRIDE
            today[i, start + lo:start + SHORT] = ce[lo:]
    out["variants"]["today_1024"] = buckets(today)
    return out


CASES = {"infer_mlx": case_infer_mlx, "infer_numpy": case_infer_numpy, "train": case_train,
         "optimizer": case_optimizer, "positions": case_positions}


# ------------------------------------------------------------------ driver

def swap_used_mb():
    out = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True).stdout
    m = re.search(r"used = ([\d.]+)M", out)
    return float(m.group(1)) if m else 0.0


def run_case(kind, args, env_extra=None):
    from vint.resources import free_memory_mb
    env = dict(os.environ, **(env_extra or {}))
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--case", json.dumps([kind, args])],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=ROOT)
    swap0, t0, stopped = swap_used_mb(), time.time(), None
    while p.poll() is None:
        time.sleep(0.5)
        free = free_memory_mb()
        if swap_used_mb() - swap0 > SWAP_STOP_MB:
            stopped = "the Mac started swapping"
        elif free is not None and free < FREE_STOP_MB:
            stopped = f"mémoire libre tombée à {free} Mo"
        elif time.time() - t0 > CASE_TIMEOUT:
            stopped = "too long"
        if stopped:
            p.kill()
            break
    out, err = p.communicate()
    if stopped:
        return {"stopped": stopped, "seconds": round(time.time() - t0, 1)}
    try:
        return json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": (err.strip().splitlines() or ["no output"])[-1][:300]}


def clean_weights():
    for d in ("runs/clean-dom", "runs/clean-big"):
        if os.path.exists(os.path.join(ROOT, d, "config.json")) and any(
                os.path.exists(os.path.join(ROOT, d, f)) for f in ("vint.safetensors", "weights.safetensors")):
            return d
    return None


def main_run(out_dir, weights):
    from vint.resources import training_processes, free_memory_mb
    if training_processes():
        raise SystemExit("context_probe: a training is running; step A waits for an idle Mac")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "results.json")
    res = json.load(open(path)) if os.path.exists(path) else {}

    def do(key, kind, args, env=None):
        if key in res:
            return
        print(time.strftime("%H:%M:%S"), key, flush=True)
        res[key] = run_case(kind, args, env)
        print("   ", res[key], flush=True)
        json.dump(res, open(path, "w"), indent=1)

    for n in LENGTHS:
        do(f"infer_mlx/{n}", "infer_mlx", [weights, n])
    do(f"positions/{weights}", "positions", [weights, "data", "vint/data/tokenizer.json"])
    cw = clean_weights()
    if cw:
        do(f"positions/{cw}", "positions", [cw, "data-clean", "data-clean/tokenizer.json"])
    do("optimizer", "optimizer", [weights])
    for n in LENGTHS:
        for rc in (False, True):
            do(f"train/{n}/{'recompute' if rc else 'plain'}", "train", [weights, n, rc])
    for n in LENGTHS:
        key = f"infer_numpy/{n}"
        free = free_memory_mb() or 0
        if n == 8192 and free < 10000 and key not in res:
            res[key] = {"stopped": f"non lancé : {free} Mo libres, environ 8 000 nécessaires"}
            continue
        do(key, "infer_numpy", [weights, n], {"VECLIB_MAXIMUM_THREADS": "2", "OMP_NUM_THREADS": "2"})
    res["meta"] = {"weights": weights, "clean_weights": cw, "finished": time.strftime("%Y-%m-%d %H:%M:%S")}
    json.dump(res, open(path, "w"), indent=1)
    with open(os.path.join(out_dir, "resume.md"), "w") as f:
        f.write(summary(res))


# ------------------------------------------------------------------ summary (French, for the person)

def _n(x, d=0):
    s = f"{x:,.{d}f}".replace(",", " ").replace(".", ",")
    return s


def _cell(r, fmt):
    if not r:
        return "non mesuré"
    if "stopped" in r:
        return "arrêté : " + {"the Mac started swapping": "le Mac commençait à utiliser le disque comme mémoire",
                              "too long": "trop long"}.get(r["stopped"], r["stopped"])
    if "error" in r:
        return "erreur : " + r["error"][:80]
    return fmt(r)


def _pad(r, cols):
    """Empty cells before a one-cell message, so table rows keep their width."""
    ok = r and not any(k in r for k in ("stopped", "error"))
    return "" if ok else " |" * (cols - 1) + " "


def summary(res):
    L = ["# Étape A : mesures du contexte long, sans entraînement", ""]
    meta = res.get("meta", {})
    L.append(f"Poids : {meta.get('weights', '?')} ; mesures terminées le {meta.get('finished', '?')}. "
             "Aucun poids n'a été modifié ni enregistré.")
    L += ["", "## 1. Réponses, processeur graphique", "",
          "| Contexte | Lecture de la consigne | Génération | Cache d'attention | Mémoire maximale |",
          "|---|---|---|---|---|"]
    for n in LENGTHS:
        r = res.get(f"infer_mlx/{n}")
        L.append(f"| {_n(n)} | " + _pad(r, 4) + _cell(r, lambda r: f"{_n(r['prefill_s'], 2)} s | {_n(r['ms_per_token'], 1)} ms/jeton "
                                        f"({_n(1000 / r['ms_per_token'])} jetons/s) | {_n(r['kv_mb'])} Mo | "
                                        f"{_n(r['peak_mb'])} Mo") + " |")
    L += ["", "## 2. Réponses, processeur seul (2 cœurs, comme pendant un entraînement)", "",
          "| Contexte | Lecture de la consigne | Génération | Cache d'attention | Mémoire maximale du processus |",
          "|---|---|---|---|---|"]
    for n in LENGTHS:
        r = res.get(f"infer_numpy/{n}")
        L.append(f"| {_n(n)} | " + _pad(r, 4) + _cell(r, lambda r: f"{_n(r['prefill_s'], 1)} s | {_n(r['ms_per_token'], 0)} ms/jeton | "
                                        f"{_n(r['kv_mb'])} Mo | {_n(r['peak_mb'])} Mo") + " |")
    opt = res.get("optimizer", {})
    L += ["", "## 3. Pas d'entraînement (aller et retour seulement, sans mise à jour des poids)", "",
          f"À ajouter dans tous les cas : {_n(opt.get('extra_mb', 0))} Mo pour la copie de travail des poids, "
          "les deux moments de l'optimiseur et la somme des gradients.", "",
          "| Contexte | Lot | Sans recalcul : mémoire, vitesse | Avec recalcul par couche : mémoire, vitesse |",
          "|---|---|---|---|"]
    for n in LENGTHS:
        p, r = res.get(f"train/{n}/plain"), res.get(f"train/{n}/recompute")
        b = (p or r or {}).get("batch", "?")
        f = lambda r: f"{_n(r['peak_mb'])} Mo, {_n(r['tok_s'])} jetons/s"  # noqa: E731
        L.append(f"| {_n(n)} | {b} | {_cell(p, f)} | {_cell(r, f)} |")
    names = {"as_is": "positions telles quelles", "today_1024": "aujourd'hui (fenêtre glissante de 1 024)",
             "interp_x2": "interpolation ×2", "interp_x4": "interpolation ×4", "interp_x8": "interpolation ×8",
             "base_x2": "base agrandie ×2", "base_x4": "base agrandie ×4", "base_x8": "base agrandie ×8"}
    for key in [k for k in res if k.startswith("positions/")]:
        r = res[key]
        L += ["", f"## 4. Qualité selon la position, {key.split('/', 1)[1]} "
              "(perte moyenne sur le jeton suivant : plus bas = mieux)", ""]
        if "variants" not in r:
            L.append(_cell(r, lambda r: ""))
            continue
        L += [f"{r['windows']} passages de 8 192 jetons de RFC jamais vues à l'entraînement.", "",
              "| Méthode | 0–1 024 | 1 024–2 048 | 2 048–4 096 | 4 096–8 192 |", "|---|---|---|---|---|"]
        for v in ("today_1024", "as_is", "interp_x2", "interp_x4", "interp_x8", "base_x2", "base_x4", "base_x8"):
            if v in r["variants"]:
                L.append(f"| {names[v]} | " + " | ".join(_n(x, 2) for x in r["variants"][v]) + " |")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="runs/context-a")
    ap.add_argument("--weights", default="runs/big-sft2")
    ap.add_argument("--summary")
    ap.add_argument("--case")
    a = ap.parse_args()
    os.chdir(ROOT)
    if a.case:
        if os.environ.get("VINT_PROBE_CPU"):  # tests only: keep the GPU free
            import mlx.core as mx
            mx.set_default_device(mx.cpu)
        kind, args = json.loads(a.case)
        print(json.dumps(CASES[kind](*args)), flush=True)
    elif a.summary:
        print(summary(json.load(open(os.path.join(a.summary, "results.json")))))
    else:
        main_run(a.out, a.weights)


if __name__ == "__main__":
    main()
