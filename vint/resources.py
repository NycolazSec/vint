"""How much of the machine Vint may use for one answer.

The rule: never slow down a training run on the same machine. When a
training process is running (training/train.py), Vint leaves the GPU to it:
it runs on the CPU (NumPy), with few threads, at background priority, so
the training keeps its speed. Otherwise it uses the GPU (MLX) when there is
one.

On top of that, every answer has a time budget: the profile's own (about
3 s for Spark to 120 s for Zenith) or the caller's (--max-time, e.g. the
40 s tcpcat --ai-deep allows), whichever is shorter. Later tries are only
started when the time measured for the previous ones says they will fit;
with --max-time, generation itself stops at the deadline.

Free memory is checked too: with less than the weights need, Vint says so
instead of pushing the machine into swap.

    early_setup()  before NumPy is imported (vint/__main__.py): thread count
    plan(...)      the backend, priority and time for a run
"""
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

QUIET_THREADS = 2  # measured: 4 CPU threads slowed a GPU training run by about 8 %
TRAINING = re.compile(r"(^|[/\s])train\.py\s+(pretrain|sft|finetune|cpt)\b|training/train\.py")


def training_processes(ps_output=None):
    """(pid, command) of the training runs on this machine, if any."""
    if ps_output is None:
        try:
            ps_output = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True,
                                       timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            return []
    out = ps_output
    found = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) != os.getpid() and TRAINING.search(parts[1]):
            if "caffeinate" not in parts[1].split()[0]:
                found.append((int(parts[0]), parts[1][:160]))
    return found


def free_memory_mb():
    """Memory available without swapping, in MB (free + inactive + purgeable pages on macOS)."""
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=3).stdout
            page = int(re.search(r"page size of (\d+)", out).group(1))

            def pages(name):
                m = re.search(rf"{name}:\s+(\d+)", out)
                return int(m.group(1)) if m else 0
            return (pages("Pages free") + pages("Pages inactive") + pages("Pages speculative")
                    + pages("Pages purgeable")) * page // 2 ** 20
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, AttributeError, ValueError, subprocess.SubprocessError):
        pass
    return None


def total_memory_mb():
    try:
        if sys.platform == "darwin":
            return int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True,
                                      timeout=3).stdout) // 2 ** 20
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2 ** 20
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def early_setup(argv):
    """Before NumPy is imported: when a training run is going and the GPU was
    not asked for, cap the CPU math library at a few threads. Returns the
    training processes found."""
    if "--backend" in argv and "mlx" in argv[argv.index("--backend") + 1: argv.index("--backend") + 2]:
        return []
    found = training_processes()
    if found:
        for var in ("VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS"):
            os.environ.setdefault(var, str(QUIET_THREADS))
        os.environ["VINT_QUIET"] = "1"
    return found


def background():
    """Lower this process to background priority (CPU, disk and network)."""
    try:
        if hasattr(os, "PRIO_DARWIN_BG"):
            os.setpriority(os.PRIO_DARWIN_PROCESS, 0, os.PRIO_DARWIN_BG)
        else:
            os.nice(10)
        return True
    except OSError:
        return False


def weights_mb(directory):
    total = 0
    for name in ("vint.safetensors", "weights.safetensors"):
        p = os.path.join(directory, name)
        if os.path.exists(p):
            total = os.path.getsize(p) // 2 ** 20
            break
    return total


@dataclass
class Plan:
    backend: str
    quiet: bool
    threads: int = None
    free_mb: int = None
    need_mb: int = None
    max_time: float = None
    hard: bool = False
    notes: list = field(default_factory=list)


def plan(directory, backend="auto", max_time=None, hard=False):
    """Where and how one run of Vint goes, and why."""
    notes = []
    found = training_processes()
    quiet = False
    if backend == "auto" and found:
        backend, quiet = "numpy", True
        notes.append(f"training running (pid {found[0][0]}): CPU only, {os.environ.get('VECLIB_MAXIMUM_THREADS', '?')} "
                     "threads, background priority, so the training keeps the GPU")
        background()
    elif backend == "auto":
        try:
            from vint.cli import mlx_available
            backend = "mlx" if mlx_available() else "numpy"
        except ImportError:
            backend = "numpy"
    need = weights_mb(directory) * (2 if backend == "numpy" else 1) + 200  # fp32 copy on the CPU, KV cache, Python
    free = free_memory_mb()
    if free is not None and free < need:
        notes.append(f"only {free} MB free for about {need} MB needed: one try at a time, expect swapping")
    return Plan(backend, quiet, int(os.environ.get("VECLIB_MAXIMUM_THREADS", 0)) or None, free, need,
                max_time, hard, notes)


# ------------------------------------------------------------------ time per try, measured

def _timing_path():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "vint", "timing.json")


DEFAULT_SECONDS = {"mlx": 2.5, "numpy": 5.5}


def seconds_per_try(backend):
    """Mean seconds per try on this backend, from the last runs (a default before any)."""
    try:
        with open(_timing_path(), encoding="utf-8") as f:
            return float(json.load(f).get(backend, DEFAULT_SECONDS.get(backend, 5.0)))
    except (OSError, ValueError):
        return DEFAULT_SECONDS.get(backend, 5.0)


def record_try(backend, seconds):
    """Keep a running mean of the time one try takes."""
    path = _timing_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        old = float(data.get(backend, seconds))
        data[backend] = round(0.8 * old + 0.2 * seconds, 3)
        data["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except (OSError, ValueError):
        pass
