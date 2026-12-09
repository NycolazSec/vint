"""Find Vint's weights: a directory given on the command line, $VINT_WEIGHTS,
or the user cache, filled on first use from the GitHub release that matches
this version."""
import os
import sys
import urllib.request

from vint import __version__

REPO = "NycolazSec/vint"
FILES = ("vint.safetensors", "config.json")
WEIGHT_NAMES = ("vint.safetensors", "weights.safetensors")  # release file, training checkpoint


def cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "vint", __version__)


def weights_file(directory):
    for name in WEIGHT_NAMES:
        path = os.path.join(directory, name)
        if os.path.exists(path):
            return path
    return None


def resolve(directory=None):
    """Directory holding the weights and config.json, downloading if needed."""
    for d in (directory, os.environ.get("VINT_WEIGHTS")):
        if d:
            if not (weights_file(d) and os.path.exists(os.path.join(d, "config.json"))):
                raise SystemExit(f"vint: no weights in {d} (expected vint.safetensors and config.json)")
            return d
    d = cache_dir()
    if weights_file(d) and os.path.exists(os.path.join(d, "config.json")):
        return d
    download(d)
    return d


def download(d):
    os.makedirs(d, exist_ok=True)
    for name in FILES:
        url = f"https://github.com/{REPO}/releases/download/v{__version__}/{name}"
        dest = os.path.join(d, name)
        print(f"vint: téléchargement de {name}…", file=sys.stderr)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"vint/{__version__}"})
            with urllib.request.urlopen(req, timeout=60) as r, open(dest + ".part", "wb") as w:
                total = int(r.headers.get("Content-Length") or 0)
                got = 0
                while chunk := r.read(1 << 20):
                    w.write(chunk)
                    got += len(chunk)
                    if total:
                        print(f"\r  {got * 100 // total} %", end="", file=sys.stderr)
            print(file=sys.stderr)
            os.replace(dest + ".part", dest)
        except OSError as e:
            raise SystemExit(f"vint: impossible de télécharger les poids ({e}).\n"
                             f"Téléchargez {url} à la main, ou passez --weights <dossier>.")
