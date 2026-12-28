"""Builds the site that runs Vint in the browser: python3.14 site/build.py [directory] (default: site/dist).

It is the program's own page (vint/data/web.html), its pictures, the package as a zip, and Python for browsers
(Pyodide, MPL-2.0), one version with its checksum, served from the same place: the page contacts no other site.
Run it with the Python version Pyodide has, so that what is compiled here is what it loads.
"""
import base64
import hashlib
import io
import json
import os
import py_compile
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "vint", "data")
sys.path[:0] = [HERE, ROOT]

import pages  # noqa: E402 (this folder's)

PYODIDE = "314.0.8"
PYTHON = (3, 14)  # what Pyodide runs
SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="  # the npm registry's
RUNTIME = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
LEFT_OUT = {"tokenizer.json", "web.html", "atlas.js", "character.js"}  # the model's vocabulary, and what the page loads itself
NOTICE, MARK = "LICENSES.txt", "Vint in the browser, built by site/build.py"
TITLE = "Vint: ask about networks, firewalls and open ports"
ABOUT = "Computed answers about subnets, firewall rules, Docker ports and scans, with their sources. It runs in this page: no account, nothing to install, nothing sent."


def runtime(out):
    url = f"https://registry.npmjs.org/pyodide/-/pyodide-{PYODIDE}.tgz"
    with urllib.request.urlopen(url, timeout=120) as r:
        body = r.read()
    if base64.b64encode(hashlib.sha512(body).digest()).decode() != SHA512:
        raise SystemExit(f"{url}: not the file expected, nothing was built")
    os.makedirs(os.path.join(out, "pyodide"))
    with tarfile.open(fileobj=io.BytesIO(body)) as t:
        for name in RUNTIME:
            with open(os.path.join(out, "pyodide", name), "wb") as f:
                shutil.copyfileobj(t.extractfile(f"package/{name}"), f)


def package(path):
    """vint/ as a zip, each module with its compiled form when this Python is the browser's."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for folder, dirs, files in os.walk(os.path.join(ROOT, "vint")):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                full = os.path.join(folder, name)
                if folder == DATA and (name in LEFT_OUT or name.endswith(".webp")):
                    continue
                inside = os.path.relpath(full, ROOT)
                z.write(full, inside)
                if name.endswith(".py") and sys.version_info[:2] == PYTHON:
                    made = py_compile.compile(full, cfile=path + ".pyc", dfile=inside, doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
                    z.write(made, os.path.join(os.path.dirname(inside), "__pycache__", f"{name[:-3]}.cpython-{PYTHON[0]}{PYTHON[1]}.pyc"))
    if os.path.exists(path + ".pyc"):
        os.unlink(path + ".pyc")


def page():
    from vint import redact
    with open(os.path.join(DATA, "web.html"), encoding="utf-8") as f:
        html = f.read()
    head = (f'<meta name="referrer" content="no-referrer">\n<title>{TITLE}</title>\n<meta name="description" content="{ABOUT}">\n<meta property="og:title" content="{TITLE}">\n<meta property="og:description" content="{ABOUT}">\n'
            '<meta property="og:type" content="website">\n<meta property="og:image" content="https://nycolazsec.github.io/vint/card.png">\n<meta name="twitter:card" content="summary_large_image">\n'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "connect-src 'none'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'\">")
    for old, new in (("<title>Vint</title>", head), ("/*VINT_SECRETS*/null", json.dumps(redact.for_page())),
                     ('<script src="character.js"></script>', '<script src="character.js"></script>\n<script src="boot.js"></script>')):
        if html.count(old) != 1:
            raise SystemExit(f"web.html changed: {old!r} is there {html.count(old)} times")
        html = html.replace(old, new)
    return html


def build(out, with_runtime=True):
    """The site in `out`: made aside, then put in the place of an earlier one, and of nothing else."""
    notice = os.path.join(out, NOTICE)
    if os.path.isdir(out) and os.listdir(out):
        if not os.path.exists(notice) or open(notice, encoding="utf-8").readline().strip() != MARK:
            raise SystemExit(f"{out} holds something else than this site: nothing was changed")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(out))) as t:
        new = os.path.join(t, "site")
        fill(new, with_runtime)
        if os.path.isdir(out):
            shutil.rmtree(out)
        os.replace(new, out)


def fill(out, with_runtime):
    os.makedirs(out)
    if with_runtime:
        runtime(out)
    package(os.path.join(out, "vint.zip"))
    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
        f.write(page())
    with open(os.path.join(out, NOTICE), "w", encoding="utf-8") as f:
        f.write(f"{MARK}\n\nVint: AGPL-3.0, https://github.com/NycolazSec/vint\nPyodide {PYODIDE} (pyodide/): MPL-2.0, https://github.com/pyodide/pyodide\n"
                "CPython (in Pyodide): PSF License, https://docs.python.org/3/license.html\n")
    pages.write(out)
    for name in ("boot.js", "worker.js", "pages.css"):
        shutil.copy(os.path.join(HERE, name), out)
    for name in sorted(os.listdir(DATA)):
        if name.endswith(".webp") or name in ("atlas.js", "character.js"):
            shutil.copy(os.path.join(DATA, name), out)


if __name__ == "__main__":
    where = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "dist")
    build(where)
    if sys.version_info[:2] != PYTHON:
        print(f"built without compiled modules: Python {PYTHON[0]}.{PYTHON[1]} makes the page start faster")
    print(where, f"{sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(where) for f in fs) / 1e6:.1f} MB")
