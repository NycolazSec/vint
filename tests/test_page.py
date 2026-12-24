"""Vint Atlas in a real browser (tests/atlas_page.mjs); skipped without node and Chrome."""
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


@pytest.mark.skipif(not (shutil.which("node") and os.path.exists(CHROME)), reason="needs node and Chrome")
def test_atlas_in_a_browser():
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        r = subprocess.run(["node", os.path.join(HERE, "atlas_page.mjs"), url], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        server.terminate()
        server.wait()
