"""The page in a real browser: Vint Atlas (tests/atlas_page.mjs), the scan card (tests/scan_page.mjs) and the comparison of several scans (tests/snapshot_page.mjs); skipped without node and Chrome."""
import os
import re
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


@pytest.mark.skipif(not (shutil.which("node") and os.path.exists(CHROME)), reason="needs node and Chrome")
def test_scan_card_in_a_browser():
    """Several machines: the card's counters, its table, the text and the exports agree (tests/scan_page.mjs)."""
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        r = subprocess.run(["node", os.path.join(HERE, "scan_page.mjs"), url], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        server.terminate()
        server.wait()


@pytest.mark.skipif(not (shutil.which("node") and os.path.exists(CHROME)), reason="needs node and Chrome")
def test_scan_comparison_in_a_browser():
    """Several scans: the comparison view's indicators, its table, the text and the exports agree (tests/snapshot_page.mjs)."""
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        r = subprocess.run(["node", os.path.join(HERE, "snapshot_page.mjs"), url], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        server.terminate()
        server.wait()


def test_the_privacy_page_names_whose_models_write():
    """It said "no third-party LLM" while Astral and Zenith wrote with an open model of someone else."""
    from vint import family
    from vint.neural import registry
    with open(os.path.join(HERE, "..", "vint", "data", "web.html"), encoding="utf-8") as f:
        said = re.findall(r'priv: \[\["[^"]*", "([^"]*)"\]', f.read())
    assert len(said) == 2  # French, then English
    for text, third in zip(said, ("modèle libre d'un tiers", "third-party open model")):
        for name, profile in family.profiles().items():
            engine = registry.of(profile)
            assert profile.title.replace("Vint ", "") in text, name
            assert engine.own or third in text and re.match(r"[A-Za-z]+", engine.title).group() in text, name


@pytest.mark.skipif(not (shutil.which("node") and os.path.exists(CHROME)), reason="needs node and Chrome")
def test_a_search_is_shown_and_accepted_in_a_browser():
    """What would leave is written on the page, and only a click lets it go (tests/ask_page.mjs)."""
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        r = subprocess.run(["node", os.path.join(HERE, "ask_page.mjs"), url], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        server.terminate()
        server.wait()
