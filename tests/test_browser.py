"""Vint inside a web page (vint/browser.py, site/): the same answers as the local page, with nothing a browser lacks."""
import json
import os
import subprocess
import sys
import zipfile

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "site"))

ALONE = """
import json, sys, threading
for name in ("numpy", "tokenizers", "ssl"):
    sys.modules[name] = None  # Python for browsers has none of them
threading.Thread.start = None  # nor threads
from vint import browser
browser.warm()
out = [browser.request("GET", "/api/info"), browser.request("GET", "/api/memory"), browser.request("GET", "/nope")]
for q in json.loads(sys.argv[1]):
    out.append(browser.request("POST", "/api/chat", json.dumps({"question": q, "model": "auto", "lang": "en", "online": True, "use_memory": True})))
print(json.dumps([[s, k, b.decode()] for s, k, b in out]))
"""


def test_answers_with_no_thread_no_server_and_no_library():
    asked = ["What is NAT?", "With ufw, allow SSH only from 192.0.2.10", "Draw: internet - firewall - switch - web server", "Is CVE-2021-44228 serious?"]
    r = subprocess.run([sys.executable, "-c", ALONE, json.dumps(asked)], capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert r.returncode == 0, r.stderr
    info, memory, nope, *chats = json.loads(r.stdout)
    assert info[0] == 200 and json.loads(info[2])["backend"] == "engines"
    assert not any(m["online"] for m in json.loads(info[2])["models"])
    assert json.loads(memory[2])["enabled"] is False  # a page has no file to keep it in
    assert nope[0] == 404
    ends = []
    for status, kind, text in chats:
        assert status == 200 and kind.startswith("application/x-ndjson")
        ends.append(json.loads(text.splitlines()[-1]))  # one JSON object a line, as over a real connection
        assert ends[-1]["t"] == "done" and not ends[-1]["family"]["online"]
    said = [" ".join(s.get("text", "") for s in e["segs"]) for e in ends]
    assert "rewrites addresses" in said[0] and "ufw allow from 192.0.2.10 to any port 22" in said[1]
    assert any("topology" in s for s in ends[2]["segs"])


def test_without_weights_the_classic_mode_is_answered_too():
    from vint import browser
    end = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": "What is NAT?", "model": "classic", "lang": "en"}))[2].decode().splitlines()[-1])
    assert end["t"] == "done" and "rewrites addresses" in end["segs"][0]["text"]


def test_a_request_that_makes_no_sense_gets_an_error_not_a_crash():
    from vint import browser
    assert browser.request("POST", "/api/chat", "{")[0] == 400
    assert browser.request("POST", "/api/chat", b"")[0] in (400, 413)
    assert browser.request("POST", "/api/scan", json.dumps({"text": 3}))[0] == 400


def test_the_site_is_the_page_and_the_package(tmp_path):
    import build
    build.build(str(tmp_path / "vint"), with_runtime=False)
    html = (tmp_path / "vint" / "index.html").read_text(encoding="utf-8")
    assert html.index('src="boot.js"') < html.index('fetch("api/')  # the bridge is there before the page's first request
    assert "/*VINT_SECRETS*/null" not in html and "connect-src 'none'" in html  # the page itself connects to nothing
    assert 'src="/' not in html and 'fetch("/' not in html  # it is served from a folder, not from the root
    names = zipfile.ZipFile(tmp_path / "vint" / "vint.zip").namelist()
    assert {"vint/browser.py", "vint/data/firewall.json", "vint/data/terms/nat.json", "vint/data/iana_ports.json.gz"} <= set(names)
    assert not [n for n in names if n.endswith((".webp", "web.html", "tokenizer.json"))]
    for name in ("index.html", "atlas.js", "character.js"):  # served from a folder, not from the root: and /api/ would go to the host
        assert "/api/" not in (tmp_path / "vint" / name).read_text(encoding="utf-8").replace("POST /api/topology (vint/atlas.py)", ""), name
    build.build(str(tmp_path / "vint"), with_runtime=False)  # its own site is replaced
    assert [d.name for d in tmp_path.iterdir()] == ["vint"]
    for wanted in ("worker.js", "character.js", "atlas.js", "cat-head.webp"):
        assert (tmp_path / "vint" / wanted).exists()


def test_the_build_never_empties_someone_elses_folder(tmp_path):
    import build
    (tmp_path / "mine.txt").write_text("keep")
    (tmp_path / ".nojekyll").write_text("")  # another site published on GitHub Pages
    with pytest.raises(SystemExit):
        build.build(str(tmp_path), with_runtime=False)
    assert (tmp_path / "mine.txt").read_text() == "keep"
