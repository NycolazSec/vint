"""Vint inside a web page (vint/browser.py, site/): the same answers as the local page, with nothing a browser lacks."""
import json
import os
import re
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


def test_a_page_for_each_card_in_both_languages(tmp_path):
    import pages
    made = pages.write(str(tmp_path))
    here = [os.path.relpath(os.path.join(d, f), tmp_path) for d, _, fs in os.walk(tmp_path) for f in fs if f == "index.html"]
    assert len(here) == made == 4 + sum(pages.written(c, lang) for lang in pages.WORDS for k in pages.KINDS for c in pages.cards(k))
    listed = re.findall(r"<loc>(.+?)</loc>", (tmp_path / "sitemap.xml").read_text(encoding="utf-8"))
    assert sorted(listed) == sorted([pages.SITE] + [pages.SITE + p[:-len("index.html")] for p in here])
    assert (tmp_path / (pages.INDEXNOW + ".txt")).read_text() == pages.INDEXNOW
    titles = set()
    for p in here:
        text = (tmp_path / p).read_text(encoding="utf-8")
        assert "<script" not in text and "**" not in text and "```" not in text and "|---" not in text, p
        for link in re.findall(r'<a [^>]*?href="([^"]+)"', text):
            if not link.startswith("https://"):
                to = os.path.normpath(os.path.join(os.path.dirname(p), link.split("#")[0]))
                assert to == "." or (tmp_path / to / "index.html").exists(), (p, link)
        titles.add((p.startswith("fr/"), re.search(r"<title>(.+?)</title>", text)[1]))
    assert len(titles) == made  # no two pages with the same title


def test_a_card_in_english_only_has_one_page(tmp_path, monkeypatch):
    import pages
    card = {"id": "new", "asks": ["a", "b"], "examples": {"EN": ["is it?"]}, "answer": {"EN": ["**Yes.**"]}, "source": "https://www.rfc-editor.org/rfc/rfc791"}
    monkeypatch.setattr(pages, "cards", lambda kind: [card] if kind == "questions" else [])
    assert pages.write(str(tmp_path)) == 5  # the four lists and this page
    text = (tmp_path / "questions" / "new" / "index.html").read_text(encoding="utf-8")
    assert "hreflang=\"fr\" href=\"https" not in text and 'href="../../fr/questions/"' in text
    assert "new/" not in (tmp_path / "fr" / "questions" / "index.html").read_text(encoding="utf-8")


def test_the_text_of_a_card_stays_text():
    import pages
    assert pages.blocks("a `<b>` & **c** <script>") == "<p>a <code>&lt;b&gt;</code> &amp; <strong>c</strong> &lt;script&gt;</p>"
    assert pages.inline("**No, drop `ports:`.** `a**b`") == "<strong>No, drop <code>ports:</code>.</strong> <code>a**b</code>"
    assert pages.heading("aws wants a cidr for my ip, is ssh on 10.0.0.1/ip or dns.example ok?") == "AWS wants a CIDR for my IP, is SSH on 10.0.0.1/ip or dns.example ok?"
    assert pages.heading("auth.log shows my ip") == "auth.log shows my IP"
    assert pages.heading("ss on my mac shows its mac addresses") == "ss on my Mac shows its MAC addresses"
    assert pages.inline("choose *Fixed*, not 2 * 3 * 4 or `*.a.b`") == "choose <em>Fixed</em>, not 2 * 3 * 4 or <code>*.a.b</code>"
    assert "<th>A</th><th>B</th>" in pages.blocks("| A | B |\n|---|---|\n| `x` | y |") and "<td><code>x</code></td><td>y</td>" in pages.blocks("| A | B |\n|---|---|\n| `x` | y |")
    assert pages.plain("**Yes**, for `x`:\n| A | B |\n|---|---|\n| 1 | 2 |\nas *they* say.") == "Yes, for x: as they say."
    assert pages.blocks("Two:\n- a\n- b\n```bash\nx <y>\n  z\n```\nend") == '<p>Two:</p>\n<ul><li>a</li><li>b</li></ul>\n<pre tabindex="0"><code>x &lt;y&gt;\n  z</code></pre>\n<p>end</p>'


@pytest.mark.parametrize("lang", ["EN", "FR"])
def test_the_page_of_a_port_says_what_vint_answers(lang):
    """Every port of the dictionary: the page's verdict is the one the question it links to gets."""
    import ports
    from vint import browser
    for card in ports.entries():
        asked, (_, _, verdict) = ports.text(card, lang)[1], ports.judged(card["service"][0], lang)
        if card["id"] == "41641-tailscale":
            continue  # a question card answers, which says more: no port to forward at all in most homes
        end = json.loads(browser.request("POST", "/api/chat", json.dumps({"question": asked, "model": "auto", "lang": lang.lower()}))[2].decode().splitlines()[-1])
        assert verdict in "\n".join(s.get("text", "") for s in end["segs"]), asked


def test_a_page_leads_to_the_words_it_uses():
    import pages
    near = pages.neighbours("EN")
    assert (("terms", "vlan"), "VLAN (virtual LAN)") in near["questions", "guests-can-reach-the-nas"]
    assert any(t == ("ports", "5432-postgresql") for t, _ in near["ports", "6379-redis"])  # another database
    assert all(page not in [t for t, _ in found] for page, found in near.items())
