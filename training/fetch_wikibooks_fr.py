"""Download French Wikibooks (fr.wikibooks.org, CC BY-SA 4.0) books about
networks, system administration and security, as plain text through the
MediaWiki API (TextExtracts), one request per second, into
corpus-domain/src/wikibooks/. build_domain_corpus.py reads them.

    .venv/bin/python training/fetch_wikibooks_fr.py > runs/fetch_wikibooks.log 2>&1
"""
import json
import os
import re
import time
import urllib.parse
import urllib.request

API = "https://fr.wikibooks.org/w/api.php"
UA = "vint-corpus/0.1 (offline language model training; one request per second)"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "corpus-domain", "src", "wikibooks")
CATEGORIES = ["Réseaux informatiques", "Sécurité des systèmes informatiques (livre)", "Cryptographie",
              "GNU Linux", "Debian", "Protocoles"]
BOOKS = ["Les réseaux informatiques", "Découvrir le Web", "Administration réseau sous Linux"]
SKIP = re.compile(r"contourner|piratage|crack", re.I)
last = 0.0


def api(**params):
    global last
    wait = 1.0 - (time.time() - last)
    if wait > 0:
        time.sleep(wait)
    last = time.time()
    params.update(format="json", formatversion="2")
    url = API + "?" + urllib.parse.urlencode(params)
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception:
            time.sleep(15 * (attempt + 1))
    return {}


def members(cat, depth=1):
    out = []
    data = api(action="query", list="categorymembers", cmtitle="Catégorie:" + cat, cmlimit="500")
    for m in data.get("query", {}).get("categorymembers", []):
        if m["ns"] == 0:
            out.append(m["title"])
        elif m["ns"] == 14 and depth > 0:
            out += members(m["title"].split(":", 1)[1], depth - 1)
    return out


def subpages(root):
    data = api(action="query", list="allpages", apprefix=root + "/", apnamespace="0", aplimit="500")
    return [p["title"] for p in data.get("query", {}).get("allpages", [])]


def main():
    os.makedirs(OUT, exist_ok=True)
    roots = list(dict.fromkeys(BOOKS + [t.split("/")[0] for c in CATEGORIES for t in members(c)]))
    roots = [r for r in roots if not SKIP.search(r)]
    print(f"{len(roots)} books: {', '.join(roots)}", flush=True)
    for root in roots:
        pages = [root] + subpages(root)
        for title in pages:
            name = re.sub(r"[^\w.-]+", "_", title)[:180] + ".txt"
            path = os.path.join(OUT, name)
            if os.path.exists(path) or SKIP.search(title):
                continue
            data = api(action="query", prop="extracts", explaintext="1", titles=title)
            pages_ = data.get("query", {}).get("pages", [])
            text = pages_[0].get("extract", "") if pages_ else ""
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"{title}\n\n{text}")
        print(f"{root}: {len(pages)} pages", flush=True)
    print("wikibooks done", flush=True)


if __name__ == "__main__":
    main()
