"""Download CERT-FR publications (Licence Ouverte / Open Licence 2.0, see
https://cert.cyber.gouv.fr/mentions-legales/) into corpus-domain/src/certfr/,
one HTML file per publication. Polite: one request per second, robots.txt
respected (/pdf, /tar, /js, /fonts and /fiche/ are never requested), resumes
from the files already there. build_domain_corpus.py turns them into text.

    .venv/bin/python training/fetch_certfr.py > runs/fetch_certfr.log 2>&1
"""
import os
import re
import sys
import time
import urllib.error
import urllib.request
import urllib.robotparser

BASE = "https://cert.cyber.gouv.fr"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "corpus-domain", "src", "certfr")
UA = "vint-corpus/0.1 (offline language model training; respects robots.txt)"
# section -> how many listing pages to read (None: all)
SECTIONS = {"actualite": None, "alerte": None, "cti": None, "dur": None, "avis": 100}
EXTRA = ["/les-bons-reflexes-en-cas-dintrusion-sur-un-systeme-dinformation/"]
DELAY = 1.0

robots = urllib.robotparser.RobotFileParser(BASE + "/robots.txt")
robots.read()
last = 0.0


def get(path):
    global last
    url = BASE + path
    if not robots.can_fetch(UA, url):
        print(f"robots.txt forbids {path}", flush=True)
        return None
    for attempt in range(4):
        wait = DELAY - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        last = time.time()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code == 429:
                time.sleep(60 * (attempt + 1))
                continue
            time.sleep(10 * (attempt + 1))
        except Exception:
            time.sleep(10 * (attempt + 1))
    print(f"gave up on {path}", flush=True)
    return None


def save(path, page):
    name = path.strip("/").replace("/", "_") + ".html"
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(page)


def have(path):
    return os.path.exists(os.path.join(OUT, path.strip("/").replace("/", "_") + ".html"))


def main():
    os.makedirs(OUT, exist_ok=True)
    for path in EXTRA:
        if not have(path):
            page = get(path)
            if page:
                save(path, page)
    for section, max_pages in SECTIONS.items():
        items, n = [], 1
        while max_pages is None or n <= max_pages:
            listing = get(f"/{section}/" if n == 1 else f"/{section}/page/{n}/")
            if not listing:
                break
            found = re.findall(rf'href="(/{section}/CERTFR-[^"/]+/)"', listing)
            new = [f for f in dict.fromkeys(found) if f not in items]
            if not new:
                break
            items += new
            n += 1
        todo = [p for p in items if not have(p)]
        print(f"{section}: {len(items)} publications, {len(todo)} to download", flush=True)
        for i, path in enumerate(todo, 1):
            page = get(path)
            if page:
                save(path, page)
            if i % 100 == 0:
                print(f"  {section}: {i}/{len(todo)}", flush=True)
    print("certfr done", flush=True)


if __name__ == "__main__":
    sys.exit(main())
