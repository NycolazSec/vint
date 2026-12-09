"""Fetch the plain text of Wikipedia articles on networking and security.

Walks a few categories (and their subcategories, to a small depth) with the
MediaWiki API, then downloads each article's plain-text extract, 20 at a
time. Polite: one request at a time, a pause between requests, a generic
User-Agent. Output: one article per block, ending with <|endoftext|>.

    python crawl_wiki.py fr out.txt
"""
import json
import sys
import time
import urllib.parse
import urllib.request

LANG = sys.argv[1]
OUT = sys.argv[2]
API = f"https://{LANG}.wikipedia.org/w/api.php"
UA = "tcpcat-brain-corpus/0.1 (private, non-commercial research; generic client)"

ROOTS = {
    "fr": [
        "Protocole réseau", "Réseau informatique", "Sécurité du réseau informatique",
        "Sécurité informatique", "Cryptographie", "Protocole Internet", "Routage",
        "Matériel de réseau informatique", "Architecture réseau", "Internet",
        "Protocole de communication", "Système d'exploitation", "Pare-feu (informatique)",
        "Logiciel réseau", "Télécommunications", "Virtualisation", "Linux",
    ],
    "en": [
        "Network protocols", "Computer networking", "Computer network security",
        "Internet protocols", "Routing", "Cryptographic protocols", "Transport layer protocols",
        "Application layer protocols", "Network architecture", "Firewall software",
        "Network scanners", "Internet architecture", "Computer security exploits",
        "Network management", "Link protocols", "Tunneling protocols", "Domain Name System",
    ],
}
DEPTH = 2
MAX_ARTICLES = 5000
PAUSE = 0.1


def call(params: dict) -> dict:
    params = {**params, "format": "json", "formatversion": "2"}
    url = API + "?" + urllib.parse.urlencode(params)
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                time.sleep(PAUSE)
                return json.load(r)
        except Exception as e:  # network hiccup or rate limit: back off
            time.sleep(2 + 3 * attempt)
            last = e
    raise SystemExit(f"API failed: {last}")


def members(cat: str):
    """Pages and subcategories of a category."""
    cont = {}
    while True:
        d = call({"action": "query", "list": "categorymembers", "cmtitle": "Category:" + cat,
                  "cmtype": "page|subcat", "cmlimit": "500", "cmnamespace": "0|14", **cont})
        for m in d.get("query", {}).get("categorymembers", []):
            yield m
        if "continue" not in d:
            return
        cont = d["continue"]


def collect() -> list[str]:
    seen_cat, pages = set(), []
    seen_page = set()
    frontier = [(c, 0) for c in ROOTS[LANG]]
    while frontier and len(pages) < MAX_ARTICLES:
        cat, depth = frontier.pop(0)
        if cat in seen_cat:
            continue
        seen_cat.add(cat)
        for m in members(cat):
            title = m["title"]
            if m["ns"] == 14:
                if depth < DEPTH:
                    frontier.append((title.split(":", 1)[1], depth + 1))
            elif title not in seen_page:
                seen_page.add(title)
                pages.append(title)
        print(f"  {len(seen_cat)} categories, {len(pages)} articles", file=sys.stderr, flush=True)
    return pages[:MAX_ARTICLES]


def main() -> None:
    pages = collect()
    print(f"{len(pages)} articles to fetch", file=sys.stderr, flush=True)
    chars = 0
    with open(OUT, "w", encoding="utf-8") as w:
        # A whole-article extract comes one page per request (TextExtracts
        # returns several only for intros).
        for i, title in enumerate(pages):
            d = call({"action": "query", "prop": "extracts", "explaintext": "1",
                      "titles": title, "redirects": "1"})
            for p in d.get("query", {}).get("pages", []):
                text = (p.get("extract") or "").strip()
                if len(text) < 400:
                    continue
                w.write(f"{p['title']}\n\n{text}\n<|endoftext|>\n")
                chars += len(text)
            if i % 250 == 0:
                w.flush()
                print(f"  fetched {i + 1}/{len(pages)}, {chars/1e6:.1f} M chars", file=sys.stderr, flush=True)
    print(f"done: {chars/1e6:.1f} M characters -> {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
