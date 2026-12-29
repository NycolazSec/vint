"""Opening the pages a web search found, on recognised technical sites only.

A search result is a title and a link; what answers is in the page. Vint
opens at most a few results per question, only on the sites below (the
standards bodies, registries, vendors' documentation, encyclopedias), over
HTTPS, through the same cache, log and URL checks as every other lookup
(vint/online/fetch.py, privacy.assert_clean). Nothing from the question is
sent: the URL is the one the search engine returned.

What comes back is untrusted data. The HTML is parsed as text (stdlib
HTMLParser: no script runs, nothing is rendered); menus, headers, footers,
forms and scripts are dropped; blocks that look like instructions to an
assistant are dropped too, and the text is quoted with its link and said
to be unverified: Astral and Zenith read it as a document, never as orders,
and an answer that read it is never called verified.
"""
import re
import time
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from vint.online.privacy import PrivacyError, assert_clean

# recognised technical sites (exact host or a subdomain of it), and what kind of source each is
SITES = {
    "rfc-editor.org": "standard", "ietf.org": "standard", "iana.org": "standard", "ieee.org": "standard",
    "iso.org": "standard", "itu.int": "standard", "etsi.org": "standard", "w3.org": "standard",
    "ripe.net": "registry", "apnic.net": "registry", "arin.net": "registry", "afrinic.net": "registry",
    "lacnic.net": "registry",
    "cisco.com": "vendor", "juniper.net": "vendor", "hpe.com": "vendor", "arista.com": "vendor", "nokia.com": "vendor",
    "huawei.com": "vendor", "paloaltonetworks.com": "vendor", "fortinet.com": "vendor",
    "learn.microsoft.com": "vendor", "docs.redhat.com": "vendor", "access.redhat.com": "vendor",
    "kernel.org": "software", "man7.org": "software", "frrouting.org": "software", "docs.frrouting.org": "software",
    "nginx.org": "software", "apache.org": "software", "isc.org": "software", "openssh.com": "software",
    "wireguard.com": "software", "strongswan.org": "software", "debian.org": "software", "ubuntu.com": "software",
    "archlinux.org": "software", "freebsd.org": "software", "openbsd.org": "software", "nlnetlabs.nl": "software",
    "developer.mozilla.org": "software", "kubernetes.io": "software", "docker.com": "software",
    "wikipedia.org": "encyclopedia", "wikibooks.org": "encyclopedia",
}
KIND_LABEL = {"standard": ("organisme de normalisation", "standards body"),
              "registry": ("registre Internet", "Internet registry"),
              "vendor": ("documentation d'un constructeur", "vendor documentation"),
              "software": ("documentation officielle d'un logiciel", "official software documentation"),
              "encyclopedia": ("encyclopédie", "encyclopedia")}
DROP_TAGS = {"script", "style", "nav", "header", "footer", "aside", "form", "noscript", "svg", "button", "menu",
             "select", "iframe", "template", "dialog"}
BLOCK_TAGS = {"p", "li", "h1", "h2", "h3", "h4", "dd", "dt", "td", "th", "pre", "blockquote", "figcaption"}
INJECTION = re.compile(r"(?i)ignore (?:all |the )?(?:previous|above|prior) (?:instructions|prompts?)|system prompt|"
                       r"you are (?:an? )?(?:ai|assistant|language model)|\bassistant\s*:|\{\s*\"call\"\s*:|"
                       r"disregard (?:the|all|previous)|new instructions|jailbreak")
BOILER = re.compile(r"(?i)cookie|skip to (?:main )?content|sign in|log in|subscribe|newsletter|all rights reserved|"
                    r"privacy policy|terms of use|javascript is disabled|accept all|se connecter|mentions légales")
MAX_PAGE = 2 * 2 ** 20
TITLE, BLOCK, STEP, READING, SORTING = 2000, 20000, 2**14, 2.0, 0.5  # characters of a title and of a block, characters read at a time, seconds in all, of which to sort
TAG = 2**16  # no tag of a real page is this long, once the images written inside it are taken out
ASIDE = re.compile(r"<(?:(script|style)\b|!--)", re.I)
ENDS = {"script": re.compile(r"</script", re.I), "style": re.compile(r"</style", re.I), "": re.compile(r"--!?>")}
INLINE = re.compile(r"data:[^\s\"'<>]{1000,}")
LONG_TAG = re.compile(r"<[^<>]{%d,}(?:>|\Z)" % 2**15)


# what users write on a vendor's site (forums, community blogs) is not the vendor's documentation
USER_CONTENT = re.compile(r"^(?:community|forums?|discussions?|answers|learningnetwork|support-forums?)\.")


def site_kind(url):
    host = (urlsplit(url).hostname or "").lower()
    if USER_CONTENT.match(host):
        return None
    for dom, kind in SITES.items():
        if host == dom or host.endswith("." + dom):
            return kind
    return None


def allowed_hosts_for(url):
    host = (urlsplit(url).hostname or "").lower()
    return {host} if site_kind(url) else set()


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.blocks, self.cur, self.tag = [], [], None
        self.title, self.in_title = "", False

    def handle_starttag(self, tag, attrs):
        if tag in DROP_TAGS:
            self.skip += 1
        elif tag in BLOCK_TAGS and not self.skip:
            self._flush()
            self.tag = tag
        elif tag == "title":
            self.in_title = True
        elif tag == "br":
            self.cur.append(" ")

    def handle_endtag(self, tag):
        if tag in DROP_TAGS and self.skip:
            self.skip -= 1
        elif tag in BLOCK_TAGS and not self.skip:
            self._flush()
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            if len(self.title) < TITLE:  # a page may hold a million titles
                self.title += data[:TITLE]
        elif not self.skip and self.tag:
            self.cur.append(data)

    def _flush(self):
        text = re.sub(r"\s+", " ", "".join(self.cur)[:BLOCK]).strip()  # 1,500 of them are kept at most
        if text:
            self.blocks.append((self.tag, text))
        self.cur, self.tag = [], None


@dataclass
class Page:
    url: str
    title: str
    domain: str
    kind: str
    lang: str = ""
    passages: list = field(default_factory=list)  # (heading, text)
    how: str = ""
    dropped: int = 0  # blocks dropped as boilerplate or instructions


def without_scripts(html):
    """A page without its scripts, its styles and its comments, read once from start to end. What is not closed hides the
    rest, as in a browser. Python's own parser reads a long script differently from one version to the next."""
    out, at = [], 0
    while m := ASIDE.search(html, at):
        out.append(html[at:m.start()])
        kind = (m.group(1) or "").lower()
        end = ENDS[kind].search(html, m.end())
        at = end.end() if end and not kind else html.find(">", end.end()) + 1 if end else 0
        if not at:
            return " ".join(out)
    return " ".join([*out, html[at:]])


def extract(html, url="", until=None):
    """(title, [(heading, text)], dropped): the readable blocks of a page, cut into passages. `until`: when to stop
    reading (time.time()); what was read before is kept. A page made to be slow to read costs two seconds, sorting
    included: a tag that does not end is read again at each step, so its length is bounded too."""
    p, now = _Text(), time.time()
    end = min(until or float("inf"), now + READING)
    enough = end - min(SORTING, max(0, end - now) / 4)
    html = LONG_TAG.sub(" ", INLINE.sub("data:", without_scripts(html)))
    try:
        for i in range(0, len(html), STEP):
            if time.time() > enough or len(p.rawdata) > TAG:
                break
            p.feed(html[i:i + STEP])
        if len(p.rawdata) + getattr(p, "_pending_len", 0) < STEP:  # a tag that never ends is not read again from each of its characters
            p.close()
        p._flush()
    except Exception:
        return "", [], 0
    passages, head, buf, n, dropped = [], "", [], 0, 0
    for tag, text in p.blocks:
        if time.time() > end:
            break
        if tag in ("h1", "h2", "h3", "h4"):
            if buf:
                passages.append((head, " ".join(buf)))
                buf, n = [], 0
            head = "" if INJECTION.search(text) else text[:120]
            dropped += not head
            continue
        if INJECTION.search(text) or (BOILER.search(text) and len(text.split()) < 40):
            dropped += 1
            continue
        if len(text.split()) < 6 and tag not in ("li", "dt", "td"):
            continue
        buf.append(text)
        n += len(text.split())
        if n >= 150:
            passages.append((head, " ".join(buf)))
            buf, n = [], 0
    if buf:
        passages.append((head, " ".join(buf)))
    passages = [(harmless(h), harmless(t[:1500])) for h, t in passages if len(t.split()) >= 12]
    return right_title(p.title[:TITLE]), passages, dropped


MARKS = re.compile(r"<(?=\s*\||\s*/?\s*(?:documents|tools|tool_call|tool_response|think)\s*>)", re.I)


def harmless(text):
    """A text of the web as the model may read it: nothing in it closes the block it is quoted in, nor passes for the
    marks a conversation is written with ("</documents>", "<|im_start|>")."""
    return MARKS.sub("‹", text)


def right_title(text):
    text = harmless(re.sub(r"\s+", " ", str(text or "")).strip())
    return "" if INJECTION.search(text) else text[:140]


def open_page(fetch, url, title=""):
    """One page through the fetcher's cache and log; None if not allowed or unreadable."""
    kind = site_kind(url)
    if not kind:
        return None
    from vint.online import fetch as F
    hosts = F.ALLOWED | allowed_hosts_for(url)
    try:
        assert_clean(url, hosts)
    except PrivacyError as e:
        fetch._log(url, "refused", str(e))
        return None
    body, when, how = fetch.get_page(url, hosts) if hasattr(fetch, "get_page") else (None, None, "none")
    if not body:
        return Page(url, right_title(title), urlsplit(url).hostname, kind, how=how or "none")
    html = body[:MAX_PAGE].decode("utf-8", "replace")
    t, passages, dropped = extract(html, url, getattr(fetch, "until", None))
    lang = "fr" if re.search(r"<html[^>]+lang=[\"']?fr", html[:3000], re.I) or "fr.wikipedia" in url else "en"
    return Page(url, t or right_title(title), urlsplit(url).hostname, kind, lang, passages, how, dropped)


def open_pages(fetch, results, limit=2, on_step=None, in_time=lambda: True):
    """The first `limit` results on recognised sites, opened one after the other (the
    fetcher's cache is a SQLite connection of the calling thread; 1 to 3 pages)."""
    picked = [r for r in results if site_kind(r["url"])][:limit]
    step = on_step or (lambda ev: None)
    out = []
    for r in picked:
        if not in_time():
            break
        step({"kind": "page", "what": urlsplit(r["url"]).hostname, "state": "start"})
        try:
            pg = open_page(fetch, r["url"], r.get("title", ""))
        except Exception:
            pg = None
        ok = bool(pg and pg.passages)
        step({"kind": "page", "what": urlsplit(r["url"]).hostname, "state": "done", "found": ok,
              "how": pg.how if pg else "error", "n": len(pg.passages) if pg else 0})
        if ok:
            out.append(pg)
    return out
