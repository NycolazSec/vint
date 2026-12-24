"""HTTPS GETs to a short list of official hosts, through a local cache.

  - only the hosts in ALLOWED, over HTTPS, redirects included;
  - every URL passes privacy.assert_clean before it is sent;
  - answers are size- and time-limited, and parsed as data (JSON, RSS),
    never run or rendered; XML with a DOCTYPE or entities is refused;
  - a SQLite cache keeps each answer for its kind's lifetime (CVE data a
    day, CERT-FR feeds six hours, RFC metadata a month); offline, Vint
    uses what the cache holds, with its date;
  - every request that leaves (and every cache hit) is written to a local
    log, ~/.cache/vint/online-log.jsonl, so anyone can check what went out.

The local SearXNG (VINT_SEARXNG_URL, default http://127.0.0.1:8888) is the
one exception to HTTPS and to the host list, and only on this Mac's loopback
address; it never follows a redirect.

VINT_ONLINE_REPLAY=dir answers from recorded files (tests, no network);
VINT_ONLINE_RECORD=dir records what the network returns there.
"""
import hashlib
import json
import os
import sqlite3
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from vint.online.privacy import LOOPBACK, PrivacyError, assert_clean

ALLOWED = {"services.nvd.nist.gov", "www.cisa.gov", "api.first.org", "api.osv.dev", "cert.cyber.gouv.fr",
           "www.cert.cyber.gouv.fr", "www.cert.ssi.gouv.fr", "api.github.com", "www.rfc-editor.org"}
TTL = {"cve": 24 * 3600, "kev": 24 * 3600, "epss": 24 * 3600, "advisory": 24 * 3600, "feed": 6 * 3600,
       "rfc": 30 * 24 * 3600, "search": 24 * 3600, "web": 6 * 3600, "page": 7 * 24 * 3600}
SEARXNG = "http://127.0.0.1:8888"
MAX_BYTES = 8 * 2 ** 20
TIMEOUT = 12
UA = "vint-online/0.1"


def base_dir():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "vint")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # the hosts allowed for this request (a page: its own site too); a page may move to
        # another recognised site (juniper.net -> networkingdocs.hpe.com), never elsewhere
        allowed = set(getattr(req, "vint_allowed", ALLOWED))
        if getattr(req, "vint_page", False):
            from vint.online.pages import allowed_hosts_for
            allowed |= allowed_hosts_for(newurl)
        assert_clean(newurl, allowed)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.vint_allowed, new.vint_page = allowed, getattr(req, "vint_page", False)
        return new


class Fetcher:
    def __init__(self, network=False, cache_path=None, log_path=None):
        self.network = network
        self.replay = os.environ.get("VINT_ONLINE_REPLAY")
        self.record = os.environ.get("VINT_ONLINE_RECORD")
        d = base_dir()
        os.makedirs(d, exist_ok=True)
        self.db = sqlite3.connect(cache_path or os.environ.get("VINT_ONLINE_CACHE") or os.path.join(d, "online.sqlite"))
        self.db.execute("CREATE TABLE IF NOT EXISTS pages (url TEXT PRIMARY KEY, fetched REAL, body BLOB)")
        self.log_path = log_path or os.environ.get("VINT_ONLINE_LOG") or os.path.join(d, "online-log.jsonl")
        self.events = []
        self.opener = urllib.request.build_opener(_Redirects)
        self.searxng = (os.environ.get("VINT_SEARXNG_URL") or SEARXNG).rstrip("/")
        host = urlsplit(self.searxng).hostname
        self.local = {host} if host in LOOPBACK else set()

    def _log(self, url, how, note=""):
        ev = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "url": url, "from": how}
        if note:
            ev["note"] = note
        self.events.append(ev)
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
        except OSError:
            pass

    def forget(self, url):
        """Drop a cached answer that must not be reused (a search the engines refused)."""
        self.db.execute("DELETE FROM pages WHERE url = ?", (url,))
        self.db.commit()

    @staticmethod
    def _key(url):
        return hashlib.sha1(url.encode()).hexdigest()

    def get_page(self, url, hosts):
        """A page of a recognised site (vint/online/pages.py): its host is allowed for this
        request only (redirects included), HTML is accepted."""
        return self.get(url, "page", hosts=hosts, accept="text/html, application/xhtml+xml")

    def get(self, url, kind, hosts=(), accept=None):
        """(body bytes or None, fetched timestamp or None, how: cache|network|replay|stale|none|refused)."""
        allowed = set(ALLOWED) | set(hosts)
        try:
            assert_clean(url, allowed, self.local)
        except PrivacyError as e:
            self._log(url.split("?")[0], "refused", str(e))
            return None, None, "refused"
        if self.replay:
            p = os.path.join(self.replay, self._key(url) + ".json")
            if os.path.exists(p):
                rec = json.load(open(p, encoding="utf-8"))
                self._log(url, "replay")
                return rec["body"].encode(), rec["fetched"], "replay"
            self._log(url, "none", "not recorded")
            return None, None, "none"
        row = self.db.execute("SELECT fetched, body FROM pages WHERE url = ?", (url,)).fetchone()
        if row and time.time() - row[0] < TTL.get(kind, 24 * 3600):
            self._log(url, "cache")
            return row[1], row[0], "cache"
        if not self.network:
            if row:
                self._log(url, "stale")
                return row[1], row[0], "stale"
            return None, None, "none"
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept or "application/json, application/xml"})
        req.vint_allowed, req.vint_page = allowed, kind == "page"
        try:
            with self.opener.open(req, timeout=TIMEOUT) as r:
                body = r.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as e:
            self._log(url, "network", f"HTTP {e.code}")
            if e.code == 404:
                body = b""
            else:
                return (row[1], row[0], "stale") if row else (None, None, "error")
        except PrivacyError as e:  # a redirect towards a host or a request that is not allowed
            self._log(url, "refused", str(e))
            return (row[1], row[0], "stale") if row else (None, None, "refused")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            self._log(url, "network", f"error {type(e).__name__}")
            return (row[1], row[0], "stale") if row else (None, None, "error")
        else:
            self._log(url, "network")
        if len(body) > MAX_BYTES:
            return None, None, "too large"
        now = time.time()
        self.db.execute("INSERT OR REPLACE INTO pages VALUES (?, ?, ?)", (url, now, body))
        self.db.commit()
        if self.record:
            os.makedirs(self.record, exist_ok=True)
            with open(os.path.join(self.record, self._key(url) + ".json"), "w", encoding="utf-8") as f:
                json.dump({"url": url, "fetched": now, "body": body.decode("utf-8", "replace")}, f)
        return body, now, "network"
