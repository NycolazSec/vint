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
import http.client
import ipaddress
import json
import os
import socket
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


NAT64, NAT64_LOCAL, SITE_LOCAL = ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"), ipaddress.ip_network("fec0::/10")


def public(address):
    """Whether an address is one machine of the public Internet: never the user's network, this machine, a group of
    machines, nor an IPv6 address that only wraps a private IPv4 one."""
    ip = ipaddress.ip_address(str(address).split("%")[0])
    if ip.version == 6:
        inside = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None) or (ipaddress.ip_address(int(ip) & 0xFFFFFFFF) if ip in NAT64 else None)
        if inside is not None:
            return public(inside)
        if ip in NAT64_LOCAL or ip in SITE_LOCAL:
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_private)


class PublicHTTPS(http.client.HTTPSConnection):
    """HTTPS to a machine of the public Internet: the address is checked, and it is the one connected to. `go()`: whether
    the answer still wants it, asked again once the name is known and the machine reached, which can take long."""

    def __init__(self, *args, go=None, **more):
        super().__init__(*args, **more)
        self.go = go

    def connect(self):
        self._connect()
        self._wanted()

    def _wanted(self):
        if self.go is not None and not self.go():
            self.close()
            raise PrivacyError("this answer no longer uses the web")

    def _connect(self):
        if self._tunnel_host:  # the proxy of a company, set by the system: it resolves the name itself; only for ALLOWED
            return super().connect()
        last = None
        for *_, addr in socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM):
            if not public(addr[0]):
                raise PrivacyError("address of a private network")
            self._wanted()
            try:
                sock = socket.create_connection(addr[:2], self.timeout)
            except OSError as e:
                last = e
                continue
            self.sock = sock
            self._wanted()  # reaching the machine can take as long: nothing is said to it after a no
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            return
        raise last or OSError("no address")


class PublicOnly(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(PublicHTTPS, req, go=getattr(req, "vint_go", None))


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()  # its body is of no use, and nothing bounds it
        # the hosts allowed for this request (a page: its own site too); a page may move to
        # another recognised site (juniper.net -> networkingdocs.hpe.com), never elsewhere
        until = getattr(req, "vint_until", None)
        if until is not None and until - time.time() < 1:
            raise TimeoutError("too late")
        if getattr(req, "vint_carries", False):
            raise PrivacyError("redirected: a search goes where the user was told, and as it was shown")
        allowed = set(getattr(req, "vint_allowed", ALLOWED))
        if getattr(req, "vint_page", False):
            from vint.online.pages import allowed_hosts_for
            allowed |= allowed_hosts_for(newurl)
        assert_clean(newurl, allowed)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.vint_allowed, new.vint_page, new.vint_until = allowed, getattr(req, "vint_page", False), until
        return new


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The local SearXNG answers itself, or not at all."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PrivacyError("the local search service redirected")


def read_all(r, most, until=None):
    """The body of an answer, at most `most` bytes, given up when the time is over, however slowly it comes."""
    body, piece = b"", getattr(r, "read1", None) or r.read
    while len(body) < most:
        some = piece(min(65536, most - len(body)))
        if until is not None and time.time() > until:
            raise TimeoutError("too slow")
        if not some:
            break
        body += some
    return body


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
        self.opener = urllib.request.build_opener(_Redirects, PublicOnly)  # the official hosts of ALLOWED, by the system's proxy if there is one
        self.direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), _Redirects, PublicOnly)  # any other page: a proxy would hide where it leads
        self.at_home = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)  # the local SearXNG
        self.timeout, self.until = TIMEOUT, None  # `until`: when the answer has to be there (time.time()): no request starts after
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

    def get(self, url, kind, hosts=(), accept=None, cleared=""):
        """(body bytes or None, fetched timestamp or None, how: cache|network|replay|stale|none|refused).
        `cleared`: a text of this URL already checked word by word (vint/online/outgoing.py)."""
        allowed = set(ALLOWED) | set(hosts)
        try:
            assert_clean(url, allowed, self.local, cleared)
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
        if self.until is not None and self.until - time.time() < 1:
            self._log(url, "none", "too late")
            return (row[1], row[0], "stale") if row else (None, None, "none")
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept or "application/json, application/xml"})
        req.vint_allowed, req.vint_page, req.vint_until = allowed, kind == "page", self.until
        req.vint_carries = kind not in ("page", "feed", "kev")  # its address holds what is looked for
        try:
            opener = self.at_home if urlsplit(url).hostname in self.local else self.direct if kind == "page" else self.opener
            left = self.timeout if self.until is None else max(1, min(self.timeout, self.until - time.time()))
            with opener.open(req, timeout=left) as r:
                body = read_all(r, MAX_BYTES + 1, min(x for x in (self.until, time.time() + 3 * self.timeout) if x))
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
