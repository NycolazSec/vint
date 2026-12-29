"""The web in the hands of an open model (Astral, Zenith): it writes its own searches, chooses the pages, reads them and
cites them. Only when Internet access is on, and only for the answer being written.

    search(query)   titles, sites and extracts, numbered
    read(number)    the passages of that page closest to the question

Where it searches: the local SearXNG when it runs (vint/online/fetch.py), else services that are open to programs and
need no key: Wikipedia, and the question sites of Stack Exchange about networks, servers, systems and security.

What goes out is the query the model wrote, once vint/online/outgoing.py has read it against the whole conversation: no
address, name of a machine or of a domain, e-mail, path, secret, nor any word of the user's that no public list knows. A
query that carries one is refused, not trimmed, sent nowhere, and the model is told why. Every request is in the local
log, like the other lookups.

What comes in is untrusted. Pages are read as text (vint/online/pages.py: no script runs, sentences that give orders to
an assistant are dropped), only over HTTPS and only from machines of the public Internet: a link that leads to the
user's own network is refused, by the address really connected to (vint/online/fetch.py). The model is told that it is
information. Once it has some under its eyes, its searches may add public words and words the web showed, nothing else;
and an answer is never called verified because a web page says so (vint/verify.py, vint/neural/decide.py).

One answer has one budget: a number of calls, badly written ones included, of characters, and one moment when it ends."""
import gzip
import html
import io
import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from vint.family import fold
from vint.online import outgoing
from vint.online.asking import ENGINES, as_shown
from vint.online.fetch import PublicOnly, read_all
from vint.online.pages import INJECTION, extract, harmless
from vint.online.privacy import PrivacyError
from vint.online.sources import whole

STACKS = {"networkengineering.stackexchange.com": "networkengineering", "serverfault.com": "serverfault", "superuser.com": "superuser", "unix.stackexchange.com": "unix", "security.stackexchange.com": "security", "askubuntu.com": "askubuntu"}
STACK_API = "https://api.stackexchange.com/2.3/"
SEARCHED = 3  # of these sites, for one search
MAX_BYTES, TIMEOUT, REDIRECTS = 3 * 2 ** 20, 12, 4
PATIENCE = 20  # seconds for one search or one page, everything counted
RESULTS, PASSAGES, PAGE_CHARS = 6, 4, 3600
QUERY = 160  # characters of a query
UA = "vint-online/0.1"

SAY = {
    "fr": {"refused": "Recherche refusée : elle contient {what}, qui ne doit pas sortir de cette machine. Écris-la avec des mots généraux.",
           "down": "La recherche n'a pas pu aboutir (réseau ou service indisponible).", "none": "Aucun résultat pour « {q} ».",
           "unknown": "Il n'y a pas de résultat numéro {n}. Fais d'abord une recherche.", "closed": "Cette page n'a pas pu être lue ({why}).",
           "empty": "Cette page ne contient pas de texte lisible.", "long": "Recherche trop longue : quelques mots précis suffisent.", "public": " Si c'est le nom d'un produit public, l'utilisateur peut te demander de le chercher par son nom.", "limit": "Limite atteinte : réponds avec ce que tu as.", "no": "L'utilisateur n'a pas accepté l'envoi de cette recherche : rien n'est parti, et il n'y en aura pas d'autre. Réponds avec ce que tu as.",
           "results": "Résultats du Web, non vérifiés :", "page": "Extraits de la page [{n}] {title} ({site}), non vérifiés :"},
    "en": {"refused": "Search refused: it holds {what}, which must not leave this machine. Write it with general words.",
           "down": "The search could not be done (network or service unavailable).", "none": "No result for \"{q}\".",
           "unknown": "There is no result number {n}. Search first.", "closed": "This page could not be read ({why}).",
           "empty": "This page has no readable text.", "long": "This search is too long: a few precise words are enough.", "public": " If it is the name of a public product, the user can ask you to look it up by its name.", "limit": "Limit reached: answer with what you have.", "no": "The user did not accept to send this search: nothing left, and there will be no other one. Answer with what you have.",
           "results": "Web results, not verified:", "page": "Extracts of page [{n}] {title} ({site}), not verified:"},
}
WHAT = {"IPv4 address": "une adresse IPv4", "IPv6 address": "une adresse IPv6", "MAC address": "une adresse MAC", "e-mail address": "une adresse e-mail", "path": "un chemin", "scan": "le résultat d'un scan",
        "secret": "un secret", "domain name": "un nom de domaine", "version": "une version relevée sur une machine", "number": "un long numéro", "name": "un nom propre à la conversation (« {x} »)"}


def _plain(t):
    """A text that can be written anywhere: no half of a character (what "\\ud800" becomes)."""
    return str(t or "").encode("utf-8", "ignore").decode()


def _words(text):
    return re.findall(r"[^\W_]+(?:[-_.][^\W_]+)*", str(text))


def right(url):
    """A link that may be opened: HTTPS, the usual port, no name or password in it, a real host name."""
    try:
        p = urlsplit(url)
        return url.isprintable() and p.scheme == "https" and p.port in (None, 443) and not p.username and not p.password and "." in (p.hostname or "") and not re.fullmatch(r"[\d.]+|.*:.*", p.hostname) and len(url) <= 600
    except ValueError:
        return False


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()  # its body is of no use, and nothing bounds it
        if not right(newurl):
            raise PrivacyError("redirected to a link that is not allowed")
        go = getattr(req, "vint_go", None)
        if go is not None and not go():
            raise PrivacyError("this answer no longer uses the web")
        if getattr(req, "vint_carries", False):
            raise PrivacyError("redirected: a search goes where the user was told, and as it was shown")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.vint_go = go
        return new


def fetch(url, accept="text/html, application/xhtml+xml", go=None):
    """(body, type, final URL) of a public page. `go()`: whether this answer still wants it; asked before each request."""
    if not right(url):
        raise PrivacyError("link not allowed")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), PublicOnly(), _Redirects())
    if go is not None and not go():
        raise PrivacyError("this answer no longer uses the web")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept, "Accept-Encoding": "gzip"})
    req.vint_go, req.vint_carries = go, accept == "application/json"
    with opener.open(req, timeout=TIMEOUT) as r:
        body = read_all(r, MAX_BYTES + 1, time.time() + PATIENCE)
        if r.headers.get("Content-Encoding") == "gzip":
            body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(MAX_BYTES + 1)
        return body[:MAX_BYTES], r.headers.get_content_type(), r.geturl()


def together(jobs, seconds):
    """What each call gives, or the exception it ended with, side by side; those not back in time are left behind. The
    answer waits no longer, whatever a name server or a site does."""
    out = [TimeoutError("too slow")] * len(jobs)
    if seconds < 0.2:  # too late to begin
        return out

    def run(i, job):
        try:
            out[i] = job()
        except Exception as e:  # a page may answer anything at all
            out[i] = e
    threads = [threading.Thread(target=run, args=x, daemon=True) for x in enumerate(jobs)]
    until = time.monotonic() + seconds
    for x in threads:
        x.start()
    for x in threads:
        x.join(max(0.0, until - time.monotonic()))
    return list(out)


def _text(t, n=300):
    t = re.sub(r"\s+", " ", _plain(html.unescape(re.sub(r"<[^>]+>", "", str(t or ""))))).strip()
    return "" if INJECTION.search(t) else harmless(t)[:n]


def _dicts(x):
    return [y for y in x if isinstance(y, dict)] if isinstance(x, list) else []


def _int(x):
    return int(x) if isinstance(x, (int, float)) and abs(x) < 1e12 else 0


def closest(passages, asked, k=PASSAGES, room=PAGE_CHARS):
    """The passages that share the most of the rarer words asked about, in the order of the page."""
    words = {w for w in map(fold, _words(asked)) if len(w) > 2}
    bags = [set(map(fold, _words(f"{h} {t}"))) for h, t in passages]
    weight = {w: 1 / (1 + sum(w in b for b in bags)) for w in words}
    rank = sorted(range(len(passages)), key=lambda i: -sum(weight[w] for w in words & bags[i]))
    out, used = [], 0
    for i in rank[:k]:
        if used >= room or not words & bags[i] and out:
            break
        h = passages[i][0][:max(0, room - used)]
        out.append((i, h, passages[i][1][:max(0, room - used - len(h) - 3)]))
        used += len(h) + len(passages[i][1]) + 3
    return [(h, t) for _, h, t in sorted(out)]


class Web:
    """The searches and the pages of one answer, its rewriting included. `first`: the number of the first result (the
    documents come before). `until`: when the answer has to be there (time.time()). `shown`: what the web already put
    under the eyes of the model for this question (vint/online research()). `ask`: the user's word on each search
    (vint/online/asking.py); None: the caller already has it."""

    def __init__(self, question, history, tools, fetcher, lang="fr", first=1, max_calls=6, on_step=None, get=fetch, but=(), shown="", used=0, until=None, ask=None):
        self.ask, self.private = ask, outgoing.of(question, history, tools, but)
        self.question, self.fetcher, self.get = str(question), fetcher, get
        self.say, self.fr = SAY["fr" if lang == "fr" else "en"], lang == "fr"
        self.found, self.first, self.left, self.step = [], first, max_calls, on_step or (lambda ev: None)
        self.asked, self.most, self.room = 0, max_calls + 3, max_calls * PAGE_CHARS - used  # calls of the model, refused ones included; characters they may add to the prompt and to the answer (`used`: what was looked for before it)
        self.until, self.seen = until, "\n".join(x for x in (self.private.web, shown) if x)

    @property
    def open(self):
        """Whether the model may still be offered the web."""
        return self.left > 0 and self.asked <= self.most and self.room > 0

    def _spend(self):
        if self.left <= 0 or self._seconds() < 1:
            return False
        self.left -= 1
        return True

    def _seconds(self):
        return PATIENCE if self.until is None else max(0.0, min(PATIENCE, self.until - time.time()))

    def search(self, query):
        self.asked += 1
        query = as_shown(query)
        if len(query) > QUERY:  # refused whole: cut, it could end in the middle of an address
            return self._gives(self.say["long"])
        what = self.private.refuses(query, self.seen or None)
        if what:
            return self._refused(what)
        if self.left <= 0 or self._seconds() < 1:
            return self._gives(self.say["limit"])
        if not self._accepted(query):
            return self._gives(self.say["no"])
        self._spend()
        self.step({"kind": "web", "what": query, "state": "start"})
        try:
            state, rows = self._searx(query)
            if state == "down":
                rows = self._open_services(query)
                state = "ok" if rows is not None else "down"
        except Exception:  # a service may answer anything at all: the answer goes on without it
            state, rows = "down", None
        rows = rows or []
        self.step({"kind": "web", "what": query, "state": "done", "how": {"ok": "network", "refused": "refused"}.get(state, "error"), "found": bool(rows), "n": len(rows)})
        if state == "refused":
            return self._refused("name:" + query)
        if state == "down":
            return self._gives(self.say["down"])
        if not rows:
            return self._gives(self.say["none"].format(q=query))
        out = [self.say["results"]]
        for r in rows[:RESULTS]:
            old = next((x for x in self.found if x["url"] == r["url"]), None)
            if old is None:
                cost = len(r["title"] or r["site"]) + len(r["url"]) + 12  # its line under the answer, if it is cited
                if cost > self.room:
                    break
                self.room -= cost
                old = {**r, "n": self.first + len(self.found), "read": False}
                self.found.append(old)
            out.append(f"[{old['n']}] {old['title'] or old['site']} — {old['site']}" + (f" ({old['date']})" if old.get("date") else "") + (f"\n{old['extract']}" if old["extract"] else ""))
        return self._gives("\n".join(out), web=True)

    @property
    def waited(self):
        """Seconds spent waiting for the user's word: they do not count in the time of the answer."""
        return self.ask.waited if self.ask else 0.0

    def _accepted(self, query):
        """The user saw this very search and lets it go. After a no, there is no other search in this answer."""
        if self.ask is None:
            return True
        before, yes = self.waited, False
        yes = self.ask([{"what": query, "to": ENGINES["fr" if self.fr else "en"], "key": "web"}])
        self.until = self.until and self.until + self.waited - before
        if not yes:
            self.left = 0
            self.fetcher._log("(search)", "refused", "not accepted by the user")
        return yes

    def _refused(self, what):
        name, _, x = what.partition(":")
        self.fetcher._log("(search)", "refused", name)
        x = x[:40]
        return self._gives(self.say["refused"].format(what=(WHAT.get(name, name) if self.fr else {"name": "a name of this conversation (\"{x}\")", "scan": "the result of a scan", "number": "a long number"}.get(name, name)).format(x=x)) + (self.say["public"] if name == "name" else ""))

    def _gives(self, text, web=False):
        """What goes back to the model: one page at most, and what is left of the room of the answer."""
        text = harmless(text)[:max(0, min(PAGE_CHARS, self.room))]
        self.room -= len(text)
        if web:
            self.seen += "\n" + text
        return text

    def misused(self):
        """A call of the web that could not be read: it counts, so that a model that only repeats it ends."""
        self.asked += 1

    def _searx(self, query):
        """("ok", results) of the local SearXNG; ("down", None) when it does not run or its engines answer nothing;
        ("refused", None) when the last check of the address holds it back: then it goes nowhere else."""
        from vint.online import sources
        self.fetcher.timeout, self.fetcher.until = max(1, min(TIMEOUT, self._seconds())), self.until
        try:
            src = sources.web(self.fetcher, query, limit=RESULTS, cleared=True)
        except Exception:  # an answer that is not what SearXNG sends
            return "down", None
        if src.how == "refused":
            return "refused", None
        if not src.facts or not src.facts[0]["answered"] and src.facts[0]["engines_down"]:
            return "down", None
        return "ok", [{"title": _text(r["title"], 110), "url": r["url"], "site": r["domain"], "extract": _text(r["content"]), "date": _text(r.get("date"), 20)} for r in src.facts[0]["results"] if right(r["url"])]

    def _open_services(self, query):
        """Wikipedia and Stack Exchange, one request each, at the same time: None when none answered."""
        lang = "fr" if self.fr else "en"
        asked = [(f"{lang}.wikipedia.org", f"https://{lang}.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=3&srsearch={quote(query)}"),
                 *((host, f"{STACK_API}search/excerpts?order=desc&sort=relevance&pagesize=3&site={s}&q={quote(query)}") for host, s in list(STACKS.items())[:SEARCHED])]
        rows, answers = [], self._json([url for _, url in asked])
        for (site, _), d in zip(asked, answers):
            if d is None:
                continue
            for r in _dicts((d.get("query") if isinstance(d.get("query"), dict) else {}).get("search")):
                if isinstance(r.get("title"), str) and len(r["title"]) <= 256 and _text(r["title"]):  # the longest title Wikipedia allows
                    rows.append((0, {"title": _text(r["title"], 110), "url": f"https://{site}/wiki/{quote(_plain(r['title']).replace(' ', '_'))}", "site": site, "extract": _text(r.get("snippet")), "date": _text(r.get("timestamp"), 10)}))
            seen = set()
            for r in _dicts(d.get("items")):
                q = _int(r.get("question_id"))
                if q <= 0 or q in seen:
                    continue
                seen.add(q)
                rows.append((-_int(r.get("score")), {"title": _text(r.get("title"), 110), "url": f"https://{site}/questions/{q}", "site": site, "extract": _text(r.get("excerpt")),
                                                     "date": time.strftime("%Y-%m-%d", time.gmtime(_int(r["last_activity_date"]))) if _int(r.get("last_activity_date")) > 0 else ""}))
        if not any(d is not None for d in answers):
            return None
        words, rows = {fold(w) for w in _words(query) if len(w) > 2}, [x for x in rows if right(x[1]["url"])]  # a title may make a link of 3,000 characters
        return [r for _, r in sorted(rows, key=lambda x: (-len(words & {fold(w) for w in _words(x[1]["title"] + " " + x[1]["extract"])}), x[0]))]

    def _all(self, asked):
        """What each address answers, side by side. Once they are waited for no longer, none of them starts another request."""
        live = [True]
        more = {"go": lambda: live[0] and not (self.ask and self.ask.refused)} if self.get is fetch else {}
        try:
            return together([lambda url=url, k=k: self.get(url, **k, **more) for url, k in asked], self._seconds())
        finally:
            live[0] = False

    def _json(self, urls):
        """What services open to programs answer, a dict each, or None."""
        out = []
        for url, x in zip(urls, self._all([(url, {"accept": "application/json"}) for url in urls])):
            d = None
            if isinstance(x, Exception):
                self.fetcher._log(url, "refused" if isinstance(x, PrivacyError) else "network", str(x) if isinstance(x, PrivacyError) else f"error {type(x).__name__}")
            else:
                self.fetcher._log(url, "network")
                try:
                    d = whole(json.loads(x[0].decode("utf-8", "replace")))
                except (ValueError, RecursionError):
                    pass
            out.append(d if isinstance(d, dict) else None)
        return out

    def read(self, number):
        self.asked += 1
        r = next((x for x in self.found if str(x["n"]) == str(number).strip(" []")), None)
        if r is None:
            return self._gives(self.say["unknown"].format(n=str(number)[:20]))
        if not self._spend():
            return self._gives(self.say["limit"])
        self.step({"kind": "page", "what": r["site"], "state": "start"})
        stack = re.fullmatch(r"https://([\w.]+)/(?:questions|q)/(\d+)(?:/.*)?", r["url"])
        try:
            if stack and stack.group(1) in STACKS:  # these sites give their texts to programs by their API, not by their pages
                why, passages = "", self._stack(STACKS[stack.group(1)], stack.group(2))
            else:
                why, passages = self._page(r["url"])
            passages = [(_plain(h), _plain(x)) for h, x in passages]
        except Exception as e:  # a page may hold anything at all
            why, passages = type(e).__name__, []
        self.step({"kind": "page", "what": r["site"], "state": "done", "found": bool(passages), "how": "network" if not why else "error", "n": len(passages)})
        if why:
            return self._gives(self.say["closed"].format(why=why))
        if not passages:
            return self._gives(self.say["empty"])
        r["read"] = True
        head = self.say["page"].format(n=r["n"], title=r["title"], site=r["site"]) + "\n"
        return self._gives(head + "\n\n".join((f"{h}\n" if h else "") + t for h, t in closest(passages, f"{self.question} {r['title']}", room=PAGE_CHARS - len(head))), web=True)

    def _page(self, url):
        """(why it could not be read, its passages)."""
        x = self._all([(url, {})])[0]
        if isinstance(x, PrivacyError):
            self.fetcher._log(url, "refused", str(x))
            return "lien refusé" if self.fr else "link refused", []
        if isinstance(x, Exception):
            self.fetcher._log(url, "network", f"error {type(x).__name__}")
            return f"HTTP {x.code}" if isinstance(x, urllib.error.HTTPError) else type(x).__name__, []
        self.fetcher._log(url, "network")
        body, kind = x[0], x[1]
        if kind not in ("text/html", "application/xhtml+xml", "text/plain"):
            return "ce n'est pas une page de texte" if self.fr else "not a page of text", []
        text = body.decode("utf-8", "replace")
        if kind == "text/plain":
            text = "".join(f"<p>{html.escape(y)}</p>" for y in re.split(r"\n\s*\n", text))
        return "", extract(text, url, self.until)[1]

    def _stack(self, site, number):
        """A question of Stack Exchange and its best answers, as passages."""
        out = []
        parts = (("Question", f"questions/{number}"), ("Réponse" if self.fr else "Answer", f"questions/{number}/answers"))
        for (what, _), d in zip(parts, self._json([f"{STACK_API}{path}?order=desc&sort=votes&pagesize=3&site={site}&filter=withbody" for _, path in parts])):
            for x in _dicts((d or {}).get("items")):
                note = f"{what}, {_int(x.get('score'))} votes" + ((", acceptée" if self.fr else ", accepted") if x.get("is_accepted") else "")
                out += [(note, t) for _, t in extract(re.sub(r"(?<=<pre>)<code>|</code>(?=</pre>)", "", str(x.get("body") or "")), until=self.until)[1]]
        return out

    def documents(self):
        """What was found, as the numbered sources of an answer (vint/neural/decide.py cited())."""
        from vint.compose import Doc
        return [(r["n"], Doc(r["title"] or r["site"], r["title"] or r["site"], "", r["extract"], r["url"], "web:read" if r["read"] else "web", "", 0.0, False), r["extract"]) for r in self.found]
