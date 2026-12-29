"""Optional online lookups for Vint (vint --online), official sources first.

This code looks things up, compares
them and writes a short sheet of verified facts with their sources, shown
after Vint's answer and used to check it (vint/verify.py). Off by default;
without --online, only what the local cache already holds is used, with its
date. Spark and Pulse never look anything up; Nova consults one source,
Astral several, Zenith up to five and reports where they disagree.

Astral (one search) and Zenith (two) may also search the web through the
local SearXNG (bin/vint-searxng), after the official sources. Those results
are listed apart as unverified: they never count as evidence for an answer;
Zenith reports a web result whose CVSS score disagrees with the NVD, and the
official source prevails. The open model of these two profiles also searches
and reads pages by itself while it writes: vint/online/browse.py.

What goes out, and what never does: vint/online/privacy.py.
"""
import functools
import json
import math
import re
import time
from dataclasses import dataclass, field

from vint.online import sources as S
from vint.online.fetch import TIMEOUT, Fetcher
from vint.online.privacy import outgoing_terms

# a question about security: only then are a named product's recent vulnerabilities looked up
# ("difference between DNS and mDNS" names products but asks nothing about their flaws)
SECURITY_Q = re.compile(r"faille|vulnerab|\bcve|securi|patch|correctif|exploit|attaqu|attack|menace|threat|"
                        r"risque|\brisk|danger|grave|serious|advisor|bulletin|mises? a jour|\bupdate|touche|affected|"
                        r"compromi|ransomware|zero.?day|\b0day|recent|dernier|derniere|latest|actualite|\bnews")

SEV = {"fr": {"CRITICAL": "critique", "HIGH": "élevée", "MEDIUM": "moyenne", "MODERATE": "moyenne", "LOW": "faible"},
       "en": {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}}
RFC_STATUS = {"INTERNET STANDARD": "norme Internet", "PROPOSED STANDARD": "proposition de norme",
              "DRAFT STANDARD": "projet de norme", "BEST CURRENT PRACTICE": "bonne pratique (BCP)",
              "INFORMATIONAL": "informatif", "EXPERIMENTAL": "expérimental", "HISTORIC": "historique",
              "UNKNOWN": "inconnu"}


MONTHS = dict(zip("January February March April May June July August September October November December".split(),
                  "janvier février mars avril mai juin juillet août septembre octobre novembre décembre".split()))


def pct(x, lang):
    s = f"{math.floor(x * 1000) / 10:.1f}"  # rounded down: 0.99996 is 99.9 %, never "more than 100 %"
    return s.replace(".", ",") + "\u202f%" if lang == "fr" else s + "%"


def num(x, lang):
    return str(x).replace(".", ",") if lang == "fr" else str(x)


def _sev(x, lang):
    return SEV[lang].get(str(x or "").upper(), str(x or "?").lower())


def render(f, lang):
    fr = lang == "fr"
    k = f["kind"]
    if k == "cvss":
        return (f"CVSS {num(f['version'], 'fr')} : {num(f['score'], 'fr')} (gravité {_sev(f['severity'], 'fr')})" if fr
                else f"CVSS {f['version']}: {f['score']} ({_sev(f['severity'], 'en')})")
    if k == "description":
        return f"ce que dit la NVD de la faille : « {f['text']} »" if fr else f"what the NVD says of it: \"{f['text']}\""
    if k == "published":
        return f"publiée le {f['date']}" if fr else f"published {f['date']}"
    if k == "affected":
        if f["affected"]:
            return (f"{f['software']} {f['version']} est dans les versions touchées ({f['range']})" if fr
                    else f"{f['software']} {f['version']} is in the affected versions ({f['range']})")
        return (f"{f['software']} {f['version']} n'est dans aucune plage touchée publiée ({f['range']})" if fr
                else f"{f['software']} {f['version']} is in none of the published affected ranges ({f['range']})")
    if k == "kev":
        if f["listed"]:
            extra = (", utilisée par des rançongiciels" if fr else ", used by ransomware") \
                if f.get("ransomware") == "Known" else ""
            return (f"exploitée activement : au catalogue depuis le {f['date']}{extra}" if fr
                    else f"actively exploited: in the catalog since {f['date']}{extra}")
        return (f"absente du catalogue des failles exploitées (catalogue du {f['catalog']})" if fr
                else f"not in the known exploited catalog (catalog of {f['catalog']})")
    if k == "kev_product":
        if not f["count"]:
            return (f"aucune faille de {f['software']} au catalogue des failles exploitées" if fr
                    else f"no {f['software']} vulnerability in the known exploited catalog")
        last = f["latest"][0]
        return (f"{f['count']} faille(s) de {f['software']} exploitée(s) ; la dernière : {last['id']} ({last['date']})"
                if fr else f"{f['count']} exploited {f['software']} vulnerabilities; latest {last['id']} ({last['date']})")
    if k == "epss":
        return (f"probabilité d'exploitation sous 30 jours : {pct(f['score'], 'fr')} (plus que "
                f"{pct(f['percentile'], 'fr')} des CVE), au {f['date']}" if fr else
                f"probability of exploitation within 30 days: {pct(f['score'], 'en')} (above "
                f"{pct(f['percentile'], 'en')} of CVEs), as of {f['date']}")
    if k == "ghsa":
        s = (f"{f['id']} : gravité {_sev(f['severity'], 'fr')}" if fr else f"{f['id']}: {_sev(f['severity'], 'en')}")
        if f.get("score"):
            s += f", score {num(f['score'], lang)}"
        if f.get("patched"):
            s += (" ; corrigée dans " if fr else "; fixed in ") + ", ".join(f["patched"])
        return s
    if k == "osv":
        return (("versions corrigées : " if fr else "fixed versions: ") + ", ".join(f["fixed"])) if f["fixed"] \
            else ("aucune version corrigée indiquée" if fr else "no fixed version given")
    if k == "certfr":
        if not f["count"]:
            return (f"aucun avis sur {f['subject']} parmi les {f['seen']} derniers" if fr
                    else f"no advisory about {f['subject']} among the latest {f['seen']}")
        return "; ".join(f"« {x['title']} » ({x['date']}) {x['link']}" for x in f["items"])
    if k == "rfc":
        status = RFC_STATUS.get(f["status"].upper(), f["status"].lower()) if fr else f["status"].lower()
        date = f["date"]
        if fr:
            date = " ".join(MONTHS.get(w, w) for w in date.split())
        s = (f"RFC {f['rfc']} « {f['title']} » ({date}), statut : {status}" if fr
             else f"RFC {f['rfc']} \"{f['title']}\" ({f['date']}), status: {status}")
        if f["obsoleted_by"]:
            s += (" ; remplacée par " if fr else "; obsoleted by ") + ", ".join(f["obsoleted_by"])
        else:
            s += " ; toujours en vigueur" if fr else "; still current"
        if f["updated_by"]:
            s += (" ; mise à jour par " if fr else "; updated by ") + ", ".join(f["updated_by"])
        return s
    if k == "recent":
        if not f["total"]:
            return (f"aucune CVE publiée ces {f['days']} derniers jours ne mentionne {f['software']}" if fr
                    else f"no CVE published in the last {f['days']} days mentions {f['software']}")
        top = ", ".join(f"{x['id']} ({num(x['score'], lang) if x['score'] else '?'})" for x in f["top"])
        return (f"{f['total']} CVE publiées ces {f['days']} derniers jours mentionnent {f['software']} "
                f"(dans ce logiciel ou dans un produit qui l'utilise) ; les plus graves : {top}"
                if fr else f"{f['total']} CVEs published in the last {f['days']} days mention {f['software']} "
                           f"(in it or in a product using it); most severe: {top}")
    return ""


WEB_DOWN = ("Recherche web indisponible : le SearXNG local ne répond pas (lancer bin/vint-searxng start).",
            "Web search unavailable: the local SearXNG does not answer (run bin/vint-searxng start).")
WEB_ENGINES = ("Recherche web sans résultat : les moteurs de recherche ont refusé ou limité les requêtes "
               "automatiques ; réessayer plus tard.",
               "Web search without results: the search engines refused or rate-limited automated queries; "
               "try again later.")
WEB_NOT_SENT = ("Rien n'a été envoyé sur Internet : la recherche n'a pas été acceptée.", "Nothing was sent over the Internet: the search was not accepted.")
WEB_REFUSED = ("Recherche web refusée : SearXNG doit tourner sur ce Mac (127.0.0.1).",
               "Web search refused: SearXNG must run on this Mac (127.0.0.1).")


@dataclass
class Research:
    sources: list = field(default_factory=list)
    web: list = field(default_factory=list)  # SearXNG results: shown, never evidence
    pages: list = field(default_factory=list)  # pages opened on recognised sites (vint/online/pages.py)
    web_note: tuple = ()
    terms: dict = field(default_factory=dict)
    contradictions: list = field(default_factory=list)  # (fr, en, from the web)
    events: list = field(default_factory=list)
    network: bool = False

    @property
    def facts(self):
        return [f for s in self.sources for f in s.facts]

    @property
    def shown(self):
        return bool(self.facts or self.web or self.web_note)

    @property
    def network_used(self):
        return any(e["from"] == "network" for e in self.events)

    def from_the_web(self):
        """The text of the web results and of the pages opened: what the model may have under its eyes."""
        return "\n".join([f"{r.get('title') or ''} {r.get('content') or ''}" for s in self.web for f in s.facts for r in f.get("results") or []] + [str(p) for p in self.pages])

    def passages(self):
        """(address, what it says, one fact a line) of each source: two sources never prove a sentence together."""
        out = []
        for s in self.sources:
            said = [render(f, lang) for lang in ("en", "fr") for f in s.facts]
            for f in s.facts:
                said += [x.get("link", "") for x in f.get("items", [])] + [x.get("id", "") for x in f.get("top", [])]
                said += [x.get("id", "") for x in f.get("latest", [])]
            out.append((s.url, "\n".join(x for x in said if x)))
        return out

    def evidence(self):
        return " ".join(f"{url} {said}" for url, said in self.passages()).replace("\n", " ")

    def digest(self, lang, web=True, snippets=False):
        """The sheet shown after the answer; web=False keeps the official sources only,
        snippets=True adds the text of the web results (an answer not confirmed)."""
        fr = lang == "fr"
        lines = []
        if self.sources:
            cached = [s for s in self.sources if s.how in ("cache", "stale")]
            when = time.strftime("%Y-%m-%d", time.localtime(min(s.fetched for s in self.sources if s.fetched)))
            part = len(cached) < len(self.sources)
            note = ((f" ({'en partie ' if part else ''}depuis le cache local du {when})" if fr
                     else f" ({'partly ' if part else ''}from the local cache of {when})") if cached else "")
            lines.append(("Sources officielles consultées" if fr else "Official sources consulted") + note
                         + (" :" if fr else ":"))
            for i, s in enumerate(self.sources, 1):
                facts = (" ; " if fr else "; ").join(x for x in (render(f, lang) for f in s.facts) if x)
                lines.append(f"[{i}] {s.name} — {facts} — {s.url}")
        if web:
            lines += self._web_lines(fr, snippets)
        if self.contradictions and (web or any(not c[2] for c in self.contradictions)):
            shown = [c for c in self.contradictions if web or not c[2]]
            lines.append(("Désaccord entre sources : " if fr else "Sources disagree: ")
                         + "; ".join(c[0] if fr else c[1] for c in shown))
        return "\n".join(lines)

    def web_digest(self, lang):
        """What the web search found, with the text of each result: shown when no try could
        be confirmed, so that the search is not lost. Unverified, never used as evidence."""
        return "\n".join(self._web_lines(lang == "fr", snippets=True))

    def _web_lines(self, fr, snippets=False):
        out = []
        if self.web:
            cached = any(s.how in ("cache", "stale") for s in self.web)
            out.append(("Recherche web (SearXNG local ; résultats non vérifiés, qui ne servent pas à vérifier "
                        "la réponse" if fr else "Web search (local SearXNG; unverified results, not used to "
                        "check the answer") + ((", depuis le cache local" if fr else ", from the local cache")
                                               if cached else "") + (") :" if fr else "):"))
            n = 0
            for s in self.web:
                f = s.facts[0]
                for r in f["results"]:
                    n += 1
                    mark = (" (site officiel)" if fr else " (official site)") if r["official"] else ""
                    out.append(f"[W{n}] {r['title']} — {r['domain']}{mark} — {r['url']}")
                    if snippets and r.get("content") and n <= 5:
                        out.append(f"    « {r['content'][:220]} »" if fr else f"    \"{r['content'][:220]}\"")
                left = []
                if f["dropped_exploit"]:
                    left.append(f"{f['dropped_exploit']} vers du code d'exploitation" if fr
                                else f"{f['dropped_exploit']} to exploit code")
                if f.get("off_topic"):
                    left.append(f"{f['off_topic']} hors sujet (autre CVE, vidéo ou réseau social)" if fr
                                else f"{f['off_topic']} off topic (another CVE, a video or a social network)")
                if left:
                    out.append((f"(liens écartés pour « {f['query']} » : " if fr
                                else f"(links left out for \"{f['query']}\": ") + ", ".join(left) + ")")
        if self.web_note:
            out.append(self.web_note[0] if fr else self.web_note[1])
        return out

    def as_list(self):
        out = [{"n": i, "name": s.name, "url": s.url, "from": s.how, "verified": True,
                "fetched": time.strftime("%Y-%m-%d %H:%M", time.localtime(s.fetched)) if s.fetched else None,
                "facts": s.facts} for i, s in enumerate(self.sources, 1)]
        for s in self.web:
            f = s.facts[0]
            out.append({"n": f"W{len(out) + 1}", "name": s.name, "url": s.url, "from": s.how, "verified": False,
                        "fetched": time.strftime("%Y-%m-%d %H:%M", time.localtime(s.fetched)) if s.fetched else None,
                        "facts": [{**f, "results": [{k: v for k, v in r.items() if k != "content"}
                                                    for r in f["results"]]}]})
        return out

    def log_lines(self, lang="en"):
        sent = [e for e in self.events if e["from"] == "network"]
        cached = sum(e["from"] == "cache" for e in self.events)
        allowed = [x for k in ("cve", "rfc", "software", "terms") for x in self.terms.get(k, [])]
        allowed = ", ".join(f"RFC {x}" if isinstance(x, int) else str(x) for x in allowed)
        if lang == "fr":
            out = [f"recherches en ligne : {len(sent)} envoyée(s), {cached} depuis le cache ; "
                   f"identifiants autorisés à sortir : {allowed or 'aucun'}"]
            where = {"network": "Internet", "cache": "cache", "stale": "cache ancien"}
        else:
            out = [f"online lookups: {len(sent)} sent, {cached} from cache; identifiers allowed out: {allowed or 'none'}"]
            where = {}
        out += [f"  {where.get(e['from'], e['from'])} : {e['url']}" + (f" ({e['note']})" if e.get("note") else "")
                for e in self.events]
        down = sorted({str(x) for s in self.web for x in s.facts[0].get("engines_down") or []})
        if down:
            out.append(("  moteurs qui n'ont pas répondu à SearXNG : " if lang == "fr" else
                        "  search engines that did not answer SearXNG: ") + ", ".join(down))
        return out


OF_A_FLAW = re.compile(r"cve-\d|\b(?:failles?|vulnerabilites?|vulnerability|vulnerabilities|flaws?|bugs?)\b")
IS_IN = (r"(?:\b(?:affects?|affecting|impacts?|hits?|targets?|touche|touchant|affecte|affectant|concerne|vise|in|of|dans|du|de)\b|\bd')\s*"
         r"(?:(?:the|le|la|les|l'|un|une|an?|serveurs?|servers?|services?|logiciels?|software|versions?|composants?|component)\s*){0,3}")
IS_NOT = re.compile(r"\b(?:not|never|no|nor|neither|unlike|cannot|pas|aucun\w*|jamais|ni|non|contrairement|ne|instead|rather|plutot|lieu|outside|except|excluding|dehors|hors|sauf)\b|\bn'|n't\b")
BUT_NOT = re.compile(r",\s*(?:(?:and|et|but|mais) )?(?:not|pas|non)\b.*$")  # "a kernel flaw, not a browser bug": the first half stands
A_FLAW_OF_IT = r"(?![a-z])\s+(?:[a-z]+\s+){0,2}(?:vulnerabilit(?:y|ies)|flaws?|bugs?)\b"  # "is a Linux kernel vulnerability"


def misread(text, research, tools=None):
    """(it tells of another flaw, it does not name the software): what an answer says of a flaw against the names of its
    official description. What an open model remembers of a flaw is often another one. The first is sure: a sentence puts
    the flaw in a product the description does not name, and denies nothing. The second is a doubt."""
    from vint.family import fold
    from vint.online.outgoing import public_words
    plain = lambda t: re.sub(r"[-_]", " ", fold(t))  # noqa: E731
    said, another, unnamed = plain(text), [], []
    for f in research.facts if research is not None else []:
        names = f.get("names") or [] if f.get("kind") == "description" else []
        stems = {re.sub(r"(?<=[a-z]{3})[\d.]+$", "", plain(n)) for n in names}
        if not stems or any(re.search(rf"(?<![a-z]){re.escape(s)}", said) for s in stems):
            continue
        told = [s for s in re.split(r"(?<=[.!?:])\s+|\n", said) if OF_A_FLAW.search(s.replace("cve ", "cve-"))]
        products = {plain(p) for e in tools.dict for p in e["Products"] or []} if tools is not None else set()
        others = {p for p in products if len(p) > 3 and not set(p.split()) <= public_words()["plain"]} | {"linux kernel", "kernel", "noyau"}
        wrong = any(re.search(rf"{IS_IN}{re.escape(n)}(?![a-z])|(?<![a-z]){re.escape(n)}{A_FLAW_OF_IT}", s) and n not in plain(f["text"]) for s in (BUT_NOT.sub("", x) for x in told) if not IS_NOT.search(s) for n in others)
        item = ("cve_other", f"{f['cve']} (NVD : « {f['text'][:170]} »)")
        if wrong:
            another.append(item)
        elif len(text) > 80:
            unnamed.append(item)
    return another, unnamed


CVSS_IN_TEXT = re.compile(r"\bcvss(?:\s*v?(?:2\.0|3\.0|3\.1|4\.0)\b)?[^\d]{0,25}?(\d{1,2}\.\d)\b(?!/)"
                          r"|\bbase score\s*(?:of|:|=)?\s*(\d{1,2}\.\d)\b", re.I)


def _compare_web(res):
    """A web result naming a CVE with another CVSS score than the NVD (Zenith):
    reported, and the official source prevails. Third item True = web."""
    nvd = {f["cve"]: f for f in res.facts if f.get("kind") == "cvss" and f.get("cve") and f.get("score")}
    found = 0
    for s in res.web:
        for r in s.facts[0]["results"]:
            text = f"{r['title']} {r['content']}"
            for cve, f in nvd.items():
                if cve.lower() not in text.lower():
                    continue
                for m in CVSS_IN_TEXT.finditer(text):
                    v = float(m.group(1) or m.group(2))
                    if v <= 10 and abs(v - float(f["score"])) >= 1.0 and found < 2:
                        found += 1
                        res.contradictions.append((
                            f"{cve} : un résultat web ({r['domain']}) annonce un score CVSS de {num(v, 'fr')}, "
                            f"la NVD {num(f['score'], 'fr')} ; la source officielle prévaut",
                            f"{cve}: a web result ({r['domain']}) gives a CVSS score of {v}, the NVD {f['score']}; "
                            f"the official source prevails", True))
                        break


def _compare(res):
    """Where the sources disagree on the same CVE (Zenith)."""
    by = {}
    for f in res.facts:
        if f.get("cve"):
            by.setdefault(f["cve"], {}).setdefault(f["kind"], f)
    for cve, k in by.items():
        nvd, gh = k.get("cvss"), k.get("ghsa")
        if nvd and gh and nvd.get("score") and gh.get("score") and abs(float(nvd["score"]) - float(gh["score"])) >= 1.0:
            res.contradictions.append((f"{cve} : score CVSS {nvd['score']} (NVD) contre {gh['score']} (GitHub)",
                                       f"{cve}: CVSS score {nvd['score']} (NVD) against {gh['score']} (GitHub)", False))
        if nvd and gh and gh.get("severity") and nvd.get("severity") and \
                SEV["en"].get(nvd["severity"].upper()) != SEV["en"].get(gh["severity"].upper()):
            res.contradictions.append((f"{cve} : gravité {_sev(nvd['severity'], 'fr')} (NVD) contre "
                                       f"{_sev(gh['severity'], 'fr')} (GitHub)",
                                       f"{cve}: severity {_sev(nvd['severity'], 'en')} (NVD) against "
                                       f"{_sev(gh['severity'], 'en')} (GitHub)", False))
        pub = k.get("published")
        for other, name in ((gh, "GitHub"), (k.get("osv"), "OSV")):
            if pub and other and other.get("date") and pub.get("date"):
                d = abs(time.mktime(time.strptime(pub["date"], "%Y-%m-%d"))
                        - time.mktime(time.strptime(other["date"], "%Y-%m-%d"))) / 86400
                if d > 30:
                    res.contradictions.append((f"{cve} : publiée le {pub['date']} (NVD) contre {other['date']} ({name})",
                                               f"{cve}: published {pub['date']} (NVD) against {other['date']} ({name})",
                                               False))


def _what(step):
    """The public identifier a planned lookup sends (shown while it runs)."""
    for v in list(step.args[1:2]) + [step.keywords.get("cve"), step.keywords.get("software")]:
        if v:
            return f"RFC {v}" if step.func.__name__ == "rfc" else str(v)
    return ""


def _subject_query(terms, software, tools, left_out=False):
    """One web search made of the question's public words (and the product it names):
    only when they say something: a lone common word ("répond") does not, nor do common words ("passer sites") once the
    name they were about is kept here (`left_out`)."""
    words = list(terms.get("terms") or [])
    if software and software.lower() not in [w.lower() for w in words]:
        words.insert(0, software)
    if not words:
        return ""
    from vint.family import fold
    from vint.verify import service_names
    names = {n for n, _ in service_names(tools)} if tools is not None else set()
    strong = [w for w in words if re.search(r"[A-Z]", w) or fold(w) in names or not w.isalpha()]
    return " ".join(words) if strong or len(words) >= 2 and not left_out else ""


def _technical_query(terms):
    """The question's technical terms only (IS-IS LSP CSNP): the same in every language."""
    tech = [t for t in terms.get("terms") or [] if re.search(r"[A-Z].*[A-Z]|[-/]|\d", t)]
    return " ".join(tech) if len(tech) >= 1 else ""


ASKING = re.compile(r"\w+-(?:t-)?(?:je|tu|il|elle|on|nous|vous|ils|elles|ce|moi)", re.I)  # "Peux-tu", "Est-ce", "Explique-moi": no name


def _left_out(question, terms, private=None):
    """A name of the question that no search may carry: what is left without it is about something else. A capital says it
    inside a sentence; the first word has one anyway, so it counts when no public list knows it (`private`)."""
    kept = {w.lower() for k in ("terms", "software", "cve") for x in terms.get(k) or [] for w in str(x).split()}
    text = re.sub(r"[ \t]+", " ", re.sub(r"[«»\"“”„`*()\[\]]", " ", question))
    return any(w.lower() not in kept and not w.startswith(("CVE", "RFC")) and not ASKING.fullmatch(w)
               and (re.search(r"[\w,;'’] $", text[:m.start()]) is not None or private is not None and not private.ordinary(w))
               for m in re.finditer(r"(?<!\w)[A-Z][\w.+-]*\w", text) for w in [m.group()])


def _queries(terms, software, tools, about_security, private, question=""):
    """The web searches a question calls for, the most precise first, each one read against the conversation."""
    queries = list(terms["cve"][:2])
    subject = "" if queries else _subject_query(terms, software, tools, _left_out(question, terms, private))  # the number of a flaw says it better than any word
    if subject:  # the question's public words, as typed ("protocole Multihoming All-Active")
        queries.append(subject)
    tech = _technical_query(terms)
    if tech and tech != subject and not (terms["cve"] or subject and " " not in tech):  # and its technical terms alone, which English pages use too; one alone ("SSH") is no search
        queries.append(tech)
    queries += [f"RFC {n}" for n in terms["rfc"][:2]]
    if not terms["cve"] and software and about_security:
        queries.append(f"{software} security advisory")
    from vint.online.asking import as_shown
    return [q for q in dict.fromkeys(map(as_shown, queries)) if q and (private is None or not private.refuses(q))]


def _usable(src, web=False):
    """Whether a source can be shown, cited and saved: a service may answer anything at all in any field. Read here
    once, in every way it will be read later, so that it is left out instead of breaking the answer."""
    one = Research(terms={}, network=False)
    (one.web if web else one.sources).append(src)
    try:
        said = [one.digest(lang, snippets=True) for lang in ("fr", "en")] + [one.evidence(), one.from_the_web(), json.dumps(one.as_list())] + one.log_lines("fr")
    except Exception:
        return False
    return web or max(map(len, said)) < 6000


def research(question, analysis, tools=None, max_sources=1, contradictions=False, network=False, mode=None,
             fetcher=None, web_queries=0, on_step=None, open_pages=0, private=None, until=None, ask=None):
    """Look up what the question names (CVEs, RFCs, products), at most max_sources
    official sources, then up to web_queries searches on the local SearXNG.
    on_step(event) follows each lookup: {"state": "start" | "done", "kind",
    "what" (the identifier sent), "found", "how" (network, cache...)}.
    `private`: what the conversation holds (vint/online/outgoing.py), else what the question holds: every web search is
    read against it. `until`: when the answer has to be there (time.time()): nothing starts after. `ask`: the user's word
    (vint/online/asking.py), asked once for everything this function would send; None: the caller already has it."""
    step_event = on_step or (lambda ev: None)
    terms = outgoing_terms(analysis, question, tools, mode)
    f = fetcher or Fetcher(network=network)
    if private is None and tools is not None:
        from vint.online import outgoing
        private = outgoing.of(question, (), tools)
    if private is not None:  # a password may be the name of a product
        terms = {**terms, "software": [x for x in terms["software"] if not private.refuses(x)], "cve": [x for x in terms["cve"] if not private.refuses(x)], "rfc": [n for n in terms["rfc"] if not private.refuses(f"RFC {n}")]}

    software = terms["software"][0] if terms["software"] else None

    def in_time():
        left = 99 if until is None else until - time.time()
        f.timeout = max(1, min(TIMEOUT, left))
        return left >= 1
    f.until = until  # a source that asks twice (CERT-FR) is read against it at each request
    from vint.family import fold
    about_security = bool(SECURITY_Q.search(fold(question))) or analysis.intent in ("judge", "secure", "close")
    version = analysis.versions[0] if (analysis.versions and software and mode not in ("report", "analysis")) else None
    plan = []
    for cve in terms["cve"][:2]:
        plan += [functools.partial(S.nvd_cve, f, cve, software, version), functools.partial(S.kev, f, cve=cve),
                 functools.partial(S.certfr, f, cve=cve), functools.partial(S.epss, f, cve),
                 functools.partial(S.ghsa, f, cve), functools.partial(S.osv, f, cve)]
    for n in terms["rfc"][:2]:
        plan.append(functools.partial(S.rfc, f, n))
    if not terms["cve"] and software and about_security:
        plan += [functools.partial(S.certfr, f, software=software), functools.partial(S.nvd_recent, f, software),
                 functools.partial(S.kev, f, software=software)]
    queries = _queries(terms, software, tools, about_security, private, question)[:max(0, web_queries)]
    refused = False
    if ask is not None and network:
        from vint.online.asking import ENGINES, OFFICIAL
        lang = "fr" if getattr(tools, "lang", "en") == "fr" else "en"
        said = {}
        for step in plan:
            if step.func.__name__ in OFFICIAL:
                said.setdefault(str(_what(step)), []).append(OFFICIAL[step.func.__name__])
        items = [{"what": w, "to": ", ".join(dict.fromkeys(to))} for w, to in said.items()] + [{"what": q, "to": ENGINES[lang], "key": "web"} for q in queries]
        before = ask.waited
        refused = bool(items) and not ask(items)
        f.until = until = until and until + ask.waited - before
        if refused:
            network = f.network = False
            queries = []
    res = Research(terms=terms, network=network)
    if refused:
        res.web_note = WEB_NOT_SENT

    def how(src):  # "none" without the network: it was not looked for outside, and the page says so
        if not network and (src is None or src.how in ("none", "error") and not src.facts):
            return "offline"
        return "error" if src is None else src.how

    for step in plan:
        if len(res.sources) >= max_sources or not in_time():
            break
        ev = {"kind": step.func.__name__, "what": _what(step)}
        step_event({**ev, "state": "start"})
        try:
            src = step()
        except Exception:  # a source that answers something unexpected is skipped, never trusted
            src = None
        if src and src.facts and not _usable(src):
            src = None
        if src and src.facts:
            res.sources.append(src)
        step_event({**ev, "state": "done", "found": bool(src and src.facts), "how": how(src)})
    if queries:
        for q in queries:
            if not in_time():
                break
            step_event({"kind": "web", "what": q, "state": "start"})
            try:
                src = S.web(f, q)
                src = src if not src or not src.facts or _usable(src, web=True) else None
            except Exception:  # an answer that is not what SearXNG sends: skipped
                src = None
            step_event({"kind": "web", "what": q, "state": "done", "how": how(src),
                        "found": bool(src and src.facts and src.facts[0]["results"]),
                        "n": len(src.facts[0]["results"]) if src and src.facts else 0})
            if src is None:
                continue
            if src.facts and src.facts[0]["results"]:
                res.web.append(src)
            elif src.how == "refused":
                res.web_note = WEB_REFUSED
            elif src.facts and not src.facts[0]["answered"] and src.facts[0]["engines_down"]:
                res.web_note = WEB_ENGINES
            elif src.how == "error" or (src.how == "none" and network):
                res.web_note = WEB_DOWN
    if open_pages > 0 and network and res.web and in_time():
        from vint.online.pages import open_pages as _open
        results = [r for src in res.web for r in src.facts[0]["results"]]
        results.sort(key=lambda r: not r.get("official"))  # official sites first
        try:
            res.pages = _open(f, results, limit=open_pages, on_step=step_event, in_time=in_time)
        except Exception:  # a page that cannot be read is skipped, never trusted
            res.pages = []
    res.events = list(f.events)
    if contradictions:
        for compare in (_compare, _compare_web):
            try:
                compare(res)
            except Exception:  # an odd field in what a source says: the facts stay, without this comparison
                pass
    return res
