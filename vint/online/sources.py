"""The official sources Vint may consult, each read as data into facts.

    nvd      NIST National Vulnerability Database, API 2.0: score, dates,
             affected version ranges of a CVE; recent CVEs naming a product
    kev      CISA Known Exploited Vulnerabilities catalog
    epss     FIRST EPSS: probability of exploitation in the next 30 days
    ghsa     GitHub security advisories (global database)
    osv      OSV.dev: fixed versions by package ecosystem
    certfr   CERT-FR (ANSSI): advisories and alerts, RSS feeds
    rfc      RFC Editor: status of an RFC, obsoleted or updated by
    web      the local SearXNG (Astral, Zenith): a web search on the same
             public identifiers; its results are listed as unverified, never
             used to check an answer, and links to exploit code are dropped

A fact is a small dict ({"kind": ..., ...}); nothing from a page is ever
run, rendered or given to the model; titles are cut and cleaned.
"""
import json
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from urllib.parse import quote, unquote, urlsplit

from vint.family import fold


@dataclass
class Source:
    name: str
    url: str  # the page a person can open
    fetched: float
    how: str
    facts: list = field(default_factory=list)


def _json(body):
    try:
        return json.loads(body or b"null")
    except ValueError:
        return None


def _clean(text, n=140):
    text = re.sub(r"[\x00-\x1f<>`]", " ", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:n].rstrip() + ("…" if len(text) > n else "")


def _date(s):
    return (s or "")[:10]


def version_key(v):
    return [int(x) for x in re.findall(r"\d+", v or "")] or [0]


def in_range(v, m):
    k = version_key(v)
    if m.get("versionStartIncluding") and k < version_key(m["versionStartIncluding"]):
        return False
    if m.get("versionStartExcluding") and k <= version_key(m["versionStartExcluding"]):
        return False
    if m.get("versionEndIncluding") and k > version_key(m["versionEndIncluding"]):
        return False
    if m.get("versionEndExcluding") and k >= version_key(m["versionEndExcluding"]):
        return False
    return True


def _range_text(m):
    lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
    hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
    lo_op = "≥" if m.get("versionStartIncluding") else ">"
    hi_op = "<" if m.get("versionEndExcluding") else "≤"
    return " ".join(x for x in ((f"{lo_op} {lo}" if lo else ""), (f"{hi_op} {hi}" if hi else "")) if x)


# ------------------------------------------------------------------ NVD

def nvd_cve(fetch, cve, software=None, version=None):
    api = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve)}"
    body, fetched, how = fetch.get(api, "cve")
    data = _json(body)
    vulns = (data or {}).get("vulnerabilities") or []
    if not vulns:
        return None
    c = vulns[0]["cve"]
    src = Source("NVD (NIST)", f"https://nvd.nist.gov/vuln/detail/{cve}", fetched, how)
    metrics = c.get("metrics") or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        ms = metrics.get(key) or []
        if ms:
            m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
            d = m.get("cvssData") or {}
            sev = d.get("baseSeverity") or m.get("baseSeverity")
            src.facts.append({"kind": "cvss", "cve": cve, "score": d.get("baseScore"), "severity": sev, "version": ver})
            break
    src.facts.append({"kind": "published", "cve": cve, "date": _date(c.get("published"))})
    if software and version:
        ranges, hit = [], None
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = m.get("criteria", "").split(":")
                    if len(parts) < 6 or fold(parts[4]).replace("_", " ") != fold(software) or not m.get("vulnerable"):
                        continue
                    if parts[5] not in ("*", "-"):  # one exact version (and its update, e.g. p1)
                        exact = parts[5] + (parts[6] if len(parts) > 6 and parts[6] not in ("*", "-") else "")
                        ranges.append(exact)
                        if version_key(exact)[:len(version_key(version))] == version_key(version):
                            hit = exact
                    else:
                        ranges.append(_range_text(m))
                        if in_range(version, m):
                            hit = _range_text(m)
        if ranges:
            src.facts.append({"kind": "affected", "cve": cve, "software": software, "version": version,
                              "affected": hit is not None, "range": hit or "; ".join(sorted(set(ranges))[:4])})
    return src


def nvd_recent(fetch, software, days=120):
    import calendar
    import os
    today = os.environ.get("VINT_ONLINE_TODAY")  # tests replay recorded answers on a fixed day
    now = calendar.timegm(time.strptime(today, "%Y-%m-%d")) if today else time.time()
    end = time.gmtime(now)
    start = time.gmtime(now - days * 86400)
    fmt = "%Y-%m-%dT00:00:00.000"
    api = (f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote(software)}"
           f"&pubStartDate={time.strftime(fmt, start)}&pubEndDate={time.strftime(fmt, end)}&resultsPerPage=20")
    body, fetched, how = fetch.get(api, "search")
    data = _json(body)
    if data is None:
        return None
    src = Source("NVD (NIST)", f"https://nvd.nist.gov/vuln/search#/nvd/home?keyword={quote(software)}", fetched, how)
    items = []
    for v in (data.get("vulnerabilities") or []):
        c = v["cve"]
        score = sev = None
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            ms = (c.get("metrics") or {}).get(key) or []
            if ms:
                d = (next((x for x in ms if x.get("type") == "Primary"), ms[0]).get("cvssData") or {})
                score, sev = d.get("baseScore"), d.get("baseSeverity")
                break
        items.append({"id": c["id"], "score": score, "severity": sev, "date": _date(c.get("published"))})
    items.sort(key=lambda x: (x["score"] or 0), reverse=True)
    src.facts.append({"kind": "recent", "software": software, "days": days, "total": data.get("totalResults", 0),
                      "top": items[:3]})
    return src


# ------------------------------------------------------------------ CISA KEV, FIRST EPSS

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def kev(fetch, cve=None, software=None):
    body, fetched, how = fetch.get(KEV_URL, "kev")
    data = _json(body)
    if not data:
        return None
    src = Source("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", fetched, how)
    vulns = data.get("vulnerabilities") or []
    if cve:
        hit = next((v for v in vulns if v.get("cveID", "").upper() == cve), None)
        src.facts.append({"kind": "kev", "cve": cve, "listed": bool(hit), "date": _date((hit or {}).get("dateAdded")),
                          "catalog": _date(data.get("dateReleased")),
                          "ransomware": (hit or {}).get("knownRansomwareCampaignUse")})
    elif software:
        hits = [v for v in vulns if fold(software) in fold(v.get("product", "") + " " + v.get("vendorProject", ""))]
        hits.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        src.facts.append({"kind": "kev_product", "software": software, "count": len(hits),
                          "latest": [{"id": v["cveID"], "date": _date(v.get("dateAdded"))} for v in hits[:3]],
                          "catalog": _date(data.get("dateReleased"))})
    return src


def epss(fetch, cve):
    body, fetched, how = fetch.get(f"https://api.first.org/data/v1/epss?cve={quote(cve)}", "epss")
    data = _json(body)
    rows = (data or {}).get("data") or []
    if not rows:
        return None
    r = rows[0]
    src = Source("FIRST EPSS", f"https://www.first.org/epss/", fetched, how)
    src.facts.append({"kind": "epss", "cve": cve, "score": float(r.get("epss", 0)),
                      "percentile": float(r.get("percentile", 0)), "date": r.get("date", "")})
    return src


# ------------------------------------------------------------------ GitHub, OSV

def ghsa(fetch, cve):
    body, fetched, how = fetch.get(f"https://api.github.com/advisories?cve_id={quote(cve)}", "advisory")
    data = _json(body)
    if not isinstance(data, list) or not data:
        return None
    a = data[0]
    score = (a.get("cvss") or {}).get("score")
    if score is None:
        sev = a.get("cvss_severities") or {}
        score = (sev.get("cvss_v3") or {}).get("score") or (sev.get("cvss_v4") or {}).get("score")
    src = Source("GitHub Advisory Database", a.get("html_url") or "https://github.com/advisories", fetched, how)
    patched = [f"{(v.get('package') or {}).get('name')} {v.get('first_patched_version')}"
               for v in a.get("vulnerabilities") or [] if v.get("first_patched_version")]
    src.facts.append({"kind": "ghsa", "cve": cve, "id": a.get("ghsa_id"), "severity": (a.get("severity") or "").upper(),
                      "score": score, "date": _date(a.get("published_at")), "patched": patched[:3]})
    return src


def osv(fetch, cve):
    body, fetched, how = fetch.get(f"https://api.osv.dev/v1/vulns/{quote(cve)}", "advisory")
    data = _json(body)
    if not data or "id" not in data:
        return None
    src = Source("OSV.dev", f"https://osv.dev/vulnerability/{cve}", fetched, how)
    fixed = []
    for aff in data.get("affected") or []:
        name = (aff.get("package") or {}).get("name")
        for r in aff.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER") or not name:
                continue  # GIT ranges give commits, not versions a person can check
            for ev in r.get("events") or []:
                if ev.get("fixed") and len(fixed) < 3:
                    fixed.append(f"{name} {ev['fixed'][:20]}")
    src.facts.append({"kind": "osv", "cve": cve, "date": _date(data.get("published")), "fixed": fixed})
    return src


# ------------------------------------------------------------------ CERT-FR

CERTFR_FEEDS = ("https://cert.cyber.gouv.fr/avis/feed/", "https://cert.cyber.gouv.fr/alerte/feed/")


def _rss(body):
    if not body or b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        return []
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return []
    out = []
    for it in root.iter("item"):
        get = lambda k: (it.findtext(k) or "").strip()  # noqa: E731
        try:
            date = parsedate_to_datetime(get("pubDate")).strftime("%Y-%m-%d")
        except (TypeError, ValueError):
            date = ""
        out.append({"title": _clean(get("title")), "link": get("link"), "date": date,
                    "text": fold(get("title") + " " + get("description"))})
    return out


def certfr(fetch, cve=None, software=None):
    items, fetched, how = [], None, "none"
    for url in CERTFR_FEEDS:
        body, f, h = fetch.get(url, "feed")
        if body:
            items += _rss(body)
            fetched, how = f, h
    if fetched is None:
        return None
    needle = fold(cve) if cve else fold(software or "")
    hits = [x for x in items if needle and re.search(rf"(?<![\w-]){re.escape(needle)}(?![\w-])", x["text"])
            and re.match(r"https://(www\.)?cert\.(cyber|ssi)\.gouv\.fr/", x["link"])]
    src = Source("CERT-FR (ANSSI)", "https://cert.cyber.gouv.fr/", fetched, how)
    src.facts.append({"kind": "certfr", "subject": cve or software, "count": len(hits), "items": [
        {"title": x["title"], "link": x["link"], "date": x["date"]} for x in hits[:3]], "seen": len(items)})
    return src


# ------------------------------------------------------------------ RFC Editor

def rfc(fetch, n):
    body, fetched, how = fetch.get(f"https://www.rfc-editor.org/rfc/rfc{int(n)}.json", "rfc")
    data = _json(body)
    if not data:
        return None
    src = Source("RFC Editor", f"https://www.rfc-editor.org/rfc/rfc{int(n)}", fetched, how)
    norm = lambda xs: [re.sub(r"\s+", "", str(x)).upper() for x in (xs or [])]  # noqa: E731
    src.facts.append({"kind": "rfc", "rfc": int(n), "title": _clean(data.get("title"), 100),
                      "status": _clean(data.get("status"), 40), "date": _clean(data.get("pub_date"), 30),
                      "obsoleted_by": norm(data.get("obsoleted_by")), "updated_by": norm(data.get("updated_by"))[:5]})
    return src


# ------------------------------------------------------------------ web search (local SearXNG)

# Sites of standards bodies, CERTs and vendors: marked official in the list
# (a mark for the person, not a verification).
OFFICIAL_SITES = (
    "nvd.nist.gov", "cve.org", "cve.mitre.org", "cisa.gov", "first.org", "osv.dev", "cert.ssi.gouv.fr",
    "cert.cyber.gouv.fr", "cyber.gouv.fr", "rfc-editor.org", "ietf.org", "ubuntu.com", "debian.org", "redhat.com",
    "suse.com", "microsoft.com", "cisco.com", "openssh.com", "openbsd.org", "redis.io", "apache.org", "nginx.org",
    "postgresql.org", "mysql.com", "oracle.com", "mozilla.org", "kernel.org", "python.org", "nodejs.org",
    "docker.com", "kubernetes.io", "elastic.co", "mongodb.com", "fortinet.com", "paloaltonetworks.com",
    "vmware.com", "broadcom.com", "ibm.com", "gitlab.com", "jenkins.io", "atlassian.com", "samba.org", "isc.org",
    "openssl.org", "gnu.org", "freebsd.org", "almalinux.org", "rockylinux.org", "archlinux.org",
    "alpinelinux.org", "f5.com", "juniper.net", "sophos.com", "zyxel.com", "synology.com", "qnap.com")
OFFICIAL_SUFFIXES = (".gov", ".gouv.fr", ".gov.uk", ".europa.eu", ".bund.de")
SOCIAL = ("youtube.com", "youtu.be", "facebook.com", "x.com", "twitter.com", "instagram.com", "tiktok.com",
          "linkedin.com", "pinterest.com", "threads.net")
EXPLOIT = re.compile(r"\bpoc\b|proof[- ]of[- ]concept|\bexploits?\b|exploit-?db|metasploit|packetstorm|0day", re.I)


def official_site(url):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host == "github.com":  # the global advisory database, or a project's own security page
        return parts.path.startswith("/advisories") or "/security/advisories" in parts.path
    return host.endswith(OFFICIAL_SUFFIXES) or any(host == d or host.endswith("." + d) for d in OFFICIAL_SITES)


def web(fetch, query, limit=5):
    """One search on the local SearXNG. The query is a public identifier
    (privacy.outgoing_terms); results are titles and links, nothing is opened."""
    url = f"{fetch.searxng}/search?q={quote(query)}&format=json&categories=general&language=all&safesearch=0"
    body, when, how = fetch.get(url, "web")
    d = _json(body)
    src = Source("Recherche web (SearXNG local)", f"{fetch.searxng}/search?q={quote(query)}", when or 0, how)
    if not isinstance(d, dict):
        return src
    seen, results, dropped, other = set(), [], 0, 0
    asked = query.upper() if re.fullmatch(r"CVE-\d{4}-\d{4,7}", query, re.I) else None
    for r in d.get("results") or []:
        link = str(r.get("url") or "")
        parts = urlsplit(link)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        key = (parts.hostname.lower().removeprefix("www."), unquote(parts.path).rstrip("/>").lower(),
               unquote(parts.query).rstrip(">").lower())
        if key in seen:
            continue
        seen.add(key)
        title = _clean(r.get("title"), 110)
        if EXPLOIT.search(title) or EXPLOIT.search(link):
            dropped += 1
            continue
        if any(key[0] == d or key[0].endswith("." + d) for d in SOCIAL):  # videos and social networks
            other += 1
            continue
        text = f"{title} {unquote(link)} {r.get('content') or ''}"
        if asked and not re.search(rf"(?<![\w-]){asked}(?!\d)", text, re.I):  # about another CVE
            other += 1
            continue
        results.append({"title": title, "url": link, "domain": key[0], "official": official_site(link),
                        "date": _date(r.get("publishedDate")), "engines": list(r.get("engines") or [])[:4],
                        "content": _clean(r.get("content"), 300)})
    down = [e[0] for e in d.get("unresponsive_engines") or [] if e]
    if not d.get("results") and down and how == "network":
        fetch.forget(url)  # the engines refused (rate limits, CAPTCHA): try again next time, do not keep it
    results.sort(key=lambda x: not x["official"])  # official sites first, the engines' order otherwise
    src.facts.append({"kind": "web", "query": query, "results": results[:limit], "dropped_exploit": dropped,
                      "off_topic": other, "total": len(results),
                      "engines_down": down, "answered": bool(d.get("results"))})
    return src
