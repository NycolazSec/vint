"""One plain page for each card of vint/data (questions, words, errors) and each service that has a port (ports.py), in English
and in French, with its sources.

They need no script and load nothing but their style: a search engine reads them as they are, and so does a person with
no JavaScript. Each one links to Vint, for another question, and to the file it comes from, so that anyone can correct it.
"""
import glob
import html
import json
import os
import re
from urllib.parse import quote

import ports

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.path.dirname(HERE), "vint", "data")
SITE = "https://nycolazsec.github.io/vint/"
REPO = "https://github.com/NycolazSec/vint"
INDEXNOW = "d433376e6b58f57423339df8b240dfd1"  # public by design: this file on the site shows search engines (indexnow.org) that its owner sends them the list
KINDS = ("questions", "terms", "errors", "ports")
CSP = "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'"
ICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='12 6 40 54'%3E%3Cpath d='M13 26 L17 7 L28.5 17.5 H35.5 L47 7 L51 26 V43 C51 53 42.5 59 32 59 C21.5 59 13 53 13 43 Z' "
        "fill='%230d1626'/%3E%3Ccircle cx='23' cy='34.5' r='4' fill='%23527dff'/%3E%3Ccircle cx='32' cy='34.5' r='4' fill='%23527dff'/%3E%3Ccircle cx='41' cy='34.5' r='4' fill='%23527dff'/%3E%3C/svg%3E")
WORDS = {
    "EN": {"code": "en", "all": "Questions", "title": "Network questions, answered with their sources", "lead": "Short answers about addresses, ports, firewalls, DNS, Wi-Fi, VPN and Docker. For anything else, ask Vint: it computes subnets, firewall rules and scans in your browser, and sends nothing.",
           "questions": "Questions people ask", "terms": "Words", "errors": "Error messages", "term": "{}: what it is", "error": "{}: what it means and what to check", "example": "Example", "confused": "Not to be confused with",
           "means": "What it means", "rules_out": "What it rules out", "check": "What to check", "sources": "Sources", "ask": "Ask your own question", "try": "Open this one in Vint", "fix": "Something wrong? Correct this page", "other": "Français", "ports": "Ports", "ports_title": "Network ports: which ones may be open to the internet?", "ports_lead": "What usually listens on each port, whether it may be reached from the internet, and the command that opens it, limits it or avoids opening it.", "code_at": "Source code", "also": "See also",
           "invite": "Vint is free, open source and made in public. If this page helped, [a star]({repo}) helps others find it; if a question is missing, [add it]({repo}/blob/main/CONTRIBUTING.md): one small file, no programming."},
    "FR": {"code": "fr", "all": "Questions", "title": "Questions de réseau, avec leurs sources", "lead": "Des réponses courtes sur les adresses, les ports, les pare-feu, le DNS, le Wi-Fi, le VPN et Docker. Pour le reste, demande à Vint : il calcule sous-réseaux, règles de pare-feu et scans dans ton navigateur, et n'envoie rien.",
           "questions": "Les questions qu'on se pose", "terms": "Les mots", "errors": "Les messages d'erreur", "term": "{} : définition", "error": "{} : ce que ça veut dire et quoi vérifier", "example": "Exemple", "confused": "À ne pas confondre avec",
           "means": "Ce que ça veut dire", "rules_out": "Ce que ça écarte", "check": "Ce qu'il faut vérifier", "sources": "Sources", "ask": "Poser ta question", "try": "Ouvrir celle-ci dans Vint", "fix": "Une erreur ? Corrige cette page", "other": "English", "ports": "Ports", "ports_title": "Ports réseau : lesquels peut-on ouvrir sur Internet ?", "ports_lead": "Ce qui écoute d'habitude sur chaque port, s'il peut être joint depuis Internet, et la commande qui l'ouvre, le limite ou évite de l'ouvrir.", "code_at": "Code source", "also": "Voir aussi",
           "invite": "Vint est gratuit, libre et fait en public. Si cette page a servi, [une étoile]({repo}) aide d'autres à le trouver ; s'il manque une question, [l'ajouter]({repo}/blob/main/CONTRIBUTING.md) demande un petit fichier, sans programmer."},
}

NAMES = {w.lower(): w for w in "IP IPs IPv4 IPv6 AWS DNS DHCP VPN NAT TCP UDP SSH TV NAS PC VLAN ISP HTTP HTTPS SQL SMTP API VPS VM MTU CIDR WAN LAN DMZ UPnP CGNAT ARP Wi-Fi WireGuard Docker Tailscale Cloudflare Minecraft Plex Jellyfin Raspberry Linux Ubuntu VirtualBox Portainer Redis Postgres DBeaver Windows Ethernet Mac".split()}
PHRASES = ((r"\bMac address", "MAC address"), (r"\badresses? Mac\b", lambda m: m[0][:-3] + "MAC"), (r"\b[Ll]et's encrypt", "Let's Encrypt"), (r"\bRaspberry pi\b", "Raspberry Pi"), (r"\bIP route\b", "ip route"), (r"\bDocker ps\b", "docker ps"), (r"\bDocker compose\b", "Docker Compose"))
COMMANDS = ("ss", "nc", "docker ps")  # left in small letters at the start too


def heading(q):
    """A question as people type it, with its first letter and the names of things as they are written."""
    q = re.sub(r"(?<![\w./:-])[\w'-]+(?![\w/:]|[.-]\w)", lambda m: m[0] if m[0] == "MAC" else NAMES.get(m[0].lower(), m[0]), q)
    for old, new in PHRASES:
        q = re.sub(old, new, q)
    return q if "." in q.split(" ")[0] or q.startswith(tuple(c + " " for c in COMMANDS)) else q[0].upper() + q[1:]


def inline(text):
    """`code`, **bold**, *italic*, [a link](https://...) and nothing else: the rest is text, whatever it holds."""
    codes = []

    def keep(m):
        codes.append(f"<code>{html.escape(m[1])}</code>")
        return f"\0{len(codes) - 1}\0"
    said = html.escape(re.sub(r"`([^`]+)`", keep, text.replace("\0", "")), quote=False)
    said = re.sub(r"\[([^\[\]]+)\]\((https://[^\s()\"]+)\)", r'<a href="\2" rel="noopener">\1</a>', said)
    said = re.sub(r"(?<![\w*])\*(?=[^\s*])([^*]+?)(?<=[^\s*])\*(?![\w*])", r"<em>\1</em>", re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", said))
    return re.sub("\0(\\d+)\0", lambda m: codes[int(m[1])], said)


def table(lines):
    """"| a | b |" lines, the second one being the rule under the names of the columns."""
    head, _, *rows = [[inline(c.strip()) for c in x.strip().strip("|").split("|")] for x in lines]
    return ('<div class="wide" tabindex="0"><table><thead><tr>' + "".join(f"<th>{c}</th>" for c in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table></div>")


def blocks(text):
    """The paragraphs, lists and commands of a card, as HTML."""
    out = []
    for i, part in enumerate(re.split(r"```\w*\n(.*?)\n?```", text, flags=re.S)):
        if i % 2:
            out.append(f'<pre tabindex="0"><code>{html.escape(part)}</code></pre>')
            continue
        kind, items, lines = None, [], []

        def close():
            nonlocal kind, items, lines
            if items:
                out.append(f"<{kind}>" + "".join(f"<li>{inline(x)}</li>" for x in items) + f"</{kind}>")
            if len(lines) > 2 and all(x.startswith("|") for x in lines):
                out.append(table(lines))
            elif lines:
                out.append("<p>" + "<br>".join(inline(x) for x in lines) + "</p>")
            kind, items, lines = None, [], []
        for line in part.split("\n"):
            m = re.match(r"\s*(?:(-)|\d+\.)\s+(.*)", line)
            now = m and ("ul" if m[1] else "ol")
            if not line.strip() or now != kind:
                close()
            if m:
                kind = now
                items.append(m[2])
            elif line.strip():
                lines.append(line.strip())
        close()
    return "\n".join(out)


def plain(text, most=155):
    """The start of an answer for a search engine: whole words, no marks."""
    text = re.sub(r"^\|.*$", " ", re.sub(r"```.*?```", " ", text, flags=re.S), flags=re.M)
    text = re.sub(r"\s+", " ", re.sub(r"(?<!\w)\*([^*\s][^*]*)\*(?!\w)", r"\1", text.replace("**", "")).replace("`", "")).strip()
    return text if len(text) <= most else text[:most].rsplit(" ", 1)[0].rstrip(" ,;:") + "…"


def cards(kind):
    if kind == "ports":
        yield from ports.entries()
    for path in sorted(glob.glob(os.path.join(DATA, kind, "*.json"))):
        with open(path, encoding="utf-8") as f:
            yield json.load(f)


def written(card, lang):
    """A card may be in English only: then it has one page, and no French one."""
    return all(lang in v for v in card.values() if isinstance(v, dict))


def content(kind, card, lang):
    """(title, question to open in Vint, start of the answer, HTML of the answer)"""
    w = WORDS[lang]
    if kind == "questions":
        q = card["examples"][lang][0]
        return heading(q), q, "\n".join(card["answer"][lang]), "\n".join(blocks(p) for p in card["answer"][lang])
    if kind == "ports":
        title, asked, start, parts = ports.text(card, lang)
        return title, asked, start, sections(parts)
    name = card["name"][lang]
    if kind == "terms":
        parts = [("", card["what"][lang]), (w["example"], card["example"][lang]), (w["confused"], card["confused"][lang])]
        asked = f"What is {card['says'][0]}?" if lang == "EN" else f"C'est quoi {card['says'][0]} ?"
        return w["term"].format(name), asked, card["what"][lang], sections(parts)
    parts = [(w["means"], card["means"][lang]), (w["rules_out"], card["rules_out"][lang]), (w["check"], "\n".join(f"{i}. {x}" for i, x in enumerate(card["check"][lang], 1)))]
    return w["error"].format(name), card["says"][0], card["means"][lang], sections(parts)


def sections(parts):
    return "\n".join((f"<h2>{html.escape(title)}</h2>\n" if title else "") + blocks(text) for title, text in parts)


def where(lang, kind="", name=""):
    """The folder of a page; without a name, that of the list it is in: one for the ports, one for all the rest."""
    return ("fr/" if lang == "FR" else "") + (f"{kind}/{name}/" if name else "ports/" if kind == "ports" else "questions/")


def frame(lang, path, title, about, body, other, alone=False):
    w, up = WORDS[lang], "../" * path.count("/")
    en, fr = (path, other) if lang == "EN" else (other, path)
    t, a = html.escape(title), html.escape(about)
    both = "" if alone else f'<link rel="alternate" hreflang="en" href="{SITE}{en}">\n<link rel="alternate" hreflang="fr" href="{SITE}{fr}">\n'
    return f"""<!doctype html>
<html lang="{w['code']}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>{t} · Vint</title>
<meta name="description" content="{a}">
<link rel="canonical" href="{SITE}{path}">
{both}<meta property="og:title" content="{t}">
<meta property="og:description" content="{a}">
<meta property="og:type" content="article">
<meta property="og:url" content="{SITE}{path}">
<meta property="og:image" content="{SITE}card.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="{ICON}">
<link rel="stylesheet" href="{up}pages.css">
</head>
<body>
<header><a class="brand" href="{up}">Vint</a><nav><a href="{up}{where(lang)}">{w['all']}</a><a href="{up}{where(lang, 'ports')}">{w['ports']}</a><a href="{up}{other}" hreflang="{'fr' if lang == 'EN' else 'en'}">{w['other']}</a><a href="{REPO}">GitHub</a></nav></header>
<main>
{body}
</main>
<footer><p>{inline(w['invite'].format(repo=REPO))}</p><a href="{up}">{w['ask']}</a><a href="{REPO}">{w['code_at']} (AGPL-3.0)</a></footer>
</body>
</html>
"""


def page(kind, card, lang, near=()):
    w, path = WORDS[lang], where(lang, kind, card["id"])
    title, asked, start, answer = content(kind, card, lang)
    source = card["source"] if isinstance(card["source"], list) else [card["source"]]
    up, file = "../" * path.count("/"), card.get("file") or REPO + "/edit/main/vint/data/" + kind + "/" + card["id"] + ".json"
    body = (f"<h1>{html.escape(title).replace('peut-on', '<span>peut-on</span>')}</h1>\n<article>\n{answer}\n</article>\n"
            f'<p class="go"><a class="main" href="{up}">{w["ask"]}</a><a href="{up}#q={quote(asked)}">{w["try"]}</a></p>\n'
            f"<h2>{w['sources']}</h2>\n<ul class=\"src\">" + "".join(f'<li><a href="{html.escape(s)}" rel="noopener">{html.escape(re.sub(r"^https?://(www[.])?", "", s))}</a></li>' for s in source) + "</ul>\n"
            f'<p class="fix"><a href="{file}">{w["fix"]}</a></p>')
    if near:
        body += f"\n<h2>{w['also']}</h2>\n<ul class=\"src\">" + "".join(f'<li><a href="{up}{where(lang, *t)}">{html.escape(name)}</a></li>' for t, name in near) + "</ul>"
    to = "FR" if lang == "EN" else "EN"
    return frame(lang, path, title, plain(start), body, where(to, kind, card["id"]) if written(card, to) else where(to, kind), alone=not written(card, to))


def neighbours(lang, most=4):
    """{page: [(page, its name)]}: the words and the services a text names, the rarest first, and the questions that name them."""
    texts = {(k, c["id"]): re.sub(r"<[^>]+>", " ", content(k, c, lang)[3]) for k in ("questions", "terms", "errors") for c in cards(k) if written(c, lang)}
    names, group, out = {}, {}, {}
    for c in cards("terms"):
        if written(c, lang) and c["id"] != "port":  # nearly every page says "port"
            names["terms", c["id"]] = (c["name"][lang], re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, c["says"])) + r")(?![\w-])", re.I))
    for c in cards("ports"):
        name = c["name"][lang]
        names["ports", c["id"]] = (f"{name}, port {ports.main(c['service'][0])[0]}", re.compile(r"(?<![\w-])" + re.escape(re.sub(r" \(.*", "", name)) + r"(?![\w-])"))
        group.setdefault(c["service"][0]["Category"], []).append(("ports", c["id"]))
    says = {page: {t for t, (_, rx) in names.items() if rx.search(text)} for page, text in texts.items()}
    rare = {t: sum(t in s for s in says.values()) for t in names}
    title = {(k, c["id"]): content(k, c, lang)[0] for k in ("questions", "errors") for c in cards(k) if written(c, lang)} | {t: name for t, (name, _) in names.items()}
    for page in [*texts, *names]:
        near = sorted(says.get(page, set()) - {page}, key=lambda t: (rare[t], t))[:most]
        near += sorted((q for q in texts if q[0] == "questions" and page in says[q] and q != page), key=lambda q: (len(says[q]), q))[:most]
        if page[0] == "ports":
            row = next(g for g in group.values() if page in g)
            near += sorted((p for p in row if p != page), key=lambda p: abs(row.index(p) - row.index(page)))[:most]
        out[page] = [(t, title[t]) for t in near if t in title]
    return out


def index(lang, kind=""):
    """The list of the ports, or that of everything else."""
    w, path = WORDS[lang], where(lang, kind)
    up, parts = "../" * path.count("/"), []
    title, lead = (w["ports_title"], w["ports_lead"]) if kind else (w["title"], w["lead"])
    if kind:
        rows = [(f"{p}/{x}", c["name"][lang], ports.judged(e, lang)[1], c["id"]) for c in cards(kind) for e in c["service"] for p, x in ports.ports(e)]
        rows = sorted(rows, key=lambda r: (int(r[0].split("/")[0]), r[0], r[1]))
        parts.append('<ul class="all">' + "".join(f'<li><a href="{up}{where(lang, kind, name)}"><code>{port}</code> {html.escape(text)} <span>{html.escape(said)}</span></a></li>' for port, text, said, name in rows) + "</ul>")
    for k in () if kind else [x for x in KINDS if x != "ports"]:
        rows = sorted((content(k, c, lang)[0] if k == "questions" else c["name"][lang], c["id"]) for c in cards(k) if written(c, lang))
        parts.append(f"<h2>{w[k]}</h2>\n<ul class=\"all\">" + "".join(f'<li><a href="{up}{where(lang, k, name)}">{html.escape(text)}</a></li>' for text, name in rows) + "</ul>")
    body = f'<h1>{title}</h1>\n<p>{lead}</p>\n<p class="go"><a class="main" href="{up}">{w["ask"]}</a></p>\n' + "\n".join(parts)
    return frame(lang, path, title, plain(lead), body, where("FR" if lang == "EN" else "EN", kind))


def write(out):
    """Every page in `out`, their style and the list a search engine asks for."""
    made = {}
    for lang in WORDS:
        made[where(lang)], made[where(lang, "ports")] = index(lang), index(lang, "ports")
        near = neighbours(lang)
        for kind in KINDS:
            for card in filter(lambda c: written(c, lang), cards(kind)):
                made[where(lang, kind, card["id"])] = page(kind, card, lang, near.get((kind, card["id"]), ()))
    for path, text in made.items():
        os.makedirs(os.path.join(out, path))
        with open(os.path.join(out, path, "index.html"), "w", encoding="utf-8") as f:
            f.write(text)
    with open(os.path.join(out, "sitemap.xml"), "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + "".join(f"<url><loc>{SITE}{p}</loc></url>\n" for p in ["", *made]) + "</urlset>\n")
    with open(os.path.join(out, INDEXNOW + ".txt"), "w", encoding="utf-8") as f:
        f.write(INDEXNOW)
    return len(made)
