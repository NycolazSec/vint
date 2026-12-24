"""Turn the sources downloaded by fetch_domain.sh into corpus-domain/<name>.txt,
one document per block, blocks separated by <|endoftext|> (like corpus/*.txt).

Only markup is removed (Markdown, reStructuredText, AsciiDoc, XML, man page
layout). The wording of every source is kept exactly as its authors wrote it.
Pages whose metadata say they were written with an AI are left out.

    .venv/bin/python training/build_domain_corpus.py [name ...]
"""
import glob
import gzip
import html
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile
import xml.etree.ElementTree as ET

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "corpus-domain", "src")
OUT = os.path.join(ROOT, "corpus-domain")
EOT = "\n<|endoftext|>\n"
MIN_CHARS = 200
AI_MARKS = re.compile(r"ai-usage|ai-assisted|ai-generated|ai-gen\b", re.I)


def tidy(t):
    t = "\n".join(line.rstrip() for line in t.splitlines())
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


# ---------- Markdown (MDN, OWASP, Kubernetes, Microsoft, Prometheus) ----------

FRONT = re.compile(r"\A\ufeff?---\n(.*?)\n---\n", re.S)
TAGS = re.compile(r"</?(?:a|b|i|em|strong|code|span|div|br|p|sup|sub|kbd|img|table|tr|td|th|thead|"
                  r"tbody|ul|ol|li|dl|dt|dd|details|summary|section|figure|figcaption|pre|abbr|var|"
                  r"dfn|h[1-6]|svg|path|video|iframe|picture|source)\b[^>]*>", re.I)


def emphasis(t):
    """*word* and _word_ -> word, without touching bullets or snake_case."""
    t = re.sub(r"(?<![\w*])\*(\S[^*\n]*?)\*(?![\w*])", r"\1", t)
    return re.sub(r"(?<![\w_])_(\S[^_\n]*?)_(?![\w_])", r"\1", t)


def md_front(t):
    m = FRONT.match(t)
    return (m.group(1), t[m.end():]) if m else ("", t)


def md_title(front):
    m = re.search(r"^title:\s*[\"']?(.*?)[\"']?\s*$", front, re.M)
    return m.group(1).strip() if m else ""


def clean_md(t):
    t = re.sub(r"\{\{<\s*glossary_tooltip[^>]*?text=\"([^\"]*)\"[^>]*>\}\}", r"\1", t)  # keep the shown word
    t = re.sub(r"\{\{[<%].*?[%>]\}\}", "", t, flags=re.S)  # Hugo shortcodes
    t = re.sub(r"\s*\{#[\w-]+\}", "", t)  # heading anchors

    def macro(m):  # MDN macros: {{HTTPHeader("Accept")}} -> Accept
        for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', m.group(1) or ""):
            if a or b:
                return a or b
        return ""
    t = re.sub(r"\{\{\s*[\w-]+\s*(?:\((.*?)\))?\s*\}\}", macro, t)
    t = re.sub(r"<!--.*?-->", "", t, flags=re.S)
    t = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", t)
    t = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"\[([^\]]+)\]\[[^\]]*\]", r"\1", t)
    t = re.sub(r"^\s*\[[^\]]+\]:\s*\S+.*$", "", t, flags=re.M)
    t = re.sub(r"^\s*(```|~~~).*$", "", t, flags=re.M)
    t = re.sub(r"^\s*:::.*$", "", t, flags=re.M)
    t = re.sub(r"^>\s*\[!\w+\]\s*$", "", t, flags=re.M)
    t = re.sub(r"^#{1,6}\s+", "", t, flags=re.M)
    t = re.sub(r"\*\*|__", "", t)
    t = emphasis(t)
    t = t.replace("`", "")
    t = TAGS.sub("", t)
    return tidy(html.unescape(t))


def md_tree(paths, skip=None):
    docs, ai = [], 0
    for path in paths:
        if skip and skip(path):
            continue
        t = open(path, encoding="utf-8", errors="ignore").read()
        front, body = md_front(t)
        if AI_MARKS.search(front):
            ai += 1
            continue
        title, body = md_title(front), clean_md(body)
        if title and not body.startswith(title):
            body = title + "\n\n" + body
        docs.append(body)
    if ai:
        print(f"  {ai} pages left out: their metadata mark them as written with an AI")
    return docs


def files(base, *patterns):
    out = []
    for p in patterns:
        out += glob.glob(os.path.join(SRC, base, p), recursive=True)
    return sorted(set(out))


# ---------- reStructuredText (Systems Approach, CNP3, FRR) ----------

def clean_rst(t):
    out, skipping = [], False
    for line in t.splitlines():
        if skipping:
            if line.strip() and not line.startswith((" ", "\t")):
                skipping = False
            else:
                continue
        s = line.strip()
        if re.match(r"\.\. (image|figure|toctree|index|only|include|raw|tikz|graphviz|_[^:]*|\|)", s) or \
                s.startswith(".. _") or s == "..":
            skipping = True
            continue
        if re.match(r"^\.\. [\w-]+::", s):  # other directives: keep their content
            continue
        if re.match(r"^:[\w-]+:", s) and line.startswith((" ", "\t")):
            continue
        if re.match(r"^([=\-~^*#+`'\".])\1{3,}$", s):
            continue
        out.append(line)
    t = "\n".join(out)
    t = re.sub(r":rfc:`(\d+)`", r"RFC \1", t)
    t = re.sub(r":[\w:-]+:`([^`<]*?)\s*(?:<[^>]*>)?`", r"\1", t)
    t = re.sub(r"`([^`<]+?)\s*<[^>]+>`__?", r"\1", t)
    t = re.sub(r"\[#?\w*\]_", "", t)
    t = t.replace("``", "").replace("`", "")
    t = re.sub(r"\|(\w[\w -]*)\|", r"\1", t)
    t = re.sub(r"\*\*", "", t)
    t = emphasis(t)
    return tidy(t)


def rst_tree(paths):
    return [clean_rst(open(p, encoding="utf-8", errors="ignore").read()) for p in paths]


# ---------- AsciiDoc (FreeBSD Handbook) ----------

def clean_adoc(t):
    _, t = md_front(t)
    out, comment = [], False
    for line in t.splitlines():
        s = line.strip()
        if s == "////":
            comment = not comment
            continue
        if comment or s.startswith("//"):
            continue
        if re.match(r"^(:[\w!-]+:|include::|ifdef::|ifndef::|ifeval::|endif::|toc::|image::|\[\[.*\]\]$|"
                    r"\[[\w.#,=\" -]*\]$|'''$|(----|\.\.\.\.|====|\*\*\*\*|____|\|===)$)", s):
            continue
        out.append(line)
    t = "\n".join(out)
    t = re.sub(r"^=+\s+", "", t, flags=re.M)
    t = re.sub(r"(?:link|xref|mailto|https?):[^\[\s]*\[([^\]]*)\]", r"\1", t)
    t = re.sub(r"<<[^,>]*,\s*([^>]*)>>", r"\1", t)
    t = re.sub(r"<<([^>]*)>>", r"\1", t)
    t = re.sub(r"(?:footnote|footnoteref):\[[^\]]*\]", "", t)
    t = re.sub(r"crossref:[^\[\s]*\[[^,\]]*,([^\]]*)\]", r"\1", t)
    t = re.sub(r"crossref:[^\[\s]*\[([^\]]*)\]", r"\1", t)
    t = re.sub(r"man:([\w.+-]+)\[(\w+)\]", r"\1(\2)", t)
    t = re.sub(r"\[\.[\w-]+\]#([^#\n]*)#", r"\1", t)
    t = re.sub(r"\[\.[\w-]+\]`([^`\n]*)`", r"\1", t)
    t = re.sub(r"\{[\w-]+\}", "", t)
    t = t.replace("`", "")
    return tidy(t)


# ---------- XML (Apache httpd manual) ----------

def clean_xml_doc(t):
    t = re.sub(r"<\?.*?\?>|<!DOCTYPE.*?>|<!--.*?-->", "", t, flags=re.S)
    t = re.sub(r"<(br|p|section|title|example|highlight|note|li|dt|dd|tr|summary)\b[^>]*>", "\n", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = html.unescape(t)
    t = "\n".join(re.sub(r"[ \t]+", " ", line).strip() for line in t.splitlines())
    return tidy(t)


# ---------- man pages from Debian packages ----------

def deb_man_pages(deb, lang_dir):
    """Yield (name, rendered text) for each man page of a .deb, rendered by mandoc."""
    names = subprocess.run(["ar", "t", deb], capture_output=True, text=True).stdout.split()
    member = next((n for n in names if n.startswith("data.tar")), None)
    if not member:
        return
    blob = subprocess.run(["ar", "p", deb, member], capture_output=True).stdout
    if member.endswith(".xz"):
        blob = subprocess.run(["xz", "-dc"], input=blob, capture_output=True).stdout
    elif member.endswith(".zst"):
        blob = subprocess.run(["zstd", "-dc"], input=blob, capture_output=True).stdout
    tar = tarfile.open(fileobj=io.BytesIO(blob))
    prefix = f"./usr/share/man/{lang_dir}" if lang_dir else "./usr/share/man/man"
    for m in tar.getmembers():
        if not m.isfile() or not m.name.startswith(prefix):
            continue
        raw = tar.extractfile(m).read()
        if m.name.endswith(".gz"):
            raw = gzip.decompress(raw)
        if raw.startswith(b".so "):
            continue  # alias of another page
        r = subprocess.run(["mandoc", "-T", "utf8", "-O", "width=100"], input=raw, capture_output=True)
        text = subprocess.run(["col", "-bx"], input=r.stdout, capture_output=True).stdout
        text = text.decode("utf-8", errors="ignore")
        lines = [l for l in text.splitlines()]
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        if len(lines) > 2:
            lines = lines[1:-1]  # running header and footer
        yield os.path.basename(m.name), tidy("\n".join(lines))


# ---------- MITRE CWE, CAPEC, ATT&CK ----------

def _text(el):
    return re.sub(r"\s+", " ", "".join(el.itertext())).strip() if el is not None else ""


def mitre_xml(path, item, ns_hint):
    tree = ET.parse(path)
    root = tree.getroot()
    ns = {"n": root.tag.split("}")[0].strip("{")}
    docs = []
    for w in root.iter(f"{{{ns['n']}}}{item}"):
        if w.get("Status") == "Deprecated":
            continue
        parts = [f"{ns_hint}-{w.get('ID')}: {w.get('Name')}"]
        for tag in ("Description", "Extended_Description"):
            t = _text(w.find(f"n:{tag}", ns))
            if t:
                parts.append(t)
        for parent, child, label in (("Prerequisites", "Prerequisite", "Prerequisites"),
                                     ("Potential_Mitigations", "Mitigation", "Potential Mitigations"),
                                     ("Mitigations", "Mitigation", "Mitigations")):
            items = [_text(m) for m in w.findall(f"n:{parent}/n:{child}", ns)]
            items = [i for i in items if i]
            if items:
                parts.append(label + ":\n" + "\n".join("- " + i for i in items))
        doc = "\n\n".join(parts)
        if len(doc) >= MIN_CHARS:
            docs.append(doc)
    return docs


def attack_json(path):
    objs = json.load(open(path))["objects"]
    docs = []
    for o in objs:
        if o.get("type") not in ("attack-pattern", "course-of-action", "x-mitre-data-component") or \
                o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), "")
        parts = [f"{ext}: {o.get('name', '')}".strip(": "), o.get("description", "")]
        if o.get("x_mitre_detection"):
            parts.append("Detection:\n" + o["x_mitre_detection"])
        doc = "\n\n".join(p for p in parts if p)
        doc = re.sub(r"\(Citation:[^)]*\)", "", doc)
        doc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", doc)
        doc = re.sub(r"<code>|</code>", "", doc)
        if len(doc) >= MIN_CHARS:
            docs.append(tidy(doc))
    return docs


# ---------- FranceTerme ----------

def franceterme(path):
    root = ET.parse(path).getroot()
    docs = []
    for art in root.iter():
        if art.tag.lower() not in ("article", "terme_article", "fiche"):
            continue
        dom = " ".join(_text(d) for d in art.iter() if "domaine" in d.tag.lower())
        if not re.search(r"informatique|t[ée]l[ée]communication|internet|r[ée]seau|cybers|s[ée]curit",
                         dom, re.I):
            continue
        lines = []
        for el in art.iter():
            tag = el.tag.lower()
            if el is art or not (el.text and el.text.strip()):
                continue
            t = re.sub(r"\s+", " ", el.text).strip()
            if "terme" in tag and "equivalent" not in tag:
                lines.append(t)
            elif "equivalent" in tag or "langue" in tag:
                lines.append(t)
            elif "definition" in tag or "note" in tag or "voir" in tag:
                lines.append(t)
            elif "domaine" in tag:
                lines.append(t)
        doc = "\n".join(dict.fromkeys(lines))
        if len(doc) >= 80:
            docs.append(doc)
    return docs


# ---------- CERT-FR (pages saved by fetch_certfr.py) ----------

def certfr(advisories=False):
    """Bulletins, alerts, threat reports...; advisories=True: only the advisories (avis)."""
    docs = []
    for p in sorted(glob.glob(os.path.join(SRC, "certfr", "*.html"))):
        if os.path.basename(p).startswith("avis_") != advisories:
            continue
        s = open(p, encoding="utf-8", errors="ignore").read()
        m = re.search(r'<main id="main-content".*?</main>', s, re.S)
        if not m:
            continue
        t = re.sub(r"<(script|style|nav|button|svg|form)\b.*?</\1>", "", m.group(0), flags=re.S)
        t = re.sub(r"<(br|p|div|li|h\d|tr|section|td|th)\b[^>]*>", "\n", t)
        t = html.unescape(re.sub(r"<[^>]+>", "", t))
        t = "\n".join(re.sub(r"[ \t]+", " ", line).strip() for line in t.splitlines())
        t = re.sub(r"Gestion du document.*?Une gestion de version détaillée se trouve à la fin de ce document\.",
                   "", t, count=1, flags=re.S)
        t = re.split(r"\nGestion détaillée du document", t)[0]
        t = re.sub(r"^https?://\S+$", "", t, flags=re.M)
        docs.append(tidy(t))
    return drop_boilerplate(docs)


def drop_boilerplate(docs, longer_than=80, max_docs=5):
    """Keep only the first copy of long paragraphs repeated in many documents
    (the same introduction in every weekly bulletin). Nothing is reworded."""
    from collections import Counter
    key = lambda p: re.sub(r"\s+", " ", p).strip()
    count = Counter(k for d in docs for k in {key(p) for p in d.split("\n\n")} if len(k) > longer_than)
    seen, out = set(), []
    for d in docs:
        keep = []
        for p in d.split("\n\n"):
            k = key(p)
            if len(k) > longer_than and count[k] > max_docs:
                if k in seen:
                    continue
                seen.add(k)
            keep.append(p)
        out.append("\n\n".join(keep))
    return out


# ---------- French Wikibooks (pages saved by fetch_wikibooks_fr.py) ----------

def wikibooks():
    docs = []
    for p in sorted(glob.glob(os.path.join(SRC, "wikibooks", "*.txt"))):
        t = open(p, encoding="utf-8", errors="ignore").read()
        t = re.sub(r"^=+\s*(.*?)\s*=+\s*$", r"\1", t, flags=re.M)  # == Section == -> Section
        docs.append(tidy(t))
    return docs


# ---------- sources ----------

def k8s(lang):
    return md_tree(files("k8s", f"content/{lang}/docs/**/*.md"))


SOURCES = {
    "mdn_en": lambda: md_tree(files("mdn_en", "files/en-us/**/*.md")),
    "mdn_fr": lambda: md_tree(files("mdn_fr", "files/fr/**/*.md")),
    "apache_en": lambda: [clean_xml_doc(open(p, encoding="utf-8", errors="ignore").read())
                          for p in files("apache", "docs/manual/**/*.xml")],
    "apache_fr": lambda: [clean_xml_doc(open(p, encoding="utf-8", errors="ignore").read())
                          for p in files("apache", "docs/manual/**/*.xml.fr")],
    "owasp": lambda: md_tree(files("owasp", "cheatsheets/*.md")),
    "netbooks_en": lambda: rst_tree(files("systemsapproach", "*.rst") +
                                    files("cnp3", "principles/**/*.rst", "protocols/**/*.rst",
                                          "exercises/**/*.rst")),
    "frr": lambda: rst_tree(files("frr", "doc/user/*.rst")),
    "prometheus": lambda: md_tree(files("prometheus", "docs/**/*.md", "content/**/*.md")),
    "k8s_en": lambda: k8s("en"),
    "k8s_fr": lambda: k8s("fr"),
    "winserver": lambda: md_tree(files("winserver", "WindowsServerDocs/**/*.md")),
    "freebsd": lambda: [clean_adoc(open(p, encoding="utf-8", errors="ignore").read())
                        for p in files("freebsd", "documentation/content/en/books/handbook/**/*.adoc")],
    "mitre": lambda: (mitre_xml(_unzip_cwe(), "Weakness", "CWE") +
                      mitre_xml(os.path.join(SRC, "capec_latest.xml"), "Attack_Pattern", "CAPEC") +
                      attack_json(os.path.join(SRC, "enterprise-attack.json"))),
    "man_en": lambda: [t for pkg in ("manpages", "openssh-client", "openssh-server", "nftables",
                                     "iptables", "tcpdump", "systemd")
                       for deb in glob.glob(os.path.join(SRC, "deb", f"{pkg}_*.deb"))
                       for _, t in deb_man_pages(deb, None)],
    "man_fr": lambda: [t for deb in glob.glob(os.path.join(SRC, "deb", "manpages-fr_*.deb"))
                       for _, t in deb_man_pages(deb, "fr/man")],
    "franceterme": lambda: franceterme(os.path.join(SRC, "FranceTerme.xml")),
    "certfr": certfr,
    "certfr_avis": lambda: certfr(advisories=True),
    "wikibooks_fr": wikibooks,
}


def _unzip_cwe():
    out = os.path.join(SRC, "cwec_latest.xml")
    if not os.path.exists(out):
        with zipfile.ZipFile(os.path.join(SRC, "cwec_latest.xml.zip")) as z:
            name = next(n for n in z.namelist() if n.endswith(".xml"))
            with open(out, "wb") as f:
                f.write(z.read(name))
    return out


def main():
    names = sys.argv[1:] or list(SOURCES)
    for name in names:
        try:
            docs = SOURCES[name]()
        except Exception as e:  # one broken source must not stop the others
            print(f"{name}: FAILED {type(e).__name__}: {e}")
            continue
        min_chars = 80 if name == "franceterme" else MIN_CHARS
        docs = [d for d in docs if len(d) >= min_chars]
        docs = list(dict.fromkeys(docs))  # exact duplicates (aliases, symlinks)
        if not docs:
            print(f"{name}: no documents")
            continue
        path = os.path.join(OUT, f"{name}.txt")
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            f.write(EOT.join(docs) + EOT)
        os.replace(path + ".tmp", path)
        size = os.path.getsize(path)
        print(f"{name}: {len(docs)} documents, {size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
