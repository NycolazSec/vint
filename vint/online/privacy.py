"""What may leave the machine when Vint looks something up online.

Only public identifiers ever go out, never the question itself:

  - CVE identifiers and RFC numbers;
  - in a conversation, the generic name of a software product from
    tcpcat's dictionary (OpenSSH, Redis...), as the person typed it;
  - in a conversation, the words of the question found in the public
    references shipped with Vint (RFC titles, tcpcat's dictionary), and
    a name the person asked to look up (public_terms). Quotes alone ask
    for nothing: people quote the names of their machines too.

Every web search, those Vint makes on its own included, is read once more
against the whole conversation (vint/online/outgoing.py).

Never: addresses (IPv4, IPv6, MAC), host or domain names, e-mail
addresses, paths, banners, versions, anything from a scan. Versions stay
local: Vint fetches what a source says about a CVE or a product, then
compares the version on this machine. In tcpcat's modes (report,
analysis), the question comes from a scan: only CVE identifiers go out.

Every URL is checked once more just before it is sent (assert_clean); a
request that would carry anything blocked is refused, not trimmed.

The local SearXNG (bin/vint-searxng, Astral and Zenith) gets the same
identifiers and nothing else: it passes them on to the search engines.
Plain HTTP is accepted for it only because it runs on this Mac (loopback).
"""
import re
from urllib.parse import unquote, urlsplit

from vint import redact
from vint.family import CVE_RE, RFC_RE, fold

BLOCKED = [
    ("IPv4 address", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")),
    ("IPv6 address", re.compile(r"(?<![\w])[0-9a-f]{0,4}:[0-9a-f]{0,4}:[0-9a-f:]{0,30}", re.I)),
    ("MAC address", re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I)),
    ("e-mail address", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("path", re.compile(r"(?:^|[\s=&])(?:/|~/)\w[\w./-]*")),
    ("banner", re.compile(r"SSH-\d\.\d-|Server:|HTTP/\d|_\d+\.\d+", re.I)),
]
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})\b", re.I)


LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class PrivacyError(Exception):
    pass


REAL_BANNER = re.compile(r"SSH-\d\.\d-|\bServer:\s|HTTP/\d\.\d\s+\d{3}|\b220[ -]|\+OK\b")  # not "HTTP/2"


def explains(analysis, question):
    """A question asking to explain something (a protocol, a product), not about a port, a CVE or a banner."""
    return (analysis.intent in ("what", "other") and not REAL_BANNER.search(question) and not analysis.ports
            and not analysis.cves)


def outgoing_terms(analysis, question, tools=None, mode=None):
    """The identifiers that may be looked up for this question, by kind."""
    terms = {"cve": list(analysis.cves), "rfc": list(analysis.rfcs), "software": [], "terms": []}
    if mode in ("report", "analysis") or tools is None:
        return terms
    if explains(analysis, question) and not terms["rfc"]:
        # a protocol to explain: the RFCs that define it (local index)
        from vint import rfcfind
        terms["rfc"] = rfcfind.find(question, tools.rfcs, k=2)
    if not scan_like(analysis, question):
        # any other question: its public words, for one web search
        terms["terms"] = public_terms(question, tools)
    from vint.verify import service_names
    f = fold(CVE_RE.sub(" ", RFC_RE.sub(" ", question)))
    seen = set()
    for name, sid in service_names(tools):
        if sid in seen or not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", f):
            continue
        if re.fullmatch(r"[a-z][a-z0-9+-]{2,30}", name):  # a plain product word, nothing else
            terms["software"].append(name)
            seen.add(sid)
    # a port asked about (one or two, typed in a question): the public name the local dictionary gives
    # for it ("9200" -> elasticsearch). Never the port itself, never for a banner or a list of ports
    # (scan output: data that comes from an analysis stays on this Mac).
    if not analysis.banner and 0 < len(analysis.ports) <= 2:
        from vint.verify import GENERIC
        entries = {e["ID"]: e for e in tools.dict}
        for port in analysis.ports:
            m = re.match(r"^[^|\n]+\[([\w.-]+)\]", tools.port(port))
            e = entries.get(m.group(1)) if m else None
            if e is None or e["ID"] in seen:
                continue
            for cand in (e["Products"] or []) + [e["ID"]]:
                c = fold(cand)
                if re.fullmatch(r"[a-z][a-z0-9+]{2,30}", c) and c not in GENERIC:
                    terms["software"].append(c)
                    seen.add(e["ID"])
                    break
    return terms


QUOTED_TERM = re.compile(r"«\s*([^»]{2,40}?)\s*»|\"([^\"]{2,40})\"")
WORD = re.compile(r"[A-Za-zÀ-ÿ0-9]+(?:[-/.][A-Za-zÀ-ÿ0-9]+)*")
# words that carry no subject (with vint.cli.STOP): never worth a search
FUNCTION = set("""est sont suis etre avoir ont nos vos leur leurs une des les aux par pour avec sans sous sur dans
entre vers chez quand comme donc mais car ainsi alors aussi tres trop moins peu bien mal tout tous toute toutes cela
celui celle ceux elle elles ils nous vous lui quoi quel quelle quels quelles faut dois doit doivent pouvez pouvons
marche fonctionne fonctionner comment pourquoi veut dire sert signifie definition difference differences exemple
exemples dit dire disent dites say says said tell tells told aide aider besoin question svp merci bonjour salut oui non depuis encore toujours jamais rien
chose choses truc trucs fois maintenant vraiment modifie modifier modify change changer
verifie verifier verifient check applique apply apprend trouver trouve find donne donnez donner give garder garde gardez keep refuse
refuser reads writes read write listens stays taken aucun plupart personne nobody nothing neither nor both once until since else
enough everything outside those usual habitude habituel deux seuls suffit indique ecrit lit raison envoyez ouvrez which what when where who how does work works
mean means used use using between should could would will can the and for not but you your our their there here
etc""".split())


def _vocabulary(tools):
    """The public vocabulary shipped with Vint: the words of the RFC index titles (an
    acronym once, any other word at least twice, so that a person named in a single
    title stays out), of tcpcat's service dictionary (names and texts, FR and EN), and the names of
    the services added to it: their texts are Vint's own sentences, whose verbs are no subject."""
    vocab = getattr(tools, "_public_words", None)
    if vocab is not None:
        return vocab
    from collections import Counter
    count, caps, vocab = Counter(), set(), set()

    def words(text):
        for w in WORD.findall(str(text)):
            yield w
            parts = [x for x in re.split(r"[-/.]", w) if x]
            if len(parts) > 1:
                yield from parts

    for e in tools.rfcs.values():
        for w in set(words(e["title"])):
            count[fold(w)] += 1
            if len(w) > 1 and w.isupper():
                caps.add(fold(w))
    vocab |= caps | {w for w, n in count.items() if n >= 2}
    for e in tools.dict:
        for k in ("Name", "NameFR", "ID", "Aliases", "Products") + (() if e.get("Source") else ("What", "Why", "Hint")):
            vocab.update(fold(w) for w in words(e.get(k) or ""))
    tools._public_words = vocab
    return vocab


CLITICS = {"ce", "il", "ils", "elle", "elles", "on", "t", "je", "tu", "nous", "vous", "moi", "toi", "le", "la", "les",
           "lui", "leur", "y", "en"}


# what comes right before a quoted word and makes it the user's own: a password, an account, the name of a machine
NAMES_IT = re.compile(r"(?:[=:]|\b(?:password|passwd|passphrase|mots? de passe|mdp|secret|token|jeton|cle|key|login|username|user|utilisateur|identifiants?|compte|account|ssid|hostname|"
                      r"nomm\w+|named|appel\w+|called|s'appelle)(?: (?:est|is|etait|was))?)\s*$")
# whose name a quoted word is ("my company "Quillstone""): it stays here too, unless the references know the word
OWNER = re.compile(r"\b(?:noms?|names?|prenom|surname|m|mr|mme|mlle|mrs|ms|monsieur|madame|clients?|clientes?|customers?|colleagues?|collegues?|patrons?|boss|chefs?|voisin\w*|neighbou?rs?|societes?|"
                   r"entreprises?|company|companies|firme?s?|chez|je suis|i am|i'm)\.?(?: (?:est|is|etait|was|s'appelle|named|called))?\s*$")


# a machine named in quotes ("why is host "Bluejay" unreachable?"): its name stays here, unless the references know the word
MACHINE = re.compile(r"\b(?:hosts?|hotes?|serveurs?|servers?|machines?|nas|pcs?|vms?|box|routeurs?|routers?|switch(?:es)?|noeuds?|nodes?|reseaux?|networks?|domaines?|domains?|ordinateurs?|computers?|laptops?|conteneurs?|containers?)(?: (?:est|is|du nom de|named|called))?\s*$")


def public_terms(question, tools, k=6):
    """The words of a question that may be searched on the Internet, in its order: what it names (named_terms), less
    every word that vint/online/outgoing.py keeps here. Each URL is checked again in assert_clean before it leaves."""
    from vint.online import outgoing
    private = outgoing.of(question, (), tools)
    return [t for t in named_terms(question, tools) if not private.refuses(t)][:k]


def named_terms(question, tools):
    """What a question names, in its order: the words of the public vocabulary shipped
    with Vint (Multihoming, All-Active, VXLAN, chiffrement, serveur...), and words in
    quotes (« Proxmox »). Never another word the references do not know (an internal
    name, SRV-PROD01, a person), a number, an address, a host name, a path, a version,
    a CVE or RFC number (those have their own lookups)."""
    from vint.cli import STOP
    vocab = _vocabulary(tools)
    out, seen = [], set()
    question = re.sub(r"\[secret[^\]]*\]", " ", redact.redact(question)[0])  # what names a secret is next to it: taken out before anything is picked

    def public(t):  # a name the references know, or a plain word: SRV-PROD01, client42 and 9.6p1 name something of the user's
        return all(fold(x) in vocab or re.fullmatch(r"[^\W\d_]{2,}\+*", x) for x in t.split())
    left = []
    for m in QUOTED_TERM.finditer(question):
        t = (m.group(1) or m.group(2)).strip()
        private = any(rx.search(" " + t) for _, rx in BLOCKED) or DOMAIN.search(t) or redact.has_secret(t) or NAMES_IT.search(fold(question[:m.start()])) or fold(t) not in vocab and any(rx.search(fold(question[:m.start()])) for rx in (MACHINE, OWNER))
        if re.fullmatch(r"[\w+./ -]{2,40}", t) and fold(t) not in seen and not private and public(t):
            out.append(t)
            seen.add(fold(t))
        elif not private:
            left.append(t)  # its public words may still go: "OpenSSH 9.6p1" is a question about OpenSSH
    plain = " ".join([QUOTED_TERM.sub(" ", CVE_RE.sub(" ", RFC_RE.sub(" ", question))), *left])
    for m in WORD.finditer(plain):
        t, f = m.group(0), fold(m.group(0))
        before = plain[m.start() - 1] if m.start() else " "
        after = plain[m.end()] if m.end() < len(plain) else " "
        if before in "/~\\@:_" or after in "/\\@:_" or f.count("/") > 1:
            continue  # a path, an address, an e-mail, a piece of a name such as sshd_config or db_prod
        if len(f) < 3 or f in STOP or f in FUNCTION or f in seen or re.fullmatch(r"[\d.]+", f):
            continue
        if "." in f:
            continue  # a host name, a version (8.9p1), a file
        parts = [x for x in re.split(r"[-/]", f) if x]
        if len(parts) > 1 and CLITICS & set(parts):
            continue  # "est-ce", "fonctionne-t-il": the question's grammar, not its subject
        if f in vocab or (len(parts) > 1 and all(x in vocab or x.isdigit() for x in parts)):
            out.append(t)
            seen.add(f)
    return out


def distinctive(question, tools):
    """The terms a question is about, that an answer must deal with: acronyms and names
    typed with a capital (VXLAN, Multihoming, All-Active; not the sentence's first word
    when it merely starts with one), and words in quotes."""
    first = re.match(r"\W*([\w'-]+)", question)
    first = first.group(1) if first else ""
    quoted = {fold(m.group(1) or m.group(2)).strip() for m in QUOTED_TERM.finditer(question)}
    return [t for t in named_terms(question, tools)[:6]
            if fold(t) in quoted or (re.search(r"[A-Z]", t)
                                     and not (t == first and re.fullmatch(r"[A-ZÀ-Ý][a-zà-ÿ]+", t)))]


def scan_like(analysis, question):
    """Text that looks like scan output (a banner, a list of ports, many lines): stays here."""
    return bool(REAL_BANNER.search(question)) or len(analysis.ports) > 2 or question.count("\n") > 3


def assert_clean(url, allowed_hosts, local_hosts=(), cleared=""):
    """Refuse a URL that goes elsewhere than the allowed hosts (HTTPS) or this
    Mac's own SearXNG (local_hosts, loopback only), or carries anything blocked.
    `cleared`: a search already checked word by word, against the conversation
    (vint/online/outgoing.py): "HTTP/2", "Node.js" and "password reset" are no secret."""
    parts = urlsplit(url)
    local = parts.hostname in local_hosts and parts.hostname in LOOPBACK and parts.scheme in ("http", "https")
    if not local and (parts.scheme != "https" or parts.hostname not in allowed_hosts):
        raise PrivacyError(f"host not allowed: {parts.hostname}")
    # Vint's own date bounds (2026-08-25T00:00:00.000) are not addresses
    stamp = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"
    query = re.sub(stamp, " ", unquote(parts.query))
    if cleared:
        query = query.replace(cleared, " ", 1)
    carried = unquote(parts.path) + "?" + query
    for what, rx in BLOCKED:
        if rx.search(query if what == "path" else carried):
            raise PrivacyError(f"{what} in an outgoing request")
    if redact.has_secret(carried):  # a password, a key or a token never leaves this machine
        raise PrivacyError("a secret in an outgoing request")
    for d in DOMAIN.findall(carried):
        if d.lower() not in allowed_hosts and not re.fullmatch(r"rfc\d+\.json|[\w-]+\.json|feed", d, re.I) \
                and not re.search(r"\.(?:html?|shtml|php|aspx?|txt|pdf|xml)$", d, re.I) \
                and not re.fullmatch(r"\d+(\.\d+)+", d):
            raise PrivacyError("a domain name in an outgoing request")
    return True
