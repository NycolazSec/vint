"""Vint without its language model.

No version of the model is released (REBUILD.md), and most of what Vint does never needed it: subnets, firewall rules,
scans, network maps, troubleshooting and verdicts are computed by exact engines, in milliseconds. This is what runs when
there are no weights: the engines first, as always; then what the dictionaries hold on the ports, services, RFCs and
addresses a question names, quoted as it is; and, for a question that needs a model to write, a plain "not without the
model" instead of a guess.
"""
import functools
import glob
import ipaddress
import json
import os
import re
from types import SimpleNamespace

BACKEND = "engines"  # Brain.engine.backend when nothing writes
SHOWN = 3  # cards in one answer

NEEDS_MODEL = {
    "en": "This question needs a language model to write the answer, and Vint's own is not released yet. I would rather say so than guess.",
    "fr": "Cette question demande un modèle de langue pour rédiger la réponse, et celui de Vint n'est pas encore publié. Je préfère le dire que deviner."}
INSTEAD = {
    "en": "**What I can do right now, computed and not guessed**:\n"
          "- `Split 10.0.0.0/24 into 4 networks`\n"
          "- `With ufw, allow SSH only from 192.0.2.10`\n"
          "- `Is it safe to open port 3306 to the internet?`\n"
          "- paste the result of a scan, then `What should I fix first?`\n"
          "- `My DNS does not work`",
    "fr": "**Ce que je sais faire tout de suite, par calcul et sans deviner** :\n"
          "- `Découpe 10.0.0.0/24 en 4 réseaux`\n"
          "- `Avec ufw, autorise SSH seulement depuis 192.0.2.10`\n"
          "- `Le port 3306 ouvert sur Internet, c'est risqué ?`\n"
          "- colle le résultat d'un scan, puis `Que corriger en premier ?`\n"
          "- `Mon DNS ne marche pas`"}
CLOSE = {"en": "**Close to yours, and I do have the answer**:", "fr": "**Proche de la tienne, et là j'ai la réponse** :"}
HELLO = {
    "en": "Hello! I am Vint, the network and security assistant of tcpcat. I run here without my language model, which is not released yet: I compute, I do not chat.",
    "fr": "Bonjour ! Je suis Vint, l'assistant réseau et sécurité de tcpcat. Je tourne ici sans mon modèle de langue, qui n'est pas encore publié : je calcule, je ne bavarde pas."}
EXPOSURE = {
    "private": ("must not be reachable from the internet", "ne doit pas être joignable depuis Internet"),
    "restricted": ("only for the machines that need it", "seulement pour les machines qui en ont besoin"),
    "public": ("made to be reachable by everyone", "fait pour être joignable par tous")}
ADDRESS = r"(?<![\w.:/])(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9a-f:]*::?[0-9a-f:]*:)[0-9a-f:]{3,39})(?:/\d{1,3})?(?![\w:/]|\.\d)"


def _files(kind):
    out = []
    for p in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "data", kind, "*.json"))):
        with open(p, encoding="utf-8") as f:
            out.append(json.load(f))
    return out


@functools.lru_cache(maxsize=1)
def error_cards():
    """The error messages Vint knows, one file each (vint/data/errors, CONTRIBUTING.md)."""
    return _files("errors")


@functools.lru_cache(maxsize=1)
def term_cards():
    """The notions it can define, one file each (vint/data/terms, CONTRIBUTING.md)."""
    return _files("terms")


def error_of(question, lang):
    """The card of the error message a question quotes, the longest match first; None when it quotes none we know."""
    from vint.family import fold
    remove_color = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", question)
    question = " ".join(remove_color.split())
    f, k = fold(question), lang.upper()
    found = [(len(s), c) for c in error_cards() for s in c["says"] if re.search(rf"(?<!\w){re.escape(s)}(?!\w)", f) and k in c["name"]]
    return max(found, key=lambda x: x[0])[1] if found else None


def errors_apart(question, lang):
    """The two messages of "what is the difference between connection refused and connection timed out?", or []."""
    from vint.family import fold
    f, k = fold(question), lang.upper()
    if not re.search(r"\bdifferences?\b|\bvs\.?(?= )|\bversus\b|\b(?:or|ou)\b", f):
        return []
    found = [(m.start(), c) for c in error_cards() if k in c["name"] for m in [re.search("|".join(rf"(?<!\w){re.escape(s)}(?!\w)" for s in c["says"]), f)] if m]
    return [c for _, c in sorted(found, key=lambda x: x[0])] if len(found) == 2 else []


def _error(c, fr):
    k = "FR" if fr else "EN"
    return "\n".join([f"**{c['name'][k]}**" + (" : " if fr else ": ") + c["means"][k], ("Ce que ce message écarte : " if fr else "What this message rules out: ") + c["rules_out"][k],
                      "À vérifier :" if fr else "To check:"] + [f"{n}. {x}" for n, x in enumerate(c["check"][k], 1)]), c["source"]


# asks what something is; what stands between that and the notion, then after it ("what is a VLAN in simple words?")
DEFINES = (r"(?:what(?: even| the (?:heck|hell)| on earth)?(?:'s| is| are|s)(?: exactly| even)?|what exactly is|tell me (?:about|what)|define|definition (?:of|de|du)|meaning of|explain\w*(?: to me| me)?|(?:the |une? |la )?differences? between|(?:la |une )?difference entre"
           r"|(?:c'est|c est|cest) quoi|qu'est[- ]ce qu\w*(?: c'est qu\w*)?|c'est quoi (?:la )?difference entre|expliqu\w*(?:[- ]moi)?|defini\w*|parle[- ]moi (?:de|du|des)|a quoi (?:ca )?ser(?:t|vent)|(?:je )?(?:ne )?comprends? (?:pas|rien a)|(?:don't|do not) (?:get|understand)|what does)")
LINK = r"[\s:]+(?:(?:a|an|the|is|un|une|le|la|les|l'|d'un|d'une|du|de|des|en fait|simply|exactement) ?)*"
SO_ENDS = (r"(?=\s*(?:$|[?.!,;:()/=]|(?:and|et|or|ou|vs\.?|versus|like|comme|in|en|for|pour|to|exactly|exactement|simply|simplement|concretement|please|stp|svp|means?|do(?:es)?|used|sert|servent|address\w*|adresses?|work\w*|quand|when|if|si|with|avec|on|sur|actually|really|vraiment|stand)\b))")
MEANS = r"\s+(?:means?(?=\s*(?:$|[?.!,]|(?:in|for|here|exactly|please)\b))|(?:ca )?(?:signifie|veut dire)|c'est quoi|(?:ca )?(?:sert a|fait) quoi|stands? for|kesako)"
# "how does NAT work?", "comment marche un VPN ?": the notion alone, with nothing of the person's own network behind it
HOW = (r"^(?:(?:so|ok|okay|and|but|hi|hello|alors|et|bonjour|salut),? )*(?:how (?:exactly )?do(?:es)?{link}(?<![\w-])({one})s? (?:actually |really |exactly |even )?works?|(?:explain )?how{link}({one})s? works?"
       r"|comment (?:ca )?(?:marche|marchent|fonctionne|fonctionnent){link}({one})s?|comment{link}({one})s? (?:ca )?(?:marche|marchent|fonctionne|fonctionnent)(?:-t-(?:il|elle)|-(?:ils|elles))?)"
       r"(?: (?:exactly|exactement|actually|please|stp|svp|in (?:simple|plain) (?:words|terms|english)|simplement|concretement|en gros))?\s*[?!.]*$")
ANOTHER = r"(?:reverse|inverse|mac|web|email|e-mail|mail|link-local|broadcast|multicast|arp|socks5?)"  # a word before that makes it another notion: a reverse proxy is not a proxy
AGAINST = r"(?:\s+(?:vs\.?|versus|ou|or)\s+|\s*/\s*)"


def terms_of(question, lang):
    """The cards of the notions a question asks to define: "c'est quoi un VLAN ?", "TCP vs UDP", "NAT ?". A notion that is
    only named is none ("my VPN drops every hour"), and one of two that is not known leaves both to the model."""
    from vint.family import fold
    f, k = fold(question).strip(), lang.upper()
    said = sorted(((s, c) for c in term_cards() for s in c["says"] if k in c["name"]), key=lambda x: -len(x[0]))
    if not said:
        return []
    one = "|".join(re.escape(s) for s, _ in said)
    card = lambda s: next(c for x, c in said if x == s)  # noqa: E731
    apart = re.search(r"\bdifferences?\b.{0,40}?\b(?:between|entre)\b(.+)", f)
    if m := apart or re.search(rf"^(\S.*?){AGAINST}(\S.*)$", f):
        sides = re.split(r"\s+(?:and|et|&)\s+", m.group(1), maxsplit=1) if apart else list(m.groups())
        found = [re.search(rf"(?<![\w-])(?:{one})(?![\w-])", x) for x in sides]
        short = [len(re.sub(rf"(?<![\w-])(?:{one})(?![\w-])|\b(?:a|an|the|un|une|le|la|les|l|address|adresse|what|is|c'est|quoi|exactly|exactement)\b|\W", "", x)) < 8 for x in sides]
        if len(sides) == 2 and all(found) and all(short) and found[0].group() != found[1].group():
            return list({c["id"]: c for c in (card(x.group()) for x in found)}.values())
        if apart:
            return []  # one side at least is not known: half an answer to "what is the difference"
    m = re.search(rf"\b{DEFINES}{LINK}(?<![\w-])({one})(?![\w-]){SO_ENDS}", f) or re.search(rf"\b{DEFINES}{LINK}(?!{ANOTHER}\b)[a-z-]+ ({one})(?![\w-]){SO_ENDS}", f) or re.search(rf"(?<![\w-])({one}){MEANS}", f) or re.fullmatch(rf"(?:(?:a|an|the|un|une|le|la|les|l')\s*)?({one})\s*[?!.]*", f)
    m = m or re.search(HOW.replace("{link}", LINK).replace("{one}", one), f)
    return [card(next(x for x in m.groups() if x))] if m else []


def _term(c, fr):
    k = "FR" if fr else "EN"
    colon = " : " if fr else ": "
    return "\n".join([f"**{c['name'][k]}**{colon}{c['what'][k]}", ("Exemple" if fr else "Example") + colon + c["example"][k],
                      ("À ne pas confondre avec" if fr else "Not to be confused with") + colon + c["confused"][k]]), c["source"]


# what a card holds: what the service is, its ports, its risk, what to do about it
DANGER = r"(?:danger\w*|risk\w*|risque\w*|safe\w*|secur\w*|protect\w*|proteg\w*|expos\w*|encrypt\w*|chiffr\w*|clear ?text|en clair|vulnerab\w*)"
HELD = (rf"\b(?:{DANGER}|default|usual\w*|standard|normal\w*|defaut|habituel\w*|purpose|used|sert|servent|utilise\w*|definition"
        r"|means?|meaning|signifie|explain\w*|expliqu\w*|private|privee?s?|public|publi(?:que|c)s?|reserved?|reservee?s?|type|kind|sorte|class\w*|classe|routable|loopback|local|say|says|dit|stand|banner|banniere|answers?|repond|port|ports|number|numero|protocol\w*|service\w*|server|serveur|address|adresse|ip)\b")
REASON = r"\b(?:why|how|pourquoi|comment)\b"


SERVES = (r"\bwhat(?:'s| is|s)\b[^?.!]{0,25}\b(?:for|used for)\b|\bwhat does\b[^?.!]{0,25}\b(?:do|mean)\b|\b(?:a quoi (?:ca |il |elle )?sert|(?:ca )?sert a quoi|(?:ca )?veut dire quoi|que veut dire)\b")
LOOSE = ("rules", "devices", "connected", "ports", "attempts", "reachable")  # what vint/host/look.py finds from a few common words, against "flush the DNS cache"


def about(question):
    """Whether a question is about the services and addresses it names, or only names them on its way to something else:
    "why can't my docker container reach the other one" is not answered by what the Docker API is. The words left once the
    names, the numbers and what a card holds are taken away are counted; one is let through, a few when it says "what is it for"."""
    from vint.cli import STOP
    from vint.family import fold
    from vint.host import ask, subject, unread
    f = re.sub(ADDRESS, " ", re.sub(r"[\"“«][^\"”»]{0,200}[\"”»]", " ", fold(question)))  # what is quoted (a banner) is given, not asked
    if re.search(REASON, f) and not re.search(rf"\b{DANGER}\b", f):
        return False
    if re.search(r"\b[a-z][\w.-]*\s?=\s?(?=\S)", fold(question)):
        return False  # "what does AllowedIPs = 10.8.0.0/24 do?": the setting is asked about, not the value it has
    room = 4 if re.search(SERVES, f) else 1
    f = re.sub(HELD, " ", subject.without_names(re.sub(r"\brfc[ -]?\d+\b", " ", f)))
    plain = lambda w: w in STOP or w in ask.FILLER or w in unread.PLAIN  # noqa: E731
    left = {w for w in re.findall(r"[a-z][a-z0-9'-]*", f) if not plain(w) and not all(plain(p) for p in re.split(r"['-]", w) if p)}
    return len(left) <= room


class Pieces:
    """Stands for the model's tokenizer where a conversation is only measured: a word, a digit or a sign is one piece.
    NumPy and the real vocabulary are for the model alone; without it, nothing has to load them."""

    def encode(self, text, **_):
        return SimpleNamespace(ids=re.findall(r"\d|[^\W\d]+|[^\w\s]", text))


class NoModel:
    """Takes the place of the model (vint.cli.Brain) for everything around it: it measures, and never writes."""

    def __init__(self):
        self.tok = Pieces()
        self.engine, self.c = SimpleNamespace(backend=BACKEND), SimpleNamespace(context=1024)
        self.temp, self.rng, self.deadline = 0.0, None, None
        self.forbid, self.refused, self.logps, self.numbers = [], [], [], []


def is_on(brain):
    return isinstance(brain, NoModel)


def _service(e, port, proto, fr, guessed=False):
    ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
    say = lambda t: (t or {}).get("FR" if fr else "EN") or ""  # noqa: E731
    from vint.host.verdict import RISK
    name = (e["NameFR"] if fr else "") or e["Name"]
    lines = [f"**{name}**" + (f" ({ports})" if ports else "") + (" : " if fr else ": ") + say(e["What"])]
    out = EXPOSURE[e["Exposure"]][fr]
    if e["Exposure"] != "public":
        out += f" (risque {RISK[e['Risk']][0]})" if fr else f" ({RISK[e['Risk']][1]} risk)"
    lines.append(("Exposition : " if fr else "Exposure: ") + out + ("" if not e["Insecure"] else " ; protocole en clair" if fr else "; cleartext protocol") + ".")
    if say(e["Why"]):
        lines.append(("Pourquoi : " if fr else "Why: ") + say(e["Why"]))
    if say(e["Hint"]):
        lines.append(("À faire : " if fr else "What to do: ") + say(e["Hint"]))
    if guessed:  # "What is on port 7000?": the number says what is usual there, not what runs
        lines.insert(0, f"Service habituel du port {port}/{proto}. Le numéro seul ne prouve pas que c'est lui qui répond : la bannière ou la version d'un scan le dit." if fr else
                     f"The usual service of port {port}/{proto}. The number alone does not prove that it is what answers there: a banner or a scan's version does.")
    return "\n".join(lines), e.get("Source") or ("dictionnaire de services de tcpcat" if fr else "tcpcat's service dictionary")


def cards(question, tools, fr, listed=""):
    """[(text, source)]: what the local dictionaries hold on what the question asks about, and on the services of a scan
    that came with it (`listed`)."""
    from vint.host import subject
    out = []
    if two := errors_apart(question, "fr" if fr else "en"):
        return [_error(c, fr) for c in two]
    if (c := error_of(question, "fr" if fr else "en")) is not None:
        return [_error(c, fr)]  # what failed, not what the service named beside it is
    if found := terms_of(question, "fr" if fr else "en"):
        return [_term(c, fr) for c in found]
    if not listed and not about(question):
        return []
    for n in dict.fromkeys(int(x) for x in re.findall(r"\brfc[ -]?(\d{1,5})\b", question, re.I)):
        out.append((tools.rfc(n), "index de l'éditeur des RFC" if fr else "the RFC Editor's index"))
    for a in dict.fromkeys(re.findall(ADDRESS, question, re.I)):
        try:
            ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        lines = tools.subnet(a).split("\n")
        if "/" not in a:  # one address: what kind it is, not the network of one machine it would make
            lines = [x for x in lines if x.startswith("type")] or lines
        out.append((f"**{a}**\n" + "\n".join(lines), "calcul" if fr else "computed"))
    rest = re.sub(ADDRESS, " ", re.sub(r"\brfc[ -]?\d+\b", " ", question, flags=re.I), flags=re.I)
    for n in {a.rsplit("/", 1)[1] for a in re.findall(ADDRESS, question, re.I) if "/" in a}:
        rest = re.sub(rf"\b{n}\b", " ", rest)  # "what does the 64 mean in 2001:db8::1/64": the prefix, not port 64
    for s in subject.services(rest):
        if s.entry is not None:
            out.append(_service(s.entry, s.port, s.proto, fr, s.guessed))
        elif s.said_port:
            out.append((f"**Port {s.port}**\n" + tools.port(s.port, s.proto or "tcp"), "registre de l'IANA" if fr else "IANA's registry"))
    return [x for x in dict.fromkeys(out)][:SHOWN]


def answer(question, tools, lang, chat=False, listed=""):
    """(text, status) of a question no exact engine computed."""
    fr = lang == "fr"
    if chat:
        return HELLO[lang] + "\n\n" + INSTEAD[lang], "chat"
    found = cards(question, tools, fr, listed)
    if not found:
        from vint import faq
        close = faq.near(question, lang)
        return NEEDS_MODEL[lang] + "\n\n" + ((CLOSE[lang] + "\n" + "\n".join(f"- `{x}`" for x in close)) if close else INSTEAD[lang]), "no_answer"
    sources = ", ".join(dict.fromkeys(s for _, s in found))
    return "\n\n".join(t for t, _ in found) + "\n\n" + (f"_Source : {sources}. Sans le modèle, je cite ce que je trouve : je n'explique pas plus._" if fr else
                                                       f"_Source: {sources}. Without the model, I quote what I find and explain no further._"), "sourced"
