"""Before a tool runs: does the call fit the request, and where does each argument come from?

The model writes the calls, and a small model has habits: asked "1 + 1" it
wrote hosts(128), a number nobody gave. So every argument must have an origin
that can be named:

    user      it is in the question (as typed, in words, or with a typo)
    context   it is in the last exchanges, and the question refers to them
    tool      a tool returned it earlier in this answer
    default   the usual value, declared in DEFAULTS with its reason
    computed  it follows from the above (the port of a service named in the
              question, the RFC that defines a protocol it is about)

and the tool must answer the kind of question asked (hosts() only counts
machines, banner() needs a banner). A call that fails is not run. An optional
argument with no origin is taken out and the call runs without it. The reason
is kept for the diagnostic; nothing here looks at the expected answer.
"""
import ast
import difflib
import re
from dataclasses import dataclass, field

from vint.family import fold
from vint.solve.num import words_to_digits

DEFAULTS = {("mss", 0): (1500, "Ethernet's MTU, when none is given"), ("mss", 1): ("none", "no tunnel is named"), ("mss", 2): ("ipv4", "IPv4 unless IPv6 is named"),
            ("port", 1): ("tcp", "TCP unless UDP is named"), ("banner", 1): (0, "no port is given")}
REFERS = r"\b(?:ce|cet|cette|ces|celui|celle|ca|cela|il|elle|le meme|la meme|l'autre|precedent|this|that|these|those|it|its|same|previous|other|et|and|aussi|also|alors|then|lui|en|y|plutot|instead|finalement)\b"
# what a question must be about for the tool to make sense, when that is not said by the argument itself
ABOUT = {
    "hosts": r"hote|host|machine|poste|appareil|device|equipement|ordinateur|computer|client|adress|address|\bip\b|\bips\b|prefix|masque|\bmask|sous-?reseau|subnet|reseau|network|\bpc\b|\bpcs\b|serveur|server|camera|telephone|phone|imprimante|printer|utilisateur|user|personne|people|employe|vm\b|vms\b|\bcidr|besoin de \d|need \d|capteur|sensor|iot|terminal|borne|\bvlan",
    "split": r"decoup|divis|split|sous-?reseau|subnet|reseaux|networks|segment|vlan|\bcut\b|partag|separ|service|chacun|each|/\d",
    "subnet": r"\d+\.\d+|:[0-9a-f]*:|/\s?\d{1,3}\b|masque|\bmask|prefix|\bcidr",
    "mss": r"\bmss\b|\bmtu\b|fragment|tunnel|wireguard|\bgre\b|vxlan|ipip|pppoe|ipsec|openvpn|\bvpn\b|paquet|packet|segment|clamp",
    "scan": r"scan|scanne|scanner|scanning|analyse|analyze|regarde|check|verifie|test|expos|ouvert|open|port|audit|inspect|look at|nmap|tcpcat|service|montre|\bshow|visible|\bvoit|\bsee",
}


@dataclass
class Verdict:
    call: str
    allowed: bool
    origins: list = field(default_factory=list)  # (argument, origin, basis)
    reason: str = ""
    run: str = ""  # what is really run: the call without an optional argument that has no origin

    def as_dict(self):
        return {"call": self.call, "allowed": self.allowed, "reason": self.reason, "run": self.run,
                "origins": [{"arg": str(a), "origin": o, "basis": b} for a, o, b in self.origins]}


def _flat(s):
    return re.sub(r"[^a-z0-9]", "", fold(str(s)))


def _numbers(text):
    t = words_to_digits(str(text))
    out = set(re.findall(r"\d+", t)) | set(re.findall(r"\d+", re.sub(r"(?<=\d)[ .,\u202f\u00a0](?=\d{3}\b)", "", t)))
    out |= {str(int(x)) for x in out if len(x) < 20}
    for a, k in re.findall(r"(\d+(?:[.,]\d+)?) ?k\b", t.lower()):  # "2k machines"
        out.add(str(int(float(a.replace(",", ".")) * 1000)))
    return out


REFUSED = {"fr": "Appel écarté : {why}.", "en": "Call turned down: {why}."}


def why(v, lang):
    """The reason, for a person."""
    fr = lang == "fr"
    name = v.call.split("(")[0]
    bad = [str(a) for a, o, _ in v.origins if o == "unknown"]
    if bad:
        t = f"{bad[0]} ne vient ni de la question, ni de l'échange, ni d'un résultat" if fr else f"{bad[0]} comes neither from the question, nor from the exchange, nor from a result"
    else:
        t = f"la question ne porte pas sur ce que fait {name}" if fr else f"the question is not about what {name} does"
    return REFUSED["fr" if fr else "en"].format(why=t)


class Gate:
    """The origins available for one question: what it says, the exchanges it refers to, what tools returned."""

    def __init__(self, question, history, tools):
        self.q, self.tools = str(question), tools
        self.fq = fold(words_to_digits(self.q))
        past = []
        for t in (history or [])[-4:]:
            if "user" in t:
                past.append(str(t["user"]))
            else:
                past += [str(s[k]) for s in t.get("assistant") or [] if isinstance(s, dict) for k in ("text", "result") if k in s]
        # a short question that gives a number or a name of its own does not speak of the last exchange
        refers = bool(re.search(REFERS, self.fq)) or len(self.fq.split()) <= 8 and not re.search(r"\d", self.fq)
        self.context = " \n ".join(past) if refers else ""
        self.results = ""
        self.terms = [w for w in re.findall(r"[a-z0-9][a-z0-9.+_-]*[a-z0-9+]|[a-z0-9]", self.fq)]

    def about(self, name):
        """The question deals with what this tool does (its words, typos allowed)."""
        p = ABOUT.get(name)
        if not p or re.search(p, self.fq) or self.context and re.search(p, fold(self.context)):
            return True
        words = [w for w in re.findall(r"[a-z]{5,}", re.sub(r"\\\w", " ", p))]
        return any(len(t) >= 5 and difflib.get_close_matches(t, words, 1, 0.8) for t in self.terms)

    def saw(self, result):
        self.results += " \n " + str(result)

    # ------------------------------------------------------------ origins
    def number(self, n):
        n = str(n)
        if n in _numbers(self.q):
            return "user", "question"
        if self.context and n in _numbers(self.context):
            return "context", "previous exchange"
        if n in _numbers(self.results):
            return "tool", "earlier result"
        return None

    def words(self, text, ratio=0.82):
        """A name or a text: in the question (typos allowed), the exchange it refers to, or a result."""
        k = _flat(text)
        if not k:
            return None
        if k in _flat(self.q):
            return "user", "question"
        for w in self.terms:
            x = _flat(w)
            if len(x) >= 3 and (k.startswith(x) or x.startswith(k) and len(k) >= 3) or len(x) >= 4 and difflib.SequenceMatcher(None, x, k).ratio() >= ratio:
                return "user", f"question: {w}"
        n = len(re.findall(r"\w+", str(text)))
        for size in range(max(1, n - 1), n + 2):  # several words, with a typo
            for i in range(len(self.terms) - size + 1):
                x = _flat("".join(self.terms[i:i + size]))
                if len(x) >= 5 and difflib.SequenceMatcher(None, x, k).ratio() >= ratio:
                    return "user", f"question: {' '.join(self.terms[i:i + size])}"
        if self.context and k in _flat(self.context):
            return "context", "previous exchange"
        if self.results and k in _flat(self.results):
            return "tool", "earlier result"
        return None

    def acronym(self, text):
        """An acronym of the question is spelled out in this text (HSTS → HTTP Strict Transport Security)."""
        initials = "".join(re.findall(r"[A-Z]|(?<![A-Za-z])[a-z]", str(text))).lower() + "".join(re.findall(r"\d", str(text)))
        for w in re.findall(r"\b[A-Za-z][A-Za-z0-9]{1,7}\b", self.q):
            a = re.sub(r"v?\d+$", "", w).lower()
            if len(a) < 2 or not (w.isupper() or re.search(r"[A-Z].*[A-Z]|\d", w) or len(self.terms) <= 6):
                continue
            # letters in order: of the words' initials, or of the whole name for a longer acronym (SLAAC, SACK)
            it = iter(initials if len(a) < 4 else _flat(text)[max(0, _flat(text).find(a[0])):])
            if all(c in it for c in a):
                return "computed", f"spelled out: {w}"
        return None

    def entry(self, e):
        """A service of the dictionary is meant by the question: by its name, an alias, a product or a port."""
        if not e:
            return None
        for name in [e["ID"], e["Name"], e.get("NameFR")] + (e.get("Aliases") or []) + (e.get("Products") or []):
            if name and len(_flat(name)) >= 2:
                k = _flat(name)
                hit = re.search(rf"(?<![a-z0-9]){re.escape(fold(name))}(?![a-z0-9])", self.fq) or (len(k) >= 4 and self.words(name))
                if hit:
                    return "computed", f"dictionary: {name}"
        for p in (e.get("Ports") or []) + (e.get("UDP") or []):
            if re.search(rf"(?<!\d){p}(?!\d)", self.fq):
                return "computed", f"dictionary: port {p}"
        if self.context and any(_flat(x) and re.search(rf"(?<![a-z0-9]){re.escape(fold(x))}(?![a-z0-9])", fold(self.context)) for x in [e["Name"]] + (e.get("Aliases") or [])):
            return "context", "previous exchange"
        return None

    # ------------------------------------------------------------ one call
    def check(self, call):
        try:
            node = ast.parse(str(call).strip(), mode="eval").body
            name, args = node.func.id, [ast.literal_eval(a) for a in node.args]
        except Exception:
            return Verdict(call, True, run=call)  # malformed: the tool says so itself, nothing runs
        f = getattr(self, "_" + name, None)
        if f is None:
            return Verdict(call, True, run=call)
        v = Verdict(str(call).strip(), True, run=str(call).strip())
        if not self.about(name):
            v.allowed, v.reason = False, f"{name}: the question is not about that"
            return v
        try:
            f(v, name, args)
        except Exception:
            return Verdict(call, True, run=call)
        return v

    def suggest(self):
        """When the model's call was turned down: the call the question itself asks for, every argument
        read in it (a port, an address, a service of the dictionary), or None."""
        from vint import family
        a = family.analyse(self.q, tools=self.tools)
        ports = [p for p in a.ports if self._port_like(p)]
        calls = [f"port({p})" for p in ports] or [f"subnet({x!r})" for x in a.addresses if re.search(r"/\d", self.q)] or [f"rfc({n})" for n in a.rfcs]
        if not calls:
            names = [w for w in re.findall(r"[A-Za-z][\w.+-]*[\w+]", self.q) if len(w) >= 3 and (w[0].isupper() or not w.isalpha() or w.isupper())]
            calls = [f"service({w!r})" for w in names if (e := self.tools.by_key.get(re.sub(r"[^a-z0-9]", "", fold(w)))) and self.entry(e[0])]
        calls = [c for c in calls if self.check(c).allowed]
        return calls[0] if len(calls) == 1 else None

    def _need(self, v, arg, origin):
        if origin is None:
            v.allowed = False
            v.reason = v.reason or f"{arg}: no origin"
            v.origins.append((arg, "unknown", ""))
        else:
            v.origins.append((arg, *origin))
        return origin is not None

    def _option(self, v, name, args, i, origin):
        """An optional argument: its origin, or its declared default, or taken out of the call."""
        if i >= len(args):
            return
        d = DEFAULTS.get((name, i))
        if origin:
            v.origins.append((args[i], *origin))
        elif d and str(args[i]).lower() == str(d[0]).lower():
            v.origins.append((args[i], "default", d[1]))
        else:
            v.origins.append((args[i], "unknown", "taken out"))
            v.run = f"{name}({', '.join(repr(a) for a in args[:i])})"
            del args[i:]

    def _port(self, v, name, args):
        n = args[0]
        o = self.number(n)
        if o and o[0] == "context" and not self._port_like(n, self.context):
            o = None  # the 1 of an earlier "1 + 1"
        if o is None:
            entries = [e for e in self.tools.dict if int(n) in (e["Ports"] or []) + (e["UDP"] or [])]
            o = next((x for x in (self.entry(e) for e in entries) if x), None)
        if o and o[0] == "user" and not self._port_like(n):
            v.allowed, v.reason = False, f"{n}: a number of the question, not a port"
            v.origins.append((n, "unknown", "not a port"))
            return
        self._need(v, n, o)
        self._option(v, name, args, 1, ("user", "question") if len(args) > 1 and re.search(rf"\b{fold(str(args[1]))}\b", self.fq) else None)

    _port_udp = _port

    def _port_like(self, n, text=None):
        """The number can be read as a port: the question speaks of ports or services, or it is not a calculation or an address."""
        from vint.solve.num import quantities
        q = self.q if text is None else text
        f = self.fq if text is None else fold(text)
        if any(str(n) in q[x.start:x.end] for x in quantities(q, self.tools.lang)) and not re.search(r"\bports?\b", f):
            return False  # 80 km, 25 %, 443 €
        if re.search(r"\bports?\b|\btcp\b|\budp\b|\bservice|\becoute|\blisten|\bouvert|\bopen\b|\bexpos|:\d", f):
            return True
        return not re.search(rf"[-+*/x×÷=]\s*{n}\b|\b{n}\s*[-+*/x×÷=%]|\d\.{n}\b|\b{n}\.\d", f)

    def _service(self, v, name, args):
        self._need(v, args[0], self.words(args[0]) or self.entry(self.tools.lookup(args[0])))

    def _banner(self, v, name, args):
        text = str(args[0])
        if len(re.findall(r"[A-Za-z]", text)) < 2:
            v.allowed, v.reason = False, "banner: there is no banner in this text"
            return
        o = self.words(text)
        if o is None:  # the model often copies a banner with a small change
            m = difflib.SequenceMatcher(None, _flat(text), _flat(self.q), autojunk=False).find_longest_match()
            o = ("user", "part of the question") if m.size >= max(5, 0.6 * len(_flat(text))) else None
        self._need(v, text, o)
        self._option(v, name, args, 1, self.number(args[1]) if len(args) > 1 else None)

    def _address(self, cidr):
        text = str(cidr)
        ip, _, p = text.partition("/")
        src = [("user", self.q, "question"), ("context", self.context, "previous exchange"), ("tool", self.results, "earlier result")]
        single = p in ("32", "128") and not re.search(rf"{re.escape(ip)}\s?/", self.q)
        given_p = p == "" or single or any(re.search(rf"/\s?{p}(?!\d)", s) for _, s, _ in src) or self._mask_given(p)
        for kind, s, basis in src:
            if s and re.search(rf"(?<![\d.]){re.escape(ip)}(?!\d|\.\d)", s, re.I):
                return (kind, basis) if given_p else None
        if re.search(r"\d+\.\d+\.\d+\.\d+", self.q):
            return None  # another address is asked about
        return ("default", "only the prefix is given: any address shows it") if p and re.search(rf"/\s?{p}(?!\d)", self.q) else None

    def _mask_given(self, p):
        import ipaddress
        for m in re.findall(r"\b(?:255|254|252|248|240|224|192|128)(?:\.\d{1,3}){3}\b", self.q + " " + self.context):
            try:
                if str(ipaddress.ip_network(f"0.0.0.0/{m}").prefixlen) == p:
                    return True
            except ValueError:
                pass
        return bool(re.search(rf"\b(?:prefixe?|slash|masque|mask|cidr)\D{{0,12}}{p}\b", self.fq)) if p else False

    def _subnet(self, v, name, args):
        self._need(v, args[0], self._address(args[0]))

    def _hosts(self, v, name, args):
        self._need(v, args[0], self.number(args[0]))

    def _split(self, v, name, args):
        self._need(v, args[0], self._address(args[0]))
        for a in args[1:3]:
            self._need(v, a, self.number(a))

    def _mss(self, v, name, args):
        o = self.number(args[0])
        if o is None and args[0] == DEFAULTS[("mss", 0)][0]:
            o = ("default", DEFAULTS[("mss", 0)][1])
        self._need(v, args[0], o)
        if len(args) > 2:
            self._option(v, name, args, 2, ("user", "question") if re.search(r"ipv?6", self.fq) and "6" in str(args[2]) else None)
        if len(args) > 1:
            self._option(v, name, args, 1, self.words(args[1]))

    def _rfc(self, v, name, args):
        n = int(args[0])
        o = self.number(n)
        if o is None:
            o = self._defines(n)
        self._need(v, n, o)

    def _defines(self, n):
        """The RFC index says this RFC is about something the question names."""
        e = self.tools.rfcs.get(n)
        if not e:
            return None
        title = set(re.findall(r"[a-z0-9]+", fold(e["title"])))
        from vint.cli import STOP
        common = {"protocol", "network", "internet", "version", "service", "control", "message", "system", "standard", "using", "over", "security", "reseau", "protocole", "port", "address", "data", "transfer", "difference"}
        for w in self.terms:
            if len(w) >= 2 and w not in STOP and w not in common and not w.isdigit() and w in title:
                return "computed", f"RFC index: {w}"
        try:
            from vint import rfcfind
            if n in rfcfind.find(self.q, self.tools.rfcs, k=4):
                return "computed", "RFC index"
        except Exception:
            pass
        return None

    def _search_rfc(self, v, name, args):
        from vint.cli import keywords
        both = keywords(str(args[0])) & keywords(self.q + " " + self.context)
        o = ("user", "question") if both else self.words(args[0]) or self.acronym(args[0])
        if o is None:  # what it finds deals with a term of the question
            for n in self.tools.search(args[0], 2):
                e = self.tools.rfcs.get(n) or {}
                text = _flat((e.get("title") or "") + (e.get("abstract") or ""))
                hit = next((w for w in keywords(self.q) if len(_flat(w)) >= 4 and _flat(w) in text), None)
                if hit:
                    o = ("computed", f"RFC index: {hit}")
                    break
        self._need(v, args[0], o)

    def _scan(self, v, name, args):
        self._need(v, args[0], self.words(args[0]) if _flat(args[0]) in _flat(self.q) or _flat(args[0]) in _flat(self.context) else None)
        if len(args) > 1:
            ports = re.findall(r"\d+", str(args[1]))
            self._option(v, name, args, 1, ("user", "question") if ports and all(self.number(p) for p in ports) else None)
