"""Vint's tools: exact data the model looks up instead of guessing.

A call is written like a function call, e.g. port(6379), port_udp(53),
service("redis"), banner("SSH-2.0-OpenSSH_9.6", 22), subnet("10.0.0.0/22"),
rfc(9293), search_rfc("congestion control"). Arguments must be literals;
nothing is ever evaluated.

Results are written in the language of the conversation (`Tools.lang`,
"en" or "fr"), so the model never has to translate what it reads.
"""
import ast
import gzip
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANSI = re.compile(r"\x1b\[[0-9;]*m")
LANGS = ("en", "fr")

EXPO = {
    "en": {"public": "public (meant for the Internet)", "restricted": "restricted (limit it to known addresses)",
           "private": "private (never from the Internet)"},
    "fr": {"public": "public (fait pour Internet)", "restricted": "restreint (à limiter à des adresses connues)",
           "private": "privé (jamais depuis Internet)"},
}
RISK = {
    "en": {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"},
    "fr": {"info": "info", "low": "faible", "medium": "moyen", "high": "élevé", "critical": "critique"},
}
STATUS = {
    "en": {"INTERNET STANDARD": "Internet Standard", "PROPOSED STANDARD": "Proposed Standard",
           "DRAFT STANDARD": "Draft Standard", "BEST CURRENT PRACTICE": "Best Current Practice (BCP)",
           "INFORMATIONAL": "Informational", "EXPERIMENTAL": "Experimental", "HISTORIC": "Historic",
           "UNKNOWN": "unknown", "NOT ISSUED": "not issued"},
    "fr": {"INTERNET STANDARD": "standard Internet", "PROPOSED STANDARD": "standard proposé",
           "DRAFT STANDARD": "projet de standard", "BEST CURRENT PRACTICE": "bonne pratique (BCP)",
           "INFORMATIONAL": "informatif", "EXPERIMENTAL": "expérimental", "HISTORIC": "historique",
           "UNKNOWN": "inconnu", "NOT ISSUED": "non publiée"},
}
# (english, french) for every sentence a tool can return
MSG = {
    "exposure": ("exposure: {x}", "exposition : {x}"),
    "risk_if": (", risk if exposed: {x}", ", risque si exposé : {x}"),
    "cleartext": ("cleartext protocol", "protocole en clair"),
    "why": ("why: {x}", "pourquoi : {x}"),
    "todo": ("what to do: {x}", "que faire : {x}"),
    "bad_port": ("error: {n} is not a port number (0 to 65535)", "erreur : {n} n'est pas un numéro de port (0 à 65535)"),
    "iana": ("IANA registry {n}/{proto}: {names}", "registre IANA {n}/{proto} : {names}"),
    "range_sys": ("system (0-1023)", "système (0-1023)"),
    "range_reg": ("registered (1024-49151)", "enregistré (1024-49151)"),
    "range_dyn": ("dynamic/ephemeral (49152-65535)", "dynamique/éphémère (49152-65535)"),
    "no_port": ("no known service on {n}/{proto}; range {rng}", "aucun service connu sur {n}/{proto} ; plage {rng}"),
    "no_service": ("\"{name}\" is not in tcpcat's dictionary", "« {name} » n'est pas dans le dictionnaire de tcpcat"),
    "no_tcpcat": ("tool unavailable: install tcpcat to identify banners",
                  "outil indisponible : installez tcpcat pour identifier les bannières"),
    "tcpcat_silent": ("tool unavailable: tcpcat did not answer", "outil indisponible : tcpcat n'a pas répondu"),
    "unknown_banner": ("banner not recognized", "bannière non reconnue"),
    "ident": ("{name}{id}, confidence {conf}% (source: {src})", "{name}{id}, confiance {conf} % (source : {src})"),
    "alts": ("; other possibilities: {x}", " ; autres possibilités : {x}"),
    "error": ("error: {x}", "erreur : {x}"),
    "network": ("network {x}", "réseau {x}"),
    "mask": ("netmask {m}, wildcard mask {w}", "masque {m}, masque inverse {w}"),
    "hosts": ("usable hosts {n}: {a} to {b}", "hôtes utilisables {n} : de {a} à {b}"),
    "p31": ("/31: 2 addresses, both usable on a point-to-point link (RFC 3021)",
            "/31 : 2 adresses, toutes deux utilisables en point à point (RFC 3021)"),
    "p32": ("/32: a single address (one host)", "/32 : une seule adresse (un hôte)"),
    "v6count": ("{n} addresses (2^{b})", "{n} adresses (2^{b})"),
    "v6range": ("first {a}, last {b}", "première {a}, dernière {b}"),
    "type": ("type: {x}", "type : {x}"),
    "not_net": ("note: {g} is not the network address; the network is {n}",
                "note : {g} n'est pas l'adresse du réseau ; le réseau est {n}"),
    "not_global": ("outside the global unicast space 2000::/3", "hors de l'espace unicast global 2000::/3"),
    "public": ("public (routable on the Internet)", "public (routable sur Internet)"),
    "no_rfc": ("RFC {n} not found in the index", "RFC {n} introuvable dans l'index"),
    "rfc_head": ("RFC {n} ({y}): {t}", "RFC {n} ({y}) : {t}"),
    "status": ("status: {x}", "statut : {x}"),
    "obsoleted_by": ("obsoleted by: RFC {x}", "remplacée par : RFC {x}"),
    "obsoletes": ("obsoletes: RFC {x}", "remplace : RFC {x}"),
    "abstract": ("abstract: {x}", "résumé (en anglais) : {x}"),
    "empty_query": ("empty query", "requête vide"),
    "no_match": ("no RFC matches", "aucune RFC ne correspond"),
    "obsolete_tag": (" [obsoleted]", " [remplacée]"),
    "unknown_call": ("error: unknown tool call", "erreur : appel d'outil inconnu"),
}
# address ranges, most specific first: (cidr, english, french)
SPECIAL = [
    ("0.0.0.0/8", "\"this network\" (RFC 791), not routable", "« ce réseau » (RFC 791), non routable"),
    ("10.0.0.0/8", "private (RFC 1918)", "privé (RFC 1918)"),
    ("172.16.0.0/12", "private (RFC 1918)", "privé (RFC 1918)"),
    ("192.168.0.0/16", "private (RFC 1918)", "privé (RFC 1918)"),
    ("100.64.0.0/10", "carrier-grade NAT shared space (RFC 6598)", "espace partagé du CGNAT des opérateurs (RFC 6598)"),
    ("127.0.0.0/8", "loopback (RFC 1122)", "boucle locale (RFC 1122)"),
    ("169.254.0.0/16", "link-local, autoconfiguration (RFC 3927)", "lien local, autoconfiguration (RFC 3927)"),
    ("192.0.0.0/24", "reserved for IETF protocols (RFC 6890)", "réservé aux protocoles IETF (RFC 6890)"),
    ("192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737), never routed", "documentation TEST-NET-1 (RFC 5737), jamais routé"),
    ("198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737), never routed", "documentation TEST-NET-2 (RFC 5737), jamais routé"),
    ("203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737), never routed", "documentation TEST-NET-3 (RFC 5737), jamais routé"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)", "tests de performance (RFC 2544)"),
    ("224.0.0.0/4", "multicast (RFC 5771)", "multicast (RFC 5771)"),
    ("240.0.0.0/4", "reserved (RFC 1112)", "réservé (RFC 1112)"),
    ("::1/128", "IPv6 loopback", "boucle locale IPv6"),
    ("::/128", "unspecified address", "adresse non spécifiée"),
    ("::ffff:0:0/96", "IPv4-mapped IPv6 address (RFC 4291)", "adresse IPv4 mappée en IPv6 (RFC 4291)"),
    ("64:ff9b::/96", "NAT64 translation (RFC 6052)", "traduction NAT64 (RFC 6052)"),
    ("2001:db8::/32", "IPv6 documentation (RFC 3849), never routed", "documentation IPv6 (RFC 3849), jamais routé"),
    ("2002::/16", "6to4 (RFC 3056)", "6to4 (RFC 3056)"),
    ("fc00::/7", "unique local addresses ULA, private (RFC 4193)", "adresses locales uniques ULA, privées (RFC 4193)"),
    ("fe80::/10", "IPv6 link-local (RFC 4291)", "lien local IPv6 (RFC 4291)"),
    ("ff00::/8", "IPv6 multicast (RFC 4291)", "multicast IPv6 (RFC 4291)"),
]


def _norm(s):
    return re.sub(r"[^a-z0-9]+", "", s.lower())


class Tools:
    NAMES = ("port", "port_udp", "service", "banner", "subnet", "rfc", "search_rfc")

    def __init__(self, lang="en"):
        self.lang = lang
        self.dict = json.load(open(os.path.join(DATA, "dictionary.json"), encoding="utf-8"))
        self.by_key = {}
        for e in self.dict:
            for k in [e["ID"], e["Name"], e["NameFR"]] + (e["Aliases"] or []) + (e["Products"] or []):
                if k:
                    self.by_key.setdefault(_norm(k), []).append(e)
        self.etc = self._etc_services()
        self.rfcs = self._rfc_index()
        self._ident = None

    def m(self, key, **kw):
        return MSG[key][self.lang == "fr"].format(**kw)

    def name(self, e):
        return (e["NameFR"] or e["Name"]) if self.lang == "fr" else e["Name"]

    def text(self, t):
        return t["FR"] if self.lang == "fr" else t["EN"]

    # ------------------------------------------------------------ loading
    def _etc_services(self):
        out = {}
        try:
            for line in open("/etc/services", encoding="utf-8", errors="ignore"):
                line = line.split("#")[0].split()
                if len(line) >= 2 and "/" in line[1]:
                    num, proto = line[1].split("/")
                    out.setdefault((int(num), proto), [])
                    if line[0] not in out[(int(num), proto)]:
                        out[(int(num), proto)].append(line[0])
        except OSError:
            pass
        return out

    def _rfc_index(self):
        """The official RFC index, shipped compressed (built by training/build_rfc_index.py)."""
        with gzip.open(os.path.join(DATA, "rfc_index.json.gz"), "rt", encoding="utf-8") as f:
            return {int(k): v for k, v in json.load(f).items()}

    # ------------------------------------------------------------ tools
    def _describe(self, e):
        ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
        parts = [f"{self.name(e)} [{e['ID']}]" + (f" ports {ports}" if ports else ""),
                 self.text(e["What"]),
                 self.m("exposure", x=EXPO[self.lang][e["Exposure"]])
                 + (self.m("risk_if", x=RISK[self.lang][e["Risk"]]) if e["Exposure"] != "public" else "")]
        if e["Insecure"]:
            parts.append(self.m("cleartext"))
        if self.text(e["Why"]):
            parts.append(self.m("why", x=self.text(e["Why"])))
        if self.text(e["Hint"]):
            parts.append(self.m("todo", x=self.text(e["Hint"])))
        return " | ".join(parts)

    def port(self, n, proto="tcp"):
        n = int(n)
        if not 0 <= n <= 65535:
            return self.m("bad_port", n=n)
        key = "UDP" if proto == "udp" else "Ports"
        hits = [e for e in self.dict if n in (e[key] or [])]
        lines = [self._describe(e) for e in hits[:3]]
        iana = self.etc.get((n, proto))
        if iana:
            lines.append(self.m("iana", n=n, proto=proto, names=", ".join(iana[:4])))
        if not lines:
            rng = self.m("range_sys" if n < 1024 else "range_reg" if n < 49152 else "range_dyn")
            lines.append(self.m("no_port", n=n, proto=proto, rng=rng))
        return "\n".join(lines)

    def port_udp(self, n):
        return self.port(n, "udp")

    def lookup(self, name):
        """The dictionary entry for a service name, alias or product, or None."""
        hits = self.by_key.get(_norm(str(name)))
        if not hits:
            cand = [k for k in self.by_key if _norm(str(name)) and _norm(str(name)) in k]
            hits = self.by_key[cand[0]] if cand else None
        return hits[0] if hits else None

    def service(self, name):
        e = self.lookup(name)
        return self._describe(e) if e else self.m("no_service", name=name)

    def identify(self, text, port=0):
        """tcpcat's identification of a banner: a dict (id, name, confidence,
        source, alternatives), None if unknown, or a string when unavailable."""
        helper = os.environ.get("VINT_IDENTIFY") or os.path.join(ROOT, "bin", "identify")
        if os.path.exists(helper):
            return self._identify_helper(helper, str(text), int(port))
        tcpcat = shutil.which("tcpcat")
        if tcpcat:
            return self._identify_tcpcat(tcpcat, str(text), int(port))
        return self.m("no_tcpcat")

    def _identify_helper(self, exe, text, port):
        """Development helper (training/tcpcat/identify): JSON in, JSON out."""
        if self._ident is None:
            self._ident = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self._ident.stdin.write(json.dumps({"banner": text, "port": port, "lang": self.lang}) + "\n")
        self._ident.stdin.flush()
        r = json.loads(self._ident.stdout.readline())
        if not r.get("id"):
            return None
        return {"id": r["id"], "name": r["name"], "confidence": round(100 * r["confidence"]),
                "source": r["source"], "alternatives": r.get("alternatives") or []}

    def _identify_tcpcat(self, exe, text, port):
        """The installed tcpcat: `tcpcat ai identify`, read back into the helper's format."""
        try:
            res = subprocess.run([exe, "ai", "identify", text, "--port", str(port), "--lang", self.lang],
                                 capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return self.m("tcpcat_silent")
        guesses = re.findall(r"^\s+(\d+)\s*%\s+(.+)$", ANSI.sub("", res.stdout), re.M)
        if not guesses:
            return None
        conf, name = int(guesses[0][0]), guesses[0][1].strip()
        e = self.by_key.get(_norm(name))
        return {"id": e[0]["ID"] if e else "", "name": name, "confidence": conf, "source": "tcpcat",
                "alternatives": [g[1].strip() for g in guesses[1:3] if g[1].strip() != name]}

    def banner(self, text, port=0):
        """Identify a banner with tcpcat's own analyzer."""
        r = self.identify(text, port)
        if r is None:
            return self.m("unknown_banner")
        if isinstance(r, str):
            return r
        out = self.m("ident", name=r["name"], id=f" [{r['id']}]" if r["id"] else "",
                     conf=r["confidence"], src=r["source"])
        if r["alternatives"]:
            out += self.m("alts", x=", ".join(r["alternatives"]))
        return out

    def subnet(self, cidr):
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError as e:
            return self.m("error", x=e)
        given = str(cidr).split("/")[0]
        lines = [self.m("network", x=net.with_prefixlen)]
        if net.version == 4:
            lines.append(self.m("mask", m=net.netmask, w=net.hostmask))
            lines.append(f"broadcast {net.broadcast_address}")
            if net.prefixlen <= 30:
                lines.append(self.m("hosts", n=net.num_addresses - 2, a=net.network_address + 1,
                                    b=net.broadcast_address - 1))
            elif net.prefixlen == 31:
                lines.append(self.m("p31"))
            else:
                lines.append(self.m("p32"))
        else:
            lines.append(self.m("v6count", n=net.num_addresses, b=128 - net.prefixlen))
            lines.append(self.m("v6range", a=net.network_address, b=net.broadcast_address))
        lines.append(self.m("type", x=self.kind(net)))
        if "/" in str(cidr) and given != str(net.network_address):
            lines.append(self.m("not_net", g=given, n=net.network_address))
        return "\n".join(lines)

    def kind(self, net):
        """What an address range is: private, documentation, public…"""
        for cidr, en, fr in SPECIAL:
            sp = ipaddress.ip_network(cidr)
            if sp.version == net.version and net.subnet_of(sp):
                return fr if self.lang == "fr" else en
        if net.version == 6 and not net.subnet_of(ipaddress.ip_network("2000::/3")):
            return self.m("not_global")
        return self.m("public")

    def rfc(self, n):
        n = int(n)
        e = self.rfcs.get(n)
        if not e:
            return self.m("no_rfc", n=n)
        out = [self.m("rfc_head", n=n, y=e["year"], t=e["title"]),
               self.m("status", x=STATUS[self.lang].get(e["status"], e["status"].lower()))]
        if e["obsoleted_by"]:
            out.append(self.m("obsoleted_by", x=", RFC ".join(e["obsoleted_by"])))
        if e["obsoletes"]:
            out.append(self.m("obsoletes", x=", RFC ".join(e["obsoletes"][:6])))
        if e["abstract"]:
            out.append(self.m("abstract", x=e["abstract"][:600]))
        return "\n".join(out)

    def search(self, query, k=5):
        """RFC numbers whose title best matches the query, best first."""
        words = [w for w in re.findall(r"[a-z0-9]+", str(query).lower()) if len(w) > 1]
        if not words:
            return []
        n = len(self.rfcs)
        df = {w: sum(1 for e in self.rfcs.values() if w in e["title"].lower()) for w in words}
        scored = []
        for num, e in self.rfcs.items():
            t = e["title"].lower()
            hit = [w for w in words if re.search(r"\b" + w + r"\b", t)]
            s = sum(math.log(1 + n / (1 + df[w])) for w in hit)
            if s:
                if len(hit) == len(words):
                    s += 4  # every word of the query is in the title
                s -= 0.15 * max(0, len(re.findall(r"[a-z0-9]+", t)) - len(words))  # prefer focused titles
                if e["obsoleted_by"]:
                    s *= 0.6
                scored.append((s, num))
        scored.sort(key=lambda x: (-x[0], -x[1]))
        return [num for _, num in scored[:k]]

    def search_rfc(self, query):
        if not re.findall(r"[a-z0-9]{2,}", str(query).lower()):
            return self.m("empty_query")
        nums = self.search(query)
        if not nums:
            return self.m("no_match")
        return "\n".join(self.m("rfc_head", n=num, y=self.rfcs[num]["year"], t=self.rfcs[num]["title"])
                         + (self.m("obsolete_tag") if self.rfcs[num]["obsoleted_by"] else "")
                         for num in nums)

    # ------------------------------------------------------------ dispatch
    def call(self, text):
        try:
            node = ast.parse(text.strip(), mode="eval").body
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in self.NAMES and not node.keywords):
                return self.m("unknown_call")
            args = [ast.literal_eval(a) for a in node.args]
            return getattr(self, node.func.id)(*args)
        except Exception as e:  # a malformed call must never crash the chat
            return self.m("error", x=type(e).__name__)


if __name__ == "__main__":
    import sys
    lang = "fr" if "--fr" in sys.argv else "en"
    t = Tools(lang)
    for c in sys.argv[1:]:
        if c != "--fr":
            print(f"> {c}\n{t.call(c)}\n")
