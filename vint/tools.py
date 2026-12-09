"""Vint's tools: exact data the model looks up instead of guessing.

A call is written like a function call, e.g. port(6379), port_udp(53),
service("redis"), banniere("SSH-2.0-OpenSSH_9.6", 22), reseau("10.0.0.0/22"),
rfc(9293), cherche_rfc("congestion control"). Arguments must be literals;
nothing is ever evaluated.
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
EXPO = {"public": "public (fait pour Internet)", "restricted": "restreint (à limiter à des adresses connues)",
        "private": "privé (jamais depuis Internet)"}
RISK = {"info": "info", "low": "faible", "medium": "moyen", "high": "élevé", "critical": "critique"}
STATUS = {"INTERNET STANDARD": "standard Internet", "PROPOSED STANDARD": "standard proposé",
          "DRAFT STANDARD": "projet de standard", "BEST CURRENT PRACTICE": "bonne pratique (BCP)",
          "INFORMATIONAL": "informatif", "EXPERIMENTAL": "expérimental", "HISTORIC": "historique",
          "UNKNOWN": "inconnu", "NOT ISSUED": "non publiée"}


def _norm(s):
    return re.sub(r"[^a-z0-9]+", "", s.lower())


class Tools:
    NAMES = ("port", "port_udp", "service", "banniere", "reseau", "rfc", "cherche_rfc")

    def __init__(self):
        self.dict = json.load(open(os.path.join(DATA, "dictionary.json"), encoding="utf-8"))
        self.by_key = {}
        for e in self.dict:
            for k in [e["ID"], e["Name"], e["NameFR"]] + (e["Aliases"] or []) + (e["Products"] or []):
                if k:
                    self.by_key.setdefault(_norm(k), []).append(e)
        self.etc = self._etc_services()
        self.rfcs = self._rfc_index()
        self._ident = None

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
        name = e["NameFR"] or e["Name"]
        ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
        parts = [f"{name} [{e['ID']}]" + (f" ports {ports}" if ports else ""),
                 e["What"]["FR"],
                 f"exposition : {EXPO[e['Exposure']]}" + (f", risque si exposé : {RISK[e['Risk']]}"
                                                         if e["Exposure"] != "public" else "")]
        if e["Insecure"]:
            parts.append("protocole en clair")
        if e["Why"]["FR"]:
            parts.append("pourquoi : " + e["Why"]["FR"])
        if e["Hint"]["FR"]:
            parts.append("que faire : " + e["Hint"]["FR"])
        return " | ".join(parts)

    def port(self, n, proto="tcp"):
        n = int(n)
        if not 0 <= n <= 65535:
            return f"erreur : {n} n'est pas un numéro de port (0 à 65535)"
        key = "UDP" if proto == "udp" else "Ports"
        hits = [e for e in self.dict if n in (e[key] or [])]
        lines = [self._describe(e) for e in hits[:3]]
        iana = self.etc.get((n, proto))
        if iana:
            lines.append(f"registre IANA {n}/{proto} : {', '.join(iana[:4])}")
        if not lines:
            rng = "système (0-1023)" if n < 1024 else "enregistré (1024-49151)" if n < 49152 else "dynamique/éphémère (49152-65535)"
            lines.append(f"aucun service connu sur {n}/{proto} ; plage {rng}")
        return "\n".join(lines)

    def port_udp(self, n):
        return self.port(n, "udp")

    def service(self, name):
        hits = self.by_key.get(_norm(str(name)))
        if not hits:
            cand = [k for k in self.by_key if _norm(str(name)) and _norm(str(name)) in k]
            hits = self.by_key[cand[0]] if cand else None
        if not hits:
            return f"« {name} » n'est pas dans le dictionnaire de tcpcat"
        return self._describe(hits[0])

    def banniere(self, text, port=0):
        """Identify a banner with tcpcat's own analyzer."""
        helper = os.environ.get("VINT_IDENTIFY") or os.path.join(ROOT, "bin", "identify")
        if os.path.exists(helper):
            return self._banniere_helper(helper, str(text), int(port))
        tcpcat = shutil.which("tcpcat")
        if tcpcat:
            return self._banniere_tcpcat(tcpcat, str(text), int(port))
        return "outil indisponible : installez tcpcat pour identifier les bannières"

    def _banniere_helper(self, exe, text, port):
        """Development helper (training/tcpcat/identify): JSON in, JSON out."""
        if self._ident is None:
            self._ident = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self._ident.stdin.write(json.dumps({"banner": text, "port": port}) + "\n")
        self._ident.stdin.flush()
        r = json.loads(self._ident.stdout.readline())
        if not r.get("id"):
            return "bannière non reconnue"
        out = f"{r['name']} [{r['id']}], confiance {round(100 * r['confidence'])} % (source : {r['source']})"
        if r.get("alternatives"):
            out += f" ; autres possibilités : {', '.join(r['alternatives'])}"
        return out

    def _banniere_tcpcat(self, exe, text, port):
        """The installed tcpcat: `tcpcat ai identify`, read back into the helper's format."""
        try:
            res = subprocess.run([exe, "ai", "identify", text, "--port", str(port), "--lang", "fr"],
                                 capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return "outil indisponible : tcpcat n'a pas répondu"
        guesses = re.findall(r"^\s+(\d+)\s*%\s+(.+)$", ANSI.sub("", res.stdout), re.M)
        if not guesses:
            return "bannière non reconnue"
        conf, name = int(guesses[0][0]), guesses[0][1].strip()
        e = self.by_key.get(_norm(name))
        out = f"{name}" + (f" [{e[0]['ID']}]" if e else "") + f", confiance {conf} % (source : tcpcat)"
        alts = [g[1].strip() for g in guesses[1:3] if g[1].strip() != name]
        if alts:
            out += f" ; autres possibilités : {', '.join(alts)}"
        return out

    def reseau(self, cidr):
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError as e:
            return f"erreur : {e}"
        given = str(cidr).split("/")[0]
        lines = [f"réseau {net.with_prefixlen}"]
        if net.version == 4:
            lines.append(f"masque {net.netmask}, masque inverse {net.hostmask}")
            lines.append(f"broadcast {net.broadcast_address}")
            if net.prefixlen <= 30:
                lines.append(f"hôtes utilisables {net.num_addresses - 2} : de {net.network_address + 1} à {net.broadcast_address - 1}")
            elif net.prefixlen == 31:
                lines.append("/31 : 2 adresses, toutes deux utilisables en point à point (RFC 3021)")
            else:
                lines.append("/32 : une seule adresse (un hôte)")
        else:
            lines.append(f"{net.num_addresses} adresses (2^{128 - net.prefixlen})")
            lines.append(f"première {net.network_address}, dernière {net.broadcast_address}")
        lines.append(f"type : {self._kind(net)}")
        if "/" in str(cidr) and given != str(net.network_address):
            lines.append(f"note : {given} n'est pas l'adresse du réseau ; le réseau est {net.network_address}")
        return "\n".join(lines)

    SPECIAL = [  # most specific first
        ("0.0.0.0/8", "« ce réseau » (RFC 791), non routable"),
        ("10.0.0.0/8", "privé (RFC 1918)"), ("172.16.0.0/12", "privé (RFC 1918)"),
        ("192.168.0.0/16", "privé (RFC 1918)"),
        ("100.64.0.0/10", "espace partagé du CGNAT des opérateurs (RFC 6598)"),
        ("127.0.0.0/8", "boucle locale (RFC 1122)"),
        ("169.254.0.0/16", "lien local, autoconfiguration (RFC 3927)"),
        ("192.0.0.0/24", "réservé aux protocoles IETF (RFC 6890)"),
        ("192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737), jamais routé"),
        ("198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737), jamais routé"),
        ("203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737), jamais routé"),
        ("198.18.0.0/15", "tests de performance (RFC 2544)"),
        ("224.0.0.0/4", "multicast (RFC 5771)"),
        ("240.0.0.0/4", "réservé (RFC 1112)"),
        ("::1/128", "boucle locale IPv6"), ("::/128", "adresse non spécifiée"),
        ("::ffff:0:0/96", "adresse IPv4 mappée en IPv6 (RFC 4291)"),
        ("64:ff9b::/96", "traduction NAT64 (RFC 6052)"),
        ("2001:db8::/32", "documentation IPv6 (RFC 3849), jamais routé"),
        ("2002::/16", "6to4 (RFC 3056)"),
        ("fc00::/7", "adresses locales uniques ULA, privées (RFC 4193)"),
        ("fe80::/10", "lien local IPv6 (RFC 4291)"),
        ("ff00::/8", "multicast IPv6 (RFC 4291)"),
    ]

    def _kind(self, net):
        for cidr, label in self.SPECIAL:
            sp = ipaddress.ip_network(cidr)
            if sp.version == net.version and net.subnet_of(sp):
                return label
        if net.version == 6 and not net.subnet_of(ipaddress.ip_network("2000::/3")):
            return "hors de l'espace unicast global 2000::/3"
        return "public (routable sur Internet)"

    def rfc(self, n):
        n = int(n)
        e = self.rfcs.get(n)
        if not e:
            return f"RFC {n} introuvable dans l'index"
        out = [f"RFC {n} ({e['year']}) : {e['title']}", f"statut : {STATUS.get(e['status'], e['status'].lower())}"]
        if e["obsoleted_by"]:
            out.append("remplacée par : RFC " + ", RFC ".join(e["obsoleted_by"]))
        if e["obsoletes"]:
            out.append("remplace : RFC " + ", RFC ".join(e["obsoletes"][:6]))
        if e["abstract"]:
            out.append("résumé (en anglais) : " + e["abstract"][:600])
        return "\n".join(out)

    def cherche_rfc(self, query):
        words = [w for w in re.findall(r"[a-z0-9]+", str(query).lower()) if len(w) > 1]
        if not words:
            return "requête vide"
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
        if not scored:
            return "aucune RFC ne correspond"
        return "\n".join(f"RFC {num} ({self.rfcs[num]['year']}) : {self.rfcs[num]['title']}"
                         + (" [remplacée]" if self.rfcs[num]["obsoleted_by"] else "")
                         for _, num in scored[:5])

    # ------------------------------------------------------------ dispatch
    def call(self, text):
        try:
            node = ast.parse(text.strip(), mode="eval").body
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in self.NAMES and not node.keywords):
                return "erreur : appel d'outil inconnu"
            args = [ast.literal_eval(a) for a in node.args]
            return getattr(self, node.func.id)(*args)
        except Exception as e:  # a malformed call must never crash the chat
            return f"erreur : {type(e).__name__}"


if __name__ == "__main__":
    import sys
    t = Tools()
    for c in sys.argv[1:]:
        print(f"> {c}\n{t.call(c)}\n")
