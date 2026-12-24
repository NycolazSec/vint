"""Vint's tools: exact data the model looks up instead of guessing.

A call is written like a function call, e.g. port(6379), port_udp(53),
service("redis"), banner("SSH-2.0-OpenSSH_9.6", 22), subnet("10.0.0.0/22"),
rfc(9293), search_rfc("congestion control"), three calculators the model
should never do in its head: hosts(500), split("10.0.0.0/24", 6, 25),
mss(1500, "wireguard"), and scan("203.0.113.10"), which runs tcpcat, but only
on the targets the person allowed when starting Vint (--allow). Arguments
must be literals; nothing is ever evaluated.

Results are written in the language of the conversation (`Tools.lang`,
"en" or "fr"), so the model never has to translate what it reads.
"""
import ast
import gzip
import ipaddress
import itertools
import json
import math
import os
import re
import shutil
import socket
import subprocess
import tempfile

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
# The kind of service, in the card of tool format 2, so the model can fit its
# advice to how such a service is used (a database serves applications, etcd
# serves the other nodes of its cluster, SNMP answers a monitoring server).
CATEGORY = {
    "web": ("web service", "service web"), "database": ("database", "base de données"),
    "file-transfer": ("file transfer or sharing", "transfert ou partage de fichiers"),
    "mail": ("mail", "messagerie"), "orchestration": ("container or cluster orchestration", "orchestration de conteneurs ou de cluster"),
    "industrial": ("industrial control", "contrôle industriel"), "remote-access": ("remote access", "accès à distance"),
    "ai": ("AI service", "service d'IA"), "game": ("game server", "serveur de jeu"),
    "administration": ("administration interface", "interface d'administration"),
    "monitoring": ("monitoring", "supervision"), "messaging": ("message broker", "file de messages"),
    "windows": ("Windows network service", "service réseau Windows"), "vpn": ("VPN", "VPN"),
    "printing": ("printing", "impression"), "dns": ("name service (DNS)", "service de noms (DNS)"),
    "secrets": ("secrets management", "gestion des secrets"), "voice": ("voice over IP", "voix sur IP"),
    "iot": ("connected device", "objet connecté"),
}
# Sentences that tool format 2 writes differently.
MSG2 = {
    "category": ("category: {x}", "catégorie : {x}"),
    "range_reg": ("registered (1024-49151)", "enregistrée (1024-49151)"),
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
    "hosts_need": ("smallest IPv4 prefix for {n} hosts: /{p} ({a} addresses, {u} usable hosts); a /{p1} only has {u1}",
                   "plus petit préfixe IPv4 pour {n} hôtes : /{p} ({a} adresses, {u} hôtes utilisables) ; un /{p1} n'en a que {u1}"),
    "hosts_bad": ("error: {n} hosts does not fit in IPv4 (1 to 4294967294)",
                  "erreur : {n} hôtes ne tiennent pas en IPv4 (de 1 à 4294967294)"),
    "split_ok": ("{k} subnets of at least {h} hosts in {net}: a /{p} each ({u} usable hosts), {m} such subnets fit; first ones: {first}",
                 "{k} sous-réseaux d'au moins {h} hôtes dans {net} : un /{p} chacun ({u} hôtes utilisables), {m} sous-réseaux de cette taille tiennent ; les premiers : {first}"),
    "split_no": ("impossible: {k} subnets of at least {h} hosts need a /{p} each, and {net} only holds {m} of them",
                 "impossible : {k} sous-réseaux d'au moins {h} hôtes demandent un /{p} chacun, et {net} n'en contient que {m}"),
    "mss_plain": ("MTU {mtu}, no tunnel: TCP MSS {m4} over IPv4 (MTU − 40), {m6} over IPv6 (MTU − 60)",
                  "MTU {mtu}, sans tunnel : MSS TCP {m4} en IPv4 (MTU − 40), {m6} en IPv6 (MTU − 60)"),
    "mss_tunnel": ("link MTU {mtu}, {t} over {outer}: overhead {o} bytes, tunnel MTU {tm}; TCP MSS inside the tunnel: {m4} (IPv4), {m6} (IPv6)",
                   "MTU du lien {mtu}, {t} sur {outer} : surcoût {o} octets, MTU du tunnel {tm} ; MSS TCP dans le tunnel : {m4} (IPv4), {m6} (IPv6)"),
    "mss_wg": ("; note: wg-quick sets MTU 1420 by default (room for an IPv6 outer header), so MSS 1380 (IPv4) or 1360 (IPv6)",
               " ; à noter : wg-quick règle le MTU à 1420 par défaut (de quoi passer sur IPv6), soit un MSS de 1380 (IPv4) ou 1360 (IPv6)"),
    "mss_var": ("{t}: the overhead depends on the cipher and options, there is no fixed value; measure it: ping -M do -s 1400 <host> through the tunnel, lower until it passes, then MSS = largest size + 28 − 40",
                "{t} : le surcoût dépend du chiffrement et des options, il n'y a pas de valeur fixe ; mesurez : ping -M do -s 1400 <hôte> à travers le tunnel, baissez jusqu'à ce que ça passe, puis MSS = plus grande taille + 28 − 40"),
    "mss_unknown": ("error: unknown tunnel \"{t}\" (known: wireguard, gre, ipip, pppoe, vxlan, openvpn, ipsec)",
                    "erreur : tunnel « {t} » inconnu (connus : wireguard, gre, ipip, pppoe, vxlan, openvpn, ipsec)"),
    "mss_bad": ("error: MTU {mtu} is out of range (576 to 65535)", "erreur : MTU {mtu} hors limites (576 à 65535)"),
    "scan_no_scope": ("refused: no target is allowed; the person running Vint must start it with --allow <target> (their own machines only)",
                      "refusé : aucune cible n'est autorisée ; la personne qui lance Vint doit l'autoriser avec --allow <cible> (ses propres machines seulement)"),
    "scan_out": ("refused: {t} is not an allowed target (allowed: {a}); add it with --allow when starting Vint, if it is yours",
                 "refusé : {t} n'est pas une cible autorisée (autorisées : {a}) ; ajoutez-la avec --allow au lancement de Vint, si elle est à vous"),
    "scan_one": ("refused: one machine at a time, not a range ({t}); to list the machines that are on: tcpcat {t} -sn",
                 "refusé : une machine à la fois, pas une plage ({t}) ; pour lister les machines allumées : tcpcat {t} -sn"),
    "scan_bad_ports": ("error: ports \"{p}\" must look like 22,80,443 or 1-1024, at most {n} ports",
                       "erreur : les ports « {p} » doivent s'écrire 22,80,443 ou 1-1024, {n} ports au plus"),
    "scan_no_tcpcat": ("tool unavailable: install tcpcat to scan", "outil indisponible : installez tcpcat pour scanner"),
    "scan_failed": ("error: the scan of {t} failed: {x}", "erreur : le scan de {t} a échoué : {x}"),
    "scan_head": ("scan of {t}{ip}: {n} open of {total} ports tested ({c} closed, {f} filtered)",
                  "scan de {t}{ip} : {n} ouverts sur {total} ports testés ({c} fermés, {f} filtrés)"),
    "scan_port": ("{p}/tcp {s} → {name}, {x}", "{p}/tcp {s} → {name}, {x}"),
    "scan_unknown": ("{p}/tcp {s} → not in tcpcat's dictionary", "{p}/tcp {s} → absent du dictionnaire de tcpcat"),
    "scan_unnamed": ("unidentified service", "service non identifié"),
    "scan_more": ("… and {n} more open ports", "… et {n} autres ports ouverts"),
}
# bytes added by a tunnel, with an IPv4 or an IPv6 outer header
TUNNELS = {"wireguard": (60, 80), "gre": (24, 44), "ipip": (20, 40), "pppoe": (8, 8), "vxlan": (50, 70)}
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


SCAN_MAX_PORTS = 1000
SCAN_MAX_LINES = 12  # open ports listed in a result, so it fits the model's context
GENERIC = {"", "unknown", "tcpwrapped", "http", "https", "ssl", "tls", "http-proxy", "http-alt"}


class Tools:
    NAMES = ("port", "port_udp", "service", "banner", "subnet", "rfc", "search_rfc", "hosts", "split", "mss", "scan")

    def __init__(self, lang="en", allow=None, fmt=1):
        self.lang = lang
        # what scan() may touch, decided by the person who starts Vint, never by the model
        self.allow = [a.strip() for a in (allow or []) if a.strip()]
        # fmt 2: the dictionary corrections of dictionary_fixes.json, and the
        # service category in every card. Models trained before it read fmt 1,
        # so it stays the default until a model trained on fmt 2 replaces them.
        self.fmt = fmt
        self.dict = json.load(open(os.path.join(DATA, "dictionary.json"), encoding="utf-8"))
        if fmt >= 2:
            self._apply_fixes()
        self.by_key = {}
        for e in self.dict:
            for k in [e["ID"], e["Name"], e["NameFR"]] + (e["Aliases"] or []) + (e["Products"] or []):
                if k:
                    self.by_key.setdefault(_norm(k), []).append(e)
        # The system's list comes first in fmt 1 (the names the models learned), but it misses many
        # assigned ports: the registry fills them in, or Vint would call them unassigned.
        self.etc = self._iana_registry() if fmt >= 2 else {**self._iana_registry(), **self._etc_services()}
        self.rfcs = self._rfc_index()
        self._ident = None

    def m(self, key, **kw):
        table = MSG2 if self.fmt >= 2 and key in MSG2 else MSG
        return table[key][self.lang == "fr"].format(**kw)

    def _apply_fixes(self):
        """Field corrections by service ID (each with its source), in dictionary_fixes.json."""
        with open(os.path.join(DATA, "dictionary_fixes.json"), encoding="utf-8") as f:
            fixes = json.load(f)
        for e in self.dict:
            for k, v in (fixes.get(e["ID"]) or {}).items():
                if not k.startswith("_"):
                    e[k] = v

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

    def _iana_registry(self):
        """IANA's official registry with its named ranges (training/build_iana_index.py),
        the same on every machine; /etc/services if it is missing."""
        path = os.path.join(DATA, "iana_ports.json.gz")
        if not os.path.exists(path):
            return self._etc_services()
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        return {(int(p), proto): names for proto in ("tcp", "udp") for p, names in data[proto].items()}

    def _rfc_index(self):
        """The official RFC index, shipped compressed (built by training/build_rfc_index.py)."""
        with gzip.open(os.path.join(DATA, "rfc_index.json.gz"), "rt", encoding="utf-8") as f:
            return {int(k): v for k, v in json.load(f).items()}

    # ------------------------------------------------------------ tools
    def _describe(self, e):
        ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
        parts = [f"{self.name(e)} [{e['ID']}]" + (f" ports {ports}" if ports else "")]
        if self.fmt >= 2 and e.get("Category"):
            parts.append(self.m("category", x=CATEGORY[e["Category"]][self.lang == "fr"]))
        parts += [self.text(e["What"]),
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
        n = _norm(str(name))
        hits = self.by_key.get(n)
        if not hits and len(n) >= 3:
            # the start of a name ("postgres" for PostgreSQL), never a piece of
            # one: "arp" must not find ssh-tarpit, nor "nat" alternate HTTP
            cand = sorted((k for k in self.by_key if k.startswith(n)), key=len)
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

    def hosts(self, n):
        """The smallest IPv4 prefix with at least n usable hosts."""
        n = int(n)
        if not 1 <= n <= 2 ** 32 - 2:
            return self.m("hosts_bad", n=n)
        p = 32 if n == 1 else 31 if n == 2 else 32 - math.ceil(math.log2(n + 2))
        usable = {32: 1, 31: 2}.get(p, 2 ** (32 - p) - 2)
        p1 = p + 1
        u1 = {32: 1, 31: 2}.get(p1, 2 ** (32 - p1) - 2) if p1 <= 32 else 0
        return self.m("hosts_need", n=n, p=p, a=2 ** (32 - p), u=usable, p1=p1, u1=u1)

    def split(self, cidr, count, hosts):
        """Cut a network into `count` equal subnets of at least `hosts` hosts."""
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError as e:
            return self.m("error", x=e)
        count, hosts = int(count), int(hosts)
        if net.version != 4 or count < 1 or hosts < 1:
            return self.m("error", x="IPv4 network, count >= 1, hosts >= 1")
        p = 32 - math.ceil(math.log2(hosts + 2)) if hosts > 2 else 30
        if p < net.prefixlen:
            return self.m("split_no", k=count, h=hosts, p=p, net=net, m=0)
        fit = 2 ** (p - net.prefixlen)
        if fit < count:
            return self.m("split_no", k=count, h=hosts, p=p, net=net, m=fit)
        subs = [str(s) for s in itertools.islice(net.subnets(new_prefix=p), min(count, 4))]  # never the whole list: 2^30 of them in a /0
        return self.m("split_ok", k=count, h=hosts, net=net, p=p, u=2 ** (32 - p) - 2, m=fit,
                      first=", ".join(subs) + ("…" if count > 4 else ""))

    def mss(self, mtu, tunnel="none", outer="ipv4"):
        """TCP MSS for a link MTU, optionally inside a tunnel."""
        mtu, t, outer = int(mtu), str(tunnel).lower().replace("-", ""), str(outer).lower()
        if not 576 <= mtu <= 65535:
            return self.m("mss_bad", mtu=mtu)
        if t in ("none", "", "aucun", "no"):
            return self.m("mss_plain", mtu=mtu, m4=mtu - 40, m6=mtu - 60)
        if t in ("openvpn", "ipsec"):
            return self.m("mss_var", t=t)
        if t not in TUNNELS:
            return self.m("mss_unknown", t=tunnel)
        v6 = outer in ("ipv6", "v6", "6")
        o = TUNNELS[t][v6]
        tm = mtu - o
        out = self.m("mss_tunnel", mtu=mtu, t=t, outer="IPv6" if v6 else "IPv4", o=o, tm=tm, m4=tm - 40, m6=tm - 60)
        if t == "wireguard":
            out += self.m("mss_wg")
        return out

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
    # ------------------------------------------------------------ scan
    def allowed(self, target):
        """Whether a host is in the scope given at launch: the same name, or an
        address inside an allowed address, network, or allowed name's addresses."""
        t = target.lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            ip = None
        for a in self.allow:
            a = a.lower().rstrip(".")
            if ip is None:
                if t == a:
                    return True
                continue
            try:
                if ip in ipaddress.ip_network(a, strict=False):
                    return True
            except ValueError:
                try:
                    if str(ip) in {i[4][0] for i in socket.getaddrinfo(a, None)}:
                        return True
                except OSError:
                    pass
        return False

    def scan(self, target, ports=None):
        """Scan one allowed machine with tcpcat (TCP connect, service detection)."""
        target = str(target).strip()
        if not self.allow:
            return self.m("scan_no_scope")
        if "/" in target:
            return self.m("scan_one", t=target)
        if not target or not self.allowed(target):
            return self.m("scan_out", t=target, a=", ".join(self.allow))
        spec = None
        if ports is not None:
            spec = str(ports).replace(" ", "")
            ranges = [tuple(map(int, r.split("-"))) if "-" in r else (int(r), int(r))
                      for r in spec.split(",")] if re.fullmatch(r"\d+(-\d+)?(,\d+(-\d+)?)*", spec) else []
            if not ranges or any(not 1 <= a <= b <= 65535 for a, b in ranges) \
                    or sum(b - a + 1 for a, b in ranges) > SCAN_MAX_PORTS:
                return self.m("scan_bad_ports", p=ports, n=SCAN_MAX_PORTS)
        exe = os.environ.get("VINT_TCPCAT") or shutil.which("tcpcat")
        if not exe:
            return self.m("scan_no_tcpcat")
        with tempfile.TemporaryDirectory() as d:
            scope, out = os.path.join(d, "scope.txt"), os.path.join(d, "scan.json")
            with open(scope, "w") as f:
                f.write("\n".join(self.allow) + "\n")
            cmd = [exe, target, "-sT", "-sV", "-Pn", "--scope-file", scope, "-j", out] + (["-p", spec] if spec else [])
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                report = json.load(open(out, encoding="utf-8"))
            except subprocess.TimeoutExpired:
                return self.m("scan_failed", t=target, x="timeout")
            except (OSError, ValueError):
                lines = [ln for ln in ANSI.sub("", res.stdout + res.stderr).splitlines() if ln.strip()]
                return self.m("scan_failed", t=target, x=(lines[-1].strip() if lines else "no report")[:200])
        return self.scan_summary(target, report)

    def scan_entry(self, port, service):
        """The dictionary entry for an open port. A service tcpcat named (redis,
        airtunes) gets its own card or none: never the one its port usually
        carries. Only a generic or unnamed service (http, unknown) falls back
        on the port's usual service, then on the generic card."""
        svc = (service or "").lower()
        if svc not in GENERIC:
            return self.lookup(svc)
        by_port = [x for x in self.dict if port in (x["Ports"] or [])]
        if by_port:
            return by_port[0]
        return self.lookup(svc) if svc not in ("", "unknown", "tcpwrapped") else None

    def scan_summary(self, target, report):
        """A tcpcat JSON report, one line per open port, short enough for the model."""
        res = report.get("results") or []
        opened = sorted((r for r in res if r.get("state") == "OPEN"), key=lambda r: r.get("port", 0))
        count = lambda st: sum(r.get("state") == st for r in res)
        ip = res[0].get("ip", "") if res else ""
        lines = [self.m("scan_head", t=target, ip=f" ({ip})" if ip and ip != target else "", n=len(opened),
                        total=len(res), c=count("CLOSED"), f=count("FILTERED"))]
        for r in opened[:SCAN_MAX_LINES]:
            p, svc = r.get("port", 0), (r.get("service") or "").strip()
            seen = " ".join(x for x in (svc if svc.lower() != "unknown" else "", r.get("version") or "") if x) \
                or self.m("scan_unnamed")
            e = self.scan_entry(p, svc)
            if e is None:
                lines.append(self.m("scan_unknown", p=p, s=seen))
                continue
            x = EXPO[self.lang][e["Exposure"]] + (self.m("risk_if", x=RISK[self.lang][e["Risk"]]) if e["Exposure"] != "public" else "")
            lines.append(self.m("scan_port", p=p, s=seen, name=self.name(e), x=x))
        if len(opened) > SCAN_MAX_LINES:
            lines.append(self.m("scan_more", n=len(opened) - SCAN_MAX_LINES))
        return "\n".join(lines)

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
