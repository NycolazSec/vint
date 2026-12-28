"""Scan results interpreted (vint/solve/scan_context.py, vint/scan_explain.py) and the formats added for
it: ss, netstat, port ranges, port spans in questions, CVEs from nmap scripts.

Each test builds its data with a seeded generator and computes what the answer must be from what it
generated, apart from the reader. These questions are evaluation material: never train a model on them.
"""
import random
import re

import pytest

from vint import reasoning, run_family, scan_explain
from vint.solve import scan, scan_context
from vint.tools import Tools

PROCS = {"sshd": "ssh", "nginx": "http", "mysqld": "mysql", "redis-server": "redis", "postgres": "postgresql",
         "systemd-resolve": "dns", "cupsd": "ipp", "node": None, "python3": None}
BINDS = ["0.0.0.0", "::", "127.0.0.1", "10.0.0.5", "192.168.1.20", "203.0.113.9"]


def sockets(seed, n=(2, 8)):
    rng = random.Random(seed)
    out = []
    for p in rng.sample(range(1, 65536), rng.randint(*n)):
        out.append({"port": p, "proto": rng.choice(["tcp", "tcp", "udp"]), "bind": rng.choice(BINDS), "proc": rng.choice(list(PROCS)),
                    "pid": rng.randint(100, 9999)})
    conns = [{"port": rng.randint(1024, 65535), "peer": f"198.51.100.{rng.randint(1, 250)}", "pport": rng.randint(1024, 65535)}
             for _ in range(rng.randint(0, 4))]
    return out, conns


def _addr(b, p, sep=":"):
    return f"[{b}]{sep}{p}" if ":" in b else f"{b}{sep}{p}"


def ss(socks, conns):
    out = ["Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process"]
    for s in socks:
        st = "LISTEN" if s["proto"] == "tcp" else "UNCONN"
        out.append(f"{s['proto']:<5} {st:<6} 0      128    {_addr(s['bind'], s['port']):<22} {'0.0.0.0:*':<18} users:((\"{s['proc']}\",pid={s['pid']},fd=3))")
    for c in conns:
        out.append(f"tcp   ESTAB  0      0      10.0.0.5:{c['port']:<14} {c['peer']}:{c['pport']} users:((\"sshd\",pid=1,fd=4))")
    return "\n".join(out)


def netstat_linux(socks, conns):
    out = ["Active Internet connections (only servers)", "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name"]
    for s in socks:
        proto = s["proto"] + ("6" if ":" in s["bind"] else "")
        local = f"{s['bind']}:{s['port']}"
        state = "LISTEN" if s["proto"] == "tcp" else ""
        out.append(f"{proto:<5} {0:>6} {0:>6} {local:<23} {'0.0.0.0:*':<23} {state:<11} {s['pid']}/{s['proc']}")
    for c in conns:
        out.append(f"tcp   {0:>6} {0:>6} {'10.0.0.5:' + str(c['port']):<23} {c['peer'] + ':' + str(c['pport']):<23} ESTABLISHED {1}/sshd")
    return "\n".join(out)


def netstat_windows(socks, conns):
    out = ["Connexions actives", "", "  Proto  Adresse locale         Adresse distante       État           PID"]
    for s in socks:
        local = _addr(s["bind"], s["port"])
        if s["proto"] == "tcp":
            out.append(f"  TCP    {local:<22} {'0.0.0.0:0':<22} LISTENING      {s['pid']}")
        else:
            out.append(f"  UDP    {local:<22} {'*:*':<22}                {s['pid']}")
    for c in conns:
        out.append(f"  TCP    {'10.0.0.5:' + str(c['port']):<22} {c['peer'] + ':' + str(c['pport']):<22} ESTABLISHED    {1}")
    return "\n".join(out)


SOCKET_FORMATS = [ss, netstat_linux, netstat_windows]


def listening(socks):
    return {(s["port"], s["proto"]) for s in socks}


# ------------------------------------------------------------------ ss / netstat
@pytest.mark.parametrize("fmt", SOCKET_FORMATS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("seed", range(6))
def test_listening_sockets_counted(fmt, seed):
    socks, conns = sockets(seed)
    r = scan.answer(fmt(socks, conns) + "\nCombien de ports sont en écoute ?", [], "fr")
    assert r is not None and r.value == len(listening(socks))
    assert "en écoute" in r.text
    s = scan.read(fmt(socks, conns))
    assert {(e.port, e.proto) for e in s.entries} == listening(socks)
    assert s.connections == len(conns)


@pytest.mark.parametrize("fmt", [ss, netstat_linux], ids=lambda f: f.__name__)
def test_the_listening_program_is_kept(fmt):
    socks, conns = sockets(11, (5, 8))
    s = scan.read(fmt(socks, conns))
    got = {e.port: e.process for e in s.entries}
    assert got == {x["port"]: x["proc"] for x in socks}


def test_one_port_on_ipv4_and_ipv6_is_one_entry_with_both_addresses():
    socks = [{"port": 22, "proto": "tcp", "bind": "0.0.0.0", "proc": "sshd", "pid": 1}, {"port": 22, "proto": "tcp", "bind": "::", "proc": "sshd", "pid": 1}]
    s = scan.read(ss(socks, []))
    assert len(s.entries) == 1 and sorted(s.entries[0].bind) == ["0.0.0.0", "::"] and not s.repeats


def test_macos_netstat_addresses():
    text = ("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
            "tcp4       0      0  *.22                   *.*                    LISTEN\n"
            "tcp4       0      0  127.0.0.1.631          *.*                    LISTEN\n"
            "tcp4       0      0  10.0.0.5.22            198.51.100.4.50000     ESTABLISHED\n")
    s = scan.read(text)
    assert [(e.port, e.bind) for e in s.entries] == [(22, ["*"]), (631, ["127.0.0.1"])] and s.connections == 1


def test_macos_lsof_listening_ports():
    text = ("COMMAND     PID  USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n"
            "ControlCe   612  me      9u  IPv4 0x5e1a2b3c4d5e6f70      0t0  TCP *:7000 (LISTEN)\n"
            "postgres   1204  me      7u  IPv6 0x5e1a2b3c4d5e6f71      0t0  TCP [::1]:5432 (LISTEN)\n"
            "redis-ser  1310  me      6u  IPv4 0x5e1a2b3c4d5e6f72      0t0  TCP 127.0.0.1:6379 (LISTEN)\n"
            "Safari      900  me     12u  IPv4 0x5e1a2b3c4d5e6f73      0t0  TCP 10.0.0.5:50000->203.0.113.9:443 (ESTABLISHED)\n")
    s = scan.read(text)
    assert [(e.port, e.bind, e.source) for e in s.entries] == [(7000, ["*"], "lsof"), (5432, ["::1"], "lsof"), (6379, ["127.0.0.1"], "lsof")]
    assert s.connections == 1 and not s.unread


def test_lsof_udp_without_peer_is_listening():
    s = scan.read("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                  "mDNSRespo 300 root 8u IPv4 0x1 0t0 UDP *:5353\n")
    assert [(e.port, e.proto) for e in s.entries] == [(5353, "udp")]


# ------------------------------------------------------------------ port ranges and spans
@pytest.mark.parametrize("seed", range(5))
def test_a_range_of_ports_is_each_port(seed):
    rng = random.Random(seed)
    a = rng.randint(1, 60000)
    b = a + rng.randint(1, 40)
    text = f"PORT STATE SERVICE\n{a}-{b}/tcp open http-alt\n22/tcp closed ssh\n"
    r = scan.answer(text + "Combien de ports sont ouverts ?", [], "fr")
    assert r.value == b - a + 1
    assert f"{a}-{b}/tcp" in r.text  # said as a span, not port by port


def test_a_range_too_large_is_not_expanded_and_said():
    s = scan.read("PORT STATE SERVICE\n1-65535/tcp filtered unknown\n22/tcp open ssh\n")
    assert len(s.entries) == 1 and any(why == "range" for _, why in s.unread)


SPAN_QUESTIONS = [
    ("Combien de ports ouverts entre {a} et {b} ?", lambda a, b: (a, b)),
    ("How many open ports between {a} and {b}?", lambda a, b: (a, b)),
    ("Combien de ports ouverts de {a} à {b} ?", lambda a, b: (a, b)),
    ("Combien de ports {a}-{b} sont ouverts ?", lambda a, b: (a, b)),
    ("Combien de ports ouverts < {b} ?", lambda a, b: (0, b - 1)),
    ("Combien de ports ouverts inférieurs à {b} ?", lambda a, b: (0, b - 1)),
    ("Combien de ports ouverts au-dessus de {a} ?", lambda a, b: (a + 1, 65535)),
    ("How many open ports above {a}?", lambda a, b: (a + 1, 65535)),
    ("Combien de ports ouverts >= {a} ?", lambda a, b: (a, 65535)),
    ("Combien de ports système sont ouverts ?", lambda a, b: (0, 1023)),
    ("How many well-known ports are open?", lambda a, b: (0, 1023)),
    ("Combien de ports dynamiques sont ouverts ?", lambda a, b: (49152, 65535)),
]


@pytest.mark.parametrize("question,span", SPAN_QUESTIONS, ids=[q for q, _ in SPAN_QUESTIONS])
@pytest.mark.parametrize("seed", range(4))
def test_port_spans_in_questions(question, span, seed):
    rng = random.Random(seed)
    ports = rng.sample(range(1, 65536), 14) + rng.sample(range(1, 1024), 4)
    es = [(p, rng.choice(["open", "open", "closed"])) for p in dict.fromkeys(ports)]
    a, b = sorted(rng.sample(range(1, 60000), 2))
    lo, hi = span(a, b)
    text = "PORT STATE SERVICE\n" + "\n".join(f"{p}/tcp {st} unknown" for p, st in es) + "\n"
    r = scan.answer(text + question.format(a=a, b=b), [], "fr" if "Combien" in question else "en")
    assert r is not None and r.value == sum(1 for p, st in es if st == "open" and lo <= p <= hi)


def test_a_span_follows_the_conversation():
    text = "PORT STATE SERVICE\n22/tcp open ssh\n8080/tcp open http-proxy\n80/tcp closed http\n"
    h = [{"user": text + "Combien de ports ouverts entre 1 et 1024 ?"}, {"assistant": [{"text": "1"}]}]
    r = scan.answer("Lesquels ?", h, "fr")
    assert "22/tcp" in r.text and "8080" not in r.text


def test_hidden_ports_are_not_placed_in_a_span():
    text = "PORT STATE SERVICE\n22/tcp open ssh\nNot shown: 995 closed tcp ports (reset)\n"
    r = scan.answer(text + "Combien de ports fermés entre 1 et 1024 ?", [], "fr")
    assert r.value == 0 and "995" in r.text and "ne dit pas lesquels" in r.text


@pytest.mark.parametrize("q", ["Ports 8000-8005 ouverts ?", "Le port 22 est ouvert ?"])
def test_a_question_is_not_read_as_data(q):
    assert not scan.read(q).entries


def test_a_statement_then_a_question_is_data():
    assert [e.port for e in scan.read("Les ports 22 et 3306 sont ouverts sur mon VPS, est-ce grave ?").entries] == [22, 3306]


# ------------------------------------------------------------------ CVEs from nmap scripts
VULNERS = """22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.5
| vulners:
|   cpe:/a:openbsd:openssh:8.2p1:
|       CVE-2020-15778  6.8  https://vulners.com/cve/CVE-2020-15778
|_      CVE-2021-41617  4.4  https://vulners.com/cve/CVE-2021-41617
80/tcp open  http    Apache httpd 2.4.49
| http-vuln-cve2021-41773:
|   VULNERABLE:
|   Path traversal in Apache 2.4.49
|     State: VULNERABLE
|     IDs:  CVE:CVE-2021-41773
|_
443/tcp open https
"""


def test_cves_from_scripts_say_how_they_were_found():
    s = scan.read(VULNERS)
    got = {e.port: sorted((v["id"], v["how"]) for v in e.vulns) for e in s.entries}
    assert got[22] == [("CVE-2020-15778", "version"), ("CVE-2021-41617", "version")]
    assert got[80] == [("CVE-2021-41773", "test")]
    assert got[443] == []


def test_context_tells_possible_from_reported_vulnerabilities():
    s = scan.read(VULNERS)
    ctx = scan_context.context(s, "Analyse ce scan de mon serveur", "fr")
    v = {i.e.port: i.vuln for i in ctx.items}
    assert v == {22: "possible", 80: "reported", 443: "none"}
    r = scan.answer(VULNERS + "Analyse ces résultats.", [], "fr")
    assert "signalées par un test de l'outil" in r.text and "possibles d'après la version, non testées" in r.text
    assert "Vint ne les a pas vérifiées lui-même" in r.text


# ------------------------------------------------------------------ context
def ctx_of(text, question):
    return scan_context.context(scan.read(text), question, "fr")


@pytest.mark.parametrize("host,expected", [("203.0.113.7", "internet?"), ("192.168.1.10", "internal"), ("10.1.2.3", "internal"),
                                           ("172.20.0.4", "internal"), ("100.64.3.2", "internal"), ("127.0.0.1", "local"),
                                           ("fd00::5", "internal"), ("2001:db8::7", "internet?")])
def test_exposure_from_the_address(host, expected):
    c = ctx_of(f"Nmap scan report for {host}\nPORT STATE SERVICE\n22/tcp open ssh\n", "Analyse")
    assert c.items[0].exposure == expected


@pytest.mark.parametrize("words,origin,expected", [("Scan lancé depuis Internet sur mon VPS", "external", "internet"),
                                                   ("Scan fait depuis le réseau local", "internal", "unknown"),
                                                   ("Voici mon scan", "unknown", "unknown")])
def test_the_scan_origin_from_the_question(words, origin, expected):
    c = ctx_of("PORT STATE SERVICE\n22/tcp open ssh\n", words)
    assert c.origin == origin
    if origin != "unknown" or "VPS" not in words:
        assert c.items[0].exposure == expected


def test_a_public_machine_named_in_the_question():
    c = ctx_of("PORT STATE SERVICE\n3306/tcp open mysql\n", "Scan de mon VPS")
    assert c.target == "public" and c.items[0].exposure == "internet?" and c.items[0].intent == "unexpected"


@pytest.mark.parametrize("bind,expected", [("0.0.0.0", "all?"), ("::", "all?"), ("127.0.0.1", "local"), ("192.168.1.20", "internal"),
                                           ("203.0.113.9", "internet?")])
def test_exposure_from_the_listening_address(bind, expected):
    c = ctx_of(ss([{"port": 6379, "proto": "tcp", "bind": bind, "proc": "redis-server", "pid": 9}], []), "Analyse")
    assert c.items[0].exposure == expected and c.sockets and c.origin == "local"


@pytest.mark.parametrize("service,intent", [("http", "expected"), ("https", "expected"), ("ssh", "restrict"), ("mysql", "unexpected"),
                                            ("redis", "unexpected"), ("ms-wbt-server", "unexpected"), ("smtp", "expected")])
def test_intent_on_the_internet(service, intent):
    c = ctx_of(f"PORT STATE SERVICE\n1234/tcp open {service}\n", "Scan lancé depuis Internet")
    assert c.items[0].intent == intent


def test_what_the_question_says_is_wanted():
    c = ctx_of("PORT STATE SERVICE\n25/tcp open smtp\n3306/tcp open mysql\n", "Scan externe de mon serveur de messagerie")
    assert {i.e.port: i.wanted for i in c.items} == {25: True, 3306: False}


@pytest.mark.parametrize("row,ident", [("22/tcp open ssh OpenSSH 9.6p1", "confirmed"), ("22/tcp open ssh", "declared"),
                                       ("22/tcp open ssh?", "unknown"), ("22/tcp open tcpwrapped", "unknown")])
def test_identification(row, ident):
    c = ctx_of(f"PORT STATE SERVICE VERSION\n{row}\n", "Analyse")
    assert c.items[0].ident == ident


def test_missing_information_is_said():
    c = ctx_of("PORT STATE SERVICE\n22/tcp open ssh\n3306/tcp open mysql\n", "Analyse ce scan")
    said = " ".join(m[0] for m in c.missing)
    assert "Origine du scan" in said and "Versions" in said and "Intention" in said
    c = ctx_of("Nmap scan report for 203.0.113.7\nPORT STATE SERVICE VERSION\n443/tcp open https nginx 1.24\n", "Scan lancé depuis Internet sur mon serveur web")
    assert not c.missing


def test_alike_ports_are_said_together():
    text = "PORT STATE SERVICE\n" + "\n".join(f"{p}/tcp open http-alt" for p in range(8000, 8011)) + "\n22/tcp open ssh\n"
    c = ctx_of(text, "Analyse")
    assert [g.label for g in c.groups] == ["8000-8010/tcp", "22/tcp"] and len(c.items) == 12
    recs = scan_context.recommendations(c, scan.read(text), "fr")
    assert sum("8000-8010/tcp" in r for r, _ in recs) == 1


def test_every_recommendation_says_why():
    text = "Nmap scan report for 203.0.113.7\nPORT STATE SERVICE\n22/tcp open ssh\n23/tcp open telnet\n3306/tcp open mysql\n80/tcp open http\n"
    recs = scan_context.recommendations(ctx_of(text, "Analyse"), scan.read(text), "fr")
    assert recs and all(why and "observé" in why or "scan" in why or "version" in why for _, why in recs)
    assert not any("Serveur web (HTTP)" in r for r, _ in recs)  # a web server made to be reached is not to close


def test_the_analysis_separates_observations_from_recommendations():
    r = scan.answer("PORT STATE SERVICE\n22/tcp open ssh\n3306/tcp open mysql\nAnalyse ces résultats et dis-moi quoi sécuriser.", [], "fr")
    t = r.text
    order = [t.index(h) for h in ("### Observations", "### Contexte", "### Recommandations défensives", "### Ce qui manque")]
    assert order == sorted(order) and r.slot is not None


# ------------------------------------------------------------------ what the model writes, checked
def item_of(text, question="Analyse", port=None):
    c = ctx_of(text, question)
    return next(i for i in c.items if port is None or i.e.port == port), scan.read(text)


@pytest.mark.parametrize("model_text,problem", [
    ("MySQL ne devrait pas être joignable depuis Internet : réglez bind-address.", None),
    ("Ce service n'a rien de grave.", "never names the service or its port"),
    ("MySQL est vulnérable et a été piraté.", "claims a vulnerability the data does not show"),
    ("MySQL peut être vulnérable si le mot de passe est faible.", None),
    ("Le port 3306 est fermé, MySQL ne risque rien.", "says 3306 is closed or filtered, the data says open"),
    ("Le port 5432 est ouvert pour MySQL.", "says port 5432 is open, the data does not"),
])
def test_consistency_of_the_models_text(model_text, problem):
    i, s = item_of("Nmap scan report for 203.0.113.7\nPORT STATE SERVICE\n3306/tcp open mysql\n22/tcp open ssh\n", port=3306)
    got = scan_context.consistent(model_text, i, s, "fr")
    assert (problem in got) if problem else not got


def test_internet_claims_on_an_internal_port():
    i, s = item_of("Nmap scan report for 192.168.1.10\nPORT STATE SERVICE\n3306/tcp open mysql\n")
    assert scan_context.consistent("MySQL est exposé sur Internet.", i, s, "fr")
    assert not scan_context.consistent("MySQL serait exposé sur Internet si le routeur le redirigeait.", i, s, "fr")


def test_the_models_question_holds_no_address_and_no_version():
    i, _ = item_of("Nmap scan report for 203.0.113.7\nPORT STATE SERVICE VERSION\n22/tcp open ssh OpenSSH 8.9p1 Ubuntu\n")
    q = scan_context.question_for(i, "fr")
    assert "SSH" in q and "203.0.113.7" not in q and "8.9" not in q and "Ubuntu" not in q


class NoBrain:
    def __getattr__(self, name):
        raise AssertionError(f"the model was used: {name}")


def _model(texts, seen):
    def run(brain, tools, history, question, profile, level, *a, prefill=None, **kw):
        seen.append((question, prefill, a[0] if a else None))
        text = texts(question)
        tr = reasoning.Try([{"text": text}], text, 0.0, 1.0, reasoning.verify.Report(), 0.1, 3, level, 0.5)
        return reasoning.Result([{"text": text}], "verified", profile.id, level, [tr])
    return run


def test_a_text_that_contradicts_the_data_is_replaced_by_the_card(monkeypatch):
    seen = []
    monkeypatch.setattr(run_family, "research_for", lambda *a, **kw: pytest.fail("looked up online"))
    monkeypatch.setattr(reasoning, "_respond", _model(lambda q: "MySQL est vulnérable." if "MySQL" in q else "SSH : limitez-le à des adresses connues.", seen))
    q = "Nmap scan report for 203.0.113.7\nPORT STATE SERVICE\n22/tcp open ssh\n3306/tcp open mysql\nAnalyse ces résultats, est-ce grave ?"
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), [], q, "astral", "high", online=True)
    d = {x["port"]: x for x in res.diagnostic["interpretation"]}
    assert not d["3306/tcp"]["kept"] and "vulnérabilité" in d["3306/tcp"]["why"]
    assert d["22/tcp"]["kept"]
    text = "\n".join(s["text"] for s in res.segs if "text" in s)
    assert "explication du modèle non retenue" in text and "D'après le dictionnaire tcpcat" in text
    assert "MySQL est vulnérable" not in text and "SSH : limitez-le" in text
    assert text.index("### Interprétation") < text.index("### Recommandations défensives")
    assert res.status == "calculated" and res.interpreted == (1, 2)


@pytest.mark.parametrize("profile", ["spark", "pulse", "nova", "astral", "zenith"])
def test_every_profile_explains_from_the_cards_within_its_time(profile, monkeypatch):
    seen = []
    monkeypatch.setattr(run_family, "research_for", lambda *a, **kw: pytest.fail("looked up online"))
    text = "\n".join(f"{p}/tcp open {s}" for p, s in [(21, "ftp"), (22, "ssh"), (23, "telnet"), (80, "http"), (443, "https"),
                                                      (3306, "mysql"), (6379, "redis"), (3389, "ms-wbt-server")])
    q = f"Nmap scan report for 203.0.113.7\nPORT STATE SERVICE\n{text}\nQue dois-je sécuriser ?"
    from vint import family
    clock = [__import__("time").time()]

    class Clock:  # each explanation takes all the time it is given
        @staticmethod
        def time():
            return clock[0]
    monkeypatch.setattr(scan_explain, "time", Clock)
    run = _model(lambda q: "Ce service : à limiter.", seen)

    def timed(*a, **kw):
        r = run(*a, **kw)
        clock[0] += seen[-1][2]
        return r
    monkeypatch.setattr(reasoning, "_respond", timed)
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), [], q, profile, None, online=True)
    assert len(seen) == scan_explain.MAX_ITEMS
    budget = family.profiles()[profile].max_time
    assert abs(sum(t for _, _, t in seen) - budget) < 2  # the profile's time, shared (t0 is read on the real clock, late on a busy machine)
    assert all(p and p[0]["call"] for _, p, _ in seen)
    assert all("203.0.113.7" not in qq for qq, _, _ in seen)


def test_past_the_profiles_time_the_rest_is_said_not_explained(monkeypatch):
    seen = []
    clock = [__import__("time").time()]

    class Clock:
        @staticmethod
        def time():
            return clock[0]
    monkeypatch.setattr(scan_explain, "time", Clock)
    run = _model(lambda q: "Ce service : à limiter.", seen)

    def slow(*a, **kw):
        r = run(*a, **kw)
        clock[0] += 100  # far over its share
        return r
    monkeypatch.setattr(reasoning, "_respond", slow)
    q = "Nmap scan report for 203.0.113.7\nPORT STATE SERVICE\n22/tcp open ssh\n3306/tcp open mysql\n6379/tcp open redis\nQue dois-je sécuriser ?"
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), [], q, "spark", None)
    text = "\n".join(s["text"] for s in res.segs if "text" in s)
    assert len(seen) == 1 and "le temps du profil étant écoulé" in text
    assert "### Recommandations défensives" in text and "MySQL" in text and "Redis" in text  # the calculation is whole
