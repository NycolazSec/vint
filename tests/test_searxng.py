"""The local SearXNG (Astral, Zenith): what may reach it, how its results
are shown, and that they never count as evidence. No Internet is used:
recorded answers (tests/fixtures/online) and a small server on 127.0.0.1."""
import http.server
import json
import os
import socket
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint.family import analyse  # noqa: E402
from vint.online import WEB_DOWN, WEB_ENGINES, WEB_REFUSED, Research, _compare_web, research  # noqa: E402
from vint.online import sources as S  # noqa: E402
from vint.online.fetch import ALLOWED, Fetcher  # noqa: E402
from vint.online.privacy import PrivacyError, assert_clean  # noqa: E402
from vint.tools import Tools  # noqa: E402

FR = Tools("fr")
HERE = os.path.dirname(os.path.abspath(__file__))
Q = "La CVE-2024-6387 touche-t-elle OpenSSH 9.6 ? Vérifie les sources."


@pytest.fixture
def replay(tmp_path, monkeypatch):
    monkeypatch.setenv("VINT_ONLINE_REPLAY", os.path.join(HERE, "fixtures", "online"))
    monkeypatch.setenv("VINT_ONLINE_TODAY", "2026-12-23")
    monkeypatch.setenv("VINT_ONLINE_CACHE", str(tmp_path / "cache.sqlite"))
    monkeypatch.setenv("VINT_ONLINE_LOG", str(tmp_path / "log.jsonl"))
    monkeypatch.delenv("VINT_SEARXNG_URL", raising=False)
    return tmp_path


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Network allowed, but only towards a server this test starts on 127.0.0.1."""
    monkeypatch.delenv("VINT_ONLINE_REPLAY", raising=False)
    monkeypatch.setenv("VINT_ONLINE_CACHE", str(tmp_path / "cache.sqlite"))
    monkeypatch.setenv("VINT_ONLINE_LOG", str(tmp_path / "log.jsonl"))
    return tmp_path


def serve(body):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize("url,local", [
    ("http://192.168.1.10:8888/search?q=redis", {"192.168.1.10"}),         # not this Mac
    ("http://127.0.0.1:8888/search?q=CVE-2024-6387", set()),                 # not declared
    ("http://127.0.0.1:8888/search?q=10.0.0.5", {"127.0.0.1"}),              # an address
    ("http://127.0.0.1:8888/search?q=srv01.example.com", {"127.0.0.1"}),     # a host name
    ("http://127.0.0.1:8888/search?q=SSH-2.0-OpenSSH_9.6", {"127.0.0.1"}),   # a banner
    ("http://127.0.0.1:8888/search?q=admin@example.com", {"127.0.0.1"}),     # an e-mail
])
def test_searxng_gets_identifiers_only(url, local):
    with pytest.raises(PrivacyError):
        assert_clean(url, ALLOWED, local)


def test_searxng_request_passes():
    assert assert_clean("http://127.0.0.1:8888/search?q=CVE-2024-6387&format=json&categories=general"
                        "&language=all&safesearch=0", ALLOWED, {"127.0.0.1"})
    assert assert_clean("http://127.0.0.1:8888/search?q=redis%20security%20advisory&format=json", ALLOWED,
                        {"127.0.0.1"})


def test_a_searxng_elsewhere_is_refused(replay, monkeypatch):
    monkeypatch.setenv("VINT_SEARXNG_URL", "http://192.168.1.10:8888")
    r = research(Q, analyse(Q, tools=FR), FR, max_sources=0, web_queries=1)
    assert not r.web and r.web_note == WEB_REFUSED


def test_astral_searches_the_web_after_the_official_sources(replay):
    r = research(Q, analyse(Q, tools=FR), FR, max_sources=3, web_queries=1)
    assert len(r.sources) == 3 and len(r.web) == 1
    f = r.web[0].facts[0]
    assert f["query"] == "CVE-2024-6387" and len(f["results"]) == 5 and f["dropped_exploit"] >= 1
    assert all(x["official"] for x in f["results"][:3])
    assert not any("poc" in x["title"].lower() for x in f["results"])
    text = r.digest("fr")
    assert "Sources officielles consultées" in text and "Recherche web (SearXNG local ; résultats non vérifiés" in text
    assert "(site officiel)" in text and "code d'exploitation" in text
    assert "Recherche web" not in r.digest("fr", web=False)
    for x in f["results"]:  # web results are shown, never evidence
        if x["domain"] not in ("nvd.nist.gov",):
            assert x["url"] not in r.evidence()


def test_results_about_another_cve_or_from_social_networks_are_left_out(replay):
    f = Fetcher()
    log4 = S.web(f, "CVE-2021-44228").facts[0]
    assert log4["off_topic"] >= 1 and not any("2021-4428" in x["url"] and "44228" not in x["url"]
                                              for x in log4["results"])
    rfc = S.web(f, "RFC 793").facts[0]
    assert rfc["results"] == [] and rfc["off_topic"] >= 1


def test_profiles_and_levels_decide_the_web_searches(monkeypatch):
    from vint import family, run_family
    import vint.online
    seen = {}
    monkeypatch.setattr(vint.online, "research", lambda *a, **kw: seen.update(kw) or Research())
    a = analyse(Q, tools=FR)
    # every level of an online profile searches the web once; Zenith at high and ultra, twice
    for pid, level, n in (("nova", "minimal", 1), ("nova", "high", 1), ("astral", "medium", 1),
                          ("astral", "high", 1), ("zenith", "low", 1), ("zenith", "ultra", 2)):
        seen.clear()
        run_family.research_for(Q, a, family.Choice(family.get(pid), level, []), network=False, tools=FR)
        assert seen.get("web_queries", 0) == n, (pid, level)


def test_zenith_reports_a_web_score_against_the_nvd_and_the_nvd_prevails():
    r = Research()
    nvd = S.Source("NVD (NIST)", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387", 1.0, "replay",
                   [{"kind": "cvss", "cve": "CVE-2024-6387", "score": 8.1, "severity": "HIGH", "version": "3.1"}])
    web = S.Source("Recherche web (SearXNG local)", "http://127.0.0.1:8888/search?q=CVE-2024-6387", 1.0, "replay",
                   [{"kind": "web", "query": "CVE-2024-6387", "dropped_exploit": 0, "off_topic": 0,
                     "results": [{"title": "CVE-2024-6387 explained", "url": "https://blog.example/cve-2024-6387",
                                  "domain": "blog.example", "official": False, "date": "", "engines": ["brave"],
                                  "content": "CVE-2024-6387 has a CVSS score of 9.8 (critical)."}]}])
    r.sources, r.web = [nvd], [web]
    _compare_web(r)
    assert len(r.contradictions) == 1 and r.contradictions[0][2] is True
    assert "la source officielle prévaut" in r.contradictions[0][0] and "9,8" in r.contradictions[0][0]
    assert "Désaccord" in r.digest("fr") and "Désaccord" not in r.digest("fr", web=False)


def test_refused_searches_are_not_kept(isolated, monkeypatch):
    srv = serve({"results": [], "unresponsive_engines": [["brave", "too many requests"], ["duckduckgo", "CAPTCHA"]]})
    try:
        monkeypatch.setenv("VINT_SEARXNG_URL", f"http://127.0.0.1:{srv.server_port}")
        f = Fetcher(network=True)
        r = research(Q, analyse(Q, tools=FR), FR, max_sources=0, web_queries=1, network=True, fetcher=f)
        assert not r.web and r.web_note == WEB_ENGINES
        assert f.db.execute("SELECT COUNT(*) FROM pages").fetchone()[0] == 0  # asked again next time
        assert "réessayer plus tard" in r.digest("fr")
    finally:
        srv.shutdown()


def test_searxng_not_running(isolated, monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens there any more
    monkeypatch.setenv("VINT_SEARXNG_URL", f"http://127.0.0.1:{port}")
    r = research(Q, analyse(Q, tools=FR), FR, max_sources=0, web_queries=1, network=True,
                 fetcher=Fetcher(network=True))
    assert not r.web and r.web_note == WEB_DOWN and "vint-searxng start" in r.digest("fr")


def test_a_link_found_only_on_the_web_is_not_verified(replay, monkeypatch):
    from vint import cli, family, reasoning

    class FakeBrain:
        class engine:
            backend = "numpy"

        def __init__(self, text):
            self.text, self.temp, self.logps, self.deadline, self.calls = text, 0.0, [], None, 0

    def fake_answer(brain, tools, history, question, **kw):
        brain.logps = [-0.1] * 20
        history.append({"user": question})
        segs = [{"call": "service(\"openssh\")"}, {"result": tools.call('service("openssh")')}, {"text": brain.text}]
        history.append({"assistant": segs})
        return segs

    monkeypatch.setattr(cli, "answer", fake_answer)
    tools = Tools("fr")
    r = research(Q, analyse(Q, tools=tools), tools, max_sources=5, contradictions=True, web_queries=2)
    link = next(x["url"] for x in r.web[0].facts[0]["results"] if "redhat" in x["url"])
    brain = FakeBrain(f"Oui : OpenSSH 9.6 est touchée par la CVE-2024-6387, voir {link}.")
    res = reasoning.respond(brain, tools, [], Q, family.get("zenith"), "ultra", research=r)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    # the answer is not given; what the web found is shown apart, said to be unverified
    assert res.status == "cannot_confirm" and "voir " + link not in text
    assert "résultats non vérifiés" in text and "«" in text
    brain = FakeBrain("Oui : OpenSSH 9.6 est touchée par la CVE-2024-6387, notée 8.1.")
    res = reasoning.respond(brain, tools, [], Q, family.get("zenith"), "ultra", research=r)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    assert res.status == "verified" and "Recherche web (SearXNG local" in text


def test_a_cvss_vector_is_not_a_score():
    from vint.online import CVSS_IN_TEXT
    assert [m.group(1) for m in CVSS_IN_TEXT.finditer("CVSS:3.1/AV:N/AC:H/PR:N/UI:N")] == []
    assert [m.group(1) for m in CVSS_IN_TEXT.finditer("a CVSS score of 9.8")] == ["9.8"]


def test_zenith_abstains_when_no_try_uses_the_official_facts(replay, monkeypatch):
    from vint import cli, family, reasoning

    class FakeBrain:
        class engine:
            backend = "numpy"

        def __init__(self, text):
            self.text, self.temp, self.logps, self.deadline, self.calls = text, 0.0, [], None, 0

    def fake_answer(brain, tools, history, question, **kw):
        brain.logps = [-0.1] * 20
        history.append({"user": question})
        segs = [{"text": brain.text}]
        history.append({"assistant": segs})
        return segs

    monkeypatch.setattr(cli, "answer", fake_answer)
    tools = Tools("fr")
    r = research(Q, analyse(Q, tools=tools), tools, max_sources=5, contradictions=True)
    brain = FakeBrain("Aucun titre ne parle de CVE-2024-6387 dans ce que j'ai lu.")
    res = reasoning.respond(brain, tools, [], Q, family.get("zenith"), "ultra", research=r)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    assert res.status == "cannot_confirm" and "Ce qui est vérifié" in text and "8,1" in text
    assert "Aucun titre" not in text


@pytest.mark.parametrize("q,looked", [
    ("c'est quoi la différence entre DNS et le mDNS", False),
    ("Comment configurer nginx en reverse proxy ?", False),
    ("Quelles failles récentes sur nginx ?", True),
    ("Y a-t-il des mises à jour de sécurité pour OpenSSH ?", True),
    ("Mon serveur redis est-il vulnérable ?", True),
])
def test_a_product_is_looked_up_only_for_a_security_question(isolated, q, looked):
    steps = []
    research(q, analyse(q, tools=FR), FR, max_sources=5, network=False, web_queries=2, on_step=steps.append)
    flaws = [x for x in steps if x["kind"] in ("certfr", "nvd_recent", "kev") or "security advisory" in x["what"]]
    assert bool(flaws) is looked


@pytest.mark.parametrize("q,rfcs,web", [
    ("c'est quoi VXLAN ?", ["RFC 7348"], ["VXLAN"]),
    ("c'est quoi ce protocole ? MP-BGP EVPN-VXLAN", ["RFC 4271", "RFC 7432"], ["protocole MP-BGP EVPN-VXLAN"]),
    ("c'est quoi le protocole Multihoming All-Active ?", [], ["protocole Multihoming All-Active"]),  # no acronym
    ("Explique HTTP/2", ["RFC 9113", "RFC 7540"], ["HTTP/2"]),
    ("c'est quoi WireGuard ?", [], ["WireGuard"]),
    ("c'est quoi « Proxmox » ?", [], ["Proxmox"]),  # in quotes: the user asks for it to be searched
    ("Pourquoi SRV-PROD01 ne répond plus ?", [], []),  # a name no reference knows stays here
])
def test_something_to_explain_is_searched_by_its_public_names(isolated, q, rfcs, web):
    steps = []
    research(q, analyse(q, tools=FR), FR, max_sources=5, network=False, web_queries=1, on_step=steps.append)
    started = [x for x in steps if x["state"] == "start"]
    assert [x["what"] for x in started if x["kind"] == "rfc"] == rfcs
    assert [x["what"] for x in started if x["kind"] == "web"] == web


def test_named_identifiers_are_always_looked_up(isolated):
    q = "Explique le RFC 6762"
    steps = []
    research(q, analyse(q, tools=FR), FR, max_sources=5, network=False, on_step=steps.append)
    assert [x["what"] for x in steps if x["state"] == "start"] == ["RFC 6762"]


@pytest.mark.parametrize("q,sent", [
    ("Dois-je fermer le port 445 ?", {"smb", "smb port", "smb security advisory"}),
    ("Le port 9200 est ouvert, c'est grave ?",
     {"elasticsearch", "elasticsearch port ouvert", "elasticsearch security advisory"}),
    ("C'est quoi le port 9200 ?", {"elasticsearch port"}),  # not about security: a web search, no flaw lookup
    ("Mon scan montre 22, 80, 443, 3306 et 6379 ouverts, c'est grave ?", set()),  # scan output stays here
    ("SSH-2.0-OpenSSH_9.6 sur le port 22, c'est grave ?", set()),  # a banner stays here
])
def test_a_port_asked_about_is_looked_up_by_its_public_name(isolated, q, sent):
    steps = []
    research(q, analyse(q, tools=FR), FR, max_sources=5, network=False, web_queries=2, on_step=steps.append)
    whats = {x["what"] for x in steps if x["state"] == "start"}
    assert whats == sent
    assert not any(any(c.isdigit() for c in w) for w in whats)  # never the port number
