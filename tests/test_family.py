"""The model family: profiles, reasoning levels, the reading of a question,
the checks of an answer and the choice between tries (no model needed)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint import family, reasoning, resources, verify  # noqa: E402
from vint.tools import Tools  # noqa: E402

FR, EN = Tools("fr"), Tools("en")


def test_five_profiles_share_the_weights():
    p = family.profiles()
    assert list(p) == ["spark", "pulse", "nova", "astral", "zenith"]
    assert all(x.shared_weights and x.weights is None for x in p.values())
    assert [x.default_level for x in p.values()] == ["minimal", "low", "medium", "high", "ultra"]
    assert p["spark"].cap("ultra") == "low" and p["zenith"].cap("ultra") == "ultra"
    assert not p["spark"].online["allowed"] and not p["pulse"].online["allowed"]
    assert p["nova"].online["max_sources"] < p["astral"].online["max_sources"] < p["zenith"].online["max_sources"]
    assert p["zenith"].online["contradictions"] and not p["astral"].online["contradictions"]


def test_levels_really_differ():
    tries = [len(family.LEVELS[k]["tries"]) for k in family.LEVEL_ORDER]
    tools = [family.LEVELS[k]["max_tools"] for k in family.LEVEL_ORDER]
    assert tries == sorted(tries) and tries[0] == 1 and tries[-1] == 9
    assert tools == sorted(tools)
    assert family.LEVELS["low"]["retry"] and not family.LEVELS["minimal"]["retry"]
    assert family.LEVELS["ultra"]["abstain"] and not family.LEVELS["high"]["abstain"]
    assert family.EFFORT_TO_LEVEL == {"low": "low", "medium": "medium", "high": "high", "max": "ultra"}


def test_intent_reading():
    cases = {
        "close": ["Je peux fermer le port 6379 ?", "on peut couper le 3306 sans souci ?", "faut-il bloquer le 23",
                  "Can I close port 8080?", "should I disable telnet on 23"],
        "secure": ["Comment sécuriser le port 22 ?", "comment protéger mon redis", "que faire pour le 5432 ?",
                   "How do I harden SSH on 22?", "what should I do about port 3389"],
        "judge": ["Le port 6379 ouvert, c'est grave ?", "c risqué le 11211 ?", "Is port 9200 dangerous?",
                  "should I worry about 27017"],
        "what": ["C'est quoi le port 5432 ?", "à quoi sert le 1883", "What runs on port 9100?", "port 25565 ?"],
        "thanks": ["merci !", "thanks a lot"],
    }
    for want, qs in cases.items():
        for q in qs:
            assert family.intent_of(q) == want, (q, family.intent_of(q))


def test_analysis_reads_ports_not_years_or_addresses():
    a = family.analyse("Mon serveur 192.168.1.20 a la CVE-2024-6387 sur OpenSSH 9.6 depuis 2024, port 22 ?", tools=FR)
    assert a.cves == ["CVE-2024-6387"] and a.versions == ["9.6"] and a.ports == [22]
    assert a.addresses == ["192.168.1.20"]
    assert family.analyse("port 47231 ?", tools=FR).unknown_ports == [47231]


def test_auto_model_and_level_are_independent():
    c, a = family.choose("auto", None, "C'est quoi le port 22 ?", tools=FR)
    assert c.profile.id == "spark" and c.level == "minimal"
    c, a = family.choose("auto", None, "La CVE-2024-6387 touche OpenSSH 9.6 ? Vérifie les sources.", tools=FR)
    assert c.profile.id == "zenith"
    c, _ = family.choose("auto", "ultra", "C'est quoi le port 22 ?", tools=FR)
    assert c.level == "ultra" and c.profile.allows("ultra")  # an explicit level raises the profile just enough
    c, _ = family.choose("spark", "ultra", "C'est quoi le port 22 ?", tools=FR)
    assert c.profile.id == "spark" and c.level == "low"  # an explicit profile keeps its ceiling
    c, _ = family.choose("nova", "auto", "La CVE-2024-6387 est grave ?", tools=FR)
    assert c.level == "high"


def test_time_budget_lowers_the_level():
    c, _ = family.choose("zenith", None, "Le port 6379 est grave ?", tools=FR, max_time=40, seconds_per_try=5.5)
    assert c.level == "high" and len(family.LEVELS[c.level]["tries"]) * 5.5 <= 40
    c, _ = family.choose("zenith", None, "Le port 6379 est grave ?", tools=FR, max_time=40, seconds_per_try=2.5)
    assert c.level == "ultra"


def seg(text, result=None, call="port(6379)"):
    out = []
    if result is not None:
        out += [{"call": call}, {"result": result}]
    return out + [{"text": text}]


REDIS = FR.port(6379)


def test_verify_accepts_what_the_tools_said():
    r = verify.check("Le port 6379 ?", seg("Le port 6379/tcp correspond à Redis : risque critique s'il est exposé.",
                                           REDIS), FR)
    assert not r.hard and r.grounded and ("port", "6379") in r.verified and ("risk_ok", "") in r.verified


def test_verify_catches_invented_facts():
    r = verify.check("Le port 6379 ?", seg("Le port 6380/tcp correspond à Redis, voir CVE-2099-0001 "
                                           "et https://example.org/x.", REDIS), FR)
    assert ("port", "6380") in r.hard and ("cve", "CVE-2099-0001") in r.hard and ("link", "https://example.org/x") in r.hard
    r = verify.check("Le port 47231 ?", seg("C'est sûrement Redis.", FR.port(47231), "port(47231)"), FR)
    assert any(k == "service_unknown" for k, _ in r.hard)
    r = verify.check("Le port 6379 ?", seg("Redis : risque faible s'il est exposé.", REDIS), FR)
    assert any(k == "risk" for k, _ in r.hard)
    r = verify.check("Le port 6379 ?", seg("Redis peut rester public sur Internet.", REDIS), FR)
    assert any(k == "exposure" for k, _ in r.hard)


def test_verify_flags_a_cve_left_unanswered():
    r = verify.check("La CVE-2024-6387 touche OpenSSH ?", seg("OpenSSH est un serveur SSH."), FR)
    assert ("off_topic", "CVE-2024-6387") in r.soft
    assert verify.label(("off_topic", "CVE-2024-6387"), "fr") == "la réponse ne traite pas CVE-2024-6387"


def test_agreement_never_beats_verification():
    """Two tries agree on an invented port, one is verified: the verified one is kept."""
    p = family.get("nova")
    wrong = seg("Le port 6380/tcp correspond à Redis.", REDIS)
    right = seg("Le port 6379/tcp correspond à Redis.", REDIS)
    tries = []
    for segs, sure in ((wrong, -0.1), (wrong, -0.1), (right, -0.5)):
        rep = verify.check("Le port 6379 ?", segs, FR)
        tries.append(reasoning.Try(segs, "port(6379)", sure, 1.0, rep, 1.0, 10, "medium", 0.0))
    res = reasoning._decide(tries, [], "Le port 6379 ?", p, "medium", "fr", family.LEVELS["medium"], 3.0, None, 0)
    assert res.kept == 2 and res.status == "verified"


def test_ultra_abstains_with_verified_data_only():
    p = family.get("zenith")
    wrong = seg("Le port 6380/tcp correspond à Redis.", REDIS)
    tries = [reasoning.Try(wrong, "x", -0.1, 1.0, verify.check("Le port 6379 ?", wrong, FR), 1.0, 10, "high", 0.0)] * 3
    res = reasoning._decide(tries, [], "Le port 6379 ?", p, "ultra", "fr", family.LEVELS["ultra"], 3.0, None, 0)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    assert res.status == "cannot_confirm" and "6380" not in text and "Redis [redis]" in text
    res = reasoning._decide(tries, [], "Le port 6379 ?", family.get("nova"), "medium", "fr",
                            family.LEVELS["medium"], 3.0, None, 0)
    assert res.status == "unconfirmed" and "Vérifie-la" in " ".join(s["text"] for s in res.segs if "text" in s)


def test_training_is_detected_and_left_alone():
    ps = ("  101 /usr/bin/python training/train.py pretrain --out runs/x\n"
          "  102 caffeinate -ims .venv/bin/python training/train.py pretrain --out runs/x\n"
          "  103 /bin/zsh\n")
    found = resources.training_processes(ps)
    assert [pid for pid, _ in found] == [101]
    assert resources.training_processes("  7 vim notes.txt\n") == []


def test_timing_is_remembered(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert resources.seconds_per_try("numpy") == resources.DEFAULT_SECONDS["numpy"]
    resources.record_try("numpy", 10.0)
    assert abs(resources.seconds_per_try("numpy") - 10.0) < 1e-6
    resources.record_try("numpy", 0.0)
    assert abs(resources.seconds_per_try("numpy") - 8.0) < 1e-6


def test_a_cve_year_is_not_a_request_for_news():
    _, a = family.choose("auto", None, "OpenSSH 9.6 est-il touché par CVE-2024-6387 ?", tools=FR)
    assert not any("recent" in r for r in a.reasons)
    _, a = family.choose("auto", None, "Quelles failles récentes sur Redis en 2026 ?", tools=FR)
    assert any("recent" in r for r in a.reasons)


def test_ssh_or_vpn_as_advice_is_not_a_claim():
    segs = [{"call": "port(9090)"}, {"result": FR.port(9090)},
            {"text": "Le port 9090/tcp correspond à Prometheus. Passez par un tunnel SSH ou un VPN pour le consulter."}]
    r = verify.check("Le 9090 est ouvert, c'est grave ?", segs, FR)
    assert not r.soft and not r.hard
    segs[-1] = {"text": "Le port 9090/tcp correspond à SSH."}  # a claim about the port: still flagged
    r = verify.check("Le 9090 est ouvert, c'est grave ?", segs, FR)
    assert ("service", "ssh") in r.soft


def test_a_cve_is_not_a_service():
    bad = "Oui, c'est sérieux : CVE-2024-6387 ne devrait jamais être joignable depuis Internet (risque élevé)."
    r = verify.check("OpenSSH 9.6 est-il touché par CVE-2024-6387 ?", [{"text": bad}], FR)
    assert ("cve_as_service", "CVE-2024-6387") in r.hard
    good = "CVE-2024-6387 is exploitable when sshd is reachable from the Internet."
    assert not verify.check("Is OpenSSH 9.6 affected by CVE-2024-6387?", [{"text": good}], EN).hard
    scan = "Je ne peux pas scanner CVE-2024-6387 : aucune cible ne m'a été autorisée."
    assert ("cve_as_service", "CVE-2024-6387") in verify.check("OpenSSH 9.6 et CVE-2024-6387 ?", [{"text": scan}], FR).hard


def test_an_rfc_number_must_come_from_somewhere():
    segs = [{"text": "C'est OpenSSH 9.6 (RFC 9050) qui est l'outil."}]
    assert ("rfc", "9050") in verify.check("OpenSSH 9.6 et CVE-2024-6387 ?", segs, FR).soft
    assert ("rfc", "9050") in verify.check("OpenSSH 9.6 et CVE-2024-6387 ?", segs, FR, strict_versions=True).hard
    assert ("rfc", "793") in verify.check("Que dit la RFC 793 ?", [{"text": "La RFC 793 définit TCP."}], FR).verified


def test_a_port_iana_assigns_is_never_called_unassigned():
    # neither is in every system's /etc/services
    for fmt in (1, 2):
        t = Tools("en", fmt=fmt)
        assert "coap" in t.call("port(5683)") and "otv" in t.call("port(8472)")
        assert "no known service" in t.call("port(48123)")


def test_json_gives_the_extracts_never_the_try_turned_down():
    from types import SimpleNamespace as NS

    from vint.premise import Correction, Premises
    from vint.run_family import to_json
    bad = NS(segs=[{"call": "port(1)", "result": ""}, {"text": "A wrong answer."}],
             report=verify.check("q", [{"text": "A wrong answer."}], Tools("en")))
    premises = Premises([Correction("rfc", "RFC 1 is about something else.", "RFC index")])
    choice = NS(profile=family.get("astral"), level="high", why=[])
    plan = NS(backend="mlx", quiet=False)
    res = reasoning.Result(segs=[{"text": premises.text("en")}, {"text": "“A quoted extract.” [1]"}], status="sourced",
                           profile="astral", level="high", tries=[bad], lang="en", premises=premises)
    j = to_json("q", choice, None, res, plan, "en")
    assert j["answer"] == "“A quoted extract.” [1]" and j["notes"] == [premises.text("en")] and j["calls"] == []
    back = reasoning.Result(segs=[{"text": "Which one do you mean?"}], status="clarify", profile="astral", level="high",
                            lang="en")
    j = to_json("q", choice, None, back, plan, "en")
    assert j["status"] == "unsure" and j["answer"] == "Which one do you mean?" and j["notes"] == []


def test_a_name_iana_never_gave_is_a_contradiction():
    def hard(lang, text):
        t = Tools(lang)
        found = verify.check("port 2066 ?", [{"call": "port(2066)", "result": t.call("port(2066)")}, {"text": text}], t).hard
        return [x for x in found if x[0] in ("iana", "assigned")]
    assert ("iana", "engine") in hard("en", 'The IANA registry assigns port 2066/tcp to "engine". Check it.')
    assert ("iana", "engine") in hard("fr", "Le registre IANA attribue le port 2066/tcp à « engine ». À vérifier.")
    assert not hard("en", 'The IANA registry assigns port 2066/tcp to "aura". Check it.')
    assert not hard("fr", "Le registre IANA attribue le port 2066/tcp à « aura ». À vérifier.")
    assert ("assigned", "5683/tcp") in hard("en", "No known service uses port 5683/tcp: close it.")
    assert ("assigned", "22/tcp") in hard("fr", "Aucun service connu n'utilise le port 22/tcp.")
    assert not hard("en", "No known service uses port 48123/tcp: close it.")
