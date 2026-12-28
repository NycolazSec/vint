"""Agreement by content (vint/agree.py), abstention on disagreement, traces.

The answers below are written for these tests only: never train on them."""
import json
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint import agree, family, reasoning, trace, verify  # noqa: E402
from vint.cli import conclusion  # noqa: E402
from vint.tools import Tools  # noqa: E402

FR = Tools("fr")
Q = "Le port 9200 est ouvert, c'est grave ?"
CARD = FR.port(9200)


def seg(text, card=True):
    return ([{"call": "port(9200)"}, {"result": CARD}] if card else []) + [{"text": text}]


def s(text, card=True, q=Q):
    return agree.summary(seg(text, card), q, FR)


SAME = [
    "Oui, c'est grave : Elasticsearch ne doit jamais être exposé, le risque est critique. Ferme le port au pare-feu.",
    "C'est sérieux. Elasticsearch exposé sur Internet, risque critique : il ne doit jamais être exposé, bloque-le.",
    "Elasticsearch répond sur ce port. Risque critique s'il est joignable : il ne doit jamais être exposé, filtre-le.",
]


def test_wordings_of_one_idea_agree():
    sums = [s(t) for t in SAME]
    assert agree.support(sums) == [3, 3, 3]


def test_opposite_verdicts_disagree():
    a = s(SAME[0])
    assert agree.conflict(a, s("Pas grave : Elasticsearch est un service sans danger, le risque est faible."))
    assert agree.conflict(a, s("Je ne sais pas ce qui écoute sur ce port."))
    assert agree.conflict(a, s("Elasticsearch peut rester public sur Internet, aucun souci, risque critique."))


def test_another_service_disagrees():
    a = s(SAME[0])
    assert agree.conflict(a, s("Oui, c'est grave : MongoDB ne doit jamais être exposé, le risque est critique."))


def test_an_answer_naming_nothing_does_not_agree_with_one_that_does():
    assert agree.conflict(s(SAME[0]), s("Etat (2013) s'usurpe : pas de question, pas d'outil.", card=False))


def test_the_question_s_own_port_does_not_count():
    a, b = s(SAME[0]), s(SAME[1])
    assert ("port", "9200") not in a["facts"] and not agree.conflict(a, b)


def tries_of(texts, card=True):
    out = []
    for t in texts:
        segs = seg(t, card)
        rep = verify.check(Q, segs, FR)
        out.append(reasoning.Try(segs, conclusion(segs), -0.2, 1.0, rep, 1.0, 10, "high", 0.5,
                                 agree.summary(segs, Q, FR)))
    return out


SPLIT = [  # nine tries, no three of which say the same thing
    "Oui, c'est grave : Elasticsearch ne doit jamais être exposé, le risque est critique.",
    "Pas grave : Elasticsearch est sans danger ici, le risque est faible.",
    "Je ne sais pas ce qui écoute sur ce port.",
    "C'est MongoDB, une base de données : risque élevé.",
    "C'est Kibana, l'interface web, risque faible.",
    "C'est Redis, un cache en mémoire.",
    "C'est MySQL, la base de données relationnelle.",
    "Je ne connais pas ce port.",
    "C'est un serveur SSH, rien d'inquiétant.",
]


def decide(tries, profile, level, legacy=False):
    return reasoning._decide(tries, [], Q, family.get(profile), level, "fr", family.LEVELS[level], 9.0, None, 0,
                             legacy=legacy)


def test_ultra_does_not_answer_when_its_tries_disagree():
    tries = tries_of(SPLIT)
    assert max(agree.support([x.content for x in tries])) < 3
    res = decide(tries, "zenith", "ultra")
    text = " ".join(x["text"] for x in res.segs if "text" in x)
    assert res.status == "cannot_confirm" and "je préfère ne pas répondre" in text
    assert "Elasticsearch [elasticsearch]" in text  # only what is verified: the card
    old = decide(tries, "zenith", "ultra", legacy=True)
    assert old.status != "cannot_confirm" and old.agree == 9  # the old way: same tool called, so all "agree"


def test_ultra_answers_when_nine_wordings_say_the_same():
    texts = SAME * 3
    res = decide(tries_of(texts), "zenith", "ultra")
    assert res.status == "verified" and res.agree == 9 and len(res.agreeing) == 9
    res = decide(tries_of(texts, card=False), "zenith", "ultra")
    assert res.agree == 9
    old = decide(tries_of(texts, card=False), "zenith", "ultra", legacy=True)
    assert old.agree == 3  # no tool: the first eight words, so 3 groups of 3


def test_high_says_it_is_unsure_even_when_a_tool_answered():
    res = decide(tries_of(SPLIT[:5]), "astral", "high")
    assert res.status == "unsure" and "ne s'accordent pas" in " ".join(x["text"] for x in res.segs if "text" in x)


def test_decide_again_takes_the_old_way_on_the_same_tries():
    res = decide(tries_of(SAME * 3, card=False), "zenith", "ultra")
    old = reasoning.decide_again(res, Q, family.get("zenith"), legacy=True)
    assert old.tries is res.tries and old.agree == 3 and res.agree == 9


def test_a_trace_is_written_for_this_user_only(tmp_path, monkeypatch):
    p = tmp_path / "traces.jsonl"
    monkeypatch.setenv("VINT_TRACES", str(p))
    res = decide(tries_of(SAME * 3), "zenith", "ultra")
    trace.save(res, Q, "test", why=["chosen by hand"], steps=[{"state": "done", "kind": "nvd_cve", "what": "x"}])
    rec = json.loads(p.read_text().splitlines()[-1])
    assert rec["question"] == Q and rec["status"] == "verified" and len(rec["tries"]) == 9
    assert rec["tries"][0]["states"]["verdict"]["stance"] == "danger" and rec["lookups"][0]["kind"] == "nvd_cve"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_no_trace_when_turned_off(tmp_path, monkeypatch):
    monkeypatch.setenv("VINT_TRACES", "off")
    monkeypatch.setattr(trace, "path", lambda: str(tmp_path / "never.jsonl"))
    trace.save(decide(tries_of(SAME), "nova", "medium"), Q, "test")
    assert not (tmp_path / "never.jsonl").exists()


class TokBrain:  # only what rfc_cards reads: the tokenizer and the context
    def __init__(self, context=1024):
        from types import SimpleNamespace
        from tokenizers import Tokenizer
        self.tok = Tokenizer.from_file(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                    "vint", "data", "tokenizer.json"))
        self.c = SimpleNamespace(context=context)


def test_a_protocol_to_explain_comes_with_the_rfc_that_defines_it():
    cards = reasoning.rfc_cards(TokBrain(), FR, [], "c'est quoi VXLAN ?", None, "high")
    assert cards[0] == {"call": "rfc(7348)"} and "VXLAN" in cards[1]["result"]
    assert reasoning.rfc_cards(TokBrain(), FR, [], Q, None, "high") == []  # a port question: its card, not an RFC
    assert reasoning.rfc_cards(TokBrain(), FR, [], "c'est quoi VXLAN ?", "report", "high") == []


def test_the_rfc_cards_never_push_the_system_prompt_out():
    long = [{"user": "x " * 300}, {"assistant": [{"text": "y " * 300}]}]
    assert reasoning.rfc_cards(TokBrain(), FR, long, "c'est quoi ce protocole ? MP-BGP EVPN-VXLAN", None, "high") == []
    two = reasoning.rfc_cards(TokBrain(), FR, [], "c'est quoi ce protocole ? MP-BGP EVPN-VXLAN", None, "high")
    assert [x["call"] for x in two if "call" in x] == ["rfc(4271)", "rfc(7432)"]


def test_a_port_the_dictionary_backs_is_verified():
    q = "c'est quoi BGP ?"
    r = verify.check(q, [{"text": "BGP échange les routes entre réseaux, sur le port 179/tcp."}], FR)
    assert ("port", "179") in r.verified and not r.hard
    r = verify.check(q, [{"text": "Redis écoute sur le port 179/tcp."}], FR)
    assert ("port", "179") in r.hard


def test_a_lone_try_does_not_outweigh_a_group_that_agrees():
    q = "c'est quoi ce protocole ? BGP"
    group = "BGP-4 relie les systèmes autonomes d'Internet et échange leurs routes ; il écoute sur le port 4444/tcp."
    lone = "Un routeur choisit la route par défaut : Dovecot et ses deux domaines."
    out = []
    for t in [lone] + [group] * 7 + ["Le modèle OSI découpe le réseau en sept couches."]:
        segs = [{"text": t}]
        out.append(reasoning.Try(segs, conclusion(segs), -0.2, 1.0, verify.check(q, segs, FR), 1.0, 10, "high", 0.5,
                                 agree.summary(segs, q, FR)))
    assert out[1].report.hard and not out[0].report.hard  # the group says something unverified, the lone try not
    res = reasoning._decide(out, [], q, family.get("zenith"), "ultra", "fr", family.LEVELS["ultra"], 9.0, None, 0)
    text = " ".join(x["text"] for x in res.segs if "text" in x)
    assert res.status == "cannot_confirm" and res.agree == 7 and "La plupart de mes essais (7 sur 9)" in text
    res = reasoning._decide(out, [], q, family.get("astral"), "high", "fr", family.LEVELS["high"], 9.0, None, 0)
    assert res.kept in range(1, 8) and res.status == "unconfirmed"
    # asked about MP-BGP EVPN-VXLAN, the same BGP-4 text answers nothing about EVPN-VXLAN: Vint says so
    q = "c'est quoi ce protocole ? MP-BGP EVPN-VXLAN"
    for x in out:
        x.report = verify.check(q, x.segs, FR)
        x.content = agree.summary(x.segs, q, FR)
    res = reasoning._decide(out, [], q, family.get("zenith"), "ultra", "fr", family.LEVELS["ultra"], 9.0, None, 0)
    text = " ".join(x["text"] for x in res.segs if "text" in x)
    assert res.status == "cannot_confirm" and "EVPN-VXLAN" in text and "BGP-4" not in text


# --- the question the user asked (2026-12-23), with tries written for this test only: never train on them
MH = "c'est quoi le protocole Multihoming All-Active ?"
MH_TRIES = [
    ("Le NAT traduit les adresses privées en adresses publiques, sur le port 443 ; voir le RFC 6598.", False),
    ("Le NAT traduit les adresses privées en une adresse publique, le port 443 reste ouvert ; RFC 6598.", False),
    ("Je n'ai pas réussi à répondre.", True),
    ("Le NAT traduit les adresses privées en adresses publiques (port 443, RFC 6598).", False),
    ("Un hub répète les trames sur tous ses ports, un switch les envoie au bon port.", False),
    ("Je n'ai pas réussi à répondre.", True),
    ("Le modèle OSI compte sept couches, de la couche physique à la couche application.", False),
    ("Un hub répète les trames sur tous ses ports ; un switch apprend les adresses MAC.", False),
    ("Je n'ai pas réussi à répondre.", True),
]


def mh_tries(texts=MH_TRIES):
    out = []
    for t, failed in texts:
        segs = [{"text": t}]
        out.append(reasoning.Try(segs, conclusion(segs), -0.2 - (100 if failed else 0), 1.0,
                                 verify.check(MH, segs, FR), 1.0, 10, "high", 0.5, agree.summary(segs, MH, FR)))
    return out


class WebOnly:
    """A research that found web results and no official source."""
    facts, sources, contradictions, web_note = [], [], [], ()
    shown = True

    def __init__(self):
        self.web = [1]

    def digest(self, lang, web=True, snippets=False):
        return "Recherche web (SearXNG local ; résultats non vérifiés) :\n[W1] EVPN All-Active Multihoming"

    def web_digest(self, lang):
        return self.digest(lang, snippets=True) + "\n    « l'extrait du résultat »"


def test_an_answer_that_never_names_the_subject_is_off_topic():
    rep = verify.check(MH, [{"text": "Un hub répète les trames sur tous ses ports."}], FR)
    assert ("off_topic", "Multihoming") in rep.soft
    rep = verify.check(MH, [{"text": "En EVPN, le multihoming all-active laisse plusieurs PE actifs à la fois."}], FR)
    assert not [x for x in rep.soft if x[0] == "off_topic"]


def test_the_multihoming_question_is_not_answered_with_nonsense():
    tries = mh_tries()
    res = reasoning._decide(tries, [], MH, family.get("zenith"), "ultra", "fr", family.LEVELS["ultra"], 9.0,
                            None, 0)
    text = " ".join(x["text"] for x in res.segs if "text" in x)
    assert res.status == "cannot_confirm" and "hub" not in text and "NAT" not in text
    assert "Multihoming" in text and "outils locaux n'en parlent pas" in text
    res = reasoning._decide(mh_tries(), [], MH, family.get("zenith"), "ultra", "fr", family.LEVELS["ultra"], 9.0,
                            WebOnly(), 0)
    text = " ".join(x["text"] for x in res.segs if "text" in x)
    assert res.status == "cannot_confirm" and "aucune source officielle" in text
    assert "[W1] EVPN All-Active Multihoming" in text and "l'extrait du résultat" in text  # the search is shown
    res = reasoning._decide(mh_tries(), [], MH, family.get("astral"), "high", "fr", family.LEVELS["high"], 9.0,
                            None, 0)
    assert res.status != "ok" and res.status != "verified"  # below ultra: said to be unconfirmed


def test_failed_tries_count_against_a_small_group():
    two = [("En EVPN, le multihoming all-active garde plusieurs liens actifs vers plusieurs PE.", False)] * 2
    tries = mh_tries(two + [("Je n'ai pas réussi à répondre.", True)] * 4)
    res = reasoning._decide(tries, [], MH, family.get("zenith"), "ultra", "fr", family.LEVELS["ultra"], 9.0, None, 0)
    assert res.status == "cannot_confirm" and "2 sur 6" in " ".join(x["text"] for x in res.segs if "text" in x)


def test_only_public_words_may_be_searched():
    from vint.online.privacy import public_terms
    for q, out in (
            (MH, ["protocole", "Multihoming", "All-Active"]),
            ("Pourquoi SRV-PROD01 ne répond plus depuis 192.168.1.20 ?", ["répond"]),
            ("Mon collègue Jean Dupont dit que le chiffrement TLS est lent", ["chiffrement", "TLS"]),
            ("Jon dit que BGP est lent", ["BGP"]),  # a first name found in a single RFC title stays here
            ("je modifie /etc/ssh/sshd_config pour OpenSSH 8.9p1", ["OpenSSH"]),
            ("écris à prenom.nom@example.com depuis srv01.example.com", []),
            ("c'est quoi « Proxmox » ?", ["Proxmox"]),
            ("Explique CVE-2024-6387 et le RFC 793", []),
    ):
        assert public_terms(q, FR) == out, q


def test_auto_with_internet_picks_a_profile_that_searches():
    c, _ = family.choose("auto", "auto", "salut", tools=FR, online=True)
    assert c.profile.online.get("allowed")
    c, _ = family.choose("auto", "auto", "salut", tools=FR, online=False)
    assert c.profile.id in ("spark", "pulse", "nova", "astral", "zenith")


def test_a_piece_of_a_name_is_never_searched():
    from vint.online.privacy import public_terms
    assert public_terms("Pourquoi srv_config refuse Redis ?", FR) == ["Redis"]
    assert public_terms("why does config_redis_prod exist?", FR) == []
