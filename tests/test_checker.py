"""The checker lets correct explanations through in any wording, and proves nothing by itself."""
import json
import os

import pytest

from vint import claims, describes, rag
from vint.tools import Tools
from vint.understand import understand

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FR = Tools("fr")
pytestmark = pytest.mark.skipif(not rag.available(), reason="the document index is not built")


def check(q, text, passages=()):
    return claims.check_answer(text, understand(q, tools=FR), list(passages), FR.rfcs, set(), q)


def test_a_sentence_that_goes_on_is_not_off_the_subject():
    ch = check("Comment fonctionne OSPF ?", "OSPF fait circuler l'état des liens entre les routeurs. Chacun reconstruit le "
               "plan complet, puis calcule lui-même le trajet le moins cher.")
    assert ch.off_topic == 0 and ch.passed()


def test_a_sentence_with_a_subject_of_its_own_is_off_the_subject():
    ch = check("À quoi sert ARP ?", "ARP trouve l'adresse MAC d'une machine. Kerberos délivre des tickets. "
               "PostgreSQL et MySQL stockent des tables.")
    assert ch.off_topic >= 0.33


def test_advice_nobody_asked_for_is_off_the_subject():
    """A real answer of the model (2026-12-24)."""
    text = ("IS-IS : protocole à état de lien, chaque routeur a la carte complète, par défaut. Il ne doit pas être exposé sur "
            "Internet : risque moyen s'il l'est. Pourquoi : Les protocoles industriels n'ont pas d'authentification ; quiconque "
            "atteint le port peut lire ou modifier l'état d'équipements physiques. De plus, le protocole circule en clair : "
            "identifiants et données sont lisibles sur le réseau. À faire : Gardez les réseaux de contrôle isolés d'Internet.")
    assert not check("Comment fonctionne IS-IS ?", text).passed()


def test_the_subject_s_name_proves_nothing():
    passage = ("doc", "", "This document defines the transport of SNMP messages over various protocols.")
    ch = check("À quoi sert SNMP ?", "SNMP sert à envoyer du courrier entre serveurs.", [passage])
    assert ch.counts["confirmed"] == 0


def test_a_denial_is_not_confirmed_by_the_statement_it_denies():
    passage = ("doc", "", "SSH ouvre une session chiffrée sur une machine distante.")
    yes = check("À quoi sert SSH ?", "SSH ouvre une session chiffrée sur une machine distante.", [passage])
    no = check("À quoi sert SSH ?", "SSH ouvre une session sur une machine distante sans être chiffrée.", [passage])
    assert yes.counts["confirmed"] == 1 and no.counts["confirmed"] == 0


def test_swapped_roles_are_not_confirmed():
    passage = ("doc", "", "TCP vérifie les données reçues et renvoie les segments perdus. UDP envoie sans garantie.")
    q = "Quelle est la différence entre TCP et UDP ?"
    right = check(q, "TCP vérifie les données reçues et renvoie les segments perdus.", [passage])
    wrong = check(q, "UDP vérifie les données reçues et renvoie les segments perdus.", [passage])
    assert right.counts["confirmed"] == 1 and wrong.counts["confirmed"] == 0


def test_the_description_of_another_protocol_is_recognised():
    text = "attribue automatiquement une adresse IP, un masque et une passerelle à chaque station qui démarre, par un bail"
    assert describes.other_subject(f"SNMP {text}.", "SNMP", "", FR.rfcs)
    assert not describes.other_subject(f"DHCP {text}.", "DHCP", "", FR.rfcs)


def test_an_answer_does_not_repeat_the_wrong_idea_of_the_question():
    from vint import premise
    q = "Pourquoi OSPF utilise-t-il le port TCP 179 ?"
    found = premise.check(q, understand(q, tools=FR), FR, "fr")
    say = lambda text: claims.check_answer(text, understand(q, tools=FR), [], FR.rfcs, set(), q, found).counts["contradicted"]
    assert say("En fait, OSPF n'utilise pas UDP : il fonctionne sur TCP, port 179/tcp par défaut.") == 1
    assert say("OSPF n'utilise pas le port 179 : il est transporté directement dans IP.") == 0
    assert say("Le port 179 est celui de BGP, pas celui d'OSPF.") == 0


def test_an_answer_that_never_names_its_subject_does_not_pass():
    text = ("Un concentrateur répète tout ce qui arrive sur un port vers tous les autres. Un commutateur apprend l'adresse MAC "
            "de chaque trame et l'envoie vers le bon port. Un routeur relie des réseaux différents.")
    assert not check("Comment fonctionne le spanning tree (STP) ?", text).passed()


def test_correct_explanations_pass_and_wrong_ones_are_never_called_verified():
    from vint import reasoning
    for name in ("checker.jsonl", "checker2.jsonl"):
        rows = [json.loads(x) for x in open(os.path.join(ROOT, "eval", name), encoding="utf-8")]
        passed = 0
        for x in rows:
            t = Tools(x["lang"])
            u = understand(x["question"], [], t)
            ev = reasoning.gather_evidence(u, t, None, x["lang"])
            docs = list(ev.passages()) if ev else []
            passed += claims.check_answer(x["right"], u, docs, t.rfcs, set(), x["question"]).passed()
            bad = claims.check_answer(x["wrong"], u, docs, t.rfcs, set(), x["question"])
            assert not (bad.passed() and bad.claims and bad.support >= 0.6 and bad.answers), x["id"]
        assert passed >= 0.85 * len(rows), name
