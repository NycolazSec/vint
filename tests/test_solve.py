"""Exercises are computed (vint/solve), never written by the model, and a wrong answer is worse than none."""
import json
import os
import random
import time
from fractions import Fraction

import pytest

from vint import family, reasoning, run_family
from vint.solve import solve
from vint.tools import Tools

HERE = os.path.join(os.path.dirname(__file__), "..")


def value(question, history=()):
    r = solve(question, history)
    assert r is not None, question
    return r.value


@pytest.mark.parametrize("question,expected", [
    ("1 + 1", 2), ("Combien font 1 + 1 ?", 2), ("deux plus trois", 5), ("7 x 8", 56), ("2 + 3 × 4", 14), ("(2 + 3) × 4", 20),
    ("0,1 + 0,2", Fraction(3, 10)), ("1/3 + 1/6", Fraction(1, 2)), ("2^10", 1024), ("√144", 12), ("-3 - -5", 2), ("10 / 4", Fraction(5, 2)),
    ("What is 12 times 12?", 144), ("25 % de 80", 20), ("Résous 2x + 3 = 11", 4), ("Combien de minutes dans 3 heures ?", 180),
])
def test_elementary(question, expected):
    assert value(question) == expected


def test_random_operations_are_exact():
    rng = random.Random(20261224)

    def tree(depth):
        if depth == 0 or rng.random() < .25:
            n = rng.randint(0, 99)
            return str(n), Fraction(n), 4
        (a, va, pa), (b, vb, pb), op = tree(depth - 1), tree(depth - 1), rng.choice("+-×/")
        if op == "/" and vb == 0:
            op = "+"
        level = 1 if op in "+-" else 2
        left = f"({a})" if pa < level else a
        right = f"({b})" if pb < level or pb == level and op in "-/" else b
        return f"{left} {op} {right}", {"+": va + vb, "-": va - vb, "×": va * vb, "/": va / vb if vb else 0}[op], level

    for _ in range(400):
        text, expected, _ = tree(3)
        if any(c in text for c in "+-×/"):
            assert value(text) == expected, text


@pytest.mark.parametrize("question", [
    "__import__('os').system('true')", "eval('1+1')", "9**9**9**9", "(" * 5000 + "1" + ")" * 5000, "1" * 30000, "2^(2^(2^100))", "10^1000000000",
    "().__class__.__bases__[0]", "exec(open('/etc/passwd').read()) + 1",
])
def test_no_code_runs_and_nothing_blocks(question):
    t = time.time()
    solve(question)
    assert time.time() - t < 1


def test_division_by_zero_is_said():
    r = solve("5 / 0")
    assert r is not None and r.value is None and "z" in r.text.lower()


@pytest.mark.parametrize("question", [
    "C'est quoi le port 443 ?", "443 ?", "bonjour", "kesako le 5601", "Pourquoi le port 22 est-il dangereux ?", "CVE-2024-6387, c'est grave ?",
    "Quelle est la différence entre TCP et UDP ?", "OpenSSH 9.6 est-il vulnérable ?", "RFC 9110", "c'est quoi un /24", "Comment fonctionne IS-IS ?",
])
def test_what_is_not_an_exercise_goes_to_the_model(question):
    assert solve(question) is None


def test_a_number_left_aside_blocks_the_answer():
    # one price is used, the other would be ignored: no answer rather than a wrong one
    r = solve("J'achète 3 stylos à 2 € et un cahier dont j'ai oublié le prix, avec un bon de 7 points. Combien je paie ?")
    assert r is None or r.missing


def test_missing_data_is_asked_for():
    r = solve("Combien de temps pour transférer 10 Go ?")
    assert r.missing and r.statements[0].origin == "UNKNOWN"


def test_every_statement_has_an_origin():
    r = solve("Trois routeurs A, B et C en triangle : A-B coûte 10, B-C 10, A-C 50. Quel chemin de A vers C ? Et si B-C tombe ?")
    assert {s.origin for s in r.statements} <= {"USER_INPUT", "CALCULATED", "INFERRED", "ASSUMPTION", "RETRIEVED_FACT", "UNKNOWN"}
    assert r.simulation["before"]["paths"] == [["A", "B", "C"]] and r.simulation["best"]["cost"] == 50


def test_the_thread_is_kept():
    past = [{"user": "Combien de temps pour envoyer 10 Go à 1 Gb/s ?"}, {"assistant": [{"text": "80 s"}]}]
    assert "800" in solve("Et à 100 Mb/s ?", past).text
    past = [{"user": "12 × 4"}, {"assistant": [{"text": "48"}]}]
    assert value("Divise ce résultat par 6", past) == 8


@pytest.mark.parametrize("name", ["math500", "reasoning", "heldout", "heldout2"])
def test_the_frozen_sets_stay_solved(name):
    import sys
    sys.path.insert(0, os.path.join(HERE, "training"))
    import bench_math
    items = [json.loads(x) for x in open(os.path.join(HERE, "eval", f"{name}.jsonl"), encoding="utf-8")]
    wrong = []
    for x in items:
        history, r = [], None
        for q in x["turns"]:
            r = solve(q, history, x["lang"])
            segs = [{"text": r.text}] if r else [{"text": ""}]
            if r and r.topology:
                segs.append({"topology": r.topology.to_dict()})
            history += [{"user": q}, {"assistant": segs}]
            json.dumps(r.as_dict() if r else None)  # goes into the JSON output, the traces and the page
        if x["facts"][0].get("none"):  # not an exercise: nothing to compute
            wrong += [x["id"]] if r else []
        elif not bench_math.grade(x, r.text if r else ""):
            wrong.append(x["id"])
    assert not wrong, wrong


# ------------------------------------------------------------------ in the answer path
class NoBrain:
    """Any use of the model fails the test."""

    def __getattr__(self, name):
        raise AssertionError(f"the model was used: {name}")


@pytest.mark.parametrize("profile", list(family.profiles()))
def test_an_exercise_uses_no_model_no_tool_no_lookup(profile, monkeypatch):
    tools = Tools("fr")
    monkeypatch.setattr(tools, "call", lambda c: pytest.fail(f"tool called: {c}"))
    monkeypatch.setattr(run_family, "research_for", lambda *a, **kw: pytest.fail("looked up online"))
    history = []
    run_family.answer_question(NoBrain(), tools, [], "2 + 3", profile, None, online=True)  # what is loaded once
    t = time.perf_counter()
    choice, _, res = run_family.answer_question(NoBrain(), tools, history, "1 + 1", profile, None, online=True)
    assert time.perf_counter() - t < .1
    assert res.status == "calculated" and res.tries == [] and "**2**" in res.segs[0]["text"]
    assert history[-1]["assistant"] is res.segs
    plan = type("P", (), {"backend": "test", "quiet": False})
    j = run_family.to_json("1 + 1", choice, _, res, plan, "fr")
    assert j["status"] == "ok" and j["check"] == "calculated" and j["answer"] == "1 + 1 = **2**"
    assert j["calculation"]["statements"][0]["origin"] == "CALCULATED"
    json.dumps(j)


def test_the_classic_path_computes_too():
    from vint import cli
    brain = NoBrain()
    object.__setattr__(brain, "votes", None)
    segs = cli.answer(brain, Tools("fr"), [], "15 + 51", effort="max", printer=lambda out: None, exact=True)
    assert "66" in segs[0]["text"]


def test_only_the_explanation_goes_to_the_documents(monkeypatch):
    asked = []

    def research(question, *a, **kw):
        asked.append(question)

    def inner(brain, tools, history, question, profile, level, *a, **kw):
        asked.append(question)
        return reasoning.Result([{"text": "IS-IS est un protocole."}], "sourced", profile.id, level)

    monkeypatch.setattr(run_family, "research_for", research)
    monkeypatch.setattr(reasoning, "_respond", inner)
    q = ("Explique-moi avec tes propres mots comment fonctionne IS-IS. Imagine que je possède trois routeurs A, B et C reliés en triangle. "
         "Le lien A-B coûte 10, B-C coûte 10 et A-C coûte 50. Quel chemin prendra le trafic de A vers C ? Que se passe-t-il si le lien B-C tombe ?")
    history = []
    _, _, res = run_family.answer_question(NoBrain(), Tools("fr"), history, q, "zenith", "ultra", online=True)
    assert len(asked) == 2 and all("IS-IS" in a and not any(c.isdigit() for c in a) and "triangle" not in a for a in asked)
    text = " ".join(s["text"] for s in res.segs if "text" in s)
    assert res.status == "calculated" and res.knowledge == "sourced"
    assert "A → B → C" in text and "**20**" in text and "A → C" in text and "**50**" in text
    assert history[0]["user"] == q and any("topology" in s for s in history[1]["assistant"])


def test_scan_reports_are_left_to_the_model(monkeypatch):
    monkeypatch.setattr(reasoning, "_respond", lambda *a, **kw: "model")
    assert reasoning.respond(NoBrain(), Tools("fr"), [], "1 + 1", family.get("spark"), "low", mode="report") == "model"


@pytest.mark.parametrize("q,want", [
    ("Un carré a un périmètre de 36 cm. Quelle est son aire ?", "**81 cm²**"),  # what is given is not a side
    ("Trois ouvriers construisent un mur en 12 jours. Combien de jours pour 4 ouvriers ?", "**9**"),  # not a conversion of 12 days
    ("PC1 est relié à SW1, SW1 à R1, R1 à R2, R2 à SW2 et SW2 à PC2. Quels sont les points uniques de défaillance ?", "**R1**, **R2**, **SW1**, **SW2**"),  # the verb is said once
    ("Entre deux chemins, l'un A-B-D avec des coûts 5 et 5, l'autre A-C-D avec 4 et 7, lequel OSPF choisit-il ?", "**A → B → D**"),
])
def test_wrong_answers_of_the_third_set_stay_fixed(q, want):
    assert want in solve(q, []).text


def test_a_square_from_its_perimeter_at_random():
    rng = random.Random(3)
    for _ in range(60):
        side = rng.randint(1, 90)
        assert f"**{side * side} m²**" in solve(f"Le périmètre d'un carré est de {4 * side} m. Quelle est son aire ?", []).text.replace("\u202f", "").replace("\u00a0", "")
        n, d = rng.randint(2, 9), rng.randint(2, 9)
        assert f"**{side * n}**" in solve(f"Avec {n} maçons il faut {side * d} jours. Combien de jours avec {d} maçons ?", []).text.replace("\u202f", "").replace("\u00a0", ""), (n, d, side)


def test_geometry_in_many_wordings():
    """Each statement is made from the answer, so that a value taken for another shows."""
    from vint.solve.num import fmt
    rng = random.Random(8)
    bad = []
    for _ in range(80):
        a, b, u = rng.randint(2, 60), rng.randint(2, 60), rng.choice(["m", "cm", "km"])
        if a == b:
            b += 1
        sq = f"{fmt(Fraction(a * a), 'fr')} {u}²"
        cases = [(q.format(a=a, u=u, p=4 * a, s=a * a), sq) for q in ("Quelle est l'aire d'un carré de {a} {u} de côté ?", "Calcule l'aire d'un carré dont le côté mesure {a} {u}.", "Aire d'un carré de côté {a} {u}", "Un carré a un côté de {a} {u}. Quelle est sa surface ?", "Un carré a pour périmètre {p} {u}. Quelle est son aire ?", "Le périmètre d'un carré vaut {p} {u}. Calcule son aire.")]
        cases += [(q.format(a=a, u=u, p=4 * a, s=a * a), f"{4 * a} {u}") for q in ("Quel est le périmètre d'un carré de {a} {u} de côté ?", "L'aire d'un carré est de {s} {u}². Quel est son périmètre ?", "Périmètre d'un carré de côté {a} {u} ?")]
        cases += [(q.format(a=a, u=u, p=4 * a, s=a * a), f"**{a} {u}**") for q in ("L'aire d'un carré est de {s} {u}². Combien mesure son côté ?", "Un carré a un périmètre de {p} {u}. Quelle est la longueur d'un côté ?")]
        cases += [(q.format(a=a, b=b, u=u, s=a * b, p=2 * (a + b)), f"{fmt(Fraction(a * b), 'fr')} {u}²") for q in ("Aire d'un rectangle de {a} {u} sur {b} {u} ?", "Un rectangle mesure {a} {u} de long et {b} {u} de large. Quelle est son aire ?")]
        cases += [(q.format(a=a, b=b, u=u, s=a * b, p=2 * (a + b)), f"{fmt(Fraction(2 * (a + b)), 'fr')} {u}") for q in ("Quel est le périmètre d'un rectangle de {a} {u} par {b} {u} ?", "Un rectangle a une longueur de {a} {u} et une largeur de {b} {u}. Calcule son périmètre.")]
        cases += [(q.format(a=a, b=b, u=u, s=a * b, p=2 * (a + b)), f"**{b} {u}**") for q in ("Un rectangle a une aire de {s} {u}² et une longueur de {a} {u}. Quelle est sa largeur ?", "Le périmètre d'un rectangle est de {p} {u} et sa longueur de {a} {u}. Quelle est sa largeur ?")]
        cases += [(f"Quel est le volume d'un cube de {a} {u} d'arête ?", f"{fmt(Fraction(a ** 3), 'fr')} {u}³"), (f"Aire d'un triangle de base {a} {u} et de hauteur {2 * b} {u} ?", f"{fmt(Fraction(a * b), 'fr')} {u}²")]
        for q, want in cases:
            r = solve(q, [])
            if r is None or want not in r.text:
                bad.append((q, want, r and r.text))
    assert not bad, (len(bad), bad[:6])



def test_the_values_a_question_gives_are_not_what_it_asks():
    """"- Masque : 255.255.255.0 … Quel est le problème ?" asks for a diagnosis, not for the mask it gives."""
    data = "Mon poste a cette configuration :\n- Adresse IP : 10.4.7.20\n- Masque : 255.255.255.0\n- Passerelle : 10.4.8.1\n- DNS : 9.9.9.9\n"
    r = solve(data + "Je joins les machines de mon réseau, mais pas Internet. Quel est le problème et comment le résoudre ?")
    assert r.reader == "configuration" and "Masque d'un" not in r.text
    r = solve("- Adresse IP : 10.4.7.20\n- Préfixe : /20\nQuelle est l'adresse de broadcast ?")
    assert r is not None and "10.4.15.255" in r.text and "Masque" not in r.text


@pytest.mark.parametrize("question,problem,shown", [
    ("Mon poste a cette configuration :\n- Adresse IP : 10.4.7.20\n- Masque : 255.255.255.0\n- Passerelle : 10.4.8.1\n- DNS : 9.9.9.9\nJe joins les machines de mon réseau, mais pas Internet. Quel est le problème ?", "gateway_outside", "entre 10.4.7.1 et 10.4.7.254"),
    ("PC config:\n- IP address: 10.4.7.20\n- Subnet mask: 255.255.255.0\n- Default gateway: 10.4.8.1\nI can reach my LAN but not the Internet. What is wrong?", "gateway_outside", "outside 10.4.7.0/24"),
    ("Mon PC a l'adresse 172.16.5.20/24 et la passerelle 172.16.6.1, pourquoi je n'ai pas Internet ?", "gateway_outside", "/22"),
    ("La passerelle a l'adresse 10.9.0.1 et mon ordinateur 10.9.1.30 avec un masque 255.255.255.0. Est-ce correct ?", "gateway_outside", "10.9.1.0/24"),
    ("Mon PC a l'adresse 169.254.12.7 et je n'ai pas Internet, pourquoi ?", "host_special", "DHCP"),
    ("IP 10.0.0.5, masque 255.255.0.255, passerelle 10.0.0.1 : ça ne marche pas.", "mask_invalid", "11111111.11111111.00000000.11111111"),
    ("IP 10.0.0.5/24 avec le masque 255.255.0.0, passerelle 10.0.0.1. Ça ne marche pas.", "mask_mismatch", "/16"),
    ("IP 192.168.10.0/24, passerelle 192.168.10.1. Pourquoi ça ne marche pas ?", "host_end", "adresse du réseau"),
    ("Mon poste : adresse 10.1.1.10/24, passerelle 10.1.1.255. Pas d'Internet, que faire ?", "gateway_end", "broadcast"),
    ("Adresse IP 10.2.0.7, masque 255.255.255.0, passerelle 10.2.0.7. Je n'arrive pas à sortir du réseau.", "gateway_is_host", "elle-même"),
    ("IP 192.168.20.50/24, passerelle 192.168.20.1, DNS 1.1.1.1. Pas d'Internet, pourquoi ?", "consistent", "ping 192.168.20.1"),
])
def test_a_machine_s_settings_are_checked_against_each_other(question, problem, shown):
    r = solve(question)
    assert r is not None and r.reader == "configuration" and r.value == problem and shown in r.text, (r and r.text)


def test_a_conflict_and_a_missing_mask_are_said():
    r = solve("PC1 : 192.168.30.20/24, PC2 : 192.168.30.20/24. Ils se déconnectent sans arrêt, pourquoi ?")
    assert r.reader == "configuration" and "Conflit" in r.text
    r = solve("IP 192.168.40.50, passerelle 192.168.41.1, pas d'Internet, pourquoi ?")
    assert r.missing and "masque" in r.text


@pytest.mark.parametrize("question,reader", [
    ("IP 10.0.0.5/24, passerelle 10.0.0.1. Quelle est l'adresse de broadcast ?", "addressing"),
    ("Combien d'hôtes dans 10.0.0.0/22 ? La passerelle est 10.0.0.1.", "addressing"),
    ("Is 255.255.0.255 a valid subnet mask?", "addressing"),
    ("192.168.1.10 et 192.168.2.10 sont-ils dans le même réseau avec un /24 ?", "addressing"),
    ("Pourquoi l'adresse 127.0.0.1 est-elle spéciale ?", None),
    ("Explique le rôle de la passerelle. IP 10.0.0.5/24, passerelle 10.0.0.1.", None),
])
def test_settings_given_with_another_question_are_not_a_diagnosis(question, reader):
    r = solve(question)
    assert (r.reader if r else None) == reader, (r and r.text)
