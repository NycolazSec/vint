"""The error messages Vint knows: one file each in vint/data/errors, checked here so that a new one needs no other test."""
import glob
import json
import os
import re

import pytest

from vint import without
from vint.family import fold
from vint.tools import Tools

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vint", "data", "errors")
FILES = sorted(glob.glob(os.path.join(HERE, "*.json")))


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(p)[:-5])
def test_a_card_is_whole(path):
    with open(path, encoding="utf-8") as f:
        c = json.load(f)
    assert set(c) == {"id", "says", "name", "means", "rules_out", "check", "source"}
    assert c["id"] == os.path.basename(path)[:-5] and re.fullmatch(r"[a-z0-9-]+", c["id"])
    assert c["says"] and all(s == fold(s) and len(s) >= 8 for s in c["says"]), "the words of the message: small letters, no accent, 8 characters at least"
    langs = set(c["name"])
    assert "EN" in langs <= {"EN", "FR"}  # French may come later
    for k in ("means", "rules_out", "check"):
        assert set(c[k]) == langs, f"{k}: the same languages as the name"
    assert all(1 <= len(c["check"][k]) <= 5 for k in langs) and len({len(c["check"][k]) for k in langs}) == 1
    assert all(c["means"][k].endswith(".") and len(c["means"][k]) <= 400 for k in langs)
    assert c["source"].startswith("https://")
    for k in langs:  # nothing real in an example
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ".join(c["check"][k]).replace("127.0.0.1", "").replace("0.0.0.0", "")), "SERVER, PORT, USER stand for the reader's own"


def test_no_message_belongs_to_two_cards():
    said = [s for c in without.error_cards() for s in c["says"]]
    assert len(said) == len(set(said)) and len(without.error_cards()) == len(FILES)


@pytest.mark.parametrize("q, card", [
    ("ssh: connect to host 192.0.2.10 port 22: Connection refused", "connection-refused"), ("ssh: connect to host 192.0.2.10 port 22: Connection timed out", "connection-timed-out"),
    ("git@example.com: Permission denied (publickey).", "ssh-permission-denied-publickey"), ("My site answers 502 Bad Gateway behind nginx", "http-502"),
    ("Mon site affiche une erreur 504", "http-504"), ("nmap says port 443 is filtered, what does it mean?", "port-filtered"), ("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", "ssh-host-key-changed")])
def test_a_message_finds_its_card(q, card):
    lang = "fr" if q.startswith("Mon") else "en"
    assert without.error_of(q, lang)["id"] == card
    text, status = without.answer(q, Tools(), lang)
    assert status == "sourced" and without.error_of(q, lang)["source"] in text


@pytest.mark.parametrize("q", ["What is SSH?", "Is port 3306 dangerous?", "Permission denied when I open a file", "Quel port utilise Jellyfin ?"])
def test_no_card_without_its_message(q):
    assert without.error_of(q, "en") is None


def test_a_message_with_its_card_is_never_asked_back(monkeypatch):
    """"connect: Network is unreachable" alone was "too broad" for the reader of questions, card or not."""
    from vint.run_family import answer_question
    c = {**without.error_cards()[0], "id": "x", "says": ["network is unreachable"], "name": {"EN": "Network is unreachable"}, "means": {"EN": "No route."}, "rules_out": {"EN": "The server."}, "check": {"EN": ["`ip route`"]}}
    brain = without.NoModel()
    ask = lambda: answer_question(brain, Tools(), [], "connect: Network is unreachable", "auto")[2]  # noqa: E731
    monkeypatch.setattr(without, "error_cards", lambda: [c])
    r = ask()
    assert r.status == "sourced" and "No route." in r.segs[0]["text"]


@pytest.mark.parametrize("q", ["Connection   refused", "Connection \x1b[31mrefused\x1b[0m","Connection\nrefused","Connection \x1b[Krefused"])
def test_a_messy_message_finds_its_card(q):
    assert without.error_of(q, "en")["id"] == "connection-refused"
