"""The notions Vint defines: one file each in vint/data/terms, checked here so that a new one needs no other test."""
import glob
import json
import os
import re

import pytest

from vint import without
from vint.family import fold
from vint.tools import Tools

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vint", "data", "terms")
FILES = sorted(glob.glob(os.path.join(HERE, "*.json")))
DOCUMENTATION = r"(?:192\.0\.2|198\.51\.100|203\.0\.113|10|127|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|255|0)\."


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(p)[:-5])
def test_a_card_is_whole(path):
    with open(path, encoding="utf-8") as f:
        c = json.load(f)
    assert set(c) == {"id", "says", "name", "what", "example", "confused", "source"}
    assert c["id"] == os.path.basename(path)[:-5] and re.fullmatch(r"[a-z0-9-]+", c["id"])
    assert c["says"] and all(s == fold(s) and len(s) >= 2 for s in c["says"]), "the words people use for it: small letters, no accent"
    langs = set(c["name"])
    assert "EN" in langs <= {"EN", "FR"}  # French may come later
    for k in ("what", "example", "confused"):
        assert set(c[k]) == langs, f"{k}: the same languages as the name"
        assert all(c[k][x].strip().endswith(".") and len(c[k][x]) <= 400 for x in langs), f"{k}: whole sentences, 400 characters at most"
    assert c["source"].startswith("https://")
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ".join(c["example"].values())):
        assert re.match(DOCUMENTATION, ip), f"{ip}: an address kept for examples, or a private one"


def test_no_word_belongs_to_two_cards():
    said = [s for c in without.term_cards() for s in c["says"]]
    assert len(said) == len(set(said)) and len(without.term_cards()) == len(FILES)


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(p)[:-5])
def test_each_word_finds_its_card(path):
    with open(path, encoding="utf-8") as f:
        c = json.load(f)
    for s in c["says"]:
        assert [x["id"] for x in without.terms_of(f"What is {s}?", "en")] == [c["id"]], s


@pytest.mark.parametrize("q, ids", [
    ("what is NAT", ["nat"]), ("Can you explain NAT like I've never taken a networking class?", ["nat"]), ("c'est quoi un masque de sous-réseau en gros", ["subnet-mask"]), ("VLAN ?", ["vlan"]),
    ("What's an untagged vlan and why does my switch need a PVID too?", ["vlan"]), ("TCP vs UDP", ["tcp", "udp"]), ("What is the difference between TCP and UDP?", ["tcp", "udp"]),
    ("C'est quoi la différence entre le LAN et le WAN ?", ["lan", "wan"]), ("what does DHCP mean?", ["dhcp"]), ("à quoi sert une passerelle", ["default-gateway"])])
def test_a_question_finds_its_notion(q, ids):
    lang = "fr" if re.search(r"c'est|sert|\?$", q) and " " in q and not re.search(r"\bw", q.lower()) else "en"
    assert [c["id"] for c in without.terms_of(q, lang)] == ids


@pytest.mark.parametrize("q", ["my VPN drops every hour", "What's the difference between a closed port and a filtered one from the firewall's point of view?", "Which port does DNS use?", "Is port 445 dangerous?",
                               "why can't I reach my NAS by name", "What is the difference between a hub and a switch?", "how do I open a port"])
def test_a_notion_only_named_is_not_defined(q):
    assert without.terms_of(q, "en") == []


def test_a_definition_is_quoted_with_its_source():
    text, status = without.answer("what is a VLAN?", Tools(), "en")
    assert status == "sourced" and "rfc-editor.org" in text and "Example:" in text and "Not to be confused with:" in text
    assert "Exemple :" in without.answer("c'est quoi un VLAN ?", Tools(), "fr")[0]
