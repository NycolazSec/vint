"""Vint without its language model.

No version of the model is released (REBUILD.md), and most of what Vint does never needed it: subnets, firewall rules,
scans, network maps, troubleshooting and verdicts are computed by exact engines, in milliseconds. This is what runs when
there are no weights: the engines first, as always; then what the dictionaries hold on the ports, services, RFCs and
addresses a question names, quoted as it is; and, for a question that needs a model to write, a plain "not without the
model" instead of a guess.
"""
import functools
import glob
import ipaddress
import json
import os
import re
from types import SimpleNamespace

import numpy as np

BACKEND = "engines"  # Brain.engine.backend when nothing writes
SHOWN = 3  # cards in one answer

NEEDS_MODEL = {
    "en": "This question needs a language model to write the answer, and Vint's own is not released yet. I would rather say so than guess.",
    "fr": "Cette question demande un modèle de langue pour rédiger la réponse, et celui de Vint n'est pas encore publié. Je préfère le dire que deviner."}
INSTEAD = {
    "en": "**What I can do right now, computed and not guessed**:\n"
          "- `Split 10.0.0.0/24 into 4 networks`\n"
          "- `With ufw, allow SSH only from 192.0.2.10`\n"
          "- `Is it safe to open port 3306 to the internet?`\n"
          "- paste the result of a scan, then `What should I fix first?`\n"
          "- `My DNS does not work`",
    "fr": "**Ce que je sais faire tout de suite, par calcul et sans deviner** :\n"
          "- `Découpe 10.0.0.0/24 en 4 réseaux`\n"
          "- `Avec ufw, autorise SSH seulement depuis 192.0.2.10`\n"
          "- `Le port 3306 ouvert sur Internet, c'est risqué ?`\n"
          "- colle le résultat d'un scan, puis `Que corriger en premier ?`\n"
          "- `Mon DNS ne marche pas`"}
HELLO = {
    "en": "Hello! I am Vint, the network and security assistant of tcpcat. I run here without my language model, which is not released yet: I compute, I do not chat.",
    "fr": "Bonjour ! Je suis Vint, l'assistant réseau et sécurité de tcpcat. Je tourne ici sans mon modèle de langue, qui n'est pas encore publié : je calcule, je ne bavarde pas."}
EXPOSURE = {
    "private": ("must not be reachable from the internet", "ne doit pas être joignable depuis Internet"),
    "restricted": ("only for the machines that need it", "seulement pour les machines qui en ont besoin"),
    "public": ("made to be reachable by everyone", "fait pour être joignable par tous")}
ADDRESS = r"(?<![\w.:/])(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9a-f:]*::?[0-9a-f:]*:)[0-9a-f:]{3,39})(?:/\d{1,3})?(?![\w:/]|\.\d)"


@functools.lru_cache(maxsize=1)
def error_cards():
    """The error messages Vint knows, one file each (vint/data/errors, CONTRIBUTING.md)."""
    out = []
    for p in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "data", "errors", "*.json"))):
        with open(p, encoding="utf-8") as f:
            out.append(json.load(f))
    return out


def error_of(question, lang):
    """The card of the error message a question quotes, the longest match first; None when it quotes none we know."""
    from vint.family import fold
    remove_color = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", question)
    question = " ".join(remove_color.split())
    f, k = fold(question), lang.upper()
    found = [(len(s), c) for c in error_cards() for s in c["says"] if re.search(rf"(?<!\w){re.escape(s)}(?!\w)", f) and k in c["name"]]
    return max(found, key=lambda x: x[0])[1] if found else None


def _error(c, fr):
    k = "FR" if fr else "EN"
    return "\n".join([f"**{c['name'][k]}**" + (" : " if fr else ": ") + c["means"][k], ("Ce que ce message écarte : " if fr else "What this message rules out: ") + c["rules_out"][k],
                      "À vérifier :" if fr else "To check:"] + [f"{n}. {x}" for n, x in enumerate(c["check"][k], 1)]), c["source"]


class NoModel:
    """Takes the place of the model (vint.cli.Brain) for everything around it: it has a vocabulary, and never writes."""

    def __init__(self):
        from tokenizers import Tokenizer
        from vint.cli import DATA
        self.tok = Tokenizer.from_file(os.path.join(DATA, "tokenizer.json"))
        self.engine, self.c = SimpleNamespace(backend=BACKEND), SimpleNamespace(context=1024)
        self.temp, self.rng, self.deadline = 0.0, np.random.default_rng(), None
        self.forbid, self.refused, self.logps, self.numbers = [], [], [], []


def is_on(brain):
    return isinstance(brain, NoModel)


def _service(e, port, proto, fr, guessed=False):
    ports = ", ".join([f"{p}/tcp" for p in e["Ports"] or []] + [f"{p}/udp" for p in e["UDP"] or []])
    say = lambda t: (t or {}).get("FR" if fr else "EN") or ""  # noqa: E731
    from vint.host.verdict import RISK
    name = (e["NameFR"] if fr else "") or e["Name"]
    lines = [f"**{name}**" + (f" ({ports})" if ports else "") + (" : " if fr else ": ") + say(e["What"])]
    out = EXPOSURE[e["Exposure"]][fr]
    if e["Exposure"] != "public":
        out += f" (risque {RISK[e['Risk']][0]})" if fr else f" ({RISK[e['Risk']][1]} risk)"
    lines.append(("Exposition : " if fr else "Exposure: ") + out + ("" if not e["Insecure"] else " ; protocole en clair" if fr else "; cleartext protocol") + ".")
    if say(e["Why"]):
        lines.append(("Pourquoi : " if fr else "Why: ") + say(e["Why"]))
    if say(e["Hint"]):
        lines.append(("À faire : " if fr else "What to do: ") + say(e["Hint"]))
    if guessed:  # "What is on port 7000?": the number says what is usual there, not what runs
        lines.insert(0, f"Service habituel du port {port}/{proto}. Le numéro seul ne prouve pas que c'est lui qui répond : la bannière ou la version d'un scan le dit." if fr else
                     f"The usual service of port {port}/{proto}. The number alone does not prove that it is what answers there: a banner or a scan's version does.")
    return "\n".join(lines), e.get("Source") or ("dictionnaire de services de tcpcat" if fr else "tcpcat's service dictionary")


def cards(question, tools, fr):
    """[(text, source)]: what the local dictionaries hold on what the question names."""
    from vint.host import subject
    out = []
    if (c := error_of(question, "fr" if fr else "en")) is not None:
        return [_error(c, fr)]  # what failed, not what the service named beside it is
    for n in dict.fromkeys(int(x) for x in re.findall(r"\brfc[ -]?(\d{1,5})\b", question, re.I)):
        out.append((tools.rfc(n), "index de l'éditeur des RFC" if fr else "the RFC Editor's index"))
    for a in dict.fromkeys(re.findall(ADDRESS, question, re.I)):
        try:
            ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        lines = tools.subnet(a).split("\n")
        if "/" not in a:  # one address: what kind it is, not the network of one machine it would make
            lines = [x for x in lines if x.startswith("type")] or lines
        out.append((f"**{a}**\n" + "\n".join(lines), "calcul" if fr else "computed"))
    rest = re.sub(ADDRESS, " ", re.sub(r"\brfc[ -]?\d+\b", " ", question, flags=re.I), flags=re.I)
    for s in subject.services(rest):
        if s.entry is not None:
            out.append(_service(s.entry, s.port, s.proto, fr, s.guessed))
        elif s.said_port:
            out.append((f"**Port {s.port}**\n" + tools.port(s.port, s.proto or "tcp"), "registre de l'IANA" if fr else "IANA's registry"))
    return [x for x in dict.fromkeys(out)][:SHOWN]


def answer(question, tools, lang, chat=False):
    """(text, status) of a question no exact engine computed."""
    fr = lang == "fr"
    if chat:
        return HELLO[lang] + "\n\n" + INSTEAD[lang], "chat"
    found = cards(question, tools, fr)
    if not found:
        return NEEDS_MODEL[lang] + "\n\n" + INSTEAD[lang], "no_answer"
    sources = ", ".join(dict.fromkeys(s for _, s in found))
    return "\n\n".join(t for t, _ in found) + "\n\n" + (f"_Source : {sources}. Sans le modèle, je cite ce que je trouve : je n'explique pas plus._" if fr else
                                                       f"_Source: {sources}. Without the model, I quote what I find and explain no further._"), "sourced"
