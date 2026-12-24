"""The arguments of a tool call must come from somewhere (vint/gate.py)."""
import pytest

from vint.gate import Gate
from vint.tools import Tools

FR = Tools("fr")


def verdict(question, call, history=(), results=()):
    g = Gate(question, list(history), FR)
    for r in results:
        g.saw(r)
    return g.check(call)


@pytest.mark.parametrize("question,call", [
    ("1 + 1", "hosts(128)"), ("1 + 1", 'subnet("172.28.0.0/128")'), ("1 + 1", 'banner("1 + 1", 16)'), ("1 + 1", 'split("1 + 1", 1, 1)'),
    ("Combien font 1 + 1 ?", 'service("CODESYS")'), ("15 + 51", "port(15)"), ("kesako le 5601", 'service("Elasticsearch")'),
    ("Quel préfixe pour 60 machines ?", "hosts(128)"), ("Et 10.0.0.0/24 ?", 'subnet("192.168.0.0/24")'),
    ("Un trajet de 80 km dure 2 h", "port(80)"), ("C'est quoi le port 22 ?", "port(222)"), ("C'est quoi SSH ?", "rfc(2616)"),
])
def test_a_call_from_nowhere_is_turned_down(question, call):
    v = verdict(question, call)
    assert not v.allowed and v.reason


@pytest.mark.parametrize("question,call,origin", [
    ("Quel préfixe pour 60 machines ?", "hosts(60)", "user"), ("Il me faut soixante adresses", "hosts(60)", "user"),
    ("C'est quoi le port 22 ?", "port(22)", "user"), ("443 ?", "port(443)", "user"), ("SSH est exposé, c'est grave ?", "port(22)", "computed"),
    ("Découpe 10.0.0.0/22 en 4 sous-réseaux de 100 machines", 'split("10.0.0.0/22", 4, 100)', "user"),
    ("192.0.2.7 est-elle publique ?", 'subnet("192.0.2.7/32")', "user"), ("Que vaut 10.1.2.3 255.255.255.0 ?", 'subnet("10.1.2.3/24")', "user"),
    ("hello microoft sql server, wat is it for?", 'service("Microsoft SQL Server")', "user"), ("Quelle RFC définit HSTS ?", 'search_rfc("HTTP Strict Transport Security")', "computed"),
    ("Quel MSS pour WireGuard ?", 'mss(1500, "wireguard")', "default"),
])
def test_a_call_the_question_asks_for_runs(question, call, origin):
    v = verdict(question, call)
    assert v.allowed and v.run == call, v
    assert v.origins[0][1] == origin


def test_the_last_exchange_counts_only_when_the_question_refers_to_it():
    past = [{"user": "C'est quoi le port 5432 ?"}, {"assistant": [{"text": "PostgreSQL."}]}]
    assert verdict("Et pour le sécuriser ?", "port(5432)", past).origins[0][1] == "context"
    assert not verdict("kesako le 5601", "port(5432)", past).allowed
    # the 1 of an earlier calculation is no port
    assert not verdict("Et pour le sécuriser ?", "port(1)", [{"user": "1 + 1"}, {"assistant": [{"text": "1 + 1 = 2"}]}]).allowed


def test_what_a_tool_returned_is_an_origin():
    assert verdict("SSH, c'est quoi ?", "rfc(4253)", results=["OpenSSH [ssh] ports 22/tcp, RFC 4253"]).origins[0][1] == "tool"


def test_an_option_from_nowhere_is_taken_out():
    v = verdict('Bannière "SSH-2.0-OpenSSH_9.6", c\'est quoi ?', 'banner("SSH-2.0-OpenSSH_9.6", 8022)')
    assert v.allowed and "8022" not in v.run and v.run.startswith("banner(")


def test_the_question_says_which_call_to_make():
    assert Gate("kesako le 5601", [], FR).suggest() == "port(5601)"
    assert Gate("1 + 1", [], FR).suggest() is None


class OneCall:
    """A model that always writes the same call, then a sentence."""

    class c:
        context = 1024

    def __init__(self, call):
        from tokenizers import Tokenizer
        import os
        from vint.cli import DATA
        self.tok = Tokenizer.from_file(os.path.join(DATA, "tokenizer.json"))
        self.sp = {t: self.tok.token_to_id(t) for t in ("<|end|>", "<|think|>", "<|/think|>", "<|tool_call|>", "<|/tool_call|>",
                                                        "<|tool_result|>", "<|/tool_result|>", "<|endoftext|>", "<|assistant|>")}
        self.call, self.temp, self.logps, self.forbid, self.steps = call, 0.0, [], [], 0

    def generate(self, ids, stop, budget=400, on_token=None):
        self.steps += 1
        if self.sp["<|tool_call|>"] in self.forbid or self.sp["<|tool_result|>"] in ids[-200:]:
            return self.tok.encode("Voilà ce que dit l'outil.").ids + [self.sp["<|end|>"]]
        return [self.sp["<|tool_call|>"]] + self.tok.encode(self.call).ids + [self.sp["<|/tool_call|>"]]


def answer(question, call):
    from vint import cli
    ran, tools = [], Tools("fr")
    real = tools.call
    tools.call = lambda c: ran.append(c) or real(c)
    brain = OneCall(call)
    segs = cli.answer(brain, tools, [], question, printer=lambda out: None, on_result=lambda c, r: None)
    return segs, ran, brain


def test_a_refused_call_never_runs():
    segs, ran, brain = answer("Raconte-moi quelque chose sur la pluie", "hosts(128)")
    assert ran == [] and len(brain.refused) == 3 and brain.temp == 0.0
    assert not any("call" in s for s in segs) and segs[-1]["text"]  # says it has no answer


def test_the_obvious_call_runs_instead():
    segs, ran, brain = answer("kesako le 5601", 'service("Elasticsearch")')
    assert ran == ["port(5601)"] and brain.refused[0]["instead"] == "port(5601)"
    assert "Kibana" in segs[1]["result"]
