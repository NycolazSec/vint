"""Vint's tools give exact answers, in the conversation's language, and never
evaluate what the model writes."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint.chat_format import detect_lang  # noqa: E402
from vint.tools import Tools  # noqa: E402

EN = Tools("en")
FR = Tools("fr")


def test_port_from_dictionary():
    assert EN.call("port(6379)").startswith("Redis [redis]")
    assert "private (never from the Internet)" in EN.call("port(6379)")
    assert "privé (jamais depuis Internet)" in FR.call("port(6379)")


def test_unknown_port_says_so():
    assert "no known service" in EN.call("port(47231)") or "IANA" in EN.call("port(47231)")
    assert "aucun service connu" in FR.call("port(47231)") or "IANA" in FR.call("port(47231)")
    assert EN.call("port(70000)").startswith("error")
    assert FR.call("port(70000)").startswith("erreur")


def test_service_lookup():
    assert EN.call('service("postgres")').startswith("PostgreSQL")
    assert "is not in tcpcat's dictionary" in EN.call('service("nosuchthing")')
    assert "n'est pas dans le dictionnaire" in FR.call('service("nimportequoi")')


def test_subnet_math():
    r = EN.call('subnet("192.168.10.77/26")')
    assert "network 192.168.10.64/26" in r
    assert "broadcast 192.168.10.127" in r
    assert "usable hosts 62" in r
    r = FR.call('subnet("192.168.10.77/26")')
    assert "réseau 192.168.10.64/26" in r
    assert "hôtes utilisables 62" in r


def test_special_ranges():
    assert "RFC 3849" in EN.call('subnet("2001:db8::/48")')
    assert "RFC 6598" in EN.call('subnet("100.64.3.0/24")')
    assert "RFC 1918" in FR.call('subnet("10.1.2.3/32")')
    assert "public" in EN.call('subnet("8.8.8.0/24")')
    assert "public" in FR.call('subnet("8.8.8.0/24")')


def test_rfc_index():
    assert EN.call("rfc(793)").startswith("RFC 793 (1981): Transmission Control Protocol")
    assert "obsoleted by: RFC 9293" in EN.call("rfc(793)")
    assert "remplacée par : RFC 9293" in FR.call("rfc(793)")
    assert EN.call('search_rfc("TCP congestion control")').startswith("RFC 5681")


def test_calls_are_never_evaluated():
    assert EN.call('__import__("os").system("true")') == "error: unknown tool call"
    assert FR.call('__import__("os").system("true")') == "erreur : appel d'outil inconnu"
    assert EN.call("port(6379); print(1)").startswith("error")
    assert EN.call("open('/etc/passwd')").startswith("error")


def test_language_detection():
    assert detect_lang("Qu'est-ce qui tourne sur le port 6379 ?") == "fr"
    assert detect_lang("c koi le port 22") == "fr"
    assert detect_lang("What runs on port 6379?") == "en"
    assert detect_lang("Is 8.8.4.4 a private IP?") == "en"
    assert detect_lang("Port 22 ?", "fr") == "fr"  # nothing tells: keep the conversation's language


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok: tools")


def test_calculators():
    t = Tools("en")
    assert "/23" in t.call("hosts(500)") and "510" in t.call("hosts(500)")
    assert "/27" in t.call('split("192.168.50.0/24", 6, 25)')
    assert t.call('split("10.0.0.0/26", 5, 30)').startswith("impossible")
    assert "1400 (IPv4)" in t.call('mss(1500, "wireguard")')
    assert "1436" in t.call('mss(1500, "gre")')
    assert "no fixed value" in t.call('mss(1500, "openvpn")')
    assert "error" in t.call("hosts(0)")


def test_effort_prompt():
    from vint.chat_format import EFFORTS, system_for
    assert all(system_for(e).endswith(f"Effort: {e}.") for e in EFFORTS)



def test_numbers_are_never_banned():
    """The loop guard must not change a digit when an address is written twice."""
    import numpy as np
    from tokenizers import Tokenizer

    from vint.cli import DATA, Brain
    b = Brain.__new__(Brain)  # decoding helpers only, no weights
    b.tok = Tokenizer.from_file(os.path.join(DATA, "tokenizer.json"))
    b.no_repeat = 8
    pieces = [b.tok.id_to_token(i) or "" for i in range(b.tok.get_vocab_size())]
    b.is_num = np.array([any(ch.isdigit() for ch in p) for p in pieces])
    b.is_sep = np.array([bool(p) and set(p) <= set(".:/-") for p in pieces])
    out = b.tok.encode("si 10.44.17.9 est privée. subnet(\"10.44.1").ids
    assert b.tok.token_to_id("7") not in b.banned(out)
    loop = b.tok.encode("le port est ouvert et le port est ouvert et le port est").ids
    assert b.tok.encode(" ouvert").ids[0] in b.banned(loop)  # prose loops are still cut


def test_max_says_when_it_does_not_know():
    """Scattered tries that all miss the question give "I don't know", not a
    random card; scattered tries on topic keep the answer, with a warning."""
    from vint import cli

    class Brain:
        temp, logps = 0.0, [-1.0]

    def deliberate(question, answers):
        seq = iter(answers)
        real = cli.answer
        cli.answer = lambda *a, **k: [{"text": next(seq)}]
        try:
            return cli.deliberate(Brain(), FR, [], question)[0]
        finally:
            cli.answer = real

    ddos = ["Un déni de service distribué sature la cible", "Le MTU est la taille maximale",
            "Le pare-feu filtre les paquets", "Le NAT traduit les adresses"] * 2 + ["DNS résout les noms"]
    radio = ("Comment calculer l'atténuation en espace libre, la zone de Fresnel et la marge de fade "
             "sur un lien point-à-point en 5 GHz")
    assert deliberate(radio, ddos) == [{"text": cli.UNKNOWN["fr"]}]
    stray = ["Pour calculer un sous-réseau, on part du point de départ"] + ddos[1:]  # 2 words of 11
    assert deliberate(radio, stray) == [{"text": cli.UNKNOWN["fr"]}]
    tcp = ["TCP est fiable et ordonné, UDP non", "UDP envoie sans connexion, TCP établit une session",
           "Le MTU est la taille maximale", "Le NAT traduit les adresses"] * 2 + ["DNS résout les noms"]
    segs = deliberate("différence entre TCP et UDP", tcp)
    assert segs[0]["text"].startswith(("TCP", "UDP")) and "Attention" in segs[-1]["text"]


def test_max_majority_beats_a_stray_word():
    """Seven tries agreeing on Redis win over two that only share one more
    word with the question; but a lone try that covers the question wins
    over a majority that is off topic."""
    from vint import cli

    class Brain:
        temp, logps = 0.0, [-1.0]

    def deliberate(question, answers, votes=False):
        seq = iter(answers)
        real = cli.answer
        cli.answer = lambda *a, **k: [{"text": next(seq)}]
        try:
            out = cli.deliberate(Brain(), FR, [], question)
            return out if votes else out[0]
        finally:
            cli.answer = real

    redis = "Le port 6379/tcp correspond à Redis, à ne jamais exposer sur Internet"
    udp = "Aucun service connu sur 6379/udp ; s'il est ouvert, fermez-le"
    segs = deliberate("jai le 6379 ouvert sur le net cgrave??", [redis] * 7 + [udp] * 2)
    assert segs == [{"text": redis}]
    good = "La différence entre TCP et UDP : TCP est fiable et ordonné, UDP non"
    cong = "Le contrôle de congestion de TCP ralentit l'envoi"
    segs = deliberate("c'est quoi la difference entre le tcp et udp ?", [cong] * 5 + [good] + ["Le MTU"] * 3)
    assert segs[0] == {"text": good} and "Attention" in segs[-1]["text"]
    # the count shown is the kept answer's (1), not the set-aside majority's (5)
    _, votes = deliberate("c'est quoi la difference entre le tcp et udp ?", [cong] * 5 + [good] + ["Le MTU"] * 3, True)
    assert votes[0][1] == 1 and sum(n for _, n in votes) == 9


def test_max_prefers_a_whole_answer_to_a_cut_one():
    """Tries that ran out of budget mid-sentence lose to a whole answer that
    concludes the same, even when the cut ones look more sure of themselves."""
    from vint import cli

    class Brain:
        temp, logps, cut = 0.0, [-1.0], False

    whole = "TCP est fiable et ordonné, UDP envoie des datagrammes sans garantie. Côté scan, un port UDP muet est open|filtered."
    cut = whole[:60]
    plan = iter([(cut, True, -0.5)] * 5 + [(whole, False, -1.0)] * 4)
    real = cli.answer

    def fake(brain, *a, **k):
        text, brain.cut, lp = next(plan)
        brain.logps = [lp]
        return [{"text": text}]

    cli.answer = fake
    try:
        segs, votes = cli.deliberate(Brain(), FR, [], "différence entre TCP et UDP")
    finally:
        cli.answer = real
    assert segs == [{"text": whole}] and votes[0][1] == 9


def test_max_drops_answers_that_miss_the_precise_terms():
    """Six tries agreeing on the hub/switch card do not answer a question on
    ACL, L3 and 802.1X: none of those terms is in it, so Vint says it does
    not know; a lone try that names them is kept, with a warning."""
    from vint import cli

    class Brain:
        temp, logps, cut = 0.0, [-1.0], False

    def deliberate(question, answers):
        seq = iter(answers)
        real = cli.answer
        cli.answer = lambda *a, **k: [{"text": next(seq)}]
        try:
            return cli.deliberate(Brain(), FR, [], question)[0]
        finally:
            cli.answer = real

    q = "Quelle différence pratique entre ACL sur switch L3, filtrage pare-feu stateful et contrôle d'accès par port type 802.1X ?"
    hub = "Un commutateur (switch) apprend les MAC de chaque port ; un routeur relie des réseaux au niveau 3."
    other = "Un pare-feu filtre les paquets."
    assert deliberate(q, [hub] * 6 + [other] * 3) == [{"text": cli.UNKNOWN["fr"]}]
    good = "Une ACL sur un switch L3 filtre paquet par paquet ; 802.1X décide qui peut se brancher."
    segs = deliberate(q, [hub] * 6 + [other] * 2 + [good])
    assert segs[0] == {"text": good} and "Attention" in segs[-1]["text"]


def test_scan_only_allowed_targets():
    assert Tools("en").call('scan("203.0.113.10")').startswith("refused: no target is allowed")
    t = Tools("fr", allow=["203.0.113.10", "srv.example.com", "10.0.0.0/24"])
    assert t.allowed("203.0.113.10") and t.allowed("10.0.0.7") and t.allowed("SRV.example.com.")
    assert not t.allowed("203.0.113.11") and not t.allowed("example.com") and not t.allowed("8.8.8.8")
    assert t.call('scan("8.8.8.8")').startswith("refusé : 8.8.8.8 n'est pas une cible autorisée")
    assert t.call('scan("10.0.0.0/24")').startswith("refusé : une machine à la fois")
    assert t.call('scan("10.0.0.7", "1-2000")').startswith("erreur : les ports")
    assert t.call('scan("10.0.0.7", "22;rm -rf /")').startswith("erreur : les ports")


def test_scan_runs_tcpcat_inside_the_scope(tmp_path, monkeypatch):
    fake = tmp_path / "tcpcat"
    fake.write_text(f"""#!{sys.executable}
import json, sys
a = sys.argv[1:]
scope = open(a[a.index("--scope-file") + 1]).read().split()
assert scope == ["203.0.113.10"] and a[0] == "203.0.113.10" and "-sT" in a and a[a.index("-p") + 1] == "22,80,6379"
res = [{{"ip": "203.0.113.10", "port": 22, "state": "OPEN", "service": "openssh", "version": "9.6p1"}},
       {{"ip": "203.0.113.10", "port": 80, "state": "OPEN", "service": "http", "version": ""}},
       {{"ip": "203.0.113.10", "port": 6379, "state": "OPEN", "service": "redis", "version": "7.2.4"}}]
json.dump({{"results": res}}, open(a[a.index("-j") + 1], "w"))
""")
    fake.chmod(0o755)
    monkeypatch.setenv("VINT_TCPCAT", str(fake))
    out = Tools("en", allow=["203.0.113.10"]).call('scan("203.0.113.10", "22,80,6379")')
    assert out.splitlines()[0] == "scan of 203.0.113.10: 3 open of 3 ports tested (0 closed, 0 filtered)"
    assert "6379/tcp redis 7.2.4 → Redis, private (never from the Internet), risk if exposed: critical" in out


def test_scan_never_swaps_a_named_service():
    """tcpcat named the service: Vint keeps it, even when its port usually
    carries something else (AirPlay's AirTunes on 7000 is not Cassandra)."""
    t = Tools("en")
    rep = {"results": [{"ip": "192.0.2.5", "port": 7000, "state": "OPEN", "service": "airtunes", "version": "1.0"},
                       {"ip": "192.0.2.5", "port": 8080, "state": "OPEN", "service": "http", "version": ""},
                       {"ip": "192.0.2.5", "port": 31337, "state": "OPEN", "service": "http", "version": ""}]}
    lines = t.scan_summary("192.0.2.5", rep).splitlines()
    assert lines[1].startswith("7000/tcp airtunes 1.0 → AirPlay") and "Cassandra" not in lines[1]
    assert "8080/tcp http → " in lines[2] and "restricted" in lines[2]  # the port's usual web service
    assert lines[3].startswith("31337/tcp http → ") and "public" in lines[3]
