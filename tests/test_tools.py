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

    def deliberate(question, answers):
        seq = iter(answers)
        real = cli.answer
        cli.answer = lambda *a, **k: [{"text": next(seq)}]
        try:
            return cli.deliberate(Brain(), FR, [], question)[0]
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
