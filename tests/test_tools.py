"""Vint's tools give exact answers and never evaluate what the model writes."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vint.tools import Tools  # noqa: E402

T = Tools()


def test_port_from_dictionary():
    assert T.call("port(6379)").startswith("Redis [redis]")
    assert "privé" in T.call("port(6379)")


def test_unknown_port_says_so():
    assert "aucun service connu" in T.call("port(47231)") or "IANA" in T.call("port(47231)")
    assert T.call("port(70000)").startswith("erreur")


def test_service_lookup():
    assert T.call('service("postgres")').startswith("PostgreSQL")
    assert "n'est pas dans le dictionnaire" in T.call('service("nimportequoi")')


def test_subnet_math():
    r = T.call('reseau("192.168.10.77/26")')
    assert "réseau 192.168.10.64/26" in r
    assert "broadcast 192.168.10.127" in r
    assert "hôtes utilisables 62" in r


def test_special_ranges():
    assert "RFC 3849" in T.call('reseau("2001:db8::/48")')
    assert "RFC 6598" in T.call('reseau("100.64.3.0/24")')
    assert "RFC 1918" in T.call('reseau("10.1.2.3/32")')
    assert "public" in T.call('reseau("8.8.8.0/24")')


def test_rfc_index():
    assert T.call("rfc(793)").startswith("RFC 793 (1981) : Transmission Control Protocol")
    assert "remplacée par : RFC 9293" in T.call("rfc(793)")
    assert T.call('cherche_rfc("TCP congestion control")').startswith("RFC 5681")


def test_calls_are_never_evaluated():
    assert T.call('__import__("os").system("true")') == "erreur : appel d'outil inconnu"
    assert T.call("port(6379); print(1)").startswith("erreur")
    assert T.call("open('/etc/passwd')").startswith("erreur")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok: tools")
