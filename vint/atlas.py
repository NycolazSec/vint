"""Vint Atlas, the server side: what the drawing of a message asks for after each change.

The page (vint/data/atlas.js) draws and edits a topology (vint/topology.py's
format); it never computes a path itself. After a change it sends the
topology to evaluate(), which checks it, computes with the same engine and
the same words as the answers of a conversation (vint/solve/graph.py), and
says where each statement comes from. No model, no tool, nothing online.

example() gives typical networks for an answer about a technique (spine-leaf,
VRRP, a VPN tunnel...): said to be an example, never taken for the user's.
"""
import re

from vint.family import fold
from vint.solve import graph
from vint.solve.base import Statement
from vint.topology import MAX_LINKS, MAX_NODES, SCHEMA, Topology, TopologyError, say

MAX_BODY = 4 * 2 ** 20  # bytes of a request: 1,000 devices and 5,000 links take about 0.6 MB
DRAWN_ONLY = {"MPLS", "VXLAN", "EVPN", "STP", "RSTP", "LACP", "VRRP", "HSRP", "GRE", "VLAN", "BGP", "EIGRP", "STATIC"}  # drawn, failures tested, their own choice not simulated


def evaluate(d, lang="fr"):
    """{ok, topology, simulation, statements, missing, exact} for a topology sent by the page, or
    {ok: False, error} with a sentence. Never raises on what it is given."""
    lang = "fr" if lang == "fr" else "en"
    try:
        top = Topology.load(d)
        sim = graph.simulation(top)
        st, missing = graph.explain_state(top, lang)
        st += [Statement(t, o) for t, o in graph.weak_lines(top, lang)]
    except TopologyError as e:
        return {"ok": False, "error": say(e.code, lang, **e.values)}
    if top.protocol in DRAWN_ONLY and top.protocol not in graph.RULES:
        st.insert(0, Statement((f"{top.protocol} est dessiné, mais son propre fonctionnement n'est pas simulé : les chemins affichés comptent les coûts ou les sauts des liens." if lang == "fr" else
                                f"{top.protocol} is drawn, but how it works is not simulated: the paths shown count the links' costs or hops."), "ASSUMPTION"))
    return {"ok": True, "topology": top.to_dict(), "simulation": sim, "missing": missing,
            "exact": top.protocol in ("OSPF", "IS-IS", "RIP"),
            "statements": [{"text": s.text, "origin": s.origin, "basis": s.basis} for s in st]}


# ------------------------------------------------------------------ typical networks
def _net(protocol, nodes, links):
    return {"schema": SCHEMA, "title": "", "protocol": protocol,
            "nodes": [dict(zip(("id", "type", "label"), (*n, n[0])[:3])) for n in nodes],
            "links": [{"source": a, "target": b, "cost": c, "status": "up", "kind": k} for a, b, c, k in ((*x, *(None, "physical")[len(x) - 2:]) for x in links)]}


def _spine_leaf(protocol=None, spines=2, leaves=4):
    s, l = [f"Spine{i + 1}" for i in range(spines)], [f"Leaf{i + 1}" for i in range(leaves)]
    return _net(protocol, [(x, "l3switch") for x in s] + [(x, "switch") for x in l], [(a, b) for b in l for a in s])


def _vtep():
    d = _spine_leaf("VXLAN", 2, 3)
    d["links"] += [{"source": a, "target": b, "cost": None, "status": "up", "kind": "tunnel"} for a, b in (("Leaf1", "Leaf2"), ("Leaf2", "Leaf3"), ("Leaf1", "Leaf3"))]
    return d


def _sites(protocol, gw="router", kind="tunnel"):
    return _net(protocol, [("LAN1", "lan"), ("R1", gw), ("Internet", "internet"), ("R2", gw), ("LAN2", "lan")],
                [("LAN1", "R1"), ("R1", "Internet"), ("Internet", "R2"), ("R2", "LAN2"), ("R1", "R2", None, kind)])


def _pair(protocol):
    return _net(protocol, [("Internet", "internet"), ("R1", "router"), ("R2", "router"), ("SW1", "switch"), ("PC1", "computer"), ("PC2", "computer")],
                [("Internet", "R1"), ("Internet", "R2"), ("R1", "SW1"), ("R2", "SW1"), ("SW1", "PC1"), ("SW1", "PC2")])


def _switches(protocol):
    return _net(protocol, [("SW1", "switch"), ("SW2", "switch"), ("SW3", "switch")], [("SW1", "SW2"), ("SW2", "SW3"), ("SW1", "SW3")])


def _lacp():
    return _net("LACP", [("SW1", "switch"), ("SW2", "switch"), ("SRV1", "server")], [("SW1", "SW2"), ("SW1", "SW2"), ("SW2", "SRV1")])


def _routers(protocol, cost=True):
    c = (10, 10, 50, 10) if cost else (None,) * 4
    return _net(protocol, [(x, "router") for x in ("R1", "R2", "R3", "R4")], [("R1", "R2", c[0]), ("R2", "R3", c[1]), ("R1", "R3", c[2]), ("R3", "R4", c[3])])


def _bgp():
    return _net("BGP", [("AS1", "as"), ("AS2", "as"), ("AS3", "as"), ("AS4", "as")], [("AS1", "AS2"), ("AS1", "AS3"), ("AS2", "AS4"), ("AS3", "AS4")])


def _anycast():
    return _net("BGP", [("Internet", "internet"), ("POP1", "pop"), ("POP2", "pop"), ("POP3", "pop"), ("DNS1", "dns"), ("DNS2", "dns"), ("DNS3", "dns")],
                [("Internet", "POP1"), ("Internet", "POP2"), ("Internet", "POP3"), ("POP1", "DNS1"), ("POP2", "DNS2"), ("POP3", "DNS3")])


def _dmz():
    return _net(None, [("Internet", "internet"), ("FW1", "firewall"), ("DMZ", "lan"), ("LAN", "lan"), ("Web", "server"), ("DNS", "dns"), ("PC1", "computer"), ("PC2", "computer")],
                [("Internet", "FW1"), ("FW1", "DMZ"), ("FW1", "LAN"), ("DMZ", "Web"), ("DMZ", "DNS"), ("LAN", "PC1"), ("LAN", "PC2")])


def _office():
    return _net(None, [("Internet", "internet"), ("FW1", "firewall"), ("SW1", "l3switch"), ("SW2", "switch"), ("AP1", "ap"), ("SRV1", "server"), ("NAS1", "nas"), ("PC1", "computer"), ("PC2", "computer")],
                [("Internet", "FW1"), ("FW1", "SW1"), ("SW1", "SW2"), ("SW1", "SRV1"), ("SW1", "NAS1"), ("SW2", "AP1"), ("SW2", "PC1"), ("SW2", "PC2")])


def _home():
    return _net(None, [("Internet", "internet"), ("Box", "box"), ("PC1", "computer"), ("Tel1", "phone"), ("NAS1", "nas"), ("AP1", "ap")], [("Internet", "Box"), ("Box", "PC1"), ("Box", "NAS1"), ("Box", "AP1"), ("AP1", "Tel1")])


def _two_dc():
    d = _net(None, [("DC1", "datacenter"), ("DC2", "datacenter"), ("R1", "router"), ("R2", "router"), ("LB1", "loadbalancer"), ("Internet", "internet")],
             [("Internet", "LB1"), ("LB1", "R1"), ("LB1", "R2"), ("R1", "DC1"), ("R2", "DC2"), ("DC1", "DC2")])
    return d


def _balanced():
    return _net(None, [("Internet", "internet"), ("LB1", "loadbalancer"), ("SRV1", "server"), ("SRV2", "server"), ("SRV3", "server")], [("Internet", "LB1"), ("LB1", "SRV1"), ("LB1", "SRV2"), ("LB1", "SRV3")])


def _proxy():
    return _net(None, [("Internet", "internet"), ("Proxy1", "proxy"), ("Web", "server"), ("App", "server")], [("Internet", "Proxy1"), ("Proxy1", "Web"), ("Proxy1", "App")])


def _vlans():
    return _net("VLAN", [("SW1", "l3switch"), ("VLAN10", "lan"), ("VLAN20", "lan"), ("PC1", "computer"), ("PC2", "computer")], [("SW1", "VLAN10"), ("SW1", "VLAN20"), ("VLAN10", "PC1"), ("VLAN20", "PC2")])


EXAMPLES = [  # (name, what the question is about, the network)
    ("vxlan", r"\bvxlan|\bvtep|\bevpn", _vtep), ("spine-leaf", r"\bspine|\bleaf\b|\bclos\b", _spine_leaf), ("vrrp", r"\bvrrp", lambda: _pair("VRRP")), ("hsrp", r"\bhsrp", lambda: _pair("HSRP")),
    ("lacp", r"\blacp|\bagregation de liens|\blink aggregation|\b802\.3ad|\betherchannel", _lacp), ("stp", r"\br?stp\b|\bspanning[- ]tree|\bboucle(?:s)? (?:de )?(?:niveau|couche) 2", lambda: _switches("STP")),
    ("gre", r"\bgre\b", lambda: _sites("GRE")), ("vpn", r"\bvpn\b|\bipsec|\bwireguard|\bopenvpn|\bsite[- ](?:to|a)[- ]site", lambda: _sites(None, "vpn")), ("mpls", r"\bmpls", lambda: _routers("MPLS", False)),
    ("anycast", r"\banycast", _anycast), ("isis", r"\bis-?is\b", lambda: _routers("IS-IS")), ("ospf", r"\bospf", lambda: _routers("OSPF")), ("rip", r"\brip(?:v2)?\b", lambda: _routers("RIP")), ("bgp", r"\b[ie]?bgp\b|\bas[- ]path", _bgp),
    ("dmz", r"\bdmz\b|zone demilitarisee", _dmz), ("vlan", r"\bvlans?\b|802\.1q", _vlans), ("datacenter", r"\b(?:multi|deux|2|two)[- ]?(?:data ?centers?|datacentres?|sites)|\bdisaster recovery|\bplan de reprise", _two_dc),
    ("balancer", r"\bload[- ]?balanc|\brepartit\w+ de charge|\bequilibrag", _balanced), ("proxy", r"\breverse[- ]proxy|\bproxy inverse", _proxy),
    ("office", r"\breseau (?:d'entreprise|de bureau|de pme|d'une (?:entreprise|pme))|\b(?:office|company|corporate|enterprise|business) network|\breseau local\b", _office), ("home", r"\breseau (?:domestique|de maison|a la maison|familial)|\bhome (?:network|lab)", _home),
]


def example(name, lang="fr"):
    """A typical network, evaluated like any other; None when there is none of that name."""
    make = next((m for n, _, m in EXAMPLES if n == name), None)
    if make is None:
        return None
    out = evaluate(make(), lang)
    note = "Schéma type, pour illustrer : ce n'est pas ton réseau. Modifie-le pour le faire correspondre." if lang == "fr" else "A typical diagram, as an illustration: this is not your network. Edit it to match."
    out["statements"].insert(0, {"text": note, "origin": "ASSUMPTION", "basis": ""})
    out["example"] = name
    return out


EXPLAINS = r"\bcomment (?:fonctionne|marche|ca marche|configurer|mettre en place|concevoir|organiser|separer|proteger|relier)|\bexpli|\bc'est quoi|\bqu'est[- ]ce|\bkesako|\ba quoi sert|\bdifference|\bhow (?:does|do|to|can|should)|\bwhat (?:is|are|does)|\bdescribe|\bdecri|\barchitectur|\btopolog|\bredondan|\bredundan|\bschema|\bdessin|\bdiagram|\bdraw|\bsynoptique|\bcompar|\bpresente|\bversus\b|\bvs\b"


def suggest(question):
    """The name of the example that would help understand an answer, or None: only for a question that
    asks how a network technique works or is laid out, not for a port, a CVE or a banner."""
    f = fold(str(question))
    if len(f) > 2000 or not re.search(EXPLAINS, f) or re.search(r"\bcve-\d|\bports? \d|\bbanniere|\bbanner", f):
        return None
    return next((n for n, p, _ in EXAMPLES if re.search(p, f)), None)


LIMITS = {"nodes": MAX_NODES, "links": MAX_LINKS, "schema": SCHEMA}
